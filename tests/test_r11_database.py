"""Round 11 Database lane depth: structured parsers + cross-checks.

Provided data only, offline, never connects; secrets redacted.
"""
from __future__ import annotations

import json


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


def blob(findings):
    return json.dumps([f.to_dict() for f in findings])


# ------------------------------------------------------------------ parsers

def test_parse_mysql_config_sections_includes_effective_redacted():
    from app.database import parse_mysql_config

    doc = parse_mysql_config(
        "!includedir /etc/mysql/conf.d\n"
        "[mysqld]\nbind-address = 0.0.0.0\nbind-address = 127.0.0.1\n"
        "skip-grant-tables\n# comment\nport=3306\n"
        "[client]\nuser = app\npassword = " + "ClientPass99" + "\n")
    assert doc["format"] == "mysql"
    assert doc["includes"] == [{"directive": "!includedir",
                                "path": "/etc/mysql/conf.d"}]
    # Last value wins within a section; bare key is boolean-on.
    assert doc["sections"]["mysqld"]["bind-address"] == "127.0.0.1"
    assert doc["sections"]["mysqld"]["skip-grant-tables"] == "true"
    assert doc["sections"]["client"]["user"] == "app"
    assert "ClientPass99" not in json.dumps(doc)
    occ = [o for o in doc["occurrences"] if o["key"] == "bind-address"]
    assert [o["value"] for o in occ] == ["0.0.0.0", "127.0.0.1"]


def test_parse_postgresql_config_includes_last_wins():
    from app.database import parse_postgresql_config

    doc = parse_postgresql_config(
        "# postgresql.conf\nlisten_addresses = '*'\n"
        "listen_addresses = 'localhost'\nssl = on\n"
        "include_if_exists = 'extra.conf'\ninclude_dir = 'conf.d'\n"
        "log_statement all\n")
    assert doc["settings"]["listen_addresses"] == "localhost"
    assert doc["settings"]["ssl"] == "on"
    assert doc["settings"]["log_statement"] == "all"
    assert {i["directive"] for i in doc["includes"]} == {
        "include_if_exists", "include_dir"}


def test_parse_pg_hba_rules_and_first_match_shadowing():
    from app.database import parse_pg_hba

    doc = parse_pg_hba(
        "# TYPE DATABASE USER ADDRESS METHOD\n"
        "local all postgres peer\n"
        "host all all 10.0.0.0/8 scram-sha-256\n"
        "host app app 10.1.0.0/16 trust\n"
        "hostssl app app 0.0.0.0/0 md5 clientcert=verify-ca\n")
    rules = doc["rules"]
    assert [r["method"] for r in rules] == [
        "peer", "scram-sha-256", "trust", "md5"]
    assert rules[0]["address"] is None
    # First match wins: the /16 trust rule is unreachable behind /8 scram.
    assert rules[2]["shadowed_by"] == 2
    assert rules[3]["shadowed_by"] is None
    assert rules[3]["options"] == {"clientcert": "verify-ca"}


def test_parse_mongod_config_nested_yaml_subset():
    from app.database import parse_mongod_config

    doc = parse_mongod_config(
        "net:\n  bindIp: 127.0.0.1\n  tls:\n    mode: requireTLS\n"
        "security:\n  authorization: enabled\n"
        "setParameter:\n  enableLocalhostAuthBypass: false\n"
        "replication:\n  replSetName: rs0\n"
        "systemLog:\n  destination: file\n  path: /var/log/mongod.log\n")
    s = doc["settings"]
    assert s["net"]["bindIp"] == "127.0.0.1"
    assert s["net"]["tls"]["mode"] == "requireTLS"
    assert s["security"]["authorization"] == "enabled"
    assert s["setParameter"]["enableLocalhostAuthBypass"] is False


def test_parse_redis_config_directives_users_include_redacted():
    from app.database import parse_redis_config

    doc = parse_redis_config(
        "include /etc/redis/users.acl\nbind 127.0.0.1 -::1\n"
        "protected-mode yes\nrequirepass " + "LongRedisPass123" + "\n"
        "user app on >" + "AppRedisPass99" + " ~app:* +@read\n"
        "rename-command FLUSHALL \"\"\n")
    assert doc["includes"][0]["path"] == "/etc/redis/users.acl"
    assert doc["directives"]["bind"] == "127.0.0.1 -::1"
    assert doc["users"][0]["name"] == "app"
    assert "~app:*" in doc["users"][0]["flags"]
    assert "LongRedisPass123" not in json.dumps(doc)
    assert "AppRedisPass99" not in json.dumps(doc)


def test_parse_database_config_sniffing_and_bounds():
    from app.database import parse_database_config

    assert parse_database_config("[mysqld]\nport=3306\n")["format"] == "mysql"
    assert parse_database_config(
        "host all all 0.0.0.0/0 trust\n")["format"] == "pg_hba"
    assert parse_database_config(
        "protected-mode yes\nport 6379\n")["format"] == "redis"
    assert parse_database_config(
        "net:\n  bindIp: 127.0.0.1\n")["format"] == "mongodb"
    assert parse_database_config(
        "listen_addresses = 'localhost'\n")["format"] == "postgresql"
    # Hostile/odd input never raises and stays bounded.
    for junk in ("", "\x00\xff" * 5000, "key" * 100000, ":\n- [\n{{{"):
        doc = parse_database_config(junk)
        assert isinstance(doc, dict) and "format" in doc


# ------------------------------------------------------- config semantics

def test_effective_value_override_semantics():
    from app.database import analyze_database_config

    safe_later = analyze_database_config(
        "[mysqld]\nbind-address = 0.0.0.0\nbind-address = 127.0.0.1\n"
        "require_secure_transport = OFF\nrequire_secure_transport = ON\n",
        source="my.cnf")
    assert "database-bind-all-interfaces" not in kinds(safe_later)
    assert "database-tls-disabled" not in kinds(safe_later)

    bad_later = analyze_database_config(
        "[mysqld]\nbind-address = 127.0.0.1\nbind-address = 0.0.0.0\n",
        source="my.cnf")
    assert "database-bind-all-interfaces" in kinds(bad_later)

    redis = analyze_database_config(
        "bind 0.0.0.0\nbind 127.0.0.1\nprotected-mode no\n"
        "protected-mode yes\nrequirepass " + "LongRedisPass123" + "\n",
        source="redis.conf")
    assert "database-bind-all-interfaces" not in kinds(redis)
    assert "database-redis-protected-mode-off" not in kinds(redis)


def test_mysql_client_section_is_not_server_posture():
    from app.database import analyze_database_config

    findings = analyze_database_config(
        "[client]\nbind-address = 0.0.0.0\n"
        "[mysqld]\nbind-address = 127.0.0.1\n"
        "require_secure_transport = ON\n", source="my.cnf")
    assert "database-bind-all-interfaces" not in kinds(findings)


def test_include_suppresses_absence_and_is_reported():
    from app.database import analyze_database_config

    findings = analyze_database_config(
        "include /etc/redis/users.acl\nbind 127.0.0.1\n"
        "protected-mode yes\nport 6379\n", source="redis.conf")
    got = kinds(findings)
    # Password may live in the included file: no absence claim.
    assert "database-redis-no-requirepass" not in got
    assert "database-config-include-unresolved" in got
    inc = [f for f in findings
           if f.metadata["kind"] == "database-config-include-unresolved"][0]
    assert inc.confidence == "POSSIBLE"


def test_pg_hba_methods_and_shadowing():
    from app.database import analyze_database_config

    bad = analyze_database_config(
        "local all all trust\n"
        "host app app 10.0.0.0/8 md5\n"
        "host legacy legacy 10.0.0.0/8 password\n"
        "host replication repl 0.0.0.0/0 scram-sha-256\n",
        source="pg_hba.conf")
    got = kinds(bad)
    assert "database-trust-authentication" in got
    assert "database-weak-auth-method" in got       # md5
    assert "database-cleartext-auth-method" in got  # password

    shadowed_trust = analyze_database_config(
        "host all all 10.0.0.0/8 scram-sha-256\n"
        "host app app 10.1.0.0/16 trust\n", source="pg_hba.conf")
    assert "database-trust-authentication" not in kinds(shadowed_trust)

    shadowed_hardening = analyze_database_config(
        "host all all 0.0.0.0/0 trust\n"
        "host app app 10.0.0.0/8 scram-sha-256\n", source="pg_hba.conf")
    got = kinds(shadowed_hardening)
    assert "database-trust-authentication" in got
    assert "database-pg-hba-shadowed-rule" in got


def test_config_depth_misc():
    from app.database import analyze_database_config

    findings = analyze_database_config(
        "[mysqld]\nuser = root\n"
        "default_authentication_plugin = mysql_native_password\n"
        "bind-address = 127.0.0.1,0.0.0.0\n", source="my.cnf")
    got = kinds(findings)
    assert {"database-runs-as-root", "database-weak-auth-method",
            "database-bind-all-interfaces"} <= got

    pg = analyze_database_config(
        "listen_addresses = 'localhost,*'\npassword_encryption = md5\n"
        "ssl_min_protocol_version = 'TLSv1.1'\n", source="postgresql.conf")
    got = kinds(pg)
    assert {"database-bind-all-interfaces", "database-weak-auth-method",
            "database-weak-tls"} <= got

    mongo = analyze_database_config(
        "net:\n  bindIpAll: true\n  tls:\n    mode: allowTLS\n"
        "    allowInvalidCertificates: true\n"
        "security:\n  authorization: enabled\n"
        "setParameter:\n  enableLocalhostAuthBypass: true\n",
        source="mongod.conf")
    got = kinds(mongo)
    assert {"database-bind-all-interfaces", "database-weak-tls",
            "database-auth-bypass-setting"} <= got

    redis = analyze_database_config(
        "bind 127.0.0.1 0.0.0.0\nprotected-mode yes\n"
        "requirepass abc123\n", source="redis.conf")
    got = kinds(redis)
    assert "database-bind-all-interfaces" in got
    assert "database-weak-password" in got
    assert "abc123" not in blob(redis)

    strong = analyze_database_config(
        "bind 127.0.0.1 -::1\nprotected-mode yes\n"
        "requirepass " + "LongRedisPass123" + "\n", source="redis.conf")
    assert strong == []


def test_audit_logging_config_explicit_off_and_on():
    from app.database import analyze_database_config

    bad = analyze_database_config(
        "[mysqld]\naudit_log = OFF\nbind-address = 127.0.0.1\n"
        "log_connections = off\npgaudit.log = 'none'\n"
        "xpack.security.audit.enabled: false\n"
        "audit_logging_options:\n  enabled: false\n")
    assert "database-audit-logging-disabled" in kinds(bad)

    good = analyze_database_config(
        "[mysqld]\naudit_log = ON\nbind-address = 127.0.0.1\n"
        "log_connections = on\npgaudit.log = 'ddl, role'\n"
        "xpack.security.audit.enabled: true\n"
        "audit_logging_options:\n  enabled: true\n")
    assert "database-audit-logging-disabled" not in kinds(good)


def test_unauthenticated_remote_combo_crosschecks():
    from app.database import analyze_database_config

    redis = analyze_database_config(
        "bind 0.0.0.0\nprotected-mode no\nport 6379\n",
        source="redis.conf")
    assert "database-unauthenticated-remote-access" in kinds(redis)

    mongo = analyze_database_config(
        "net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: disabled\n",
        source="mongod.conf")
    assert "database-unauthenticated-remote-access" in kinds(mongo)

    mysql = analyze_database_config(
        "[mysqld]\nbind-address = 0.0.0.0\nskip-grant-tables\n",
        source="my.cnf")
    assert "database-unauthenticated-remote-access" in kinds(mysql)

    pg = analyze_database_config(
        "listen_addresses = '*'\nhost all all 0.0.0.0/0 trust\n",
        source="postgresql.conf")
    assert "database-unauthenticated-remote-access" in kinds(pg)

    # Authenticated / loopback variants must not combo-fire.
    safe = analyze_database_config(
        "bind 0.0.0.0\nprotected-mode yes\n"
        "requirepass " + "LongRedisPass123" + "\n", source="redis.conf")
    assert "database-unauthenticated-remote-access" not in kinds(safe)

    # Loopback bind + protected-mode off is not remotely reachable.
    loopback = analyze_database_config(
        "bind 127.0.0.1 -::1\nprotected-mode no\nport 6379\n",
        source="redis.conf")
    assert "database-unauthenticated-remote-access" not in kinds(loopback)


# -------------------------------------------------------------- privileges

MYSQL_GRANTS = """\
GRANT USAGE ON *.* TO 'app'@'localhost'
GRANT SELECT, INSERT ON app.* TO 'app'@'10.0.0.5'
GRANT ALL PRIVILEGES ON app.* TO 'svc'@'10.0.0.6'
GRANT SELECT ON `app%`.* TO 'report'@'%.example.com'
GRANT SUPER, FILE, CREATE USER ON *.* TO 'dba'@'10.0.0.7'
GRANT SELECT ON *.* TO 'reader'@'%' WITH GRANT OPTION
GRANT SELECT ON app.* TO ''@'localhost'
GRANT 'admin_role' TO 'ops'@'10.0.0.8' WITH ADMIN OPTION
"""


def test_mysql_grant_analysis():
    from app.database import analyze_database_privileges

    findings = analyze_database_privileges(MYSQL_GRANTS)
    got = kinds(findings)
    assert {
        "database-privilege-database-all",
        "database-privilege-wildcard-scope",
        "database-privilege-wildcard-host",
        "database-privilege-dangerous-global",
        "database-privilege-grant-option",
        "database-privilege-anonymous-user",
    } <= got
    # USAGE-only and scoped SELECT/INSERT lines produce nothing.
    assert not any("USAGE" in f.evidence for f in findings)
    assert all(f.metadata.get("area") == "privileges" for f in findings)
    assert all(f.tier == "observed" and f.confidence != "VERIFIED"
               for f in findings)


def test_postgres_privilege_analysis():
    from app.database import analyze_database_privileges

    findings = analyze_database_privileges(
        "CREATE ROLE app LOGIN NOSUPERUSER NOCREATEDB;\n"
        "ALTER ROLE svc CREATEROLE CREATEDB REPLICATION BYPASSRLS;\n"
        "GRANT pg_execute_server_program TO svc;\n"
        "GRANT pg_read_all_data TO report;\n"
        "GRANT ALL ON ALL TABLES IN SCHEMA public TO PUBLIC;\n")
    got = kinds(findings)
    assert "database-privilege-superuser-equivalent" in got
    assert "database-privilege-public-grant" in got
    assert "database-privilege-wildcard-scope" in got
    attrs = {f.metadata.get("attribute") for f in findings}
    assert {"CREATEROLE", "BYPASSRLS"} & attrs
    assert not any("NOSUPERUSER" in f.evidence for f in findings)


def test_postgres_role_dump_table():
    from app.database import analyze_database_privileges

    findings = analyze_database_privileges(
        "rolname | rolsuper | rolcreaterole | rolcreatedb | "
        "rolreplication | rolbypassrls | rolcanlogin\n"
        "app | f | f | f | f | f | t\n"
        "svc | t | t | f | f | t | t\n")
    got = kinds(findings)
    assert "database-privilege-superuser-equivalent" in got
    assert not any(f.evidence.startswith("app |") for f in findings)


def test_nosql_and_other_role_dumps():
    from app.database import analyze_database_privileges

    findings = analyze_database_privileges(
        '{"user": "svc", "roles": [{"role": "root", "db": "admin"},'
        ' {"role": "readWrite", "db": "admin"}]}\n'
        "user cache on >" + "CachePass12345" + " ~* &* +@dangerous\n"
        "GRANT ALL PERMISSIONS ON ALL KEYSPACES TO svc;\n"
        "ALTER SERVER ROLE sysadmin ADD MEMBER svc;\n"
        '{"cluster": ["all"], "indices": [{"names": ["*"],'
        ' "privileges": ["all"]}]}\n')
    got = kinds(findings)
    assert "database-privilege-superuser-equivalent" in got
    assert "database-privilege-wildcard-scope" in got
    engines = {f.metadata.get("engine") for f in findings}
    assert {"mongodb", "redis", "cassandra", "mssql"} <= engines
    assert "CachePass12345" not in blob(findings)

    clean = analyze_database_privileges(
        "user app on >" + "AppPass123456" + " ~app:* +@read -@dangerous\n"
        '{"user": "app", "roles": [{"role": "readWrite", "db": "app"}]}\n')
    assert clean == []


# ------------------------------------------------------------------- code

BAD_CODE = """\
const user = await db.users.findOne({username: req.body.username, password: req.body.password});
const rows = await collection.find(req.query).toArray();
const f = JSON.parse(req.body.filter); await collection.find(f);
db.users.find({$where: "this.name == '" + req.query.name + "'"});
await User.find({name: {$regex: req.query.q}});
await es.search({body: {query: {query_string: {query: req.query.q}}}});
await redis.eval("return redis.call('get', '" + req.params.key + "')", 0);
await redis.keys('*');
"""

CLEAN_CODE = """\
const user = await db.users.findOne({username: String(req.body.username)});
const rows = await collection.find({status: "active"}).toArray();
const q = sanitize(req.body); await collection.find(q);
await User.find({name: {$regex: "^app-"}});
await redis.scan(cursor, "MATCH", "app:*");
"""


def test_nosql_injection_surface_in_code():
    from app.database import analyze_database_code

    findings = analyze_database_code(BAD_CODE, source="app.js")
    got = kinds(findings)
    assert "database-nosql-injection-surface" in got
    patterns = {f.metadata.get("pattern") for f in findings}
    assert {"operator-injection-field", "whole-object-passthrough",
            "$where-concatenation", "regex-injection"} <= patterns
    assert all(f.metadata.get("area") == "code" for f in findings)
    assert analyze_database_code(CLEAN_CODE, source="app.js") == []


# ------------------------------------------------------- connection strings

def test_connection_string_parsing_and_exposure():
    from app.database import analyze_database_config, parse_connection_string

    uri = "mongodb+srv://svc:" + "MongoPass99" + \
        "@cluster.example.net/app?tlsAllowInvalidCertificates=true"
    parsed = parse_connection_string(uri)
    assert parsed["scheme"] == "mongodb+srv"
    assert parsed["username"] == "svc"
    assert parsed["password_present"] is True
    assert "MongoPass99" not in json.dumps(parsed)
    assert parsed["host"] == "cluster.example.net"

    findings = analyze_database_config(
        "DATABASE_URL=" + uri + "\n"
        "cache = redis://cache.example.com:6379/0\n"
        "local = redis://127.0.0.1:6379/0\n"
        "legacy = postgres://postgres:postgres@db.example.com/app"
        "?sslmode=disable\n")
    got = kinds(findings)
    assert "database-credential-in-config" in got
    assert "database-connection-string-insecure-tls" in got
    assert "database-connection-string-default-credentials" in got
    assert "database-connection-string-no-auth" in got
    assert "MongoPass99" not in blob(findings)
    no_auth = [f for f in findings if f.metadata["kind"] ==
               "database-connection-string-no-auth"]
    assert len(no_auth) == 1  # remote redis only, not localhost


def test_jdbc_and_ado_connection_strings():
    from app.database import analyze_database_config

    findings = analyze_database_config(
        "jdbc.url=jdbc:mysql://db.example.com/app?user=root&password="
        + "JdbcPass123" + "&useSSL=false\n"
        "ado=Server=db.example.com;Database=app;User Id=sa;Password="
        + "AdoPass123" + ";Encrypt=False;TrustServerCertificate=True\n")
    got = kinds(findings)
    assert "database-credential-in-config" in got
    assert "database-connection-string-insecure-tls" in got
    text = blob(findings)
    assert "JdbcPass123" not in text and "AdoPass123" not in text


# ------------------------------------------------------------------ backup

def test_backup_retention_encryption_crosschecks():
    from app.database import analyze_database_backup

    findings = analyze_database_backup(
        "backup_retention_days = 0\n"
        "backup_encryption = enabled\n"
        "backup_encryption_key = " + "BackupKeyValue99" + "\n"
        "backup_cipher = AES-256-ECB\n"
        "backup_copies = 1\n"
        "backup_immutable = false\n"
        "backup_versioning = false\n"
        "restore_tested = false\n"
        "last_backup_age_days = 45\n"
        "backup_consecutive_failures = 4\n")
    got = kinds(findings)
    assert {
        "database-backup-no-retention",
        "database-backup-key-colocated",
        "database-backup-weak-encryption",
        "database-backup-single-copy",
        "database-backup-deletable",
        "database-backup-restore-untested",
        "database-backup-stale",
    } <= got
    assert "BackupKeyValue99" not in blob(findings)


def test_backup_excessive_retention_and_unencrypted_combo():
    from app.database import analyze_database_backup

    findings = analyze_database_backup(
        "https://example.com/backup.sql 200 OK\n"
        "backup_encryption = disabled\n"
        "backup_retention_days = 3650\n")
    got = kinds(findings)
    assert "database-backup-excessive-retention" in got
    assert "database-backup-unencrypted-exposed" in got


def test_backup_structured_clean():
    from app.database import analyze_database_backup

    assert analyze_database_backup(
        "backup_retention_days = 30\n"
        "backup_encryption = enabled\n"
        "backup_cipher = AES-256-GCM\n"
        "backup_key_location = kms\n"
        "backup_copies = 3\n"
        "backup_offsite = true\n"
        "backup_immutable = true\n"
        "restore_tested = true\n"
        "last_backup_age_days = 1\n"
        "backup_consecutive_failures = 0\n") == []


# ------------------------------------------------------------------ bundle

def test_bundle_includes_new_areas_and_redacts():
    from app.database import analyze_database

    result = analyze_database({
        "grants": MYSQL_GRANTS,
        "code": BAD_CODE,
        "config": "[mysqld]\nbind-address = 0.0.0.0\nskip-grant-tables\n",
    })
    areas = set(result.summary["by_area"])
    assert {"privileges", "code", "config"} <= areas
    assert {"privileges", "code"} <= set(result.summary["areas_present"])
    assert all(f.tier == "observed" and f.confidence != "VERIFIED"
               for f in result.findings)
    assert len(result.findings) <= 1000
