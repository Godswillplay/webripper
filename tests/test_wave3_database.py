"""Wave 3 database privilege graph: provided dumps only, never connects."""
from __future__ import annotations

import json
import time


def check_ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def blob(findings):
    return json.dumps([f.to_dict() for f in findings], default=str)


PG_PATH = """\
-- pg_roles / grants dump
CREATE ROLE app LOGIN NOSUPERUSER;
CREATE ROLE reporting NOLOGIN;
CREATE ROLE dba_admin NOLOGIN;
GRANT reporting TO app;
GRANT dba_admin TO reporting;
ALTER ROLE dba_admin SUPERUSER;
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'write, ddl'
"""

MYSQL_PATH = """\
GRANT SELECT, INSERT ON app.* TO 'app'@'10.0.0.5';
GRANT 'app_role' TO 'app'@'10.0.0.5';
GRANT 'ops_role' TO 'app_role';
GRANT ALL PRIVILEGES ON *.* TO 'ops_role' WITH GRANT OPTION;
GRANT FILE ON *.* TO 'ops_role';
audit_log = ON
"""

MONGO_PATH = {
    "users": [{"user": "app", "db": "app",
               "roles": [{"role": "app_custom", "db": "app"}]}],
    "roles": [
        {"role": "app_custom", "db": "app",
         "inheritedRoles": [{"role": "ops_custom", "db": "admin"}]},
        {"role": "ops_custom", "db": "admin",
         "inheritedRoles": [{"role": "root", "db": "admin"}]},
    ],
    "auditLog": {"destination": "file"},
}

MSSQL_ORACLE_SNOW = """\
ALTER ROLE app_ops ADD MEMBER app;
ALTER SERVER ROLE sysadmin ADD MEMBER app_ops;
GRANT EXECUTE ON xp_cmdshell TO report_svc;
GRANT SELECT ANY TABLE TO analyst;
GRANT app_role TO analyst;
GRANT DBA TO app_role;
GRANT ROLE analyst_role TO USER snow_app;
GRANT ROLE securityadmin TO ROLE analyst_role;
GRANT OWNERSHIP ON DATABASE prod TO ROLE data_owner;
GRANT ROLE data_owner TO USER snow_report;
server_audit = enabled
audit_trail = db
"""

REDIS_ES = """\
user app on >RedisPass999 ~app:* +@read +@write -@dangerous
user cache_admin on >RedisPass888 ~* +@all
user module_svc on >RedisPass777 ~cache:* +module +get
{"user": "es_app", "roles": ["app_reader"]}
{"role": "app_reader", "run_as": ["es_admin"], "indices": [{"names": ["app-*"], "privileges": ["read"]}]}
{"role": "es_admin", "cluster": ["all"]}
xpack.security.audit.enabled = true
"""


def test_check_catalog_shape():
    from app.database import CHECK_DEFS, CHECK_IDS
    from app.database_graph import CHECK_DEFS as G_DEFS
    assert CHECK_IDS and len(CHECK_IDS) == len(set(CHECK_IDS))
    assert [d["id"] for d in CHECK_DEFS] == list(CHECK_IDS)
    assert all(d["lane"] == "database" for d in CHECK_DEFS)
    assert G_DEFS == CHECK_DEFS
    for suffix in ("privilege_path_superuser", "privilege_path_os_exec",
                   "privilege_path_grant_option", "privilege_choke_point",
                   "rls_policy_gap", "masking_policy_gap",
                   "audit_logging_absent", "tde_disabled",
                   "redis_acl_privilege", "elasticsearch_role_depth"):
        assert f"database.{suffix}" in CHECK_IDS


def test_pg_transitive_superuser_path_simulated_cited():
    from app.database import analyze_database
    result = analyze_database(PG_PATH)
    paths = [f for f in result.findings
             if f.metadata.get("check_id")
             == "database.privilege_path_superuser"]
    assert paths, check_ids(result.findings)
    f = paths[0]
    assert f.tier == "simulated" and f.confidence != "VERIFIED"
    assert "app" in f.metadata["path"] and "dba_admin" in f.metadata["path"]
    steps = f.metadata["steps"]
    assert len(steps) >= 2
    assert all(s["citation"] for s in steps)  # grant citation per hop
    assert result.summary["privilege_graph"]["nodes"] >= 4
    assert result.summary["privilege_graph"]["truncated"] is False


def test_mysql_role_chain_grant_option_and_read_all():
    from app.database import analyze_database
    result = analyze_database(MYSQL_PATH)
    got = check_ids(result.findings)
    assert "database.privilege_path_superuser" in got
    assert "database.privilege_path_grant_option" in got
    assert "database.privilege_path_read_all" in got


def test_mongo_inherited_role_chain_to_root():
    from app.database import analyze_database
    result = analyze_database(MONGO_PATH)
    got = check_ids(result.findings)
    assert "database.privilege_path_superuser" in got, got
    assert "RedisPass" not in blob(result.findings)


def test_mssql_oracle_snowflake_paths():
    from app.database import analyze_database
    result = analyze_database(MSSQL_ORACLE_SNOW)
    got = check_ids(result.findings)
    assert "database.privilege_path_superuser" in got, got
    assert "database.privilege_path_dba" in got
    assert "database.privilege_path_read_all" in got
    # xp_cmdshell execute grant is a direct OS-exec capability
    assert "database.privilege_path_os_exec" in got


def test_pg_os_exec_via_predefined_role_and_extension():
    from app.database import analyze_database
    result = analyze_database(
        "GRANT app_ops TO app;\n"
        "GRANT pg_execute_server_program TO app_ops;\n"
        "GRANT USAGE ON LANGUAGE plpython3u TO report_svc;\n"
        "CREATE EXTENSION plperl;\n"
        "COPY t TO PROGRAM 'id';\n"
        "pgaudit.log = 'all'\n")
    got = check_ids(result.findings)
    assert "database.privilege_path_os_exec" in got, got
    assert "database.extension_os_exec" in got


def test_public_grant_path():
    from app.database import analyze_database
    result = analyze_database(
        "CREATE ROLE app LOGIN;\n"
        "GRANT pg_read_all_data TO PUBLIC;\n"
        "pgaudit.log = 'read'\n")
    got = check_ids(result.findings)
    assert "database.privilege_public_path" in got, got


def test_choke_point_shared_intermediate_role():
    from app.database import analyze_database
    dump = "\n".join(
        [f"CREATE ROLE user{i} LOGIN;" for i in range(4)]
        + [f"GRANT shared_ops TO user{i};" for i in range(4)]
        + ["GRANT dba_admin TO shared_ops;",
           "ALTER ROLE dba_admin SUPERUSER;",
           "pgaudit.log = 'all'"])
    result = analyze_database(dump)
    choke = [f for f in result.findings
             if f.metadata.get("check_id")
             == "database.privilege_choke_point"]
    assert choke, check_ids(result.findings)
    assert choke[0].tier == "simulated"
    assert choke[0].metadata["sources_disconnected_if_removed"] >= 2


def test_scoped_grants_trap_no_path():
    from app.database import analyze_database
    result = analyze_database(
        "GRANT SELECT, INSERT, UPDATE ON app.orders TO 'app'@'10.0.0.5';\n"
        "GRANT SELECT ON app.products TO 'report'@'10.0.0.6';\n"
        "CREATE ROLE app LOGIN NOSUPERUSER NOCREATEROLE;\n"
        "GRANT SELECT ON TABLE app.orders TO app;\n"
        "GRANT app_reader TO app;\n"
        "GRANT SELECT ON ALL TABLES IN SCHEMA app TO app_reader;\n"
        "pgaudit.log = 'write'\n")
    got = check_ids(result.findings)
    assert not {c for c in got if c and "privilege_path" in c}, got
    assert "database.privilege_choke_point" not in got


def test_clean_dump_fp0():
    from app.database import analyze_database
    result = analyze_database({
        "grants": (
            "GRANT SELECT, INSERT ON app.orders TO 'app'@'10.0.0.5';\n"
            "CREATE ROLE app LOGIN NOSUPERUSER NOCREATEROLE NOBYPASSRLS;\n"
            "GRANT SELECT ON TABLE app.orders TO app;\n"
            "ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;\n"
            "CREATE POLICY tenant_isolation ON app.orders "
            "USING (tenant_id = current_setting('app.tenant')::int);\n"
            "user cache on >CachePass123 ~app:* +@read -@dangerous\n"),
        "config": (
            "shared_preload_libraries = 'pgaudit'\n"
            "pgaudit.log = 'write, ddl'\n"
            "tde_enabled = true\n"
            "tde_key_location = kms\n"
            "masking_policy = enabled\n"),
    })
    assert result.findings == [], [
        (f.metadata.get("kind"), f.title) for f in result.findings]


def test_rls_and_masking_gaps():
    from app.database import analyze_database
    result = analyze_database(
        "table_name | rowsecurity | sensitive_columns\n"
        "customers | f | ssn, credit_card\n"
        "orders | t | tenant_id\n"
        "CREATE POLICY open_policy ON app.customers USING (true);\n"
        "ALTER TABLE app.payments DISABLE ROW LEVEL SECURITY;\n"
        "dynamic_data_masking = disabled\n"
        "pgaudit.log = 'all'\n")
    got = check_ids(result.findings)
    assert "database.rls_policy_gap" in got, got
    assert "database.masking_policy_gap" in got


def test_audit_absent_possible_and_disabled():
    from app.database import analyze_database
    dump = "\n".join(
        ["-- SHOW GRANTS dump"]
        + [f"GRANT SELECT ON app.t{i} TO 'u{i}'@'10.0.0.1';"
           for i in range(4)])
    result = analyze_database(dump)
    absent = [f for f in result.findings
              if f.metadata.get("check_id")
              == "database.audit_logging_absent"]
    assert absent and absent[0].confidence == "POSSIBLE"
    disabled = analyze_database(
        "GRANT SELECT ON app.t TO 'u'@'10.0.0.1';\n"
        "audit_log = OFF\n")
    assert "database.audit_logging_disabled" in check_ids(
        disabled.findings)


def test_tde_disabled_and_key_colocated():
    from app.database import analyze_database
    result = analyze_database(
        "transparent_data_encryption = disabled\n"
        "tde_key_location = /var/lib/mysql/keyring on same host\n"
        "storage_encrypted = false\n")
    got = check_ids(result.findings)
    assert "database.tde_disabled" in got, got
    assert "database.tde_key_colocated" in got
    clean = analyze_database(
        "tde_enabled = true\ntde_key_location = aws-kms\n")
    assert not {c for c in check_ids(clean.findings)
                if c and "tde" in c}


def test_redis_acl_and_es_role_depth_redacted():
    from app.database import analyze_database
    result = analyze_database(REDIS_ES)
    got = check_ids(result.findings)
    assert "database.redis_acl_privilege" in got, got
    assert "database.elasticsearch_role_depth" in got
    text = blob(result.findings)
    for secret in ("RedisPass999", "RedisPass888", "RedisPass777"):
        assert secret not in text


def test_credentials_redacted_in_citations():
    from app.database import analyze_database
    result = analyze_database(
        "CREATE USER 'svc'@'%' IDENTIFIED BY 'TopSecretPw42';\n"
        "GRANT 'ops' TO 'svc'@'%';\n"
        "GRANT ALL PRIVILEGES ON *.* TO 'ops';\n"
        "audit_log = ON\n")
    assert "TopSecretPw42" not in blob(result.findings)
    assert "TopSecretPw42" not in json.dumps(result.summary, default=str)


def test_malformed_dumps_no_crash():
    from app.database import analyze_database
    for bad in ("GRANT ;;; TO ;;;\nGRANT ON TO\n\x00\x01 grant",
                {"users": [None, 42, {"user": ["x"], "roles": "root"}],
                 "roles": [{"role": None}]},
                ["GRANT", {"a": {"b": [1, 2, {"grant": None}]}}],
                "user\nuser x on >\n{\"role\": ",
                ""):
        result = analyze_database(bad)
        assert result is not None
        assert isinstance(result.findings, list)


def test_graph_caps_truncation_flag():
    from app.database_graph import analyze_database_graph
    dump = "\n".join(
        f"GRANT SELECT ON app.t{i} TO 'u{i}'@'10.0.0.1';"
        for i in range(300))
    result = analyze_database_graph(dump, max_nodes=50, max_edges=60)
    assert result["summary"]["truncated"] is True
    assert result["summary"]["nodes"] <= 50
    assert "database.graph_truncated" in check_ids(result["findings"])


def test_perf_scale_bounded():
    from app.database import analyze_database
    lines = [f"GRANT SELECT ON app.t{i % 500} TO 'u{i}'@'10.0.0.1';"
             for i in range(20000)]
    lines += ["GRANT shared_ops TO app;", "ALTER ROLE shared_ops SUPERUSER;",
              "pgaudit.log = 'all'"]
    start = time.time()
    result = analyze_database("\n".join(lines))
    assert time.time() - start < 20
    assert len(result.findings) <= 1000
    assert result.summary["privilege_graph"]["edges"] <= 50000
