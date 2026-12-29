"""Round 7 Database lane tests (provided data only, offline, no DB contact)."""
from __future__ import annotations

import json

from app.models import ReconReport, RipReport, RipperSettings


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


# Assemble synthetic secret values by concatenation (test data only).
_ROOT_PW = "root" + "password = " + "root"
_CONN = "mysql://app:" + "S3cretDbPass9" + "@db.internal:3306/app"
_BACKUP_CMD = "mysqldump -u root -p" + "BackupPass42" + " app > /var/www/html/backup.sql"

BAD_MYSQL = """\
[mysqld]
bind-address = 0.0.0.0
skip-grant-tables
require_secure_transport = OFF
secure_file_priv = ""
local_infile = ON
general_log = ON
""" + _ROOT_PW + """
GRANT ALL PRIVILEGES ON *.* TO 'app'@'%' WITH GRANT OPTION;
GRANT FILE ON *.* TO 'app'@'%';
database_url = """ + _CONN + """
"""

BAD_PG = """\
# postgresql.conf
listen_addresses = '*'
ssl = off
log_statement = 'all'
# pg_hba.conf
host all all 0.0.0.0/0 trust
hostssl app app 10.0.0.0/8 scram-sha-256
ALTER USER postgres PASSWORD '';
CREATE ROLE app SUPERUSER LOGIN;
"""

BAD_NOSQL = """\
# mongod.conf
net:
  bindIp: 0.0.0.0
  tls:
    mode: disabled
security:
  authorization: disabled
  javascriptEnabled: true
# redis.conf
bind 0.0.0.0
protected-mode no
port 6379
user default on nopass ~* +@all
# elasticsearch.yml
network.host: 0.0.0.0
xpack.security.enabled: false
xpack.security.http.ssl.enabled: false
# cassandra.yaml
listen_address: 0.0.0.0
authenticator: AllowAllAuthenticator
authorizer: AllowAllAuthorizer
client_encryption_options:
  enabled: false
# mssql
xp_cmdshell = enabled
"""

HARD_CONFIG = """\
[mysqld]
bind-address = 127.0.0.1
require_secure_transport = ON
secure_file_priv = /var/lib/mysql-files
local_infile = OFF
general_log = OFF
listen_addresses = 'localhost'
ssl = on
hostssl app app 10.0.0.0/8 scram-sha-256
net:
  bindIp: 127.0.0.1
  tls:
    mode: requireTLS
security:
  authorization: enabled
  javascriptEnabled: false
bind 127.0.0.1
protected-mode yes
requirepass set
network.host: 127.0.0.1
xpack.security.enabled: true
xpack.security.http.ssl.enabled: true
listen_address: 127.0.0.1
authenticator: PasswordAuthenticator
authorizer: CassandraAuthorizer
client_encryption_options:
  enabled: true
xp_cmdshell = disabled
GRANT SELECT, INSERT ON app.* TO 'app'@'localhost';
"""


def test_mysql_config_posture():
    from app.database import analyze_database_config

    findings = analyze_database_config(BAD_MYSQL, source="my.cnf")
    got = kinds(findings)
    assert {
        "database-bind-all-interfaces",
        "database-auth-disabled",
        "database-tls-disabled",
        "database-dangerous-feature",
        "database-excessive-privileges",
        "database-default-password",
        "database-credential-in-config",
    } <= got
    assert all(f.tier == "observed" for f in findings)
    assert all(f.category == "database" for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    blob = json.dumps([f.to_dict() for f in findings])
    assert "S3cretDbPass9" not in blob


def test_postgres_config_and_pg_hba_trust():
    from app.database import analyze_database_config

    findings = analyze_database_config(BAD_PG, source="postgresql.conf")
    got = kinds(findings)
    assert {
        "database-bind-all-interfaces",
        "database-tls-disabled",
        "database-trust-authentication",
        "database-empty-password",
        "database-excessive-privileges",
    } <= got


def test_nosql_config_posture():
    from app.database import analyze_database_config

    findings = analyze_database_config(BAD_NOSQL, source="nosql.conf")
    got = kinds(findings)
    assert {
        "database-bind-all-interfaces",
        "database-auth-disabled",
        "database-tls-disabled",
        "database-redis-protected-mode-off",
        "database-excessive-privileges",
        "database-dangerous-feature",
    } <= got
    engines = {f.metadata.get("engine") for f in findings}
    assert {"mongodb", "redis", "elasticsearch", "cassandra"} & engines


def test_absence_findings_are_possible_only():
    from app.database import analyze_database_config

    redis = analyze_database_config(
        "# redis.conf\nbind 127.0.0.1\nprotected-mode yes\nport 6379\n")
    got = {f.metadata.get("kind"): f for f in redis}
    assert "database-redis-no-requirepass" in got
    assert got["database-redis-no-requirepass"].confidence == "POSSIBLE"

    mongo = analyze_database_config(
        "# mongod.conf\nnet:\n  bindIp: 127.0.0.1\n  port: 27017\n")
    got = {f.metadata.get("kind"): f for f in mongo}
    assert "database-auth-not-configured" in got
    assert got["database-auth-not-configured"].confidence == "POSSIBLE"

    es = analyze_database_config(
        "# elasticsearch.yml\ncluster.name: prod\nhttp.port: 9200\n")
    assert "database-auth-not-configured" in kinds(es)

    # Unrecognisable text must not raise absence findings.
    assert analyze_database_config("random notes, nothing configured") == []


def test_hardened_config_clean():
    from app.database import analyze_database_config

    assert analyze_database_config(HARD_CONFIG) == []


BAD_SCAN = """\
Nmap scan report for db1.example.com (203.0.113.10)
3306/tcp open  mysql      MySQL 8.0.36
27017/tcp open  mongodb    MongoDB 7.0.5
6379/tcp open  redis      Redis 7.2.4
9200/tcp open  elasticsearch Elasticsearch 8.11.0
9042/tcp open  cassandra  Apache Cassandra 4.1.3
5432/tcp closed postgresql
https://db1.example.com/phpmyadmin/ 200 OK
203.0.113.10:27017 mongodb banner
"""

HARD_SCAN = """\
3306/tcp closed mysql
127.0.0.1:5432 postgresql listening on localhost only
27017/tcp filtered mongodb
"""


def test_exposed_db_indicators_in_scan_data():
    from app.database import analyze_database_exposure

    findings = analyze_database_exposure(BAD_SCAN, source="scan.txt")
    got = kinds(findings)
    assert "database-exposed-service" in got
    assert "database-admin-ui-exposed" in got
    engines = {f.metadata.get("engine") for f in findings
               if f.metadata.get("kind") == "database-exposed-service"}
    assert {"mysql", "mongodb", "redis", "elasticsearch",
            "cassandra"} <= engines
    assert "postgresql" not in engines  # closed
    assert all(f.confidence != "VERIFIED" for f in findings)
    assert analyze_database_exposure(HARD_SCAN) == []


def test_exposure_json_hosts():
    from app.database import analyze_database

    result = analyze_database({"scan": {"hosts": [
        {"host": "203.0.113.20", "ports": [
            {"port": 6379, "service": "redis", "state": "open",
             "banner": "Redis 7.2"}]}]}})
    assert "database-exposed-service" in kinds(result.findings)


BAD_LOG = """\
# Time: 2026-12-30T01:00:00
# Query_time: 14.250000  Lock_time: 0.000100 Rows_sent: 1  Rows_examined: 2500000
SELECT * FROM orders WHERE customer_id = 42;
EXPLAIN: type=ALL table=users rows=1800000
Seq Scan on events  (cost=0.00..45000.00 rows=900000)
planSummary: COLLSCAN ns=app.users
SELECT * FROM users WHERE id = '1' OR '1'='1' -- ;
SELECT name FROM products WHERE id = 1 UNION SELECT password FROM users;
SELECT SLEEP(5);
ERROR 1064 (42000): You have an error in your SQL syntax near 'x' at line 1
SQLSTATE[42S02]: Base table or view not found: 1146 Table 'app.secret' doesn't exist
INSERT INTO users (email, password) VALUES ('victim@example.com', 'hunter2pass');
SELECT * FROM customers WHERE ssn = '123-45-6789';
"""

HARD_LOG = """\
# Query_time: 0.012000  Rows_examined: 3
SELECT id, name FROM users WHERE id = 42;
Index Scan using users_pkey on users (rows=1)
"""


def test_query_log_analysis():
    from app.database import analyze_query_log

    findings = analyze_query_log(BAD_LOG, source="slow.log")
    got = kinds(findings)
    assert {
        "database-slow-query",
        "database-full-table-scan",
        "database-injection-pattern-in-log",
        "database-error-leakage-in-log",
        "database-pii-in-log",
    } <= got
    blob = json.dumps([f.to_dict() for f in findings])
    for secret in ("victim@example.com", "hunter2pass", "123-45-6789"):
        assert secret not in blob
    assert analyze_query_log(HARD_LOG) == []


BAD_BACKUP = """\
https://example.com/backup.sql 200 OK
https://example.com/db_dump.sql.gz publicly accessible
/var/www/html/backups/full-backup.zip
backup_encryption = disabled
unencrypted backup: nightly pg_dump to /srv/backups/app.sql
s3://company-backups/db/ public-read
""" + _BACKUP_CMD + """
PGPASSWORD=""" + "PgBackupPass7" + """ pg_dump app > app.dump
"""

HARD_BACKUP = """\
backup_encryption = enabled (AES-256)
backups stored in private bucket with server-side encryption
nightly encrypted backup completed, checksum verified
"""


def test_backup_exposure():
    from app.database import analyze_database_backup

    findings = analyze_database_backup(BAD_BACKUP, source="backup.txt")
    got = kinds(findings)
    assert {
        "database-public-backup",
        "database-unencrypted-backup",
        "database-backup-credentials",
        "database-backup-in-webroot",
    } <= got
    blob = json.dumps([f.to_dict() for f in findings])
    for secret in ("BackupPass42", "PgBackupPass7"):
        assert secret not in blob
    assert analyze_database_backup(HARD_BACKUP) == []


def test_analyze_database_bundle_summary_and_redaction():
    from app.database import analyze_database

    result = analyze_database({
        "config": BAD_MYSQL + BAD_NOSQL,
        "scan": BAD_SCAN,
        "query_log": BAD_LOG,
        "backup": BAD_BACKUP,
    })
    assert result.findings
    assert result.summary["tier"] == "observed"
    assert result.summary["findings"] == len(result.findings)
    assert {"config", "exposure", "query-log", "backup"} <= \
        set(result.summary["by_area"])
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert all(f.tier == "observed" for f in result.findings)
    blob = json.dumps(result.to_dict())
    for secret in ("S3cretDbPass9", "BackupPass42", "victim@example.com",
                   "123-45-6789"):
        assert secret not in blob
    scan = result.to_scan_result()
    assert scan.scanner_name == "database"
    assert scan.metadata["summary"]["findings"] == len(result.findings)


def test_analyze_database_hardened_bundle_clean():
    from app.database import analyze_database

    result = analyze_database({
        "config": HARD_CONFIG, "scan": HARD_SCAN,
        "query_log": HARD_LOG, "backup": HARD_BACKUP,
    })
    assert result.findings == []


def test_bounded_inputs_and_bad_types():
    from app.database import MAX_FINDINGS, analyze_database

    big = "\n".join("bind-address = 0.0.0.0 # host%d" % i
                    for i in range(5000))
    result = analyze_database(big)
    assert 0 < len(result.findings) <= MAX_FINDINGS
    assert analyze_database(None).errors
    assert analyze_database(12345).errors
    long_line = "x" * 100000 + " bind-address = 0.0.0.0"
    assert all(len(f.evidence) <= 420
               for f in analyze_database(long_line).findings)


def test_database_paths_scanner_cli_and_models(tmp_path):
    from app.cli import build_parser, run_cli
    from app.database import DatabaseScanner, analyze_database_paths

    cfg = tmp_path / "my.cnf"
    cfg.write_text(BAD_MYSQL, encoding="utf-8")
    bundle = tmp_path / "db.json"
    bundle.write_text(json.dumps({"redis": {"protected_mode": "no",
                                            "bind": "0.0.0.0"}}),
                      encoding="utf-8")
    result = analyze_database_paths([str(cfg), str(bundle),
                                     str(tmp_path / "missing.cnf")])
    assert "database-bind-all-interfaces" in kinds(result.findings)
    assert "database-redis-protected-mode-off" in kinds(result.findings)
    assert result.errors  # missing path recorded, not raised

    settings = RipperSettings(url="", database_paths=[str(cfg)])
    scan = DatabaseScanner(RipReport(url=""), settings).scan()
    assert scan.scanner_name == "database" and scan.findings
    assert settings.to_dict()["database_paths"] == [str(cfg)]
    empty = DatabaseScanner(RipReport(url=""), RipperSettings(url="")).scan()
    assert empty.findings == [] and empty.metadata.get("enabled") is False

    opts = build_parser().parse_args(
        ["--database", str(cfg), "--database", str(bundle)])
    assert opts.database_paths == [str(cfg), str(bundle)]

    report = ReconReport(url="", database={"summary": {"findings": 1}})
    assert report.to_dict()["database"] == {"summary": {"findings": 1}}

    out = tmp_path / "report.json"
    rc = run_cli(["--database", str(cfg), "--json", str(out), "--quiet"])
    assert rc == 2  # high findings present
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["database"]["summary"]["findings"] >= 1
    assert any(s["scanner_name"] == "database" for s in doc["scans"])
    assert all(f["tier"] == "observed"
               for s in doc["scans"] for f in s["findings"])
    assert "S3cretDbPass9" not in out.read_text(encoding="utf-8")

    hard = tmp_path / "hardened.txt"
    hard.write_text(HARD_CONFIG + HARD_SCAN + HARD_LOG + HARD_BACKUP,
                    encoding="utf-8")
    out2 = tmp_path / "hard.json"
    assert run_cli(["--database", str(hard), "--json", str(out2),
                    "--quiet"]) == 0


def test_worker_aliases_and_universal_lane(tmp_path):
    from app.universal import run_universal_lanes

    payload = {"database": {"config": BAD_NOSQL}}
    path = tmp_path / "universal.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    settings = RipperSettings(url="", mode="audit",
                              universal_input_file=str(path))
    out = run_universal_lanes(settings)
    assert "database" in [r.scanner_name for r in out["scan_results"]]

    from app.cli import _VALID_SCANNERS
    assert {"database", "db"} <= set(_VALID_SCANNERS)
    worker_src = open("app/worker.py", encoding="utf-8").read()
    assert "DatabaseScanner" in worker_src
    assert '"db": "database"' in worker_src
