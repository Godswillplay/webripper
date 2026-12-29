"""Database depth lane over operator-provided data only.

Everything here analyses data the operator already has -- SQL/NoSQL
config exports (MySQL/PostgreSQL/MongoDB/Redis/Elasticsearch/
Cassandra, plus MSSQL feature flags), provided scan/banner data,
query/slow/error logs, and backup listings/job configs.  Nothing is
probed: no database is connected to, no query is run, no credential
is tried, and no network is contacted.  Findings are tiered
``observed`` -- observations from provided data, never dressed up as
VERIFIED from provided data alone.  Evidence snippets are redacted
(passwords incl. ``requirepass``/ACL/``-p`` dump forms, connection
URLs, PII in logs) and length-bounded; inputs are bounded in files,
bytes, lines and findings.

Absence findings (e.g. no ``requirepass`` in a recognisable Redis
config, no authorization setting in a MongoDB/Elasticsearch export)
are only raised when the provided document is recognisably that
engine's config, and are confidence ``POSSIBLE`` -- a partial export
can explain the absence.  Explicit insecure settings are ``LIKELY``.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 200
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "database"

AREAS = ("config", "exposure", "query-log", "backup")

_REMEDIATION = {
    "config": "Bind databases to localhost/private interfaces only, "
              "require authentication with strong unique passwords, "
              "enable TLS, apply least-privilege grants, and disable "
              "dangerous features (xp_cmdshell, unrestricted file "
              "access, server-side JS, debug commands).",
    "exposure": "Remove database ports and admin UIs from untrusted "
                "networks; place them behind a VPN/bastion and "
                "firewall allowlists, and suppress version banners.",
    "query-log": "Tune slow/full-scan queries (indexes, limits), "
                 "investigate injection patterns in logs, stop "
                 "leaking SQL errors to clients, and keep PII and "
                 "passwords out of query logs.",
    "backup": "Take backups off public/web-accessible locations, "
              "encrypt them at rest, and keep backup credentials in "
              "a secret store instead of job configs/command lines.",
}


# --------------------------------------------------------------------------
# Redaction (forensics redactor + database-lane secrets/PII)
# --------------------------------------------------------------------------

_PASSWORD_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|secret|"
    r"token|api[_-]?key|requirepass)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_REQUIREPASS_RE = re.compile(r"(?i)\b(requirepass)(\s+)(\S+)")
_IDENTIFIED_BY_RE = re.compile(
    r"(?i)\b(identified\s+by|password)\s*\(?\s*('[^']*'|\"[^\"]*\")")
_ACL_PASSWORD_RE = re.compile(r"(?<=\s)[><][^\s]+(?=\s|$)")
_DUMP_P_RE = re.compile(r"(?<=\s)-p[^\s]+")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CONN_URL_RE = re.compile(
    r"(?i)\b((?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|"
    r"rediss|amqp|cassandra|elasticsearch)://[^:/@\s]+):([^@/\s]+)@")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secrets/PII from a snippet and bound its length.

    Covers password assignments (incl. prefixed keys like
    ``root_password`` and ``PGPASSWORD``), Redis ``requirepass`` and
    ACL ``>password`` forms, ``IDENTIFIED BY '...'``, dump-command
    ``-p<password>``, connection-URL passwords, SSNs, and (via the
    forensics redactor) emails, card numbers, tokens and URL secrets.
    """
    text = str(value or "")[:65536]
    text = _CONN_URL_RE.sub(r"\1:[redacted]@", text)
    text = _PASSWORD_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _REQUIREPASS_RE.sub(r"\1\2[redacted]", text)
    text = _IDENTIFIED_BY_RE.sub(r"\1 [redacted]", text)
    if re.search(r"(?i)\buser\b.*(?:\+@|~|nopass|allcommands)", text):
        text = _ACL_PASSWORD_RE.sub("[redacted]", text)
    if re.search(r"(?i)dump|backup", text):
        text = _DUMP_P_RE.sub("-p[redacted]", text)
    if re.search(r"(?i)password|passwd|pwd", text):
        text = re.sub(r"'[^']*'|\"[^\"]*\"", "'[redacted]'", text)
    text = _SSN_RE.sub("[redacted-ssn]", text)
    return _forensics_redact(text, max_chars)


# --------------------------------------------------------------------------
# Input normalisation: text / dict / list -> (source, line_no, text) lines
# --------------------------------------------------------------------------

Line = Tuple[str, int, str]


def _flatten(data: Any, prefix: str, out: List[str],
             budget: List[int], _depth: int = 0) -> None:
    if budget[0] <= 0 or _depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, _depth + 1)
    elif isinstance(data, (list, tuple)):
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]"[:512], out, budget, _depth + 1)
    elif isinstance(data, str):
        if "\n" in data:
            out.extend(data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES])
        elif prefix:
            out.append(f"{prefix} = {data}")
        else:
            out.append(data)
    elif isinstance(data, bool):
        out.append(f"{prefix} = {str(data).lower()}")
    elif data is None:
        out.append(f"{prefix} = none")
    elif isinstance(data, (int, float)):
        out.append(f"{prefix} = {data}")
    else:
        out.append(f"{prefix} = {data}")


def _to_lines(data: Any, source: str) -> Tuple[List[Line], List[str]]:
    """Normalise provided data to bounded lines; errors instead of raising."""
    errors: List[str] = []
    raw: List[str] = []
    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES].strip()
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)):
                _flatten(doc, "", raw, [MAX_FLATTEN_NODES])
            else:
                raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
        else:
            raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
    elif isinstance(data, (dict, list, tuple)):
        _flatten(data, "", raw, [MAX_FLATTEN_NODES])
    else:
        errors.append(f"unsupported database input: {type(data).__name__}")
        return [], errors
    lines: List[Line] = []
    for idx, line in enumerate(raw[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if text.strip():
            lines.append((source, idx, text))
    return lines, errors


def _finding(sev: Severity, area: str, kind: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", source: str = "",
             line_no: int = 0, **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "area": area,
                                "source": source, "line": line_no}
    metadata.update(meta)
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata, tier=TIER,
                   remediation=_REMEDIATION.get(area, ""))


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.file_path, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


def _value_after(line: str) -> str:
    m = re.search(r"[:=]\s*(.*)$", line)
    return m.group(1).strip().strip(",;") if m else ""


def _is_comment(line: str) -> bool:
    return line.strip()[:1] in ("#", ";") or line.strip().startswith("//")


_ENGINE_MARKERS = (
    ("mysql", r"mysqld|mysql|mariadb|bind-address|secure_file_priv|"
              r"skip-grant|local_infile"),
    ("postgresql", r"postgres|pg_hba|listen_addresses|log_statement"),
    ("mongodb", r"mongo|bindip|27017"),
    ("redis", r"redis|protected-mode|requirepass|appendonly|6379"),
    ("elasticsearch", r"elastic|xpack|9200|cluster\.name"),
    ("cassandra", r"cassandra|9042|authenticator|allowall"),
    ("mssql", r"mssql|sql\s*server|xp_cmdshell|1433"),
)


def _engine_of(line: str, default: str = "") -> str:
    low = line.lower()
    for engine, pattern in _ENGINE_MARKERS:
        if re.search(pattern, low):
            return engine
    return default


# --------------------------------------------------------------------------
# Config posture (MySQL/Postgres/Mongo/Redis/Elasticsearch/Cassandra/MSSQL)
# --------------------------------------------------------------------------

_DEFAULT_PASSWORDS = {
    "root", "mysql", "postgres", "password", "password1", "admin",
    "admin123", "administrator", "changeme", "change-me", "1234",
    "12345", "123456", "12345678", "0000", "letmein", "default",
    "elastic", "cassandra", "sa", "redis", "mongo", "mongodb",
    "oracle", "system", "manager", "secret", "test", "user", "dbadmin",
}
_PASSWORD_PLACEHOLDERS = {
    "set", "enabled", "configured", "redacted", "[redacted]", "***",
    "none", "null", "not set", "unset", "required", "policy", "true",
    "false", "yes", "no", "on", "off", "changed", "custom", "strong",
    "vault", "env", "prompt", "ask",
}
_OFF = r"(?:disabled|off|false|no|0|none)"
_ON = r"(?:enabled|on|true|yes|1)"


def analyze_database_config(data: Any, *, source: str = "provided"
                            ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _config_lines(lines)


def _config_lines(lines: List[Line]) -> List[Finding]:
    area = "config"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines)
    low_doc = doc.lower()
    section = ""  # e.g. cassandra client_encryption_options block

    for src, no, line in lines:
        if _is_comment(line):
            continue
        low = line.lower()
        engine = _engine_of(line)

        def add(sev, kind, title, desc, conf="LIKELY", eng=None, **meta):
            findings.append(_finding(
                sev, area, kind, title, desc, evidence=line,
                confidence=conf, source=src, line_no=no,
                engine=eng if eng is not None else engine, **meta))

        if re.search(r"(?i)(client|server)_encryption_options\s*:?\s*$",
                     line.strip()):
            section = "cassandra-encryption"
        elif re.match(r"^\S", line) and ":" in line:
            section = ""

        # --- bind on all interfaces ---
        if re.search(
                r"(?i)(?:bind[-_ ]?address|bindip|bind_ip|network\.host|"
                r"listen[-_ ]?addresses|listen[-_ ]?address|"
                r"rpc[-_ ]?address|broadcast[-_ ]?address|"
                r"transport\.host|http\.host)\s*[:=]\s*['\"]?\s*"
                r"(?:0\.0\.0\.0|::|\*|\[::\])(?:\b|['\",])", line) or \
                re.search(r"(?i)^\s*bind\s+(?:0\.0\.0\.0|::|\*)\b", line) or \
                re.search(r"(?i)\.bind\s*=\s*(?:0\.0\.0\.0|::|\*)\b", line):
            add(Severity.HIGH, "database-bind-all-interfaces",
                "Database bound to all interfaces (0.0.0.0/*)",
                "The provided config binds the database to every "
                "interface, so it is reachable from any network the "
                "host is attached to unless a firewall intervenes.")

        # --- pg_hba host rules ---
        m = re.match(r"(?i)\s*(hostssl|hostnossl|host)\s+\S+\s+\S+\s+"
                     r"(\S+)\s+(\S+)", line)
        if m:
            _kind, cidr, method = m.group(1).lower(), m.group(2), \
                m.group(3).lower()
            if method == "trust":
                add(Severity.CRITICAL, "database-trust-authentication",
                    "PostgreSQL pg_hba trust authentication",
                    "pg_hba 'trust' lets anyone who can reach the port "
                    "connect as any user with no password.",
                    eng="postgresql")
            elif cidr in ("0.0.0.0/0", "::0/0", "0.0.0.0/00") or \
                    _kind == "hostnossl":
                add(Severity.MEDIUM, "database-wide-host-access",
                    "PostgreSQL pg_hba allows wide/non-TLS host access",
                    "The pg_hba rule accepts connections from any "
                    "address and/or without TLS.",
                    eng="postgresql")

        # --- authentication disabled (explicit) ---
        auth_off = None
        if re.search(r"(?i)skip[-_]grant[-_]tables", line):
            auth_off = ("mysql", "skip-grant-tables disables MySQL "
                        "authentication entirely")
        elif re.search(r"(?i)(?:security\.)?authorization\s*[:=]\s*"
                       + _OFF + r"\b", line):
            auth_off = ("mongodb", "MongoDB authorization is disabled")
        elif re.search(r"(?i)authenticator\s*[:=]\s*"
                       r"AllowAllAuthenticator", line):
            auth_off = ("cassandra", "Cassandra AllowAllAuthenticator "
                        "accepts any/no credentials")
        elif re.search(r"(?i)authorizer\s*[:=]\s*AllowAllAuthorizer", line):
            auth_off = ("cassandra", "Cassandra AllowAllAuthorizer "
                        "grants all permissions")
        elif re.search(r"(?i)xpack\.security\.enabled\s*[:=]\s*"
                       + _OFF + r"\b", line):
            auth_off = ("elasticsearch", "Elasticsearch security "
                        "(xpack.security) is disabled")
        elif re.search(r"(?i)--noauth\b|authentication\s*[:=]\s*"
                       + _OFF + r"\b|auth\s*[:=]\s*" + _OFF + r"\b.*"
                       r"(?:mongo|redis|elastic|cassandra)", line):
            auth_off = (engine, "Authentication is disabled in the "
                        "provided config")
        elif re.search(r"(?i)^\s*user\s+\S+\s+.*\bnopass\b", line):
            auth_off = ("redis", "Redis ACL user has 'nopass' (no "
                        "password required)")
        elif re.search(r"(?i)anonymous\s*(?:access)?\s*[:=]\s*"
                       + _ON + r"\b", line) and engine in (
                           "elasticsearch", "mongodb", ""):
            auth_off = (engine or "elasticsearch",
                        "Anonymous access is enabled")
        if re.search(r"(?i)xpack\.security\.authc\.anonymous\."
                     r"(?:username|roles)\s*[:=]", line):
            add(Severity.MEDIUM, "database-anonymous-access",
                "Elasticsearch anonymous access configured",
                "Anonymous authentication is configured, so "
                "unauthenticated requests receive the anonymous "
                "user's roles.", eng="elasticsearch")
        if auth_off:
            add(Severity.CRITICAL, "database-auth-disabled",
                "Database authentication disabled",
                f"The provided config shows: {auth_off[1]}. Anyone who "
                "can reach the port has full unauthenticated access.",
                eng=auth_off[0])

        # --- Redis protected mode ---
        if re.search(r"(?i)protected[-_]mode\s*(?:[:=]|\s)\s*"
                     r"(?:no|off|false|disabled)\b", line):
            add(Severity.HIGH, "database-redis-protected-mode-off",
                "Redis protected-mode disabled",
                "With protected-mode off and no bind/password, Redis "
                "accepts unauthenticated connections from any client "
                "that can reach it.",
                eng="redis")

        # --- TLS disabled ---
        tls_off = bool(
            re.search(r"(?i)require_secure_transport\s*[:=]\s*" + _OFF +
                      r"\b", line)
            or re.search(r"(?i)(?:^|[.\s])ssl\s*[:=]\s*" + _OFF + r"\b", line)
            or re.search(r"(?i)ssl[-_]?mode\s*[:=]\s*"
                         r"(?:disable|disabled|prefer)\b", line)
            or re.search(r"(?i)sslmode\s*=\s*disable\b", line)
            or re.search(r"(?i)(?:net\.)?tls\.mode\s*[:=]\s*disabled\b",
                         line)
            or re.search(r"(?i)xpack\.security\.(?:http|transport)\.ssl"
                         r"\.enabled\s*[:=]\s*" + _OFF + r"\b", line)
            or re.search(r"(?i)(?:client|server)_encryption_options"
                         r"\.enabled\s*[:=]\s*" + _OFF + r"\b", line)
            or (section == "cassandra-encryption" and re.search(
                r"(?i)^\s+enabled\s*[:=]\s*" + _OFF + r"\b", line))
            or re.search(r"(?i)requireSSL\s*[:=]\s*false|useSSL\s*[:=]\s*"
                         r"false|encrypt\s*[:=]\s*false", line)
            or re.search(r"(?i)(?:^|[.\s])tls\s*[:=]\s*" + _OFF + r"\b",
                         line))
        if tls_off:
            add(Severity.MEDIUM, "database-tls-disabled",
                "Database TLS/SSL disabled",
                "The provided config disables TLS for database "
                "connections, so credentials and data cross the "
                "network in plaintext.")

        # --- passwords: empty / default / plaintext / connection URL ---
        conn = _CONN_URL_RE.search(line)
        if conn:
            add(Severity.MEDIUM, "database-credential-in-config",
                "Database connection URL with embedded password",
                "A connection string in the provided data embeds a "
                "password (redacted in evidence); anyone with the "
                "config has the credential.")
        pw_value: Optional[str] = None
        pw_key = ""
        m = re.search(
            r"(?i)([\w-]*(?:password|passwd|pwd|requirepass))\s*[:=]\s*"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']*)", line)
        if m:
            pw_key, pw_value = m.group(1), m.group(2).strip("\"'")
        else:
            m = re.search(r"(?i)\brequirepass\s+(\S+)", line)
            if m:
                pw_key, pw_value = "requirepass", m.group(1).strip("\"'")
            else:
                m = re.search(
                    r"(?i)(?:identified\s+by|password)\s*\(?\s*"
                    r"('[^']*'|\"[^\"]*\")", line)
                if m:
                    pw_key = "password"
                    pw_value = m.group(1).strip("\"'")
        if pw_value is not None and not conn:
            value = pw_value.strip()
            if value == "" or value.lower() in ("(empty)", "empty"):
                add(Severity.HIGH, "database-empty-password",
                    "Empty database password in config",
                    "The provided config sets an empty database "
                    "password (redacted in evidence).")
            elif value.lower() in _DEFAULT_PASSWORDS:
                add(Severity.HIGH, "database-default-password",
                    "Default/well-known database password in config",
                    "The provided config contains a default/well-known "
                    "database password (redacted in evidence).")
            elif value.lower() not in _PASSWORD_PLACEHOLDERS and \
                    not value.startswith(("${", "{{", "<", "%(")) and \
                    len(value) >= 4 and \
                    "requirepass" not in pw_key.lower():
                # requirepass necessarily lives in redis.conf; a strong
                # value there is the expected control, not a finding.
                add(Severity.LOW, "database-credential-in-config",
                    "Plaintext database password in config",
                    "The provided config contains a plaintext database "
                    "password (redacted in evidence); prefer a secret "
                    "store / environment injection.")

        # --- excessive privileges ---
        priv = None
        if re.search(r"(?i)grant\s+all(?:\s+privileges)?\s+on\s+\*\.\*",
                     line):
            priv = "GRANT ALL on *.* (every database/table)"
        elif re.search(r"(?i)with\s+grant\s+option", line):
            priv = "WITH GRANT OPTION (can re-grant privileges)"
        elif re.search(r"(?i)grant\s+(?:super|file|process|shutdown|"
                       r"reload)\b[^.\n]*\bon\s+\*\.\*", line):
            priv = "dangerous global privilege (SUPER/FILE/etc.) on *.*"
        elif re.search(r"(?i)(?:create|alter)\s+(?:role|user)\b[^.\n]*"
                       r"(?<!no)superuser\b", line) and \
                not re.search(r"(?i)nosuperuser", line):
            priv = "SUPERUSER role"
        elif re.search(r"(?i)is_superuser\s*[:=]\s*(?:on|true|yes|1)\b|"
                       r"superuser\s*[:=]\s*(?:true|yes|on)\b", line):
            priv = "superuser flag set"
        elif re.search(r"(?i)roles?\b[^.\n]*(?:\broot\b|"
                       r"dbAdminAnyDatabase|userAdminAnyDatabase|"
                       r"clusterAdmin)", line):
            priv = "MongoDB root/any-database admin role"
        elif re.search(r"(?i)(?:^|\s)(?:\+@all|allcommands)\b", line) and \
                re.search(r"(?i)user|acl|redis", line):
            priv = "Redis ACL all-commands (+@all)"
        elif re.search(r"(?i)roles?\b[^.\n]*\bsuperuser\b", line):
            priv = "Elasticsearch superuser role"
        if priv:
            add(Severity.HIGH, "database-excessive-privileges",
                "Excessive database privileges",
                f"The provided data grants excessive privileges: "
                f"{priv}. Compromise of this account is effectively "
                "full database compromise.", feature=priv)
        if re.search(r"(?i)grant\b[^\n]*to\s+'[^']+'@'%'", line):
            add(Severity.MEDIUM, "database-wildcard-host-grant",
                "Database grant for wildcard host ('%')",
                "The grant applies to connections from any host, so "
                "the account is usable from anywhere the port is "
                "reachable.", eng=engine or "mysql")

        # --- dangerous features ---
        danger = None
        if re.search(r"(?i)xp_cmdshell\s*(?:[:=]|is)?\s*"
                     r"(?:enabled|on|true|yes|1)\b", line) or \
                re.search(r"(?i)sp_configure\s+'xp_cmdshell'\s*,\s*1", line):
            danger = ("mssql", "xp_cmdshell enabled (OS command "
                      "execution from SQL)")
        elif re.search(r"(?i)secure_file_priv\s*[:=]\s*"
                       r"(?:\"\"|''|/)?\s*(?:#.*)?$", line.strip()):
            danger = ("mysql", "secure_file_priv empty/'/' (unrestricted "
                      "LOAD_FILE / INTO OUTFILE file access)")
        elif re.search(r"(?i)(?:allow_)?local_infile\s*[:=]\s*"
                       + _ON + r"\b", line):
            danger = ("mysql", "local_infile enabled (client-side file "
                      "read via LOAD DATA LOCAL)")
        elif re.search(r"(?i)javascriptEnabled\s*[:=]\s*true\b", line):
            danger = ("mongodb", "MongoDB server-side JavaScript "
                      "enabled ($where / mapReduce JS execution)")
        elif re.search(r"(?i)enable-debug-command\s+(?:yes|local)\b", line):
            danger = ("redis", "Redis debug commands enabled")
        elif re.search(r"(?i)script\.(?:inline|dynamic)\s*[:=]\s*"
                       + _ON + r"\b", line):
            danger = ("elasticsearch", "Elasticsearch inline/dynamic "
                      "scripting enabled")
        elif re.search(r"(?i)\bload_file\s*\(|\binto\s+(?:outfile|"
                       r"dumpfile)\b", line):
            danger = (engine or "mysql", "LOAD_FILE / INTO OUTFILE "
                      "file-access statement in provided data")
        if danger:
            add(Severity.HIGH, "database-dangerous-feature",
                "Dangerous database feature enabled",
                f"The provided data shows: {danger[1]}.",
                eng=danger[0], feature=danger[1])

        # --- sensitive query logging ---
        if re.search(r"(?i)general_log\s*[:=]\s*" + _ON + r"\b", line) or \
                re.search(r"(?i)log_statement\s*[:=]\s*['\"]?all\b", line):
            add(Severity.LOW, "database-sensitive-query-logging",
                "Full query logging enabled",
                "Every statement is logged, which captures passwords, "
                "tokens and PII embedded in queries.")

    # --- absence findings (recognisable export only, POSSIBLE) ---
    def absence(kind, title, desc, eng, marker_line=None):
        src, no, text = marker_line or (lines[0] if lines
                                        else ("provided", 0, ""))
        findings.append(_finding(
            Severity.MEDIUM, area, kind, title, desc, evidence=text,
            confidence="POSSIBLE", source=src, line_no=no, engine=eng))

    def first_line(pattern):
        for entry in lines:
            if re.search(pattern, entry[2], re.I):
                return entry
        return None

    if re.search(r"redis|protected[-_]mode|appendonly|maxmemory", low_doc):
        has_pass = bool(re.search(r"(?i)requirepass\s*[:=]?\s*\S+", doc)) \
            or bool(re.search(r"(?i)^\s*user\s+\S+\s+.*[><]\S+", doc, re.M))
        explicit_nopass = bool(re.search(r"(?i)\bnopass\b", doc))
        if not has_pass and not explicit_nopass:
            absence("database-redis-no-requirepass",
                    "No Redis requirepass in provided config",
                    "The provided Redis config contains no requirepass "
                    "(or ACL password); a partial export may explain "
                    "the absence.", "redis",
                    first_line(r"redis|protected[-_]mode|appendonly"))
    if re.search(r"mongod|mongodb|bindip", low_doc):
        if not re.search(r"(?i)authorization\s*[:=]\s*"
                         r"(?:enabled|true|on|disabled|false|off)\b", doc):
            absence("database-auth-not-configured",
                    "No MongoDB authorization setting in provided config",
                    "The provided MongoDB config contains no "
                    "security.authorization setting; a partial export "
                    "may explain the absence.", "mongodb",
                    first_line(r"mongod|mongodb|bindip"))
    if re.search(r"elasticsearch|xpack|cluster\.name", low_doc):
        if not re.search(r"(?i)xpack\.security\.enabled\s*[:=]\s*"
                         r"(?:true|false|on|off|enabled|disabled)\b", doc):
            absence("database-auth-not-configured",
                    "No Elasticsearch security setting in provided config",
                    "The provided Elasticsearch config contains no "
                    "xpack.security.enabled setting; a partial export "
                    "may explain the absence.", "elasticsearch",
                    first_line(r"elasticsearch|xpack|cluster\.name"))
    if re.search(r"cassandra", low_doc) and \
            not re.search(r"(?i)authenticator\s*[:=]", doc):
        absence("database-auth-not-configured",
                "No Cassandra authenticator in provided config",
                "The provided Cassandra config contains no "
                "authenticator setting; a partial export may explain "
                "the absence.", "cassandra", first_line(r"cassandra"))
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Exposed DB indicators in provided scan/banner data
# --------------------------------------------------------------------------

_DB_PORTS = {
    3306: ("mysql", Severity.MEDIUM),
    5432: ("postgresql", Severity.MEDIUM),
    27017: ("mongodb", Severity.HIGH),
    6379: ("redis", Severity.HIGH),
    9200: ("elasticsearch", Severity.HIGH),
    9300: ("elasticsearch", Severity.MEDIUM),
    9042: ("cassandra", Severity.HIGH),
    1433: ("mssql", Severity.MEDIUM),
    1521: ("oracle", Severity.MEDIUM),
    5984: ("couchdb", Severity.HIGH),
    11211: ("memcached", Severity.HIGH),
    7474: ("neo4j", Severity.MEDIUM),
    8086: ("influxdb", Severity.MEDIUM),
}
_SERVICE_ENGINE = (
    ("mysql", r"mysql|mariadb"), ("postgresql", r"postgres"),
    ("mongodb", r"mongo"), ("redis", r"redis"),
    ("elasticsearch", r"elastic"), ("cassandra", r"cassandra"),
    ("mssql", r"ms-sql|mssql|sql\s*server"), ("oracle", r"oracle"),
    ("couchdb", r"couchdb"), ("memcached", r"memcached"),
)


def analyze_database_exposure(data: Any, *, source: str = "provided"
                              ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _exposure_lines(lines)


def _exposure_lines(lines: List[Line]) -> List[Finding]:
    area = "exposure"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines)
    # Flattened JSON scan data: port/state/host on separate lines.
    flat_open = bool(re.search(r"(?i)\.state\s*=\s*open\b", doc))
    flat_host = ""
    m = re.search(r"(?i)\.(?:host|ip|name)\s*=\s*(\S+)", doc)
    if m:
        flat_host = m.group(1)

    for src, no, line in lines:
        low = line.lower()

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if re.search(r"(?i)phpmyadmin|phpPgAdmin|adminer|mongo[- ]?express|"
                     r"redisinsight|pgadmin|\bkibana\b|rockmongo", line) and \
                re.search(r"(?i)https?://|\b200\b|open|exposed|public|"
                          r"accessible", line) and \
                not re.search(r"(?i)disabled|not exposed|blocked|denied|"
                              r"localhost only|127\.0\.0\.1", line):
            add(Severity.HIGH, "database-admin-ui-exposed",
                "Database admin UI exposed in provided data",
                "A database administration web UI appears reachable "
                "in the provided data; these are high-value targets "
                "for credential attacks and known CVEs.",
                engine=_engine_of(line))
            continue

        if re.search(r"(?i)\bclosed\b|\bfiltered\b", line):
            continue
        local_only = bool(re.search(
            r"127\.0\.0\.1|localhost|::1", line)) and not re.search(
                r"(?i)public|internet|external", line)

        port = None
        m = re.search(r"\b(\d{2,5})/(?:tcp|udp)\s+open\b", line)
        if m:
            port = int(m.group(1))
        elif not local_only:
            m = re.search(r"(?i)([\w.-]+):(\d{2,5})\b[^.\n]*"
                          r"(?:open|banner|mysql|postgres|mongo|redis|"
                          r"elastic|cassandra|listening)", line)
            if m and int(m.group(2)) in _DB_PORTS:
                port = int(m.group(2))
        flat = re.search(r"(?i)\.port\s*=\s*(\d{2,5})\b", line)
        if port is None and flat and flat_open and \
                int(flat.group(1)) in _DB_PORTS and \
                flat_host not in ("127.0.0.1", "localhost", "::1"):
            port = int(flat.group(1))

        if port is not None and port in _DB_PORTS and not local_only:
            engine, sev = _DB_PORTS[port]
            for name, pattern in _SERVICE_ENGINE:
                if re.search(pattern, low):
                    engine = name
                    break
            public = bool(re.search(
                r"(?i)public|internet|external|0\.0\.0\.0", line))
            add(Severity.HIGH if public else sev,
                "database-exposed-service",
                f"Exposed {engine} service on port {port}",
                "The provided scan/banner data shows this database "
                "port open"
                + (" on a public/internet-facing address." if public
                   else "; reachability beyond the scanned vantage "
                        "point is not established by provided data."),
                engine=engine, port=port)
            vm = re.search(r"(?i)(?:mysql|mariadb|postgres\w*|mongodb|"
                           r"redis|elasticsearch|cassandra)[^\d\n]*"
                           r"(\d+\.\d+(?:\.\d+)?)", line)
            if vm:
                add(Severity.INFO, "database-version-banner",
                    f"{engine} version disclosed in banner",
                    f"Banner discloses {engine} {vm.group(1)}, easing "
                    "version-specific exploit selection.",
                    conf="LIKELY", engine=engine, port=port,
                    version=vm.group(1))
            continue

        # Service named as exposed without a port line.
        if re.search(r"(?i)(?:mysql|postgres\w*|mongodb|redis|"
                     r"elasticsearch|cassandra)\b[^.\n]*"
                     r"(?:publicly\s+accessible|internet[- ]facing|"
                     r"exposed\s+to\s+the\s+internet|open\s+to\s+the\s+"
                     r"internet)", line) and not local_only:
            engine = _engine_of(line)
            add(Severity.HIGH, "database-exposed-service",
                f"Exposed {engine} service",
                "The provided data describes this database as "
                "publicly/internet accessible.",
                engine=engine)
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Query-log analysis
# --------------------------------------------------------------------------

_INJECTION_PATTERNS = (
    (r"(?i)\bunion\s+(?:all\s+)?select\b", "UNION SELECT", "LIKELY"),
    (r"(?i)(?:'|\")\s*or\s*(?:'|\")?\s*\w+\s*(?:'|\")?\s*=\s*"
     r"(?:'|\")?\s*\w+", "tautology (OR x=x)", "LIKELY"),
    (r"(?i)\bor\s+1\s*=\s*1\b", "OR 1=1", "LIKELY"),
    (r"(?i)\b(?:sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(",
     "time-delay function", "LIKELY"),
    (r"(?i)\binformation_schema\b", "information_schema probing",
     "POSSIBLE"),
    (r"(?i)\bdrop\s+table\b", "DROP TABLE", "POSSIBLE"),
    (r"(?i)\bxp_cmdshell\s*\(|\bexec\s+xp_cmdshell\b", "xp_cmdshell",
     "LIKELY"),
    (r"(?i)\bload_file\s*\(|\binto\s+(?:outfile|dumpfile)\b",
     "file read/write", "LIKELY"),
    (r"(?i)\b(?:extractvalue|updatexml)\s*\(", "error-based extraction",
     "LIKELY"),
    (r"\$where\b|\{\s*\"?\$\w+\"?\s*:", "NoSQL operator injection",
     "POSSIBLE"),
    (r";\s*--", "stacked query / comment terminator", "POSSIBLE"),
)
_ERROR_PATTERNS = (
    r"(?i)you have an error in your sql syntax",
    r"(?i)SQLSTATE\[",
    r"(?i)\bORA-\d{4,5}\b",
    r"(?i)duplicate entry\b.*\bfor key\b",
    r"(?i)table\s+'[^']+'\s+doesn'?t exist",
    r"(?i)syntax error at or near",
    r"(?i)column\s+\"[^\"]+\"\s+does not exist",
    r"(?i)unclosed quotation mark",
    r"(?i)conversion failed when converting",
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def analyze_query_log(data: Any, *, source: str = "provided"
                      ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _query_log_lines(lines)


def _query_log_lines(lines: List[Line]) -> List[Finding]:
    area = "query-log"
    findings: List[Finding] = []
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        # Slow queries.
        slow_secs = None
        m = re.search(r"(?i)query_time\s*[:=]\s*([\d.]+)", line)
        if m:
            slow_secs = float(m.group(1))
        else:
            m = re.search(r"(?i)(?:duration|elapsed|execution[_ ]time)"
                          r"(?:_ms)?\s*[:=]\s*([\d.]+)\s*(ms|s|sec)?\b",
                          line)
            if m:
                value = float(m.group(1))
                slow_secs = value / 1000.0 if (m.group(2) or "ms") == "ms" \
                    else value
        if slow_secs is not None and slow_secs >= 2.0:
            add(Severity.HIGH if slow_secs >= 10 else Severity.MEDIUM,
                "database-slow-query",
                "Slow query in provided log",
                f"A query took {slow_secs:g}s in the provided log; "
                "slow queries tie up connections and often indicate "
                "missing indexes or full scans.",
                query_time_seconds=slow_secs)

        # Full-table / collection scans.
        full = None
        m = re.search(r"(?i)rows_examined\s*[:=]\s*(\d+)", line)
        if m and int(m.group(1)) >= 100_000:
            full = f"rows_examined={m.group(1)}"
        elif re.search(r"(?i)\btype\s*=\s*ALL\b", line):
            full = "EXPLAIN type=ALL"
        elif re.search(r"(?i)\bseq\s+scan\s+on\b", line):
            full = "PostgreSQL Seq Scan"
        elif re.search(r"(?i)\bcollscan\b", line):
            full = "MongoDB COLLSCAN"
        elif re.search(r"(?i)full\s+table\s+scan", line):
            full = "full table scan"
        elif re.search(r"(?i)^\s*(?:\d+\s+)?keys\s+\*\s*$", line) or \
                re.search(r"(?i)command\s*[:=]\s*['\"]?keys\s+\*", line):
            full = "Redis KEYS *"
        if full:
            add(Severity.MEDIUM, "database-full-table-scan",
                "Full-table/collection scan in provided log",
                f"The provided log shows a full scan ({full}); at "
                "scale this is a performance and DoS risk.",
                scan_type=full)

        # Injection patterns (indicators in logs, not proof of success).
        for pattern, label, conf in _INJECTION_PATTERNS:
            if re.search(pattern, line):
                add(Severity.HIGH, "database-injection-pattern-in-log",
                    "Injection pattern in query log",
                    f"The provided log contains an injection pattern "
                    f"({label}). This is an indicator from provided "
                    "data; whether it succeeded is not established.",
                    conf=conf, pattern=label)
                break

        # Error leakage.
        if any(re.search(p, line) for p in _ERROR_PATTERNS):
            add(Severity.MEDIUM, "database-error-leakage-in-log",
                "Database error detail in provided log",
                "Detailed SQL errors (schema names, syntax context) "
                "appear in the provided data; if these reach clients "
                "they leak schema and aid injection.")

        # PII / secrets in logs (redacted in evidence).
        pii = None
        if _SSN_RE.search(line):
            pii = "SSN-like number"
        elif _EMAIL_RE.search(line):
            pii = "email address"
        elif re.search(r"(?i)\b(?:password|passwd|pwd)\b[^.\n]*"
                       r"(?:values|=|:)\s*\(?\s*'[^']+'", line) or \
                re.search(r"(?i)insert\s+into\s+\w+\s*\([^)]*password",
                          line):
            pii = "password value in query"
        elif _CARD_RE.search(line) and re.search(
                r"(?i)card|payment|billing|cc_|credit", line):
            pii = "card-like number"
        if pii:
            add(Severity.HIGH, "database-pii-in-log",
                "PII/secret value in query log",
                f"The provided log contains a {pii} (redacted in "
                "evidence); logs become a secondary copy of sensitive "
                "data with usually weaker access control.",
                pii_type=pii)
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Backup exposure
# --------------------------------------------------------------------------

_BACKUP_FILE_RE = re.compile(
    r"(?i)[\w./~%+-]*(?:backup|dump|db)[\w.-]*"
    r"\.(?:sql(?:\.gz|\.zip)?|dump|bak|rdb|aof|zip|tar\.gz|tgz|gz)\b|"
    r"[\w./~%+-]+\.(?:sql\.gz|dump|bak|rdb|aof)\b")
_WEBROOT_RE = re.compile(
    r"(?i)/var/www|public_html|wwwroot|htdocs|/srv/www|/usr/share/nginx/html")


def analyze_database_backup(data: Any, *, source: str = "provided"
                            ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _backup_lines(lines)


def _backup_lines(lines: List[Line]) -> List[Finding]:
    area = "backup"
    findings: List[Finding] = []
    for src, no, line in lines:
        if _is_comment(line):
            continue
        low = line.lower()

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        backup_file = bool(_BACKUP_FILE_RE.search(line))
        mentions_backup = "backup" in low or "dump" in low

        if backup_file and _WEBROOT_RE.search(line):
            add(Severity.HIGH, "database-backup-in-webroot",
                "Database backup under web root",
                "A database backup/dump file sits under a web-served "
                "directory in the provided data, so it may be "
                "downloadable over HTTP.")
        public = bool(
            (backup_file and re.search(
                r"(?i)https?://|publicly\s+accessible|public[- ]read|"
                r"\b200\s+ok\b|world[- ]readable", line))
            or re.search(r"(?i)(?:s3://|gs://|bucket)[^.\n]*"
                         r"(?:backup|dump)[^.\n]*"
                         r"(?:public[- ]read|publicly|public\s+bucket|"
                         r"acl\s*[:=]\s*public)", line)
            or re.search(r"(?i)(?:publicly\s+accessible|public)\s+"
                         r"(?:database\s+)?(?:backup|dump)", line))
        if public:
            add(Severity.HIGH, "database-public-backup",
                "Publicly accessible database backup",
                "The provided data indicates a database backup/dump "
                "is publicly accessible; backups usually contain the "
                "full dataset including credentials and PII.")
        elif backup_file and not _WEBROOT_RE.search(line) and \
                not re.search(r"(?i)dump\s*(?:>|to)\b|mysqldump|pg_dump|"
                              r"mongodump", line):
            add(Severity.LOW, "database-backup-file-present",
                "Database backup file in provided listing",
                "A backup/dump file appears in the provided data; "
                "verify it is not web-accessible and is encrypted.",
                conf="POSSIBLE")

        if re.search(r"(?i)unencrypted\s+(?:database\s+)?(?:backup|dump)|"
                     r"backup[_ -]?encryption\s*[:=]\s*" + _OFF + r"\b|"
                     r"(?:backup|dump)[^.\n]*encryption\s*[:=]\s*"
                     r"(?:none|off|disabled)\b", line):
            add(Severity.HIGH, "database-unencrypted-backup",
                "Unencrypted database backup",
                "Backups are unencrypted in the provided data; anyone "
                "who obtains a backup file has the full dataset.")
        elif re.search(r"(?i)\b(?:mysqldump|pg_dump|mongodump|"
                       r"redis-cli\s+--rdb)\b[^.\n]*>\s*\S+", line) and \
                not re.search(r"(?i)gpg|openssl\s+enc|encrypt", line):
            add(Severity.MEDIUM, "database-unencrypted-backup",
                "Plaintext dump written by backup command",
                "The backup command writes a plaintext dump with no "
                "encryption step in the provided data.",
                conf="POSSIBLE")

        creds = bool(
            re.search(r"(?i)\b(?:mysqldump|pg_dump|mongodump|mysql|psql)"
                      r"\b[^.\n]*(?:\s-p\S+|--password\s*[:=]\s*\S+|"
                      r"\s-p\s+\S+)", line)
            or re.search(r"(?i)PGPASSWORD\s*[:=]\s*\S+", line)
            or (mentions_backup and re.search(
                r"(?i)[\w-]*(?:password|passwd|secret|access[_-]?key)"
                r"\s*[:=]\s*\S+", line))
            or (mentions_backup and _CONN_URL_RE.search(line)))
        if creds:
            add(Severity.HIGH, "database-backup-credentials",
                "Backup credentials in provided data",
                "Backup/database credentials appear in the provided "
                "job config or command line (redacted in evidence); "
                "command lines are visible to other local users and "
                "in job logs.")
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class DatabaseResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="database",
            description="Database analysis of provided SQL/NoSQL "
                        "config, scan/banner data, query logs and "
                        "backup data (observed tier, offline, no DB "
                        "connection)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}

_AREA_MARKERS = {
    "config": r"bind|mysqld|postgres|mongod|redis|elastic|cassandra|"
              r"requirepass|pg_hba|xp_cmdshell",
    "exposure": r"/tcp\s+open|phpmyadmin|adminer|banner",
    "query-log": r"query_time|seq scan|collscan|union select|sqlstate",
    "backup": r"backup|mysqldump|pg_dump|mongodump|\.sql\b",
}


def _finalize(findings: List[Finding], lines: List[Line],
              sources: List[str], errors: List[str]) -> DatabaseResult:
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("area")),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    doc = "\n".join(t for _, _, t in lines).lower()
    summary = {
        "lines": len(lines),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "by_area": dict(Counter(str(f.metadata.get("area"))
                                for f in unique)),
        "by_engine": dict(Counter(str(f.metadata.get("engine"))
                                  for f in unique
                                  if f.metadata.get("engine"))),
        "areas_present": [a for a, pat in _AREA_MARKERS.items()
                          if re.search(pat, doc)],
        "sources": list(sources),
        "tier": TIER,
    }
    return DatabaseResult(findings=unique, summary=summary,
                          errors=errors, sources=sources)


def _analyze_lines(lines: List[Line], sources: List[str],
                   errors: List[str]) -> DatabaseResult:
    findings = (_config_lines(lines) + _exposure_lines(lines) +
                _query_log_lines(lines) + _backup_lines(lines))
    return _finalize(findings, lines, sources, errors)


def analyze_database(data: Any) -> DatabaseResult:
    """Analyse a provided bundle.

    Accepted shapes: raw config/log/scan text, a JSON string, or a
    dict/list (nested keys flattened to ``path.key = value`` lines;
    multiline string values treated as export text).  Section keys
    such as ``config``, ``scan``, ``query_log`` and ``backup`` are
    recognised but not required -- detectors key off content.
    """
    lines, errors = _to_lines(data, "provided")
    return _analyze_lines(lines, ["provided"], errors)


def analyze_database_paths(paths: Sequence[str]) -> DatabaseResult:
    """Analyse provided files/directories of database data.

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each.  Unreadable
    paths are recorded in ``errors`` rather than raising.  ``.json``
    files are parsed and flattened; everything else is read as text.
    """
    files: List[str] = []
    errors: List[str] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    files.append(os.path.join(root, name))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")
    lines: List[Line] = []
    sources: List[str] = []
    for path in files[:MAX_FILES]:
        name = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        sources.append(name)
        file_lines, _ = _to_lines(text, name)
        lines.extend(file_lines)
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES]
            break
    result = _analyze_lines(lines, sources, errors)
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class DatabaseScanner:
    """Scanner wrapper (same shape as the physical/container lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "database"

    @property
    def description(self) -> str:
        return ("Database analysis of provided SQL/NoSQL config, "
                "scan/banner data, query logs and backup data "
                "(observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "database_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="database",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_database_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
