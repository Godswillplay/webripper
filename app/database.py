"""Database depth lane over operator-provided data only.

Everything here analyses data the operator already has -- SQL/NoSQL
config exports (MySQL/PostgreSQL/MongoDB/Redis/Elasticsearch/
Cassandra, plus MSSQL feature flags), provided scan/banner data,
query/slow/error logs, backup listings/job configs, SHOW GRANTS /
role dumps, and provided query/application code.  Nothing is
probed: no database is connected to, no query is run, no credential
is tried, and no network is contacted.  Findings are tiered
``observed`` -- observations from provided data, never dressed up as
VERIFIED from provided data alone.  Transitive privilege-graph paths
(app.database_graph) are tier ``simulated`` with a grant citation
per hop.  Evidence snippets are redacted
(passwords incl. ``requirepass``/ACL/``-p`` dump forms, connection
URLs, PII in logs) and length-bounded; inputs are bounded in files,
bytes, lines and findings.

Config files are parsed structurally where feasible (my.cnf
sections/includes, postgresql.conf settings/includes, pg_hba rules,
mongod.conf YAML subset, redis.conf directives/ACL users) so that
effective-value semantics apply: last value wins for settings,
first match wins for pg_hba, client sections are not server
posture, and an unresolved ``include`` suppresses absence claims
(the missing setting may live in the included file; includes are
reported, never followed).  Parser output redacts secret values.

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

from . import regex_prefilter as _rp
from .database_graph import CHECK_DEFS, CHECK_IDS, analyze_database_graph
from .database_graph import analyze_graph_lines as _analyze_graph_lines
from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

# Per-line detector patterns go through the mandatory-literal
# prefilter (app.regex_prefilter): absent keyword => regex skipped.
_re_search = _rp.search
_re_match = _rp.match
_re_sub = _rp.sub

MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 200
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "database"

AREAS = ("config", "exposure", "query-log", "backup", "privileges",
         "code")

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
    "privileges": "Apply least privilege: scope grants to the "
                  "databases/tables needed, drop GRANT/ADMIN OPTION "
                  "and superuser-equivalent roles from application "
                  "accounts, and pin accounts to specific hosts.",
    "code": "Never pass request objects into queries: cast/allowlist "
            "each field (String()/Number()/schema validation), use "
            "parameterised queries, and avoid $where/server-side JS "
            "and string-built query DSLs.",
}


# --------------------------------------------------------------------------
# Redaction (forensics redactor + database-lane secrets/PII)
# --------------------------------------------------------------------------

_PASSWORD_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|secret|"
    r"token|api[_-]?key|requirepass|masterauth|encryption[_-]?key)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_REQUIREPASS_RE = re.compile(r"(?i)\b(requirepass)(\s+)(\S+)")
_IDENTIFIED_BY_RE = re.compile(
    r"(?i)\b(identified\s+by|password)\s*\(?\s*('[^']*'|\"[^\"]*\")")
_ACL_PASSWORD_RE = re.compile(r"(?<=\s)[><][^\s]+(?=\s|$)")
_DUMP_P_RE = re.compile(r"(?<=\s)-p[^\s]+")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CONN_URL_RE = re.compile(
    r"(?i)\b((?:jdbc:)?(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|"
    r"rediss|amqp|cassandra|elasticsearch|sqlserver)://[^:/@\s]+)"
    r":([^@/\s]+)@")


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
    if _re_search(r"(?i)\buser\b.*(?:\+@|~|nopass|allcommands)", text):
        text = _ACL_PASSWORD_RE.sub("[redacted]", text)
    if _re_search(r"(?i)dump|backup", text):
        text = _DUMP_P_RE.sub("-p[redacted]", text)
    if _re_search(r"(?i)password|passwd|pwd", text):
        text = _re_sub(r"'[^']*'|\"[^\"]*\"", "'[redacted]'", text)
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
             line_no: int = 0, tier: str = TIER, **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": tier, "mode_lane": CATEGORY,
                                "kind": kind, "area": area,
                                "source": source, "line": line_no}
    metadata.update(meta)
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata, tier=tier,
                   remediation=_REMEDIATION.get(area, ""))


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("kind"), f.file_path, f.evidence,
               f.metadata.get("pattern"), f.metadata.get("feature"),
               f.metadata.get("attribute"), f.metadata.get("engine"))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


def _value_after(line: str) -> str:
    m = _re_search(r"[:=]\s*(.*)$", line)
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
        if _re_search(pattern, low):
            return engine
    return default


# --------------------------------------------------------------------------
# Structured parsers (bounded, secret-redacting, never follow includes)
# --------------------------------------------------------------------------

import ipaddress as _ipaddress
import shlex as _shlex
from urllib.parse import parse_qsl as _parse_qsl
from urllib.parse import unquote as _unquote
from urllib.parse import urlparse as _urlparse

_MAX_OCCURRENCES = 10_000
_SECRET_KEY_RE = re.compile(
    r"(?i)password|passwd|pwd|passphrase|secret|token|requirepass|"
    r"masterauth|encryption[_-]?key|api[_-]?key|private[_-]?key")


def _parser_lines(text: Any) -> List[str]:
    return str(text or "")[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]


def _parser_value(key: str, value: Any) -> Any:
    if isinstance(value, str) and value and _SECRET_KEY_RE.search(key):
        return "[redacted]"
    return value


def _unquote_value(value: str) -> str:
    value = value.strip().rstrip(";").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    # Unquoted: trailing inline comment is not part of the value.
    value = re.split(r"\s+(?:#|;)", value, maxsplit=1)[0]
    return value.strip().strip("\"'")


def parse_mysql_config(text: Any) -> Dict[str, Any]:
    """Parse my.cnf: sections, !include/!includedir, last value wins.

    Bare keys are boolean-on (``skip-grant-tables``).  MySQL treats
    ``-`` and ``_`` in option names as equivalent, so keys are
    normalised to ``-`` form.  Secret values are redacted.
    """
    sections: Dict[str, Dict[str, Any]] = {}
    occurrences: List[Dict[str, Any]] = []
    includes: List[Dict[str, str]] = []
    section = ""
    for no, raw in enumerate(_parser_lines(text), start=1):
        line = raw.strip()
        if not line or line[:1] in ("#", ";"):
            continue
        m = _re_match(r"!(include|includedir)\s+(.+)$", line)
        if m:
            includes.append({"directive": "!" + m.group(1),
                             "path": _unquote_value(m.group(2))})
            continue
        m = _re_match(r"\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip().lower()
            sections.setdefault(section, {})
            continue
        m = _re_match(r"([\w.-]+)\s*(?:=\s*(.*)|\s+(.+))?$", line)
        if not m:
            continue
        key = m.group(1).lower().replace("_", "-")
        raw_value = m.group(2) if m.group(2) is not None else m.group(3)
        value = "true" if raw_value is None else _unquote_value(raw_value)
        value = _parser_value(key, value)
        sections.setdefault(section, {})[key] = value
        if len(occurrences) < _MAX_OCCURRENCES:
            occurrences.append({"section": section, "key": key,
                                "value": value, "line": no})
    return {"format": "mysql", "sections": sections,
            "occurrences": occurrences, "includes": includes}


def parse_postgresql_config(text: Any) -> Dict[str, Any]:
    """Parse postgresql.conf: ``key = value`` / ``key value``, includes.

    Later settings override earlier ones.  ``include`` /
    ``include_if_exists`` / ``include_dir`` are reported, not followed.
    """
    settings: Dict[str, Any] = {}
    occurrences: List[Dict[str, Any]] = []
    includes: List[Dict[str, str]] = []
    for no, raw in enumerate(_parser_lines(text), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _re_match(r"([\w.]+)\s*(?:=\s*|\s+)(.+)$", line)
        if not m:
            continue
        key = m.group(1).lower()
        value = _parser_value(key, _unquote_value(m.group(2)))
        settings[key] = value
        if key in ("include", "include_if_exists", "include_dir"):
            includes.append({"directive": key, "path": str(value)})
        if len(occurrences) < _MAX_OCCURRENCES:
            occurrences.append({"key": key, "value": value, "line": no})
    return {"format": "postgresql", "settings": settings,
            "occurrences": occurrences, "includes": includes}


def _pg_name_covers(earlier: str, later: str, *, database: bool) -> bool:
    if earlier == later:
        return True
    if database and (earlier == "replication" or later == "replication"):
        return False  # 'all' does not cover replication connections
    if earlier == "all":
        return True
    earlier_set = {p.strip() for p in earlier.split(",")}
    later_set = {p.strip() for p in later.split(",")}
    return bool(later_set) and later_set <= earlier_set


def _pg_addr_covers(earlier: Optional[str], later: Optional[str]) -> bool:
    if earlier is None or later is None:
        return earlier is None and later is None
    if earlier == later or earlier == "all":
        return True
    if earlier in ("samehost", "samenet") or later in ("samehost",
                                                       "samenet", "all"):
        return False
    try:
        e_net = _ipaddress.ip_network(earlier, strict=False)
        l_net = _ipaddress.ip_network(later, strict=False)
    except ValueError:
        return False
    return e_net.version == l_net.version and l_net.subnet_of(e_net)


def _pg_type_covers(earlier: str, later: str) -> bool:
    return earlier == later or (earlier == "host" and
                                later in ("hostssl", "hostnossl"))


def parse_pg_hba(text: Any) -> Dict[str, Any]:
    """Parse pg_hba.conf rules with first-match-wins shadowing.

    Each rule records ``shadowed_by``: the 1-based index of an
    earlier rule that already matches every connection this rule
    would match (type/database/user/address superset), making this
    rule unreachable -- or ``None``.
    """
    rules: List[Dict[str, Any]] = []
    for no, raw in enumerate(_parser_lines(text), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parts = _shlex.split(line)
        except ValueError:
            parts = line.split()
        if not parts or parts[0].lower() not in (
                "local", "host", "hostssl", "hostnossl"):
            continue
        rtype = parts[0].lower()
        if rtype == "local":
            if len(parts) < 4:
                continue
            database, user, address, method = parts[1], parts[2], None, \
                parts[3].lower()
            option_parts = parts[4:]
        else:
            if len(parts) < 5:
                continue
            database, user, address, method = parts[1], parts[2], \
                parts[3], parts[4].lower()
            option_parts = parts[5:]
        options = {}
        for opt in option_parts[:32]:
            if "=" in opt:
                k, v = opt.split("=", 1)
                options[k.lower()] = v
        rules.append({"type": rtype, "database": database, "user": user,
                      "address": address, "method": method,
                      "options": options, "line": no,
                      "shadowed_by": None})
        if len(rules) >= 2000:  # shadowing check is O(n^2); stay bounded
            break
    for idx, rule in enumerate(rules):
        for prev_idx in range(idx):
            prev = rules[prev_idx]
            if (_pg_type_covers(prev["type"], rule["type"])
                    and _pg_name_covers(prev["database"], rule["database"],
                                        database=True)
                    and _pg_name_covers(prev["user"], rule["user"],
                                        database=False)
                    and _pg_addr_covers(prev["address"], rule["address"])):
                rule["shadowed_by"] = prev_idx + 1
                break
    return {"format": "pg_hba", "rules": rules, "includes": []}


def _yaml_scalar(value: str) -> Any:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    low = value.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", "none", ""):
        return None
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        return [_yaml_scalar(p) for p in inner.split(",") if p.strip()] \
            if inner else []
    if value.startswith("{") and value.endswith("}"):
        out: Dict[str, Any] = {}
        for part in value[1:-1].split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                out[k.strip().strip("\"'")] = _yaml_scalar(v)
        return out
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def parse_mongod_config(text: Any) -> Dict[str, Any]:
    """Parse mongod.conf (YAML subset: nested maps, lists, scalars).

    Duplicate keys: last wins, as in YAML loaders.  Secret values
    are redacted.  Bounded in lines/depth; malformed lines are
    skipped rather than raising.
    """
    entries: List[Tuple[int, str, int]] = []
    for no, raw in enumerate(_parser_lines(text), start=1):
        if "\t" in raw[:len(raw) - len(raw.lstrip())]:
            raw = raw.expandtabs(2)
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        entries.append((indent, stripped, no))
        if len(entries) >= _MAX_OCCURRENCES:
            break

    occurrences: List[Dict[str, Any]] = []

    def parse_block(start: int, indent: int, path: str,
                    depth: int) -> Tuple[Any, int]:
        if depth > 32 or start >= len(entries):
            return {}, start
        is_list = entries[start][1].startswith("- ")
        container: Any = [] if is_list else {}
        idx = start
        while idx < len(entries):
            ind, content, no = entries[idx]
            if ind < indent:
                break
            if ind > indent:  # stray deeper line; skip defensively
                idx += 1
                continue
            if is_list:
                if not content.startswith("- "):
                    break
                item = content[2:].strip()
                if ":" in item and not item.startswith(("\"", "'")):
                    # list of maps: rewrite as a map entry one level in
                    entries[idx] = (indent + 2, item, no)
                    value, idx = parse_block(idx, indent + 2, path,
                                             depth + 1)
                    container.append(value)
                else:
                    container.append(_yaml_scalar(item))
                    idx += 1
                continue
            m = _re_match(r"([\w.-]+)\s*:\s*(.*)$", content)
            if not m:
                idx += 1
                continue
            key, rest = m.group(1), m.group(2).strip()
            # Strip trailing comment on unquoted scalars.
            if rest and rest[0] not in "\"'[{":
                rest = re.split(r"\s+#", rest, maxsplit=1)[0].strip()
            child_path = f"{path}.{key}" if path else key
            if rest == "" and idx + 1 < len(entries) \
                    and entries[idx + 1][0] > indent:
                value, idx = parse_block(idx + 1, entries[idx + 1][0],
                                         child_path, depth + 1)
                container[key] = value
            elif rest == "":
                container[key] = None
                idx += 1
            else:
                value = _parser_value(key, _yaml_scalar(rest))
                container[key] = value
                if len(occurrences) < _MAX_OCCURRENCES:
                    occurrences.append({"key": child_path, "value": value,
                                        "line": no})
                idx += 1
        return container, idx

    settings, _ = parse_block(0, entries[0][0] if entries else 0, "", 0) \
        if entries else ({}, 0)
    if not isinstance(settings, dict):
        settings = {"_root": settings}
    return {"format": "mongodb", "settings": settings,
            "occurrences": occurrences, "includes": []}


def parse_redis_config(text: Any) -> Dict[str, Any]:
    """Parse redis.conf: directives (last wins), ACL users, includes.

    ``user`` lines accumulate; ``requirepass``/``masterauth`` and ACL
    ``>password``/``<hash`` tokens are redacted in the output.
    """
    directives: Dict[str, Any] = {}
    occurrences: List[Dict[str, Any]] = []
    includes: List[Dict[str, str]] = []
    users: List[Dict[str, Any]] = []
    for no, raw in enumerate(_parser_lines(text), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parts = _shlex.split(line)
        except ValueError:
            parts = line.split()
        if not parts:
            continue
        directive = parts[0].lower()
        args = parts[1:64]
        if directive == "include" and args:
            includes.append({"directive": "include", "path": args[0]})
            continue
        if directive == "user" and args:
            flags = ["[redacted]" if f[:1] in (">", "<") else f
                     for f in args[1:]]
            users.append({"name": args[0], "flags": flags, "line": no})
            continue
        value = " ".join(args)
        value = _parser_value(directive, value)
        directives[directive] = value
        if len(occurrences) < _MAX_OCCURRENCES:
            occurrences.append({"key": directive, "value": value,
                                "line": no})
    return {"format": "redis", "directives": directives, "users": users,
            "occurrences": occurrences, "includes": includes}


def parse_database_config(text: Any, format: Optional[str] = None
                          ) -> Dict[str, Any]:
    """Sniff and parse a provided database config (never raises)."""
    raw = str(text or "")[:MAX_FILE_BYTES]
    fmt = (format or "").lower()
    try:
        if fmt in ("mysql", "my.cnf", "mariadb"):
            return parse_mysql_config(raw)
        if fmt in ("postgresql", "postgres", "postgresql.conf"):
            return parse_postgresql_config(raw)
        if fmt in ("pg_hba", "pg_hba.conf"):
            return parse_pg_hba(raw)
        if fmt in ("mongodb", "mongod", "mongod.conf"):
            return parse_mongod_config(raw)
        if fmt in ("redis", "redis.conf"):
            return parse_redis_config(raw)
        if _re_search(r"(?im)^\s*(?:local|host|hostssl|hostnossl)\s+\S+"
                     r"\s+\S+\s+\S+", raw):
            return parse_pg_hba(raw)
        if _re_search(r"(?im)^\s*\[(?:mysqld|client|server|mariadb)\]|"
                     r"!(?:include|includedir)\b|bind[-_]address|"
                     r"skip[-_]grant|secure_file_priv", raw):
            return parse_mysql_config(raw)
        if _re_search(r"(?im)protected[-_]mode|requirepass|"
                     r"rename-command|^\s*bind\s+[\d*]", raw):
            return parse_redis_config(raw)
        if _re_search(r"(?im)bindip|mongod|mongodb|"
                     r"^\s*security\s*:\s*$", raw):
            return parse_mongod_config(raw)
        if _re_search(r"(?im)listen_addresses|log_statement|"
                     r"include_dir|password_encryption", raw):
            return parse_postgresql_config(raw)
    except Exception:  # parser must never raise on provided data
        pass
    settings: Dict[str, Any] = {}
    for line in _parser_lines(raw)[:_MAX_OCCURRENCES]:
        m = _re_match(r"\s*([\w.-]+)\s*[:=]\s*(.+)$", line)
        if m:
            settings[m.group(1).lower()] = _parser_value(
                m.group(1), _unquote_value(m.group(2)))
    return {"format": "generic", "settings": settings, "includes": []}


_CONN_SCHEMES = {
    "mysql", "postgres", "postgresql", "mongodb", "mongodb+srv",
    "redis", "rediss", "amqp", "cassandra", "elasticsearch",
    "sqlserver",
}


def parse_connection_string(value: Any) -> Optional[Dict[str, Any]]:
    """Parse a provided connection string; password never returned.

    Handles ``scheme://user:pass@host/db?params``, JDBC URLs and
    ADO.NET ``Server=...;Password=...`` strings.  Returns ``None``
    when the value is not a recognisable connection string.
    """
    text = str(value or "").strip().strip("\"'")[:8192]
    if not text:
        return None
    ado = _re_search(r"(?i)(?:^|;)\s*(?:server|data source)\s*=", text)
    if ado and ";" in text:
        params: Dict[str, Any] = {}
        password_present = False
        for part in text.split(";")[:64]:
            if "=" not in part:
                continue
            key, val = part.split("=", 1)
            key = key.strip().lower()
            val = val.strip()
            if key in ("password", "pwd"):
                password_present = bool(val)
                params[key] = "[redacted]" if val else val
            else:
                params[key] = _parser_value(key, val)
        host = str(params.get("server") or params.get("data source")
                   or "")
        host = _re_sub(r"(?i)^tcp:", "", host).split(",")[0].strip()
        return {"scheme": "ado.net",
                "username": params.get("user id") or params.get("uid"),
                "password_present": password_present,
                "host": host or None, "port": None,
                "database": params.get("database")
                or params.get("initial catalog"),
                "params": params}
    jdbc = text.lower().startswith("jdbc:")
    url_text = text[5:] if jdbc else text
    try:
        parsed = _urlparse(url_text)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _CONN_SCHEMES or not parsed.netloc:
        return None
    params = {}
    password_present = bool(parsed.password)
    for key, val in _parse_qsl(parsed.query, keep_blank_values=True)[:64]:
        if _SECRET_KEY_RE.search(key):
            password_present = password_present or bool(val)
            params[key.lower()] = "[redacted]" if val else val
        else:
            params[key.lower()] = val
    try:
        port = parsed.port
    except ValueError:
        port = None
    return {"scheme": ("jdbc:" + scheme) if jdbc else scheme,
            "username": _unquote(parsed.username) if parsed.username
            else (params.get("user") or params.get("username")),
            "password_present": password_present,
            "host": parsed.hostname, "port": port,
            "database": parsed.path.lstrip("/") or None,
            "params": params}


def _connection_password(value: str) -> str:
    """Extract a connection-string password for internal checks only.

    The value is used to test default/weak credentials and is never
    placed in findings, evidence or parser output.
    """
    text = str(value or "")
    m = _CONN_URL_RE.search(text)
    if m:
        # group(2) is the password; re-extract after the last ':' of
        # the userinfo to avoid returning the username.
        return _unquote(m.group(2))
    m = _re_search(r"(?i)(?:^|[;?&])(?:password|pwd)\s*=\s*([^;&\s\"']+)",
                  text)
    return _unquote(m.group(1)) if m else ""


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


_POSTURE_KEYS = {
    "bind-address", "bindip", "bindipall", "bind", "listen-addresses",
    "listen-address", "network.host", "rpc-address",
    "broadcast-address", "protected-mode", "requirepass",
    "authorization", "xpack.security.enabled", "ssl",
    "require-secure-transport", "secure-file-priv", "local-infile",
    "general-log", "authenticator", "authorizer", "javascriptenabled",
    "log-statement", "password-encryption", "mode",
    "skip-grant-tables", "audit-log", "log-connections",
}
_CLIENT_SECTIONS = {"client", "mysql", "mysqldump", "mysqladmin",
                    "mysqlbinlog", "mysqlimport"}


def _posture_key(line: str) -> Optional[str]:
    stripped = line.strip()
    m = _re_match(r"([\w.-]+)\s*(?:[:=]|\s)\s*\S", stripped)
    if m:
        key = m.group(1).lower().replace("_", "-")
        if key in _POSTURE_KEYS:
            return key
        # Flattened JSON paths: redis.protected-mode, security.authorization
        tail = key.rsplit(".", 1)[-1]
        if tail in _POSTURE_KEYS and "." in key:
            return key
        return None
    if stripped.lower().replace("_", "-") in _POSTURE_KEYS:
        return stripped.lower().replace("_", "-")
    return None


def _shadowed_posture_lines(lines: List[Line]) -> set:
    """Lines whose posture setting is overridden by a later value.

    Settings semantics are last-value-wins (my.cnf within a section,
    postgresql.conf, redis.conf directives, YAML duplicate keys), so
    an earlier insecure value that a later line replaces is not the
    effective posture.  Credential presence is *not* shadowed: a
    password left in the file is still exposed.
    """
    positions: Dict[Tuple[str, str, str], List[Tuple[str, int]]] = {}
    section = ""
    prev_src = None
    for src, no, line in lines:
        if src != prev_src:
            section, prev_src = "", src
        if _is_comment(line):
            continue
        m = _re_match(r"\s*\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip().lower()
            continue
        key = _posture_key(line)
        if key:
            positions.setdefault((src, section, key), []).append((src, no))
    shadowed = set()
    for occ in positions.values():
        if len(occ) > 1:
            shadowed.update(occ[:-1])
    return shadowed


def _pg_hba_rules_from_lines(lines: List[Line]) -> List[Dict[str, Any]]:
    """pg_hba rules from mixed provided lines, keyed back to lines."""
    by_source: Dict[str, List[Line]] = {}
    for entry in lines:
        by_source.setdefault(entry[0], []).append(entry)
    rules: List[Dict[str, Any]] = []
    for src, entries in by_source.items():
        # parse_pg_hba numbers lines within the reconstructed text;
        # map back through the entry order (blank lines were dropped
        # by _to_lines, and non-rule lines are skipped by the parser,
        # so match rules to candidate lines in order instead).
        candidates = [e for e in entries
                      if _re_match(r"(?i)\s*(?:local|host|hostssl|"
                                  r"hostnossl)\s+\S+\s+\S+", e[2])]
        if not candidates:
            continue
        parsed = parse_pg_hba("\n".join(e[2] for e in candidates))
        for rule, entry in zip(parsed["rules"], candidates):
            rule = dict(rule)
            rule["source"], rule["line_no"], rule["text"] = \
                entry[0], entry[1], entry[2]
            rules.append(rule)
    return rules


def _include_directives(lines: List[Line]) -> List[Tuple[Line, str]]:
    """Unresolved include directives in provided config lines."""
    out: List[Tuple[Line, str]] = []
    sources = {os.path.basename(src) for src, _, _ in lines}
    for entry in lines:
        line = entry[2].strip()
        if _is_comment(line):
            continue
        m = _re_match(r"!(?:include|includedir)\s+(.+)$", line) or \
            _re_match(r"(?i)(?:include|include_if_exists|include_dir)"
                     r"\s*(?:=\s*|\s+)(.+)$", line) or \
            _re_match(r"(?i)include\s+(\S+)$", line)
        if m:
            path = _unquote_value(m.group(1))
            if os.path.basename(path) not in sources:
                out.append((entry, path))
    return out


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
    shadowed = _shadowed_posture_lines(lines)
    pg_rules = _pg_hba_rules_from_lines(lines)
    pg_by_line = {(r["source"], r["line_no"]): r for r in pg_rules}
    includes = _include_directives(lines)
    ini_section = ""
    prev_src = None

    for src, no, line in lines:
        if src != prev_src:
            ini_section, section, prev_src = "", "", src
        if _is_comment(line):
            continue
        low = line.lower()
        engine = _engine_of(line)
        is_shadowed = (src, no) in shadowed
        sec_m = _re_match(r"\s*\[([^\]]+)\]", line)
        if sec_m:
            ini_section = sec_m.group(1).strip().lower()
        client_section = ini_section in _CLIENT_SECTIONS

        def add(sev, kind, title, desc, conf="LIKELY", eng=None, **meta):
            findings.append(_finding(
                sev, area, kind, title, desc, evidence=line,
                confidence=conf, source=src, line_no=no,
                engine=eng if eng is not None else engine, **meta))

        if _re_search(r"(?i)(client|server)_encryption_options\s*:?\s*$",
                     line.strip()):
            section = "cassandra-encryption"
        elif _re_search(r"(?i)audit_logging_options\s*:?\s*$",
                       line.strip()):
            section = "cassandra-audit"
        elif _re_match(r"^\S", line) and ":" in line:
            section = ""

        # --- bind on all interfaces ---
        if not is_shadowed and not client_section and (_re_search(
                r"(?i)(?:bind[-_ ]?address|bindip|bind_ip|network\.host|"
                r"listen[-_ ]?addresses|listen[-_ ]?address|"
                r"rpc[-_ ]?address|broadcast[-_ ]?address|"
                r"transport\.host|http\.host)\s*[:=]\s*['\"]?\s*"
                r"(?:0\.0\.0\.0|::|\*|\[::\])(?:\b|['\",])", line) or \
                _re_search(r"(?i)^\s*bind\s+(?:.*\s)?(?:0\.0\.0\.0|::|\*)"
                          r"(?:\s|$)", line) or \
                _re_search(r"(?i)\.bind\s*=\s*(?:0\.0\.0\.0|::|\*)\b", line) or \
                _re_search(r"(?i)bindipall\s*[:=]\s*true\b", line) or \
                _re_search(r"(?i)(?:bind[-_ ]?address|bindip|"
                          r"listen[-_ ]?addresses|network\.host|"
                          r"listen[-_ ]?address)\s*[:=]\s*['\"]?"
                          r"[\w.,:*-]*,(?:0\.0\.0\.0|\*)"
                          r"(?:[,\s'\"]|$)", line)):
            add(Severity.HIGH, "database-bind-all-interfaces",
                "Database bound to all interfaces (0.0.0.0/*)",
                "The provided config binds the database to every "
                "interface, so it is reachable from any network the "
                "host is attached to unless a firewall intervenes.")

        # --- pg_hba rules (first match wins; shadowed = unreachable) ---
        pg_rule = pg_by_line.get((src, no))
        if pg_rule and pg_rule["shadowed_by"] is None \
                and pg_rule["method"] != "reject":
            method = pg_rule["method"]
            cidr = pg_rule["address"] or ""
            if method == "trust":
                # Trust confined to the unix socket / loopback still
                # lets any local process connect as any user, but it
                # is not remotely reachable -- LOW, not CRITICAL.
                local_only = pg_rule["type"] == "local" or cidr in (
                    "127.0.0.1/32", "::1/128", "localhost")
                if local_only:
                    add(Severity.LOW, "database-trust-authentication",
                        "PostgreSQL pg_hba trust on local socket only",
                        "pg_hba 'trust' is confined to local/loopback "
                        "connections; any local process can still "
                        "connect as any user, so prefer peer/scram "
                        "even locally.",
                        eng="postgresql")
                else:
                    add(Severity.CRITICAL, "database-trust-authentication",
                        "PostgreSQL pg_hba trust authentication",
                        "pg_hba 'trust' lets anyone who can reach the port "
                        "connect as any user with no password.",
                        eng="postgresql")
            if method == "password":
                add(Severity.HIGH, "database-cleartext-auth-method",
                    "PostgreSQL pg_hba cleartext password authentication",
                    "The 'password' method sends the password in "
                    "cleartext; use scram-sha-256 (with TLS) instead.",
                    eng="postgresql")
            elif method in ("md5", "ident", "peer") and \
                    pg_rule["type"] != "local":
                add(Severity.MEDIUM, "database-weak-auth-method",
                    "PostgreSQL pg_hba weak authentication method",
                    f"The '{method}' method is weak/deprecated for "
                    "host connections; use scram-sha-256 or cert auth.",
                    eng="postgresql", feature=method)
            if cidr in ("0.0.0.0/0", "::0/0", "0.0.0.0/00", "all") or \
                    pg_rule["type"] == "hostnossl":
                add(Severity.MEDIUM, "database-wide-host-access",
                    "PostgreSQL pg_hba allows wide/non-TLS host access",
                    "The pg_hba rule accepts connections from any "
                    "address and/or without TLS.",
                    eng="postgresql")

        # --- authentication disabled (explicit) ---
        auth_off = None
        if _re_search(r"(?i)skip[-_]grant[-_]tables", line):
            auth_off = ("mysql", "skip-grant-tables disables MySQL "
                        "authentication entirely")
        elif _re_search(r"(?i)(?:security\.)?authorization\s*[:=]\s*"
                       + _OFF + r"\b", line):
            auth_off = ("mongodb", "MongoDB authorization is disabled")
        elif _re_search(r"(?i)authenticator\s*[:=]\s*"
                       r"AllowAllAuthenticator", line):
            auth_off = ("cassandra", "Cassandra AllowAllAuthenticator "
                        "accepts any/no credentials")
        elif _re_search(r"(?i)authorizer\s*[:=]\s*AllowAllAuthorizer", line):
            auth_off = ("cassandra", "Cassandra AllowAllAuthorizer "
                        "grants all permissions")
        elif _re_search(r"(?i)xpack\.security\.enabled\s*[:=]\s*"
                       + _OFF + r"\b", line):
            auth_off = ("elasticsearch", "Elasticsearch security "
                        "(xpack.security) is disabled")
        elif _re_search(r"(?i)--noauth\b|authentication\s*[:=]\s*"
                       + _OFF + r"\b|auth\s*[:=]\s*" + _OFF + r"\b.*"
                       r"(?:mongo|redis|elastic|cassandra)", line):
            auth_off = (engine, "Authentication is disabled in the "
                        "provided config")
        elif _re_search(r"(?i)^\s*user\s+\S+\s+.*\bnopass\b", line):
            auth_off = ("redis", "Redis ACL user has 'nopass' (no "
                        "password required)")
        elif _re_search(r"(?i)anonymous\s*(?:access)?\s*[:=]\s*"
                       + _ON + r"\b", line) and engine in (
                           "elasticsearch", "mongodb", ""):
            auth_off = (engine or "elasticsearch",
                        "Anonymous access is enabled")
        if _re_search(r"(?i)xpack\.security\.authc\.anonymous\."
                     r"(?:username|roles)\s*[:=]", line):
            add(Severity.MEDIUM, "database-anonymous-access",
                "Elasticsearch anonymous access configured",
                "Anonymous authentication is configured, so "
                "unauthenticated requests receive the anonymous "
                "user's roles.", eng="elasticsearch")
        if auth_off and not is_shadowed and not (
                client_section and auth_off[0] == "mysql"):
            add(Severity.CRITICAL, "database-auth-disabled",
                "Database authentication disabled",
                f"The provided config shows: {auth_off[1]}. Anyone who "
                "can reach the port has full unauthenticated access.",
                eng=auth_off[0])

        # --- Redis protected mode ---
        if not is_shadowed and _re_search(
                r"(?i)protected[-_]mode\s*(?:[:=]|\s)\s*"
                r"(?:no|off|false|disabled)\b", line):
            add(Severity.HIGH, "database-redis-protected-mode-off",
                "Redis protected-mode disabled",
                "With protected-mode off and no bind/password, Redis "
                "accepts unauthenticated connections from any client "
                "that can reach it.",
                eng="redis")

        # --- TLS disabled ---
        tls_off = bool(
            _re_search(r"(?i)require_secure_transport\s*[:=]\s*" + _OFF +
                      r"\b", line)
            or _re_search(r"(?i)(?:^|[.\s])ssl\s*[:=]\s*" + _OFF + r"\b", line)
            or _re_search(r"(?i)ssl[-_]?mode\s*[:=]\s*"
                         r"(?:disable|disabled|prefer)\b", line)
            or _re_search(r"(?i)sslmode\s*=\s*disable\b", line)
            or _re_search(r"(?i)(?:net\.)?tls\.mode\s*[:=]\s*disabled\b",
                         line)
            or _re_search(r"(?i)xpack\.security\.(?:http|transport)\.ssl"
                         r"\.enabled\s*[:=]\s*" + _OFF + r"\b", line)
            or _re_search(r"(?i)(?:client|server)_encryption_options"
                         r"\.enabled\s*[:=]\s*" + _OFF + r"\b", line)
            or (section == "cassandra-encryption" and _re_search(
                r"(?i)^\s+enabled\s*[:=]\s*" + _OFF + r"\b", line))
            or _re_search(r"(?i)requireSSL\s*[:=]\s*false|useSSL\s*[:=]\s*"
                         r"false|encrypt\s*[:=]\s*false", line)
            or _re_search(r"(?i)(?:^|[.\s])tls\s*[:=]\s*" + _OFF + r"\b",
                         line))
        if tls_off and not is_shadowed:
            add(Severity.MEDIUM, "database-tls-disabled",
                "Database TLS/SSL disabled",
                "The provided config disables TLS for database "
                "connections, so credentials and data cross the "
                "network in plaintext.")

        # --- connection strings (URI / JDBC / ADO.NET) ---
        conn = _CONN_URL_RE.search(line)
        conn_strings = []
        for uri_m in re.finditer(
                r"(?i)\b(?:jdbc:)?(?:mysql|postgres(?:ql)?|"
                r"mongodb(?:\+srv)?|redis|rediss|amqp|cassandra|"
                r"elasticsearch|sqlserver)://[^\s\"'<>,;]+", line):
            parsed_cs = parse_connection_string(uri_m.group(0))
            if parsed_cs:
                conn_strings.append((uri_m.group(0), parsed_cs))
        if _re_search(r"(?i)(?:server|data source)\s*=[^;]+;", line) and \
                _re_search(r"(?i)(?:password|pwd|user id|uid)\s*=", line):
            parsed_cs = parse_connection_string(line)
            if parsed_cs:
                conn_strings.append((line, parsed_cs))
                conn = conn or True
        for raw_cs, parsed_cs in conn_strings[:8]:
            cs_engine = parsed_cs["scheme"].replace("jdbc:", "")
            cs_engine = {"postgres": "postgresql",
                         "mongodb+srv": "mongodb",
                         "rediss": "redis",
                         "ado.net": "mssql"}.get(cs_engine, cs_engine)
            if parsed_cs["password_present"]:
                cs_pw = _connection_password(raw_cs)
                cs_user = str(parsed_cs.get("username") or "").lower()
                if cs_pw.lower() in _DEFAULT_PASSWORDS or \
                        (cs_user and cs_pw.lower() == cs_user):
                    add(Severity.HIGH,
                        "database-connection-string-default-credentials",
                        "Connection string with default credentials",
                        "The connection string uses a default/"
                        "well-known credential (redacted in evidence).",
                        eng=cs_engine)
                else:
                    add(Severity.MEDIUM, "database-credential-in-config",
                        "Database connection string with embedded "
                        "password",
                        "A connection string in the provided data "
                        "embeds a password (redacted in evidence); "
                        "anyone with the config has the credential.",
                        eng=cs_engine)
            params = parsed_cs.get("params") or {}
            insecure_tls = any(
                str(params.get(k, "")).lower() in vals
                for k, vals in (
                    ("sslmode", ("disable",)),
                    ("ssl", ("false", "disabled", "off")),
                    ("usessl", ("false",)),
                    ("tls", ("false", "disabled", "off")),
                    ("encrypt", ("false", "no")),
                    ("trustservercertificate", ("true", "yes")),
                    ("tlsallowinvalidcertificates", ("true",)),
                    ("tlsinsecure", ("true",)),
                    ("sslverify", ("false",)),
                    ("verifyservercertificate", ("false",)),
                ))
            if insecure_tls:
                add(Severity.MEDIUM,
                    "database-connection-string-insecure-tls",
                    "Connection string disables TLS verification",
                    "The connection string disables TLS or "
                    "certificate verification, so credentials/data "
                    "can be intercepted or redirected.",
                    eng=cs_engine)
            host = str(parsed_cs.get("host") or "")
            if not parsed_cs["password_present"] and \
                    not parsed_cs.get("username") and \
                    cs_engine in ("redis", "mongodb", "elasticsearch") \
                    and "." in host and not _re_search(
                        r"(?i)^(localhost|127\.|10\.|192\.168\.|"
                        r"172\.(?:1[6-9]|2\d|3[01])\.|::1)", host) and \
                    not _re_search(r"(?i)\.(local|internal|lan|home)$",
                                  host):
                add(Severity.MEDIUM,
                    "database-connection-string-no-auth",
                    "Connection string without authentication",
                    "The connection string reaches a non-local "
                    "database host with no credentials; if the "
                    "server matches, it is unauthenticated.",
                    conf="POSSIBLE", eng=cs_engine)

        # --- passwords: empty / default / weak / plaintext ---
        pw_value: Optional[str] = None
        pw_key = ""
        m = _re_search(
            r"(?i)([\w-]*(?:password|passwd|pwd|requirepass|masterauth))"
            r"\s*[:=]\s*"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']*)", line)
        if m:
            pw_key, pw_value = m.group(1), m.group(2).strip("\"'")
        else:
            m = _re_search(r"(?i)\brequirepass\s+(\S+)", line)
            if m:
                pw_key, pw_value = "requirepass", m.group(1).strip("\"'")
            else:
                m = _re_search(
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
                    len(value) < (12 if "requirepass" in pw_key.lower()
                                  else 8):
                add(Severity.MEDIUM, "database-weak-password",
                    "Weak/short database password in config",
                    "The provided config sets a short database "
                    "password (redacted in evidence) that is "
                    "brute-forceable if the port is reachable.")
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

        # --- weak auth / weak TLS / auth bypass / runs-as-root / audit ---
        if ini_section in ("mysqld", "server", "mariadb") and \
                _re_match(r"(?i)\s*user\s*=\s*root\b", line):
            add(Severity.MEDIUM, "database-runs-as-root",
                "Database server configured to run as root",
                "The server process runs as root, so a database "
                "compromise is a host compromise.", eng="mysql")
        if _re_search(r"(?i)default_authentication_plugin\s*[:=]\s*"
                     r"mysql_native_password\b", line) or \
                _re_search(r"(?i)password_encryption\s*[:=]\s*md5\b",
                          line):
            add(Severity.MEDIUM, "database-weak-auth-method",
                "Weak database authentication method configured",
                "A deprecated/weak password hashing or auth plugin "
                "(mysql_native_password / md5) is configured; prefer "
                "caching_sha2_password / scram-sha-256.",
                feature="weak-password-hashing")
        weak_tls = None
        if _re_search(r"(?i)ssl_min_protocol_version\s*[:=]\s*['\"]?"
                     r"TLSv1(?:\.1)?(?:['\"]|\s|$)", line):
            weak_tls = "TLS below 1.2 allowed"
        elif _re_search(r"(?i)(?:net\.)?tls\.mode\s*[:=]\s*"
                       r"(?:allowTLS|preferTLS)\b", line) or \
                _re_match(r"(?i)\s*mode\s*:\s*(?:allowTLS|preferTLS)\b",
                         line):
            weak_tls = "TLS mode allows plaintext fallback"
        elif _re_search(r"(?i)allowInvalidCertificates\s*[:=]\s*true|"
                       r"allowConnectionsWithoutCertificates\s*[:=]\s*"
                       r"true", line):
            weak_tls = "invalid/missing client certificates accepted"
        elif _re_search(r"(?i)verification_mode\s*[:=]\s*none\b", line):
            weak_tls = "certificate verification_mode none"
        elif _re_search(r"(?i)internode_encryption\s*[:=]\s*none\b",
                       line):
            weak_tls = "Cassandra internode encryption none"
        elif section == "cassandra-encryption" and _re_search(
                r"(?i)^\s+optional\s*[:=]\s*true\b", line):
            weak_tls = "client encryption optional (plaintext allowed)"
        elif _re_search(r"(?i)http\.cors\.allow-origin\s*[:=]\s*"
                       r"['\"]?\*['\"]?", line):
            weak_tls = "Elasticsearch CORS allow-origin *"
        if weak_tls and not is_shadowed:
            add(Severity.MEDIUM, "database-weak-tls",
                "Weak database TLS/transport security",
                f"The provided config shows: {weak_tls}.",
                feature=weak_tls)
        if _re_search(r"(?i)enableLocalhostAuthBypass\s*[:=]\s*true|"
                     r"localhostAuthBypass\s*[:=]\s*true", line):
            add(Severity.HIGH, "database-auth-bypass-setting",
                "Localhost authentication bypass enabled",
                "enableLocalhostAuthBypass lets local connections "
                "bypass authentication until an admin exists (and "
                "is often left on).", eng="mongodb")
        audit_off = bool(
            _re_search(r"(?i)\baudit_log\s*[:=]\s*" + _OFF + r"\b", line)
            or _re_search(r"(?i)server_audit_logging\s*[:=]\s*" + _OFF
                         + r"\b", line)
            or _re_search(r"(?i)log_connections\s*[:=]\s*" + _OFF
                         + r"\b", line)
            or _re_search(r"(?i)pgaudit\.log\s*[:=]\s*"
                         r"(?:'none'|\"none\"|none|''|\"\")\b", line)
            or _re_search(r"(?i)xpack\.security\.audit\.enabled\s*"
                         r"[:=]\s*" + _OFF + r"\b", line)
            or _re_search(r"(?i)audit[_-]?enabled\s*[:=]\s*" + _OFF
                         + r"\b", line)
            or (section == "cassandra-audit" and _re_search(
                r"(?i)^\s+enabled\s*[:=]\s*" + _OFF + r"\b", line)))
        if audit_off and not is_shadowed:
            add(Severity.MEDIUM, "database-audit-logging-disabled",
                "Database audit logging disabled",
                "Audit/connection logging is explicitly disabled, "
                "so authentication and privileged actions leave no "
                "trail for detection or forensics.")

        # --- excessive privileges ---
        priv = None
        if _re_search(r"(?i)grant\s+all(?:\s+privileges)?\s+on\s+\*\.\*",
                     line):
            priv = "GRANT ALL on *.* (every database/table)"
        elif _re_search(r"(?i)with\s+grant\s+option", line):
            priv = "WITH GRANT OPTION (can re-grant privileges)"
        elif _re_search(r"(?i)grant\s+(?:super|file|process|shutdown|"
                       r"reload)\b[^.\n]*\bon\s+\*\.\*", line):
            priv = "dangerous global privilege (SUPER/FILE/etc.) on *.*"
        elif _re_search(r"(?i)(?:create|alter)\s+(?:role|user)\b[^.\n]*"
                       r"(?<!no)superuser\b", line) and \
                not _re_search(r"(?i)nosuperuser", line):
            priv = "SUPERUSER role"
        elif _re_search(r"(?i)is_superuser\s*[:=]\s*(?:on|true|yes|1)\b|"
                       r"superuser\s*[:=]\s*(?:true|yes|on)\b", line):
            priv = "superuser flag set"
        elif _re_search(r"(?i)roles?\b[^.\n]*(?:\broot\b|"
                       r"dbAdminAnyDatabase|userAdminAnyDatabase|"
                       r"clusterAdmin)", line):
            priv = "MongoDB root/any-database admin role"
        elif _re_search(r"(?i)(?:^|\s)(?:\+@all|allcommands)\b", line) and \
                _re_search(r"(?i)user|acl|redis", line):
            priv = "Redis ACL all-commands (+@all)"
        elif _re_search(r"(?i)roles?\b[^.\n]*\bsuperuser\b", line):
            priv = "Elasticsearch superuser role"
        if priv:
            add(Severity.HIGH, "database-excessive-privileges",
                "Excessive database privileges",
                f"The provided data grants excessive privileges: "
                f"{priv}. Compromise of this account is effectively "
                "full database compromise.", feature=priv)
        if _re_search(r"(?i)grant\b[^\n]*to\s+'[^']+'@'%'", line):
            add(Severity.MEDIUM, "database-wildcard-host-grant",
                "Database grant for wildcard host ('%')",
                "The grant applies to connections from any host, so "
                "the account is usable from anywhere the port is "
                "reachable.", eng=engine or "mysql")

        # --- dangerous features ---
        danger = None
        if _re_search(r"(?i)xp_cmdshell\s*(?:[:=]|is)?\s*"
                     r"(?:enabled|on|true|yes|1)\b", line) or \
                _re_search(r"(?i)sp_configure\s+'xp_cmdshell'\s*,\s*1", line):
            danger = ("mssql", "xp_cmdshell enabled (OS command "
                      "execution from SQL)")
        elif _re_search(r"(?i)secure_file_priv\s*[:=]\s*"
                       r"(?:\"\"|''|/)?\s*(?:#.*)?$", line.strip()):
            danger = ("mysql", "secure_file_priv empty/'/' (unrestricted "
                      "LOAD_FILE / INTO OUTFILE file access)")
        elif _re_search(r"(?i)(?:allow_)?local_infile\s*[:=]\s*"
                       + _ON + r"\b", line):
            danger = ("mysql", "local_infile enabled (client-side file "
                      "read via LOAD DATA LOCAL)")
        elif _re_search(r"(?i)javascriptEnabled\s*[:=]\s*true\b", line):
            danger = ("mongodb", "MongoDB server-side JavaScript "
                      "enabled ($where / mapReduce JS execution)")
        elif _re_search(r"(?i)enable-debug-command\s+(?:yes|local)\b", line):
            danger = ("redis", "Redis debug commands enabled")
        elif _re_search(r"(?i)script\.(?:inline|dynamic)\s*[:=]\s*"
                       + _ON + r"\b", line):
            danger = ("elasticsearch", "Elasticsearch inline/dynamic "
                      "scripting enabled")
        elif _re_search(r"(?i)\bload_file\s*\(|\binto\s+(?:outfile|"
                       r"dumpfile)\b", line):
            danger = (engine or "mysql", "LOAD_FILE / INTO OUTFILE "
                      "file-access statement in provided data")
        if danger and not is_shadowed and not client_section:
            add(Severity.HIGH, "database-dangerous-feature",
                "Dangerous database feature enabled",
                f"The provided data shows: {danger[1]}.",
                eng=danger[0], feature=danger[1])

        # --- sensitive query logging ---
        if not is_shadowed and (
                _re_search(r"(?i)general_log\s*[:=]\s*" + _ON + r"\b", line)
                or _re_search(r"(?i)log_statement\s*[:=]\s*['\"]?all\b",
                             line)):
            add(Severity.LOW, "database-sensitive-query-logging",
                "Full query logging enabled",
                "Every statement is logged, which captures passwords, "
                "tokens and PII embedded in queries.")

    # --- unresolved includes (reported, never followed) ---
    for (src, no, text), path in includes[:64]:
        findings.append(_finding(
            Severity.INFO, area, "database-config-include-unresolved",
            "Config include not in provided data",
            f"The config includes '{path}', which was not part of "
            "the provided data; posture in that file (auth, bind, "
            "TLS) could not be assessed and absence findings for "
            "this config are suppressed.",
            evidence=text, confidence="POSSIBLE", source=src,
            line_no=no, engine=_engine_of(text), include_path=path))

    # --- pg_hba: permissive rule shadowing later hardening ---
    _permissive = {"trust", "password", "md5", "ident"}
    _stricter = {"scram-sha-256", "cert", "gss", "sspi", "reject",
                 "ldap", "radius", "pam"}
    for rule in pg_rules:
        if rule["shadowed_by"] and rule["method"] in _stricter:
            earlier = pg_rules[rule["shadowed_by"] - 1] \
                if rule["shadowed_by"] <= len(pg_rules) else None
            # shadowed_by indexes rules of the same source parse; the
            # merged list preserves per-source order, so verify the
            # earlier rule really is the permissive one by source.
            same_source = [r for r in pg_rules
                           if r["source"] == rule["source"]]
            pos = same_source.index(rule)
            earlier = same_source[rule["shadowed_by"] - 1] \
                if rule["shadowed_by"] - 1 < len(same_source) else earlier
            if earlier and earlier["method"] in _permissive:
                findings.append(_finding(
                    Severity.MEDIUM, area,
                    "database-pg-hba-shadowed-rule",
                    "pg_hba hardening rule is unreachable",
                    "First match wins in pg_hba: an earlier "
                    f"'{earlier['method']}' rule already matches "
                    "these connections, so this stricter rule never "
                    "applies.",
                    evidence=rule["text"], source=rule["source"],
                    line_no=rule["line_no"], engine="postgresql"))

    # --- combo: unauthenticated + remotely reachable ---
    active = [(src, no, text) for src, no, text in lines
              if (src, no) not in shadowed and not _is_comment(text)]
    active_doc = "\n".join(t for _, _, t in active)

    def first_active(pattern):
        for entry in active:
            if _re_search(pattern, entry[2], re.I):
                return entry
        return None

    def combo(engine, entry, why):
        if entry is None:
            return
        findings.append(_finding(
            Severity.CRITICAL, area,
            "database-unauthenticated-remote-access",
            f"Unauthenticated remote {engine} access",
            f"The provided config combines remote reachability "
            f"with no authentication: {why}. Anyone who can reach "
            "the port has full access.",
            evidence=entry[2], source=entry[0], line_no=entry[1],
            engine=engine))

    redis_bind_all = first_active(
        r"^\s*bind\s+(?:.*\s)?(?:0\.0\.0\.0|::|\*)(?:\s|$)")
    redis_protected_off = first_active(
        r"protected[-_]mode\s*(?:[:=]|\s)\s*(?:no|off|false)")
    redis_has_pass = bool(_re_search(
        r"(?im)^\s*requirepass\s+\S+|^\s*user\s+\S+\s+.*[><]\S+",
        active_doc))
    redis_any_bind = first_active(r"^\s*bind\s+\S+")
    if _re_search(r"redis|protected[-_]mode|requirepass|appendonly",
                 active_doc, re.I) and not redis_has_pass and (
            redis_bind_all
            or (redis_protected_off and not redis_any_bind)):
        combo("redis", redis_bind_all or redis_protected_off,
              "Redis bound beyond loopback (or protected-mode off) "
              "with no requirepass/ACL password")
    mongo_bind_all = first_active(
        r"bindip\s*[:=]\s*['\"]?(?:0\.0\.0\.0|::|\*)|"
        r"bindipall\s*[:=]\s*true")
    mongo_auth_off = first_active(r"authorization\s*[:=]\s*"
                                  + _OFF + r"\b")
    mongo_auth_absent = bool(_re_search(r"mongod|mongodb|bindip",
                                       active_doc, re.I)) and not \
        _re_search(r"(?i)authorization\s*[:=]", active_doc)
    if mongo_bind_all and (mongo_auth_off or mongo_auth_absent):
        combo("mongodb", mongo_auth_off or mongo_bind_all,
              "MongoDB bound to all interfaces with authorization "
              "disabled/absent")
    mysql_bind_all = first_active(
        r"bind[-_ ]?address\s*[:=]\s*['\"]?(?:0\.0\.0\.0|::|\*)")
    mysql_skip_grant = first_active(r"skip[-_]grant[-_]tables")
    if mysql_bind_all and mysql_skip_grant:
        combo("mysql", mysql_skip_grant,
              "MySQL bound to all interfaces with "
              "skip-grant-tables (no authentication)")
    pg_listen_all = first_active(
        r"listen[-_ ]?addresses\s*[:=]\s*['\"][^'\"]*\*")
    pg_trust_wide = next(
        (r for r in pg_rules if r["method"] == "trust"
         and r["shadowed_by"] is None
         and (r["address"] or "") in ("0.0.0.0/0", "::0/0", "all")),
        None)
    if pg_listen_all and pg_trust_wide:
        combo("postgresql",
              (pg_trust_wide["source"], pg_trust_wide["line_no"],
               pg_trust_wide["text"]),
              "PostgreSQL listening on all interfaces with a "
              "wide pg_hba trust rule")
    es_bind_all = first_active(r"network\.host\s*[:=]\s*['\"]?"
                               r"(?:0\.0\.0\.0|::|\*)")
    es_security_off = first_active(
        r"xpack\.security\.enabled\s*[:=]\s*" + _OFF + r"\b")
    if es_bind_all and es_security_off:
        combo("elasticsearch", es_security_off,
              "Elasticsearch bound to all interfaces with "
              "xpack security disabled")
    cass_bind_all = first_active(
        r"(?:listen|rpc)[-_ ]?address\s*[:=]\s*['\"]?"
        r"(?:0\.0\.0\.0|::|\*)")
    cass_allow_all = first_active(r"authenticator\s*[:=]\s*"
                                  r"AllowAllAuthenticator")
    if cass_bind_all and cass_allow_all:
        combo("cassandra", cass_allow_all,
              "Cassandra bound to all interfaces with "
              "AllowAllAuthenticator")

    # --- absence findings (recognisable export only, POSSIBLE) ---
    def absence(kind, title, desc, eng, marker_line=None):
        src, no, text = marker_line or (lines[0] if lines
                                        else ("provided", 0, ""))
        findings.append(_finding(
            Severity.MEDIUM, area, kind, title, desc, evidence=text,
            confidence="POSSIBLE", source=src, line_no=no, engine=eng))

    def first_line(pattern):
        for entry in lines:
            if _re_search(pattern, entry[2], re.I):
                return entry
        return None

    if _re_search(r"redis|protected[-_]mode|appendonly|maxmemory", low_doc):
        has_pass = bool(_re_search(r"(?i)requirepass\s*[:=]?\s*\S+", doc)) \
            or bool(_re_search(r"(?i)^\s*user\s+\S+\s+.*[><]\S+", doc, re.M))
        explicit_nopass = bool(_re_search(r"(?i)\bnopass\b", doc))
        if not has_pass and not explicit_nopass and not includes:
            absence("database-redis-no-requirepass",
                    "No Redis requirepass in provided config",
                    "The provided Redis config contains no requirepass "
                    "(or ACL password); a partial export may explain "
                    "the absence.", "redis",
                    first_line(r"redis|protected[-_]mode|appendonly"))
    if _re_search(r"mongod|mongodb|bindip", low_doc):
        if not _re_search(r"(?i)authorization\s*[:=]\s*"
                         r"(?:enabled|true|on|disabled|false|off)\b", doc):
            absence("database-auth-not-configured",
                    "No MongoDB authorization setting in provided config",
                    "The provided MongoDB config contains no "
                    "security.authorization setting; a partial export "
                    "may explain the absence.", "mongodb",
                    first_line(r"mongod|mongodb|bindip"))
    if _re_search(r"elasticsearch|xpack|cluster\.name", low_doc):
        if not _re_search(r"(?i)xpack\.security\.enabled\s*[:=]\s*"
                         r"(?:true|false|on|off|enabled|disabled)\b", doc):
            absence("database-auth-not-configured",
                    "No Elasticsearch security setting in provided config",
                    "The provided Elasticsearch config contains no "
                    "xpack.security.enabled setting; a partial export "
                    "may explain the absence.", "elasticsearch",
                    first_line(r"elasticsearch|xpack|cluster\.name"))
    if _re_search(r"cassandra", low_doc) and \
            not _re_search(r"(?i)authenticator\s*[:=]", doc):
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
    flat_open = bool(_re_search(r"(?i)\.state\s*=\s*open\b", doc))
    flat_host = ""
    m = _re_search(r"(?i)\.(?:host|ip|name)\s*=\s*(\S+)", doc)
    if m:
        flat_host = m.group(1)

    for src, no, line in lines:
        low = line.lower()

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _re_search(r"(?i)phpmyadmin|phpPgAdmin|adminer|mongo[- ]?express|"
                     r"redisinsight|pgadmin|\bkibana\b|rockmongo", line) and \
                _re_search(r"(?i)https?://|\b200\b|open|exposed|public|"
                          r"accessible", line) and \
                not _re_search(r"(?i)disabled|not exposed|blocked|denied|"
                              r"localhost only|127\.0\.0\.1", line):
            add(Severity.HIGH, "database-admin-ui-exposed",
                "Database admin UI exposed in provided data",
                "A database administration web UI appears reachable "
                "in the provided data; these are high-value targets "
                "for credential attacks and known CVEs.",
                engine=_engine_of(line))
            continue

        if _re_search(r"(?i)\bclosed\b|\bfiltered\b", line):
            continue
        local_only = bool(_re_search(
            r"127\.0\.0\.1|localhost|::1", line)) and not _re_search(
                r"(?i)public|internet|external", line)

        port = None
        m = _re_search(r"\b(\d{2,5})/(?:tcp|udp)\s+open\b", line)
        if m:
            port = int(m.group(1))
        elif not local_only:
            m = _re_search(r"(?i)([\w.-]+):(\d{2,5})\b[^.\n]*"
                          r"(?:open|banner|mysql|postgres|mongo|redis|"
                          r"elastic|cassandra|listening)", line)
            if m and int(m.group(2)) in _DB_PORTS:
                port = int(m.group(2))
        flat = _re_search(r"(?i)\.port\s*=\s*(\d{2,5})\b", line)
        if port is None and flat and flat_open and \
                int(flat.group(1)) in _DB_PORTS and \
                flat_host not in ("127.0.0.1", "localhost", "::1"):
            port = int(flat.group(1))

        if port is not None and port in _DB_PORTS and not local_only:
            engine, sev = _DB_PORTS[port]
            for name, pattern in _SERVICE_ENGINE:
                if _re_search(pattern, low):
                    engine = name
                    break
            public = bool(_re_search(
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
            vm = _re_search(r"(?i)(?:mysql|mariadb|postgres\w*|mongodb|"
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
        if _re_search(r"(?i)(?:mysql|postgres\w*|mongodb|redis|"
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
        m = _re_search(r"(?i)query_time\s*[:=]\s*([\d.]+)", line)
        if m:
            slow_secs = float(m.group(1))
        else:
            m = _re_search(r"(?i)(?:duration|elapsed|execution[_ ]time)"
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
        m = _re_search(r"(?i)rows_examined\s*[:=]\s*(\d+)", line)
        if m and int(m.group(1)) >= 100_000:
            full = f"rows_examined={m.group(1)}"
        elif _re_search(r"(?i)\btype\s*=\s*ALL\b", line):
            full = "EXPLAIN type=ALL"
        elif _re_search(r"(?i)\bseq\s+scan\s+on\b", line):
            full = "PostgreSQL Seq Scan"
        elif _re_search(r"(?i)\bcollscan\b", line):
            full = "MongoDB COLLSCAN"
        elif _re_search(r"(?i)full\s+table\s+scan", line):
            full = "full table scan"
        elif _re_search(r"(?i)^\s*(?:\d+\s+)?keys\s+\*\s*$", line) or \
                _re_search(r"(?i)command\s*[:=]\s*['\"]?keys\s+\*", line):
            full = "Redis KEYS *"
        if full:
            add(Severity.MEDIUM, "database-full-table-scan",
                "Full-table/collection scan in provided log",
                f"The provided log shows a full scan ({full}); at "
                "scale this is a performance and DoS risk.",
                scan_type=full)

        # Injection patterns (indicators in logs, not proof of success).
        for pattern, label, conf in _INJECTION_PATTERNS:
            if _re_search(pattern, line):
                add(Severity.HIGH, "database-injection-pattern-in-log",
                    "Injection pattern in query log",
                    f"The provided log contains an injection pattern "
                    f"({label}). This is an indicator from provided "
                    "data; whether it succeeded is not established.",
                    conf=conf, pattern=label)
                break

        # Error leakage.
        if any(_re_search(p, line) for p in _ERROR_PATTERNS):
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
        elif _re_search(r"(?i)\b(?:password|passwd|pwd)\b[^.\n]*"
                       r"(?:values|=|:)\s*\(?\s*'[^']+'", line) or \
                _re_search(r"(?i)insert\s+into\s+\w+\s*\([^)]*password",
                          line):
            pii = "password value in query"
        elif _CARD_RE.search(line) and _re_search(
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
# Privilege grant analysis (SHOW GRANTS / role dumps, provided only)
# --------------------------------------------------------------------------

_MYSQL_DANGEROUS_PRIVS = {
    "SUPER", "FILE", "PROCESS", "RELOAD", "SHUTDOWN", "CREATE USER",
    "GRANT OPTION", "BINLOG ADMIN", "SYSTEM_VARIABLES_ADMIN",
    "PERSIST_RO_VARIABLES_ADMIN", "ROLE_ADMIN", "SET_USER_ID",
    "REPLICATION SLAVE", "REPLICATION CLIENT", "CREATE TABLESPACE",
    "CONNECTION_ADMIN", "ENCRYPTION_KEY_ADMIN", "GROUP_REPLICATION_ADMIN",
    "RESOURCE_GROUP_ADMIN", "SERVICE_CONNECTION_ADMIN", "XA_RECOVER_ADMIN",
}
_PG_SUPERUSER_ROLES = {
    "pg_execute_server_program", "pg_write_server_files",
    "pg_read_server_files", "pg_write_all_data",
}
_PG_ROLE_ATTRS = ("rolsuper", "rolcreaterole", "rolcreatedb",
                  "rolreplication", "rolbypassrls")


def analyze_database_privileges(data: Any, *, source: str = "provided"
                                ) -> List[Finding]:
    """Analyse provided grants/role dumps for excessive privilege."""
    lines, _ = _to_lines(data, source)
    return _privilege_lines(lines)


def _privilege_lines(lines: List[Line]) -> List[Finding]:
    area = "privileges"
    findings: List[Finding] = []
    pg_header: Optional[List[str]] = None

    for src, no, line in lines:
        if _is_comment(line):
            continue

        def add(sev, kind, title, desc, eng="", conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no,
                                     engine=eng, **meta))

        # --- PostgreSQL pg_roles table dump (header-driven) ---
        if "rolname" in line and "rolsuper" in line:
            sep = "|" if "|" in line else ","
            pg_header = [c.strip().lower() for c in line.split(sep)]
            continue
        if pg_header and ("|" in line or "," in line):
            sep = "|" if "|" in line else ","
            cells = [c.strip() for c in line.split(sep)]
            if len(cells) >= len(pg_header) - 1 and cells[0] and \
                    not set(cells[0]) <= set("-+ "):
                row = dict(zip(pg_header, cells))
                attrs = [a for a in _PG_ROLE_ATTRS
                         if str(row.get(a, "")).lower()
                         in ("t", "true", "yes", "1")]
                if attrs:
                    add(Severity.HIGH,
                        "database-privilege-superuser-equivalent",
                        "PostgreSQL role with superuser-equivalent "
                        "attributes",
                        f"Role '{cells[0]}' has {', '.join(attrs)} "
                        "in the provided role dump.",
                        eng="postgresql", attribute=attrs[0],
                        attributes=attrs)
                continue

        low = line.lower()
        if not any(t in low for t in (
                "grant", "role", "user ", "cluster", "names",
                "anyaction", "anyresource", "superuser", "alter")):
            continue

        # --- MySQL SHOW GRANTS ---
        m = _re_match(r"(?i)\s*grant\s+(.+?)\s+on\s+(\S+)\s+to\s+(.+)$",
                     line)
        if m:
            privs_raw, scope, grantee = m.group(1), m.group(2), m.group(3)
            # Split privileges, ignoring column lists in parentheses.
            privs = [_re_sub(r"\s*\(.*\)\s*$", "", p).strip().upper()
                     for p in re.split(r",(?![^()]*\))", privs_raw)]
            privs = [p for p in privs if p]
            scope_clean = scope.strip("`\"';")
            db_part = scope_clean.split(".")[0].strip("`\"'")
            host_m = _re_search(r"@\s*'([^']*)'|@\s*\"([^\"]*)\"|@(\S+)",
                               grantee)
            host = next((g for g in host_m.groups() if g is not None),
                        "") if host_m else ""
            user_m = _re_search(r"'([^']*)'\s*@", grantee)
            if user_m and user_m.group(1) == "":
                add(Severity.HIGH, "database-privilege-anonymous-user",
                    "MySQL anonymous account grant",
                    "Privileges are granted to the anonymous '' "
                    "account, usable by anyone who can connect.",
                    eng="mysql")
            if host and ("%" in host or "_" in host):
                add(Severity.MEDIUM, "database-privilege-wildcard-host",
                    "MySQL grant for wildcard host pattern",
                    f"The account host pattern '{host}' matches "
                    "connections from many hosts, widening where "
                    "stolen credentials work.", eng="mysql",
                    feature=host)
            is_all = any(p in ("ALL", "ALL PRIVILEGES") for p in privs)
            dangerous = [p for p in privs
                         if p in _MYSQL_DANGEROUS_PRIVS]
            if is_all and scope_clean in ("*.*", "*"):
                add(Severity.CRITICAL, "database-privilege-global-all",
                    "MySQL ALL PRIVILEGES on *.*",
                    "The account has every privilege on every "
                    "database, including administrative ones.",
                    eng="mysql")
            elif is_all:
                add(Severity.MEDIUM, "database-privilege-database-all",
                    "MySQL ALL PRIVILEGES on a database",
                    "ALL on a database includes DROP/ALTER/GRANT-"
                    "adjacent rights an application account rarely "
                    "needs.", eng="mysql", feature=scope_clean)
            if dangerous and scope_clean in ("*.*", "*"):
                add(Severity.HIGH, "database-privilege-dangerous-global",
                    "MySQL dangerous global privilege",
                    "Dangerous global privilege(s) "
                    f"{', '.join(dangerous)} on *.* enable file/OS/"
                    "account-level attacks from SQL.", eng="mysql",
                    feature=", ".join(dangerous))
            if not is_all and privs != ["USAGE"] and (
                    db_part == "*" or "%" in db_part or "_" in db_part):
                add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                    "MySQL grant with wildcard database scope",
                    f"The grant scope '{scope_clean}' covers "
                    "databases beyond the application's own.",
                    eng="mysql", feature=scope_clean)
            if _re_search(r"(?i)with\s+grant\s+option", line):
                add(Severity.HIGH, "database-privilege-grant-option",
                    "MySQL WITH GRANT OPTION",
                    "The account can re-grant its privileges to "
                    "others, defeating revocation and least "
                    "privilege.", eng="mysql")
            continue
        if _re_match(r"(?i)\s*grant\s+.+\s+to\s+.+with\s+admin\s+option",
                    line):
            add(Severity.HIGH, "database-privilege-grant-option",
                "Role grant WITH ADMIN OPTION",
                "The grantee can grant this role onward to others.",
                eng="mysql")
            continue

        # --- PostgreSQL role attributes / predefined roles / PUBLIC ---
        if _re_search(r"(?i)\b(?:create|alter)\s+(?:role|user)\b", line):
            attrs = [a for a in ("SUPERUSER", "CREATEROLE", "CREATEDB",
                                 "REPLICATION", "BYPASSRLS")
                     if _re_search(rf"(?i)\b{a}\b", line)]
            if attrs:
                add(Severity.HIGH,
                    "database-privilege-superuser-equivalent",
                    "PostgreSQL superuser-equivalent role attribute",
                    f"Role attribute(s) {', '.join(attrs)} bypass "
                    "normal access controls (RLS, role management, "
                    "replication, or everything).",
                    eng="postgresql", attribute=attrs[0],
                    attributes=attrs)
        pg_role_m = _re_search(
            r"(?i)\bgrant\s+(\w+)\s+to\s+(\S+)", line)
        if pg_role_m and pg_role_m.group(1).lower() in \
                _PG_SUPERUSER_ROLES:
            add(Severity.HIGH,
                "database-privilege-superuser-equivalent",
                "PostgreSQL predefined superuser-equivalent role",
                f"'{pg_role_m.group(1)}' grants server-file/program "
                "or write-all-data access, equivalent to superuser "
                "in practice.", eng="postgresql",
                attribute=pg_role_m.group(1).lower())
        elif pg_role_m and pg_role_m.group(1).lower() in (
                "pg_read_all_data", "pg_signal_backend"):
            add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                "PostgreSQL broad predefined role",
                f"'{pg_role_m.group(1)}' reaches beyond the "
                "account's own objects.", eng="postgresql",
                attribute=pg_role_m.group(1).lower())
        if _re_search(r"(?i)\bgrant\b.+\bto\s+public\b", line):
            add(Severity.HIGH, "database-privilege-public-grant",
                "PostgreSQL grant TO PUBLIC",
                "Every current and future role receives this "
                "privilege, including low-privilege app accounts.",
                eng="postgresql")
        if _re_search(r"(?i)\bgrant\b.+\bon\s+all\s+"
                     r"(?:tables|sequences|functions|procedures)\b",
                     line):
            add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                "PostgreSQL grant on ALL objects in schema",
                "The grant covers every current object of that "
                "type in the schema, not just the app's tables.",
                eng="postgresql")

        # --- MongoDB role dumps ---
        mongo_roles = re.findall(
            r"(?i)[\"']?role[\"']?\s*[:=]\s*[\"'](\w+)[\"']", line)
        for role in mongo_roles:
            if role in ("root", "dbAdminAnyDatabase",
                        "userAdminAnyDatabase", "clusterAdmin",
                        "__system"):
                add(Severity.HIGH,
                    "database-privilege-superuser-equivalent",
                    "MongoDB administrative role",
                    f"Role '{role}' administers every database / "
                    "the cluster.", eng="mongodb", attribute=role)
            elif role in ("backup", "restore", "readAnyDatabase",
                          "readWriteAnyDatabase"):
                add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                    "MongoDB any-database role",
                    f"Role '{role}' reaches every database.",
                    eng="mongodb", attribute=role)
        if _re_search(r"(?i)[\"']role[\"']\s*:\s*[\"']readWrite[\"']"
                     r"\s*,\s*[\"']db[\"']\s*:\s*[\"']admin[\"']|"
                     r"[\"']db[\"']\s*:\s*[\"']admin[\"']\s*,\s*"
                     r"[\"']role[\"']\s*:\s*[\"']readWrite[\"']", line):
            add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                "MongoDB readWrite on admin database",
                "Write access to the admin database is a "
                "privilege-escalation path.", eng="mongodb",
                attribute="readWrite@admin")
        if _re_search(r"(?i)anyAction|anyResource", line):
            add(Severity.HIGH,
                "database-privilege-superuser-equivalent",
                "MongoDB custom role with anyAction/anyResource",
                "The custom role can perform any action on any "
                "resource.", eng="mongodb", attribute="anyAction")

        # --- Redis ACL users ---
        redis_m = _re_match(r"(?i)\s*user\s+(\S+)\s+(.+)$", line)
        if redis_m:
            tokens = set(redis_m.group(2).split())
            if tokens & {"+@all", "allcommands", "+@dangerous",
                         "+@admin"}:
                add(Severity.HIGH,
                    "database-privilege-superuser-equivalent",
                    "Redis ACL all/dangerous commands",
                    "The ACL user can run administrative/dangerous "
                    "commands (CONFIG, FLUSHALL, DEBUG, ...).",
                    eng="redis",
                    attribute=sorted(tokens & {"+@all", "allcommands",
                                               "+@dangerous",
                                               "+@admin"})[0])
            if tokens & {"~*", "allkeys", "&*", "allchannels"}:
                add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                    "Redis ACL wildcard key/channel pattern",
                    "The ACL user can access every key/channel, "
                    "not just its application's namespace.",
                    eng="redis", feature="~*/&*")
            if "nopass" in tokens:
                add(Severity.HIGH, "database-privilege-nopass",
                    "Redis ACL user with nopass",
                    "This user needs no password to authenticate.",
                    eng="redis")

        # --- Cassandra / MSSQL / Elasticsearch ---
        if _re_search(r"(?i)grant\s+all\s+permissions\s+on\s+all\s+"
                     r"keyspaces", line):
            add(Severity.HIGH,
                "database-privilege-superuser-equivalent",
                "Cassandra ALL PERMISSIONS ON ALL KEYSPACES",
                "The role controls every keyspace.",
                eng="cassandra", attribute="all-permissions")
        elif _re_search(r"(?i)grant\s+all\s+permissions\s+on\s+"
                       r"keyspace\b", line):
            add(Severity.MEDIUM, "database-privilege-database-all",
                "Cassandra ALL PERMISSIONS on a keyspace",
                "ALL includes ALTER/DROP/AUTHORIZE on the keyspace.",
                eng="cassandra")
        if _re_search(r"(?i)alter\s+server\s+role\s+"
                     r"(sysadmin|securityadmin|serveradmin)\s+add\s+"
                     r"member|grant\s+control\s+server\b", line):
            add(Severity.HIGH,
                "database-privilege-superuser-equivalent",
                "MSSQL sysadmin-equivalent membership",
                "sysadmin/CONTROL SERVER is full instance control, "
                "including OS command execution via xp_cmdshell.",
                eng="mssql", attribute="sysadmin")
        elif _re_search(r"(?i)alter\s+role\s+db_owner\s+add\s+member",
                       line):
            add(Severity.MEDIUM, "database-privilege-database-all",
                "MSSQL db_owner membership",
                "db_owner can drop/alter every object in the "
                "database.", eng="mssql", attribute="db_owner")
        if _re_search(r"(?i)[\"']cluster[\"']\s*:\s*\[\s*[\"']all[\"']",
                     line) or _re_search(
                         r"(?i)roles?\b[^\n]*\bsuperuser\b", line):
            add(Severity.HIGH,
                "database-privilege-superuser-equivalent",
                "Elasticsearch cluster-all/superuser role",
                "The role has full cluster control.",
                eng="elasticsearch", attribute="cluster-all")
        if _re_search(r"(?i)[\"']names[\"']\s*:\s*\[\s*[\"']\*[\"']"
                     r"[^\n]*[\"']privileges[\"']\s*:\s*\[\s*[\"']all",
                     line):
            add(Severity.MEDIUM, "database-privilege-wildcard-scope",
                "Elasticsearch all privileges on all indices",
                "The role can read/write/delete every index.",
                eng="elasticsearch", feature="indices:*")
    return _dedupe(findings)


# --------------------------------------------------------------------------
# NoSQL injection surface in provided query/application code
# --------------------------------------------------------------------------

_CODE_SANITIZERS = re.compile(
    r"(?i)\b(?:String|Number|parseInt|parseFloat|Boolean|ObjectId|"
    r"sanitize\w*|escape\w*|validate\w*|encodeURIComponent)\s*\(")
_REQUEST_VALUE = r"(?:req\.(?:body|query|params|headers)|request\." \
                 r"(?:json|args|form|data|values|get_json))"
_QUERY_CALL = r"(?:find|findOne|find_one|findOneAndUpdate|updateOne|" \
              r"update_one|deleteOne|delete_one|countDocuments|" \
              r"aggregate|replaceOne)"


def analyze_database_code(data: Any, *, source: str = "provided"
                          ) -> List[Finding]:
    """Analyse provided code for NoSQL injection surface (offline)."""
    lines, _ = _to_lines(data, source)
    return _code_lines(lines)


def _code_lines(lines: List[Line]) -> List[Finding]:
    area = "code"
    findings: List[Finding] = []
    for src, no, line in lines:
        if _is_comment(line):
            continue
        low = line.lower()
        if not any(t in low for t in (
                "find", "eval", "keys", "where", "regex",
                "query_string", "execute", "json.parse")):
            continue
        sanitized = bool(_CODE_SANITIZERS.search(line))

        def add(sev, pattern, title, desc, conf="LIKELY", eng="mongodb"):
            findings.append(_finding(
                sev, area, "database-nosql-injection-surface", title,
                desc, evidence=line, confidence=conf, source=src,
                line_no=no, engine=eng, pattern=pattern))

        if _re_search(rf"\.{_QUERY_CALL}\s*\(\s*{_REQUEST_VALUE}\b",
                     line) or _re_search(
                         rf"(?i)\b(?:filter|query|where|selector)\w*\s*"
                         rf"=\s*JSON\.parse\s*\(\s*{_REQUEST_VALUE}",
                         line):
            add(Severity.HIGH, "whole-object-passthrough",
                "Request object passed directly into database query",
                "The whole request object becomes the query, so a "
                "client can inject operators ($ne, $gt, $where) "
                "instead of scalar values.")
        elif not sanitized and _re_search(
                rf"\.{_QUERY_CALL}\s*\([^\n]*[:=]\s*{_REQUEST_VALUE}",
                line):
            add(Severity.HIGH, "operator-injection-field",
                "Request value used as query field without casting",
                "An uncast request value in a query field can be "
                "an operator object ({\"$ne\": null}) rather than "
                "the expected scalar, bypassing authentication "
                "checks. Cast with String()/Number() or validate.")
        if _re_search(r"\$where\b[^\n]*(?:\+|\$\{|%s|\.format\s*\()",
                     line):
            add(Severity.HIGH, "$where-concatenation",
                "$where built by string concatenation",
                "Server-side JavaScript ($where) is built from "
                "input by concatenation/interpolation: direct "
                "code injection into the database.")
        elif _re_search(r"\bdb\.eval\s*\(", line):
            add(Severity.HIGH, "db-eval",
                "db.eval server-side JavaScript execution",
                "db.eval executes JavaScript inside the database "
                "server.")
        if not sanitized and _re_search(
                r"\$regex\s*:\s*(?![\"'/])[\w$.]+", line):
            add(Severity.MEDIUM, "regex-injection",
                "$regex built from unvalidated input",
                "A user-controlled $regex enables regex injection "
                "and ReDoS against the collection.",
                conf="POSSIBLE")
        if _re_search(r"(?i)query_string\b[^\n]*(?:query\s*:\s*"
                     rf"(?:{_REQUEST_VALUE}|\w+\s*\+)|\+)", line):
            add(Severity.MEDIUM, "elasticsearch-query-string",
                "Elasticsearch query_string built from input",
                "Lucene query_string syntax from input allows "
                "query injection (field probing, wildcards).",
                conf="POSSIBLE", eng="elasticsearch")
        if _re_search(r"\.(?:eval|evalsha)\s*\([^\n]*(?:\+|req\.|"
                     r"request\.)", line):
            add(Severity.HIGH, "redis-eval-concatenation",
                "Redis Lua script built by concatenation",
                "A Lua script sent to Redis is built from input "
                "by concatenation: script injection.",
                eng="redis")
        if _re_search(r"\.keys\s*\(\s*['\"]\*['\"]\s*\)", line):
            add(Severity.MEDIUM, "redis-keys-star",
                "Redis KEYS * in application code",
                "KEYS * blocks the single-threaded server; use "
                "SCAN with a match pattern.", eng="redis")
        if _re_search(r"\.execute\s*\(\s*f[\"'][^\n]*\{", line) or \
                _re_search(r"(?i)\b(?:cql|session)\.execute\s*\([^\n]*"
                          r"(?:\+|%)\s*\w", line):
            add(Severity.HIGH, "query-string-concatenation",
                "Query built by string interpolation/concatenation",
                "The query text is interpolated instead of "
                "parameterised, allowing injection.",
                eng="cassandra")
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
            (backup_file and _re_search(
                r"(?i)https?://|publicly\s+accessible|public[- ]read|"
                r"\b200\s+ok\b|world[- ]readable", line))
            or _re_search(r"(?i)(?:s3://|gs://|bucket)[^.\n]*"
                         r"(?:backup|dump)[^.\n]*"
                         r"(?:public[- ]read|publicly|public\s+bucket|"
                         r"acl\s*[:=]\s*public)", line)
            or _re_search(r"(?i)(?:publicly\s+accessible|public)\s+"
                         r"(?:database\s+)?(?:backup|dump)", line))
        if public:
            add(Severity.HIGH, "database-public-backup",
                "Publicly accessible database backup",
                "The provided data indicates a database backup/dump "
                "is publicly accessible; backups usually contain the "
                "full dataset including credentials and PII.")
        elif backup_file and not _WEBROOT_RE.search(line) and \
                not _re_search(r"(?i)dump\s*(?:>|to)\b|mysqldump|pg_dump|"
                              r"mongodump", line):
            add(Severity.LOW, "database-backup-file-present",
                "Database backup file in provided listing",
                "A backup/dump file appears in the provided data; "
                "verify it is not web-accessible and is encrypted.",
                conf="POSSIBLE")

        if _re_search(r"(?i)unencrypted\s+(?:database\s+)?(?:backup|dump)|"
                     r"backup[_ -]?encryption\s*[:=]\s*" + _OFF + r"\b|"
                     r"(?:backup|dump)[^.\n]*encryption\s*[:=]\s*"
                     r"(?:none|off|disabled)\b", line):
            add(Severity.HIGH, "database-unencrypted-backup",
                "Unencrypted database backup",
                "Backups are unencrypted in the provided data; anyone "
                "who obtains a backup file has the full dataset.")
        elif _re_search(r"(?i)\b(?:mysqldump|pg_dump|mongodump|"
                       r"redis-cli\s+--rdb)\b[^.\n]*>\s*\S+", line) and \
                not _re_search(r"(?i)gpg|openssl\s+enc|encrypt", line):
            add(Severity.MEDIUM, "database-unencrypted-backup",
                "Plaintext dump written by backup command",
                "The backup command writes a plaintext dump with no "
                "encryption step in the provided data.",
                conf="POSSIBLE")

        creds = bool(
            _re_search(r"(?i)\b(?:mysqldump|pg_dump|mongodump|mysql|psql)"
                      r"\b[^.\n]*(?:\s-p\S+|--password\s*[:=]\s*\S+|"
                      r"\s-p\s+\S+)", line)
            or _re_search(r"(?i)PGPASSWORD\s*[:=]\s*\S+", line)
            or (mentions_backup and _re_search(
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
    # --- structured backup-job cross-checks (retention/encryption/...) ---
    doc = "\n".join(t for _, _, t in lines)
    if _re_search(r"(?i)backup|dump|restore", doc):
        settings: Dict[str, Tuple[str, Line]] = {}
        for entry in lines:
            if _is_comment(entry[2]):
                continue
            m = _re_match(r"\s*([\w.-]+)\s*[:=]\s*(.+)$", entry[2])
            if m:
                key = m.group(1).lower().replace("-", "_") \
                    .rsplit(".", 1)[-1]
                settings[key] = (_unquote_value(m.group(2)), entry)

        def setting(*names):
            for name in names:
                if name in settings:
                    return settings[name]
            return None

        def setting_int(*names):
            found = setting(*names)
            if not found:
                return None, None
            m = _re_search(r"-?\d+", found[0])
            return (int(m.group(0)) if m else None), found[1]

        def doc_add(sev, kind, title, desc, entry, conf="LIKELY"):
            findings.append(_finding(
                sev, area, kind, title, desc, evidence=entry[2],
                confidence=conf, source=entry[0], line_no=entry[1]))

        retention, retention_entry = setting_int(
            "backup_retention_days", "retention_days", "keep_days",
            "backup_keep_days")
        retention_raw = setting("backup_retention", "retention")
        if retention is not None and retention_entry is not None:
            if retention <= 0:
                doc_add(Severity.HIGH, "database-backup-no-retention",
                        "Backup retention is zero",
                        "Retention of zero days means no usable "
                        "backup history is kept.", retention_entry)
            elif retention > 2555:
                doc_add(Severity.LOW,
                        "database-backup-excessive-retention",
                        "Excessive backup retention",
                        f"Backups are retained {retention} days; "
                        "long-lived copies multiply PII/credential "
                        "exposure and usually exceed policy.",
                        retention_entry, conf="POSSIBLE")
        elif retention_raw and retention_raw[0].lower() in (
                "none", "disabled", "off", "0"):
            doc_add(Severity.HIGH, "database-backup-no-retention",
                    "Backup retention disabled",
                    "Retention is disabled/none, so no backup "
                    "history is kept.", retention_raw[1])
        generations, gen_entry = setting_int(
            "backup_keep_last", "keep_last", "backup_generations",
            "generations")
        if generations is not None and generations <= 1 \
                and gen_entry is not None:
            doc_add(Severity.MEDIUM, "database-backup-single-generation",
                    "Only one backup generation kept",
                    "A single generation means one corrupt/encrypted "
                    "backup leaves nothing to restore.", gen_entry)

        encryption = setting("backup_encryption", "encryption",
                             "backup_encrypted", "encrypted")
        encryption_off = bool(encryption) and encryption[0].lower() \
            .split()[0] in ("disabled", "off", "false", "no", "none",
                            "0") if encryption else False
        key_value = setting("backup_encryption_key", "encryption_key",
                            "backup_key")
        if key_value and key_value[0].lower() not in (
                "", "kms", "vault", "hsm", "env", "environment",
                "secret-store", "[redacted]") and not \
                key_value[0].lower().startswith(
                    ("${", "{{", "<", "kms:", "kms/", "vault:",
                     "vault/", "env:", "arn:")):
            doc_add(Severity.HIGH, "database-backup-key-colocated",
                    "Backup encryption key stored with backup config",
                    "The encryption key itself (redacted in "
                    "evidence) sits in the provided backup config, "
                    "so whoever gets the config/backups can decrypt "
                    "them. Keep keys in a KMS/secret store.",
                    key_value[1])
        key_location = setting("backup_key_location", "key_location",
                               "encryption_key_location")
        if key_location and _re_search(
                r"(?i)same|bucket|backup|local|config|alongside",
                key_location[0]):
            doc_add(Severity.HIGH, "database-backup-key-colocated",
                    "Backup encryption key co-located with backups",
                    "The key is stored with/alongside the backups, "
                    "defeating encryption at rest.", key_location[1])
        cipher = setting("backup_cipher", "cipher", "encryption_cipher",
                         "backup_encryption_algorithm")
        if cipher and _re_search(r"(?i)\becb\b|\bdes\b|\b3des\b|"
                                r"\brc4\b|\bmd5\b", cipher[0]):
            doc_add(Severity.MEDIUM, "database-backup-weak-encryption",
                    "Weak backup encryption cipher/mode",
                    f"Cipher/mode '{cipher[0]}' is weak (ECB leaks "
                    "plaintext structure; DES/RC4 are broken). Use "
                    "AES-256-GCM or equivalent.", cipher[1])

        copies, copies_entry = setting_int("backup_copies", "copies",
                                           "copy_count")
        if copies is not None and copies <= 1 \
                and copies_entry is not None:
            doc_add(Severity.MEDIUM, "database-backup-single-copy",
                    "Single backup copy",
                    "One copy is a single point of failure (host "
                    "loss/ransomware takes data and backup).",
                    copies_entry)
        destination = setting("backup_destination", "destination",
                              "backup_location", "backup_target")
        if destination and _re_search(
                r"(?i)^(?:local|same[- ]?(?:host|server|disk)|"
                r"localhost)\b", destination[0]):
            doc_add(Severity.MEDIUM, "database-backup-single-copy",
                    "Backups kept only on the same host",
                    "Backups on the same host/disk as the database "
                    "do not survive host compromise or loss.",
                    destination[1])

        immutable = setting("backup_immutable", "immutable",
                            "object_lock", "backup_object_lock")
        if immutable and immutable[0].lower() in (
                "false", "no", "off", "disabled", "0"):
            doc_add(Severity.MEDIUM, "database-backup-deletable",
                    "Backups are not immutable",
                    "Without immutability/object-lock, ransomware "
                    "or a compromised backup account can delete "
                    "the backups before encrypting the database.",
                    immutable[1])

        restore_tested = setting("restore_tested",
                                 "backup_restore_tested",
                                 "restore_test")
        if restore_tested and restore_tested[0].lower() in (
                "false", "no", "never", "off", "0"):
            doc_add(Severity.MEDIUM, "database-backup-restore-untested",
                    "Backup restores are not tested",
                    "Untested backups frequently fail when needed "
                    "(corrupt, incomplete, missing keys).",
                    restore_tested[1])
        restore_age, restore_entry = setting_int(
            "last_restore_test_age_days", "restore_test_age_days")
        if restore_age is not None and restore_age > 180 \
                and restore_entry is not None:
            doc_add(Severity.MEDIUM, "database-backup-restore-untested",
                    "Backup restore test is stale",
                    f"Last restore test was {restore_age} days ago.",
                    restore_entry)

        age, age_entry = setting_int("last_backup_age_days",
                                     "backup_age_days",
                                     "last_successful_backup_age_days")
        if age is not None and age > 7 and age_entry is not None:
            doc_add(Severity.HIGH if age > 30 else Severity.MEDIUM,
                    "database-backup-stale",
                    "Last successful backup is stale",
                    f"The last successful backup is {age} days "
                    "old; recovery would lose that much data.",
                    age_entry)
        failures, failures_entry = setting_int(
            "backup_consecutive_failures", "consecutive_failures",
            "backup_failures")
        if failures is not None and failures >= 3 \
                and failures_entry is not None:
            doc_add(Severity.HIGH, "database-backup-stale",
                    "Repeated backup failures",
                    f"{failures} consecutive backup failures in "
                    "the provided data.", failures_entry)
        status = setting("backup_status", "last_backup_status")
        if status and status[0].lower() in ("failed", "failure",
                                            "error"):
            doc_add(Severity.HIGH, "database-backup-stale",
                    "Last backup failed",
                    "The provided data shows the last backup job "
                    "failed.", status[1])

        # Combo: unencrypted + exposed/long-retained.
        exposed = bool(_re_search(
            r"(?i)https?://[^\s]*(?:backup|dump)|publicly\s+accessible|"
            r"public[- ]read|/var/www|public_html|wwwroot", doc))
        long_retention = retention is not None and retention > 365
        if encryption_off and encryption and (exposed or long_retention):
            doc_add(Severity.CRITICAL,
                    "database-backup-unencrypted-exposed",
                    "Unencrypted backups exposed/long-retained",
                    "Backups are unencrypted and also "
                    + ("publicly/web accessible" if exposed else
                       "retained for over a year")
                    + ", so the full dataset is readable by anyone "
                    "who obtains a copy.", encryption[1])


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
                        "config, scan/banner data, query logs, "
                        "backup data, grants/role dumps and code "
                        "(observed tier, offline, no DB connection)",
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
    "privileges": r"grant\s|show grants|rolsuper|sysadmin|"
                  r"all permissions|pg_execute_server_program",
    "code": r"findone|find_one|req\.body|\$where|collection\.find|"
            r"query_string",
}


def _finalize(findings: List[Finding], lines: List[Line],
              sources: List[str], errors: List[str],
              graph_summary: Optional[Dict[str, Any]] = None
              ) -> DatabaseResult:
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
                          if _re_search(pat, doc)],
        "sources": list(sources),
        "tier": TIER,
        "by_tier": dict(Counter(f.tier for f in unique)),
        "privilege_graph": graph_summary or {},
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
    }
    return DatabaseResult(findings=unique, summary=summary,
                          errors=errors, sources=sources)


def _analyze_lines(lines: List[Line], sources: List[str],
                   errors: List[str]) -> DatabaseResult:
    findings = (_config_lines(lines) + _exposure_lines(lines) +
                _query_log_lines(lines) + _backup_lines(lines) +
                _privilege_lines(lines) + _code_lines(lines))
    # Privilege graph: transitive paths are tier ``simulated`` with a
    # grant citation per hop; direct grants stay ``observed`` above.
    graph_findings, graph_summary = _analyze_graph_lines(
        lines, redact=redact_text)
    return _finalize(findings + graph_findings, lines, sources, errors,
                     graph_summary)


def discover_database_corpus(corpus, *, events=()):
    """Corpus discovery over database snapshots + activity
    aggregates (app.database_diff, corpus-seeded offline,
    provided data only, never connects to a database)."""
    from .database_diff import discover_database_corpus as _d
    return _d(corpus, events=events)


def analyze_database_differential(baseline, current):
    """Snapshot differential between two database corpora
    (app.database_diff)."""
    from .database_diff import analyze_database_differential as _d
    return _d(baseline, current)


discover_instance_corpus = discover_database_corpus
analyze_instance_differential = analyze_database_differential

_CORPUS_KEYS = ("database_corpus", "instance_corpus",
                "database_snapshots", "instance_snapshots")
_AGGREGATE_KEYS = ("database_activity_aggregates",
                   "activity_aggregates")
_BASELINE_KEYS = ("database_baseline_snapshot", "baseline_snapshot")
_CURRENT_KEYS = ("database_current_snapshot", "current_snapshot")


def analyze_database(data: Any, *, database_corpus: Any = None,
                     database_activity_aggregates: Any = None,
                     database_baseline_snapshot: Any = None,
                     database_current_snapshot: Any = None
                     ) -> DatabaseResult:
    """Analyse a provided bundle.

    Accepted shapes: raw config/log/scan text, a JSON string, or a
    dict/list (nested keys flattened to ``path.key = value`` lines;
    multiline string values treated as export text).  Section keys
    such as ``config``, ``scan``, ``query_log`` and ``backup`` are
    recognised but not required -- detectors key off content.
    Wave 35 bundle keys (``database_corpus``,
    ``database_activity_aggregates``,
    ``database_baseline_snapshot``/``database_current_snapshot``,
    or matching kwargs) route to corpus discovery/differential
    additively; corpus keys are consumed, never flattened.
    """
    bundle = dict(data) if isinstance(data, dict) else {}
    corpus = database_corpus
    aggregates = database_activity_aggregates
    baseline = database_baseline_snapshot
    current = database_current_snapshot
    for key in _CORPUS_KEYS:
        if corpus is None and bundle.get(key):
            corpus = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _AGGREGATE_KEYS:
        if aggregates is None and bundle.get(key):
            aggregates = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _BASELINE_KEYS:
        if baseline is None and bundle.get(key) is not None:
            baseline = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if current is None and bundle.get(key) is not None:
            current = bundle.pop(key)
        else:
            bundle.pop(key, None)
    remaining = bundle if isinstance(data, dict) else data
    lines, errors = _to_lines(remaining, "provided")
    result = _analyze_lines(lines, ["provided"], errors)
    extra = []
    if corpus:
        findings, discovery = discover_database_corpus(
            corpus, events=aggregates or ())
        extra.extend(findings)
        result.summary["discovery"] = discovery
    if baseline is not None and current is not None:
        findings, differential = analyze_database_differential(
            baseline, current)
        extra.extend(findings)
        result.summary["differential"] = differential
    if extra:
        result.findings = _dedupe(result.findings + extra)
        result.findings.sort(
            key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                           str(f.metadata.get("area")),
                           str(f.metadata.get("kind"))))
        result.summary["findings"] = len(result.findings)
        result.summary["by_severity"] = dict(Counter(
            f.severity.value for f in result.findings))
    return result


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
                "scan/banner data, query logs, backup data, "
                "grants/role dumps and code (observed tier, "
                "offline)")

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
