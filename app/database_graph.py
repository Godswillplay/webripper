"""Database privilege graph over operator-provided dumps only.

Ingests provided SHOW GRANTS / pg_roles / MongoDB role / MySQL grant /
MSSQL / Oracle / Snowflake-style dumps, Redis ACL users and
Elasticsearch role definitions (text lines, inline JSON, or flattened
``path.key = value`` records from a JSON bundle) and builds a bounded
typed graph on :mod:`app.graph_engine`: principals/roles/schemas/
objects as nodes; ``grant``/``member``/``own``/``execute`` edges, each
carrying the redacted grant line that produced it as its citation.

Path conclusions (a principal reaching superuser/DBA/read-all/OS-exec/
GRANT-option capability through role membership) are tier
``simulated`` -- inferred from the provided dump, never verified
against a live database.  Direct grants are already reported as
``observed`` by the privilege lane, so generic path findings are only
emitted for transitive (multi-hop) paths, plus direct OS-exec grants
(xp_cmdshell / untrusted language) that no other check covers.
Absence findings (audit logging, masking) are ``POSSIBLE`` and gated
on a recognisable dump, since a partial export explains an absence.
Nothing connects anywhere; credentials in citations are redacted.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import regex_prefilter as _rp
from .forensics import redact_text as _forensics_redact
from .graph_engine import Graph
from .models import Finding, Severity

# Per-line detector patterns go through the mandatory-literal
# prefilter (app.regex_prefilter): absent keyword => regex skipped.
_re_search = _rp.search
_re_match = _rp.match
_re_sub = _rp.sub

MAX_GRAPH_NODES = 10_000
MAX_GRAPH_EDGES = 50_000
MAX_PATH_FINDINGS_PER_CHECK = 50
MAX_GRAPH_FINDINGS = 300
EVIDENCE_CHARS = 400

_CAPS = ("superuser", "dba", "read-all", "os-exec", "grant-option")
_CAP_CHECK = {cap: f"database.privilege_path_{cap.replace('-', '_')}"
              for cap in _CAPS}
_CAP_SEVERITY = {"superuser": Severity.CRITICAL, "os-exec": Severity.CRITICAL,
                 "dba": Severity.HIGH, "read-all": Severity.HIGH,
                 "grant-option": Severity.HIGH}
_CAP_LABEL = {"superuser": "superuser", "dba": "DBA/admin",
              "read-all": "read-all-data", "os-exec": "OS command execution",
              "grant-option": "GRANT/ADMIN OPTION escalation"}

_DEFS = [
    ("privilege_path_superuser", "Transitive path to superuser", "critical",
     "simulated", "A principal reaches superuser-equivalent privilege "
     "through role membership/grants in the provided dump."),
    ("privilege_path_dba", "Transitive path to DBA/admin", "high",
     "simulated", "A principal reaches DBA/database-admin privilege "
     "through role membership/grants."),
    ("privilege_path_read_all", "Transitive path to read-all-data", "high",
     "simulated", "A principal reaches read access to all data "
     "(any-database/any-table/file-read) through grants."),
    ("privilege_path_os_exec", "Path to OS command execution", "critical",
     "simulated", "A principal reaches OS execution (xp_cmdshell, "
     "COPY TO PROGRAM/pg_execute_server_program, untrusted language/"
     "extension, Redis MODULE) through grants."),
    ("privilege_path_grant_option", "GRANT/ADMIN OPTION escalation path",
     "high", "simulated", "A principal can re-grant privileges/roles "
     "onward (GRANT/ADMIN OPTION, CREATEROLE, security-admin)."),
    ("privilege_choke_point", "Privilege-graph choke point", "medium",
     "simulated", "Removing one intermediate role disconnects several "
     "principals from privileged capability."),
    ("privilege_public_path", "PUBLIC reaches privileged capability",
     "high", "simulated", "A grant TO PUBLIC gives every current and "
     "future role a path to privileged capability."),
    ("rls_policy_gap", "Row-level-security policy gap", "high", "observed",
     "RLS disabled/absent on a listed table or a permissive "
     "USING (true) policy in the provided dump."),
    ("masking_policy_gap", "Data-masking policy gap", "medium", "observed",
     "Masking disabled, or sensitive columns listed with no masking/"
     "redaction policy in the provided dump."),
    ("audit_logging_absent", "Audit logging absent from dump", "medium",
     "observed", "A recognisable privilege dump with no audit-logging "
     "marker (pgaudit/audit_log/server audit/...); POSSIBLE."),
    ("audit_logging_disabled", "Audit logging explicitly disabled",
     "high", "observed", "Audit logging is turned off in provided data."),
    ("tde_disabled", "Transparent data encryption disabled", "high",
     "observed", "TDE / encryption-at-rest explicitly disabled."),
    ("tde_key_colocated", "TDE key stored with the data", "high",
     "observed", "Encryption key location is local/same-host instead "
     "of a KMS/HSM/external keystore."),
    ("redis_acl_privilege", "Redis ACL excessive privilege", "high",
     "observed", "Redis ACL user with all/dangerous commands, MODULE/"
     "CONFIG, or wildcard keys plus read commands."),
    ("elasticsearch_role_depth", "Elasticsearch role-depth path", "high",
     "simulated", "An Elasticsearch user reaches privileged capability "
     "through nested role/run_as depth."),
    ("extension_os_exec", "Untrusted extension/language OS execution",
     "critical", "observed", "Untrusted procedural language/extension "
     "(plpythonu/plperl) created or granted."),
    ("ownership_escalation", "Ownership-based privilege escalation",
     "high", "observed", "Ownership of a database/account transferred "
     "to a role/principal, conferring admin over it."),
    ("graph_truncated", "Privilege graph truncated at bounds", "info",
     "observed", "Node/edge caps were hit; path analysis covers a "
     "partial graph and says so."),
]
CHECK_DEFS = tuple(
    {"id": f"database.{name}", "lane": "database", "title": title,
     "severity": sev, "tier": tier, "description": desc}
    for name, title, sev, tier, desc in _DEFS)
CHECK_IDS = tuple(d["id"] for d in CHECK_DEFS)
_DEF_BY_ID = {d["id"]: d for d in CHECK_DEFS}
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW,
        "info": Severity.INFO}

_REMEDIATION = ("Apply least privilege: break transitive role chains to "
                "superuser/DBA/read-all/OS-exec capability, scope grants "
                "to the schemas/objects needed, drop GRANT/ADMIN OPTION, "
                "enable RLS/masking/audit logging, and keep TDE keys in "
                "a KMS/HSM separate from the data.")

_SECRET_RES = (
    (re.compile(r"(?i)\b(identified\s+by|password)\s*\(?\s*"
                r"('[^']*'|\"[^\"]*\")"), r"\1 [redacted]"),
    (re.compile(r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|secret|"
                r"token|requirepass)[\"']?)(\s*[:=]\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"), r"\1\2[redacted]"),
    (re.compile(r"(?<=\s)[><][^\s]+(?=\s|$)"), "[redacted]"),
)


def _default_redact(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    text = str(value or "")[:65536]
    for pattern, repl in _SECRET_RES:
        text = pattern.sub(repl, text)
    return _forensics_redact(text, max_chars)


# Known privileged roles per engine: role name -> capabilities it confers.
_PRIVILEGED_ROLES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "postgresql": {
        "pg_execute_server_program": ("os-exec", "superuser"),
        "pg_write_server_files": ("os-exec", "dba"),
        "pg_read_server_files": ("read-all",),
        "pg_write_all_data": ("dba", "read-all"),
        "pg_read_all_data": ("read-all",),
        "pg_read_all_settings": ("read-all",),
    },
    "oracle": {
        "dba": ("dba", "superuser"), "sysdba": ("superuser", "os-exec"),
        "sysoper": ("dba",), "sysasm": ("dba",),
        "select_catalog_role": ("read-all",),
        "execute_catalog_role": ("dba",),
    },
    "snowflake": {
        "accountadmin": ("superuser", "grant-option"),
        "securityadmin": ("dba", "grant-option"),
        "useradmin": ("grant-option",), "sysadmin": ("dba",),
        "orgadmin": ("superuser",),
    },
    "mssql": {
        "sysadmin": ("superuser", "os-exec"),
        "securityadmin": ("dba", "grant-option"),
        "serveradmin": ("dba",), "db_owner": ("dba",),
        "db_securityadmin": ("grant-option",),
    },
    "mongodb": {
        "root": ("superuser",), "__system": ("superuser",),
        "clusteradmin": ("dba",), "dbadminanydatabase": ("dba",),
        "useradminanydatabase": ("dba", "grant-option"),
        "readanydatabase": ("read-all",),
        "readwriteanydatabase": ("read-all", "dba"),
        "backup": ("read-all",), "restore": ("dba",),
    },
    "elasticsearch": {"superuser": ("superuser",)},
    "cassandra": {},
}
_UNTRUSTED_LANGS = {"plpythonu", "plpython3u", "plperlu", "plperl",
                    "plpython", "pljava", "plr", "plv8"}
_AUDIT_MARKERS = re.compile(
    r"(?i)pgaudit|audit_log|auditlog|server[_ ]audit|audit[_ ]trail|"
    r"audit[_ ]policy|xpack\.security\.audit|audit[_ ]enabled|"
    r"audit[_ ]destination|general_log|log_statement\s*=\s*'?all")
_AUDIT_DISABLED = re.compile(
    r"(?i)(pgaudit\.log\s*=\s*'?none|audit_log\s*[:=]\s*(off|false|none|0)|"
    r"audit[_ ]?enabled\s*[:=]\s*(false|off|no)|noaudit\b|"
    r"audit[_ ]trail\s*[:=]\s*none|server[_ ]audit\s*[:=]\s*"
    r"(disabled|off|false))")
_MASKING_MARKERS = re.compile(
    r"(?i)masking|redaction[_ ]policy|dynamic[_ ]data[_ ]masking\s*[:=]\s*"
    r"(enabled|true|on)")
_SENSITIVE_COLS = re.compile(
    r"(?i)\b(ssn|social_security|credit_card|card_number|cvv|"
    r"password_hash|passport|bank_account|iban)\b")


def _clean_name(raw: Any) -> str:
    name = str(raw or "").strip().strip("`\"'[]();,")
    return name[:128]


class _Builder:
    def __init__(self, redact: Callable[..., str],
                 max_nodes: int, max_edges: int) -> None:
        self.graph = Graph(max_nodes=max_nodes, max_edges=max_edges)
        self.redact = redact
        self.principals: Set[str] = set()
        self.roles: Set[str] = set()
        self.engines: Set[str] = set()
        self.dump_lines = 0
        self.es_context = False
        self.findings: List[Finding] = []
        self._seen_findings: Set[Tuple[str, str, str]] = set()

    # -- node helpers -----------------------------------------------------
    def identity(self, engine: str, name: str, *, principal: bool = False,
                 role: bool = False) -> str:
        name = _clean_name(name)
        node = f"{engine}:{name}"
        self.engines.add(engine)
        self.graph.add_node(
            node, type="role" if role and not principal else "principal",
            label=name, attrs={"engine": engine})
        if principal:
            self.principals.add(node)
        if role:
            self.roles.add(node)
        # Known privileged role names confer capabilities directly.
        caps = _PRIVILEGED_ROLES.get(engine, {}).get(name.lower(), ())
        for cap in caps:
            self.cap_edge(node, engine, cap,
                          f"{name} is a known {engine} privileged role")
        return node

    def obj(self, engine: str, name: str, kind: str = "object") -> str:
        name = _clean_name(name)
        node = f"obj:{engine}:{name}"
        self.graph.add_node(node, type=kind, label=name,
                            attrs={"engine": engine})
        return node

    def cap_edge(self, src: str, engine: str, cap: str, citation: str,
                 kind: str = "grant") -> None:
        target = f"cap:{engine}:{cap}"
        self.graph.add_node(target, type="capability", label=cap,
                            attrs={"engine": engine, "capability": cap})
        self.graph.add_edge(src, target, kind,
                            attrs={"capability": cap, "engine": engine},
                            citation=self.redact(citation))

    def edge(self, src: str, dst: str, kind: str, citation: str,
             **attrs: Any) -> None:
        self.graph.add_edge(src, dst, kind, attrs=attrs,
                            citation=self.redact(citation))

    def finding(self, check_id: str, title: str, description: str, *,
                evidence: str = "", confidence: str = "LIKELY",
                source: str = "", line_no: int = 0,
                severity: Optional[Severity] = None,
                tier: Optional[str] = None, **meta: Any) -> None:
        key = (check_id, str(meta.get("attribute", "")),
               self.redact(evidence)[:200])
        if key in self._seen_findings or \
                len(self.findings) >= MAX_GRAPH_FINDINGS:
            return
        self._seen_findings.add(key)
        definition = _DEF_BY_ID[check_id]
        metadata: Dict[str, Any] = {
            "tier": tier or definition["tier"], "mode_lane": "database",
            "kind": check_id.replace(".", "-").replace("_", "-"),
            "check_id": check_id, "area": "privileges",
            "source": source, "line": line_no}
        metadata.update(meta)
        self.findings.append(Finding(
            severity=severity or _SEV[definition["severity"]],
            category="database", title=title, description=description,
            evidence=self.redact(evidence), file_path=source,
            line_number=line_no, confidence=confidence,
            metadata=metadata, tier=metadata["tier"],
            remediation=_REMEDIATION))


# ---------------------------------------------------------------------------
# Structured (flattened / inline JSON) records
# ---------------------------------------------------------------------------

def _tree_from_flat(lines: Sequence[Tuple[str, int, str]]) -> Any:
    """Rebuild nested structure from ``a[0].b = v`` flattened lines."""
    root: Dict[str, Any] = {}
    budget = [20000]
    for _src, _no, line in lines:
        m = _re_match(r"^([\w.\[\]]+)\s*=\s*(.*)$", line.strip())
        if not m or ("." not in m.group(1) and "[" not in m.group(1)):
            continue
        if budget[0] <= 0:
            break
        budget[0] -= 1
        segments: List[Any] = []
        for part in m.group(1).split(".")[:12]:
            name = _re_match(r"^(\w*)((?:\[\d+\])*)$", part)
            if not name:
                segments = []
                break
            if name.group(1):
                segments.append(name.group(1))
            segments.extend(int(i) for i in
                            re.findall(r"\[(\d+)\]", name.group(2)))
        if not segments:
            continue
        cursor: Any = root
        for seg, nxt in zip(segments, segments[1:] + [None]):
            want_list = isinstance(nxt, int)
            if isinstance(seg, int):
                while len(cursor) <= seg:
                    cursor.append([] if want_list else {})
                if nxt is None:
                    cursor[seg] = m.group(2).strip()
                else:
                    if not isinstance(cursor[seg], (dict, list)):
                        cursor[seg] = [] if want_list else {}
                    cursor = cursor[seg]
            else:
                if nxt is None:
                    cursor[seg] = m.group(2).strip()
                else:
                    if not isinstance(cursor.get(seg), (dict, list)):
                        cursor[seg] = [] if want_list else {}
                    cursor = cursor[seg]
    return root


def _as_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value[:2000]
    if value in (None, ""):
        return []
    return [value]


def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in ("t", "true", "yes", "1", "on")


def _walk_records(b: _Builder, node: Any, citation: str,
                  depth: int = 0) -> None:
    """Interpret user/role/grant records from a provided export tree."""
    if depth > 10 or node is None:
        return
    if isinstance(node, list):
        for item in node[:2000]:
            _walk_records(b, item, citation, depth + 1)
        return
    if not isinstance(node, dict):
        return
    keys = {str(k).lower(): k for k in node}

    def get(*names: str) -> Any:
        for name in names:
            if name in keys:
                return node[keys[name]]
        return None

    user = get("user", "username", "principal", "grantee", "login")
    role = get("role", "rolename", "role_name")
    roles = get("roles", "member_of", "memberof", "inheritedroles",
                "inherited_roles")
    cluster = get("cluster")
    indices = get("indices")
    run_as = get("run_as", "runas", "impersonate")
    privileges = get("privileges", "privilege", "actions", "permissions")
    grant_option = _truthy(get("grant_option", "grantoption",
                               "admin_option", "with_grant_option"))

    if cluster is not None or indices is not None or run_as is not None:
        engine = "elasticsearch"
        name = _clean_name(role or user or "role")
        src = b.identity(engine, name, role=bool(role),
                         principal=bool(user and not role))
        b.dump_lines += 1
        for priv in _as_list(cluster):
            if str(priv).lower() in ("all", "manage_security",
                                     "manage"):
                b.cap_edge(src, engine,
                           "superuser" if str(priv).lower() == "all"
                           else "dba", citation)
        for idx in _as_list(indices):
            if isinstance(idx, dict):
                names = [str(n) for n in _as_list(
                    idx.get("names") or idx.get("name"))]
                privs = [str(p).lower() for p in _as_list(
                    idx.get("privileges") or idx.get("privilege"))]
                if "*" in names and set(privs) & {"all", "read",
                                                  "view_index_metadata"}:
                    b.cap_edge(src, engine, "read-all", citation)
                if "*" in names and "all" in privs:
                    b.cap_edge(src, engine, "dba", citation)
        for target in _as_list(run_as):
            dst = b.identity(engine, _clean_name(target), role=True)
            b.edge(src, dst, "member", citation, via="run_as")
    elif user is not None and roles is not None:
        engine = "mongodb" if any(
            isinstance(r, dict) and "db" in
            {str(k).lower() for k in r} for r in _as_list(roles)) \
            else ("elasticsearch" if b.es_context else "generic")
        src = b.identity(engine, _clean_name(user), principal=True)
        b.dump_lines += 1
        for entry in _as_list(roles):
            if isinstance(entry, dict):
                rname = entry.get("role") or entry.get("name")
                rdb = str(entry.get("db") or "")
            else:
                rname, rdb = entry, ""
            if not rname:
                continue
            dst = b.identity(engine, _clean_name(rname), role=True)
            b.edge(src, dst, "member", citation)
            if engine == "mongodb" and str(rname) == "readWrite" \
                    and rdb == "admin":
                b.cap_edge(dst, engine, "grant-option", citation)
    elif role is not None and (roles is not None or privileges is not None):
        engine = "mongodb"
        src = b.identity(engine, _clean_name(role), role=True)
        b.dump_lines += 1
        for entry in _as_list(roles):
            rname = entry.get("role") if isinstance(entry, dict) else entry
            if rname:
                dst = b.identity(engine, _clean_name(rname), role=True)
                b.edge(src, dst, "member", citation)
        priv_text = json.dumps(privileges, default=str).lower() \
            if privileges is not None else ""
        if "anyaction" in priv_text and "anyresource" in priv_text:
            b.cap_edge(src, engine, "superuser", citation)
    elif user is not None and (role is not None or privileges is not None):
        engine = "generic"
        src = b.identity(engine, _clean_name(user), principal=True)
        b.dump_lines += 1
        if role:
            dst = b.identity(engine, _clean_name(role), role=True)
            b.edge(src, dst, "member", citation)
        scope = str(get("object", "scope", "resource", "database") or "")
        for priv in _as_list(privileges):
            _generic_privilege(b, engine, src, str(priv), scope,
                               grant_option, citation)
        if grant_option:
            b.cap_edge(src, engine, "grant-option", citation)
    for value in node.values():
        if isinstance(value, (dict, list)):
            _walk_records(b, value, citation, depth + 1)


def _generic_privilege(b: _Builder, engine: str, src: str, priv: str,
                       scope: str, grant_option: bool,
                       citation: str) -> None:
    p = priv.strip().upper()
    global_scope = scope.strip() in ("*.*", "*", "ALL", "ACCOUNT", "")
    if p in ("ALL", "ALL PRIVILEGES", "SUPERUSER", "SYSDBA") \
            and global_scope:
        b.cap_edge(src, engine, "superuser", citation)
    elif p in ("SELECT ANY TABLE", "READ ANY", "FILE") or \
            (p == "SELECT" and scope.strip() in ("*.*", "*")):
        b.cap_edge(src, engine, "read-all", citation)
    elif p in ("DBA", "CONTROL SERVER", "ACCOUNTADMIN"):
        b.cap_edge(src, engine, "dba", citation)
    elif scope:
        b.edge(src, b.obj(engine, scope), "grant", citation,
               privilege=p[:64])


# ---------------------------------------------------------------------------
# Line parsers per engine
# ---------------------------------------------------------------------------

def _mysql_grant(b: _Builder, line: str, src: str, no: int) -> bool:
    m = _re_match(r"(?i)\s*grant\s+(.+?)\s+on\s+(\S+)\s+to\s+(.+)$", line)
    if not m:
        return False
    privs_raw, scope, grantee = m.groups()
    # PostgreSQL object grants share the shape; MySQL has @host or *.* /
    # db.* scopes and no TABLE/SCHEMA/DATABASE keyword.
    if _re_match(r"(?i)(table|schema|database|function|sequence|language|"
                r"all\s+(tables|sequences|functions))\b", scope) or \
            _re_search(r"(?i)\bon\s+(table|schema|database|function|"
                      r"sequence|language|all)\b", line):
        return False
    user_m = _re_search(r"'([^']*)'\s*@\s*'([^']*)'", grantee)
    if user_m:
        name = f"{user_m.group(1)}@{user_m.group(2)}"
        grantee_node = b.identity("mysql", name, principal=True)
    else:
        name = _clean_name(grantee.split()[0]) if grantee.split() else ""
        if not name:
            return True
        grantee_node = b.identity("mysql", name, role=True)
    privs = [_re_sub(r"\s*\(.*\)\s*$", "", p).strip().upper()
             for p in re.split(r",(?![^()]*\))", privs_raw)]
    scope_clean = scope.strip("`\"';")
    global_scope = scope_clean in ("*.*", "*")
    grant_option = bool(_re_search(r"(?i)with\s+grant\s+option", line))
    b.dump_lines += 1
    if global_scope:
        if any(p in ("ALL", "ALL PRIVILEGES", "SUPER") for p in privs):
            b.cap_edge(grantee_node, "mysql", "superuser", line)
        if any(p in ("ALL", "ALL PRIVILEGES", "SELECT", "FILE")
               for p in privs):
            b.cap_edge(grantee_node, "mysql", "read-all", line)
        if any(p in ("CREATE USER", "ROLE_ADMIN", "GRANT OPTION")
               for p in privs) or grant_option:
            b.cap_edge(grantee_node, "mysql", "grant-option", line)
        if "FILE" in privs:
            b.edge(grantee_node, b.obj("mysql", "server-filesystem"),
                   "grant", line, privilege="FILE")
    else:
        b.edge(grantee_node, b.obj("mysql", scope_clean, "schema"),
               "grant", line, privilege=",".join(privs)[:96])
        if grant_option:
            # Scoped grant option only re-grants scoped privileges:
            # an object edge, not an escalation capability (trap-safe).
            b.edge(grantee_node, b.obj("mysql", scope_clean, "schema"),
                   "grant", line, privilege="GRANT OPTION (scoped)")
    return True


def _role_grant(b: _Builder, line: str) -> bool:
    """GRANT 'role' TO 'user'@'host' [WITH ADMIN OPTION] (MySQL)."""
    m = _re_match(r"(?i)\s*grant\s+'([^']+)'\s+to\s+'([^']*)'\s*@\s*"
                 r"'([^']*)'(.*)$", line)
    if not m:
        m2 = _re_match(r"(?i)\s*grant\s+'([^']+)'\s+to\s+'([^']+)'(.*)$",
                      line)
        if not m2:
            return False
        role_name, grantee, rest = m2.group(1), m2.group(2), m2.group(3)
        dst = b.identity("mysql", role_name, role=True)
        src = b.identity("mysql", grantee, role=True)
    else:
        dst = b.identity("mysql", m.group(1), role=True)
        src = b.identity("mysql", f"{m.group(2)}@{m.group(3)}",
                         principal=True)
        rest = m.group(4)
    b.edge(src, dst, "member", line)
    b.dump_lines += 1
    if _re_search(r"(?i)with\s+admin\s+option", rest):
        b.cap_edge(src, "mysql", "grant-option", line)
    return True


def _snowflake(b: _Builder, line: str, src: str, no: int) -> bool:
    m = _re_match(r"(?i)\s*grant\s+role\s+([\w.\"]+)\s+to\s+"
                 r"(user|role)\s+([\w.\"]+)", line)
    if m:
        dst = b.identity("snowflake", m.group(1), role=True)
        src_node = b.identity("snowflake", m.group(3),
                              principal=m.group(2).lower() == "user",
                              role=m.group(2).lower() == "role")
        b.edge(src_node, dst, "member", line)
        b.dump_lines += 1
        return True
    m = _re_match(r"(?i)\s*grant\s+ownership\s+on\s+"
                 r"(account|database|schema|table|warehouse)\s+([\w.\"]+)"
                 r"\s+to\s+(?:role\s+)?([\w.\"]+)", line)
    if m:
        kind, obj_name, owner = m.groups()
        owner_node = b.identity("snowflake", owner, role=True)
        b.edge(owner_node,
               b.obj("snowflake", obj_name, "schema"), "own", line)
        b.dump_lines += 1
        if kind.lower() in ("account", "database"):
            b.cap_edge(owner_node, "snowflake", "dba", line, kind="own")
            b.finding("database.ownership_escalation",
                      "Snowflake ownership of database/account granted",
                      f"Ownership of {kind} '{obj_name}' confers full "
                      "admin over it, including granting access onward.",
                      evidence=line, source=src, line_no=no,
                      attribute=owner, engine="snowflake")
        return True
    m = _re_match(r"(?i)\s*grant\s+(.+?)\s+on\s+(account|future\s+\w+"
                 r"(?:\s+in\s+(?:database|schema)\s+[\w.\"]+)?)\s+to\s+"
                 r"(?:role\s+)?([\w.\"]+)", line)
    if m:
        privs, scope, grantee = m.groups()
        node = b.identity("snowflake", grantee, role=True)
        b.dump_lines += 1
        if scope.lower() == "account":
            if _re_search(r"(?i)\ball\b|create\s+(user|role)", privs):
                b.cap_edge(node, "snowflake", "grant-option", line)
            if _re_search(r"(?i)\ball\b", privs):
                b.cap_edge(node, "snowflake", "dba", line)
        elif _re_search(r"(?i)select|all", privs):
            b.cap_edge(node, "snowflake", "read-all", line)
        return True
    return False


def _mssql(b: _Builder, line: str, src: str, no: int) -> bool:
    m = _re_search(r"(?i)alter\s+server\s+role\s+([\w\[\]]+)\s+add\s+"
                  r"member\s+([\w\[\]@.]+)", line)
    if m:
        dst = b.identity("mssql", m.group(1), role=True)
        member = _clean_name(m.group(2))
        src_node = b.identity(
            "mssql", member,
            principal=f"mssql:{member}" not in b.roles,
            role=f"mssql:{member}" in b.roles)
        b.edge(src_node, dst, "member", line)
        b.dump_lines += 1
        return True
    m = _re_search(r"(?i)alter\s+role\s+([\w\[\]]+)\s+add\s+member\s+"
                  r"([\w\[\]@.]+)", line)
    if m:
        dst = b.identity("mssql", m.group(1), role=True)
        member = _clean_name(m.group(2))
        src_node = b.identity("mssql", member, principal=True)
        b.edge(src_node, dst, "member", line)
        b.dump_lines += 1
        return True
    m = _re_search(r"(?i)sp_addsrvrolemember\s+'([^']+)'\s*,\s*'([^']+)'",
                  line)
    if m:
        dst = b.identity("mssql", m.group(2), role=True)
        src_node = b.identity("mssql", m.group(1), principal=True)
        b.edge(src_node, dst, "member", line)
        b.dump_lines += 1
        return True
    m = _re_search(r"(?i)grant\s+(.+?)\s+to\s+([\w\[\]@.]+)\s*;?\s*$", line)
    if m and _re_search(r"(?i)control\s+server|impersonate|"
                       r"alter\s+any\s+(login|server)|xp_cmdshell|"
                       r"sp_oa|execute\s+on", line):
        privs, grantee = m.groups()
        node = b.identity("mssql", grantee, principal=True)
        b.dump_lines += 1
        low = line.lower()
        if "xp_cmdshell" in low or "sp_oa" in low:
            b.edge(node, b.obj("mssql", "xp_cmdshell", "procedure"),
                   "execute", line)
            b.cap_edge(node, "mssql", "os-exec", line, kind="execute")
        if _re_search(r"control\s+server|impersonate\s+on\s+login::\s*sa",
                     low):
            b.cap_edge(node, "mssql", "superuser", line)
        if _re_search(r"alter\s+any\s+login|impersonate", low):
            b.cap_edge(node, "mssql", "grant-option", line)
        return True
    m = _re_search(r"(?i)alter\s+authorization\s+on\s+database::"
                  r"([\w\[\]]+)\s+to\s+([\w\[\]@.]+)", line)
    if m:
        owner = b.identity("mssql", m.group(2), principal=True)
        b.edge(owner, b.obj("mssql", m.group(1), "schema"), "own", line)
        b.cap_edge(owner, "mssql", "dba", line, kind="own")
        b.dump_lines += 1
        b.finding("database.ownership_escalation",
                  "MSSQL database ownership transferred",
                  f"Owner of database '{m.group(1)}' has db_owner-level "
                  "control over every object in it.",
                  evidence=line, source=src, line_no=no,
                  attribute=_clean_name(m.group(2)), engine="mssql")
        return True
    return False


_ORACLE_CAPS = (
    (r"\bsysdba\b", "superuser"), (r"\bgrant\s+any\s+(privilege|role)\b",
     "grant-option"), (r"\bbecome\s+user\b", "superuser"),
    (r"\bselect\s+any\s+(table|dictionary)\b", "read-all"),
    (r"\b(create|alter|drop)\s+any\s+\w+", "dba"),
    (r"\bexecute\s+any\s+procedure\b", "dba"),
    (r"\balter\s+system\b", "dba"),
    (r"\bunlimited\s+tablespace\b", "dba"),
)


def _oracle(b: _Builder, line: str) -> bool:
    m = _re_match(r"(?i)\s*grant\s+(.+?)\s+to\s+([\w.\"]+)(.*)$", line)
    if not m:
        return False
    privs, grantee, rest = m.groups()
    low = privs.lower()
    if not _re_search(r"\bany\b|sysdba|sysoper|\bdba\b|unlimited|"
                     r"become\s+user|dbms_|utl_file", low):
        return False
    node = b.identity("oracle", grantee,
                      principal=f"oracle:{_clean_name(grantee)}"
                      not in b.roles,
                      role=f"oracle:{_clean_name(grantee)}" in b.roles)
    b.dump_lines += 1
    if _re_search(r"(?i)execute\s+on\s+(dbms_scheduler|dbms_backup_restore)",
                 line):
        b.cap_edge(node, "oracle", "os-exec", line, kind="execute")
    if _re_search(r"(?i)execute\s+on\s+utl_file", line):
        b.cap_edge(node, "oracle", "read-all", line, kind="execute")
    for pattern, cap in _ORACLE_CAPS:
        if _re_search(pattern, low):
            b.cap_edge(node, "oracle", cap, line)
    if _re_search(r"(?i)\bdba\b", low):
        dst = b.identity("oracle", "DBA", role=True)
        b.edge(node, dst, "member", line)
    if _re_search(r"(?i)with\s+admin\s+option", rest):
        b.cap_edge(node, "oracle", "grant-option", line)
    return True


def _postgres(b: _Builder, line: str, src: str, no: int) -> bool:
    m = _re_search(r"(?i)\b(create|alter)\s+(role|user)\s+([\w.\"]+)(.*)$",
                  line)
    if m:
        name, rest = _clean_name(m.group(3)), m.group(4)
        login = bool(_re_search(r"(?i)\blogin\b", rest)) and \
            not _re_search(r"(?i)\bnologin\b", rest)
        node = b.identity("postgresql", name, principal=login,
                          role=not login)
        b.dump_lines += 1
        if _re_search(r"(?i)(?<!no)\bsuperuser\b", rest):
            b.cap_edge(node, "postgresql", "superuser", line)
            b.cap_edge(node, "postgresql", "os-exec", line)
        if _re_search(r"(?i)(?<!no)\bcreaterole\b", rest):
            b.cap_edge(node, "postgresql", "grant-option", line)
        if _re_search(r"(?i)(?<!no)\b(bypassrls|replication)\b", rest):
            b.cap_edge(node, "postgresql", "read-all", line)
        return True
    m = _re_match(r"(?i)\s*grant\s+([\w.\"]+)\s+to\s+([\w.\"]+)(.*)$", line)
    if m and not _re_search(r"(?i)\bon\b", line):
        role_name, grantee, rest = m.groups()
        dst = b.identity("postgresql", role_name, role=True)
        if _clean_name(grantee).lower() == "public":
            src_node = b.identity("postgresql", "PUBLIC", principal=True)
        else:
            gname = _clean_name(grantee)
            src_node = b.identity(
                "postgresql", gname,
                principal=f"postgresql:{gname}" not in b.roles,
                role=f"postgresql:{gname}" in b.roles)
        b.edge(src_node, dst, "member", line)
        b.dump_lines += 1
        if _re_search(r"(?i)with\s+admin\s+option", rest):
            b.cap_edge(src_node, "postgresql", "grant-option", line)
        return True
    m = _re_match(r"(?i)\s*grant\s+(.+?)\s+on\s+(.+?)\s+to\s+"
                 r"([\w.\"]+)(.*)$", line)
    if m:
        privs, scope, grantee, rest = m.groups()
        gname = _clean_name(grantee)
        node = b.identity(
            "postgresql", gname,
            principal=gname.lower() == "public"
            or f"postgresql:{gname}" not in b.roles,
            role=f"postgresql:{gname}" in b.roles)
        b.dump_lines += 1
        low_scope = scope.lower()
        lang = _re_search(r"language\s+([\w\"]+)", low_scope)
        if lang and _clean_name(lang.group(1)).lower() in _UNTRUSTED_LANGS:
            b.cap_edge(node, "postgresql", "os-exec", line,
                       kind="execute")
            b.finding("database.extension_os_exec",
                      "Untrusted procedural language granted",
                      f"USAGE on untrusted language "
                      f"'{_clean_name(lang.group(1))}' is OS command "
                      "execution as the database server user.",
                      evidence=line, source=src, line_no=no,
                      attribute=gname, engine="postgresql")
        elif _re_search(r"function\s+.*(pg_ls_dir|pg_read_file|"
                       r"pg_stat_file)", low_scope):
            b.cap_edge(node, "postgresql", "read-all", line,
                       kind="execute")
        else:
            kind = "schema" if "schema" in low_scope else "object"
            b.edge(node, b.obj("postgresql", scope.strip(), kind),
                   "grant", line, privilege=privs.strip()[:96])
            if _re_search(r"(?i)all\s+tables\s+in\s+schema\s+public",
                         scope) and gname.lower() == "public":
                b.cap_edge(node, "postgresql", "read-all", line)
        if _re_search(r"(?i)with\s+grant\s+option", rest) and \
                _re_search(r"(?i)database|all\s+tables", scope):
            b.cap_edge(node, "postgresql", "grant-option", line)
        return True
    m = _re_search(r"(?i)alter\s+(table|database|schema|function)\s+"
                  r"([\w.\"]+)\s+owner\s+to\s+([\w.\"]+)", line)
    if m:
        owner = b.identity("postgresql", m.group(3), principal=True)
        b.edge(owner, b.obj("postgresql", m.group(2)), "own", line)
        b.dump_lines += 1
        return True
    m = _re_search(r"(?i)create\s+extension\s+(?:if\s+not\s+exists\s+)?"
                  r"([\w.\"]+)", line)
    if m and _clean_name(m.group(1)).lower() in _UNTRUSTED_LANGS:
        b.dump_lines += 1
        b.finding("database.extension_os_exec",
                  "Untrusted extension/language installed",
                  f"Extension '{_clean_name(m.group(1))}' runs "
                  "untrusted code as the database server user; anyone "
                  "granted USAGE reaches OS execution.",
                  evidence=line, source=src, line_no=no,
                  attribute=_clean_name(m.group(1)), engine="postgresql")
        return True
    return False


def _redis(b: _Builder, line: str, src: str, no: int) -> bool:
    m = _re_match(r"(?i)\s*(?:acl\s+setuser|user)\s+(\S+)\s+(.+)$", line)
    if not m:
        return False
    name, rest = m.group(1), m.group(2)
    tokens = set(rest.split())
    if not tokens & {"on", "off", "nopass", "allcommands", "allkeys"} \
            and not any(t.startswith(("+", "~", ">", "#"))
                        for t in tokens):
        return False
    node = b.identity("redis", name, principal=True)
    b.dump_lines += 1
    reasons: List[str] = []
    if tokens & {"+@all", "allcommands"}:
        b.cap_edge(node, "redis", "superuser", line)
        b.cap_edge(node, "redis", "os-exec", line, kind="execute")
        reasons.append("all commands")
    if tokens & {"+@dangerous", "+@admin"}:
        b.cap_edge(node, "redis", "dba", line)
        reasons.append("dangerous/admin category")
    if "+module" in tokens:
        b.cap_edge(node, "redis", "os-exec", line, kind="execute")
        reasons.append("MODULE LOAD (native code)")
    if "+config" in tokens:
        b.cap_edge(node, "redis", "dba", line)
        reasons.append("CONFIG (rewrite dir/dbfilename)")
    if tokens & {"~*", "allkeys"} and tokens & {
            "+@read", "+@all", "allcommands", "+get", "+keys",
            "+scan", "+hgetall"}:
        b.cap_edge(node, "redis", "read-all", line)
        reasons.append("wildcard keys with read commands")
    if "nopass" in tokens and reasons:
        reasons.append("nopass")
    if reasons:
        b.finding("database.redis_acl_privilege",
                  "Redis ACL user with excessive privilege",
                  f"ACL user '{name}' has {', '.join(reasons)}.",
                  evidence=line, source=src, line_no=no,
                  attribute=name, engine="redis")
    return True


def _mongo_inline(b: _Builder, line: str) -> bool:
    roles = re.findall(r"(?i)[\"']?role[\"']?\s*[:=]\s*[\"'](\w+)[\"']",
                       line)
    if not roles:
        return False
    user_m = _re_search(r"(?i)[\"']?user[\"']?\s*[:=]\s*[\"']([\w.@-]+)[\"']",
                       line)
    db_m = _re_search(r"(?i)[\"']?db[\"']?\s*[:=]\s*[\"'](\w+)[\"']", line)
    b.dump_lines += 1
    for role in roles:
        dst = b.identity("mongodb", role, role=True)
        if user_m:
            src_node = b.identity("mongodb", user_m.group(1),
                                  principal=True)
            b.edge(src_node, dst, "member", line)
        if role == "readWrite" and db_m and db_m.group(1) == "admin":
            b.cap_edge(dst, "mongodb", "grant-option", line)
    if _re_search(r"(?i)anyAction", line) and \
            _re_search(r"(?i)anyResource", line):
        node = b.identity("mongodb", roles[0], role=True)
        b.cap_edge(node, "mongodb", "superuser", line)
    return True


# ---------------------------------------------------------------------------
# Policy-gap line checks (RLS / masking / audit / TDE)
# ---------------------------------------------------------------------------

def _policy_lines(b: _Builder, lines: Sequence[Tuple[str, int, str]]) -> None:
    doc = "\n".join(t for _, _, t in lines)
    audit_present = bool(_AUDIT_MARKERS.search(doc))
    masking_present = bool(_MASKING_MARKERS.search(doc))
    sensitive_seen: Optional[Tuple[str, int, str]] = None
    rls_header: Optional[List[str]] = None
    for src, no, line in lines:
        low = line.lower()
        if "rowsecurity" in low and ("|" in line or "," in line):
            sep = "|" if "|" in line else ","
            rls_header = [c.strip().lower() for c in line.split(sep)]
            continue
        if rls_header and ("|" in line or "," in line):
            sep = "|" if "|" in line else ","
            cells = [c.strip() for c in line.split(sep)]
            if len(cells) >= 2 and cells[0] and \
                    not set(cells[0]) <= set("-+ "):
                row = dict(zip(rls_header, cells))
                enabled = str(row.get("rowsecurity", "")).lower() \
                    in ("t", "true", "yes", "1")
                if not enabled:
                    b.finding(
                        "database.rls_policy_gap",
                        "Row-level security disabled on listed table",
                        f"Table '{cells[0]}' has rowsecurity off in the "
                        "provided dump; any role with table access sees "
                        "every row.",
                        evidence=line, source=src, line_no=no,
                        attribute=cells[0])
                if _SENSITIVE_COLS.search(line):
                    sensitive_seen = (src, no, line)
                continue
        if _re_search(r"(?i)alter\s+table\s+([\w.\"]+)\s+disable\s+row\s+"
                     r"level\s+security", line):
            b.finding("database.rls_policy_gap",
                      "Row-level security explicitly disabled",
                      "DISABLE ROW LEVEL SECURITY removes row isolation "
                      "for every role with table access.",
                      evidence=line, source=src, line_no=no,
                      attribute=line.strip()[:64])
        if _re_search(r"(?i)create\s+policy\b.*\busing\s*\(\s*true\s*\)",
                     line):
            b.finding("database.rls_policy_gap",
                      "Permissive RLS policy USING (true)",
                      "The policy admits every row, so RLS provides no "
                      "isolation despite being enabled.",
                      evidence=line, source=src, line_no=no,
                      attribute=line.strip()[:64])
        if _re_search(r"(?i)(dynamic[_ ]data[_ ]masking|masking[_ ]policy|"
                     r"data[_ ]masking)\s*[:=]\s*(disabled|off|false|none)",
                     line):
            b.finding("database.masking_policy_gap",
                      "Data masking explicitly disabled",
                      "Sensitive columns are returned unmasked to roles "
                      "with read access.",
                      evidence=line, source=src, line_no=no,
                      attribute="masking-disabled")
        if _re_search(r"(?i)\bcopy\b.*\b(to|from)\s+program\b", line):
            b.finding("database.privilege_path_os_exec",
                      "COPY TO/FROM PROGRAM in provided data",
                      "COPY ... PROGRAM executes an OS command as the "
                      "database server user (superuser or "
                      "pg_execute_server_program).",
                      evidence=line, source=src, line_no=no,
                      tier="observed", attribute="copy-to-program",
                      engine="postgresql")
        if _AUDIT_DISABLED.search(line):
            b.finding("database.audit_logging_disabled",
                      "Audit logging explicitly disabled",
                      "Privilege use and data access will not be "
                      "recorded for detection or forensics.",
                      evidence=line, source=src, line_no=no,
                      attribute="audit-disabled")
        if _re_search(r"(?i)(transparent[_ ]data[_ ]encryption|"
                     r"tde[_ ]enabled|encryption[_ ]at[_ ]rest|"
                     r"storage[_ ]encrypted|tablespace[_ ]encryption)"
                     r"\s*[:=]\s*(disabled|off|false|none|no|0)\b", line):
            b.finding("database.tde_disabled",
                      "Transparent data encryption disabled",
                      "Data files/backups are readable by anyone who "
                      "obtains a copy of the storage.",
                      evidence=line, source=src, line_no=no,
                      attribute="tde-disabled")
        key_m = _re_search(
            r"(?i)(tde|encryption|master|keyring)[\w ]*key[\w ]*"
            r"(location|store|path)?\s*[:=]\s*(.+)$", line)
        if key_m and _re_search(r"(?i)local|same\s+host|same\s+server|"
                               r"filesystem|keyring[_ ]file|"
                               r"^/[\w/.-]+|^[a-z]:\\", key_m.group(3)):
            if not _re_search(r"(?i)kms|hsm|vault|external|aws|azure|gcp",
                             key_m.group(3)):
                b.finding("database.tde_key_colocated",
                          "TDE/encryption key stored with the data",
                          "The key location is local to the database "
                          "host, so stealing the data likely steals "
                          "the key too; use a KMS/HSM.",
                          evidence=line, source=src, line_no=no,
                          attribute="key-colocated")
        if sensitive_seen is None and _SENSITIVE_COLS.search(line) and \
                _re_search(r"(?i)sensitive|column", line):
            sensitive_seen = (src, no, line)
    if sensitive_seen and not masking_present:
        src, no, line = sensitive_seen
        b.finding("database.masking_policy_gap",
                  "Sensitive columns with no masking policy in dump",
                  "Sensitive columns are listed but no masking/redaction "
                  "policy appears in the provided data (POSSIBLE: the "
                  "policy may live outside the export).",
                  evidence=line, confidence="POSSIBLE", source=src,
                  line_no=no, attribute="masking-absent")
    dump_like = b.dump_lines >= 3 or bool(_re_search(
        r"(?i)show\s+grants|pg_roles|role\s+dump|grants\s+dump|"
        r"users\s+dump", doc))
    if dump_like and not audit_present and not _AUDIT_DISABLED.search(doc):
        b.finding("database.audit_logging_absent",
                  "No audit logging marker in privilege dump",
                  "The provided privilege dump shows no audit logging "
                  "(pgaudit/audit_log/server audit/audit trail); "
                  "POSSIBLE -- it may be configured outside the export.",
                  evidence="privilege dump without audit marker",
                  confidence="POSSIBLE", attribute="audit-absent")


# ---------------------------------------------------------------------------
# Path analysis
# ---------------------------------------------------------------------------

def _path_findings(b: _Builder) -> int:
    graph = b.graph
    sources = sorted(p for p in b.principals if p in graph.nodes)
    targets = sorted(n for n in graph.nodes if n.startswith("cap:"))
    emitted = 0
    per_check: Dict[str, int] = {}
    for target in targets:
        engine, cap = target.split(":")[1], target.rsplit(":", 1)[1]
        check_id = _CAP_CHECK[cap]
        paths = graph.paths_to_targets(
            [target], sources=sources, max_depth=8,
            max_paths=MAX_PATH_FINDINGS_PER_CHECK * 2)
        for path in paths:
            principal = path.source
            # Direct grants are observed by the privilege lane for
            # mysql/postgresql/mongodb/redis; other engines' direct
            # capability grants (Oracle SELECT ANY, Snowflake/MSSQL/
            # ES admin, xp_cmdshell) have no other check, so emit them.
            direct_uncovered = path.length == 1 and (
                (cap == "os-exec" and engine in (
                    "mssql", "postgresql", "oracle"))
                or engine not in (
                    "mysql", "postgresql", "mongodb", "redis"))
            if path.length < 2 and not direct_uncovered:
                continue
            if per_check.get(check_id, 0) >= MAX_PATH_FINDINGS_PER_CHECK:
                continue
            per_check[check_id] = per_check.get(check_id, 0) + 1
            emitted += 1
            steps = [e.to_dict() for e in path.edges]
            for step in steps:
                step["citation"] = b.redact(step.get("citation", ""))
            label = principal.split(":", 1)[1]
            b.finding(
                check_id,
                f"Privilege path: {label} reaches {_CAP_LABEL[cap]}",
                f"Simulated from the provided {engine} dump: "
                f"{path.to_text()} ({path.length} hop(s), grant "
                "citation per hop in metadata).",
                evidence=path.to_text(), attribute=principal,
                engine=engine, capability=cap, principal=label,
                path=path.to_text(), steps=steps,
                hops=path.length, feature=cap)
            if label.upper() == "PUBLIC":
                b.finding(
                    "database.privilege_public_path",
                    "PUBLIC reaches privileged capability",
                    f"Every role inherits this {engine} path: "
                    f"{path.to_text()}.",
                    evidence=path.to_text(), attribute=principal,
                    engine=engine, capability=cap, path=path.to_text(),
                    steps=steps, hops=path.length, feature=cap)
            if engine == "elasticsearch" and path.length >= 2:
                b.finding(
                    "database.elasticsearch_role_depth",
                    "Elasticsearch role-depth escalation path",
                    f"User reaches {_CAP_LABEL[cap]} through nested "
                    f"role/run_as depth: {path.to_text()}.",
                    evidence=path.to_text(), attribute=principal,
                    engine=engine, capability=cap, path=path.to_text(),
                    steps=steps, hops=path.length, feature=cap)
    # Choke points across all capability targets.
    if targets and sources:
        for choke in graph.choke_points(
                targets, sources=sources, min_paths_through=2,
                max_depth=8)[:10]:
            if choke["sources_disconnected_if_removed"] < 2:
                continue
            b.finding(
                "database.privilege_choke_point",
                f"Privilege choke point: {choke['node']}",
                f"Removing '{choke['node']}' disconnects "
                f"{choke['sources_disconnected_if_removed']} principal(s) "
                "from privileged capability; it lies on "
                f"{choke['paths_through']} shortest path(s). Tighten or "
                "split this role first.",
                evidence=choke["node"], attribute=choke["node"],
                paths_through=choke["paths_through"],
                sources_disconnected_if_removed=(
                    choke["sources_disconnected_if_removed"]),
                disconnected_sources=choke["disconnected_sources"])
    return emitted


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def analyze_graph_lines(lines: Sequence[Tuple[str, int, str]], *,
                        redact: Optional[Callable[..., str]] = None,
                        max_nodes: int = MAX_GRAPH_NODES,
                        max_edges: int = MAX_GRAPH_EDGES,
                        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Build the privilege graph from normalised (source, line, text)."""
    b = _Builder(redact or _default_redact, max_nodes, max_edges)
    _doc = "\n".join(str(t) for _, _, t in lines).lower()
    b.es_context = bool(_re_search(
        r"run_as|\"cluster\"\s*:|xpack|elasticsearch", _doc))
    pg_header: Optional[List[str]] = None
    for src, no, line in lines:
        text = str(line or "")[:8192]
        if not text.strip() or text.strip()[:1] in ("#", ";") or \
                text.strip().startswith("//"):
            continue
        try:
            low = text.lower()
            if "rolname" in low and "rolsuper" in low:
                sep = "|" if "|" in text else ","
                pg_header = [c.strip().lower() for c in text.split(sep)]
                b.dump_lines += 1
                continue
            if pg_header and ("|" in text or "," in text):
                sep = "|" if "|" in text else ","
                cells = [c.strip() for c in text.split(sep)]
                if len(cells) >= len(pg_header) - 1 and cells[0] and \
                        not set(cells[0]) <= set("-+ "):
                    row = dict(zip(pg_header, cells))
                    login = _truthy(row.get("rolcanlogin", ""))
                    node = b.identity("postgresql", cells[0],
                                      principal=login, role=not login)
                    b.dump_lines += 1
                    if _truthy(row.get("rolsuper", "")):
                        b.cap_edge(node, "postgresql", "superuser", text)
                        b.cap_edge(node, "postgresql", "os-exec", text)
                    if _truthy(row.get("rolcreaterole", "")):
                        b.cap_edge(node, "postgresql", "grant-option",
                                   text)
                    if _truthy(row.get("rolbypassrls", "")) or \
                            _truthy(row.get("rolreplication", "")):
                        b.cap_edge(node, "postgresql", "read-all", text)
                    continue
            if text.strip()[:1] == "{":
                try:
                    doc = json.loads(text)
                except ValueError:
                    doc = None
                if isinstance(doc, dict):
                    _walk_records(b, doc, text)
                    continue
            if _redis(b, text, src, no):
                continue
            if _snowflake(b, text, src, no):
                continue
            if _mssql(b, text, src, no):
                continue
            if _role_grant(b, text):
                continue
            if _mysql_grant(b, text, src, no):
                continue
            if _oracle(b, text):
                continue
            if _postgres(b, text, src, no):
                continue
            if _mongo_inline(b, text):
                continue
            m = _re_search(r"(?i)create\s+user\s+'([^']+)'\s*@\s*'([^']*)'",
                          text)
            if m:
                b.identity("mysql", f"{m.group(1)}@{m.group(2)}",
                           principal=True)
                b.dump_lines += 1
        except Exception:  # malformed dump lines must never crash the lane
            continue
    try:
        tree = _tree_from_flat(lines)
        if tree:
            _walk_records(b, tree, "structured role/user export")
    except Exception:
        pass
    try:
        _policy_lines(b, lines)
    except Exception:
        pass
    paths = 0
    try:
        paths = _path_findings(b)
    except Exception:
        paths = 0
    summary = b.graph.summary()
    summary.update({
        "principals": len(b.principals), "roles": len(b.roles),
        "engines": sorted(b.engines), "paths_reported": paths,
        "capabilities_reached": sorted(
            n for n in b.graph.nodes if n.startswith("cap:")),
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
    })
    if summary["truncated"]:
        b.finding("database.graph_truncated",
                  "Privilege graph truncated at safety bounds",
                  f"Graph hit node/edge caps ({summary['nodes']} nodes, "
                  f"{summary['edges']} edges kept; "
                  f"{summary['dropped_nodes']} nodes / "
                  f"{summary['dropped_edges']} edges dropped); path "
                  "analysis covers a partial graph.",
                  evidence="graph bounds reached", attribute="truncated")
    return b.findings[:MAX_GRAPH_FINDINGS], summary


def _flatten(data: Any, prefix: str, out: List[str],
             budget: List[int], depth: int = 0) -> None:
    if budget[0] <= 0 or depth > 32 or len(out) > 200_000:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        for key, val in list(data.items())[:2000]:
            _flatten(val, f"{prefix}.{key}" if prefix else str(key),
                     out, budget, depth + 1)
    elif isinstance(data, (list, tuple)):
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]", out, budget, depth + 1)
    elif isinstance(data, str) and "\n" in data:
        out.extend(data.splitlines()[:200_000])
    elif prefix:
        out.append(f"{prefix} = {data}")
    else:
        out.append(str(data))


def analyze_database_graph(data: Any, *, source: str = "provided",
                           max_nodes: int = MAX_GRAPH_NODES,
                           max_edges: int = MAX_GRAPH_EDGES,
                           ) -> Dict[str, Any]:
    """Analyse a provided dump; returns findings + graph summary.

    Offline and bounded; malformed input yields findings/errors, never
    an exception and never a connection.
    """
    raw: List[str] = []
    errors: List[str] = []
    try:
        if isinstance(data, str):
            text = data[:5_000_000].strip()
            if text[:1] in ("{", "["):
                try:
                    doc = json.loads(text)
                except ValueError:
                    doc = None
                if isinstance(doc, (dict, list)):
                    _flatten(doc, "", raw, [50_000])
                else:
                    raw = data.splitlines()
            else:
                raw = data.splitlines()
        elif isinstance(data, (dict, list, tuple)):
            _flatten(data, "", raw, [50_000])
        else:
            errors.append(f"unsupported database input: "
                          f"{type(data).__name__}")
    except Exception as exc:  # defensive: bounded, no crash
        errors.append(f"graph input error: {type(exc).__name__}")
    lines = [(source, i + 1, str(t)[:8192])
             for i, t in enumerate(raw[:200_000]) if str(t).strip()]
    findings, summary = analyze_graph_lines(
        lines, max_nodes=max_nodes, max_edges=max_edges)
    return {"findings": findings, "summary": summary, "errors": errors}
