"""SAST whitebox lane: source->sink taint analysis over provided code.

Promotion of the ``whitebox`` candidate lane into a real taint engine.
Python is analysed with a proper ``ast`` walk (scopes, branch merge,
inter-procedural summaries, cross-file import following); JS/TS, Go,
Java and PHP get a lexical/dataflow pass with the same source, sink
and sanitizer catalogs, function summaries and guard recognition.
Framework sources are recognised for Flask/Django/FastAPI, Express/Koa,
Gin/net-http, Spring/JAX-RS annotations and PHP superglobals.

Every finding carries the taint path (source line -> propagators ->
sink line) in ``metadata["taint_path"]``.  Static evidence is capped
at confidence ``POSSIBLE`` / tier ``observed`` -- never VERIFIED;
dynamic confirmation stays with the dynamic lanes.  Sanitized flows
(parameterized queries, context escaping, allowlist guards, numeric
casts, basename/secure_filename, list-form exec without a shell) are
traps: they produce no finding at MEDIUM or above.  Hardcoded secrets
are only handed off (INFO, value redacted) -- the secrets lane owns
them.  Nothing is executed, imported or contacted; inputs are bounded
by file/size/line/depth caps and malformed source degrades to the
lexical pass or a recorded error, never a crash or hang.

Known limits: name-based call resolution (no type inference), guards
clean a variable for the rest of the function once recognised, unknown
external calls propagate taint as a may-analysis, and second-order
sources (database/file content) are not treated as attacker input.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .fixture_scope import (is_fixture_dir_name, is_fixture_path,
                            is_test_filename)
from .models import Finding, ScanResult, Severity

MAX_FILES = 500
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 16_000_000
MAX_LINES = 50_000
MAX_LINE_CHARS = 4_000
MAX_FINDINGS = 1000
MAX_AST_NODES = 200_000
SUMMARY_ROUNDS = 3          # bounds inter-procedural depth
MAX_CALL_DEPTH = 4
TIME_BUDGET_S = 60.0
EVIDENCE_CHARS = 400

LANE = "sast_whitebox"
CATEGORY = "sast_whitebox"
TIER = "observed"

# --------------------------------------------------------------------------
# Check catalog: (family, id, title, severity, cwe, remediation)
# --------------------------------------------------------------------------
_CATALOG = (
    ("sql", "sast.sql_injection_taint",
     "SQL injection: request data reaches a SQL statement",
     "HIGH", "CWE-89",
     "Use bound parameters / prepared statements for every value; never "
     "compose SQL text from request data, and allowlist identifiers "
     "(table/column/order) that cannot be bound."),
    ("nosql", "sast.nosql_injection_taint",
     "NoSQL injection: request data reaches a document query",
     "HIGH", "CWE-943",
     "Cast query values to the expected scalar type, strip $-operator "
     "keys from request objects, and build filters from allowlisted "
     "fields instead of passing request bodies through."),
    ("ldap", "sast.ldap_injection_taint",
     "LDAP injection: request data reaches an LDAP filter",
     "HIGH", "CWE-90",
     "Escape filter metacharacters with the directory library's LDAP "
     "escaper and prefer parameterized search APIs."),
    ("xpath", "sast.xpath_injection_taint",
     "XPath injection: request data reaches an XPath query",
     "HIGH", "CWE-643",
     "Use XPath variables/bindings instead of string composition, or "
     "allowlist the values interpolated into the expression."),
    ("xss", "sast.xss_taint",
     "Cross-site scripting: request data reaches an HTML response",
     "HIGH", "CWE-79",
     "Render through an autoescaping template or HTML-escape for the "
     "exact output context; never mark request data as safe markup."),
    ("dom_xss", "sast.dom_xss_taint",
     "DOM XSS: request data reaches an HTML DOM sink",
     "HIGH", "CWE-79",
     "Assign via textContent, or sanitize with DOMPurify before any "
     "innerHTML-style sink."),
    ("command", "sast.command_injection_taint",
     "Command injection: request data reaches a shell command",
     "CRITICAL", "CWE-78",
     "Execute a fixed binary with an argument list and no shell; "
     "allowlist any value that must reach the command line."),
    ("code", "sast.code_injection_taint",
     "Code injection: request data reaches an eval-style sink",
     "CRITICAL", "CWE-94",
     "Remove eval/exec of request data; use a parser, a dispatch table "
     "of allowlisted operations, or a sandboxed expression language."),
    ("path", "sast.path_traversal_taint",
     "Path traversal: request data reaches a filesystem path",
     "HIGH", "CWE-22",
     "Resolve the final path and require it to stay under the intended "
     "base directory, or map request values through an allowlist / "
     "secure_filename + basename."),
    ("file_inclusion", "sast.file_inclusion_taint",
     "File inclusion: request data selects code to load",
     "CRITICAL", "CWE-98",
     "Never include/require/import a request-selected path; dispatch "
     "through an allowlist of fixed modules."),
    ("ssrf", "sast.ssrf_taint",
     "SSRF: request data controls a server-side request URL",
     "HIGH", "CWE-918",
     "Allowlist scheme + host (and port) before fetching, resolve and "
     "pin the destination, and block private/link-local ranges."),
    ("deserialization", "sast.unsafe_deserialization_taint",
     "Unsafe deserialization of request data",
     "CRITICAL", "CWE-502",
     "Use a data-only format (JSON) or a safe loader; never unpickle / "
     "readObject / unserialize attacker-controlled bytes."),
    ("xxe", "sast.xxe_taint",
     "XXE: request XML reaches a parser with entity expansion",
     "HIGH", "CWE-611",
     "Disable DTDs/external entities (defusedxml, disallow-doctype, "
     "resolve_entities=False) before parsing request XML."),
    ("template", "sast.template_injection_taint",
     "Template injection: request data is compiled as a template",
     "CRITICAL", "CWE-1336",
     "Keep templates fixed in code and pass request data as context "
     "values only; never compile request text as a template."),
    ("redirect", "sast.open_redirect_taint",
     "Open redirect: request data controls the redirect target",
     "MEDIUM", "CWE-601",
     "Redirect only to allowlisted hosts or verified relative paths "
     "(is_safe_url / url_has_allowed_host_and_scheme)."),
    ("header", "sast.header_injection_taint",
     "Header injection: request data reaches a response header",
     "MEDIUM", "CWE-113",
     "Allowlist header values and strip CR/LF; never reflect request "
     "data into headers unvalidated."),
    ("shell_string", "sast.shell_true_string_command",
     "Shell execution of a built string command (shell=True / os.system)",
     "MEDIUM", "CWE-78",
     "Execute a fixed binary with an argument list and no shell; "
     "never build a shell string from filesystem-derived or other "
     "untrusted values (paths, installer args, archive names)."),
    ("tls_verify", "sast.tls_verification_disabled",
     "TLS certificate verification disabled",
     "MEDIUM", "CWE-295",
     "Verify certificates with the default trust store; pin a CA "
     "bundle for private PKI instead of disabling verification. "
     "Intentional target-probing code belongs in a scanner/probe "
     "module or carries a '# sast-exempt: tls' comment."),
    ("secret", "sast.hardcoded_secret_handoff",
     "Hardcoded secret in source (hand-off to secrets lane)",
     "INFO", "CWE-798",
     "Move the value to a secret manager / environment, rotate it, and "
     "purge it from history; the secrets lane owns confirmation."),
    ("unsupported", "sast.unsupported_language",
     "Source language not covered by SAST lane (no-input result)",
     "INFO", "CWE-1059",
     "Run a language-specific SAST tool for this source; a zero "
     "finding count here means not analysed, not clean."),
)
CHECK_DEFS = tuple(
    (cid, LANE, title, severity, cwe, remediation)
    for _fam, cid, title, severity, cwe, remediation in _CATALOG)
CHECK_IDS = tuple(row[0] for row in CHECK_DEFS)
_BY_FAMILY = {row[0]: row for row in _CATALOG}
_ALL_FAMILIES = frozenset(_BY_FAMILY)


# --------------------------------------------------------------------------
# Redaction: secret values never reach evidence/metadata.
# --------------------------------------------------------------------------
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w.-]{0,32}?(?:private[_-]?key|mnemonic|seed[_-]?phrase|"
    r"secret|password|passwd|api[_-]?key|access[_-]?key|auth[_-]?token|"
    r"token)[\"']?)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_LONG_TOKEN_RE = re.compile(r"\b(?:[A-Za-z0-9+/=_-]{40,}|[0-9a-fA-F]{40,})\b")
# Assignment of a literal to a secret-looking name (hand-off check).
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(\w*(?:password|passwd|api[_-]?key|apikey|client[_-]?secret|"
    r"secret[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token|"
    r"secret)\w*)\s*[:=]\s*[\"']([^\"'\n]{8,})[\"']")
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:changeme.*|change-me.*|example.*|placeholder.*|"
    r"your[-_ ].*|todo.*|xxx+|\*+|<[^>]*>|\$\{[^}]*\}|test[-_ ]?.*|"
    r"dummy.*|sample.*|redacted|none|null|password|secret|default)$")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    text = str(value or "")[:65536]
    text = re.sub(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
                  "[redacted-private-key]", text, flags=re.S)
    text = _SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _BEARER_RE.sub(r"\1 [redacted]", text)
    text = _LONG_TOKEN_RE.sub("[redacted-token]", text)
    text = " ".join(text.split())
    return text[:max_chars]


def _fingerprint(value: str) -> str:
    digest = hashlib.sha256(
        str(value).encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(str(value))}]"


# --------------------------------------------------------------------------
# Taint values.  A variable holds a list of contributions; a contribution
# may already be sanitized for some families (clean_for).
# --------------------------------------------------------------------------
@dataclass
class _Taint:
    source_file: str
    source_line: int
    source_desc: str
    steps: Tuple[Dict[str, Any], ...] = ()
    clean_for: frozenset = frozenset()
    param: Optional[str] = None      # symbolic: which parameter this is
    via_unknown: bool = False        # propagated through an unknown call
    # "remote" = request/framework input an attacker controls;
    # "operator" = argv / interactive input the local operator typed.
    # Operator flows are reported at INFO with honest wording: the
    # operator opening the path they named is not path traversal
    # (dogfood rerun: 6 HIGH FPs on a CLI's own --wordlist/--urls).
    source_kind: str = "remote"

    def derive(self, step: Optional[Dict[str, Any]] = None,
               clean_for: Optional[frozenset] = None,
               via_unknown: Optional[bool] = None) -> "_Taint":
        steps = self.steps
        if step is not None and len(steps) < 24:
            steps = steps + (step,)
        return _Taint(self.source_file, self.source_line, self.source_desc,
                      steps,
                      self.clean_for if clean_for is None else clean_for,
                      self.param,
                      self.via_unknown if via_unknown is None
                      else via_unknown,
                      self.source_kind)


_OPERATOR_SOURCE_RE = re.compile(
    r"\b(?:process|sys)\s*\.\s*argv\b|\bos\s*\.\s*Args\b"
    r"|\binput\s*\(|\braw_input\s*\(")


def _source_kind(text: str) -> str:
    return "operator" if _OPERATOR_SOURCE_RE.search(text) else "remote"


def _step(role: str, file: str, line: int, detail: str) -> Dict[str, Any]:
    return {"role": role, "file": file, "line": int(line),
            "detail": redact_text(detail, 200)}


def _merge_taints(taints: Sequence[_Taint]) -> List[_Taint]:
    out: List[_Taint] = []
    seen = set()
    for t in taints:
        key = (t.source_file, t.source_line, t.clean_for, t.param,
               t.via_unknown, len(t.steps), t.source_kind)
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
        if len(out) >= 4:
            break
    return out


# --------------------------------------------------------------------------
# Sources / sanitizers / sinks (shared catalogs)
# --------------------------------------------------------------------------
_SOURCE_RE = re.compile(
    r"(?:\breq(?:uest)?\s*\.\s*(?:query|body|params|headers|cookies|files|"
    r"url|path|args|form|json|values|data|GET|POST|FILES|META|"
    r"query_params|path_params)\b"
    r"|\brequest\s*\.\s*(?:get_json|get_data|getParameter|getHeader|"
    r"getQueryString|getCookies|getInputStream|getReader)\s*\("
    r"|\bctx\s*\.\s*(?:query|params|request\s*\.\s*body)\b"
    r"|\bevent\s*\.\s*(?:queryStringParameters|pathParameters|body|headers)\b"
    r"|\blocation\s*\.\s*(?:search|hash|href)\b"
    r"|\bdocument\s*\.\s*(?:URL|referrer|cookie)\b"
    r"|\b(?:process|sys)\s*\.\s*argv\b|\bos\s*\.\s*Args\b"
    r"|\binput\s*\(|\braw_input\s*\("
    r"|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input"
    r"|\br\s*\.\s*(?:URL\s*\.\s*Query\s*\(|FormValue\s*\(|"
    r"PostFormValue\s*\(|Header\s*\.\s*Get\s*\(|Form\b|MultipartForm\b)"
    r"|\bc\s*\.\s*(?:Query|Param|PostForm|GetHeader|DefaultQuery)\s*\("
    r"|\bmux\s*\.\s*Vars\s*\("
    r"|\bgetParameter\s*\(|\bgetHeader\s*\(|\bgetQueryString\s*\()")

# Sanitizer name (last dotted segment, case-insensitive) -> families cleaned.
_SANITIZERS: Dict[str, frozenset] = {}


def _register_sanitizers(names: str, families: frozenset) -> None:
    for name in names.split():
        _SANITIZERS[name.lower()] = _SANITIZERS.get(
            name.lower(), frozenset()) | families


_register_sanitizers(
    "int float bool Decimal parseInt parseFloat Number parseLong "
    "parseDouble parseBoolean Atoi ParseInt ParseFloat ParseBool "
    "intval floatval doubleval UUID fromString len abs round hash",
    _ALL_FAMILIES)
_register_sanitizers(
    "escape htmlspecialchars htmlentities escapeHtml escapeHtml4 "
    "htmlEscape sanitize clean bleach_clean HTMLEscapeString "
    "EscapeString encodeURIComponent",
    frozenset({"xss", "dom_xss"}))
_register_sanitizers("render_to_string",
                     frozenset({"xss", "dom_xss"}))
_register_sanitizers("encodeURIComponent quote quote_plus urlencode",
                     frozenset({"redirect", "header"}))
_register_sanitizers("quote", frozenset({"command"}))  # shlex.quote
_register_sanitizers("escapeshellarg escapeshellcmd",
                     frozenset({"command"}))
_register_sanitizers(
    "mysql_real_escape_string mysqli_real_escape_string "
    "pg_escape_string pg_escape_literal escape_string real_escape_string",
    frozenset({"sql"}))
_register_sanitizers(
    "ldap_escape escapeLDAPSearchFilter escapeLDAPDN encodeForLDAP",
    frozenset({"ldap"}))
_register_sanitizers("escapeXPath encodeForXPath", frozenset({"xpath"}))
_register_sanitizers(
    "secure_filename basename Base cleanPath",
    frozenset({"path", "file_inclusion"}))
_register_sanitizers("String", frozenset({"nosql"}))
# Dotted sanitizers whose last segment is too generic to trust alone.
_DOTTED_SANITIZERS = {
    "html.escape": frozenset({"xss", "dom_xss"}),
    "markupsafe.escape": frozenset({"xss", "dom_xss"}),
    "shlex.quote": frozenset({"command"}),
    "os.path.basename": frozenset({"path", "file_inclusion"}),
    "path.basename": frozenset({"path", "file_inclusion"}),
    "filepath.base": frozenset({"path", "file_inclusion"}),
    "dompurify.sanitize": frozenset({"xss", "dom_xss"}),
    "mongosanitize.sanitize": frozenset({"nosql"}),
    "mongo-sanitize.sanitize": frozenset({"nosql"}),
    "urllib.parse.quote": frozenset({"redirect", "header", "xss"}),
    "uuid.uuid": _ALL_FAMILIES,
    "strconv.atoi": _ALL_FAMILIES,
    "integer.parseint": _ALL_FAMILIES,
}
# Calls whose result is a fresh safe scalar/structure regardless of input.
_CLEAN_CALLS = {
    "len", "hash", "bool", "abs", "round", "hexdigest", "digest",
    "uuid4", "uuid1", "randomUUID", "now", "time", "getenv",
    "environ.get", "os.getenv",
}
# Known propagators: result carries the taint of receiver/arguments.
_PROPAGATORS = {
    "str", "repr", "format", "join", "strip", "lstrip", "rstrip",
    "upper", "lower", "title", "replace", "encode", "decode", "split",
    "rsplit", "concat", "toString", "valueOf", "Sprintf", "sprintf",
    "printf", "dumps", "loads", "get", "pop", "copy", "bytes",
    "bytearray", "list", "tuple", "dict", "set", "sorted", "reversed",
    "trim", "substring", "slice", "substr", "charAt", "String",
    "Buffer.from", "json.dumps", "json.loads", "JSON.stringify",
    "JSON.parse", "fmt.Sprintf", "strings.Join", "strings.TrimSpace",
    "strings.ToLower", "strings.ToUpper", "strings.ReplaceAll",
}


@dataclass(frozen=True)
class _Sink:
    family: str
    pattern: re.Pattern
    arg: int = 0               # relevant argument index
    langs: frozenset = frozenset()   # empty = all
    receiver: bool = False     # taint may sit on the receiver object


def _sink(family: str, pattern: str, arg: int = 0,
          langs: str = "", receiver: bool = False) -> _Sink:
    return _Sink(family, re.compile(pattern),
                 arg, frozenset(langs.split()) if langs else frozenset(),
                 receiver)


_SINKS: Tuple[_Sink, ...] = (
    # SQL (arg 0 is the statement text; bound params in later args are safe)
    _sink("sql", r"\b(?:execute|executemany|executescript)\s*\(",
          langs="py"),
    _sink("sql", r"\b(?:executeQuery|executeUpdate|executeLargeUpdate|"
                 r"rawQuery|createQuery|createNativeQuery|createSQLQuery|"
                 r"prepareStatement|prepareCall)\s*\("),
    _sink("sql", r"\.\s*execute\s*\(", langs="js ts"),
    _sink("sql", r"\b(?:mysqli_query|pg_query|pg_query_params)\s*\(", arg=1,
          langs="php"),
    _sink("sql", r"\bmysql_query\s*\(", langs="php"),
    _sink("sql", r"->\s*(?:query|exec|prepare)\s*\(", langs="php"),
    _sink("sql", r"\b\w+\s*\.\s*(?:query|raw)\s*\(",
          langs="js ts"),
    _sink("sql", r"\b(?:db|tx|conn|sqlDB|database)\s*\.\s*"
                 r"(?:Query|QueryRow|Exec|QueryContext|ExecContext)\s*\(",
          langs="go"),
    _sink("sql", r"\b(?:jdbcTemplate|entityManager|session|knex|sequelize|"
                 r"pool|client)\s*\.\s*(?:query|update|raw)\s*\("),
    _sink("sql", r"\.\s*raw\s*\(", langs="py"),
    _sink("sql", r"\btext\s*\(", langs="py"),
    # NoSQL (operator keys or model/collection receivers; see _is_nosql)
    _sink("nosql", r"(?:\.|->)\s*(?:find_one|findOne|findOneAndUpdate|"
                   r"update_one|updateOne|updateMany|delete_one|deleteOne|"
                   r"deleteMany|aggregate|countDocuments|replaceOne)\s*\("),
    _sink("nosql", r"\b[A-Z]\w*\s*\.\s*find\s*\(", langs="js ts"),
    # Java/PHP Mongo collection find(): the $-operator gate below keeps
    # plain equality filters (literal keys, tainted value) clean.
    _sink("nosql", r"\b\w*(?:[Mm]ongo|[Cc]ollection|[Cc]oll)\w*\s*"
                   r"(?:\.|->)\s*find\s*\(", langs="java php"),
    # LDAP / XPath
    # search_s(base, scope, filter) / ldap_search(link, base, filter)
    _sink("ldap", r"\b(?:search_s|search_ext_s|search_ext|ldap_search|"
                  r"ldap_list|ldap_read)\s*\(", arg=2),
    _sink("ldap", r"\b(?:ctx|context|dirContext|ldapTemplate|ldap)\s*\.\s*"
                  r"search\s*\(", langs="java", arg=1),
    # ldapjs: client.search(base, {filter: "(uid=" + input + ")"}, cb)
    _sink("ldap", r"\b\w*[Ll]dap\w*\s*\.\s*search\s*\(",
          langs="js ts", arg=1),
    _sink("xpath", r"(?:\.|->)\s*xpath\s*\("),
    _sink("xpath", r"\bxpath\w*\s*\.\s*(?:evaluate|compile)\s*\(",
          langs="java"),
    _sink("xpath", r"->\s*(?:query|evaluate)\s*\(", langs="php"),
    # XSS / DOM XSS
    _sink("xss", r"\bres\s*\.\s*(?:send|write|end)\s*\(", langs="js ts"),
    _sink("xss", r"\bgetWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|"
                 r"printf)\s*\(", langs="java"),
    _sink("xss", r"\b(?:HttpResponse|make_response|mark_safe|Markup)\s*\(",
          langs="py"),
    _sink("xss", r"\bfmt\s*\.\s*Fprint(?:f|ln)?\s*\(\s*w\b",
          langs="go", arg=1),
    _sink("xss", r"\bw\s*\.\s*Write\s*\(", langs="go"),
    _sink("xss", r"\bio\s*\.\s*WriteString\s*\(\s*w\b",
          langs="go", arg=1),
    _sink("dom_xss", r"\.\s*(?:innerHTML|outerHTML)\s*\+?=", langs="js ts"),
    _sink("dom_xss", r"\bdocument\s*\.\s*write(?:ln)?\s*\(", langs="js ts"),
    _sink("dom_xss", r"\.\s*insertAdjacentHTML\s*\(", langs="js ts", arg=1),
    _sink("dom_xss", r"\bdangerouslySetInnerHTML\b", langs="js ts"),
    _sink("dom_xss", r"\$\s*\([^)]*\)\s*\.\s*html\s*\(", langs="js ts"),
    # Command / code
    _sink("command", r"\bos\s*\.\s*(?:system|popen)\s*\(", langs="py"),
    _sink("command", r"\bcommands\s*\.\s*getoutput\s*\(", langs="py"),
    _sink("command", r"\bchild_process\s*\.\s*(?:exec|execSync)\s*\(",
          langs="js ts"),
    _sink("command", r"(?<![\w.])exec(?:Sync)?\s*\(", langs="js ts php"),
    _sink("command", r"\b(?:shell_exec|passthru|popen|proc_open|system)\s*\(",
          langs="php"),
    _sink("command", r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(",
          langs="java"),
    _sink("command", r"\bnew\s+ProcessBuilder\s*\(", langs="java"),
    _sink("command", r"\bexec\s*\.\s*Command(?:Context)?\s*\(", langs="go"),
    _sink("command", r"\bsubprocess\s*\.\s*(?:run|Popen|call|"
                      r"check_output|check_call)\s*\(", langs="py"),
    _sink("command", r"\b(?:spawn|spawnSync)\s*\(", langs="js ts"),
    _sink("code", r"(?<![\w.])eval\s*\(", langs="py js ts php"),
    _sink("code", r"(?<![\w.])exec\s*\(", langs="py"),
    _sink("code", r"\bnew\s+Function\s*\(", langs="js ts"),
    _sink("code", r"\bvm\s*\.\s*runIn\w+\s*\(", langs="js ts"),
    _sink("code", r"\bcreate_function\s*\(", langs="php"),
    # ScriptEngine/GroovyShell/MVEL/SpEL evaluation of request text.
    _sink("code", r"\b(?:\w*[Ee]ngine|\w*[Ss]hell|mvel|ognl|"
                  r"spel\w*|parser)\s*\.\s*"
                  r"(?:eval|evaluate|parseExpression)\s*\(",
          langs="java"),
    _sink("code", r"\b__import__\s*\(|\bimport_module\s*\(", langs="py"),
    # Path / file inclusion
    _sink("path", r"(?<![\w.])open\s*\(", langs="py"),
    _sink("path", r"\b(?:send_file|sendFile|FileResponse|"
                  r"send_from_directory)\s*\("),
    _sink("path", r"\bfs\s*\.\s*(?:readFile|writeFile|readFileSync|"
                  r"writeFileSync|createReadStream|createWriteStream|"
                  r"unlink|unlinkSync|appendFile)\s*\(", langs="js ts"),
    _sink("path", r"\b(?:os|ioutil)\s*\.\s*(?:Open|ReadFile|Create|"
                  r"OpenFile|WriteFile|Remove)\s*\(", langs="go"),
    _sink("path", r"\bnew\s+(?:[\w.]+\.)?File(?:InputStream|"
                  r"OutputStream|Reader|Writer)?\s*\(", langs="java"),
    _sink("path", r"\bFiles\s*\.\s*(?:readAllBytes|readString|"
                  r"newInputStream|newOutputStream|copy|delete)\s*\(",
          langs="java"),
    _sink("path", r"\bPaths\s*\.\s*get\s*\(", langs="java"),
    _sink("path", r"\b(?:readfile|fopen|file_put_contents|unlink|"
                  r"file_exists)\s*\(", langs="php"),
    _sink("file_inclusion",
          r"\b(?:include_once|include|require_once|require)\b\s*\(?\s*",
          langs="php"),
    _sink("file_inclusion", r"(?<![\w.])require\s*\(", langs="js ts"),
    # SSRF
    _sink("ssrf", r"\brequests\s*\.\s*(?:get|post|put|delete|head|patch|"
                  r"request)\s*\(", langs="py"),
    _sink("ssrf", r"\bhttpx\s*\.\s*(?:get|post|put|delete|head|request|"
                  r"stream)\s*\(", langs="py"),
    _sink("ssrf", r"\burlopen\s*\(", langs="py"),
    _sink("ssrf", r"(?<![\w.])fetch\s*\(", langs="js ts"),
    _sink("ssrf", r"\baxios\s*(?:\.\s*(?:get|post|put|delete|request))?\s*\(",
          langs="js ts"),
    _sink("ssrf", r"\bhttp\s*\.\s*(?:Get|Post|Head|PostForm)\s*\(",
          langs="go"),
    _sink("ssrf", r"\bhttp\s*\.\s*NewRequest(?:WithContext)?\s*\(",
          langs="go", arg=1),
    _sink("ssrf", r"\brestTemplate\s*\.\s*(?:getForObject|postForObject|"
                  r"exchange|getForEntity)\s*\(", langs="java"),
    _sink("ssrf", r"\bnew\s+(?:[\w.]+\.)?URL\s*\(", langs="java"),
    _sink("ssrf", r"\bcurl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,",
          langs="php", arg=2),
    # Deserialization / XXE
    _sink("deserialization",
          r"\b(?:pickle|marshal|dill|cloudpickle)\s*\.\s*loads?\s*\(",
          langs="py"),
    _sink("deserialization", r"\byaml\s*\.\s*(?:load|unsafe_load)\s*\(",
          langs="py"),
    _sink("deserialization", r"(?<![\w.])unserialize\s*\(", langs="php js ts"),
    _sink("deserialization", r"\.\s*readObject\s*\(", langs="java",
          receiver=True),
    _sink("deserialization", r"\bnew\s+ObjectInputStream\s*\(", langs="java"),
    _sink("xxe", r"\b(?:etree|lxml\.etree)\s*\.\s*(?:parse|fromstring|"
                 r"XML|HTML)\s*\(", langs="py"),
    _sink("xxe", r"\bminidom\s*\.\s*(?:parse|parseString)\s*\(", langs="py"),
    _sink("xxe", r"\bxml\s*\.\s*sax\s*\.\s*parse\w*\s*\(", langs="py"),
    _sink("xxe", r"\b(?:simplexml_load_string|simplexml_load_file)\s*\(",
          langs="php"),
    _sink("xxe", r"->\s*loadXML\s*\(", langs="php"),
    _sink("xxe", r"\bdocumentBuilder\s*\.\s*parse\s*\(", langs="java"),
    _sink("xxe", r"\bsaxParser\s*\.\s*parse\s*\(", langs="java"),
    _sink("xxe", r"\b\w*[Ll]ibxml\w*\s*\.\s*parseXml\w*\s*\("
                 r"|(?<![\w.])parseXml\w*\s*\(", langs="js ts"),
    # Template injection
    _sink("template", r"\brender_template_string\s*\(", langs="py"),
    _sink("template", r"\bTemplate\s*\(", langs="py"),
    _sink("template", r"\.\s*from_string\s*\(", langs="py"),
    _sink("template", r"\b(?:nunjucks|ejs|pug|handlebars|Handlebars)\s*\.\s*"
                      r"(?:renderString|render|compile)\s*\(", langs="js ts"),
    _sink("template", r"->\s*createTemplate\s*\(", langs="php"),
    # Go text/html template: template.New(name).Parse(requestText)
    _sink("template", r"(?:template\s*\.\s*New\s*\([^)]*\)|"
                      r"\btmpl\w*|\btemplate\w*)\s*\.\s*Parse\s*\(",
          langs="go"),
    # Java Velocity evaluate(ctx, writer, logTag, requestText) and
    # FreeMarker new Template(name, requestTextReader, cfg).
    _sink("template", r"\bvelocity\s*\.\s*evaluate\s*\(",
          langs="java", arg=3),
    _sink("template", r"\bnew\s+(?:[\w.]+\.)?Template\s*\(",
          langs="java", arg=1),
    # Redirect / header
    _sink("redirect", r"(?<![\w.])redirect\s*\(", langs="py"),
    _sink("redirect", r"\bres\s*\.\s*redirect\s*\(", langs="js ts"),
    _sink("redirect", r"\bsendRedirect\s*\(", langs="java"),
    _sink("redirect", r"\bhttp\s*\.\s*Redirect\s*\(", langs="go", arg=2),
    _sink("redirect", r"\bRedirectResponse\s*\(", langs="py"),
    _sink("header", r"\bres\s*\.\s*setHeader\s*\(", langs="js ts", arg=1),
    _sink("header", r"\bresponse\s*\.\s*(?:setHeader|addHeader)\s*\(",
          langs="java", arg=1),
    _sink("header", r"\bw\s*\.\s*Header\s*\(\s*\)\s*\.\s*Set\s*\(",
          langs="go", arg=1),
)
# PHP sinks whose family depends on the argument's shape/name.
_PHP_FILE_GET = re.compile(r"\bfile_get_contents\s*\(")
_PHP_HEADER = re.compile(r"(?<![\w.])header\s*\(")
_PHP_ECHO = re.compile(r"^\s*(?:echo|print)\b\s*(.+?);?\s*$")
_XXE_SAFE_RE = re.compile(
    r"defusedxml|disallow-doctype-decl|setExpandEntityReferences\s*\(\s*"
    r"false|resolve_entities\s*=\s*False|LIBXML_NONET|"
    r"libxml_disable_entity_loader|setFeature\s*\([^)]*disallow")
_YAML_SAFE_RE = re.compile(r"SafeLoader|safe_load")
_SHELL_TRUE_RE = re.compile(r"shell\s*[:=]\s*(?:True|true)\b")
# Mongo operator keys only -- a PHP $variable is not an operator.
_NOSQL_OPERATOR_RE = re.compile(
    r"\$(?:where|gt|gte|lt|lte|ne|in|nin|or|and|not|nor|regex|exists|"
    r"expr|text|elemMatch|size|all|type|mod)\b")
_SHELL_INTERP_RE = re.compile(
    r"[\"'](?:/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell)[\"']")


# --------------------------------------------------------------------------
# Documents and functions
# --------------------------------------------------------------------------
_EXT_LANG = {
    ".py": "py", ".pyw": "py", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "ts", ".tsx": "ts", ".go": "go", ".java": "java",
    ".php": "php", ".kt": "java", ".cs": "java",
}
# Source languages the taint engine does not cover. Dogfood (Wave
# 15): tokio (.rs) and activerecord (.rb) release artifacts scored
# a silent 0 findings, indistinguishable from clean. Counted and,
# when nothing supported was analysed, reported as INFO no-input.
_UNSUPPORTED_EXTS = frozenset({
    ".rs", ".rb", ".swift", ".scala", ".sc", ".ex", ".exs", ".erl",
    ".hs", ".lua", ".pl", ".pm", ".dart", ".groovy", ".clj", ".ml",
    ".fs", ".r",
})
_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "venv",
              ".venv", "__pycache__", "dist", "build", "target", ".next",
              ".nuxt", "coverage", ".tox", ".mypy_cache", ".pytest_cache"}


def _detect_lang(name: str, text: str) -> str:
    ext = os.path.splitext(str(name).lower())[1]
    if ext in _EXT_LANG:
        return _EXT_LANG[ext]
    if ext in _UNSUPPORTED_EXTS:
        return "unsupported"
    head = text[:4000]
    if "<?php" in head:
        return "php"
    if re.search(r"(?m)^package\s+\w+", head) and "func " in head:
        return "go"
    if re.search(r"\b(?:public|private)\s+(?:static\s+)?class\b", head):
        return "java"
    if re.search(r"(?m)^\s*(?:from|import)\s+[\w.]+\s*(?:import\b|$)", head) \
            or re.search(r"(?m)^\s*def\s+\w+\s*\(", head):
        return "py"
    return "js"


@dataclass
class _Doc:
    name: str
    text: str
    lang: str
    lines: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.text = self.text[:MAX_FILE_BYTES]
        self.lines = self.text.splitlines()[:MAX_LINES]


@dataclass
class _Func:
    name: str
    doc: _Doc
    params: List[Tuple[str, bool]]      # (name, framework-source?)
    start_line: int
    end_line: int
    node: Any = None                    # ast node for Python
    route_handler: bool = False
    body_start_line: int = 0            # first body line (generic)
    body_inline: bool = False           # body code on the brace line


@dataclass
class _Summary:
    sink_records: List[Dict[str, Any]] = field(default_factory=list)
    returns_from: set = field(default_factory=set)
    return_taints: List[_Taint] = field(default_factory=list)
    param_names: List[str] = field(default_factory=list)


def _mask_code(text: str, lang: str) -> str:
    """Blank string/comment contents (length/newlines preserved)."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        two = text[i:i + 2]
        if two in ("//",) or (ch == "#" and lang in ("py", "php")):
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif ch in ("'", '"', "`"):
            quote = ch
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote or (quote != "`" and text[j] == "\n"):
                    break
                j += 1
            for k in range(i + 1, min(j, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _balanced_args(text: str, open_idx: int) -> Tuple[str, int]:
    """Return (inside-text, end-index) for the paren at open_idx."""
    depth = 0
    quote = ""
    i = open_idx
    limit = min(len(text), open_idx + 8000)
    while i < limit:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], i
        i += 1
    return text[open_idx + 1:limit], limit


def _split_top(text: str) -> List[str]:
    parts, depth, quote, start = [], 0, "", 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip() != ""]


_IDENT_RE = re.compile(r"\$?[A-Za-z_]\w*")
_CALL_RE = re.compile(r"([A-Za-z_$][\w$]*(?:\s*(?:\.|->|::)\s*"
                      r"[A-Za-z_$][\w$]*)*)\s*\(")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "sizeof",
             "new", "typeof", "function", "func", "else", "do", "with",
             "print", "echo", "require", "include", "isset", "empty",
             "array", "list", "dict", "set", "len", "str", "int"}


def _last_segment(dotted: str) -> str:
    return re.split(r"\.|->|::", dotted)[-1].strip()


def _sanitizer_families(dotted: str) -> Optional[frozenset]:
    low = re.sub(r"\s+", "", dotted).lower().replace("->", ".") \
        .replace("::", ".")
    if low in _DOTTED_SANITIZERS:
        return _DOTTED_SANITIZERS[low]
    return _SANITIZERS.get(_last_segment(dotted).lower())


# --------------------------------------------------------------------------
# Engine: findings, summaries, call instantiation
# --------------------------------------------------------------------------
class _Engine:
    def __init__(self, docs: List[_Doc]) -> None:
        self.docs = docs
        self.findings: List[Finding] = []
        self._seen = set()
        self.funcs: List[_Func] = []
        self.summaries: Dict[Tuple[str, str], _Summary] = {}
        self._symbolic: Optional[_Summary] = None
        self._suppress = False
        self.deadline = time.time() + TIME_BUDGET_S
        self.truncated = False
        # Python import maps: doc name -> {local name: (doc name, func)}
        self.import_maps: Dict[str, Dict[str, Tuple[str, str]]] = {}

    # -- reporting ------------------------------------------------------
    def report_sink(self, family: str, doc: _Doc, line: int, detail: str,
                    taints: Sequence[_Taint],
                    extra_steps: Sequence[Dict[str, Any]] = ()) -> None:
        for taint in taints:
            if family in taint.clean_for:
                continue
            if taint.param is not None:
                if self._symbolic is not None:
                    record = {"family": family, "doc": doc.name,
                              "line": int(line), "detail": detail,
                              "param": taint.param,
                              "extra": list(taint.steps[1:])
                              + list(extra_steps)}
                    key = (family, doc.name, line, taint.param)
                    if not any((r["family"], r["doc"], r["line"],
                                r["param"]) == key
                               for r in self._symbolic.sink_records):
                        self._symbolic.sink_records.append(record)
                continue
            self._emit(family, doc, line, detail, taint, extra_steps)

    def _emit(self, family: str, doc: _Doc, line: int, detail: str,
              taint: _Taint,
              extra_steps: Sequence[Dict[str, Any]] = ()) -> None:
        if self._suppress:
            return
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        _fam, cid, title, severity, cwe, remediation = _BY_FAMILY[family]
        key = (cid, doc.name, int(line), taint.source_file,
               taint.source_line)
        if key in self._seen:
            return
        self._seen.add(key)
        sink_step = _step("sink", doc.name, line, detail)
        path = list(taint.steps) + list(extra_steps) + [sink_step]
        # Collapse consecutive duplicate steps.
        deduped = []
        for step in path:
            if not deduped or deduped[-1] != step:
                deduped.append(step)
        evidence = ""
        if 1 <= line <= len(doc.lines):
            evidence = doc.lines[line - 1].strip()
        operator = taint.source_kind == "operator"
        acknowledged = bool(re.search(
            r"#\s*(?:noqa:\s*S\d+|nosec\b)", evidence))
        if acknowledged and not operator:
            # Developer-acknowledged sink (bandit S-code / nosec):
            # by-design flows like an auth-gated remote-control eval
            # stay visible at INFO, not CRITICAL (dogfood: Scrapy
            # remote_control eval, '# noqa: S307 - arbitrary code
            # by design', behind bearer-token auth).
            severity = "INFO"
            title = title + " (acknowledged in source)"
        if operator:
            # Local operator input (argv / interactive prompt) is
            # inside the trust boundary of a CLI: keep the flow
            # visible at INFO, never as a HIGH "request data" claim.
            severity = "INFO"
            title = title.replace("request data",
                                  "operator-supplied input")
        self.findings.append(Finding(
            severity=Severity[severity], category=CATEGORY, title=title,
            description=(
                f"Taint flow: {taint.source_desc} at "
                f"{taint.source_file}:{taint.source_line} reaches this "
                f"sink without a recognised sanitizer for this context. "
                + ("The source is operator-supplied (argv/interactive), "
                   "so this is informational unless the program runs "
                   "with privileges the operator does not hold. "
                   if operator else
                   "The sink carries a security acknowledgement "
                   "(noqa S-code / nosec) in source; verify the "
                   "guards around it (auth, opt-in) still hold. "
                   if acknowledged else "")
                + "Static analysis only (POSSIBLE ceiling); confirm "
                "dynamically before treating as exploitable."),
            evidence=redact_text(evidence),
            file_path=doc.name, line_number=int(line),
            remediation=remediation, confidence="POSSIBLE", tier=TIER,
            metadata={
                "check_id": cid, "lane": LANE, "mode_lane": LANE,
                "cwe": cwe, "language": doc.lang,
                "static_only": True,
                "requires_dynamic_confirmation": True,
                "source_kind": taint.source_kind,
                "source": {"file": taint.source_file,
                           "line": taint.source_line,
                           "description": redact_text(taint.source_desc,
                                                      200)},
                "sink": {"file": doc.name, "line": int(line),
                         "detail": redact_text(detail, 200)},
                "taint_path": deduped[:28],
            }))

    # -- call resolution --------------------------------------------------
    def resolve(self, doc: _Doc, dotted: str) -> Optional[Tuple[str, str]]:
        name = _last_segment(dotted)
        if name in _KEYWORDS:
            return None
        imports = self.import_maps.get(doc.name, {})
        head = re.split(r"\.|->|::", dotted)[0].strip()
        if dotted.strip() in imports:
            return imports[dotted.strip()]
        if head in imports and "." in dotted:
            mod_doc, _ = imports[head]
            if (mod_doc, name) in self.summaries:
                return (mod_doc, name)
        if name in imports:
            return imports[name]
        if (doc.name, name) in self.summaries:
            return (doc.name, name)
        candidates = [key for key in self.summaries if key[1] == name]
        if len(candidates) == 1:
            return candidates[0]
        return None

    def instantiate_calls(self, doc: _Doc, stmt: str, line: int,
                          env: Dict[str, List[_Taint]],
                          expr_taints) -> None:
        """Emit/record callee sinks reached by tainted call arguments."""
        for match in _CALL_RE.finditer(stmt[:MAX_LINE_CHARS]):
            dotted = match.group(1)
            name = _last_segment(dotted)
            if name in _KEYWORDS or _sanitizer_families(dotted):
                continue
            key = self.resolve(doc, dotted)
            if key is None:
                continue
            summary = self.summaries.get(key)
            if summary is None or not summary.sink_records:
                continue
            inside, _ = _balanced_args(stmt, match.end() - 1)
            args = _split_top(inside)
            # Keyword arguments (Python) map by name.
            kw_args = {}
            for arg in args:
                kw = re.match(r"^(\w+)\s*=(?!=)\s*(.+)$", arg, re.S)
                if kw:
                    kw_args[kw.group(1)] = kw.group(2)
            docs_by_name = {d.name: d for d in self.docs}
            for record in summary.sink_records:
                param = record["param"]
                arg_expr = None
                if param in kw_args:
                    arg_expr = kw_args[param]
                elif param in summary.param_names:
                    idx = summary.param_names.index(param)
                    if idx < len(args):
                        arg_expr = args[idx]
                if arg_expr is None:
                    continue
                taints = expr_taints(arg_expr, env, doc, line)
                taints = [t for t in taints
                          if sum(1 for s in t.steps
                                 if s["role"] == "call") < MAX_CALL_DEPTH]
                if not taints:
                    continue
                call_step = _step("call", doc.name, line,
                                  f"call to {name}()")
                callee_doc = docs_by_name.get(record["doc"], doc)
                self.report_sink(record["family"], callee_doc,
                                 record["line"], record["detail"], taints,
                                 extra_steps=[call_step]
                                 + list(record["extra"]))

    # -- generic expression taint ----------------------------------------
    def expr_taints(self, expr: str, env: Dict[str, List[_Taint]],
                    doc: _Doc, line: int, depth: int = 0) -> List[_Taint]:
        expr = (expr or "")[:MAX_LINE_CHARS]
        if not expr.strip() or depth > 6:
            return []
        # Allowlisted lookup: OPTIONS[tainted_key] yields a fixed value.
        if re.match(r"^\s*\w*(?:ALLOW\w*|OPTIONS|CHOICES|REGISTRY|"
                    r"DISPATCH)\w*\s*(?:\[|\.\s*get\s*\()", expr):
            return []
        contributions: List[_Taint] = []
        work = expr
        # Interpolations inside strings/templates.
        for inner in re.findall(r"\$\{([^}]{1,200})\}|#\{([^}]{1,200})\}",
                                expr):
            inner_expr = inner[0] or inner[1]
            contributions += self.expr_taints(inner_expr, env, doc, line,
                                              depth + 1)
        for var in re.findall(r'"[^"\n]*?(\$[A-Za-z_]\w*)', expr):
            contributions += env.get(var, []) + env.get(var[1:], [])
        # Blank string contents for identifier/source scanning.
        blanked = _mask_code(work, doc.lang)
        # Sanitizer / clean / local-function call spans.
        spans = []
        for match in _CALL_RE.finditer(blanked):
            dotted = match.group(1)
            name = _last_segment(dotted)
            inside, end = _balanced_args(blanked, match.end() - 1)
            families = _sanitizer_families(dotted)
            if families is not None:
                inner = self.expr_taints(
                    expr[match.end():match.end() + len(inside)],
                    env, doc, line, depth + 1)
                contributions += [t.derive(clean_for=t.clean_for | families)
                                  for t in inner]
                spans.append((match.start(), end + 1))
            elif name in _CLEAN_CALLS or dotted.strip() in _CLEAN_CALLS:
                spans.append((match.start(), end + 1))
            else:
                key = self.resolve(doc, dotted)
                summary = self.summaries.get(key) if key else None
                if summary is not None and name not in _KEYWORDS:
                    args = _split_top(
                        expr[match.end():match.end() + len(inside)])
                    for idx, arg in enumerate(args):
                        kw = re.match(r"^(\w+)\s*=(?!=)\s*(.+)$", arg, re.S)
                        param = kw.group(1) if kw else (
                            summary.param_names[idx]
                            if idx < len(summary.param_names) else None)
                        if param is not None \
                                and param in summary.returns_from:
                            arg_expr = kw.group(2) if kw else arg
                            contributions += [
                                t.derive(_step("call", doc.name, line,
                                               f"return of {name}()"))
                                for t in self.expr_taints(
                                    arg_expr, env, doc, line, depth + 1)]
                    contributions += list(summary.return_taints)
                    spans.append((match.start(), end + 1))
        for start, end in sorted(spans, reverse=True):
            blanked = blanked[:start] + " __clean__ " + blanked[end:]
        # Direct sources.
        if _SOURCE_RE.search(blanked) or "php://input" in expr:
            src_match = _SOURCE_RE.search(blanked)
            matched = src_match.group(0) if src_match else ""
            kind = _source_kind(matched)
            label = ("operator-supplied input" if kind == "operator"
                     else "request-controlled input")
            desc = f"{label} ({matched})" if matched else label
            contributions.append(_Taint(
                doc.name, line, desc,
                (_step("source", doc.name, line, desc),),
                source_kind=kind))
        # Tainted identifiers (receiver or argument position).
        unknown_spans = []
        for match in _CALL_RE.finditer(blanked):
            dotted = match.group(1)
            name = _last_segment(dotted)
            if name in _PROPAGATORS or dotted.strip() in _PROPAGATORS \
                    or name in _KEYWORDS:
                continue
            _inside, end = _balanced_args(blanked, match.end() - 1)
            unknown_spans.append((match.start(), end + 1))
        for ident in _IDENT_RE.finditer(blanked):
            before = blanked[:ident.start()].rstrip()
            if before.endswith((".", "->", "::")):
                continue  # property name, not a variable use
            var = ident.group(0)
            taints = env.get(var) or env.get(var.lstrip("$")) or []
            for taint in taints:
                via = taint.via_unknown or any(
                    start <= ident.start() < end
                    for start, end in unknown_spans)
                contributions.append(taint.derive(via_unknown=via))
        return _merge_taints(contributions)


# --------------------------------------------------------------------------
# Generic (JS/TS, Go, Java, PHP) function extraction and dataflow
# --------------------------------------------------------------------------
_FUNC_PATTERNS = {
    "js": [
        re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"),
        re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                   r"(?:async\s*)?\(([^)]*)\)\s*=>\s*\{"),
        re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                   r"(?:async\s+)?function\s*\(([^)]*)\)\s*\{"),
        # Anonymous route handlers / callbacks: own scope, synthetic name.
        re.compile(r"\b(?:app|router|server|fastify)\s*\.\s*"
                   r"(?:get|post|put|patch|delete|all|use)\s*\([^,]+,\s*"
                   r"(?:async\s*)?\(([^)]*)\)\s*=>\s*\{"),
        re.compile(r"\b(?:app|router|server)\s*\.\s*"
                   r"(?:get|post|put|patch|delete|all|use)\s*\([^,]+,\s*"
                   r"(?:async\s+)?function\s*\(([^)]*)\)\s*\{"),
    ],
    "go": [
        re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*"
                   r"\(([^)]*)\)[^{]*\{"),
        re.compile(r"\bfunc\s*\(([^)]*)\)[^{]*\{"),
    ],
    "java": [
        re.compile(r"(?m)^[ \t]*(?:public|private|protected|static|final|"
                   r"synchronized|abstract|\s)+[\w<>\[\].,?]+\s+"
                   r"([A-Za-z_]\w*)\s*\(([^)]*)\)\s*"
                   r"(?:throws[^{;]+)?\{"),
        re.compile(r"(?m)^[ \t]*(?:public|private|protected)\s+"
                   r"([A-Z]\w*)\s*\(([^)]*)\)\s*(?:throws[^{;]+)?\{"),
    ],
    "php": [
        re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{"),
    ],
}
_FUNC_PATTERNS["ts"] = _FUNC_PATTERNS["js"]
_JAVA_SOURCE_ANNOTATION = re.compile(
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|"
    r"CookieValue|QueryParam|PathParam|FormParam|HeaderParam)\b")
_SPRING_HANDLER = re.compile(
    r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b")


def _parse_params(raw: str, lang: str,
                  handler: bool = False) -> List[Tuple[str, bool]]:
    params: List[Tuple[str, bool]] = []
    for part in _split_top(raw or ""):
        part = part.strip()
        if not part:
            continue
        is_source = bool(_JAVA_SOURCE_ANNOTATION.search(part))
        part = re.sub(r"@\w+(?:\([^)]*\))?", " ", part)
        part = part.split("=")[0].strip()          # default value
        if part.startswith("{") or part.startswith("["):
            for name in _IDENT_RE.findall(part):
                params.append((name.lstrip("$"), is_source))
            continue
        idents = [i for i in _IDENT_RE.findall(part)
                  if i not in ("final", "String", "int", "long", "boolean",
                               "Object", "var", "let", "const")]
        if not idents:
            continue
        if lang == "go":
            name = idents[0]                       # name Type
        elif lang == "php":
            name = idents[-1]
            if not name.startswith("$"):
                name = "$" + name
        else:
            name = idents[-1] if lang == "java" else idents[0]
        if handler and lang == "java" and len(idents) >= 2:
            # Spring binds simple handler parameters from the request.
            is_source = True
        params.append((name, is_source))
    return params


def _extract_generic_funcs(doc: _Doc) -> List[_Func]:
    masked = _mask_code(doc.text, doc.lang)
    funcs: List[_Func] = []
    seen_starts = set()
    for pattern in _FUNC_PATTERNS.get(doc.lang, []):
        for match in pattern.finditer(masked):
            groups = match.groups()
            if len(groups) == 2:
                name, raw_params = groups
            else:
                raw_params = groups[0]
                line_no = masked.count("\n", 0, match.start()) + 1
                name = f"<handler:{line_no}>"
            brace = masked.find("{", match.start(), match.end() + 1)
            if brace == -1 or brace in seen_starts:
                continue
            seen_starts.add(brace)
            depth, i = 0, brace
            while i < len(masked):
                if masked[i] == "{":
                    depth += 1
                elif masked[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            start_line = masked.count("\n", 0, match.start()) + 1
            end_line = masked.count("\n", 0, min(i, len(masked))) + 1
            handler = False
            if doc.lang == "java":
                above = "\n".join(doc.lines[max(0, start_line - 4):
                                            start_line - 1])
                handler = bool(_SPRING_HANDLER.search(above))
            funcs.append(_Func(
                name=name, doc=doc,
                params=_parse_params(raw_params, doc.lang, handler),
                start_line=start_line, end_line=end_line,
                route_handler=handler or name.startswith("<handler"),
                body_start_line=_body_start_line(masked, brace)[0],
                body_inline=_body_start_line(masked, brace)[1]))
    funcs.sort(key=lambda f: (f.start_line, -(f.end_line - f.start_line)))
    return funcs


def _body_start_line(masked: str, brace: int) -> Tuple[int, bool]:
    brace_line = masked.count("\n", 0, brace) + 1
    line_end = masked.find("\n", brace)
    after = masked[brace + 1:line_end if line_end != -1 else len(masked)]
    # Code after '{' on the same line (one-liner body) starts there;
    # otherwise the body starts on the next line.
    inline = bool(after.strip())
    return (brace_line, True) if inline else (brace_line + 1, False)


def _statements(doc: _Doc, start: int, end: int,
                skip_ranges: Sequence[Tuple[int, int]]
                ) -> List[Tuple[int, str]]:
    """Join continuation lines, split top-level semicolons."""
    masked_lines = _mask_code(doc.text, doc.lang).splitlines()
    out: List[Tuple[int, str]] = []
    buf, buf_line = "", start
    line_no = start
    while line_no <= min(end, len(doc.lines)):
        if any(s <= line_no <= e for s, e in skip_ranges):
            line_no += 1
            continue
        raw = doc.lines[line_no - 1][:MAX_LINE_CHARS]
        masked = masked_lines[line_no - 1] if line_no - 1 < len(masked_lines) \
            else raw
        if not buf:
            buf, buf_line = raw.strip(), line_no
            masked_buf = masked.strip()
        else:
            buf += " " + raw.strip()
            masked_buf += " " + masked.strip()
        depth = sum(masked_buf.count(c) for c in "([") \
            - sum(masked_buf.count(c) for c in ")]")
        continues = depth > 0 or masked_buf.rstrip().endswith(
            (",", ".", "+", "&&", "||", "->", "=", "?", ":"))
        if continues and line_no - buf_line < 8 and line_no < end:
            line_no += 1
            continue
        # Split on top-level semicolons (masked view keeps offsets).
        depth, quote, last = 0, "", 0
        pieces = []
        for idx, ch in enumerate(buf):
            if quote:
                if ch == "\\":
                    continue
                if ch == quote:
                    quote = ""
            elif ch in ("'", '"', "`"):
                quote = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == ";" and depth == 0:
                pieces.append(buf[last:idx])
                last = idx + 1
        pieces.append(buf[last:])
        for piece in pieces:
            piece = piece.strip()
            if piece:
                out.append((buf_line, piece))
        buf = ""
        line_no += 1
    if buf.strip():
        out.append((buf_line, buf.strip()))
    return out


_GUARD_PATTERNS = (
    # (regex with var in group 'v', families cleaned)
    (re.compile(r"\bif\s*\(?\s*(?P<v>\$?\w+)\s+not\s+in\b"), _ALL_FAMILIES),
    (re.compile(r"\bif\s*\(?\s*not\s+(?P<v>\$?\w+)\s+in\b"), _ALL_FAMILIES),
    (re.compile(r"!\s*[\w$.]+\s*\.\s*(?:includes|contains)\s*\(\s*"
                r"(?P<v>\$?\w+)\s*\)"), _ALL_FAMILIES),
    (re.compile(r"!\s*in_array\s*\(\s*(?P<v>\$\w+)\s*,"), _ALL_FAMILIES),
    (re.compile(r"!\s*[\w.]+\s*\[\s*(?P<v>\w+)\s*\]"), _ALL_FAMILIES),
    (re.compile(r"\bnot\s+re\s*\.\s*(?:fullmatch|match)\s*\([^,]+,\s*"
                r"(?P<v>\w+)\s*\)"), _ALL_FAMILIES),
    (re.compile(r"!\s*/[^/\n]+/\s*\.\s*test\s*\(\s*(?P<v>\w+)\s*\)"),
     _ALL_FAMILIES),
    (re.compile(r"!\s*(?P<v>\w+)\s*\.\s*matches\s*\("), _ALL_FAMILIES),
    (re.compile(r"(?:not|!)\s*(?:\w+\s*\.\s*)?"
                r"(?:is_safe_url|url_has_allowed_host_and_scheme|"
                r"isSafeUrl|isAllowedHost)\s*\(\s*(?P<v>\w+)\s*\)"),
     frozenset({"ssrf", "redirect"})),
    (re.compile(r"urlparse\s*\(\s*(?P<v>\w+)\s*\)\s*\.\s*"
                r"(?:netloc|hostname)\s+not\s+in\b"),
     frozenset({"ssrf", "redirect"})),
    (re.compile(r"\bnot\s+(?P<v>\w+)\s*\.\s*startswith\s*\("),
     frozenset({"path", "file_inclusion", "redirect"})),
    (re.compile(r"!\s*strings\s*\.\s*HasPrefix\s*\(\s*(?P<v>\w+)\s*,"),
     frozenset({"path", "file_inclusion"})),
)
_EARLY_EXIT_RE = re.compile(
    r"\b(?:return|raise|throw|die|exit|abort|panic)\b|"
    r"\bres\s*\.\s*status\s*\([^)]*\)\s*\.\s*(?:end|send)\b|"
    r"\bhttp\s*\.\s*Error\s*\(")
_ASSIGN_RE = re.compile(
    r"^(?:export\s+)?(?:var|let|const|final|static|public|private|"
    r"protected)?\s*(?:[A-Za-z_][\w<>\[\].?,]*\s+)?"
    r"(\$?[A-Za-z_]\w*)(?:\s*:\s*[\w<>\[\]|]+)?\s*"
    r"(\+?=|\.=|:=)(?![=<>])\s*(.+)$", re.S)
_MULTI_ASSIGN_RE = re.compile(
    r"^(?:var|let|const)?\s*(\$?\w+(?:\s*,\s*\$?\w+)+)\s*"
    r"(\+?=|:=)(?![=<>])\s*(.+)$", re.S)
_DESTRUCTURE_RE = re.compile(
    r"^(?:const|let|var)\s*[\{\[]([^}\]]+)[\}\]]\s*=\s*(.+)$", re.S)
_CONTAINER_ASSIGN_RE = re.compile(
    r"^(\$?[A-Za-z_]\w*)\s*(?:\[[^\]]*\]|\.\s*\w+)\s*\+?=(?![=<>])\s*(.+)$",
    re.S)
_APPEND_RE = re.compile(
    r"^(\$?[A-Za-z_]\w*)\s*(?:\.\s*|->\s*)(?:append|push|add|extend|"
    r"writeString)\s*\((.+)\)\s*$", re.S)
_FOR_RE = re.compile(
    r"\bfor\s*\(?\s*(?:const|let|var)?\s*(\$?\w+)\s+"
    r"(?:of|in)\s+([^)]+)\)?")
_FOREACH_PHP_RE = re.compile(
    r"\bforeach\s*\(\s*(.+?)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)\s*\)")
_GO_RANGE_RE = re.compile(
    r"\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:=\s*range\s+(.+?)\s*\{?\s*$")
_COMPARISON_RE = re.compile(
    r"^(?:not\s+|!\s*)?[\w$.\[\]'\"() ]+?\s*(?:==|!=|<=|>=|<|>|\bin\b|"
    r"\bis\b)\s*[\w$.\[\]'\"() ]+$")


class _GenericRunner:
    def __init__(self, engine: _Engine, doc: _Doc,
                 funcs: Sequence[_Func]) -> None:
        self.engine = engine
        self.doc = doc
        self.funcs = list(funcs)
        self.xxes_safe = bool(_XXE_SAFE_RE.search(doc.text))

    def run(self, func: Optional[_Func], symbolic: bool) -> _Summary:
        doc = self.doc
        env: Dict[str, List[_Taint]] = {}
        summary = _Summary()
        if func is not None:
            summary.param_names = [name for name, _ in func.params]
            for name, is_source in func.params:
                if symbolic:
                    desc = f"parameter {name} of {func.name}()"
                    env[name] = [_Taint(
                        doc.name, func.start_line, desc,
                        (_step("source", doc.name, func.start_line, desc),),
                        param=name)]
                elif is_source:
                    desc = f"framework request parameter {name}"
                    env[name] = [_Taint(
                        doc.name, func.start_line, desc,
                        (_step("source", doc.name, func.start_line, desc),))]
            nested = [(f.start_line, f.end_line) for f in self.funcs
                      if f is not func
                      and func.start_line < f.start_line
                      and f.end_line <= func.end_line]
            body_start = func.body_start_line or func.start_line
            statements = _statements(doc, body_start, func.end_line,
                                     nested)
            if func.body_inline and statements \
                    and statements[0][0] == body_start:
                first_line, first_stmt = statements[0]
                if "{" in first_stmt:
                    rest = first_stmt.split("{", 1)[1].strip()
                    pieces = [(first_line, piece.strip())
                              for piece in rest.split(";")
                              if piece.strip()
                              and piece.strip() not in ("})", ")", "}")]
                    statements = pieces + statements[1:]
        else:
            statements = _statements(
                doc, 1, len(doc.lines),
                [(f.start_line, f.end_line) for f in self.funcs])
        previous = self.engine._symbolic
        self.engine._symbolic = summary if symbolic else None
        try:
            for idx, (line, stmt) in enumerate(statements):
                if time.time() > self.engine.deadline:
                    self.engine.truncated = True
                    break
                self._statement(stmt, line, env, statements, idx, summary)
        finally:
            self.engine._symbolic = previous
        return summary

    # -- one statement ----------------------------------------------------
    def _statement(self, stmt: str, line: int,
                   env: Dict[str, List[_Taint]],
                   statements: Sequence[Tuple[int, str]], idx: int,
                   summary: _Summary) -> None:
        engine, doc = self.engine, self.doc
        stmt = stmt[:MAX_LINE_CHARS]
        if self._apply_guard(stmt, env, statements, idx):
            return
        self._sink_scan(stmt, line, env)
        engine.instantiate_calls(
            doc, stmt, line, env,
            lambda e, en, d, ln: engine.expr_taints(e, en, d, ln))
        # Return value taint (summary building).
        ret = re.match(r"^\s*return\b\s*(.+)$", stmt, re.S)
        if ret:
            for taint in engine.expr_taints(ret.group(1), env, doc, line):
                if taint.param is not None:
                    summary.returns_from.add(taint.param)
                else:
                    summary.return_taints = _merge_taints(
                        summary.return_taints + [taint])
            return
        # Loop variables inherit iterable taint.
        for pattern, groups in ((_FOREACH_PHP_RE, (2, 1)),
                                (_GO_RANGE_RE, (1, 2)),
                                (_FOR_RE, (1, 2))):
            match = pattern.search(stmt)
            if match:
                var, iterable = match.group(groups[0]), match.group(groups[1])
                taints = engine.expr_taints(iterable, env, doc, line)
                if taints:
                    env[var] = taints
                break
        # Destructuring.
        match = _DESTRUCTURE_RE.match(stmt)
        if match:
            taints = engine.expr_taints(match.group(2), env, doc, line)
            for part in match.group(1).split(","):
                name = part.split(":")[-1].split("=")[0].strip().lstrip(".")
                if re.fullmatch(r"\$?\w+", name):
                    if taints:
                        env[name] = taints
                    else:
                        env.pop(name, None)
            return
        # Container mutation taints the container.
        match = _CONTAINER_ASSIGN_RE.match(stmt) or _APPEND_RE.match(stmt)
        if match and not _ASSIGN_RE.match(stmt):
            taints = engine.expr_taints(match.group(2), env, doc, line)
            if taints:
                env[match.group(1)] = _merge_taints(
                    env.get(match.group(1), []) + taints)
            return
        # Multi assignment.
        match = _MULTI_ASSIGN_RE.match(stmt)
        if match:
            targets = [t.strip() for t in match.group(1).split(",")]
            values = _split_top(match.group(3))
            if len(values) == len(targets):
                for target, value in zip(targets, values):
                    self._assign(target, value, line, env, stmt)
            else:
                taints = engine.expr_taints(match.group(3), env, doc, line)
                for pos, target in enumerate(targets):
                    if pos == 0 and taints:
                        env[target] = taints
                    else:
                        env.pop(target, None)
            return
        match = _ASSIGN_RE.match(stmt)
        if match and match.group(1) not in _KEYWORDS:
            target, op, rhs = match.groups()
            if op in ("+=", ".="):
                taints = engine.expr_taints(rhs, env, doc, line)
                if taints:
                    env[target] = _merge_taints(
                        env.get(target, []) + [
                            t.derive(_step("propagator", doc.name, line,
                                           stmt))
                            for t in taints])
            else:
                self._assign(target, rhs, line, env, stmt)

    def _assign(self, target: str, rhs: str, line: int,
                env: Dict[str, List[_Taint]], stmt: str) -> None:
        if _COMPARISON_RE.match(rhs.strip()) and "+" not in rhs:
            env.pop(target, None)
            return
        taints = self.engine.expr_taints(rhs, env, self.doc, line)
        if taints:
            env[target] = [t.derive(_step("propagator", self.doc.name,
                                          line, stmt)) for t in taints]
        else:
            env.pop(target, None)

    def _apply_guard(self, stmt: str, env: Dict[str, List[_Taint]],
                     statements: Sequence[Tuple[int, str]],
                     idx: int) -> bool:
        if "if" not in stmt and "unless" not in stmt:
            return False
        matched = False
        for pattern, families in _GUARD_PATTERNS:
            match = pattern.search(stmt)
            if not match:
                continue
            var = match.group("v")
            # Guard must actually bail out (here or in the next lines).
            window = stmt + " " + " ".join(
                s for _ln, s in statements[idx + 1:idx + 3])
            if not _EARLY_EXIT_RE.search(window):
                continue
            matched = True
            if var in env:
                env[var] = [t.derive(clean_for=t.clean_for | families)
                            for t in env[var]]
            elif var.lstrip("$") in env:
                key = var.lstrip("$")
                env[key] = [t.derive(clean_for=t.clean_for | families)
                            for t in env[key]]
        return matched

    # -- sink scanning ------------------------------------------------------
    def _sink_scan(self, stmt: str, line: int,
                   env: Dict[str, List[_Taint]]) -> None:
        engine, doc = self.engine, self.doc
        # PHP echo / header / file_get_contents shape-dependent sinks.
        if doc.lang == "php":
            echo = _PHP_ECHO.match(stmt)
            if echo:
                engine.report_sink(
                    "xss", doc, line, stmt,
                    engine.expr_taints(echo.group(1), env, doc, line))
            header = _PHP_HEADER.search(stmt)
            if header:
                inside, _ = _balanced_args(stmt, stmt.find("(", header.start()))
                family = "redirect" if "location:" in inside.lower() \
                    else "header"
                engine.report_sink(
                    family, doc, line, stmt,
                    engine.expr_taints(inside, env, doc, line))
            get = _PHP_FILE_GET.search(stmt)
            if get:
                inside, _ = _balanced_args(stmt, stmt.find("(", get.start()))
                args = _split_top(inside)
                arg = args[0] if args else inside
                family = "ssrf" if re.search(r"url|uri|link|http",
                                             arg, re.I) else "path"
                engine.report_sink(
                    family, doc, line, stmt,
                    engine.expr_taints(arg, env, doc, line))
        for sink in _SINKS:
            if sink.langs and doc.lang not in sink.langs:
                continue
            for match in sink.pattern.finditer(stmt):
                self._check_sink(sink, match, stmt, line, env)

    def _check_sink(self, sink: _Sink, match: re.Match, stmt: str,
                    line: int, env: Dict[str, List[_Taint]]) -> None:
        engine, doc = self.engine, self.doc
        family = sink.family
        if doc.lang == "php" and "->" in match.group(0) \
                and "query" in match.group(0):
            xpath_receiver = bool(re.search(
                r"\$(?:xp|xpath|domXPath|domxpath)\s*->\s*query", stmt)) \
                or "DOMXPath" in doc.text
            if family == "sql" and xpath_receiver:
                return
            if family == "xpath" and not xpath_receiver:
                return
        if family == "xxe" and self.xxes_safe:
            return
        if family == "deserialization" and _YAML_SAFE_RE.search(stmt):
            return
        matched = match.group(0)
        if matched.endswith("("):
            open_idx = match.end() - 1
        elif "(" in matched:
            open_idx = match.start() + matched.find("(")
        else:
            open_idx = -1
        if open_idx == -1:
            # Assignment-style sink (innerHTML =, include $x, ...).
            arg_expr = stmt[match.end():].strip().rstrip(";")
            if family == "dom_xss" and "__html" in arg_expr:
                arg_expr = arg_expr.split("__html", 1)[-1].lstrip(" :")
            taints = engine.expr_taints(arg_expr, env, doc, line)
            engine.report_sink(family, doc, line, stmt, taints)
            return
        inside, _ = _balanced_args(stmt, open_idx)
        args = _split_top(inside)
        arg_idx = sink.arg
        if "NewRequestWithContext" in match.group(0):
            arg_idx = 2
        # Shell gates: list-form / fixed-binary exec is a trap.
        if family == "command":
            if "subprocess" in match.group(0) or "spawn" in match.group(0):
                if not _SHELL_TRUE_RE.search(stmt):
                    first = args[0] if args else ""
                    if first.strip().startswith(("[", "(")):
                        return
                    if "spawn" in match.group(0):
                        return
            if doc.lang == "go" and "Command" in match.group(0):
                if not _SHELL_INTERP_RE.search(stmt):
                    # Tainted program name still counts; tainted argv to a
                    # fixed binary does not (option injection aside).
                    if not args or not engine.expr_taints(
                            args[0], env, doc, line):
                        return
                    arg_idx = 0
            if "ProcessBuilder" in match.group(0) \
                    and not _SHELL_INTERP_RE.search(stmt):
                if not args or not engine.expr_taints(args[0], env, doc,
                                                      line):
                    return
                arg_idx = 0
            if "Runtime" in stmt and args and args[0].strip().startswith(
                    ("new String", "{")) \
                    and not _SHELL_INTERP_RE.search(stmt):
                return
        if family == "command" and (
                _SHELL_INTERP_RE.search(stmt)
                or _SHELL_TRUE_RE.search(stmt)):
            taints = engine.expr_taints(", ".join(args), env, doc, line)
            engine.report_sink(family, doc, line, stmt, taints)
            return
        if arg_idx >= len(args) and args and not sink.receiver:
            arg_idx = len(args) - 1
        if arg_idx >= len(args):
            if sink.receiver:
                receiver = re.search(r"(\$?\w+)\s*(?:\.|->)\s*\w+\s*$",
                                     stmt[:match.start() + 1])
                # Receiver sits before the sink name in the statement.
                recv_match = re.search(
                    r"(\$?\w+)\s*(?:\.|->)\s*" + re.escape(
                        _last_segment(match.group(0).strip(" ("))) + r"\b",
                    stmt)
                var = recv_match.group(1) if recv_match else None
                if var and var in env:
                    engine.report_sink(family, doc, line, stmt, env[var])
            return
        arg_expr = args[arg_idx]
        # Keyword form: requests.get(url=tainted), open(file=tainted).
        kw = re.match(r"^(?:url|file|path|name)\s*=(?!=)\s*(.+)$",
                      arg_expr, re.S)
        if kw:
            arg_expr = kw.group(1)
        if family == "nosql":
            stripped = arg_expr.strip()
            if not _NOSQL_OPERATOR_RE.search(arg_expr) \
                    and not re.fullmatch(
                    r"\$?\w+(?:\s*\.\s*\w+)*", stripped) \
                    and not _SOURCE_RE.search(arg_expr):
                return  # plain equality filter with literal keys
        taints = engine.expr_taints(arg_expr, env, doc, line)
        engine.report_sink(family, doc, line, stmt, taints)


# --------------------------------------------------------------------------
# Python AST dataflow
# --------------------------------------------------------------------------
_ROUTE_DECORATOR_RE = re.compile(
    r"\.\s*(?:route|get|post|put|patch|delete|head|options)\s*\(|"
    r"\bapi_view\b|\broute\s*\(")
_FASTAPI_SOURCE_RE = re.compile(
    r"\b(?:Query|Path|Body|Header|Cookie|Form|File)\s*\(")
_SAFE_RETURN_CALLS = {"jsonify", "render_template", "render", "redirect",
                      "JsonResponse", "send_file", "send_from_directory",
                      "Response", "JSONResponse", "PlainTextResponse"}


def _dotted(node: Any) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _unparse(node: Any) -> str:
    try:
        return ast.unparse(node)[:1000]
    except Exception:
        return ""


def _target_names(node: Any) -> List[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        names: List[str] = []
        for elt in node.elts:
            names += _target_names(elt)
        return names
    if isinstance(node, ast.Starred):
        return _target_names(node.value)
    return []


class _PyRunner:
    def __init__(self, engine: _Engine, doc: _Doc, tree: ast.Module,
                 funcs: Sequence[_Func]) -> None:
        self.engine = engine
        self.doc = doc
        self.tree = tree
        self.funcs = list(funcs)
        self.xxes_safe = bool(_XXE_SAFE_RE.search(doc.text))
        self.globals_env: Dict[str, List[_Taint]] = {}

    # -- entry points -----------------------------------------------------
    def run_module(self, emit: bool = True) -> Dict[str, List[_Taint]]:
        env: Dict[str, List[_Taint]] = {}
        previous = self.engine._symbolic
        self.engine._symbolic = None
        suppress = getattr(self.engine, "_suppress", False)
        self.engine._suppress = not emit
        try:
            self._block(self.tree.body, env, _Summary(), None)
        finally:
            self.engine._symbolic = previous
            self.engine._suppress = suppress
        self.globals_env = env
        return env

    def run(self, func: _Func, symbolic: bool) -> _Summary:
        env: Dict[str, List[_Taint]] = {
            k: list(v) for k, v in self.globals_env.items()}
        summary = _Summary(param_names=[n for n, _ in func.params])
        for name, is_source in func.params:
            if symbolic:
                desc = f"parameter {name} of {func.name}()"
                env[name] = [_Taint(
                    self.doc.name, func.start_line, desc,
                    (_step("source", self.doc.name, func.start_line, desc),),
                    param=name)]
            elif is_source:
                desc = f"framework request parameter {name}"
                env[name] = [_Taint(
                    self.doc.name, func.start_line, desc,
                    (_step("source", self.doc.name, func.start_line, desc),))]
            else:
                env.pop(name, None)
        previous = self.engine._symbolic
        self.engine._symbolic = summary if symbolic else None
        try:
            self._block(func.node.body, env, summary, func)
        finally:
            self.engine._symbolic = previous
        return summary

    # -- statements ---------------------------------------------------------
    def _block(self, stmts: Sequence[ast.stmt],
               env: Dict[str, List[_Taint]], summary: _Summary,
               func: Optional[_Func]) -> None:
        for stmt in stmts:
            if time.time() > self.engine.deadline:
                self.engine.truncated = True
                return
            self._stmt(stmt, env, summary, func)

    @staticmethod
    def _merge_env(dst: Dict[str, List[_Taint]],
                   *srcs: Dict[str, List[_Taint]]) -> None:
        keys = set()
        for src in srcs:
            keys.update(src)
        for key in keys:
            merged = _merge_taints(
                [t for src in srcs for t in src.get(key, [])])
            if merged:
                dst[key] = merged
            else:
                dst.pop(key, None)

    @staticmethod
    def _exits(stmts: Sequence[ast.stmt]) -> bool:
        for stmt in stmts:
            if isinstance(stmt, (ast.Return, ast.Raise)):
                return True
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value,
                                                         ast.Call):
                if _last_segment(_dotted(stmt.value.func)) in (
                        "abort", "exit", "quit", "die"):
                    return True
        return False

    def _guard_info(self, test: ast.expr):
        """(var, families, safe_when_true) or None."""
        negated = False
        node = test
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            negated = True
            node = node.operand
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = node.left
            if isinstance(node.ops[0], (ast.In, ast.NotIn)) \
                    and isinstance(left, ast.Name):
                safe_true = isinstance(node.ops[0], ast.In)
                return left.id, _ALL_FAMILIES, safe_true != negated
            # urlparse(u).netloc not in HOSTS
            text = _unparse(node)
            match = re.search(
                r"urlparse\((\w+)\)\.(?:netloc|hostname)\s+(not\s+)?in\b",
                text)
            if match:
                return match.group(1), frozenset({"ssrf", "redirect"}), \
                    bool(match.group(2)) == negated
            return None
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            name = _last_segment(dotted)
            if name in ("fullmatch", "match") and len(node.args) >= 2 \
                    and isinstance(node.args[1], ast.Name):
                return node.args[1].id, _ALL_FAMILIES, not negated
            if name in ("is_safe_url", "url_has_allowed_host_and_scheme") \
                    and node.args and isinstance(node.args[0], ast.Name):
                return node.args[0].id, frozenset({"ssrf", "redirect"}), \
                    not negated
            if name == "startswith" and isinstance(node.func,
                                                   ast.Attribute) \
                    and isinstance(node.func.value, ast.Name):
                return node.func.value.id, \
                    frozenset({"path", "file_inclusion", "redirect"}), \
                    not negated
        return None

    @staticmethod
    def _clean_var(env: Dict[str, List[_Taint]], var: str,
                   families: frozenset) -> None:
        if var in env:
            env[var] = [t.derive(clean_for=t.clean_for | families)
                        for t in env[var]]

    def _stmt(self, stmt: ast.stmt, env: Dict[str, List[_Taint]],
              summary: _Summary, func: Optional[_Func]) -> None:
        doc = self.doc
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef, ast.Import, ast.ImportFrom,
                             ast.Pass, ast.Global, ast.Nonlocal)):
            return
        if isinstance(stmt, ast.If):
            self._scan(stmt.test, env)
            guard = self._guard_info(stmt.test)
            body_env = {k: list(v) for k, v in env.items()}
            else_env = {k: list(v) for k, v in env.items()}
            if guard:
                var, families, safe_true = guard
                self._clean_var(body_env if safe_true else else_env,
                                var, families)
            self._block(stmt.body, body_env, summary, func)
            self._block(stmt.orelse, else_env, summary, func)
            branches = []
            if not self._exits(stmt.body):
                branches.append(body_env)
            if stmt.orelse:
                if not self._exits(stmt.orelse):
                    branches.append(else_env)
            else:
                branches.append(else_env)
            if branches:
                self._merge_env(env, *branches)
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._scan(stmt.iter, env)
            taints = self.expr_taints(stmt.iter, env)
            for _ in range(2):  # second pass: loop-carried taint
                body_env = {k: list(v) for k, v in env.items()}
                for name in _target_names(stmt.target):
                    if taints:
                        body_env[name] = taints
                self._block(stmt.body, body_env, summary, func)
                self._merge_env(env, env, body_env)
            self._block(stmt.orelse, env, summary, func)
            return
        if isinstance(stmt, ast.While):
            self._scan(stmt.test, env)
            for _ in range(2):
                body_env = {k: list(v) for k, v in env.items()}
                self._block(stmt.body, body_env, summary, func)
                self._merge_env(env, env, body_env)
            self._block(stmt.orelse, env, summary, func)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._scan(item.context_expr, env)
                if item.optional_vars is not None:
                    taints = self.expr_taints(item.context_expr, env)
                    for name in _target_names(item.optional_vars):
                        if taints:
                            env[name] = taints
            self._block(stmt.body, env, summary, func)
            return
        if isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
            branches = []
            body_env = {k: list(v) for k, v in env.items()}
            self._block(stmt.body, body_env, summary, func)
            branches.append(body_env)
            for handler in stmt.handlers:
                handler_env = {k: list(v) for k, v in env.items()}
                self._block(handler.body, handler_env, summary, func)
                branches.append(handler_env)
            self._merge_env(env, *branches)
            self._block(stmt.orelse, env, summary, func)
            self._block(stmt.finalbody, env, summary, func)
            return
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self._scan(stmt.value, env)
                taints = self.expr_taints(stmt.value, env)
                for taint in taints:
                    if taint.param is not None:
                        summary.returns_from.add(taint.param)
                    else:
                        summary.return_taints = _merge_taints(
                            summary.return_taints + [taint])
                if func is not None and func.route_handler and taints \
                        and not isinstance(stmt.value,
                                           (ast.Dict, ast.List, ast.Tuple)):
                    call_name = _last_segment(_dotted(stmt.value.func)) \
                        if isinstance(stmt.value, ast.Call) else ""
                    if call_name not in _SAFE_RETURN_CALLS:
                        direct = [t for t in taints if not t.via_unknown]
                        self.engine.report_sink(
                            "xss", doc, stmt.lineno, _unparse(stmt),
                            direct)
            return
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            value = stmt.value
            if value is None:
                return
            self._scan(value, env)
            targets = stmt.targets if isinstance(stmt, ast.Assign) \
                else [stmt.target]
            # response.headers[...] = tainted  -> header injection
            for target in targets:
                if isinstance(target, ast.Subscript) \
                        and isinstance(target.value, ast.Attribute) \
                        and target.value.attr == "headers":
                    self.engine.report_sink(
                        "header", doc, stmt.lineno, _unparse(stmt),
                        self.expr_taints(value, env))
            if isinstance(value, ast.Compare):
                taints: List[_Taint] = []
            else:
                taints = self.expr_taints(value, env)
            line = stmt.lineno
            detail = _unparse(stmt)
            stepped = [t.derive(_step("propagator", doc.name, line,
                                      detail)) for t in taints]
            for target in targets:
                if isinstance(value, (ast.Tuple, ast.List)) \
                        and isinstance(target, (ast.Tuple, ast.List)) \
                        and len(value.elts) == len(target.elts) \
                        and not isinstance(stmt, ast.AugAssign):
                    for sub_target, sub_value in zip(target.elts,
                                                     value.elts):
                        sub_taints = self.expr_taints(sub_value, env)
                        for name in _target_names(sub_target):
                            if sub_taints:
                                env[name] = [t.derive(_step(
                                    "propagator", doc.name, line, detail))
                                    for t in sub_taints]
                            else:
                                env.pop(name, None)
                    continue
                names = _target_names(target)
                if names:
                    for name in names:
                        if isinstance(stmt, ast.AugAssign):
                            if stepped:
                                env[name] = _merge_taints(
                                    env.get(name, []) + stepped)
                        elif stepped:
                            env[name] = stepped
                        else:
                            env.pop(name, None)
                elif isinstance(target, (ast.Attribute, ast.Subscript)):
                    base = target
                    while isinstance(base, (ast.Attribute, ast.Subscript)):
                        base = base.value
                    if isinstance(base, ast.Name) and stepped:
                        env[base.id] = _merge_taints(
                            env.get(base.id, []) + stepped)
            return
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in _target_names(target):
                    env.pop(name, None)
            return
        # Expr / Assert / Raise / anything else: scan + recurse.
        self._scan(stmt, env)
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt):
                self._stmt(child, env, summary, func)

    # -- sink + call scanning ------------------------------------------------
    def _scan(self, node: Any, env: Dict[str, List[_Taint]]) -> None:
        count = 0
        for child in ast.walk(node):
            count += 1
            if count > 5000:
                break
            if isinstance(child, ast.Call):
                self._check_call(child, env)
                self._instantiate(child, env)

    def _check_call(self, call: ast.Call,
                    env: Dict[str, List[_Taint]]) -> None:
        dotted = _dotted(call.func)
        pseudo = _unparse(call)
        line = call.lineno
        for sink in _SINKS:
            if sink.langs and "py" not in sink.langs:
                continue
            if not sink.pattern.search(pseudo):
                continue
            family = sink.family
            if family == "xxe" and self.xxes_safe:
                continue
            if family == "deserialization" and _YAML_SAFE_RE.search(pseudo):
                continue
            if family == "command" and "subprocess" in dotted:
                shell = any(kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                            for kw in call.keywords)
                if not shell and call.args and isinstance(
                        call.args[0], (ast.List, ast.Tuple)):
                    continue  # list form, no shell: trap
                if not shell and call.args and isinstance(
                        call.args[0], ast.Constant):
                    continue
            if sink.arg >= len(call.args) and call.args:
                arg_node = call.args[-1]
                taints = self.expr_taints(arg_node, env)
                self.engine.report_sink(family, self.doc, line, pseudo,
                                        taints)
                continue
            if sink.arg >= len(call.args):
                # Keyword forms: requests.get(url=...), open(file=...)
                kw_taints: List[_Taint] = []
                for kw in call.keywords:
                    if kw.arg in ("url", "file", "path", "name"):
                        kw_taints += self.expr_taints(kw.value, env)
                if kw_taints:
                    self.engine.report_sink(family, self.doc, line, pseudo,
                                            kw_taints)
                continue
            arg_node = call.args[sink.arg]
            if family == "nosql":
                arg_text = _unparse(arg_node)
                if not _NOSQL_OPERATOR_RE.search(arg_text) \
                        and not isinstance(
                        arg_node, (ast.Name, ast.Attribute, ast.Subscript,
                                   ast.Call)):
                    continue
            taints = self.expr_taints(arg_node, env)
            self.engine.report_sink(family, self.doc, line, pseudo, taints)

    def _instantiate(self, call: ast.Call,
                     env: Dict[str, List[_Taint]]) -> None:
        dotted = _dotted(call.func)
        if not dotted:
            return
        name = _last_segment(dotted)
        if name in _KEYWORDS or _sanitizer_families(dotted):
            return
        key = self.engine.resolve(self.doc, dotted)
        summary = self.engine.summaries.get(key) if key else None
        if summary is None or not summary.sink_records:
            return
        docs_by_name = {d.name: d for d in self.engine.docs}
        kw_nodes = {kw.arg: kw.value for kw in call.keywords if kw.arg}
        for record in summary.sink_records:
            param = record["param"]
            arg_node = kw_nodes.get(param)
            if arg_node is None and param in summary.param_names:
                idx = summary.param_names.index(param)
                if idx < len(call.args):
                    arg_node = call.args[idx]
            if arg_node is None:
                continue
            taints = [t for t in self.expr_taints(arg_node, env)
                      if sum(1 for s in t.steps
                             if s["role"] == "call") < MAX_CALL_DEPTH]
            if not taints:
                continue
            call_step = _step("call", self.doc.name, call.lineno,
                              f"call to {name}()")
            callee_doc = docs_by_name.get(record["doc"], self.doc)
            self.engine.report_sink(
                record["family"], callee_doc, record["line"],
                record["detail"], taints,
                extra_steps=[call_step] + list(record["extra"]))

    # -- expression taint ------------------------------------------------------
    def _source_taint(self, node: Any) -> Optional[_Taint]:
        text = _unparse(node)
        if not _SOURCE_RE.search(text):
            return None
        if not re.search(r"\brequest\b|\breq\b|\binput\s*\(|\bargv\b|"
                         r"\$_", text):
            return None
        # Only source-shaped nodes, not arbitrary wrappers: the match must
        # be the node itself or its receiver chain head.
        if isinstance(node, ast.Call):
            head = _dotted(node.func)
            if not (head.startswith(("request", "req.")) or head == "input"
                    or ".args" in head or ".form" in head
                    or ".GET" in head or ".POST" in head
                    or ".json" in head or ".values" in head
                    or ".headers" in head or ".cookies" in head
                    or ".files" in head or ".data" in head):
                return None
        kind = _source_kind(text)
        label = ("operator-supplied input" if kind == "operator"
                 else "request-controlled input")
        desc = f"{label} ({text[:80]})"
        line = getattr(node, "lineno", 1)
        return _Taint(self.doc.name, line, desc,
                      (_step("source", self.doc.name, line, desc),),
                      source_kind=kind)

    def expr_taints(self, node: Any,
                    env: Dict[str, List[_Taint]]) -> List[_Taint]:
        if node is None or isinstance(node, ast.Constant):
            return []
        if isinstance(node, ast.Name):
            return list(env.get(node.id, []))
        if isinstance(node, ast.Compare):
            return []
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return []
        if isinstance(node, ast.Call):
            return self._call_taints(node, env)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            if isinstance(node, ast.Subscript):
                base = node.value
                if isinstance(base, ast.Name) and re.search(
                        r"ALLOW|OPTIONS|CHOICES|REGISTRY|DISPATCH",
                        base.id):
                    return []
            source = self._source_taint(node)
            if source is not None:
                return [source]
            if isinstance(node, ast.Subscript):
                return _merge_taints(
                    self.expr_taints(node.value, env)
                    + self.expr_taints(node.slice, env))
            return self.expr_taints(node.value, env)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp,
                             ast.DictComp)):
            inner_env = {k: list(v) for k, v in env.items()}
            taints: List[_Taint] = []
            for gen in node.generators:
                iter_taints = self.expr_taints(gen.iter, inner_env)
                taints += iter_taints
                for name in _target_names(gen.target):
                    if iter_taints:
                        inner_env[name] = iter_taints
            if isinstance(node, ast.DictComp):
                taints += self.expr_taints(node.key, inner_env)
                taints += self.expr_taints(node.value, inner_env)
            else:
                taints += self.expr_taints(node.elt, inner_env)
            return _merge_taints(taints)
        if isinstance(node, ast.Lambda):
            return []
        taints = []
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                taints += self.expr_taints(child, env)
            elif isinstance(child, ast.keyword):
                taints += self.expr_taints(child.value, env)
        return _merge_taints(taints)

    def _call_taints(self, node: ast.Call,
                     env: Dict[str, List[_Taint]]) -> List[_Taint]:
        dotted = _dotted(node.func)
        name = _last_segment(dotted)
        source = self._source_taint(node)
        if source is not None:
            return [source]
        arg_taints: List[_Taint] = []
        for arg in node.args:
            arg_taints += self.expr_taints(arg, env)
        for kw in node.keywords:
            arg_taints += self.expr_taints(kw.value, env)
        receiver_taints: List[_Taint] = []
        if isinstance(node.func, ast.Attribute):
            receiver_taints = self.expr_taints(node.func.value, env)
            base = node.func.value
            if name == "get" and isinstance(base, ast.Name) and re.search(
                    r"ALLOW|OPTIONS|CHOICES|REGISTRY|DISPATCH", base.id):
                return []
        families = _sanitizer_families(dotted) if dotted else None
        if families is None and name == "render" and isinstance(
                node.func, ast.Attribute):
            # template.render(context): Django/Jinja autoescaping
            # makes the rendered result safe for XSS; context data
            # stays tainted for other families (dogfood: flatpages
            # HttpResponse(template.render({'flatpage': f})) HIGH FP).
            families = frozenset({"xss", "dom_xss"})
        if families is not None:
            return [t.derive(clean_for=t.clean_for | families)
                    for t in _merge_taints(arg_taints + receiver_taints)]
        if name in _CLEAN_CALLS or dotted in _CLEAN_CALLS:
            return []
        key = self.engine.resolve(self.doc, dotted) if dotted else None
        summary = self.engine.summaries.get(key) if key else None
        if summary is not None and name not in _KEYWORDS:
            out: List[_Taint] = []
            kw_nodes = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            for idx, arg in enumerate(node.args):
                if idx < len(summary.param_names) \
                        and summary.param_names[idx] in summary.returns_from:
                    out += [t.derive(_step("call", self.doc.name,
                                           node.lineno,
                                           f"return of {name}()"))
                            for t in self.expr_taints(arg, env)]
            for kw_name, kw_value in kw_nodes.items():
                if kw_name in summary.returns_from:
                    out += [t.derive(_step("call", self.doc.name,
                                           node.lineno,
                                           f"return of {name}()"))
                            for t in self.expr_taints(kw_value, env)]
            out += list(summary.return_taints)
            return _merge_taints(out)
        if name in _PROPAGATORS or dotted in _PROPAGATORS:
            return _merge_taints(receiver_taints + arg_taints)
        # Unknown call: may-analysis propagation, marked as such.
        return [t.derive(via_unknown=True)
                for t in _merge_taints(receiver_taints + arg_taints)]


def _extract_py_funcs(doc: _Doc, tree: ast.Module) -> List[_Func]:
    funcs: List[_Func] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorators = " ".join(_unparse(d) for d in node.decorator_list)
        route = bool(_ROUTE_DECORATOR_RE.search(decorators))
        args = list(node.args.posonlyargs) + list(node.args.args)
        defaults: Dict[str, Any] = {}
        if node.args.defaults:
            for arg, default in zip(args[-len(node.args.defaults):],
                                    node.args.defaults):
                defaults[arg.arg] = default
        params: List[Tuple[str, bool]] = []
        first_is_request = bool(args) and args[0].arg == "request"
        # Framework URL kwargs are str/int; a param whose data
        # attributes are read/written (page.title, page.required) is
        # an object passed by internal callers, not request data
        # (dogfood: render_flatpage(request, f) 3x HIGH FP). String
        # method calls (name.upper()) keep the param tainted.
        object_params = set()
        if first_is_request:
            called_attrs = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(
                        sub.func, ast.Attribute) and isinstance(
                        sub.func.value, ast.Name):
                    called_attrs.add(
                        (sub.func.value.id, sub.func.attr))
            for sub in ast.walk(node):
                if isinstance(sub, ast.Attribute) and isinstance(
                        sub.value, ast.Name) and (
                        sub.value.id, sub.attr) not in called_attrs:
                    object_params.add(sub.value.id)
        for pos, arg in enumerate(args + list(node.args.kwonlyargs)):
            is_source = False
            if arg.arg not in ("self", "cls", "request"):
                if route:
                    is_source = True
                elif first_is_request and pos > 0 and \
                        arg.arg not in object_params:
                    is_source = True
                elif arg.arg in defaults and _FASTAPI_SOURCE_RE.search(
                        _unparse(defaults[arg.arg])):
                    is_source = True
                elif arg.annotation is not None and \
                        _FASTAPI_SOURCE_RE.search(_unparse(arg.annotation)):
                    is_source = True
            params.append((arg.arg, is_source))
        if node.args.vararg is not None:
            params.append((node.args.vararg.arg, False))
        if node.args.kwarg is not None:
            params.append((node.args.kwarg.arg, False))
        funcs.append(_Func(name=node.name, doc=doc, params=params,
                           start_line=node.lineno,
                           end_line=node.end_lineno or node.lineno,
                           node=node, route_handler=route))
    return funcs


def _build_import_maps(engine: _Engine,
                       py_trees: Dict[str, ast.Module]) -> None:
    def doc_for_module(module: str) -> Optional[str]:
        if not module:
            return None
        tail = module.split(".")[-1]
        suffix = module.replace(".", "/") + ".py"
        for doc in engine.docs:
            if doc.lang != "py":
                continue
            if doc.name.endswith(suffix) or os.path.splitext(
                    os.path.basename(doc.name))[0] == tail:
                return doc.name
        return None

    for doc in engine.docs:
        tree = py_trees.get(doc.name)
        if tree is None:
            continue
        mapping: Dict[str, Tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                target = doc_for_module(node.module or "")
                if target:
                    for alias in node.names:
                        mapping[alias.asname or alias.name] = (
                            target, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    target = doc_for_module(alias.name)
                    if target:
                        mapping[alias.asname or alias.name.split(".")[0]] = (
                            target, "")
        engine.import_maps[doc.name] = mapping


# --------------------------------------------------------------------------
# Result, input normalisation, orchestration, scanner wrapper
# --------------------------------------------------------------------------
@dataclass
class SastResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "discovery": self.discovery,
            "differential": self.differential,
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "line_number": f.line_number,
                 "confidence": f.confidence, "tier": f.tier,
                 "remediation": f.remediation, "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name=LANE,
            description="SAST taint analysis of provided source "
                        "(source->sink flows, sanitizer-aware, offline, "
                        "POSSIBLE ceiling)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}
_SECRETS_HANDOFF = (
    "Hardcoded-secret candidates are reported at INFO with values "
    "redacted as a hand-off; the secrets lane owns confirmation, "
    "rotation advice and history purging.")


def _secret_findings(engine: _Engine, doc: _Doc) -> None:
    _fam, cid, title, severity, cwe, remediation = _BY_FAMILY["secret"]
    for line_no, line in enumerate(doc.lines, start=1):
        match = _SECRET_ASSIGN_RE.search(line[:MAX_LINE_CHARS])
        if not match:
            continue
        value = match.group(2)
        if _PLACEHOLDER_RE.match(value.strip()) or len(set(value)) <= 2:
            continue
        if re.search(r"(?i)(?:_field(?:_name|_id)?|_fieldname)$",
                     match.group(1)):
            # password1_field_name = 'password1' names a form field;
            # it is not a credential value (dogfood: 9 INFO FPs on
            # Django/Scrapy auth forms).
            continue
        if len(engine.findings) >= MAX_FINDINGS:
            engine.truncated = True
            return
        shown = _fingerprint(value)
        engine.findings.append(Finding(
            severity=Severity[severity], category=CATEGORY, title=title,
            description=(
                f"A literal value ({shown}) is assigned to "
                f"'{match.group(1)}' in source. " + _SECRETS_HANDOFF),
            evidence=redact_text(line.strip()),
            file_path=doc.name, line_number=line_no,
            remediation=remediation, confidence="POSSIBLE", tier=TIER,
            metadata={"check_id": cid, "lane": LANE, "mode_lane": LANE,
                      "cwe": cwe, "language": doc.lang,
                      "static_only": True,
                      "requires_dynamic_confirmation": False,
                      "secrets_handoff": True,
                      "value_fingerprint": shown,
                      "source": {"file": doc.name, "line": line_no,
                                 "description": "hardcoded literal"},
                      "sink": {"file": doc.name, "line": line_no,
                               "detail": "secret assignment"},
                      "taint_path": [_step("source", doc.name, line_no,
                                           "hardcoded literal"),
                                     _step("sink", doc.name, line_no,
                                           "secret assignment")]}))


# --------------------------------------------------------------------------
# Sink-only checks (no taint source required).
#
# Dogfood FN class: filesystem/untrusted-derived values reaching a
# shell string, and silent TLS-verification downgrades, have no
# "request data" source, so taint alone cannot see them.  These are
# pattern checks at MEDIUM/POSSIBLE: a built string command (variable,
# f-string, concatenation, %-format, .format) executed via
# shell=True / os.system / os.popen, and TLS verification switched off
# (_create_unverified_context, verify=False, CERT_NONE,
# check_hostname=False, rejectUnauthorized:false, InsecureSkipVerify).
# Traps that stay silent: list-form exec, constant literal commands,
# shlex.quote()-escaped interpolation, and scanner/probe-context TLS
# probing (path under scanners//validation//probes/ or a
# scanner/probe module name, or a '# sast-exempt: tls' comment) --
# a security scanner must be able to talk to broken-TLS targets.
# --------------------------------------------------------------------------

_SHELL_FUNCS = {"run", "Popen", "call", "check_output", "check_call",
                "getoutput", "getstatusoutput"}
_SCANNER_CONTEXT_DIRS = {"scanners", "scanner", "validation", "probes",
                         "probe", "probing"}
_TLS_EXEMPT_RE = re.compile(r"#\s*sast-exempt:\s*tls\b", re.I)
_SHELL_EXEMPT_RE = re.compile(r"#\s*sast-exempt:\s*shell\b", re.I)


_PROBE_CONTEXT_RE = re.compile(
    r"(?i)probe|scanner|verify_ssl|target[- ]probing|"
    r"security assessment")


def _scanner_context(doc: _Doc, line: int = 0) -> bool:
    segments = [seg.lower() for seg in
                doc.name.replace("\\", "/").split("/") if seg]
    if any(seg in _SCANNER_CONTEXT_DIRS for seg in segments[:-1]):
        return True
    base = segments[-1] if segments else ""
    if "scanner" in base or "probe" in base:
        return True
    # Whole-text context checks, cached per doc: this runs per sink
    # candidate and a whole-text regex per call is quadratic on
    # large files. Governed offensive tooling outside a scanners/
    # tree (dogfood: chain_executor.py): an allowlist/scope gate
    # plus a kill switch or approval gate means TLS-off is target
    # probing under rails, not a client silently trusting any
    # certificate. Both markers are required; a plain client
    # mentioning a target stays flagged.
    governed = getattr(doc, "_governed_probing", None)
    if governed is None:
        governed = bool(
            re.search(r"class\s+\w*Scanner\b", doc.text)
            or (re.search(r"(?i)allowlist|scope_hosts|"
                          r"target_allowlist", doc.text)
                and re.search(r"(?i)kill[ _]?switch|"
                              r"approval[ _]?gate|authorized|scope",
                              doc.text)))
        doc._governed_probing = governed  # type: ignore[attr-defined]
    if governed:
        return True
    if line:
        window = "\n".join(doc.lines[max(0, line - 7):line + 6])
        if _PROBE_CONTEXT_RE.search(window):
            return True
    return False


def _sink_finding(engine: _Engine, family: str, doc: _Doc, line: int,
                  detail: str, description: str,
                  dedupe_near: bool = False) -> None:
    if len(engine.findings) >= MAX_FINDINGS:
        engine.truncated = True
        return
    _fam, cid, title, severity, cwe, remediation = _BY_FAMILY[family]
    key = (cid, doc.name, int(line))
    if key in engine._seen:
        return
    if dedupe_near and family == "tls_verify" and any(
            f.metadata.get("check_id") == cid
            and f.file_path == doc.name
            and abs(f.line_number - int(line)) <= 3
            for f in engine.findings):
        return          # check_hostname + CERT_NONE pair = one finding
    engine._seen.add(key)
    evidence = doc.lines[line - 1].strip() \
        if 1 <= line <= len(doc.lines) else ""
    engine.findings.append(Finding(
        severity=Severity[severity], category=CATEGORY, title=title,
        description=description,
        evidence=redact_text(evidence),
        file_path=doc.name, line_number=int(line),
        remediation=remediation, confidence="POSSIBLE", tier=TIER,
        metadata={"check_id": cid, "lane": LANE, "mode_lane": LANE,
                  "cwe": cwe, "language": doc.lang,
                  "static_only": True, "sink_only": True,
                  "requires_dynamic_confirmation": True,
                  "source": {"file": doc.name, "line": int(line),
                             "description": "built string / config "
                                            "(no request taint needed)"},
                  "sink": {"file": doc.name, "line": int(line),
                           "detail": redact_text(detail, 200)},
                  "taint_path": [_step("sink", doc.name, int(line),
                                       detail)]}))


def _is_built_string(node: Any) -> bool:
    """True for a command expression built from non-constant parts."""
    if isinstance(node, ast.JoinedStr):          # f-string
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant)
                    and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call):               # "...".format(...)
        func = node.func
        return isinstance(func, ast.Attribute) and func.attr == "format"
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
        return True                              # variable-held command
    return False


def _contains_call(node: Any, attr: str) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            func = sub.func
            if isinstance(func, ast.Attribute) and func.attr == attr:
                return True
            if isinstance(func, ast.Name) and func.id == attr:
                return True
    return False


def _sink_only_py(engine: _Engine, doc: _Doc,
                  tree: ast.Module) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            dotted = _dotted(func)
            last = _last_segment(dotted)
            line = int(getattr(node, "lineno", 0) or 0)
            line_text = doc.lines[line - 1] if 1 <= line <= len(
                doc.lines) else ""
            # --- shell string command ---
            shell_kw = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant)
                and kw.value.value is True for kw in node.keywords)
            is_os_shell = dotted in ("os.system", "os.popen") or (
                last in ("system", "popen")
                and dotted.split(".")[0] == "os")
            if node.args and (is_os_shell
                              or (shell_kw and last in _SHELL_FUNCS)):
                cmd = node.args[0]
                if not isinstance(cmd, (ast.List, ast.Tuple)) \
                        and _is_built_string(cmd) \
                        and not _contains_call(cmd, "quote") \
                        and not _SHELL_EXEMPT_RE.search(line_text):
                    _sink_finding(
                        engine, "shell_string", doc, line,
                        f"{dotted or last}(<built string>"
                        + (", shell=True)" if shell_kw else ")"),
                        "A shell command built from variable/format "
                        "parts is executed through a shell. Values "
                        "derived from the filesystem or other "
                        "untrusted input (paths, installer arguments, "
                        "archive member names) become shell injection "
                        "here even though no request data is involved. "
                        "Static analysis only (POSSIBLE ceiling).")
            # --- TLS verification off ---
            if _scanner_context(doc, line) \
                    or _TLS_EXEMPT_RE.search(line_text):
                continue
            if last == "_create_unverified_context":
                _sink_finding(
                    engine, "tls_verify", doc, line,
                    "ssl._create_unverified_context()",
                    "An unverified TLS context is created: "
                    "certificates are not validated, so any "
                    "on-path attacker can impersonate the server. "
                    "Silent retry-without-verification after an "
                    "SSLError is the same downgrade. Static "
                    "analysis only (POSSIBLE ceiling).")
                continue
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(
                        kw.value, ast.Constant) \
                        and kw.value.value is False:
                    _sink_finding(
                        engine, "tls_verify", doc, line,
                        f"{dotted or last}(..., verify=False)",
                        "TLS certificate verification is disabled "
                        "(verify=False): any on-path attacker can "
                        "impersonate the server. Static analysis "
                        "only (POSSIBLE ceiling).")
                elif kw.arg in ("verify", "verify_mode") \
                        and _last_segment(_dotted(kw.value)) \
                        == "CERT_NONE":
                    _sink_finding(
                        engine, "tls_verify", doc, line,
                        f"{dotted or last}(..., CERT_NONE)",
                        "TLS certificate verification is disabled "
                        "(CERT_NONE): any on-path attacker can "
                        "impersonate the server. Static analysis "
                        "only (POSSIBLE ceiling).")
        elif isinstance(node, ast.Assign):
            line = int(getattr(node, "lineno", 0) or 0)
            if _scanner_context(doc, line):
                continue
            line_text = doc.lines[line - 1] if 1 <= line <= len(
                doc.lines) else ""
            if _TLS_EXEMPT_RE.search(line_text):
                continue
            for target in node.targets:
                if not isinstance(target, ast.Attribute):
                    continue
                if target.attr == "verify_mode" and _last_segment(
                        _dotted(node.value)) == "CERT_NONE":
                    _sink_finding(
                        engine, "tls_verify", doc, line,
                        "verify_mode = ssl.CERT_NONE",
                        "TLS certificate verification is disabled "
                        "(verify_mode=CERT_NONE) outside a "
                        "scanner/probe context. Static analysis "
                        "only (POSSIBLE ceiling).", dedupe_near=True)
                elif target.attr == "check_hostname" and isinstance(
                        node.value, ast.Constant) \
                        and node.value.value is False:
                    _sink_finding(
                        engine, "tls_verify", doc, line,
                        "check_hostname = False",
                        "TLS hostname verification is disabled "
                        "(check_hostname=False) outside a "
                        "scanner/probe context. Static analysis "
                        "only (POSSIBLE ceiling).", dedupe_near=True)


_TLS_LEXICAL_RE = re.compile(
    r"rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true")
_SHELL_LEXICAL_RE = re.compile(
    r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^'\")]*\+)")


def _sink_only_lexical(engine: _Engine, doc: _Doc) -> None:
    """JS/Go (and unparseable Python) sink-only patterns."""
    scanner_ctx = _scanner_context(doc)
    for line_no, line in enumerate(doc.lines, start=1):
        if _SHELL_LEXICAL_RE.search(line) \
                and not _SHELL_EXEMPT_RE.search(line):
            _sink_finding(
                engine, "shell_string", doc, line_no,
                "exec(<built string>)",
                "A shell command built from interpolated/concatenated "
                "parts is executed through a shell; filesystem- or "
                "otherwise untrusted-derived values become shell "
                "injection. Static analysis only (POSSIBLE ceiling).")
        if not scanner_ctx and _TLS_LEXICAL_RE.search(line) \
                and not _TLS_EXEMPT_RE.search(line):
            _sink_finding(
                engine, "tls_verify", doc, line_no,
                "TLS verification disabled in client options",
                "TLS certificate verification is disabled in the "
                "client configuration outside a scanner/probe "
                "context. Static analysis only (POSSIBLE ceiling).")


def _run_engine(docs: List[_Doc], errors: List[str],
                include_test_fixtures: bool = False,
                excluded_fixture_dirs: Sequence[str] = (),
                unsupported_files: int = 0) -> SastResult:
    unsupported_docs = [d for d in docs if d.lang == "unsupported"]
    unsupported_files += len(unsupported_docs)
    docs = [d for d in docs if d.lang != "unsupported"]
    engine = _Engine(docs)
    engine._suppress = False
    py_trees: Dict[str, ast.Module] = {}
    runners: Dict[str, Any] = {}
    funcs_by_doc: Dict[str, List[_Func]] = {}
    for doc in docs:
        if doc.lang == "py":
            try:
                tree = ast.parse(doc.text)
                node_count = sum(1 for _ in ast.walk(tree))
                if node_count > MAX_AST_NODES:
                    raise ValueError("AST node cap exceeded")
                py_trees[doc.name] = tree
                funcs = _extract_py_funcs(doc, tree)
                funcs_by_doc[doc.name] = funcs
                runners[doc.name] = _PyRunner(engine, doc, tree, funcs)
                continue
            except (SyntaxError, ValueError, RecursionError) as exc:
                errors.append(
                    f"{doc.name}: Python AST parse failed "
                    f"({type(exc).__name__}); lexical fallback used")
        funcs = _extract_generic_funcs(doc)
        funcs_by_doc[doc.name] = funcs
        runners[doc.name] = _GenericRunner(engine, doc, funcs)
    engine.funcs = [f for funcs in funcs_by_doc.values() for f in funcs]
    _build_import_maps(engine, py_trees)
    # Seed empty summaries so call resolution works during round 1, and
    # collect Python module globals before function analysis.
    for func in engine.funcs:
        engine.summaries.setdefault(
            (func.doc.name, func.name),
            _Summary(param_names=[n for n, _ in func.params]))
    for doc in docs:
        runner = runners[doc.name]
        if isinstance(runner, _PyRunner):
            runner.run_module(emit=False)
    # Inter-procedural summaries, bounded rounds (= call depth budget).
    for _round in range(SUMMARY_ROUNDS):
        if time.time() > engine.deadline:
            engine.truncated = True
            break
        for func in engine.funcs:
            summary = runners[func.doc.name].run(func, symbolic=True)
            engine.summaries[(func.doc.name, func.name)] = summary
    # Concrete runs: module level + every function.
    for doc in docs:
        runner = runners[doc.name]
        if isinstance(runner, _PyRunner):
            runner.run_module(emit=True)
        else:
            runner.run(None, symbolic=False)
        for func in funcs_by_doc[doc.name]:
            runner.run(func, symbolic=False)
        _secret_findings(engine, doc)
        if doc.name in py_trees:
            _sink_only_py(engine, doc, py_trees[doc.name])
        else:
            _sink_only_lexical(engine, doc)
    # Sink-only shell findings yield to a taint command finding on
    # the same line (the taint path is the stronger evidence) --
    # unless that flow is operator-supplied INFO, which is weaker
    # evidence than the sink-only MEDIUM.
    taint_command = {(f.file_path, f.line_number)
                     for f in engine.findings
                     if f.metadata.get("check_id")
                     == "sast.command_injection_taint"
                     and f.severity != Severity.INFO}
    deduped = [f for f in engine.findings
               if not (f.metadata.get("check_id")
                       == "sast.shell_true_string_command"
                       and (f.file_path, f.line_number)
                       in taint_command)]
    # One finding per (check, file, line): the same sink reached from
    # two entry points (dogfood: open(out_path) from two sys.argv
    # mains) is one issue; keep the strongest severity so a remote
    # flow outranks an operator INFO on the same sink.
    best: Dict[Tuple[Any, str, int], Finding] = {}
    for finding in deduped:
        key = (finding.metadata.get("check_id"), finding.file_path,
               finding.line_number)
        current = best.get(key)
        if current is None or _SEV_ORDER.get(
                finding.severity, 9) < _SEV_ORDER.get(
                current.severity, 9):
            best[key] = finding
    deduped = list(best.values())
    if unsupported_files and not docs:
        _fam, cid, title, _sev, cwe, remediation = \
            _BY_FAMILY["unsupported"]
        deduped.append(Finding(
            severity=Severity.INFO, category=CATEGORY, title=title,
            description=(
                f"{unsupported_files} source file(s) in languages "
                "this lane does not analyse (supported: Python, "
                "JS/TS, Go, Java/Kotlin/C#, PHP) and no supported "
                "source, so nothing was audited. This is a "
                "no-input result, not evidence the code is clean."),
            evidence=f"unsupported_files={unsupported_files}",
            file_path="", line_number=0, remediation=remediation,
            confidence="POSSIBLE", tier=TIER,
            metadata={"check_id": cid, "lane": LANE,
                      "mode_lane": LANE, "cwe": cwe,
                      "unsupported_files": unsupported_files}))
    for finding in deduped:
        if is_fixture_path(finding.file_path):
            finding.metadata["fixture"] = True
            finding.metadata["scope"] = "test-fixture"
    findings = sorted(
        deduped,
        key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                       str(f.metadata.get("check_id")), f.file_path,
                       f.line_number))[:MAX_FINDINGS]
    fixture_findings = [f for f in findings
                        if f.metadata.get("fixture")]
    headline = [f for f in findings if not f.metadata.get("fixture")]
    summary = {
        "files": len(docs),
        "lines": sum(len(d.lines) for d in docs),
        "findings": len(findings),
        "by_severity": dict(Counter(f.severity.value for f in findings)),
        "by_check_id": dict(Counter(str(f.metadata.get("check_id"))
                                    for f in findings)),
        "by_language": dict(Counter(d.lang for d in docs)),
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
        "confidence_ceiling": "POSSIBLE",
        "tier": TIER,
        "truncated": engine.truncated,
        "secrets_handoff": _SECRETS_HANDOFF,
        "include_test_fixtures": bool(include_test_fixtures),
        "excluded_test_fixture_dirs": list(excluded_fixture_dirs),
        "headline_findings": len(headline),
        "headline_by_severity": dict(Counter(
            f.severity.value for f in headline)),
        "fixture_findings": len(fixture_findings),
        "unsupported_files": unsupported_files,
    }
    return SastResult(findings=findings, summary=summary, errors=errors,
                      sources=[d.name for d in docs])


def _docs_from_data(data: Any, source: str = "") -> Tuple[List[_Doc],
                                                          List[str]]:
    docs: List[_Doc] = []
    errors: List[str] = []
    total = [0]

    def add(name: str, text: Any) -> None:
        if len(docs) >= MAX_FILES:
            errors.append("file cap reached; extra inputs skipped")
            return
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="ignore")
        text = str(text or "")
        if "\x00" in text[:4096]:
            errors.append(f"{name}: binary content skipped")
            return
        if len(text) > MAX_FILE_BYTES:
            text = text[:MAX_FILE_BYTES]
            errors.append(f"{name}: truncated to size cap")
        total[0] += len(text)
        if total[0] > MAX_TOTAL_BYTES:
            errors.append("total size cap reached; extra inputs skipped")
            return
        docs.append(_Doc(name=str(name), text=text,
                         lang=_detect_lang(str(name), text)))

    def walk(value: Any, hint: str) -> None:
        if value is None:
            return
        if isinstance(value, dict):
            if "content" in value or "text" in value or "source" in value:
                add(value.get("path") or value.get("name") or hint
                    or "provided.py",
                    value.get("content", value.get("text",
                                                   value.get("source"))))
                return
            for key, item in list(value.items())[:MAX_FILES]:
                if isinstance(item, (dict, list, tuple)):
                    walk(item, str(key))
                else:
                    add(str(key), item)
            return
        if isinstance(value, (list, tuple)):
            if len(value) == 2 and all(isinstance(v, str) for v in value) \
                    and "\n" in value[1]:
                add(value[0], value[1])
                return
            for item in list(value)[:MAX_FILES]:
                walk(item, hint)
            return
        if isinstance(value, (str, bytes)):
            text = value.decode("utf-8", errors="ignore") \
                if isinstance(value, bytes) else value
            if "\n" not in text and os.path.exists(text):
                sub_docs, sub_errors, _excl, _unsup = \
                    _docs_from_paths([text])
                docs.extend(sub_docs[:MAX_FILES - len(docs)])
                errors.extend(sub_errors)
                return
            add(hint or source or "provided.py", text)
            return
        errors.append(f"unsupported input type: {type(value).__name__}")

    walk(data, source)
    return docs, errors


def _docs_from_paths(paths: Sequence[str],
                     include_test_fixtures: bool = False
                     ) -> Tuple[List[_Doc], List[str], List[str], int]:
    docs: List[_Doc] = []
    errors: List[str] = []
    excluded_fixture_dirs: List[str] = []
    unsupported_files = 0
    total = 0
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        candidates: List[Tuple[str, str]] = []
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                if not include_test_fixtures:
                    for d in dirs:
                        if is_fixture_dir_name(d):
                            excluded_fixture_dirs.append(
                                os.path.relpath(os.path.join(root, d),
                                                path))
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in _SKIP_DIRS
                    and not d.startswith(".")
                    and (include_test_fixtures
                         or not is_fixture_dir_name(d)))
                for name in sorted(names):
                    full = os.path.join(root, name)
                    ext = os.path.splitext(name.lower())[1]
                    if ext in _UNSUPPORTED_EXTS:
                        unsupported_files += 1
                    elif ext in _EXT_LANG:
                        # Test files beside the code (gin *_test.go)
                        # are fixture scope in a walk; naming one
                        # explicitly below remains the opt-in.
                        if not include_test_fixtures and \
                                is_test_filename(name):
                            excluded_fixture_dirs.append(
                                os.path.relpath(full, path))
                            continue
                        candidates.append((full, os.path.relpath(full,
                                                                 path)))
                if len(candidates) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            candidates.append((path, os.path.basename(path)))
        else:
            errors.append(f"{path}: not found")
            continue
        for full, display in candidates:
            if len(docs) >= MAX_FILES or total >= MAX_TOTAL_BYTES:
                errors.append("file/size cap reached; extra files skipped")
                break
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    errors.append(f"{display}: skipped, exceeds size cap")
                    continue
                with open(full, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read(MAX_FILE_BYTES + 1)
            except OSError as exc:
                errors.append(f"{display}: {exc.strerror or exc}")
                continue
            if "\x00" in text[:4096]:
                continue
            total += len(text)
            # Keep the operator-supplied path visible for explicit files
            # and cross-file resolution; directory walks use relpaths.
            name = display if os.path.isdir(path) else full
            docs.append(_Doc(name=name, text=text,
                             lang=_detect_lang(name, text)))
    return docs, errors, sorted(set(excluded_fixture_dirs)), \
        unsupported_files


_CORPUS_KEYS = ("repo_corpus", "codebase_corpus", "repositories",
                "repos", "repo_snapshots")
_EVENT_KEYS = ("scan_events", "finding_events",
               "scan_finding_events", "finding_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_sast_corpus(corpus, *, events=()):
    """Corpus discovery over repo snapshots + scan events
    (app.sast_whitebox_diff, corpus-seeded offline, nothing
    executed or contacted)."""
    from .sast_whitebox_diff import discover_sast_corpus as _discover
    return _discover(corpus, events=events)


def analyze_sast_differential(baseline, current):
    """Snapshot differential between two repo corpora
    (app.sast_whitebox_diff)."""
    from .sast_whitebox_diff import \
        analyze_sast_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from source data.

    Returns (discovery, differential, extra_findings, rest) where
    ``rest`` is the remaining {filename: content} source data.
    """
    bundle = dict(data)
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    events = []
    for key in _EVENT_KEYS:
        if bundle.get(key):
            events = bundle.pop(key)
            break
        bundle.pop(key, None)
    baseline = current = None
    for key in _BASELINE_KEYS:
        if bundle.get(key) is not None:
            baseline = bundle.pop(key)
            break
        bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if bundle.get(key) is not None:
            current = bundle.pop(key)
            break
        bundle.pop(key, None)
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra: List[Finding] = []
    if corpus is not None or events:
        found, discovery = discover_sast_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_sast_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle



def analyze_sast(data: Any = None, paths: Optional[Sequence[str]] = None,
                 source: str = "",
                 include_test_fixtures: bool = False) -> SastResult:
    """Analyse provided source data and/or local paths.

    ``data`` may be source text, a ``{filename: content}`` dict, a list
    of ``{"path": ..., "content": ...}`` records, a list of local paths,
    or a single local path.  ``paths`` are files/directories on disk
    (vendored/build dirs skipped).  Nothing is executed or contacted.

    A dict may also carry ``repo_corpus``/``repos`` (repository
    snapshots) plus ``scan_events`` aggregates for Wave 19 corpus
    discovery, and ``baseline_snapshot`` + ``current_snapshot`` for
    the snapshot differential; those keys are analysed by
    app.sast_whitebox_diff and excluded from the source analysis.
    """
    docs: List[_Doc] = []
    errors: List[str] = []
    excluded: List[str] = []
    unsupported = 0
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except (ValueError, TypeError, RecursionError):
            parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = parsed
    if isinstance(data, dict) and any(
            k in data for k in _BUNDLE_KEYS):
        discovery, differential, extra_findings, data = \
            _split_bundle(data)
        if not data:
            data = None
    if paths:
        path_docs, path_errors, excluded, unsupported = \
            _docs_from_paths(
                paths, include_test_fixtures=include_test_fixtures)
        docs += path_docs
        errors += path_errors
    if data is not None:
        data_docs, data_errors = _docs_from_data(data, source)
        docs += data_docs
        errors += data_errors
    if not docs and not errors and not extra_findings \
            and not discovery and not differential:
        errors.append("no source documents in provided data")
    result = _run_engine(docs[:MAX_FILES], errors,
                         include_test_fixtures=include_test_fixtures,
                         excluded_fixture_dirs=excluded,
                         unsupported_files=unsupported)
    if extra_findings or discovery or differential:
        result.findings = sorted(
            result.findings + extra_findings,
            key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                           str(f.metadata.get("check_id")),
                           f.file_path, f.line_number))
        result.discovery = discovery
        result.differential = differential
        result.summary["findings"] = len(result.findings)
    return result


def analyze_sast_paths(paths: Sequence[str],
                       include_test_fixtures: bool = False
                       ) -> SastResult:
    """Analyse local source files/directories (bounded walk).

    Test/fixture/benchmark trees under a walked directory are
    excluded by default (planted detector fixtures are not headline
    findings); pass ``include_test_fixtures=True`` to scan them
    tagged, or point at the tree itself.
    """
    # Explicit JSON bundle files route to corpus discovery /
    # differential instead of the source walk.
    bundle_results: List[SastResult] = []
    source_paths: List[str] = []
    for path in list(paths or []):
        parsed = None
        if os.path.isfile(str(path)) \
                and str(path).lower().endswith(".json"):
            try:
                with open(str(path), encoding="utf-8",
                          errors="ignore") as fh:
                    parsed = json.loads(
                        fh.read(MAX_FILE_BYTES + 1))
            except (OSError, ValueError, RecursionError):
                parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _BUNDLE_KEYS):
            bundle_results.append(analyze_sast(parsed))
        else:
            source_paths.append(path)
    docs, errors, excluded, unsupported = _docs_from_paths(
        source_paths, include_test_fixtures=include_test_fixtures)
    result = _run_engine(docs, errors,
                         include_test_fixtures=include_test_fixtures,
                         excluded_fixture_dirs=excluded,
                         unsupported_files=unsupported)
    for bundle_result in bundle_results:
        result.findings.extend(bundle_result.findings)
        result.errors.extend(bundle_result.errors)
        result.discovery = bundle_result.discovery \
            or result.discovery
        result.differential = bundle_result.differential \
            or result.differential
    if bundle_results:
        result.findings.sort(
            key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                           str(f.metadata.get("check_id")),
                           f.file_path, f.line_number))
        result.summary["findings"] = len(result.findings)
        # A bundle-only run is not a no-input source result.
        result.errors = [
            e for e in result.errors
            if e != "no source documents in provided data"]
    return result


class SastWhiteboxScanner:
    """Scanner wrapper (same shape as the web3/iac lanes)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return LANE

    @property
    def description(self) -> str:
        return ("SAST taint analysis of provided source (source->sink "
                "flows, sanitizer-aware, offline, POSSIBLE ceiling)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths: List[str] = []
        for attr in ("sast_paths", "sast_whitebox_paths",
                     "whitebox_source_dir"):
            value = getattr(self._settings, attr, None)
            if value:
                paths = [value] if isinstance(value, str) else list(value)
                break
        if not paths:
            result = ScanResult(scanner_name=LANE,
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_sast_paths(
            paths,
            include_test_fixtures=bool(getattr(
                self._settings, "include_test_fixtures", False)))
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
