"""Opt-in white-box source lane.

The lane reads a local source tree supplied by the operator and extracts
routes, nearby authentication guards and dangerous data-flow sinks.  It is
deliberately a *candidate generator*: static evidence is never promoted to
VERIFIED.  When a target URL is also configured, each candidate carries the
route and check family needed by the hypothesis planner and the dynamic
scanners; without a target the candidate remains explicitly unresolved in
the reconciliation queue.

No source code is executed and no network request is made by this module.

Wave-3 promotion: the taint-tracking successor lane lives in
``app.sast_whitebox`` (scanner name ``sast_whitebox``) with a real
source->sink engine; this module remains the route/guard candidate
generator feeding dynamic confirmation, and its candidates now carry
the corresponding ``sast.*`` check_id for catalog integration.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urljoin

from .models import Finding, RipReport, RipperSettings, ScanResult, Severity
from .scanners.base import BaseScanner


_SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".rb", ".go", ".java", ".kt", ".php", ".cs",
}
_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv",
    "__pycache__", "dist", "build", "target", ".next", ".nuxt",
    "coverage", ".tox", ".mypy_cache", ".pytest_cache",
}
_MAX_FILES = 5000
_MAX_FILE_BYTES = 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024

_USER_INPUT_RE = re.compile(
    r"\b(?:req|request|params|query|body|input|args|form|headers|cookies|"
    r"user_input|userInput|payload|filename|file_name|path_param|url_param)\b|"
    r"\$_(?:GET|POST|REQUEST|FILES|COOKIE)\b|"
    r"request\.(?:args|form|json|values|data|files|headers|cookies|query_params|path_params)\b|"
    r"req\.(?:query|body|params|headers|cookies|files)\b|"
    r"params\[|@RequestParam|@PathVariable|@RequestBody",
    re.IGNORECASE,
)
_DYNAMIC_RE = re.compile(
    r"(?:\+|[\"']\s*%\s*[\w(]|\.format\s*\(|f[\"']|\$\{|"
    r"format!\s*\(|String\.format\s*\(|Sprintf\s*\()"
)
_AUTH_GUARD_RE = re.compile(
    r"(?:login_required|permission_required|staff_member_required|"
    r"IsAuthenticated|permission_classes|authentication_classes|"
    r"Depends\s*\([^)]*(?:current_user|get_current|require_auth|auth)|"
    r"Security\s*\([^)]*(?:auth|oauth|current_user)|"
    r"require_?auth|require_?login|ensure_?authenticated|is_?authenticated|"
    r"authenticate|authorize|authorization|auth_?middleware|"
    r"@UseGuards|@PreAuthorize|@Secured|@RolesAllowed|\[Authorize|"
    r"before_action\s+:(?:authenticate|require_login|authorize)|"
    r"middleware\s*\(\s*['\"](?:auth|can:|permission)|"
    r"passport\.authenticate|verify_?token|jwt_?required|"
    r"check_?permission|has_?permission|admin_?required)",
    re.IGNORECASE,
)
_SENSITIVE_ROUTE_RE = re.compile(
    r"(?:admin|internal|manage|account|profile|user|users|order|payment|"
    r"billing|wallet|settings|delete|update|export|download|upload|"
    r"private|dashboard|console|staff|tenant|invoice|document)",
    re.IGNORECASE,
)
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Candidate kind -> promoted sast_whitebox check_id (app.sast_whitebox).
_SAST_CHECK_BY_KIND = {
    "sql-concat": "sast.sql_injection_taint",
    "shell-exec": "sast.command_injection_taint",
    "unsafe-deserialization": "sast.unsafe_deserialization_taint",
    "ssrf-fetch": "sast.ssrf_taint",
    "file-path-join": "sast.path_traversal_taint",
}


@dataclass
class SourceRoute:
    method: str
    path: str
    file_path: str
    line_number: int
    framework: str
    handler: str = ""
    auth_guard: str = "unknown"  # guarded | unguarded | unknown
    guard_evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "framework": self.framework,
            "handler": self.handler,
            "auth_guard": self.auth_guard,
            "guard_evidence": self.guard_evidence,
        }


@dataclass
class SourceCandidate:
    kind: str
    check_family: str
    title: str
    description: str
    severity: Severity
    file_path: str
    line_number: int
    evidence: str
    route: Optional[SourceRoute] = None
    confidence: str = "POSSIBLE"
    signals: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "check_family": self.check_family,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "route": self.route.to_dict() if self.route else None,
            "signals": list(self.signals),
        }


@dataclass
class WhiteBoxResult:
    source_dir: str
    routes: List[SourceRoute] = field(default_factory=list)
    candidates: List[SourceCandidate] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped_files: int = 0
    truncated: bool = False
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_dir": self.source_dir,
            "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned,
            "skipped_files": self.skipped_files,
            "truncated": self.truncated,
            "errors": list(self.errors),
            "routes": [r.to_dict() for r in self.routes],
            "candidates": [c.to_dict() for c in self.candidates],
            "summary": {
                "routes": len(self.routes),
                "guarded_routes": sum(1 for r in self.routes if r.auth_guard == "guarded"),
                "unguarded_routes": sum(1 for r in self.routes if r.auth_guard == "unguarded"),
                "unknown_guard_routes": sum(1 for r in self.routes if r.auth_guard == "unknown"),
                "candidates": len(self.candidates),
                "candidates_by_kind": _count_by(c.kind for c in self.candidates),
                "static_confidence_ceiling": "POSSIBLE",
                "promoted_lane": "sast_whitebox",
            },
        }


def _count_by(values: Iterable[str]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items()))


def _normalise_route_path(path: str) -> str:
    path = (path or "").strip().strip("'\"`")
    if not path:
        return "/"
    # Framework placeholders -> a concrete, harmless shape for dynamic checks.
    path = re.sub(r"<[^:>]+:([^>]+)>", r"{\1}", path)
    path = re.sub(r"<([^>]+)>", r"{\1}", path)
    path = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path)
    if not path.startswith("/"):
        path = "/" + path
    return re.sub(r"/{2,}", "/", path)


def _methods_from_text(text: str, default: str = "GET") -> List[str]:
    found = re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text.upper())
    return list(dict.fromkeys(found)) or [default]


# Each pattern returns method(s), path and framework.  Patterns are anchored
# to route-registration syntax rather than arbitrary strings.
_ROUTE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("flask/fastapi", re.compile(
        r"@[\w.]+\.(route|get|post|put|patch|delete|head|options)\s*\(\s*['\"]([^'\"]+)['\"]([^)]*)\)",
        re.IGNORECASE)),
    ("express/fastify/koa", re.compile(
        r"\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|head|options|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]([^\n]*)",
        re.IGNORECASE)),
    ("django", re.compile(
        r"\b(?:path|re_path|url)\s*\(\s*r?['\"]([^'\"]+)['\"]\s*,\s*([\w.]+)",
        re.IGNORECASE)),
    ("rails", re.compile(
        r"^\s*(get|post|put|patch|delete)\s+['\"]([^'\"]+)['\"]([^\n]*)",
        re.IGNORECASE)),
    ("go", re.compile(
        r"\b(?:r|router|mux|e|g|app|engine)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|HandleFunc|Handle)\s*\(\s*['\"`]([^'\"`]+)['\"`]([^\n]*)")),
    ("go-http", re.compile(
        r"\bhttp\.HandleFunc\s*\(\s*['\"`]([^'\"`]+)['\"`]([^\n]*)")),
    ("spring", re.compile(
        r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]*)['\"]([^)]*)\)",
        re.IGNORECASE)),
    ("laravel", re.compile(
        r"\bRoute::(get|post|put|patch|delete|any|match)\s*\(\s*['\"]([^'\"]+)['\"]([^\n]*)",
        re.IGNORECASE)),
    ("aspnet", re.compile(
        r"\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|Route)\s*\(\s*['\"]([^'\"]*)['\"]([^\]]*)\]",
        re.IGNORECASE)),
    ("nest", re.compile(
        r"@(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*['\"]([^'\"]*)['\"]([^)]*)\)",
        re.IGNORECASE)),
]


def _extract_routes(rel_path: str, lines: Sequence[str], text: str) -> List[SourceRoute]:
    routes: List[SourceRoute] = []
    controller_prefix = ""
    controller_match = re.search(r"@Controller\s*\(\s*['\"]([^'\"]*)['\"]", text)
    if controller_match:
        controller_prefix = _normalise_route_path(controller_match.group(1)).rstrip("/")
    class_prefix = ""
    class_match = re.search(r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]", text)
    # Only use a class-level Spring prefix when it precedes a class declaration.
    if class_match and re.search(r"\bclass\s+\w+", text[class_match.end():class_match.end() + 500]):
        class_prefix = _normalise_route_path(class_match.group(1)).rstrip("/")

    for idx, line in enumerate(lines, start=1):
        for framework, pattern in _ROUTE_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            groups = match.groups()
            if framework == "django":
                methods, raw_path, tail = ["ANY"], groups[0], groups[1]
                handler = groups[1]
            elif framework == "go-http":
                methods, raw_path, tail, handler = ["ANY"], groups[0], groups[1], ""
            else:
                verb, raw_path, tail = groups[0], groups[1], groups[2] if len(groups) > 2 else ""
                handler = ""
                upper = verb.upper()
                if upper in {"ROUTE", "REQUEST", "ALL", "ANY", "HANDLEFUNC", "HANDLE"}:
                    methods = _methods_from_text(tail, "ANY")
                elif upper.startswith("HTTP"):
                    methods = [upper[4:]]
                else:
                    methods = [upper]
            path = _normalise_route_path(raw_path)
            if framework == "nest" and controller_prefix and not path.startswith(controller_prefix + "/"):
                path = controller_prefix + ("" if path == "/" else path)
            if framework == "spring" and class_prefix and path != class_prefix and not path.startswith(class_prefix + "/"):
                # The class-level annotation itself is also matched; skip it.
                if idx == text[:class_match.start()].count("\n") + 1 if class_match else False:
                    continue
                path = class_prefix + ("" if path == "/" else path)
            if framework == "spring" and class_prefix and path == class_prefix:
                continue

            # Handler name usually follows a decorator within a few lines.
            if not handler:
                for follow in lines[idx:idx + 6]:
                    hm = re.search(r"\b(?:def|function|func|async\s+function)\s+([A-Za-z_]\w*)", follow)
                    if hm:
                        handler = hm.group(1)
                        break
                    hm = re.search(r"\b(?:public|private|protected)\s+[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\(", follow)
                    if hm:
                        handler = hm.group(1)
                        break

            guard, guard_evidence = _guard_for_route(lines, idx, tail)
            for method in methods:
                routes.append(SourceRoute(
                    method=method,
                    path=path,
                    file_path=rel_path,
                    line_number=idx,
                    framework=framework,
                    handler=handler,
                    auth_guard=guard,
                    guard_evidence=guard_evidence,
                ))
            break
    # Deduplicate identical registrations while preserving order.
    seen = set()
    unique: List[SourceRoute] = []
    for route in routes:
        key = (route.method, route.path, route.file_path, route.line_number)
        if key not in seen:
            seen.add(key)
            unique.append(route)
    return unique


def _guard_for_route(lines: Sequence[str], route_line: int, tail: str) -> Tuple[str, str]:
    """Classify guard presence from route-local evidence only.

    Decorators immediately around the route, middleware arguments on the
    registration statement, the handler signature/prologue and explicit
    global middleware are considered.  A neighbouring route's guard must
    never leak into this route.
    """
    idx = route_line - 1
    evidence_lines: List[str] = [tail, lines[idx] if 0 <= idx < len(lines) else ""]

    # Contiguous decorators above and below the route registration.
    j = idx - 1
    while j >= 0 and lines[j].strip().startswith(("@", "[")):
        evidence_lines.append(lines[j])
        j -= 1
    j = idx + 1
    while j < len(lines) and lines[j].strip().startswith(("@", "[")):
        evidence_lines.append(lines[j])
        j += 1

    # Handler signature and a short prologue, stopping at the next route.
    for offset, follow in enumerate(lines[j:j + 8]):
        if any(pattern.search(follow) for _, pattern in _ROUTE_PATTERNS):
            break
        evidence_lines.append(follow)
        if re.search(r"\b(?:def|function|func)\s+\w+\s*\(", follow):
            # Include a few body lines after the signature, then stop.
            pos = j + offset
            for body_line in lines[pos + 1:pos + 5]:
                if body_line.strip().startswith(("@", "[")) or any(
                        pattern.search(body_line) for _, pattern in _ROUTE_PATTERNS):
                    break
                evidence_lines.append(body_line)
            break

    # Explicit global middleware registered before this route.
    global_guard = re.compile(
        r"(?:\b(?:app|router|server)\.use\s*\([^)]*(?:auth|login|permission)|"
        r"before_action\s+:(?:authenticate|require_login|authorize)|"
        r"@UseGuards\s*\([^)]*\)\s*\n\s*(?:export\s+)?class)",
        re.IGNORECASE,
    )
    prefix = "\n".join(lines[:idx])
    if global_guard.search(prefix):
        evidence_lines.append("global auth middleware")

    window = "\n".join(evidence_lines)
    match = _AUTH_GUARD_RE.search(window)
    if match:
        evidence = ""
        for candidate in evidence_lines:
            if _AUTH_GUARD_RE.search(candidate):
                evidence = candidate.strip()[:200]
                break
        return "guarded", evidence or match.group(0)
    # No guard in route-local evidence.  Global middleware in another file
    # may still protect it, hence candidate rather than verified finding.
    return "unguarded", ""


@dataclass(frozen=True)
class _SinkRule:
    kind: str
    family: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    require_dynamic: bool = False
    require_user_input: bool = False
    description: str = ""


_SINK_RULES: List[_SinkRule] = [
    _SinkRule(
        "sql-concat", "sqli", "SQL statement built by string composition",
        Severity.HIGH,
        re.compile(r"(?:\b(?:execute|executemany|executescript|query|raw|rawQuery|"
                   r"createQuery|createNativeQuery|prepareStatement|executeQuery)\s*\(|"
                   r"['\"\x60][^'\"\x60\n]*(?:\bSELECT\b[^'\"\x60\n]*\bFROM\b|"
                   r"\bINSERT\s+INTO\b|\bDELETE\s+FROM\b|\bUPDATE\s+\w+\s+SET\b))",
                   re.IGNORECASE),
        require_dynamic=True,
        description="A SQL statement appears to be composed dynamically instead of using bound parameters.",
    ),
    _SinkRule(
        "shell-exec", "command-injection", "Shell command execution sink",
        Severity.HIGH,
        re.compile(r"(?:\bos\.system\s*\(|\bos\.popen\s*\(|subprocess\.(?:run|Popen|call|check_output)\s*\([^\n]*shell\s*=\s*True|"
                   r"child_process\.(?:exec|execSync)\s*\(|\bexec(?:Sync)?\s*\(|"
                   r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(|"
                   r"exec\.Command(?:Context)?\s*\(|shell_exec\s*\(|passthru\s*\(|"
                   r"System\.Diagnostics\.Process\.Start\s*\()",
                   re.IGNORECASE),
        description="Code reaches an operating-system command execution sink.",
    ),
    _SinkRule(
        "unsafe-deserialization", "deserialization", "Unsafe deserialization sink",
        Severity.HIGH,
        re.compile(r"(?:\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|"
                   r"yaml\.load\s*\((?![^\n]*SafeLoader)|"
                   r"\bunserialize\s*\(|ObjectInputStream\s*\(|readObject\s*\(|"
                   r"BinaryFormatter\s*\(|NetDataContractSerializer\s*\(|"
                   r"gob\.NewDecoder\s*\([^\n]*\)\.Decode\s*\()",
                   re.IGNORECASE),
        description="Code deserializes data with a format or API that can construct arbitrary objects.",
    ),
    _SinkRule(
        "ssrf-fetch", "ssrf", "Server-side fetch of a variable URL",
        Severity.HIGH,
        re.compile(r"(?:\brequests\.(?:get|post|put|request)\s*\(|"
                   r"\burllib\.request\.urlopen\s*\(|\bhttpx\.(?:get|post|request)\s*\(|"
                   r"\bfetch\s*\(|\baxios\.(?:get|post|request)\s*\(|"
                   r"\bhttp\.Get\s*\(|\bhttp\.Post\s*\(|"
                   r"file_get_contents\s*\(|WebClient[^\n]*DownloadString\s*\()",
                   re.IGNORECASE),
        require_user_input=True,
        description="A server-side HTTP fetch appears to use request-controlled URL data.",
    ),
    _SinkRule(
        "file-path-join", "path-traversal", "Filesystem path built from variable input",
        Severity.HIGH,
        re.compile(r"(?:\bopen\s*\([^\n]*(?:os\.path\.join|Path\s*\()|"
                   r"\bsend_file\s*\(|\bsendFile\s*\(|\bFileResponse\s*\(|"
                   r"\bpath\.join\s*\(|\bfilepath\.Join\s*\(|"
                   r"\bos\.path\.join\s*\(|Paths\.get\s*\(|new\s+File\s*\(|"
                   r"FileInputStream\s*\(|readFile(?:Sync)?\s*\()",
                   re.IGNORECASE),
        require_user_input=True,
        description="A filesystem path is joined or opened using request-controlled data.",
    ),
]


def _nearest_route(routes: Sequence[SourceRoute], line_number: int) -> Optional[SourceRoute]:
    """Nearest preceding route in the same file (handler association heuristic)."""
    preceding = [r for r in routes if r.line_number <= line_number]
    if preceding:
        return max(preceding, key=lambda r: r.line_number)
    return routes[0] if routes else None


def _extract_candidates(
    rel_path: str,
    lines: Sequence[str],
    routes: Sequence[SourceRoute],
) -> List[SourceCandidate]:
    candidates: List[SourceCandidate] = []

    for route in routes:
        sensitive = bool(_SENSITIVE_ROUTE_RE.search(route.path))
        mutating = route.method in _MUTATING_METHODS
        if route.auth_guard == "unguarded" and (sensitive or mutating):
            candidates.append(SourceCandidate(
                kind="unguarded-route",
                check_family="header-trust" if sensitive else "auth-forms",
                title=f"Route without a visible auth guard: {route.method} {route.path}",
                description=(
                    "No authentication/authorization guard was found on the route, "
                    "its decorators, arguments or handler prologue. Global middleware "
                    "in another file may still protect it, so this is a candidate for "
                    "dynamic authorization checks, not a verified finding."
                ),
                severity=Severity.HIGH if sensitive and mutating else Severity.MEDIUM,
                file_path=rel_path,
                line_number=route.line_number,
                evidence=f"{route.method} {route.path} ({route.framework})",
                route=route,
                signals=[
                    "no visible auth guard",
                    "sensitive route shape" if sensitive else "mutating method",
                ],
            ))

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        # A small context window catches arguments wrapped onto nearby lines.
        context = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 3)])
        for rule in _SINK_RULES:
            if not rule.pattern.search(line):
                continue
            dynamic = bool(_DYNAMIC_RE.search(context))
            user_input = bool(_USER_INPUT_RE.search(context))
            if rule.require_dynamic and not dynamic:
                continue
            if rule.require_user_input and not user_input:
                continue
            # Shell/deserialization sinks are candidates even with a literal
            # argument, but rank user-controlled/dynamic ones as stronger.
            signals = []
            if dynamic:
                signals.append("dynamic string composition")
            if user_input:
                signals.append("request-controlled data nearby")
            route = _nearest_route(routes, idx)
            if route is not None:
                signals.append(f"handler route {route.method} {route.path}")
                if route.auth_guard == "unguarded":
                    signals.append("no visible auth guard on associated route")
            candidates.append(SourceCandidate(
                kind=rule.kind,
                check_family=rule.family,
                title=rule.title,
                description=(
                    rule.description
                    + " Static evidence alone cannot verify exploitability; "
                      "dynamic confirmation is required."
                ),
                severity=rule.severity,
                file_path=rel_path,
                line_number=idx,
                evidence=stripped[:300],
                route=route,
                signals=signals,
            ))
            break
    # One composed statement often appears as assignment + execute() on
    # adjacent lines; reconcile those into a single candidate.
    deduped: List[SourceCandidate] = []
    for candidate in candidates:
        duplicate = None
        for existing in deduped:
            if (
                existing.kind == candidate.kind
                and existing.file_path == candidate.file_path
                and abs(existing.line_number - candidate.line_number) <= 5
                and (existing.route.path if existing.route else "")
                == (candidate.route.path if candidate.route else "")
                and candidate.kind != "unguarded-route"
            ):
                duplicate = existing
                break
        if duplicate is None:
            deduped.append(candidate)
        else:
            for signal in candidate.signals:
                if signal not in duplicate.signals:
                    duplicate.signals.append(signal)
    return deduped


def analyse_source_tree(source_dir: str) -> WhiteBoxResult:
    """Analyse a local source directory without executing any of it."""
    root = Path(source_dir or "").expanduser()
    result = WhiteBoxResult(source_dir=str(root))
    if not root.exists():
        result.errors.append(f"source directory does not exist: {root}")
        return result
    if root.is_file():
        files = [root]
        root = root.parent
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
            for filename in filenames:
                path = Path(dirpath) / filename
                if path.suffix.lower() in _SOURCE_EXTENSIONS:
                    files.append(path)
        files.sort()

    for path in files:
        if result.files_scanned >= _MAX_FILES or result.bytes_scanned >= _MAX_TOTAL_BYTES:
            result.truncated = True
            result.skipped_files += 1
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            result.skipped_files += 1
            result.errors.append(f"{path}: {exc}")
            continue
        if size > _MAX_FILE_BYTES:
            result.skipped_files += 1
            continue
        try:
            raw = path.read_bytes()
        except OSError as exc:
            result.skipped_files += 1
            result.errors.append(f"{path}: {exc}")
            continue
        if b"\x00" in raw[:4096]:
            result.skipped_files += 1
            continue
        text = raw.decode("utf-8", errors="ignore")
        lines = text.splitlines()
        try:
            rel_path = str(path.relative_to(root))
        except ValueError:
            rel_path = str(path)
        routes = _extract_routes(rel_path, lines, text)
        candidates = _extract_candidates(rel_path, lines, routes)
        # Round-5 crypto/TLS lane: weak-crypto candidates from the same
        # already-read file (static, POSSIBLE ceiling, evidence redacted).
        try:
            from .crypto_tls import analyze_source_crypto
            for finding in analyze_source_crypto(text, filename=rel_path):
                candidates.append(SourceCandidate(
                    kind="crypto-" + str(finding.metadata.get("crypto_kind", "")),
                    check_family="crypto-tls",
                    title=finding.title,
                    description=finding.description,
                    severity=finding.severity,
                    file_path=rel_path,
                    line_number=finding.line_number,
                    evidence=finding.evidence,
                    route=_nearest_route(routes, finding.line_number),
                    signals=["weak-crypto static pattern"],
                ))
        except Exception:
            pass  # candidate generation must never break the whitebox lane
        result.routes.extend(routes)
        result.candidates.extend(candidates)
        result.files_scanned += 1
        result.bytes_scanned += len(raw)
    return result


class WhiteBoxScanner(BaseScanner):
    """BaseScanner wrapper for the opt-in white-box lane."""

    @property
    def name(self) -> str:
        return "whitebox"

    @property
    def description(self) -> str:
        return "Static route/guard/sink candidate extraction from a local source tree"

    def scan(self) -> ScanResult:
        start = time.time()
        source_dir = (getattr(self._settings, "whitebox_source_dir", "") or "").strip()
        if not source_dir:
            return self._build_result(start, enabled=False, routes=[], candidates=[])
        analysis = analyse_source_tree(source_dir)
        target_url = (getattr(self._settings, "url", "") or "").strip()

        for candidate in analysis.candidates:
            route = candidate.route
            dynamic_url = ""
            if target_url and route is not None:
                # Route placeholders stay visible; dynamic scanners treat the
                # path shape as surface, they do not guess object IDs here.
                dynamic_url = urljoin(target_url.rstrip("/") + "/", route.path.lstrip("/"))
            finding = Finding(
                severity=candidate.severity,
                # Hard ceiling: static analysis never verifies exploitability.
                confidence="POSSIBLE",
                category="whitebox",
                title=candidate.title,
                description=candidate.description,
                evidence=candidate.evidence,
                file_path=candidate.file_path,
                line_number=candidate.line_number,
                url=dynamic_url,
                remediation=(
                    "Confirm dynamically against the running target, then fix at the "
                    "sink/route with parameterization, allowlists and an explicit auth guard."
                ),
                metadata={
                    "candidate_source": "whitebox",
                    "candidate_kind": candidate.kind,
                    "check_id": _SAST_CHECK_BY_KIND.get(candidate.kind, ""),
                    "promoted_lane": "sast_whitebox",
                    "check_family": candidate.check_family,
                    "static_only": True,
                    "requires_dynamic_confirmation": True,
                    "route_path": route.path if route else "",
                    "method": route.method if route else "GET",
                    "framework": route.framework if route else "",
                    "handler": route.handler if route else "",
                    "auth_guard": route.auth_guard if route else "unknown",
                    "signals": list(candidate.signals),
                },
            )
            self._add_finding(finding)

        payload = analysis.to_dict()
        return self._build_result(
            start,
            enabled=True,
            source_dir=analysis.source_dir,
            files_scanned=analysis.files_scanned,
            bytes_scanned=analysis.bytes_scanned,
            skipped_files=analysis.skipped_files,
            truncated=analysis.truncated,
            errors=analysis.errors,
            routes=payload["routes"],
            candidates=payload["candidates"],
            summary=payload["summary"],
            promoted_lane="sast_whitebox",
            target_url=target_url,
        )
