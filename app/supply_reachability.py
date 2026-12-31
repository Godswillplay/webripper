"""Wave 3 supply-chain depth: reachability, provenance, registry-live.

Offline analysis of *provided data only* -- a source tree, package /
registry metadata records, a registry snapshot, a baseline lockfile
state, and CycloneDX / SPDX / VEX documents.  Nothing here fetches
anything by itself.

Registry-live design (the one bounded exception, plan-only by default)
----------------------------------------------------------------------
Live registry lookups (dependency-confusion / typosquat confirmation
against the real public registry) are fenced by the same rails as
``app.live_specialists`` / ``app.credential_rails``:

* disabled unless ``RegistryLiveConfig(enabled=True)``;
* explicit host allowlist + ``authorized=True`` are required even for a
  dry-run plan (a plan for a host the operator may not touch is not
  produced), enforced by ``LiveChecker.prepare``;
* dry-run is the default: the exact ``GET`` plan is reported and
  audited, zero transport calls are made;
* execute mode additionally requires an approval gate *and* an
  explicitly injected transport callable -- there is deliberately no
  default network transport in this lane, so a missing transport or a
  denying/absent gate fails closed with zero calls (tests always use
  fakes; production wiring supplies the transport);
* no credentials are ever sent, URLs carry no query string, cloud
  metadata / link-local hosts are refused by the shared rails,
  redirects are re-validated per hop, and package count / requests /
  bytes / timeout are hard-bounded;
* every decision (denials included) lands in the audit entries of the
  returned ``registry_live`` metadata.

Tiering: import-graph reachability and VEX/SBOM conclusions are
``simulated`` (shown from provided definitions, not executed);
metadata / snapshot / lockfile facts are ``observed`` in the provided
data.  Absence findings fire only when the provided data states an
expectation (e.g. ``attestation_expected``) -- a field that is simply
not present in partial metadata is unknown, never a finding.
Reachability triage downgrades or escalates a vulnerability; it never
deletes one.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, unquote, urlsplit

LANE = "supply_chain"

MAX_SOURCE_FILES = 2000
MAX_SOURCE_CHARS = 512_000
MAX_METADATA_RECORDS = 5000
MAX_SNAPSHOT_NAMES = 50_000
MAX_SBOM_COMPONENTS = 20_000
MAX_LIVE_PACKAGES = 64
EVIDENCE_CHARS = 400
# Deterministic EOL snapshot date (no wall clock), as in other lanes.
EOL_SNAPSHOT_DATE = "2026-01-01"

# (suffix, title, severity, cwe, remediation)
_CHECK_ROWS = (
    ("vuln_reachable", "Vulnerable dependency reachable from production code",
     "HIGH", "CWE-1104",
     "Upgrade the reachable dependency first; the import chain shows the "
     "exposure path."),
    ("vuln_unreachable_downgraded",
     "Vulnerable dependency not reachable (downgraded, retained)",
     "LOW", "CWE-1104",
     "Still upgrade or remove the dependency; reachability is static and "
     "can change with the next import."),
    ("vuln_reachability_unknown", "Vulnerable dependency reachability unknown",
     "INFO", "CWE-1104",
     "Resolve dynamic imports/reflection or provide the full source tree "
     "so reachability can be decided; treat as reachable until then."),
    ("attestation_missing", "Expected build attestation missing",
     "MEDIUM", "CWE-345",
     "Publish/require a Sigstore/SLSA attestation for the artifact and "
     "verify it at install time."),
    ("attestation_malformed", "Attestation present but malformed",
     "HIGH", "CWE-345",
     "Regenerate the attestation as a well-formed in-toto/SLSA statement "
     "(predicateType, subject digest, builder id)."),
    ("attestation_subject_mismatch",
     "Attestation subject does not match the artifact",
     "HIGH", "CWE-345",
     "Do not install: the attestation covers a different artifact than "
     "the one resolved."),
    ("provenance_builder_untrusted", "Attestation builder not in allowlist",
     "HIGH", "CWE-345",
     "Only accept provenance from allowlisted builders (e.g. the "
     "project's CI identity)."),
    ("slsa_level_low", "SLSA provenance level below expectation",
     "MEDIUM", "CWE-345",
     "Build on a hosted, isolated builder to reach the expected SLSA "
     "level."),
    ("npm_provenance_missing", "npm provenance attestation missing",
     "MEDIUM", "CWE-345",
     "Publish with npm provenance (--provenance from CI) and verify the "
     "attestation on install."),
    ("pypi_trusted_publishing_missing",
     "PyPI upload not via trusted publishing",
     "MEDIUM", "CWE-345",
     "Switch to PyPI trusted publishing (OIDC) and remove long-lived "
     "API tokens."),
    ("lockfile_resolved_host_drift",
     "Lockfile resolved URL host drifted from baseline",
     "HIGH", "CWE-494",
     "Investigate the registry change; restore resolution from the "
     "expected registry host and regenerate the lockfile."),
    ("lockfile_integrity_changed",
     "Lockfile integrity changed for same name+version",
     "CRITICAL", "CWE-494",
     "Treat as possible lockfile poisoning: verify the artifact against "
     "the registry and regenerate the lockfile from a trusted source."),
    ("lockfile_integrity_absent",
     "Lockfile integrity absent where baseline had it",
     "HIGH", "CWE-353",
     "Regenerate the lockfile so integrity hashes are recorded for every "
     "entry."),
    ("maintainer_single_point", "Single maintainer for a widely-used package",
     "LOW", "CWE-1104",
     "Pin and vendor/mirror the package, watch for ownership changes, "
     "and prefer maintained alternatives."),
    ("maintainer_ownership_transfer", "Recent package ownership transfer",
     "HIGH", "CWE-1104",
     "Review releases published after the transfer before upgrading; "
     "pin the pre-transfer version until reviewed."),
    ("install_script_risk", "Risky install script in package",
     "HIGH", "CWE-829",
     "Install with scripts disabled (--ignore-scripts) or replace the "
     "package; audit what the script downloads/executes."),
    ("binary_blob_in_package", "Prebuilt binary blob shipped in package",
     "MEDIUM", "CWE-494",
     "Require source builds or attested binaries; verify blob hashes "
     "against provenance."),
    ("license_risk", "Copyleft / unknown license risk",
     "MEDIUM", "CWE-1104",
     "Review license obligations (or obtain a permissive alternative) "
     "before shipping."),
    ("eol_runtime", "End-of-life runtime version",
     "MEDIUM", "CWE-1104",
     "Move to a supported runtime release; EOL runtimes receive no "
     "security fixes."),
    ("package_deprecated_or_yanked", "Deprecated or yanked package version",
     "MEDIUM", "CWE-1104",
     "Migrate off the deprecated/yanked release."),
    ("vendored_copy_risk", "Vendored copy of a vulnerable/stale package",
     "HIGH", "CWE-1104",
     "Update or remove the vendored copy; vendored code bypasses "
     "lockfile/advisory updates."),
    ("dependency_typosquat", "Possible typosquat of a popular package",
     "HIGH", "CWE-427",
     "Verify the intended package name; typosquats are a common "
     "malware delivery route."),
    ("dependency_confusion_snapshot",
     "Private package name exists on the public registry",
     "HIGH", "CWE-427",
     "Claim/scope the name, pin resolution to the private registry, "
     "and isolate namespaces."),
    ("sbom_integrity_missing", "SBOM component without hashes",
     "LOW", "CWE-353",
     "Regenerate the SBOM with component hashes/PURLs so artifacts can "
     "be verified."),
    ("sbom_component_unpinned", "SBOM component without a pinned version",
     "LOW", "CWE-1104",
     "Pin the component version in the SBOM/build."),
    ("sbom_vulnerable_component", "SBOM/VEX declares a vulnerable component",
     "MEDIUM", "CWE-1104",
     "Upgrade the affected component or record a justified VEX "
     "not_affected statement."),
    ("sbom_parse_error", "SBOM/VEX document could not be parsed",
     "LOW", "CWE-20",
     "Fix or regenerate the SBOM/VEX document; unparsed documents "
     "hide components."),
    ("vex_not_affected_unjustified",
     "VEX not_affected without justification",
     "MEDIUM", "CWE-1104",
     "Add a justification/impact statement to the VEX record or treat "
     "the vulnerability as applicable."),
)

CHECK_IDS: Tuple[str, ...] = tuple(f"{LANE}.{row[0]}" for row in _CHECK_ROWS)
CHECK_DEFS: Tuple[Dict[str, str], ...] = tuple(
    {"id": f"{LANE}.{suffix}", "lane": LANE, "title": title,
     "severity": severity, "cwe": cwe, "remediation": remediation}
    for suffix, title, severity, cwe, remediation in _CHECK_ROWS
)
_DEF_BY_ID = {d["id"]: d for d in CHECK_DEFS}


@dataclass
class Wave3Finding:
    kind: str
    title: str
    description: str
    severity: str
    confidence: str = "LIKELY"
    cwe: str = ""
    file_path: str = ""
    package: str = ""
    version: str = ""
    ecosystem: str = ""
    evidence: str = ""
    remediation: str = ""
    tier: str = "observed"
    metadata: Dict[str, Any] = field(default_factory=dict)


def _finding(check_id: str, description: str, **kw: Any) -> Wave3Finding:
    d = _DEF_BY_ID[check_id]
    return Wave3Finding(
        kind=check_id, title=kw.pop("title", d["title"]),
        description=description,
        severity=kw.pop("severity", d["severity"]),
        cwe=kw.pop("cwe", d["cwe"]),
        remediation=kw.pop("remediation", d["remediation"]),
        evidence=str(kw.pop("evidence", ""))[:EVIDENCE_CHARS], **kw)


def norm_name(ecosystem: str, name: Any) -> str:
    eco = str(ecosystem or "").strip().lower()
    raw = str(name or "").strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", raw).lower()
    return raw.lower()


def _host(url: Any) -> str:
    try:
        return (urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


_PUBLIC_HOSTS = frozenset({
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org",
    "files.pythonhosted.org", "crates.io", "static.crates.io",
    "rubygems.org", "repo.maven.apache.org", "repo1.maven.org",
    "proxy.golang.org", "packagist.org", "repo.packagist.org",
})

# Distribution name -> import name where they differ (curated, small).
_PY_IMPORT_NAMES = {
    "pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4",
    "scikit-learn": "sklearn", "python-dateutil": "dateutil",
    "pyjwt": "jwt", "pycryptodome": "Crypto", "opencv-python": "cv2",
    "attrs": "attr", "protobuf": "google.protobuf",
    "google-cloud-storage": "google.cloud.storage",
    "msgpack-python": "msgpack", "python-dotenv": "dotenv",
    "typing-extensions": "typing_extensions",
}


def import_names_for(ecosystem: str, name: str,
                     record: Optional[Dict[str, Any]] = None) -> List[str]:
    """Import spellings a dependency may appear under in source."""
    eco = str(ecosystem or "").lower()
    names: List[str] = []
    if record:
        for key in ("import_names", "import_name", "import_prefixes",
                    "packages"):
            val = record.get(key)
            if isinstance(val, str) and val:
                names.append(val)
            elif isinstance(val, (list, tuple)):
                names.extend(str(v) for v in val if str(v or ""))
    if eco == "pypi":
        norm = norm_name(eco, name)
        if norm in _PY_IMPORT_NAMES:
            names.append(_PY_IMPORT_NAMES[norm])
        names.append(norm.replace("-", "_"))
    elif eco == "npm":
        names.append(str(name).lower())
    elif eco in ("golang", "go"):
        names.append(str(name).strip("/"))
    elif eco == "maven":
        group = str((record or {}).get("group") or "")
        if group:
            names.append(group.lower())
        if ":" in str(name):
            names.append(str(name).split(":", 1)[0].lower())
    else:
        names.append(norm_name(eco, name))
    seen: List[str] = []
    for n in names:
        if n and n not in seen:
            seen.append(n)
    return seen


# ---------------------------------------------------------------------------
# Source import graph (py / js / go / java)
# ---------------------------------------------------------------------------

_SOURCE_EXTS = {".py": "python", ".pyi": "python",
                ".js": "javascript", ".jsx": "javascript",
                ".ts": "javascript", ".tsx": "javascript",
                ".mjs": "javascript", ".cjs": "javascript",
                ".go": "go", ".java": "java"}
_TEST_RE = re.compile(
    r"(^|/)(tests?|spec|__tests__|fixtures?|testdata)(/|$)"
    r"|(^|/)(test_[^/]*|[^/]*(_test|\.test|\.spec)\.[a-z]+)$", re.I)
_ENTRY_RE = re.compile(
    r"(^|/)(main|__main__|index|app|server|manage|wsgi|asgi)\.[a-z]+$"
    r"|(^|/)cmd/[^/]+/main\.go$|Application\.java$", re.I)


@dataclass
class ImportRef:
    raw: str
    symbols: Tuple[str, ...] = ()
    aliases: Dict[str, str] = field(default_factory=dict)  # local -> symbol
    wildcard: bool = False
    line: int = 0


@dataclass
class SourceFile:
    path: str
    lang: str
    imports: List[ImportRef] = field(default_factory=list)
    calls: Set[str] = field(default_factory=set)       # dotted call names
    dynamic_unknown: bool = False
    parse_error: bool = False
    package: str = ""                                  # java/go package

    @property
    def is_test(self) -> bool:
        return bool(_TEST_RE.search(self.path))


def _dotted(node: Any) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _parse_python(path: str, text: str) -> SourceFile:
    sf = SourceFile(path=path, lang="python")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError):
        sf.parse_error = True
        for m in re.finditer(
                r"(?m)^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))",
                text):
            sf.imports.append(ImportRef(raw=m.group(1) or m.group(2)))
        return sf
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                sf.imports.append(ImportRef(
                    raw=a.name, line=node.lineno,
                    aliases={a.asname or a.name.split(".")[0]: a.name}))
        elif isinstance(node, ast.ImportFrom):
            raw = "." * node.level + (node.module or "")
            symbols = tuple(a.name for a in node.names)
            sf.imports.append(ImportRef(
                raw=raw, symbols=symbols, line=node.lineno,
                wildcard="*" in symbols,
                aliases={a.asname or a.name: a.name for a in node.names}))
        elif isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name:
                sf.calls.add(name)
            if name in ("importlib.import_module", "__import__",
                        "import_module"):
                if node.args and isinstance(node.args[0], ast.Constant) \
                        and isinstance(node.args[0].value, str):
                    sf.imports.append(ImportRef(raw=node.args[0].value,
                                                line=node.lineno))
                else:
                    sf.dynamic_unknown = True
    return sf


_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:(?P<clause>[\w$*{},\s]+?)\s+from\s+)?|export\s+(?:\*|\{[^}]*\})\s+from\s+|require\s*\(\s*|import\s*\(\s*)['"](?P<spec>[^'"]+)['"]""")
_JS_DYNAMIC_RE = re.compile(r"(?:require|import)\s*\(\s*(?![\'\"])")


def _parse_js(path: str, text: str) -> SourceFile:
    sf = SourceFile(path=path, lang="javascript")
    if _JS_DYNAMIC_RE.search(text):
        sf.dynamic_unknown = True
    require_aliases: Dict[str, Tuple[Dict[str, str], Tuple[str, ...]]] = {}
    for m in re.finditer(
            r"(?:const|let|var)\s+([\w$]+)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]",
            text):
        require_aliases[m.group(2)] = ({m.group(1): "default"}, ())
    for m in re.finditer(
            r"(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]",
            text):
        aliases, symbols = {}, []
        for part in m.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            if ":" in part:
                orig, local = [x.strip() for x in part.split(":", 1)]
            else:
                orig = local = part
            symbols.append(orig)
            aliases[local] = orig
        require_aliases[m.group(2)] = (aliases, tuple(symbols))
    for m in _JS_IMPORT_RE.finditer(text):
        clause = (m.group("clause") or "").strip()
        symbols: List[str] = []
        aliases: Dict[str, str] = {}
        named = re.search(r"\{([^}]*)\}", clause)
        if named:
            for part in named.group(1).split(","):
                part = part.strip()
                if not part:
                    continue
                if " as " in part:
                    orig, local = [p.strip() for p in part.split(" as ", 1)]
                else:
                    orig = local = part
                symbols.append(orig)
                aliases[local] = orig
            clause = clause[:named.start()].strip().rstrip(",")
        star = re.search(r"\*\s+as\s+([\w$]+)", clause)
        if star:
            aliases[star.group(1)] = "*"
        elif clause and re.fullmatch(r"[\w$]+", clause):
            aliases[clause] = "default"
        if not aliases and m.group("spec") in require_aliases:
            aliases, req_symbols = require_aliases[m.group("spec")]
            symbols = list(req_symbols) or symbols
        sf.imports.append(ImportRef(
            raw=m.group("spec"), symbols=tuple(symbols), aliases=aliases,
            wildcard=bool(star),
            line=text.count("\n", 0, m.start()) + 1))
    for m in re.finditer(r"([\w$]+(?:\.[\w$]+)*)\s*\(", text):
        sf.calls.add(m.group(1))
    return sf


def _parse_go(path: str, text: str) -> SourceFile:
    sf = SourceFile(path=path, lang="go")
    pkg = re.search(r"(?m)^package\s+(\w+)", text)
    sf.package = pkg.group(1) if pkg else ""
    specs: List[Tuple[str, str]] = []
    block = re.search(r"(?ms)^import\s*\((.*?)\)", text)
    if block:
        specs += [(a, p) for a, p in re.findall(
            r'(?:(\w+|\.|_)\s+)?"([^"]+)"', block.group(1))]
    specs += [(a, p) for a, p in re.findall(
        r'(?m)^import\s+(?:(\w+|\.|_)\s+)?"([^"]+)"', text)]
    for alias, spec in specs:
        local = alias or spec.rstrip("/").split("/")[-1]
        sf.imports.append(ImportRef(raw=spec, aliases={local: spec},
                                    wildcard=(alias == ".")))
    for m in re.finditer(r"(\w+(?:\.\w+)*)\s*\(", text):
        sf.calls.add(m.group(1))
    return sf


def _parse_java(path: str, text: str) -> SourceFile:
    sf = SourceFile(path=path, lang="java")
    pkg = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", text)
    sf.package = pkg.group(1) if pkg else ""
    for m in re.finditer(r"(?m)^\s*import\s+(static\s+)?([\w.]+(?:\.\*)?)\s*;",
                         text):
        raw = m.group(2)
        symbols = (raw.rsplit(".", 1)[-1],) if m.group(1) else ()
        sf.imports.append(ImportRef(
            raw=raw, symbols=symbols, wildcard=raw.endswith(".*"),
            aliases={raw.rsplit(".", 1)[-1]: raw}))
    if re.search(r"Class\.forName\s*\(\s*(?!\")", text):
        sf.dynamic_unknown = True
    for m in re.finditer(r"(\w+(?:\.\w+)*)\s*\(", text):
        sf.calls.add(m.group(1))
    return sf


_PARSERS = {"python": _parse_python, "javascript": _parse_js,
            "go": _parse_go, "java": _parse_java}


class ImportGraph:
    """Local import graph over a provided source tree."""

    def __init__(self, source_files: Dict[str, str]):
        self.files: Dict[str, SourceFile] = {}
        self.go_module = ""
        items = sorted((source_files or {}).items())[:MAX_SOURCE_FILES]
        for path, text in items:
            path = str(path).replace("\\", "/").lstrip("./")
            text = str(text or "")[:MAX_SOURCE_CHARS]
            if path.rsplit("/", 1)[-1] == "go.mod":
                m = re.search(r"(?m)^module\s+(\S+)", text)
                if m:
                    self.go_module = m.group(1)
                continue
            ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
            lang = _SOURCE_EXTS.get(ext)
            if lang:
                self.files[path] = _PARSERS[lang](path, text)
        self.edges: Dict[str, Set[str]] = {p: set() for p in self.files}
        # Resolution indexes: _resolve_local used to rescan every file
        # (recomputing its module name) for every import, which is
        # quadratic in tree size -- 400 files x 50 imports each meant
        # 8M module-name computations.  Indexes preserve the original
        # semantics exactly: python = longest dot-prefix module wins,
        # ties keep the first path in file order; go/java = first
        # matching path in file order.
        self._py_index: Dict[str, str] = {}
        self._go_index: Dict[str, str] = {}
        self._java_index: Dict[str, Tuple[int, str]] = {}
        for idx, (path, other) in enumerate(self.files.items()):
            if other.lang == "python":
                mod = self._py_module(path)
                if mod and mod not in self._py_index:
                    self._py_index[mod] = path
            elif other.lang == "go":
                directory = path.rsplit("/", 1)[0] if "/" in path else ""
                if directory not in self._go_index:
                    self._go_index[directory] = path
            elif other.lang == "java":
                cls = path.rsplit("/", 1)[-1][:-5]
                fqcn = f"{other.package}.{cls}" if other.package else cls
                if fqcn not in self._java_index:
                    self._java_index[fqcn] = (idx, path)
                wildcard = other.package + ".*"
                if wildcard not in self._java_index:
                    self._java_index[wildcard] = (idx, path)
        self._resolve_cache: Dict[Tuple[str, str, str], Optional[str]] = {}
        self._build_edges()

    # -- local resolution -------------------------------------------------
    def _py_module(self, path: str) -> str:
        p = path[:-3] if path.endswith(".py") else path
        parts = [seg for seg in p.split("/") if seg not in ("", "src")]
        if parts and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts)

    def _resolve_local(self, sf: SourceFile, raw: str) -> Optional[str]:
        cache_key = (sf.lang, sf.path, raw)
        if cache_key in self._resolve_cache:
            return self._resolve_cache[cache_key]
        result = self._resolve_local_uncached(sf, raw)
        self._resolve_cache[cache_key] = result
        return result

    def _resolve_local_uncached(self, sf: SourceFile,
                                raw: str) -> Optional[str]:
        if sf.lang == "python":
            if raw.startswith("."):
                level = len(raw) - len(raw.lstrip("."))
                pkg = self._py_module(sf.path).split(".")
                if not sf.path.endswith("__init__.py"):
                    pkg = pkg[:-1]
                base = pkg[:len(pkg) - level + 1] if level > 1 else pkg
                target = ".".join(base + ([raw.lstrip(".")] if raw.strip(".") else []))
            else:
                target = raw
            # Longest module that equals target or is a dot-prefix of
            # it: strip trailing components until an indexed module
            # remains (index keeps the first path per module).
            cand = target
            while cand:
                hit = self._py_index.get(cand)
                if hit is not None:
                    return hit
                if "." not in cand:
                    break
                cand = cand.rsplit(".", 1)[0]
            return None
        if sf.lang == "javascript":
            if not raw.startswith((".", "/")):
                return None
            base_dir = sf.path.rsplit("/", 1)[0] if "/" in sf.path else ""
            joined = (base_dir + "/" + raw) if base_dir else raw
            parts: List[str] = []
            for seg in joined.split("/"):
                if seg in ("", "."):
                    continue
                if seg == "..":
                    if parts:
                        parts.pop()
                else:
                    parts.append(seg)
            stem = "/".join(parts)
            for cand in (stem, stem + ".js", stem + ".ts", stem + ".tsx",
                         stem + ".jsx", stem + ".mjs",
                         stem + "/index.js", stem + "/index.ts"):
                if cand in self.files:
                    return cand
            return None
        if sf.lang == "go":
            if self.go_module and (raw == self.go_module
                                   or raw.startswith(self.go_module + "/")):
                sub = raw[len(self.go_module):].strip("/")
                return self._go_index.get(sub)
            return None
        if sf.lang == "java":
            hit = self._java_index.get(raw)
            return hit[1] if hit is not None else None
        return None

    def _build_edges(self) -> None:
        for path, sf in self.files.items():
            seen_candidates: Set[str] = set()
            for ref in sf.imports:
                candidates = [ref.raw]
                if sf.lang == "python" and ref.symbols:
                    sep = "" if ref.raw.endswith(".") else "."
                    candidates += [ref.raw + sep + sym
                                   for sym in ref.symbols if sym != "*"]
                for cand in candidates:
                    if cand in seen_candidates:
                        continue
                    seen_candidates.add(cand)
                    target = self._resolve_local(sf, cand)
                    if target and target != path:
                        self.edges[path].add(target)

    def reachable(self, include_tests: bool = False
                  ) -> Dict[str, List[str]]:
        """Map reachable path -> chain of paths from a root."""
        prod = {p: sf for p, sf in self.files.items()
                if include_tests or not sf.is_test}
        entries = [p for p in prod if _ENTRY_RE.search(p)]
        if entries:
            roots = sorted(entries)
        else:
            imported: Set[str] = set()
            for src, targets in self.edges.items():
                if src in prod:
                    imported.update(t for t in targets if t in prod)
            roots = sorted(p for p in prod if p not in imported) \
                or sorted(prod)
        chains: Dict[str, List[str]] = {}
        queue = [(r, [r]) for r in roots]
        for root, chain in queue:
            chains.setdefault(root, chain)
        idx = 0
        while idx < len(queue):
            node, chain = queue[idx]
            idx += 1
            for nxt in sorted(self.edges.get(node, ())):
                if nxt in prod and nxt not in chains:
                    chains[nxt] = chain + [nxt]
                    queue.append((nxt, chains[nxt]))
        return chains


def _import_matches_dep(eco: str, raw: str, spellings: Sequence[str]) -> bool:
    raw = raw.strip()
    if not raw or raw.startswith("."):
        return False
    for s in spellings:
        if eco in ("golang", "go"):
            if raw == s or raw.startswith(s + "/"):
                return True
        elif eco == "npm":
            if raw.lower() == s or raw.lower().startswith(s + "/"):
                return True
        elif eco == "maven":
            if raw.lower() == s or raw.lower().startswith(s + "."):
                return True
        else:
            if raw == s or raw.startswith(s + "."):
                return True
    return False


def _function_called(sf: SourceFile, ref: ImportRef,
                     functions: Set[str]) -> Optional[str]:
    """Name of a vulnerable function called via this import, if any."""
    if not functions:
        return None
    # from x import func / named JS import / java static import
    for local, orig in ref.aliases.items():
        if orig.rsplit(".", 1)[-1] in functions and local in sf.calls:
            return orig.rsplit(".", 1)[-1]
    for call in sf.calls:
        parts = call.split(".")
        if len(parts) >= 2 and parts[-1] in functions:
            head = parts[0]
            if head in ref.aliases or head in (
                    ref.raw.replace("/", ".").split(".")[-1],
                    ref.raw.rsplit("/", 1)[-1]):
                return parts[-1]
    return None


def triage_reachability(graph: ImportGraph,
                        vulns: Sequence[Dict[str, Any]],
                        deps: Sequence[Any],
                        metadata_by_key: Dict[Tuple[str, str], Dict[str, Any]],
                        dep_edges: Dict[Tuple[str, str], Set[Tuple[str, str]]],
                        ) -> List[Dict[str, Any]]:
    """One triage record per vulnerability (same order as ``vulns``)."""
    prod_chains = graph.reachable(include_tests=False)
    dep_by_key: Dict[Tuple[str, str], List[Any]] = {}
    for d in deps:
        dep_by_key.setdefault(
            (str(d.ecosystem).lower(), norm_name(d.ecosystem, d.name)),
            []).append(d)

    # Which packages does each reachable file import?
    def importers(eco: str, name: str, chains: Dict[str, List[str]]):
        record = metadata_by_key.get((eco, norm_name(eco, name)))
        if not record:
            for dep in dep_by_key.get((eco, norm_name(eco, name)), []):
                if getattr(dep, "group", ""):
                    record = {"group": dep.group}
                    break
        spellings = import_names_for(eco, name, record)
        hits = []
        for path in sorted(chains):
            sf = graph.files[path]
            for ref in sf.imports:
                if _import_matches_dep(eco, ref.raw, spellings):
                    hits.append((path, sf, ref))
        return hits

    records: List[Dict[str, Any]] = []
    for vuln in vulns:
        eco = str(vuln.get("ecosystem") or "").lower()
        name = str(vuln.get("package") or "")
        key = (eco, norm_name(eco, name))
        functions = {str(f).rsplit(".", 1)[-1]
                     for f in (vuln.get("functions") or []) if str(f or "")}
        pkg_label = f"pkg:{eco}/{name}@{vuln.get('version') or ''}"
        rec: Dict[str, Any] = {
            "package": name, "ecosystem": eco,
            "version": str(vuln.get("version") or ""),
            "vuln_id": str(vuln.get("vuln_id") or ""),
            "status": "unknown", "reason": "", "chain": [],
            "tier": "simulated",
            "functions": sorted(functions),
        }
        matching_deps = dep_by_key.get(key, [])
        prod_hits = importers(eco, name, prod_chains)
        if prod_hits:
            called = None
            wildcard = False
            for _path, sf, ref in prod_hits:
                wildcard = wildcard or ref.wildcard
                called = called or _function_called(sf, ref, functions)
            path = prod_hits[0][0]
            chain = prod_chains[path] + [pkg_label]
            if functions and not called and not wildcard:
                rec.update(
                    status="unreachable", chain=chain,
                    reason=("package imported in production code but "
                            "vulnerable function(s) "
                            + ", ".join(sorted(functions))
                            + " never called"))
            else:
                if called:
                    chain = chain + [f"{name}.{called}()"]
                rec.update(
                    status="reachable", chain=chain,
                    reason=("vulnerable function called from production "
                            "code" if called else
                            "imported by production code reachable from "
                            "an entry point"))
            records.append(rec)
            continue
        # Transitive: an imported parent depends on the vulnerable package.
        transitive = None
        for parent_key, children in dep_edges.items():
            if key in children and parent_key != key:
                parent_hits = importers(parent_key[0],
                                        _dep_display_name(dep_by_key,
                                                          parent_key),
                                        prod_chains)
                if parent_hits:
                    transitive = (parent_key, parent_hits[0][0])
                    break
        if transitive:
            parent_key, path = transitive
            rec.update(
                status="reachable",
                chain=prod_chains[path] + [
                    f"pkg:{parent_key[0]}/{parent_key[1]}", pkg_label],
                reason="reachable transitively via imported parent "
                       "dependency")
            records.append(rec)
            continue
        if matching_deps and all(getattr(d, "dev", False)
                                 for d in matching_deps):
            rec.update(status="unreachable",
                       reason="development-only dependency; not shipped "
                              "in production code")
            records.append(rec)
            continue
        test_hits = importers(
            eco, name,
            {p: [p] for p, sf in graph.files.items() if sf.is_test})
        if test_hits:
            rec.update(status="unreachable",
                       chain=[test_hits[0][0], pkg_label],
                       reason="only imported from test code; not "
                              "reachable in production")
            records.append(rec)
            continue
        dynamic = [p for p in sorted(prod_chains)
                   if graph.files[p].dynamic_unknown]
        parse_err = [p for p in sorted(prod_chains)
                     if graph.files[p].parse_error]
        if dynamic:
            rec.update(status="unknown",
                       reason="dynamic import/reflection in reachable "
                              f"code ({dynamic[0]}); static graph "
                              "cannot decide")
        elif parse_err:
            rec.update(status="unknown",
                       reason=f"source file failed to parse "
                              f"({parse_err[0]}); imports may be missed")
        elif not matching_deps:
            rec.update(status="unknown",
                       reason="vulnerable package not in the resolved "
                              "dependency set")
        else:
            rec.update(status="unreachable",
                       reason="no import path from production entry "
                              "points to this package in the provided "
                              "source tree")
        records.append(rec)
    return records


def _dep_display_name(dep_by_key, key) -> str:
    deps = dep_by_key.get(key) or []
    return str(deps[0].name) if deps else key[1]


# ---------------------------------------------------------------------------
# Provided metadata / snapshot normalisation
# ---------------------------------------------------------------------------

def normalize_metadata(raw: Any) -> List[Dict[str, Any]]:
    """Accept list-of-records, {name: record} or {eco: {name: record}}."""
    out: List[Dict[str, Any]] = []
    if isinstance(raw, dict):
        for key, val in list(raw.items())[:MAX_METADATA_RECORDS]:
            if isinstance(val, dict) and val and all(
                    isinstance(v, dict) for v in val.values()) and \
                    not any(k in val for k in ("name", "version",
                                               "maintainers", "license")):
                for name, rec in list(val.items())[:MAX_METADATA_RECORDS]:
                    if isinstance(rec, dict):
                        out.append({"ecosystem": str(key), "name": str(name),
                                    **rec})
            elif isinstance(val, dict):
                out.append({"name": str(key), **val})
    elif isinstance(raw, (list, tuple)):
        for rec in list(raw)[:MAX_METADATA_RECORDS]:
            if isinstance(rec, dict):
                out.append(dict(rec))
    cleaned = []
    for rec in out:
        name = rec.get("name") or rec.get("package")
        if not name or not isinstance(name, str):
            continue
        rec["name"] = name
        rec["ecosystem"] = str(rec.get("ecosystem") or "").lower()
        cleaned.append(rec)
    return cleaned


def metadata_index(records: Sequence[Dict[str, Any]]
                   ) -> Dict[Tuple[str, str], Dict[str, Any]]:
    return {(r["ecosystem"], norm_name(r["ecosystem"], r["name"])): r
            for r in records}


def normalize_snapshot(raw: Any) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """{eco: {norm_name: entry}} from mapping or list-of-records."""
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    if isinstance(raw, dict):
        for eco, entries in raw.items():
            if isinstance(entries, dict):
                bucket = out.setdefault(str(eco).lower(), {})
                for name, entry in list(entries.items())[:MAX_SNAPSHOT_NAMES]:
                    if isinstance(entry, dict):
                        bucket[norm_name(str(eco), str(name))] = {
                            "name": str(name), **entry}
            elif isinstance(entries, list):
                for rec in normalize_metadata(entries):
                    rec.setdefault("ecosystem", str(eco).lower())
                    out.setdefault(str(eco).lower(), {})[
                        norm_name(str(eco), rec["name"])] = rec
    elif isinstance(raw, (list, tuple)):
        for rec in normalize_metadata(raw):
            eco = rec.get("ecosystem") or ""
            out.setdefault(eco, {})[norm_name(eco, rec["name"])] = rec
    return out


# ---------------------------------------------------------------------------
# Provenance / maintainer / license / EOL checks over provided metadata
# ---------------------------------------------------------------------------

_RISKY_SCRIPT_RE = re.compile(
    r"(curl|wget|invoke-expression|iex\b|powershell|bash\s+-c|sh\s+-c|"
    r"eval\s*\(|child_process|exec\s*\(|https?://|base64\s+-d|"
    r"chmod\s+\+x|/dev/tcp)", re.I)
_BINARY_EXTS = (".node", ".so", ".dll", ".dylib", ".exe", ".bin", ".com")
_COPYLEFT_RE = re.compile(
    r"\b(AGPL|GPL|LGPL|SSPL|BUSL|EUPL|MPL-1|CC-BY-NC|Elastic-2)", re.I)
_PERMISSIVE_RE = re.compile(
    r"\b(MIT|Apache|BSD|ISC|Unlicense|CC0|Zlib|BSL-1|Python-2)", re.I)
# runtime -> highest EOL major.minor as of EOL_SNAPSHOT_DATE
_EOL = {"node": (18, 99), "nodejs": (18, 99), "python": (3, 9),
        "go": (1, 23), "golang": (1, 23), "ruby": (3, 1),
        "php": (8, 1), "java": (8, 99), "dotnet": (6, 99)}


def _maintainer_count(rec: Dict[str, Any]) -> Optional[int]:
    val = rec.get("maintainers", rec.get("maintainer"))
    if isinstance(val, (list, tuple)):
        return len(val)
    if isinstance(val, dict):
        return len(val)
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val:
        return 1
    owners = rec.get("owners")
    if isinstance(owners, (list, tuple)):
        return len(owners)
    return None


def _attestations_of(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key in ("attestations", "attestation", "provenance"):
        val = rec.get(key)
        if isinstance(val, dict):
            nested = val.get("attestations")
            if isinstance(nested, list):
                out.extend(a for a in nested if isinstance(a, dict))
            elif val:
                out.append(val)
        elif isinstance(val, list):
            out.extend(a for a in val if isinstance(a, dict))
    dist = rec.get("dist")
    if isinstance(dist, dict) and isinstance(dist.get("attestations"), dict) \
            and dist["attestations"]:
        out.append({"_npm_dist_attestations": dist["attestations"]})
    return out


def _expected_attestation(rec: Dict[str, Any]) -> bool:
    if rec.get("attestation_expected") or rec.get("provenance_expected") \
            or rec.get("expect_provenance"):
        return True
    # A provenance-shaped key present but empty states the expectation.
    for key in ("attestations", "provenance"):
        if key in rec and not rec.get(key):
            return True
    dist = rec.get("dist")
    if isinstance(dist, dict) and "attestations" in dist \
            and not dist.get("attestations"):
        return True
    return False


def _sha256_hex_of(rec: Dict[str, Any], dep: Any) -> str:
    hashes = []
    if dep is not None:
        hashes.extend(getattr(dep, "hashes", []) or [])
    for h in rec.get("hashes") or []:
        if isinstance(h, dict):
            hashes.append((str(h.get("alg") or h.get("algorithm") or ""),
                           str(h.get("content") or h.get("value") or "")))
        elif isinstance(h, (list, tuple)) and len(h) == 2:
            hashes.append((str(h[0]), str(h[1])))
    for alg, val in hashes:
        if alg.lower().replace("-", "") == "sha256" \
                and re.fullmatch(r"[0-9a-fA-F]{64}", val or ""):
            return val.lower()
    integrity = str(rec.get("integrity") or
                    (getattr(dep, "integrity", "") if dep else "") or "")
    m = re.match(r"sha256-([A-Za-z0-9+/=]+)$", integrity)
    if m:
        try:
            return base64.b64decode(m.group(1)).hex()
        except (ValueError, Exception):
            return ""
    if re.fullmatch(r"(sha256:)?[0-9a-fA-F]{64}", integrity):
        return integrity.split(":")[-1].lower()
    return ""


def _validate_attestation(att: Dict[str, Any], rec: Dict[str, Any],
                          dep: Any) -> List[Wave3Finding]:
    findings: List[Wave3Finding] = []
    base = dict(package=rec["name"], version=str(rec.get("version") or ""),
                ecosystem=rec["ecosystem"],
                file_path=str(rec.get("source_file") or "package-metadata"))
    if "_npm_dist_attestations" in att:
        return findings  # npm registry shape: presence is the signal
    # Sigstore bundle shape.
    if "mediaType" in att or "dsseEnvelope" in att \
            or "verificationMaterial" in att:
        problems = []
        if "sigstore" not in str(att.get("mediaType") or ""):
            problems.append("mediaType is not a Sigstore bundle type")
        if not isinstance(att.get("verificationMaterial"), dict) \
                or not att.get("verificationMaterial"):
            problems.append("verificationMaterial missing")
        env = att.get("dsseEnvelope")
        if not isinstance(env, dict) or not env.get("payload") \
                or not env.get("signatures"):
            problems.append("dsseEnvelope payload/signatures missing")
        if problems:
            findings.append(_finding(
                f"{LANE}.attestation_malformed",
                f"Sigstore bundle for {rec['name']} is malformed: "
                + "; ".join(problems), evidence="; ".join(problems),
                **base))
        return findings
    problems = []
    if not att.get("predicateType"):
        problems.append("predicateType missing")
    subjects = att.get("subject")
    subject_digest = ""
    if not isinstance(subjects, list) or not subjects:
        problems.append("subject missing")
    else:
        for subj in subjects:
            if not isinstance(subj, dict):
                continue
            digest = subj.get("digest") or {}
            val = str(digest.get("sha256") or "")
            if re.fullmatch(r"[0-9a-fA-F]{64}", val):
                subject_digest = val.lower()
            sname = str(subj.get("name") or "")
            if sname and norm_name(rec["ecosystem"], sname) != \
                    norm_name(rec["ecosystem"], rec["name"]) and \
                    rec["name"] not in sname:
                findings.append(_finding(
                    f"{LANE}.attestation_subject_mismatch",
                    f"Attestation subject '{sname}' does not match "
                    f"package '{rec['name']}'.",
                    evidence=f"subject={sname} package={rec['name']}",
                    **base))
        if not subject_digest:
            problems.append("subject sha256 digest missing/malformed")
    predicate = att.get("predicate") if isinstance(
        att.get("predicate"), dict) else {}
    build_def = predicate.get("buildDefinition") or {}
    builder = ((predicate.get("runDetails") or {}).get("builder") or {})
    if "slsa.dev/provenance" in str(att.get("predicateType") or ""):
        if not build_def.get("buildType"):
            problems.append("SLSA buildDefinition.buildType missing")
        if not builder.get("id"):
            problems.append("SLSA builder id missing")
    if problems:
        findings.append(_finding(
            f"{LANE}.attestation_malformed",
            f"Attestation for {rec['name']} is malformed: "
            + "; ".join(problems), evidence="; ".join(problems), **base))
    expected_digest = _sha256_hex_of(rec, dep)
    if subject_digest and expected_digest \
            and subject_digest != expected_digest:
        findings.append(_finding(
            f"{LANE}.attestation_subject_mismatch",
            f"Attestation subject digest for {rec['name']} does not "
            "match the resolved artifact hash.",
            evidence=f"subject={subject_digest[:16]}… "
                     f"artifact={expected_digest[:16]}…", **base))
    trusted = rec.get("trusted_builders") or rec.get("builder_allowlist")
    builder_id = str(builder.get("id") or att.get("builder_id") or "")
    if trusted and builder_id and not any(
            builder_id == str(t) or builder_id.startswith(str(t))
            for t in trusted):
        findings.append(_finding(
            f"{LANE}.provenance_builder_untrusted",
            f"Attestation builder '{builder_id}' is not in the "
            f"allowlist for {rec['name']}.",
            evidence=f"builder={builder_id}", **base))
    return findings


def _license_risk(rec: Dict[str, Any]) -> Optional[str]:
    if "license" not in rec and "licenses" not in rec:
        return None
    val = rec.get("license", rec.get("licenses"))
    if isinstance(val, dict):
        val = val.get("type") or val.get("name") or ""
    if isinstance(val, (list, tuple)):
        val = " OR ".join(str(v.get("type") if isinstance(v, dict) else v)
                          for v in val)
    text = str(val or "").strip()
    if not text or text.upper() in ("NOASSERTION", "UNKNOWN", "UNLICENSED"):
        return "no license declared in provided metadata"
    if re.search(r"\bOR\b", text) and _PERMISSIVE_RE.search(text):
        return None  # recipient may choose the permissive branch
    if _COPYLEFT_RE.search(text):
        return f"copyleft/restricted license: {text}"
    return None


def _eol_runtime(rec: Dict[str, Any]) -> Optional[str]:
    specs: Dict[str, str] = {}
    engines = rec.get("engines")
    if isinstance(engines, dict):
        specs.update({str(k).lower(): str(v) for k, v in engines.items()})
    if rec.get("runtime") and rec.get("runtime_version"):
        specs[str(rec["runtime"]).lower()] = str(rec["runtime_version"])
    for runtime, spec in specs.items():
        ceiling = _EOL.get(runtime)
        if not ceiling:
            continue
        text = spec.strip()
        # ">=20" style minimums that also allow supported releases are
        # not EOL pins; only bounded/exact specs are judged.
        if text.startswith((">=", ">")) and "||" not in text \
                and "<" not in text:
            continue
        m = re.search(r"(\d+)(?:\.(\d+))?", text)
        if not m:
            continue
        ver = (int(m.group(1)), int(m.group(2) or 0))
        # For a range, judge the highest version it allows.
        nums = [(int(a), int(b or 0))
                for a, b in re.findall(r"(\d+)(?:\.(\d+))?", text)]
        highest = max(nums) if nums else ver
        judge = highest if ("<" in text or "||" in text) else ver
        if judge <= ceiling:
            return (f"{runtime} {spec} is end-of-life as of "
                    f"{EOL_SNAPSHOT_DATE}")
    return None


def check_metadata(records: Sequence[Dict[str, Any]],
                   deps_by_key: Dict[Tuple[str, str], List[Any]],
                   ) -> List[Wave3Finding]:
    findings: List[Wave3Finding] = []
    for rec in records:
        eco, name = rec["ecosystem"], rec["name"]
        version = str(rec.get("version") or "")
        base = dict(package=name, version=version, ecosystem=eco,
                    file_path=str(rec.get("source_file")
                                  or "package-metadata"))
        deps = deps_by_key.get((eco, norm_name(eco, name))) or []
        dep = deps[0] if deps else None
        atts = _attestations_of(rec)
        publisher = rec.get("publisher") if isinstance(
            rec.get("publisher"), dict) else {}
        trusted_pub = bool(publisher.get("trusted")) or \
            "trusted" in str(publisher.get("kind") or "").lower() or \
            bool(rec.get("trusted_publishing"))
        if _expected_attestation(rec) and not atts and not trusted_pub:
            if eco == "npm":
                findings.append(_finding(
                    f"{LANE}.npm_provenance_missing",
                    f"npm package {name}@{version} has no provenance "
                    "attestation in the provided metadata.",
                    evidence="dist.attestations absent", **base))
            elif eco == "pypi":
                findings.append(_finding(
                    f"{LANE}.pypi_trusted_publishing_missing",
                    f"PyPI package {name}@{version} shows no trusted "
                    "publishing / attestation in the provided metadata.",
                    evidence=f"publisher={publisher.get('kind') or 'none'}",
                    **base))
            else:
                findings.append(_finding(
                    f"{LANE}.attestation_missing",
                    f"Package {name}@{version} has no attestation in "
                    "the provided metadata although one is expected.",
                    evidence="attestations absent", **base))
        elif eco == "pypi" and publisher and not trusted_pub \
                and rec.get("attestation_expected"):
            findings.append(_finding(
                f"{LANE}.pypi_trusted_publishing_missing",
                f"PyPI package {name}@{version} was uploaded with "
                f"'{publisher.get('kind')}' instead of trusted "
                "publishing.", evidence=str(publisher.get("kind")),
                **base))
        for att in atts:
            findings.extend(_validate_attestation(att, rec, dep))
        level = rec.get("slsa_level")
        if level is None:
            for att in atts:
                if isinstance(att.get("slsa_level"), (int, float)):
                    level = att["slsa_level"]
                    break
        expected_level = rec.get("expected_slsa_level")
        if isinstance(level, (int, float)) \
                and isinstance(expected_level, (int, float)) \
                and level < expected_level:
            findings.append(_finding(
                f"{LANE}.slsa_level_low",
                f"{name}@{version} provenance is SLSA level {level}, "
                f"below the expected {expected_level}.",
                evidence=f"slsa_level={level} expected={expected_level}",
                **base))
        # Maintainer risk.
        count = _maintainer_count(rec)
        scripts = rec.get("scripts") if isinstance(
            rec.get("scripts"), dict) else {}
        if isinstance(rec.get("install_scripts"), dict):
            scripts = {**scripts, **rec["install_scripts"]}
        risky_scripts = {k: v for k, v in scripts.items()
                         if k in ("preinstall", "install", "postinstall",
                                  "prepare")
                         and _RISKY_SCRIPT_RE.search(str(v))}
        downloads = rec.get("downloads") or rec.get("weekly_downloads") or 0
        if count == 1 and (isinstance(downloads, (int, float))
                           and downloads >= 100_000
                           or risky_scripts
                           or rec.get("criticality") in ("high", "critical")):
            findings.append(_finding(
                f"{LANE}.maintainer_single_point",
                f"{name} has a single maintainer"
                + (f" and {int(downloads):,} downloads"
                   if isinstance(downloads, (int, float)) and downloads
                   else "")
                + "; account compromise or abandonment is a single "
                  "point of failure.",
                confidence="POSSIBLE",
                evidence=f"maintainers=1 downloads={downloads}", **base))
        transfer = rec.get("ownership_transfer")
        transferred = bool(rec.get("maintainer_changed"))
        if isinstance(transfer, dict) and transfer:
            days = transfer.get("days_ago")
            transferred = days is None or (
                isinstance(days, (int, float)) and days <= 365)
        prev = rec.get("previous_maintainers")
        if isinstance(prev, (list, tuple)) and prev:
            cur = rec.get("maintainers") or []
            cur_names = {str(m.get("name") if isinstance(m, dict) else m)
                         for m in cur} if isinstance(cur, list) else set()
            prev_names = {str(m.get("name") if isinstance(m, dict) else m)
                          for m in prev}
            if prev_names and cur_names and prev_names.isdisjoint(cur_names):
                transferred = True
        if transferred:
            findings.append(_finding(
                f"{LANE}.maintainer_ownership_transfer",
                f"Ownership/maintainers of {name} changed recently; "
                "releases after a transfer are a known takeover vector.",
                evidence=str(transfer or "maintainer_changed")[:200],
                **base))
        for script_name, body in sorted(risky_scripts.items()):
            findings.append(_finding(
                f"{LANE}.install_script_risk",
                f"{name}@{version} runs a risky {script_name} script "
                "at install time.",
                evidence=f"{script_name}: {str(body)[:160]}", **base))
        files = rec.get("files") or rec.get("package_files") or []
        blobs = [str(f) for f in files
                 if str(f).lower().endswith(_BINARY_EXTS)] \
            if isinstance(files, (list, tuple)) else []
        if blobs and not atts:
            findings.append(_finding(
                f"{LANE}.binary_blob_in_package",
                f"{name}@{version} ships prebuilt binaries without "
                "attestation: " + ", ".join(blobs[:5]),
                evidence=", ".join(blobs[:5]), **base))
        lic = _license_risk(rec)
        if lic:
            findings.append(_finding(
                f"{LANE}.license_risk", f"{name}@{version}: {lic}.",
                confidence="POSSIBLE", evidence=lic, **base))
        eol = _eol_runtime(rec)
        if eol:
            findings.append(_finding(
                f"{LANE}.eol_runtime", f"{name}@{version}: {eol}.",
                evidence=eol, **base))
        yanked = rec.get("yanked")
        if rec.get("deprecated") or yanked is True or (
                isinstance(yanked, (list, tuple)) and version in yanked):
            findings.append(_finding(
                f"{LANE}.package_deprecated_or_yanked",
                f"{name}@{version} is "
                + ("yanked" if yanked else "deprecated")
                + (f": {str(rec.get('deprecated'))[:120]}"
                   if isinstance(rec.get("deprecated"), str) else "")
                + ".",
                evidence=str(rec.get("deprecated") or "yanked")[:200],
                **base))
    return findings


# ---------------------------------------------------------------------------
# Lockfile poisoning (baseline / expected-host comparison)
# ---------------------------------------------------------------------------

def _dep_field(dep: Any, *names: str) -> str:
    for n in names:
        val = dep.get(n) if isinstance(dep, dict) else getattr(dep, n, "")
        if val:
            return str(val)
    return ""


def check_lockfile_poisoning(deps: Sequence[Any], baseline: Any,
                             metadata_by_key) -> List[Wave3Finding]:
    findings: List[Wave3Finding] = []
    base_records = normalize_metadata(baseline) if baseline else []
    base_by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for rec in base_records:
        base_by_key[(rec["ecosystem"], norm_name(rec["ecosystem"],
                                                 rec["name"]),
                     str(rec.get("version") or ""))] = rec
    # Same package+version resolved from multiple hosts in current state.
    hosts_by_pkg: Dict[Tuple[str, str, str], Set[str]] = {}
    for d in deps:
        host = _host(_dep_field(d, "resolved_url", "registry"))
        if host:
            hosts_by_pkg.setdefault(
                (str(d.ecosystem).lower(), norm_name(d.ecosystem, d.name),
                 str(d.version)), set()).add(host)
    seen: Set[Tuple[str, str, str, str]] = set()
    for d in deps:
        eco = str(d.ecosystem).lower()
        key = (eco, norm_name(eco, d.name), str(d.version))
        base = dict(package=str(d.name), version=str(d.version),
                    ecosystem=eco,
                    file_path=str(getattr(d, "source_file", "") or "lockfile"))
        cur_host = _host(_dep_field(d, "resolved_url", "registry"))
        cur_integrity = _dep_field(d, "integrity")
        if not cur_integrity and getattr(d, "hashes", None):
            cur_integrity = ";".join(f"{a}:{h}" for a, h in d.hashes)
        record = metadata_by_key.get((eco, key[1])) or {}
        expected_host = str(record.get("expected_registry_host") or
                            record.get("expected_host") or "").lower()
        baseline_rec = base_by_key.get(key)
        drift_from = ""
        if baseline_rec is not None:
            base_host = _host(baseline_rec.get("resolved_url")
                              or baseline_rec.get("registry") or "")
            if base_host and cur_host and base_host != cur_host:
                drift_from = base_host
            base_integrity = str(baseline_rec.get("integrity") or "")
            if base_integrity and cur_integrity \
                    and base_integrity != cur_integrity:
                sig = ("integrity_changed",) + key
                if sig not in seen:
                    seen.add(sig)
                    findings.append(_finding(
                        f"{LANE}.lockfile_integrity_changed",
                        f"Integrity for {d.name}@{d.version} changed "
                        "versus the baseline lockfile for the same "
                        "name+version.",
                        evidence=f"baseline={base_integrity[:40]}… "
                                 f"current={cur_integrity[:40]}…", **base))
            elif base_integrity and not cur_integrity:
                sig = ("integrity_absent",) + key
                if sig not in seen:
                    seen.add(sig)
                    findings.append(_finding(
                        f"{LANE}.lockfile_integrity_absent",
                        f"Integrity for {d.name}@{d.version} is absent "
                        "in the current lockfile but was present in "
                        "the baseline.",
                        evidence="integrity absent (baseline had it)",
                        **base))
        if expected_host and cur_host and cur_host != expected_host:
            drift_from = drift_from or expected_host
        multi = hosts_by_pkg.get(key) or set()
        if len(multi) > 1 and baseline_rec is not None:
            drift_from = drift_from or ",".join(sorted(multi - {cur_host}))
        if drift_from and cur_host:
            sig = ("host_drift",) + key
            if sig not in seen:
                seen.add(sig)
                findings.append(_finding(
                    f"{LANE}.lockfile_resolved_host_drift",
                    f"{d.name}@{d.version} now resolves from "
                    f"'{cur_host}' instead of '{drift_from}'.",
                    severity="HIGH" if cur_host not in _PUBLIC_HOSTS
                    else "MEDIUM",
                    evidence=f"expected={drift_from} current={cur_host}",
                    **base))
    return findings


# ---------------------------------------------------------------------------
# Registry snapshot: typosquat + dependency confusion (offline)
# ---------------------------------------------------------------------------

def _levenshtein(a: str, b: str, cap: int = 2) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        best = i
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
            best = min(best, cur[-1])
        if best > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def _squash(name: str) -> str:
    return re.sub(r"[-_.]+", "", name.lower())


def _version_gt(a: str, b: str) -> Optional[bool]:
    def parts(v: str):
        nums = re.findall(r"\d+", str(v or ""))
        return tuple(int(n) for n in nums[:4]) if nums else None
    pa, pb = parts(a), parts(b)
    if pa is None or pb is None:
        return None
    width = max(len(pa), len(pb))
    return pa + (0,) * (width - len(pa)) > pb + (0,) * (width - len(pb))


_INTERNAL_RE = re.compile(
    r"(^|[-_])(internal|private|corp|enterprise|infra|platform)([-_]|$)",
    re.I)


def check_registry_snapshot(deps: Sequence[Any], snapshot: Any,
                            metadata_by_key,
                            source_label: str = "registry-snapshot",
                            ) -> List[Wave3Finding]:
    findings: List[Wave3Finding] = []
    snap = normalize_snapshot(snapshot)
    if not snap:
        return findings
    # Index popular names by length for bounded typosquat comparison.
    popular: Dict[str, Dict[int, List[Tuple[str, Dict[str, Any]]]]] = {}
    for eco, entries in snap.items():
        by_len: Dict[int, List[Tuple[str, Dict[str, Any]]]] = {}
        for norm, entry in entries.items():
            downloads = entry.get("downloads") or \
                entry.get("weekly_downloads") or 0
            if entry.get("popular") or (isinstance(downloads, (int, float))
                                        and downloads >= 10_000):
                by_len.setdefault(len(norm), []).append((norm, entry))
        popular[eco] = by_len
    seen: Set[Tuple[str, str, str]] = set()
    for d in deps:
        eco = str(d.ecosystem).lower()
        norm = norm_name(eco, d.name)
        entries = snap.get(eco) or {}
        record = metadata_by_key.get((eco, norm)) or {}
        base = dict(package=str(d.name), version=str(d.version),
                    ecosystem=eco,
                    file_path=str(getattr(d, "source_file", "")
                                  or source_label))
        entry = entries.get(norm)
        is_private = bool(record.get("private") or record.get("internal")
                          or _INTERNAL_RE.search(norm))
        if entry is not None and is_private:
            pub_ver = str(entry.get("version") or
                          (entry.get("dist-tags") or {}).get("latest")
                          or "")
            gt = _version_gt(pub_ver, str(d.version)) if pub_ver else None
            resolved_host = _host(_dep_field(d, "resolved_url", "registry"))
            # A package openly resolved from the public registry with no
            # private marker is just a public package.
            if (record.get("private") or record.get("internal")
                    or resolved_host not in _PUBLIC_HOSTS) \
                    and gt is not False:
                sig = ("confusion", eco, norm)
                if sig not in seen:
                    seen.add(sig)
                    findings.append(_finding(
                        f"{LANE}.dependency_confusion_snapshot",
                        f"Private/internal package '{d.name}' "
                        f"({d.version or 'unpinned'}) also exists on "
                        f"the public {eco} registry"
                        + (f" at {pub_ver}" if pub_ver else "")
                        + f" per the provided {source_label}.",
                        evidence=f"local={d.version or 'unpinned'} "
                                 f"public={pub_ver or 'present'}",
                        **base))
            continue
        # Typosquat: only for names absent from the snapshot, unscoped.
        if entry is not None or norm.startswith("@") or len(norm) < 4:
            continue
        best: Optional[Tuple[int, str]] = None
        for length in range(len(norm) - 2, len(norm) + 3):
            for cand, cand_entry in popular.get(eco, {}).get(length, []):
                if _squash(cand) == _squash(norm) and cand != norm:
                    dist = 1
                else:
                    dist = _levenshtein(norm, cand)
                if dist == 1 or (dist == 2 and len(norm) >= 6):
                    if best is None or dist < best[0]:
                        best = (dist, str(cand_entry.get("name") or cand))
        if best:
            sig = ("typosquat", eco, norm)
            if sig not in seen:
                seen.add(sig)
                findings.append(_finding(
                    f"{LANE}.dependency_typosquat",
                    f"'{d.name}' is edit-distance {best[0]} from the "
                    f"popular {eco} package '{best[1]}' in the "
                    f"provided {source_label} and is not itself in "
                    "the snapshot.",
                    confidence="POSSIBLE",
                    evidence=f"{d.name} ~ {best[1]} (distance {best[0]})",
                    **base))
    return findings


# ---------------------------------------------------------------------------
# Vendored copies
# ---------------------------------------------------------------------------

def check_vendored(source_files: Dict[str, str], vulns, deps,
                   metadata_by_key) -> List[Wave3Finding]:
    findings: List[Wave3Finding] = []
    vuln_pkgs = {(str(v.get("ecosystem") or "").lower(),
                  norm_name(str(v.get("ecosystem") or ""),
                            str(v.get("package") or ""))): v
                 for v in vulns}
    fingerprints: Dict[str, Tuple[str, str]] = {}
    for (eco, norm), rec in metadata_by_key.items():
        for fp in rec.get("vendored_fingerprints") or []:
            if isinstance(fp, str) and re.fullmatch(r"[0-9a-fA-F]{64}", fp):
                fingerprints[fp.lower()] = (eco, rec["name"])
    seen: Set[str] = set()
    for path, text in sorted((source_files or {}).items()):
        norm_path = str(path).replace("\\", "/").lower()
        m = re.search(r"(?:^|/)(vendor|vendored|third_party|thirdparty|"
                      r"external)/([^/]+)/", norm_path)
        hit = None
        if m:
            seg = m.group(2)
            for (eco, norm), vuln in vuln_pkgs.items():
                if seg in (norm, norm.replace("-", "_"),
                           norm.replace("-", "")):
                    hit = (eco, vuln)
                    break
        if hit is None and fingerprints and isinstance(text, str):
            digest = hashlib.sha256(
                text[:MAX_SOURCE_CHARS].encode("utf-8", "ignore")
            ).hexdigest()
            if digest in fingerprints:
                eco, name = fingerprints[digest]
                hit = (eco, {"package": name, "vuln_id": "fingerprint"})
        if hit and norm_path.split("/")[0] + str(hit[1].get("package")) \
                not in seen:
            eco, vuln = hit
            seen.add(norm_path.split("/")[0] + str(vuln.get("package")))
            findings.append(_finding(
                f"{LANE}.vendored_copy_risk",
                f"Vendored copy of '{vuln.get('package')}' at {path}"
                + (f" matching {vuln.get('vuln_id')}"
                   if vuln.get("vuln_id") else "")
                + "; vendored code is invisible to lockfile updates.",
                package=str(vuln.get("package") or ""), ecosystem=eco,
                file_path=str(path), tier="simulated",
                evidence=path))
    return findings


# ---------------------------------------------------------------------------
# SBOM / VEX ingest (CycloneDX, SPDX, OpenVEX)
# ---------------------------------------------------------------------------

def parse_purl(purl: str) -> Dict[str, str]:
    text = str(purl or "").strip()
    if not text.startswith("pkg:"):
        return {}
    body = text[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body:
        return {}
    eco, rest = body.split("/", 1)
    version = ""
    if "@" in rest:
        rest, version = rest.rsplit("@", 1)
    segments = [unquote(s) for s in rest.split("/") if s]
    if not segments:
        return {}
    name = segments[-1]
    group = "/".join(segments[:-1])
    if eco == "npm" and group:
        name = f"{group}/{name}"
        group = ""
    elif eco == "golang":
        name = "/".join(segments)
        group = ""
    return {"ecosystem": eco.lower(), "name": name, "group": group,
            "version": unquote(version), "purl": text}


@dataclass
class SbomIngest:
    components: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Wave3Finding] = field(default_factory=list)
    vex: List[Dict[str, Any]] = field(default_factory=list)
    declared_vulns: List[Dict[str, Any]] = field(default_factory=list)
    edges: Dict[Tuple[str, str], Set[Tuple[str, str]]] = field(
        default_factory=dict)
    errors: List[str] = field(default_factory=list)
    documents: int = 0


def _component_finding_checks(comp: Dict[str, Any],
                              out: List[Wave3Finding]) -> None:
    base = dict(package=comp["name"], version=comp.get("version", ""),
                ecosystem=comp["ecosystem"],
                file_path=comp.get("source_file", "sbom"))
    if not comp.get("hashes") and not comp.get("integrity"):
        out.append(_finding(
            f"{LANE}.sbom_integrity_missing",
            f"SBOM component {comp['name']}@{comp.get('version') or '?'} "
            "carries no hashes to verify the artifact against.",
            confidence="POSSIBLE", evidence=comp.get("purl") or comp["name"],
            **base))
    version = str(comp.get("version") or "")
    if not version or version.lower() in ("latest", "*", "x"):
        out.append(_finding(
            f"{LANE}.sbom_component_unpinned",
            f"SBOM component {comp['name']} has no pinned version.",
            confidence="POSSIBLE", evidence=comp.get("purl") or comp["name"],
            **base))
    lic = _license_risk({"license": comp.get("license")}) \
        if comp.get("license") else None
    if lic:
        out.append(_finding(
            f"{LANE}.license_risk", f"{comp['name']}: {lic} (via SBOM).",
            confidence="POSSIBLE", evidence=lic, **base))


def ingest_sbom(documents: Sequence[Any]) -> SbomIngest:
    result = SbomIngest()
    for idx, doc in enumerate(documents or []):
        label = f"sbom[{idx}]"
        if isinstance(doc, (str, bytes)):
            try:
                doc = json.loads(doc)
            except (ValueError, TypeError):
                result.errors.append(f"{label}: invalid JSON")
                result.findings.append(_finding(
                    f"{LANE}.sbom_parse_error",
                    f"SBOM/VEX document {label} is not valid JSON.",
                    file_path=label, evidence="invalid JSON"))
                continue
        if not isinstance(doc, dict):
            if doc is not None:
                result.errors.append(f"{label}: not an object")
            continue
        if isinstance(doc, dict) and "_source_file" in doc:
            label = str(doc["_source_file"])
        if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
            _ingest_cyclonedx(doc, label, result)
        elif doc.get("spdxVersion") or "packages" in doc:
            _ingest_spdx(doc, label, result)
        elif "statements" in doc or "openvex" in str(
                doc.get("@context") or ""):
            _ingest_openvex(doc, label, result)
        elif doc:
            result.errors.append(f"{label}: unrecognised SBOM/VEX shape")
    return result


def _ingest_cyclonedx(doc, label, result: SbomIngest) -> None:
    result.documents += 1
    ref_to_key: Dict[str, Tuple[str, str]] = {}
    for comp in (doc.get("components") or [])[:MAX_SBOM_COMPONENTS]:
        if not isinstance(comp, dict) or not comp.get("name"):
            continue
        purl_info = parse_purl(str(comp.get("purl") or ""))
        eco = purl_info.get("ecosystem") or str(
            comp.get("ecosystem") or "generic").lower()
        name = purl_info.get("name") or str(comp["name"])
        if eco == "maven" and comp.get("group"):
            name = str(comp["name"])
        hashes = []
        for h in comp.get("hashes") or []:
            if isinstance(h, dict) and h.get("content"):
                hashes.append((str(h.get("alg") or "").lower()
                               .replace("-", ""),
                               str(h["content"]).lower()))
        licenses = []
        for lic in comp.get("licenses") or []:
            if isinstance(lic, dict):
                inner = lic.get("license") or {}
                licenses.append(str(lic.get("expression")
                                    or inner.get("id")
                                    or inner.get("name") or ""))
        entry = {
            "name": name, "version": str(comp.get("version")
                                         or purl_info.get("version") or ""),
            "ecosystem": eco,
            "group": str(comp.get("group") or purl_info.get("group") or ""),
            "purl": str(comp.get("purl") or ""),
            "hashes": hashes, "source_file": label,
            "license": " OR ".join(x for x in licenses if x),
            "bom_ref": str(comp.get("bom-ref") or comp.get("purl") or ""),
        }
        result.components.append(entry)
        _component_finding_checks(entry, result.findings)
        key = (eco, norm_name(eco, name))
        if entry["bom_ref"]:
            ref_to_key[entry["bom_ref"]] = key
        if entry["purl"]:
            ref_to_key[entry["purl"]] = key
    for dep in doc.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        parent = ref_to_key.get(str(dep.get("ref") or ""))
        if not parent:
            info = parse_purl(str(dep.get("ref") or ""))
            if info:
                parent = (info["ecosystem"],
                          norm_name(info["ecosystem"], info["name"]))
        if not parent:
            continue
        for child_ref in dep.get("dependsOn") or []:
            child = ref_to_key.get(str(child_ref))
            if not child:
                info = parse_purl(str(child_ref))
                if info:
                    child = (info["ecosystem"],
                             norm_name(info["ecosystem"], info["name"]))
            if child:
                result.edges.setdefault(parent, set()).add(child)
    for vuln in doc.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        vuln_id = str(vuln.get("id") or "")
        analysis = vuln.get("analysis") or {}
        state = str(analysis.get("state") or "")
        for affect in vuln.get("affects") or [{}]:
            ref = str((affect or {}).get("ref") or "")
            info = parse_purl(ref)
            key = ref_to_key.get(ref) or (
                (info["ecosystem"], norm_name(info["ecosystem"],
                                              info["name"]))
                if info else ("", ""))
            if state in ("not_affected", "false_positive"):
                result.vex.append({
                    "vuln_id": vuln_id, "ecosystem": key[0],
                    "package": info.get("name", "") if info else key[1],
                    "status": "not_affected",
                    "justification": str(analysis.get("justification")
                                         or ""),
                    "impact_statement": str(analysis.get("detail") or ""),
                    "source_file": label})
            elif vuln_id:
                result.declared_vulns.append({
                    "vuln_id": vuln_id, "ecosystem": key[0],
                    "package": info.get("name", "") if info else key[1],
                    "source_file": label})


def _ingest_spdx(doc, label, result: SbomIngest) -> None:
    result.documents += 1
    id_to_key: Dict[str, Tuple[str, str]] = {}
    for pkg in (doc.get("packages") or [])[:MAX_SBOM_COMPONENTS]:
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        purl = ""
        for ref in pkg.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator") or "")
        info = parse_purl(purl)
        eco = info.get("ecosystem") or "generic"
        name = info.get("name") or str(pkg["name"])
        hashes = []
        for chk in pkg.get("checksums") or []:
            if isinstance(chk, dict) and chk.get("checksumValue"):
                hashes.append((str(chk.get("algorithm") or "").lower()
                               .replace("-", ""),
                               str(chk["checksumValue"]).lower()))
        entry = {
            "name": name,
            "version": str(pkg.get("versionInfo")
                           or info.get("version") or ""),
            "ecosystem": eco, "group": info.get("group", ""),
            "purl": purl, "hashes": hashes, "source_file": label,
            "license": str(pkg.get("licenseConcluded")
                           or pkg.get("licenseDeclared") or ""),
            "bom_ref": str(pkg.get("SPDXID") or ""),
        }
        if entry["license"].upper() == "NOASSERTION":
            entry["license"] = ""
        result.components.append(entry)
        _component_finding_checks(entry, result.findings)
        if entry["bom_ref"]:
            id_to_key[entry["bom_ref"]] = (eco, norm_name(eco, name))
    for rel in doc.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        if "DEPENDS_ON" not in str(rel.get("relationshipType") or "") \
                and "DEPENDENCY_OF" not in str(
                        rel.get("relationshipType") or ""):
            continue
        a = id_to_key.get(str(rel.get("spdxElementId") or ""))
        b = id_to_key.get(str(rel.get("relatedSpdxElement") or ""))
        if a and b:
            if "DEPENDENCY_OF" in str(rel.get("relationshipType")):
                a, b = b, a
            result.edges.setdefault(a, set()).add(b)


def _ingest_openvex(doc, label, result: SbomIngest) -> None:
    result.documents += 1
    for stmt in doc.get("statements") or []:
        if not isinstance(stmt, dict):
            continue
        vuln = stmt.get("vulnerability") or {}
        vuln_id = str(vuln.get("name") or vuln.get("@id") or
                      stmt.get("vulnerability_id") or "")
        status = str(stmt.get("status") or "")
        products = stmt.get("products") or [{}]
        for product in products:
            pid = ""
            if isinstance(product, dict):
                pid = str(product.get("@id") or product.get("id") or "")
            elif isinstance(product, str):
                pid = product
            info = parse_purl(pid)
            result.vex.append({
                "vuln_id": vuln_id,
                "ecosystem": info.get("ecosystem", ""),
                "package": info.get("name", pid),
                "status": status,
                "justification": str(stmt.get("justification") or ""),
                "impact_statement": str(stmt.get("impact_statement")
                                        or ""),
                "source_file": label})


# ---------------------------------------------------------------------------
# Registry-live (rails: see module docstring; no default transport)
# ---------------------------------------------------------------------------

_REGISTRY_BASES = {
    "npm": "https://registry.npmjs.org",
    "pypi": "https://pypi.org/pypi",
    "cargo": "https://crates.io/api/v1/crates",
    "gem": "https://rubygems.org/api/v1/gems",
    "golang": "https://proxy.golang.org",
    "maven": "https://repo.maven.apache.org/maven2",
}


def registry_live_url(ecosystem: str, name: str,
                      bases: Optional[Dict[str, str]] = None) -> str:
    eco = str(ecosystem or "").lower()
    base = str((bases or {}).get(eco) or _REGISTRY_BASES.get(eco) or "")
    if not base:
        return ""
    base = base.rstrip("/")
    if eco == "pypi":
        return f"{base}/{quote(norm_name(eco, name), safe='')}/json"
    if eco == "gem":
        return f"{base}/{quote(name, safe='')}.json"
    if eco == "golang":
        return f"{base}/{quote(name, safe='/')}/@latest"
    return f"{base}/{quote(name, safe='')}"


@dataclass
class RegistryLiveConfig:
    """Rails for live registry lookups.  Dry-run + disabled by default."""

    enabled: bool = False
    authorized: bool = False
    allowlist: Any = ()            # hostnames / URLs, str or sequence
    execute: bool = False          # False = dry-run plan only
    approval_gate: Any = None      # object with .check(action, kind) or callable
    transport: Optional[Callable] = None  # injected; no default network
    registry_bases: Dict[str, str] = field(default_factory=dict)
    max_packages: int = 20
    kill_switch: bool = False
    kill_switch_file: str = ""
    audit_log_path: str = ""
    decider: str = "operator"

    @classmethod
    def from_any(cls, raw: Any) -> "RegistryLiveConfig":
        if isinstance(raw, cls):
            return raw
        if isinstance(raw, dict):
            known = {f for f in cls.__dataclass_fields__}
            return cls(**{k: v for k, v in raw.items() if k in known})
        return cls()


class _GateAdapter:
    def __init__(self, gate: Any):
        self.gate = gate

    def check(self, action: str, kind: str) -> bool:
        try:
            if hasattr(self.gate, "check"):
                return bool(self.gate.check(action, kind))
            return bool(self.gate(action, kind))
        except Exception:
            return False


def run_registry_live(deps: Sequence[Any], metadata_by_key,
                      config: Any,
                      ) -> Tuple[List[Wave3Finding], Dict[str, Any]]:
    """Plan or (with injected transport) run bounded registry lookups."""
    cfg = RegistryLiveConfig.from_any(config)
    if not cfg.enabled:
        return [], {"enabled": False, "dry_run": True, "executed": False,
                    "planned_requests": [], "requests_made": 0,
                    "denied": [], "errors": [], "checks": []}
    from .live_specialists import (LiveCheckContext, LiveChecker,
                                   live_denied_metadata)
    from .universal import AuditLog, KillSwitch

    action = "supply-chain-registry-live"
    max_packages = min(max(int(cfg.max_packages or 20), 1),
                       MAX_LIVE_PACKAGES)
    # Prioritise private/internal-looking names: those are the
    # dependency-confusion candidates worth a live confirmation.
    def priority(d: Any) -> Tuple[int, str, str]:
        eco = str(d.ecosystem).lower()
        norm = norm_name(eco, d.name)
        rec = metadata_by_key.get((eco, norm)) or {}
        private = bool(rec.get("private") or rec.get("internal")
                       or _INTERNAL_RE.search(norm))
        return (0 if private else 1, eco, norm)

    candidates: List[Any] = []
    seen_keys: Set[Tuple[str, str]] = set()
    for d in sorted(deps, key=priority):
        eco = str(d.ecosystem).lower()
        key = (eco, norm_name(eco, d.name))
        if key in seen_keys or eco not in _REGISTRY_BASES \
                and eco not in cfg.registry_bases:
            continue
        seen_keys.add(key)
        candidates.append(d)
        if len(candidates) >= max_packages:
            break
    urls = [registry_live_url(str(d.ecosystem).lower(), str(d.name),
                              cfg.registry_bases) for d in candidates]
    urls = [u for u in urls if u]

    ctx = LiveCheckContext(
        authorized=bool(cfg.authorized), allowlist=cfg.allowlist,
        execute=bool(cfg.execute),
        approval_gate=_GateAdapter(cfg.approval_gate)
        if cfg.approval_gate is not None else None,
        audit=AuditLog(path=cfg.audit_log_path or ""),
        kill_switch=KillSwitch(path=cfg.kill_switch_file or "",
                               engaged=bool(cfg.kill_switch)),
        decider=cfg.decider or "operator",
        max_targets=MAX_LIVE_PACKAGES, max_requests=MAX_LIVE_PACKAGES)
    checker = LiveChecker(LANE, action, ctx, transport=cfg.transport)

    def denied(reason: str):
        meta = live_denied_metadata(LANE, action, urls,
                                    PermissionError(reason), ctx)
        meta["enabled"] = True
        return [], meta

    if not urls:
        return denied("no registry-live candidates")
    if cfg.execute and cfg.transport is None:
        return denied("execute mode requires an injected transport; "
                      "this lane has no default network transport")
    if cfg.execute and cfg.approval_gate is None:
        return denied("execute mode requires an approval gate")
    try:
        checker.prepare(urls, urls)
    except Exception as exc:  # PermissionError / ValueError / kill switch
        meta = live_denied_metadata(LANE, action, urls, exc, ctx)
        meta["enabled"] = True
        return [], meta
    if ctx.dry_run:
        meta = checker.metadata()
        meta["enabled"] = True
        return [], meta

    findings: List[Wave3Finding] = []
    live_snapshot: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for dep, url in zip(candidates, urls):
        resp = checker.get(url)
        if resp is None:
            continue
        if resp.status == 404:
            continue  # name unclaimed publicly: no confusion
        if resp.status != 200:
            checker.errors.append(f"GET {url}: HTTP {resp.status}")
            continue
        try:
            payload = json.loads(resp.text[:256_000])
        except (ValueError, TypeError):
            checker.errors.append(f"GET {url}: non-JSON response")
            continue
        if not isinstance(payload, dict):
            continue
        eco = str(dep.ecosystem).lower()
        entry = _live_entry(eco, payload)
        if entry:
            live_snapshot.setdefault(eco, {})[
                norm_name(eco, str(dep.name))] = entry
    if live_snapshot:
        findings.extend(check_registry_snapshot(
            candidates, live_snapshot, metadata_by_key,
            source_label="live registry"))
    meta = checker.metadata()
    meta["enabled"] = True
    return findings, meta


def _live_entry(ecosystem: str, payload: Dict[str, Any]
                ) -> Optional[Dict[str, Any]]:
    if ecosystem == "npm":
        latest = str((payload.get("dist-tags") or {}).get("latest") or "")
        return {"name": str(payload.get("name") or ""), "version": latest,
                "maintainers": payload.get("maintainers") or []}
    if ecosystem == "pypi":
        info = payload.get("info") or {}
        return {"name": str(info.get("name") or ""),
                "version": str(info.get("version") or "")}
    if ecosystem == "cargo":
        crate = payload.get("crate") or {}
        return {"name": str(crate.get("name") or ""),
                "version": str(crate.get("max_version") or "")}
    if ecosystem == "gem":
        return {"name": str(payload.get("name") or ""),
                "version": str(payload.get("version") or "")}
    if ecosystem == "golang":
        return {"name": str(payload.get("Path") or ""),
                "version": str(payload.get("Version") or "")}
    version = str(payload.get("version") or payload.get("latest") or "")
    return {"name": str(payload.get("name") or ""), "version": version} \
        if version else None
