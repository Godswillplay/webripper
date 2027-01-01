"""Offline supply-chain security analyzer for WebRipper Recon.

Covers four core lanes without making any network requests:
1. Dependency confusion detection (`.npmrc`, `pip.conf`, `requirements.txt`,
   `Pipfile.lock`, `poetry.lock`, mixed lockfile registries, and optional
   offline public-registry catalog overlap).
2. Lockfile integrity auditing (`package-lock.json`, `yarn.lock`,
   `pnpm-lock.yaml`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`,
   `composer.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`, plus manifest /
   lockfile drift).
3. SBOM generation (CycloneDX 1.5 JSON and SPDX 2.3 JSON with spec-compliant
   PURLs, normalized hashes, dependency edges, and embedded offline findings).
4. Vulnerable dependency matching against offline intelligence: a curated
   multi-ecosystem advisory table, an optional local JSON advisory feed
   (WebRipper or OSV-shaped), and WebRipper's bundled `intel.db` CISA KEV
   catalog with strict false-positive guards.

All secrets/tokens (e.g., `.npmrc` `_authToken`, URL query tokens, URL
userinfo) are redacted before appearing in issues, evidence, or SBOMs.

Wave 30 D4 adds offline corpus discovery over package/registry/
build-artifact/SBOM snapshots plus download/install/publish activity
aggregates and a snapshot differential (``app.supply_diff``);
aggregates are provided data, never VERIFIED, and discovery makes no
registry calls and uses no credentials.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import tomllib
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from . import __version__
from .fixture_scope import is_fixture_path
from .models import Severity
from .supply_reachability import (  # noqa: F401  (re-exported lane API)
    CHECK_DEFS,
    CHECK_IDS,
    ImportGraph,
    RegistryLiveConfig,
    Wave3Finding,
    check_lockfile_poisoning,
    check_metadata,
    check_registry_snapshot,
    check_vendored,
    ingest_sbom,
    metadata_index,
    norm_name as _wave3_norm_name,
    normalize_metadata,
    run_registry_live,
    triage_reachability,
)

# ---------------------------------------------------------------------------
# Constants & redaction
# ---------------------------------------------------------------------------

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv",
    "__pycache__", "dist", "build", "target", ".next", ".nuxt",
    ".tox", ".mypy_cache", ".pytest_cache",
}
_MAX_FILES = 2000
_MAX_FILE_BYTES = 16 * 1024 * 1024

_KNOWN_FILES = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    ".npmrc",
    "requirements.txt",
    "pip.conf",
    "pipfile.lock",
    "poetry.lock",
    "composer.json",
    "composer.lock",
    "gemfile.lock",
    "go.sum",
    "cargo.lock",
    "cargo.toml",
    "gemspec",
    "pom.xml",
    "pyproject.toml",
    "setup.py",
}

_PUBLIC_NPM_HOSTS = frozenset({
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npmmirror.com",
})
_PUBLIC_PYPI_HOSTS = frozenset({
    "pypi.org",
    "files.pythonhosted.org",
    "pypi.python.org",
})

_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "auth", "auth_token", "access_token", "api_key", "apikey",
    "key", "sig", "signature", "secret", "password", "passwd", "pwd",
})

_SRI_BYTE_LENGTHS: Dict[str, int] = {
    "md5": 16,
    "sha1": 20,
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
}
_HEX_LENGTHS: Dict[str, int] = {k: v * 2 for k, v in _SRI_BYTE_LENGTHS.items()}
_WEAK_ALGS = frozenset({"md5", "sha1"})
_CDX_HASH_ALGS: Dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}
_SPDX_HASH_ALGS: Dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA1",
    "sha256": "SHA256",
    "sha384": "SHA384",
    "sha512": "SHA512",
}

_INTERNAL_NAME_RE = re.compile(
    r"(?:^|[-_])(internal|private|corp|enterprise|infra|platform|telemetry|secret|auth|billing|admin)(?:$|[-_])",
    re.IGNORECASE,
)
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{7,64}$", re.IGNORECASE)
_FLOATING_GIT_REF_RE = re.compile(
    r"^(main|master|head|dev|develop|trunk|latest|staging|canary|next|beta|alpha)$",
    re.IGNORECASE,
)
_QUERY_HASHED_FILE_RE = re.compile(r"^(.+?)__[0-9a-f]{6,16}(\.[a-z0-9]+)$", re.IGNORECASE)


def _canonical_filename(path_or_name: str) -> str:
    """Return lowercased basename, reversing WebRipper query-hashed names."""
    base = os.path.basename(str(path_or_name or "").replace("\\", "/")).lower()
    if base in _KNOWN_FILES:
        return base
    m = _QUERY_HASHED_FILE_RE.match(base)
    if m:
        candidate = f"{m.group(1)}{m.group(2)}".lower()
        if candidate in _KNOWN_FILES:
            return candidate
    if base.endswith(".gemspec"):
        return "gemspec"
    if base.endswith("requirements.txt") or (
            base.startswith("requirements") and base.endswith(".txt")):
        # requirements.txt, dev-requirements.txt, requirements-dev.txt
        return "requirements.txt"
    return base


def _redact_secret(value: str) -> str:
    text = str(value or "")
    if not text:
        return ""
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[redacted:sha256={digest},len={len(text)}]"


def _redact_url(raw_url: str) -> str:
    """Strip userinfo credentials and sensitive query parameters from a URL."""
    text = str(raw_url or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return _redact_secret(text)
    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[redacted]@{host_part}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = []
        changed = False
        for k, v in pairs:
            if k.lower() in _SENSITIVE_QUERY_KEYS:
                redacted_pairs.append((k, "[redacted]"))
                changed = True
            else:
                redacted_pairs.append((k, v))
        if changed:
            query = urlencode(redacted_pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _url_has_credential(raw_url: str) -> bool:
    text = str(raw_url or "").strip()
    if not text:
        return False
    try:
        parts = urlsplit(text)
    except ValueError:
        return False
    if "@" in parts.netloc:
        return True
    if parts.query:
        for k, _ in parse_qsl(parts.query, keep_blank_values=True):
            if k.lower() in _SENSITIVE_QUERY_KEYS:
                return True
    return False


def _extract_host(raw_url: str) -> str:
    text = str(raw_url or "").strip()
    if not text:
        return ""
    # Handle git+https://... or registry+https://...
    if "+" in text.split("://", 1)[0]:
        text = text.split("+", 1)[1]
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip_literal(host: str) -> bool:
    clean = (host or "").strip("[]")
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _is_http_insecure(raw_url: str) -> bool:
    text = str(raw_url or "").strip().lower()
    if text.startswith(("git+http://", "registry+http://")):
        return True
    if not text.startswith("http://"):
        return False
    host = _extract_host(text)
    return host not in ("localhost", "127.0.0.1", "::1")


def _extract_registry_base(raw_url: str) -> str:
    text = str(raw_url or "").strip()
    if not text:
        return ""
    if "+" in text.split("://", 1)[0]:
        text = text.split("+", 1)[1]
    try:
        parts = urlsplit(text)
        if not parts.scheme or not parts.netloc:
            return ""
        host = parts.hostname or parts.netloc
        port = f":{parts.port}" if parts.port and parts.port not in (80, 443) else ""
        return f"{parts.scheme.lower()}://{host.lower()}{port}"
    except ValueError:
        return ""


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

def normalize_package_name(ecosystem: str, name: str) -> str:
    eco = (ecosystem or "").strip().lower()
    raw = (name or "").strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", raw).lower()
    if eco == "npm":
        return raw.lower()
    if eco in ("cargo", "gem", "composer"):
        return raw.lower()
    if eco == "maven":
        return raw.lower()
    return raw.lower()


def build_purl(
    ecosystem: str,
    name: str,
    version: str = "",
    group: str = "",
    qualifiers: Optional[Dict[str, str]] = None,
) -> str:
    """Build a Package URL (pkg:<type>/<namespace>/<name>@<version>)."""
    eco = (ecosystem or "generic").strip().lower()
    norm_name = normalize_package_name(eco, name)
    grp = (group or "").strip()
    ver = (version or "").strip()

    if eco == "npm":
        if norm_name.startswith("@") and "/" in norm_name:
            scope, pkg = norm_name.split("/", 1)
            body = f"{quote(scope, safe='')}/{quote(pkg, safe='')}"
        elif grp:
            s = grp if grp.startswith("@") else f"@{grp}"
            body = f"{quote(s.lower(), safe='')}/{quote(norm_name, safe='')}"
        else:
            body = quote(norm_name, safe="")
    elif eco == "golang":
        body = "/".join(quote(seg, safe="") for seg in name.strip().split("/") if seg)
    elif eco == "composer":
        if "/" in norm_name:
            vendor, pkg = norm_name.split("/", 1)
            body = f"{quote(vendor, safe='')}/{quote(pkg, safe='')}"
        elif grp:
            body = f"{quote(grp.lower(), safe='')}/{quote(norm_name, safe='')}"
        else:
            body = quote(norm_name, safe="")
    elif eco == "maven":
        if grp:
            body = f"{quote(grp, safe='.-_')}/{quote(name.strip(), safe='.-_')}"
        elif ":" in name:
            g, a = name.split(":", 1)
            body = f"{quote(g.strip(), safe='.-_')}/{quote(a.strip(), safe='.-_')}"
        else:
            body = quote(name.strip(), safe=".-_")
    else:
        body = quote(norm_name, safe="-_.")

    purl = f"pkg:{eco}/{body}"
    if ver:
        purl += f"@{quote(ver, safe='+-._:')}"
    if qualifiers:
        qs = "&".join(
            f"{quote(str(k), safe='')}={quote(str(v), safe='')}"
            for k, v in sorted(qualifiers.items())
            if v
        )
        if qs:
            purl += f"?{qs}"
    return purl


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str
    source_file: str = ""
    group: str = ""
    purl: str = ""
    resolved_url: str = ""
    registry: str = ""
    integrity: str = ""
    hashes: List[Tuple[str, str]] = field(default_factory=list)  # (alg_lower, hex_digest)
    direct: bool = False
    optional: bool = False
    dev: bool = False
    link: bool = False
    pinned: bool = True
    line_number: int = 0
    dependencies: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.purl:
            self.purl = build_purl(self.ecosystem, self.name, self.version, self.group)
        if not self.registry and self.resolved_url:
            self.registry = _extract_registry_base(self.resolved_url)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "group": self.group,
            "purl": self.purl,
            "source_file": self.source_file,
            "resolved_url": _redact_url(self.resolved_url),
            "registry": _redact_url(self.registry),
            "integrity": self.integrity,
            "hashes": [{"alg": a, "content": h} for a, h in self.hashes],
            "direct": self.direct,
            "optional": self.optional,
            "dev": self.dev,
            "link": self.link,
            "pinned": self.pinned,
            "line_number": self.line_number,
            "dependencies": list(self.dependencies),
        }


@dataclass
class SupplyChainIssue:
    kind: str
    title: str
    description: str
    severity: Severity
    confidence: str
    cwe: str
    owasp: str
    file_path: str
    line_number: int = 0
    package: str = ""
    version: str = ""
    ecosystem: str = ""
    evidence: str = ""
    remediation: str = ""
    cvss: float = 0.0
    vuln_id: str = ""
    aliases: List[str] = field(default_factory=list)
    fix_version: str = ""
    source: str = "static"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "package": self.package,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cvss": self.cvss,
            "vuln_id": self.vuln_id,
            "aliases": list(self.aliases),
            "fix_version": self.fix_version,
            "source": self.source,
            "metadata": dict(self.metadata),
        }


@dataclass
class SupplyChainResult:
    source_dir: str
    dependencies: List[Dependency] = field(default_factory=list)
    issues: List[SupplyChainIssue] = field(default_factory=list)
    files_scanned: int = 0
    files_matched: List[str] = field(default_factory=list)
    sbom_cyclonedx: Dict[str, Any] = field(default_factory=dict)
    sbom_spdx: Dict[str, Any] = field(default_factory=dict)
    registries: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    # Wave 3: reachability triage records, registry-live rails metadata,
    # and SBOM/VEX ingest summary (all provided-data, offline by default).
    reachability: List[Dict[str, Any]] = field(default_factory=list)
    registry_live: Dict[str, Any] = field(
        default_factory=lambda: {"enabled": False, "dry_run": True,
                                 "executed": False, "planned_requests": [],
                                 "requests_made": 0, "denied": [],
                                 "errors": [], "checks": []})
    sbom_ingest: Dict[str, Any] = field(
        default_factory=lambda: {"documents": 0, "components": 0,
                                 "vex_statements": 0})
    # Dogfood: planted fixture manifests excluded from headline.
    include_test_fixtures: bool = False
    excluded_test_fixture_files: List[str] = field(default_factory=list)
    # Wave 30: corpus discovery / snapshot differential inventories
    # (provided-data, corpus-seeded offline; empty when no bundle).
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def summary(self) -> Dict[str, Any]:
        by_sev: Dict[str, int] = {}
        by_kind: Dict[str, int] = {}
        by_eco: Dict[str, int] = {}
        for issue in self.issues:
            by_sev[issue.severity.value] = by_sev.get(issue.severity.value, 0) + 1
            by_kind[issue.kind] = by_kind.get(issue.kind, 0) + 1
        for dep in self.dependencies:
            by_eco[dep.ecosystem] = by_eco.get(dep.ecosystem, 0) + 1
        return {
            "files_scanned": self.files_scanned,
            "files_matched": len(self.files_matched),
            "dependencies": len(self.dependencies),
            "dependencies_by_ecosystem": dict(sorted(by_eco.items())),
            "issues": len(self.issues),
            "issues_by_severity": dict(sorted(by_sev.items())),
            "issues_by_kind": dict(sorted(by_kind.items())),
            "vulnerable_dependencies": sum(1 for i in self.issues if i.kind == "vulnerable-dependency"),
            "registries": sorted(set(self.registries)),
            "checks_catalog": list(CHECK_IDS),
            "checks_total": len(CHECK_IDS),
            "reachability": {
                status: sum(1 for r in self.reachability
                            if r.get("status") == status)
                for status in ("reachable", "unreachable", "unknown")},
            "registry_live": {
                "enabled": bool(self.registry_live.get("enabled")),
                "dry_run": bool(self.registry_live.get("dry_run", True)),
                "requests_made": int(
                    self.registry_live.get("requests_made") or 0),
                "denied": list(self.registry_live.get("denied") or []),
            },
            "sbom_ingest": dict(self.sbom_ingest),
            "include_test_fixtures": bool(self.include_test_fixtures),
            "excluded_test_fixture_files": len(
                self.excluded_test_fixture_files),
            "fixture_issues": sum(
                1 for i in self.issues if i.metadata.get("fixture")),
            "headline_issues": sum(
                1 for i in self.issues
                if not i.metadata.get("fixture")),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_dir": self.source_dir,
            "files_scanned": self.files_scanned,
            "files_matched": list(self.files_matched),
            "dependencies": [d.to_dict() for d in self.dependencies],
            "issues": [i.to_dict() for i in self.issues],
            "sbom_cyclonedx": self.sbom_cyclonedx,
            "sbom_spdx": self.sbom_spdx,
            "registries": sorted(set(self.registries)),
            "errors": list(self.errors),
            "include_test_fixtures": bool(self.include_test_fixtures),
            "excluded_test_fixture_files": list(
                self.excluded_test_fixture_files),
            "reachability": [dict(r) for r in self.reachability],
            "registry_live": dict(self.registry_live),
            "sbom_ingest": dict(self.sbom_ingest),
            "discovery": dict(self.discovery),
            "differential": dict(self.differential),
            "summary": self.summary(),
        }


# ---------------------------------------------------------------------------
# Version comparison helpers (SemVer + PEP 440 fallback, pure stdlib)
# ---------------------------------------------------------------------------

def _parse_version_key(v: str) -> Tuple[Tuple[int, ...], str, int, str]:
    raw = str(v or "").strip().lstrip("vV=")
    raw = raw.split("+", 1)[0]
    if "-" in raw:
        ver_part, pre_part = raw.split("-", 1)
        is_final = 0
    else:
        ver_part, pre_part = raw, ""
        is_final = 1
    m = re.match(r"^([\d.]+)([a-zA-Z]+)$", ver_part)
    if m:
        nums_str, letter = m.group(1), m.group(2).lower()
    else:
        nums_str, letter = ver_part, ""
    parts = re.findall(r"\d+", nums_str)
    nums = tuple(int(p) for p in parts) if parts else (0,)
    return (nums, letter, is_final, pre_part.lower())


def _compare_versions(a: str, b: str) -> Optional[int]:
    if not a or not b:
        return None
    a_clean = str(a).strip().lstrip("vV=")
    b_clean = str(b).strip().lstrip("vV=")
    try:
        from packaging.version import InvalidVersion, Version
        try:
            va, vb = Version(a_clean), Version(b_clean)
            return -1 if va < vb else (1 if va > vb else 0)
        except InvalidVersion:
            pass
    except ImportError:
        pass
    ka, kb = _parse_version_key(a_clean), _parse_version_key(b_clean)
    mlen = max(len(ka[0]), len(kb[0]))
    pa = (ka[0] + (0,) * (mlen - len(ka[0])), ka[1], ka[2], ka[3])
    pb = (kb[0] + (0,) * (mlen - len(kb[0])), kb[1], kb[2], kb[3])
    return -1 if pa < pb else (1 if pa > pb else 0)


def _match_single_constraint(version: str, constraint: str) -> bool:
    m = re.match(r"^([<>=!]+)\s*([vV]?[0-9][0-9A-Za-z.\-+]*)$", constraint.strip())
    if not m:
        return False
    op, target = m.group(1), m.group(2)
    cmp_val = _compare_versions(version, target)
    if cmp_val is None:
        return False
    if op == "<":
        return cmp_val < 0
    if op == "<=":
        return cmp_val <= 0
    if op == ">":
        return cmp_val > 0
    if op == ">=":
        return cmp_val >= 0
    if op in ("==", "="):
        return cmp_val == 0
    if op == "!=":
        return cmp_val != 0
    return False


def _version_in_range(version: str, constraint: str) -> bool:
    if not version or not constraint:
        return False
    ver = str(version).strip()
    if ver in ("*", "latest") or ver.startswith(("^", "~", ">", "<")):
        return False
    parts = [p.strip() for p in str(constraint).split(",") if p.strip()]
    if not parts:
        return False
    return all(_match_single_constraint(ver, p) for p in parts)


# ---------------------------------------------------------------------------
# Integrity hash validation
# ---------------------------------------------------------------------------

def _validate_sri(integrity: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Validate an SRI integrity string.

    Returns `(status, alg_lower, hex_digest)` where status is one of:
    `ok`, `weak`, `malformed`, `missing`.
    """
    text = (integrity or "").strip()
    if not text:
        return ("missing", None, None)
    # Multiple space-separated hashes may appear; evaluate the strongest valid one
    tokens = text.split()
    saw_weak: Optional[Tuple[str, str]] = None
    saw_strong: Optional[Tuple[str, str]] = None
    for tok in tokens:
        if "-" not in tok:
            continue
        alg, b64 = tok.split("-", 1)
        alg_l = alg.lower()
        expected = _SRI_BYTE_LENGTHS.get(alg_l)
        if expected is None:
            continue
        try:
            raw = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) != expected:
            continue
        digest_hex = raw.hex()
        if alg_l in _WEAK_ALGS:
            saw_weak = (alg_l, digest_hex)
        else:
            saw_strong = (alg_l, digest_hex)
    if saw_strong:
        return ("ok", saw_strong[0], saw_strong[1])
    if saw_weak:
        return ("weak", saw_weak[0], saw_weak[1])
    return ("malformed", None, None)


def _validate_prefixed_hash(value: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Validate `alg:hex` hashes used by pip, Pipfile.lock, and poetry.lock."""
    text = (value or "").strip()
    if not text:
        return ("missing", None, None)
    if ":" not in text:
        return ("malformed", None, None)
    alg, digest = text.split(":", 1)
    alg_l = alg.lower()
    expected_hex = _HEX_LENGTHS.get(alg_l)
    if expected_hex is None:
        return ("malformed", None, None)
    if len(digest) != expected_hex or not re.fullmatch(r"[0-9a-fA-F]+", digest):
        return ("malformed", None, None)
    if alg_l in _WEAK_ALGS:
        return ("weak", alg_l, digest.lower())
    return ("ok", alg_l, digest.lower())


def _is_unpinned_git_url(url: str) -> bool:
    """Return True if a VCS/git URL points to a branch/HEAD or has no commit pin."""
    text = (url or "").strip()
    if not text:
        return False
    lower = text.lower()
    if not (lower.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or ".git#" in lower or ".git@" in lower):
        return False
    # Check ?rev= or #ref or @ref
    if "#" in text:
        ref = text.rsplit("#", 1)[1].strip()
        if not ref or _FLOATING_GIT_REF_RE.match(ref):
            return True
        if ref.startswith("egg="):
            # Look for @ref before #egg=
            before = text.rsplit("#", 1)[0]
            if "@" in before.split("://", 1)[-1]:
                at_ref = before.rsplit("@", 1)[1].strip()
                return bool(not at_ref or _FLOATING_GIT_REF_RE.match(at_ref))
            return True
        if _SHA_HEX_RE.match(ref) or re.match(r"^v?\d+\.\d+", ref):
            return False
        return True
    if "?rev=" in lower or "&rev=" in lower:
        m = re.search(r"[?&]rev=([^&#]+)", text, re.I)
        if m:
            ref = m.group(1).strip()
            return bool(_FLOATING_GIT_REF_RE.match(ref) or not ref)
    if "@" in text.split("://", 1)[-1]:
        at_ref = text.rsplit("@", 1)[1].strip()
        if _FLOATING_GIT_REF_RE.match(at_ref):
            return True
        if _SHA_HEX_RE.match(at_ref):
            return False
        return False
    return True


def _check_resolved_url(
    issues: List[SupplyChainIssue],
    *,
    url: str,
    file_path: str,
    pkg: str,
    version: str,
    ecosystem: str,
    line_number: int = 0,
) -> None:
    if not url:
        return
    safe_url = _redact_url(url)
    if _is_http_insecure(url):
        issues.append(SupplyChainIssue(
            kind="lockfile-insecure-url",
            title=f"Insecure HTTP dependency URL for {pkg}",
            description=(
                f"Dependency {pkg} ({version}) is fetched over plaintext HTTP, "
                "exposing package downloads to tampering in transit."
            ),
            severity=Severity.HIGH,
            confidence="LIKELY",
            cwe="CWE-319",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=file_path,
            line_number=line_number,
            package=pkg,
            version=version,
            ecosystem=ecosystem,
            evidence=safe_url,
            remediation="Switch the dependency registry/resolved URL to HTTPS.",
        ))
    host = _extract_host(url)
    if _is_ip_literal(host):
        issues.append(SupplyChainIssue(
            kind="lockfile-ip-literal-host",
            title=f"IP-literal registry host for {pkg}",
            description=(
                f"Dependency {pkg} ({version}) resolves to a raw IP address ({host}) "
                "instead of a verified registry domain."
            ),
            severity=Severity.MEDIUM,
            confidence="LIKELY",
            cwe="CWE-829",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=file_path,
            line_number=line_number,
            package=pkg,
            version=version,
            ecosystem=ecosystem,
            evidence=safe_url,
            remediation="Resolve dependencies through an authenticated HTTPS registry domain.",
        ))
    if _url_has_credential(url):
        issues.append(SupplyChainIssue(
            kind="lockfile-url-credential",
            title=f"Embedded credential/token in resolved URL for {pkg}",
            description=(
                f"The lockfile URL for {pkg} contains embedded userinfo or a sensitive "
                "query token (redacted)."
            ),
            severity=Severity.HIGH,
            confidence="LIKELY",
            cwe="CWE-798",
            owasp="A07:2021 Identification and Authentication Failures",
            file_path=file_path,
            line_number=line_number,
            package=pkg,
            version=version,
            ecosystem=ecosystem,
            evidence=safe_url,
            remediation="Remove credentials from lockfile URLs and configure registry auth outside source control.",
        ))
    if _is_unpinned_git_url(url):
        issues.append(SupplyChainIssue(
            kind="lockfile-unpinned-vcs",
            title=f"Unpinned VCS dependency reference for {pkg}",
            description=(
                f"Dependency {pkg} references a mutable Git branch/HEAD instead of "
                "an immutable commit SHA."
            ),
            severity=Severity.MEDIUM,
            confidence="LIKELY",
            cwe="CWE-494",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=file_path,
            line_number=line_number,
            package=pkg,
            version=version,
            ecosystem=ecosystem,
            evidence=safe_url,
            remediation="Pin the VCS dependency to a full immutable commit SHA.",
        ))


# ---------------------------------------------------------------------------
# Offline intelligence: curated multi-ecosystem vulnerability table
# (ecosystem, normalized_name, version_range, vuln_id, cvss, cwe, fix_ver, summary, aliases)
# ---------------------------------------------------------------------------

_CURATED_VULNS: List[Tuple[str, str, str, str, float, str, str, str, List[str]]] = [
    # npm
    ("npm", "lodash", "<4.17.21", "CVE-2021-23337", 7.2, "CWE-94", "4.17.21", "Command injection via template function", ["GHSA-35jh-r3h4-6jhm"]),
    ("npm", "lodash", "<4.17.20", "CVE-2020-28500", 5.3, "CWE-1333", "4.17.21", "ReDoS via trim methods", ["GHSA-29mw-wpgm-hmr9"]),
    ("npm", "lodash", "<4.17.12", "CVE-2019-10744", 9.1, "CWE-1321", "4.17.12", "Prototype pollution via defaultsDeep", ["GHSA-jf85-cpcp-j695"]),
    ("npm", "axios", "<1.6.0", "CVE-2023-45857", 6.5, "CWE-352", "1.6.0", "CSRF token exposure via cross-site request", ["GHSA-wf5p-g6vw-rhxx"]),
    ("npm", "axios", "<0.21.2", "CVE-2021-3749", 7.5, "CWE-1333", "0.21.2", "ReDoS in trim function", ["GHSA-cph5-m8f7-6c5x"]),
    ("npm", "express", "<4.17.3", "CVE-2022-24999", 7.5, "CWE-1321", "4.17.3", "Prototype pollution via qs dependency", ["GHSA-hrpp-h998-j3pp"]),
    ("npm", "handlebars", "<4.7.7", "CVE-2021-23369", 9.8, "CWE-94", "4.7.7", "Remote code execution via template compilation", ["GHSA-f2jv-r9rf-7988"]),
    ("npm", "handlebars", "<4.6.0", "CVE-2019-19919", 9.8, "CWE-1321", "4.6.0", "Prototype pollution leading to RCE", ["GHSA-w457-6q6x-cgp9"]),
    ("npm", "minimist", "<1.2.6", "CVE-2021-44906", 9.8, "CWE-1321", "1.2.6", "Prototype pollution in minimist argument parser", ["GHSA-xvch-5gv4-984h"]),
    ("npm", "jquery", "<3.5.0", "CVE-2020-11022", 6.1, "CWE-79", "3.5.0", "XSS via HTML passed to DOM manipulation methods", ["GHSA-gxr4-xjj5-5px2"]),
    ("npm", "jquery", "<3.5.0", "CVE-2020-11023", 6.1, "CWE-79", "3.5.0", "XSS in jQuery.htmlPrefilter regex", ["GHSA-jpcq-cgw6-v4j6"]),
    ("npm", "moment", "<2.29.4", "CVE-2022-31129", 7.5, "CWE-1333", "2.29.4", "ReDoS via rfc2822 date parsing", ["GHSA-wc69-rhjr-hc9g"]),
    ("npm", "moment", "<2.29.2", "CVE-2022-24785", 7.5, "CWE-22", "2.29.2", "Path traversal in locale loading", ["GHSA-8hfj-j24r-96c4"]),
    ("npm", "semver", ">=7.0.0, <7.5.2", "CVE-2022-25883", 7.5, "CWE-1333", "7.5.2", "ReDoS in semver range parsing", ["GHSA-c2qf-rxjj-qqgw"]),
    ("npm", "underscore", "<1.13.6", "CVE-2021-23358", 7.2, "CWE-94", "1.13.6", "Arbitrary code execution via template function", ["GHSA-cf4h-3jhx-xvhq"]),
    ("npm", "dompurify", "<2.3.1", "CVE-2021-23648", 6.1, "CWE-79", "2.3.1", "XSS bypass via mutation handling", []),
    ("npm", "marked", "<4.0.10", "CVE-2022-21680", 7.5, "CWE-1333", "4.0.10", "ReDoS in inline parsing", []),
    ("npm", "next", "<13.4.20", "CVE-2023-46298", 7.5, "CWE-918", "13.4.20", "SSRF / DoS in Next.js", []),
    ("npm", "bootstrap", "<3.4.1", "CVE-2019-8331", 6.1, "CWE-79", "3.4.1", "XSS in tooltip/popover data-template", []),
    # pypi (normalized PEP 503 names)
    ("pypi", "requests", "<2.31.0", "CVE-2023-32681", 6.1, "CWE-200", "2.31.0", "Proxy-Authorization header leak on cross-origin redirect", ["GHSA-j8r2-6x86-q33q"]),
    ("pypi", "urllib3", "<1.26.5", "CVE-2021-33503", 7.5, "CWE-1333", "1.26.5", "ReDoS in URL authority parsing", ["GHSA-q2q7-5pp4-w6pg"]),
    ("pypi", "urllib3", ">=1.26.0, <1.26.18", "CVE-2023-45803", 4.2, "CWE-200", "1.26.18", "Request body not stripped on HTTP 303 redirect", ["GHSA-g4mx-q9vg-27p4"]),
    ("pypi", "pyyaml", "<5.4", "CVE-2020-14343", 9.8, "CWE-502", "5.4", "Arbitrary code execution via FullLoader deserialization", ["GHSA-8q59-q68h-6hv4"]),
    ("pypi", "jinja2", "<2.11.3", "CVE-2020-28493", 5.3, "CWE-1333", "2.11.3", "ReDoS in urlize filter", ["GHSA-g3rq-g295-4j3m"]),
    ("pypi", "jinja2", "<3.1.3", "CVE-2024-22195", 6.1, "CWE-79", "3.1.3", "XSS via xmlattr filter key injection", ["GHSA-h5c8-rqwp-cp95"]),
    ("pypi", "werkzeug", "<2.2.3", "CVE-2023-25577", 7.5, "CWE-400", "2.2.3", "Uncontrolled multipart form parsing DoS", ["GHSA-xg9f-g7g7-2323"]),
    ("pypi", "django", ">=4.2, <4.2.1", "CVE-2023-31047", 9.8, "CWE-434", "4.2.1", "File upload validation bypass", []),
    ("pypi", "cryptography", "<41.0.0", "CVE-2023-0286", 7.4, "CWE-843", "41.0.0", "X.400 address type confusion in X.509 verification", []),
    ("pypi", "pillow", "<10.0.1", "CVE-2023-4863", 8.8, "CWE-787", "10.0.1", "Heap buffer overflow via bundled libwebp", []),
    ("pypi", "flask-cors", "<4.0.1", "CVE-2024-1681", 5.3, "CWE-117", "4.0.1", "Log injection via URL path in flask-cors", []),
    # composer / gem / golang / maven
    ("composer", "guzzlehttp/guzzle", "<7.4.5", "CVE-2022-31090", 6.5, "CWE-200", "7.4.5", "Authorization header leak on cross-host redirect", []),
    ("composer", "symfony/http-kernel", "<5.4.20", "CVE-2023-25667", 5.3, "CWE-200", "5.4.20", "Session fixation / cache exposure", []),
    ("gem", "nokogiri", "<1.13.6", "CVE-2022-29181", 7.5, "CWE-787", "1.13.6", "Heap buffer overflow in HTML4 SAX parser", []),
    ("golang", "golang.org/x/net", "<0.17.0", "CVE-2023-44487", 7.5, "CWE-400", "0.17.0", "HTTP/2 rapid reset DoS", []),
    ("maven", "log4j-core", ">=2.0, <2.17.1", "CVE-2021-44228", 10.0, "CWE-917", "2.17.1", "Apache Log4j2 JNDI remote code execution", []),
    ("maven", "struts2-core", "<2.5.33", "CVE-2023-50164", 9.8, "CWE-22", "2.5.33", "Apache Struts file upload path traversal RCE", []),
]

# Explicit package -> CISA KEV product mapping (avoids noisy substring matches)
_KEV_PRODUCT_ALIASES: Dict[str, Tuple[str, ...]] = {
    "log4j-core": ("Log4j2", "Log4j"),
    "log4j": ("Log4j2", "Log4j"),
    "struts2-core": ("Struts",),
    "struts": ("Struts",),
    "spring-webmvc": ("Spring Framework",),
    "spring-core": ("Spring Framework",),
    "spring-beans": ("Spring Framework",),
    "spring-cloud-gateway": ("Spring Cloud Gateway",),
    "spring-cloud-config-server": ("Spring Cloud Configuration",),
    "spring-data-commons": ("Spring Data Commons",),
    "drupal/core": ("Drupal Core", "Drupal"),
}

_GENERIC_PACKAGE_STOPWORDS = frozenset({
    "core", "utils", "util", "common", "client", "server", "config", "app",
    "api", "web", "auth", "data", "base", "helper", "helpers", "index",
    "router", "types", "http", "url", "path", "crypto", "test", "mock",
    "cache", "store", "state", "queue", "worker", "logger", "log",
    "requests", "express", "next", "react", "vue", "node", "python",
    "go", "rust", "ruby", "php", "java", "yaml", "json", "xml", "net",
    "io", "fs", "os", "db", "sql", "cli", "sdk", "lib", "pkg", "mod",
    "env", "ui", "css", "html", "js", "ts", "form", "file", "link",
    "list", "map", "set", "time", "date", "math", "text", "code", "error",
    "event", "stream", "buffer", "socket", "proxy", "agent", "model",
    "view", "page", "home", "main", "init", "serde",
})


def _sev_from_cvss(cvss: float) -> Severity:
    if cvss >= 9.0:
        return Severity.CRITICAL
    if cvss >= 7.0:
        return Severity.HIGH
    if cvss >= 4.0:
        return Severity.MEDIUM
    if cvss > 0:
        return Severity.LOW
    return Severity.MEDIUM


def load_registry_catalog(path: str) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Load an offline public-registry catalog JSON fixture.

    Expected format:
    ``{"npm": {"pkg-name": {"version": "99.0.0", "registry": "https://registry.npmjs.org"}}, "pypi": {...}}``
    """
    p = Path(path)
    if p.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError(f"registry catalog exceeds {_MAX_FILE_BYTES} bytes")
    data = json.loads(p.read_text(encoding="utf-8"))
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    if not isinstance(data, dict):
        return out
    for eco, entries in data.items():
        if not isinstance(entries, dict):
            continue
        eco_l = eco.lower().strip()
        out[eco_l] = {
            normalize_package_name(eco_l, k): (v if isinstance(v, dict) else {"version": str(v)})
            for k, v in entries.items()
        }
    return out


def load_advisory_feed(path: str) -> List[Dict[str, Any]]:
    """Load an offline advisory JSON feed (WebRipper or OSV-shaped)."""
    p = Path(path)
    if p.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError(f"advisory feed exceeds {_MAX_FILE_BYTES} bytes")
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        items = data.get("advisories") or data.get("vulnerabilities") or []
    elif isinstance(data, list):
        items = data
    else:
        items = []
    return [x for x in items if isinstance(x, dict)]


# ---------------------------------------------------------------------------
# Ecosystem file parsers
# ---------------------------------------------------------------------------

def _parse_package_json(
    rel_path: str, text: str
) -> Tuple[Dict[str, Any], Dict[str, Tuple[str, str, bool, bool]]]:
    """Return `(meta, {pkg_name: (spec, section, dev, optional)})`."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return {}, {}
    if not isinstance(data, dict):
        return {}, {}
    meta = {
        "name": str(data.get("name") or ""),
        "version": str(data.get("version") or ""),
        "publishConfig": data.get("publishConfig") if isinstance(data.get("publishConfig"), dict) else {},
        # Range-unpinned classification (Wave 13): a published library
        # (entry points, not private) intentionally declares caret
        # ranges for consumers to resolve; an app manifest without a
        # lockfile does not get that pass.
        "private": data.get("private") is True,
        "is_library": data.get("private") is not True and any(
            data.get(key) for key in ("main", "module", "exports",
                                      "types", "typings")),
    }
    declared: Dict[str, Tuple[str, str, bool, bool]] = {}
    sections = (
        ("dependencies", False, False),
        ("devDependencies", True, False),
        ("optionalDependencies", False, True),
        ("peerDependencies", False, True),
    )
    for sec, is_dev, is_opt in sections:
        block = data.get(sec)
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            if isinstance(name, str) and isinstance(spec, str):
                declared.setdefault(name, (spec.strip(), sec, is_dev, is_opt))
    return meta, declared


def _npm_name_from_lock_path(lock_key: str) -> str:
    if not lock_key:
        return ""
    if "node_modules/" in lock_key:
        return lock_key.rsplit("node_modules/", 1)[1].strip()
    return lock_key.strip()


def _parse_package_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Dict[str, str], Set[str]]:
    deps: List[Dependency] = []
    locked_versions: Dict[str, str] = {}
    registries: Set[str] = set()
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        issues.append(SupplyChainIssue(
            kind="lockfile-parse-error",
            title="Malformed package-lock.json",
            description="Could not parse package-lock.json as valid JSON.",
            severity=Severity.LOW,
            confidence="LIKELY",
            cwe="CWE-20",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=rel_path,
        ))
        return deps, locked_versions, registries
    if not isinstance(data, dict):
        return deps, locked_versions, registries

    packages = data.get("packages")
    root_direct: Set[str] = set()
    if isinstance(packages, dict):
        root_entry = packages.get("")
        if isinstance(root_entry, dict):
            for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                b = root_entry.get(sec)
                if isinstance(b, dict):
                    root_direct.update(b.keys())
        for key, entry in packages.items():
            if not key or not isinstance(entry, dict):
                continue
            pkg_name = entry.get("name") or _npm_name_from_lock_path(key)
            if not pkg_name:
                continue
            version = str(entry.get("version") or "")
            resolved = str(entry.get("resolved") or "")
            integrity = str(entry.get("integrity") or "")
            is_link = bool(entry.get("link"))
            is_dev = bool(entry.get("dev"))
            is_opt = bool(entry.get("optional"))
            # Top-level direct if path is node_modules/<pkg> and declared in root
            is_direct = (key == f"node_modules/{pkg_name}") and (pkg_name in root_direct)
            hashes: List[Tuple[str, str]] = []
            if not is_link:
                status, alg, digest_hex = _validate_sri(integrity)
                if status == "missing":
                    # Only flag missing integrity if it's not a VCS ref (VCS gets unpinned check)
                    if not resolved.lower().startswith(("git+", "git://", "github:", "file:")):
                        issues.append(SupplyChainIssue(
                            kind="lockfile-missing-integrity",
                            title=f"Missing integrity hash for {pkg_name}@{version}",
                            description="Lockfile entry lacks an SRI integrity digest, preventing tamper detection.",
                            severity=Severity.HIGH,
                            confidence="LIKELY",
                            cwe="CWE-353",
                            owasp="A08:2021 Software and Data Integrity Failures",
                            file_path=rel_path,
                            package=pkg_name,
                            version=version,
                            ecosystem="npm",
                            evidence=f"{pkg_name}@{version}",
                            remediation="Regenerate the lockfile with npm to include sha512 integrity digests.",
                        ))
                elif status == "weak":
                    issues.append(SupplyChainIssue(
                        kind="lockfile-weak-hash",
                        title=f"Weak {alg} integrity hash for {pkg_name}@{version}",
                        description=f"Lockfile uses deprecated {alg} hash instead of sha512/sha256.",
                        severity=Severity.MEDIUM,
                        confidence="LIKELY",
                        cwe="CWE-328",
                        owasp="A02:2021 Cryptographic Failures",
                        file_path=rel_path,
                        package=pkg_name,
                        version=version,
                        ecosystem="npm",
                        evidence=f"{pkg_name}@{version}: {alg}",
                        remediation="Upgrade lockfile integrity hashes to sha512.",
                    ))
                    if alg and digest_hex:
                        hashes.append((alg, digest_hex))
                elif status == "malformed":
                    issues.append(SupplyChainIssue(
                        kind="lockfile-malformed-integrity",
                        title=f"Malformed integrity hash for {pkg_name}@{version}",
                        description="Lockfile SRI integrity value failed base64/length validation.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-354",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        package=pkg_name,
                        version=version,
                        ecosystem="npm",
                        evidence=f"{pkg_name}@{version}: {integrity[:60]}",
                        remediation="Regenerate the lockfile from a trusted registry.",
                    ))
                elif alg and digest_hex:
                    hashes.append((alg, digest_hex))

            _check_resolved_url(
                issues, url=resolved, file_path=rel_path,
                pkg=pkg_name, version=version, ecosystem="npm",
            )
            reg = _extract_registry_base(resolved) if resolved.startswith(("http://", "https://")) else ""
            if reg:
                registries.add(reg)
            sub_deps = list((entry.get("dependencies") or {}).keys()) if isinstance(entry.get("dependencies"), dict) else []
            deps.append(Dependency(
                name=pkg_name,
                version=version,
                ecosystem="npm",
                source_file=rel_path,
                resolved_url=resolved,
                registry=reg,
                integrity=integrity,
                hashes=hashes,
                direct=is_direct,
                optional=is_opt,
                dev=is_dev,
                link=is_link,
                dependencies=sub_deps,
            ))
            if key == f"node_modules/{pkg_name}" or pkg_name not in locked_versions:
                locked_versions[pkg_name] = version
    else:
        # Lockfile v1 fallback
        legacy = data.get("dependencies")
        if isinstance(legacy, dict):
            for pkg_name, entry in legacy.items():
                if not isinstance(entry, dict):
                    continue
                version = str(entry.get("version") or "")
                resolved = str(entry.get("resolved") or "")
                integrity = str(entry.get("integrity") or "")
                status, alg, digest_hex = _validate_sri(integrity)
                hashes = [(alg, digest_hex)] if alg and digest_hex else []
                if status == "missing" and not resolved.lower().startswith(("git+", "git://", "file:")):
                    issues.append(SupplyChainIssue(
                        kind="lockfile-missing-integrity",
                        title=f"Missing integrity hash for {pkg_name}@{version}",
                        description="Lockfile v1 entry lacks an SRI integrity digest.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-353",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        package=pkg_name,
                        version=version,
                        ecosystem="npm",
                        remediation="Upgrade to lockfileVersion 3 with sha512 integrity hashes.",
                    ))
                elif status == "weak":
                    issues.append(SupplyChainIssue(
                        kind="lockfile-weak-hash",
                        title=f"Weak {alg} integrity hash for {pkg_name}@{version}",
                        description=f"Lockfile uses deprecated {alg} hash instead of sha512.",
                        severity=Severity.MEDIUM,
                        confidence="LIKELY",
                        cwe="CWE-328",
                        owasp="A02:2021 Cryptographic Failures",
                        file_path=rel_path,
                        package=pkg_name,
                        version=version,
                        ecosystem="npm",
                    ))
                _check_resolved_url(
                    issues, url=resolved, file_path=rel_path,
                    pkg=pkg_name, version=version, ecosystem="npm",
                )
                reg = _extract_registry_base(resolved) if resolved.startswith(("http://", "https://")) else ""
                if reg:
                    registries.add(reg)
                deps.append(Dependency(
                    name=pkg_name, version=version, ecosystem="npm",
                    source_file=rel_path, resolved_url=resolved, registry=reg,
                    integrity=integrity, hashes=hashes, direct=True,
                ))
                locked_versions[pkg_name] = version

    return deps, locked_versions, registries


def _parse_yarn_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or line.startswith((" ", "\t")):
            i += 1
            continue
        if not stripped.endswith(":"):
            i += 1
            continue
        header_line = i + 1
        header = stripped[:-1].strip().split(",")[0].strip().strip('"').strip("'")
        # Parse name@spec (preserving @scope)
        if header.startswith("@"):
            idx = header.find("@", 1)
            pkg_name = header[:idx] if idx != -1 else header
        else:
            pkg_name = header.split("@", 1)[0]
        i += 1
        version = ""
        resolved = ""
        integrity = ""
        while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
            sub = lines[i].strip()
            if sub.startswith("version "):
                version = sub[len("version "):].strip().strip('"').strip("'")
            elif sub.startswith("resolved "):
                resolved = sub[len("resolved "):].strip().strip('"').strip("'")
            elif sub.startswith("integrity "):
                integrity = sub[len("integrity "):].strip().strip('"').strip("'")
            i += 1
        if not pkg_name or not version:
            continue
        hashes: List[Tuple[str, str]] = []
        status, alg, digest_hex = _validate_sri(integrity)
        if status == "missing":
            if not resolved.lower().startswith(("git+", "git://", "github:")):
                issues.append(SupplyChainIssue(
                    kind="lockfile-missing-integrity",
                    title=f"Missing integrity hash for {pkg_name}@{version}",
                    description="yarn.lock entry lacks an SRI integrity digest.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-353",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=header_line,
                    package=pkg_name,
                    version=version,
                    ecosystem="npm",
                    evidence=f"{pkg_name}@{version}",
                    remediation="Regenerate yarn.lock with Yarn so sha512 integrity hashes are recorded.",
                ))
        elif status == "weak":
            issues.append(SupplyChainIssue(
                kind="lockfile-weak-hash",
                title=f"Weak {alg} integrity hash for {pkg_name}@{version}",
                description=f"yarn.lock uses deprecated {alg} integrity hash.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-328",
                owasp="A02:2021 Cryptographic Failures",
                file_path=rel_path,
                line_number=header_line,
                package=pkg_name,
                version=version,
                ecosystem="npm",
                evidence=f"{pkg_name}@{version}: {alg}",
            ))
            if alg and digest_hex:
                hashes.append((alg, digest_hex))
        elif status == "malformed":
            issues.append(SupplyChainIssue(
                kind="lockfile-malformed-integrity",
                title=f"Malformed integrity hash for {pkg_name}@{version}",
                description="yarn.lock SRI integrity value is malformed.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-354",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=header_line,
                package=pkg_name,
                version=version,
                ecosystem="npm",
            ))
        elif alg and digest_hex:
            hashes.append((alg, digest_hex))

        _check_resolved_url(
            issues, url=resolved, file_path=rel_path,
            pkg=pkg_name, version=version, ecosystem="npm", line_number=header_line,
        )
        reg = _extract_registry_base(resolved) if resolved.startswith(("http://", "https://")) else ""
        if reg:
            registries.add(reg)
        deps.append(Dependency(
            name=pkg_name, version=version, ecosystem="npm",
            source_file=rel_path, resolved_url=resolved, registry=reg,
            integrity=integrity, hashes=hashes, line_number=header_line,
        ))
    return deps, registries


def _parse_pnpm_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    lines = text.splitlines()
    in_packages = False
    current_pkg = ""
    current_ver = ""
    current_line = 0
    current_integrity = ""
    current_tarball = ""
    current_dev = False

    def _flush() -> None:
        if not current_pkg or not current_ver:
            return
        hashes: List[Tuple[str, str]] = []
        status, alg, digest_hex = _validate_sri(current_integrity)
        if status == "missing":
            issues.append(SupplyChainIssue(
                kind="lockfile-missing-integrity",
                title=f"Missing integrity hash for {current_pkg}@{current_ver}",
                description="pnpm-lock.yaml package entry lacks resolution.integrity.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-353",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=current_line,
                package=current_pkg,
                version=current_ver,
                ecosystem="npm",
                evidence=f"{current_pkg}@{current_ver}",
            ))
        elif status == "weak":
            issues.append(SupplyChainIssue(
                kind="lockfile-weak-hash",
                title=f"Weak {alg} integrity hash for {current_pkg}@{current_ver}",
                description=f"pnpm-lock.yaml uses deprecated {alg} integrity hash.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-328",
                owasp="A02:2021 Cryptographic Failures",
                file_path=rel_path,
                line_number=current_line,
                package=current_pkg,
                version=current_ver,
                ecosystem="npm",
            ))
            if alg and digest_hex:
                hashes.append((alg, digest_hex))
        elif status == "malformed":
            issues.append(SupplyChainIssue(
                kind="lockfile-malformed-integrity",
                title=f"Malformed integrity hash for {current_pkg}@{current_ver}",
                description="pnpm-lock.yaml integrity value is malformed.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-354",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=current_line,
                package=current_pkg,
                version=current_ver,
                ecosystem="npm",
            ))
        elif alg and digest_hex:
            hashes.append((alg, digest_hex))
        _check_resolved_url(
            issues, url=current_tarball, file_path=rel_path,
            pkg=current_pkg, version=current_ver, ecosystem="npm", line_number=current_line,
        )
        reg = _extract_registry_base(current_tarball) if current_tarball.startswith(("http://", "https://")) else ""
        if reg:
            registries.add(reg)
        deps.append(Dependency(
            name=current_pkg, version=current_ver, ecosystem="npm",
            source_file=rel_path, resolved_url=current_tarball, registry=reg,
            integrity=current_integrity, hashes=hashes, dev=current_dev,
            line_number=current_line,
        ))

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if in_packages:
                _flush()
                current_pkg = current_ver = current_integrity = current_tarball = ""
            in_packages = stripped.startswith("packages:")
            continue
        if not in_packages:
            continue
        if indent == 2 and stripped.endswith(":"):
            _flush()
            current_integrity = current_tarball = ""
            current_dev = False
            current_line = idx
            key = stripped[:-1].strip().strip("'").strip('"').lstrip("/")
            # Strip peer suffix like (react@18.2.0)
            key = re.sub(r"\([^)]*\)$", "", key)
            if key.startswith("@"):
                at = key.find("@", 1)
                current_pkg, current_ver = (key[:at], key[at + 1:]) if at != -1 else (key, "")
            else:
                at = key.find("@")
                current_pkg, current_ver = (key[:at], key[at + 1:]) if at != -1 else (key, "")
            continue
        m_int = re.search(r"integrity:\s*['\"]?([^,'\"}\s]+)", stripped)
        if m_int:
            current_integrity = m_int.group(1).strip()
        m_tar = re.search(r"tarball:\s*['\"]?([^,'\"}\s]+)", stripped)
        if m_tar:
            current_tarball = m_tar.group(1).strip()
        if stripped.startswith("dev:"):
            current_dev = stripped.split(":", 1)[1].strip().lower() == "true"

    if in_packages:
        _flush()
    return deps, registries


def _parse_npmrc(rel_path: str, text: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "file_path": rel_path,
        "default_registry": None,  # (url, line_no)
        "scoped_registries": {},   # {scope: (url, line_no)}
        "auth_tokens": [],         # (key, line_no)
        "always_auth": False,
    }
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        k = key.strip()
        v = val.strip().strip('"').strip("'")
        kl = k.lower()
        if kl == "registry":
            info["default_registry"] = (v, idx)
        elif kl.startswith("@") and kl.endswith(":registry"):
            scope = kl.split(":", 1)[0]
            info["scoped_registries"][scope] = (v, idx)
        elif kl == "always-auth":
            info["always_auth"] = v.lower() == "true"
        elif any(tok in kl for tok in (":_authtoken", ":_auth", ":_password", "_authtoken")):
            info["auth_tokens"].append((k, idx))
    return info


def _parse_requirements_txt(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    # Join backslash continuations while preserving line numbers
    raw_lines = text.splitlines()
    logical: List[Tuple[int, str]] = []
    buf = ""
    start_ln = 1
    for idx, line in enumerate(raw_lines, start=1):
        if not buf:
            start_ln = idx
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical.append((start_ln, buf.strip()))
            buf = ""
    if buf:
        logical.append((start_ln, buf.strip()))

    hashed_count = 0
    unhashed_count = 0

    for ln, line in logical:
        if not line or line.startswith("#"):
            continue
        if line.startswith(("--index-url", "-i ")):
            parts = line.split(None, 1)
            if len(parts) == 2:
                url = parts[1].strip()
                reg = _extract_registry_base(url)
                if reg:
                    registries.add(reg)
                if _is_http_insecure(url):
                    issues.append(SupplyChainIssue(
                        kind="pip-insecure-index",
                        title="Insecure HTTP pip index-url",
                        description="pip index-url uses plaintext HTTP.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-319",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        line_number=ln,
                        ecosystem="pypi",
                        evidence=_redact_url(url),
                    ))
            continue
        if line.startswith("--extra-index-url"):
            url = line.split(None, 1)[1].strip() if len(line.split(None, 1)) == 2 else ""
            reg = _extract_registry_base(url)
            if reg:
                registries.add(reg)
            issues.append(SupplyChainIssue(
                kind="pip-extra-index-url",
                title="pip --extra-index-url dependency confusion risk",
                description=(
                    "Combining --extra-index-url with the default PyPI index allows pip "
                    "to select the highest version from either index, enabling dependency confusion."
                ),
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-427",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=ln,
                ecosystem="pypi",
                evidence=_redact_url(url),
                remediation="Avoid --extra-index-url; use a private index proxy/repository with namespace isolation.",
            ))
            if _is_http_insecure(url):
                issues.append(SupplyChainIssue(
                    kind="pip-insecure-index",
                    title="Insecure HTTP pip extra-index-url",
                    description="pip extra-index-url uses plaintext HTTP.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-319",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=ln,
                    ecosystem="pypi",
                    evidence=_redact_url(url),
                ))
            continue
        if line.startswith("--trusted-host"):
            host = line.split(None, 1)[1].strip() if len(line.split(None, 1)) == 2 else ""
            issues.append(SupplyChainIssue(
                kind="pip-trusted-host",
                title="pip --trusted-host disables TLS verification",
                description=f"--trusted-host {host} allows unverified HTTP/invalid-TLS downloads.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-295",
                owasp="A02:2021 Cryptographic Failures",
                file_path=rel_path,
                line_number=ln,
                ecosystem="pypi",
                evidence=host,
                remediation="Remove --trusted-host and serve the package index with valid TLS.",
            ))
            continue
        if line.startswith(("-r ", "--requirement", "-c ", "--constraint", "--no-binary", "--only-binary", "--find-links", "-f ")):
            continue

        # Strip inline comment
        clean_line = re.sub(r"\s+#.*$", "", line).strip()
        hash_matches = re.findall(r"--hash=([^\s]+)", clean_line)
        spec_part = re.sub(r"--hash=[^\s]+", "", clean_line).strip()
        # Strip environment markers
        spec_part = spec_part.split(";", 1)[0].strip()
        if not spec_part:
            continue

        # VCS dependency
        if re.match(r"^(?:git|hg|svn|bzr)\+", spec_part, re.I):
            egg_m = re.search(r"#egg=([A-Za-z0-9._-]+)", spec_part)
            pkg = normalize_package_name("pypi", egg_m.group(1)) if egg_m else spec_part.rsplit("/", 1)[-1]
            if _is_unpinned_git_url(spec_part):
                issues.append(SupplyChainIssue(
                    kind="lockfile-unpinned-vcs",
                    title=f"Unpinned VCS dependency reference for {pkg}",
                    description=f"VCS requirement {pkg} does not pin an immutable commit SHA.",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-494",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=ln,
                    package=pkg,
                    ecosystem="pypi",
                    evidence=_redact_url(spec_part),
                ))
            deps.append(Dependency(
                name=pkg, version="", ecosystem="pypi", source_file=rel_path,
                resolved_url=spec_part, direct=True, pinned=False, line_number=ln,
            ))
            continue

        m_pin = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._\-+]+)$", spec_part)
        m_range = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([<>~!=].*)$", spec_part)
        m_bare = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?$", spec_part)

        if m_pin:
            pkg = normalize_package_name("pypi", m_pin.group(1))
            ver = m_pin.group(2).strip()
            pinned = True
        elif m_range:
            pkg = normalize_package_name("pypi", m_range.group(1))
            ver = ""
            pinned = False
            issues.append(SupplyChainIssue(
                kind="requirements-unpinned",
                title=f"Unpinned version range for {pkg}",
                description=f"Requirement '{spec_part}' is not pinned to an exact version.",
                severity=Severity.LOW,
                confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=ln,
                package=pkg,
                ecosystem="pypi",
                evidence=spec_part,
                remediation="Pin dependencies to exact versions (==) with --hash=sha256:...",
            ))
        elif m_bare:
            pkg = normalize_package_name("pypi", m_bare.group(1))
            ver = ""
            pinned = False
            issues.append(SupplyChainIssue(
                kind="requirements-unpinned",
                title=f"Unpinned requirement for {pkg}",
                description=f"Requirement '{spec_part}' specifies no version pin.",
                severity=Severity.LOW,
                confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=ln,
                package=pkg,
                ecosystem="pypi",
                evidence=spec_part,
                remediation="Pin dependencies to exact versions (==) with --hash=sha256:...",
            ))
        else:
            continue

        hashes: List[Tuple[str, str]] = []
        if hash_matches:
            hashed_count += 1
            for hm in hash_matches:
                status, alg, digest_hex = _validate_prefixed_hash(hm)
                if status == "weak":
                    issues.append(SupplyChainIssue(
                        kind="lockfile-weak-hash",
                        title=f"Weak {alg} hash for {pkg}",
                        description=f"requirements.txt uses weak {alg} hash instead of sha256.",
                        severity=Severity.MEDIUM,
                        confidence="LIKELY",
                        cwe="CWE-328",
                        owasp="A02:2021 Cryptographic Failures",
                        file_path=rel_path,
                        line_number=ln,
                        package=pkg,
                        version=ver,
                        ecosystem="pypi",
                        evidence=f"{pkg}: {alg}",
                    ))
                elif status == "malformed":
                    issues.append(SupplyChainIssue(
                        kind="lockfile-malformed-integrity",
                        title=f"Malformed hash for {pkg}",
                        description=f"requirements.txt hash '{hm[:40]}' failed format/length validation.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-354",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        line_number=ln,
                        package=pkg,
                        version=ver,
                        ecosystem="pypi",
                    ))
                if alg and digest_hex:
                    hashes.append((alg, digest_hex))
        else:
            unhashed_count += 1
            if pinned:
                issues.append(SupplyChainIssue(
                    kind="lockfile-missing-integrity",
                    title=f"Missing hash for {pkg}=={ver}",
                    description="Pinned requirement lacks a --hash=sha256:... integrity digest.",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-353",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=ln,
                    package=pkg,
                    version=ver,
                    ecosystem="pypi",
                    evidence=f"{pkg}=={ver}",
                ))

        deps.append(Dependency(
            name=pkg, version=ver, ecosystem="pypi", source_file=rel_path,
            hashes=hashes, direct=True, pinned=pinned, line_number=ln,
        ))

    if hashed_count > 0 and unhashed_count > 0:
        issues.append(SupplyChainIssue(
            kind="requirements-mixed-hashes",
            title="Mixed hashed and unhashed entries in requirements.txt",
            description=(
                f"{hashed_count} requirement(s) specify --hash while {unhashed_count} do not, "
                "which breaks pip --require-hashes verification."
            ),
            severity=Severity.MEDIUM,
            confidence="LIKELY",
            cwe="CWE-353",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=rel_path,
            ecosystem="pypi",
            remediation="Add --hash=sha256:... to every entry or generate with pip-compile --generate-hashes.",
        ))

    return deps, registries


# ---------------------------------------------------------------------------
# Python manifest surfaces beyond requirements.txt (dogfood FN):
# dev-requirements.txt, pyproject.toml ([project] / optional /
# dependency-groups / poetry / build-system) and setup.py
# (install_requires et al., AST-parsed, never executed).
# ---------------------------------------------------------------------------

def _pypi_dep_from_spec(spec: str, rel_path: str, ln: int,
                        issues: List[SupplyChainIssue], *,
                        dev: bool = False,
                        group: str = "") -> Optional[Dependency]:
    text = str(spec or "").strip().split(";", 1)[0].strip()
    if not text:
        return None
    if re.match(r"^(?:git|hg|svn|bzr)\+", text, re.I):
        egg_m = re.search(r"#egg=([A-Za-z0-9._-]+)", text)
        pkg = normalize_package_name(
            "pypi", egg_m.group(1)) if egg_m else text.rsplit(
                "/", 1)[-1]
        if _is_unpinned_git_url(text):
            issues.append(SupplyChainIssue(
                kind="lockfile-unpinned-vcs",
                title=f"Unpinned VCS dependency reference for {pkg}",
                description=f"VCS requirement {pkg} does not pin an "
                            "immutable commit SHA.",
                severity=Severity.MEDIUM, confidence="LIKELY",
                cwe="CWE-494",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path, line_number=ln, package=pkg,
                ecosystem="pypi", evidence=_redact_url(text)))
        return Dependency(name=pkg, version="", ecosystem="pypi",
                          source_file=rel_path, resolved_url=text,
                          direct=True, dev=dev, pinned=False,
                          line_number=ln)
    m = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*"
        r"(?:@\s*(\S+)|([<>=!~].*)?)$", text)
    if not m:
        return None
    pkg = normalize_package_name("pypi", m.group(1))
    url = m.group(2) or ""
    constraint = (m.group(3) or "").strip()
    if url:
        pinned = bool(_SHA_HEX_RE.search(url)) or bool(
            re.search(r"==[A-Za-z0-9._\-+]+$", url))
        if not pinned:
            issues.append(SupplyChainIssue(
                kind="requirements-unpinned",
                title=f"Unpinned direct-URL dependency for {pkg}",
                description=f"Requirement '{text}' is a direct URL "
                            "without an immutable pin.",
                severity=Severity.LOW, confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path, line_number=ln, package=pkg,
                ecosystem="pypi", evidence=_redact_url(text),
                remediation="Pin to an exact version (==) or an "
                            "immutable commit SHA."))
        return Dependency(name=pkg, version="", ecosystem="pypi",
                          source_file=rel_path, resolved_url=url,
                          direct=True, dev=dev, pinned=pinned,
                          line_number=ln)
    pin = re.fullmatch(r"==\s*([A-Za-z0-9._\-+]+)", constraint)
    if pin:
        return Dependency(name=pkg, version=pin.group(1),
                          ecosystem="pypi", source_file=rel_path,
                          direct=True, dev=dev, pinned=True,
                          line_number=ln,
                          extra={"manifest_group": group} if group
                          else {})
    issues.append(SupplyChainIssue(
        kind="requirements-unpinned",
        title=f"Unpinned version range for {pkg}",
        description=f"Requirement '{text}' in "
                    f"{os.path.basename(rel_path)} is not pinned to "
                    "an exact version.",
        severity=Severity.LOW, confidence="LIKELY", cwe="CWE-1104",
        owasp="A08:2021 Software and Data Integrity Failures",
        file_path=rel_path, line_number=ln, package=pkg,
        ecosystem="pypi", evidence=text,
        remediation="Pin dependencies to exact versions (==) with "
                    "--hash=sha256:... in a lockfile."))
    return Dependency(name=pkg, version="", ecosystem="pypi",
                      source_file=rel_path, direct=True, dev=dev,
                      pinned=False, line_number=ln,
                      extra={"manifest_group": group} if group else {})


def _spec_line(text: str, spec: str, name: str = "") -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if spec and spec in line:
            return idx
    for idx, line in enumerate(text.splitlines(), start=1):
        if name and name.lower() in line.lower():
            return idx
    return 0


def _parse_pyproject_toml(rel_path: str, text: str,
                          issues: List[SupplyChainIssue]
                          ) -> List[Dependency]:
    deps: List[Dependency] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps

    def add_specs(specs: Any, *, dev: bool, group: str) -> None:
        if not isinstance(specs, (list, tuple)):
            return
        for spec in specs:
            if not isinstance(spec, str):
                continue        # {include-group = ...} etc.
            dep = _pypi_dep_from_spec(
                spec, rel_path, _spec_line(text, spec), issues,
                dev=dev, group=group)
            if dep is not None:
                deps.append(dep)

    build = data.get("build-system") or {}
    if isinstance(build, dict):
        add_specs(build.get("requires"), dev=True, group="build")
    project = data.get("project") or {}
    if isinstance(project, dict):
        add_specs(project.get("dependencies"), dev=False, group="")
        optional = project.get("optional-dependencies") or {}
        if isinstance(optional, dict):
            for group_name, specs in sorted(optional.items()):
                add_specs(specs, dev=group_name.lower() in (
                    "dev", "test", "tests", "lint", "docs"),
                    group=str(group_name))
    groups = data.get("dependency-groups") or {}
    if isinstance(groups, dict):
        for group_name, specs in sorted(groups.items()):
            add_specs(specs, dev=True, group=str(group_name))

    def add_poetry(table: Any, *, dev: bool, group: str) -> None:
        if not isinstance(table, dict):
            return
        for name, constraint in sorted(table.items()):
            if str(name).lower() == "python":
                continue
            version = ""
            if isinstance(constraint, str):
                version = constraint.strip()
            elif isinstance(constraint, dict):
                version = str(constraint.get("version") or "").strip()
                if constraint.get("git"):
                    spec = f"{name} @ git+{constraint['git']}"
                    dep = _pypi_dep_from_spec(
                        spec, rel_path, _spec_line(text, "", name),
                        issues, dev=dev, group=group)
                    if dep is not None:
                        deps.append(dep)
                    continue
            if not version:
                continue
            if re.fullmatch(r"\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.]+)?",
                            version):
                spec = f"{name}=={version}"
            else:
                spec = f"{name}{version if version[0] in '<>=!~^' else ' ' + version}"
                spec = spec.replace("^", ">=").replace("~", "~=")
            dep = _pypi_dep_from_spec(
                spec, rel_path, _spec_line(text, "", name), issues,
                dev=dev, group=group)
            if dep is not None:
                deps.append(dep)

    poetry = ((data.get("tool") or {}).get("poetry") or {})
    if isinstance(poetry, dict):
        add_poetry(poetry.get("dependencies"), dev=False, group="")
        add_poetry(poetry.get("dev-dependencies"), dev=True,
                   group="dev")
        for group_name, table in sorted(
                (poetry.get("group") or {}).items()):
            if isinstance(table, dict):
                add_poetry(table.get("dependencies"), dev=True,
                           group=str(group_name))
    return deps


def _parse_setup_py(rel_path: str, text: str,
                    issues: List[SupplyChainIssue]
                    ) -> List[Dependency]:
    """setup.py install_requires/extras via AST; never executed."""
    import ast as _ast

    deps: List[Dependency] = []
    try:
        tree = _ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return deps
    named_lists: Dict[str, List[Tuple[str, int]]] = {}

    def literal_specs(node: Any) -> List[Tuple[str, int]]:
        out: List[Tuple[str, int]] = []
        if isinstance(node, (_ast.List, _ast.Tuple)):
            for elt in node.elts:
                if isinstance(elt, _ast.Constant) and isinstance(
                        elt.value, str):
                    out.append((elt.value,
                                int(getattr(elt, "lineno", 0) or 0)))
                elif isinstance(elt, _ast.Name) and \
                        elt.id in named_lists:
                    out.extend(named_lists[elt.id])
        elif isinstance(node, _ast.Name) and node.id in named_lists:
            out.extend(named_lists[node.id])
        elif isinstance(node, _ast.BinOp) and isinstance(
                node.op, _ast.Add):
            out.extend(literal_specs(node.left))
            out.extend(literal_specs(node.right))
        return out

    for node in tree.body:
        if isinstance(node, _ast.Assign):
            specs = literal_specs(node.value)
            if specs:
                for target in node.targets:
                    if isinstance(target, _ast.Name):
                        named_lists[target.id] = specs
    dep_kwargs = {"install_requires": False, "setup_requires": True,
                  "tests_require": True}
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Call):
            continue
        func = node.func
        fname = func.attr if isinstance(func, _ast.Attribute) else \
            func.id if isinstance(func, _ast.Name) else ""
        if fname != "setup":
            continue
        for kw in node.keywords:
            if kw.arg in dep_kwargs:
                for spec, ln in literal_specs(kw.value):
                    dep = _pypi_dep_from_spec(
                        spec, rel_path, ln, issues,
                        dev=dep_kwargs[kw.arg], group=kw.arg or "")
                    if dep is not None:
                        deps.append(dep)
            elif kw.arg == "extras_require" and isinstance(
                    kw.value, _ast.Dict):
                for key_node, val_node in zip(kw.value.keys,
                                              kw.value.values):
                    group = key_node.value if isinstance(
                        key_node, _ast.Constant) else "extras"
                    for spec, ln in literal_specs(val_node):
                        dep = _pypi_dep_from_spec(
                            spec, rel_path, ln, issues,
                            dev=str(group).lower() in (
                                "dev", "test", "tests"),
                            group=str(group))
                        if dep is not None:
                            deps.append(dep)
    return deps


def _parse_pip_conf(rel_path: str, text: str, issues: List[SupplyChainIssue]) -> Set[str]:
    registries: Set[str] = set()
    for ln, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "[")) or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "extra-index-url":
            for url in val.split():
                reg = _extract_registry_base(url)
                if reg:
                    registries.add(reg)
                issues.append(SupplyChainIssue(
                    kind="pip-extra-index-url",
                    title="pip.conf extra-index-url dependency confusion risk",
                    description="Configuring extra-index-url alongside the default index risks dependency confusion.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-427",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=ln,
                    ecosystem="pypi",
                    evidence=_redact_url(url),
                ))
                if _is_http_insecure(url):
                    issues.append(SupplyChainIssue(
                        kind="pip-insecure-index",
                        title="Insecure HTTP index in pip.conf",
                        description="extra-index-url uses plaintext HTTP.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-319",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        line_number=ln,
                        ecosystem="pypi",
                        evidence=_redact_url(url),
                    ))
        elif kl == "index-url":
            reg = _extract_registry_base(val)
            if reg:
                registries.add(reg)
            if _is_http_insecure(val):
                issues.append(SupplyChainIssue(
                    kind="pip-insecure-index",
                    title="Insecure HTTP index-url in pip.conf",
                    description="index-url uses plaintext HTTP.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-319",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    line_number=ln,
                    ecosystem="pypi",
                    evidence=_redact_url(val),
                ))
        elif kl == "trusted-host":
            issues.append(SupplyChainIssue(
                kind="pip-trusted-host",
                title="pip.conf trusted-host disables TLS verification",
                description=f"trusted-host '{val}' bypasses TLS certificate checks.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-295",
                owasp="A02:2021 Cryptographic Failures",
                file_path=rel_path,
                line_number=ln,
                ecosystem="pypi",
                evidence=val,
            ))
    return registries


def _parse_pipfile_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return deps, registries
    if not isinstance(data, dict):
        return deps, registries
    meta = data.get("_meta") if isinstance(data.get("_meta"), dict) else {}
    sources = meta.get("sources") if isinstance(meta.get("sources"), list) else []
    if len(sources) > 1:
        issues.append(SupplyChainIssue(
            kind="pipfile-multi-source",
            title="Multiple package sources in Pipfile.lock",
            description=(
                f"Pipfile.lock configures {len(sources)} package indexes; ensure packages "
                "cannot resolve unexpectedly from a public index."
            ),
            severity=Severity.HIGH,
            confidence="LIKELY",
            cwe="CWE-427",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=rel_path,
            ecosystem="pypi",
            evidence=", ".join(_redact_url(str(s.get("url", ""))) for s in sources if isinstance(s, dict)),
        ))
    for src in sources:
        if not isinstance(src, dict):
            continue
        url = str(src.get("url") or "")
        reg = _extract_registry_base(url)
        if reg:
            registries.add(reg)
        if src.get("verify_ssl") is False:
            issues.append(SupplyChainIssue(
                kind="pipfile-ssl-verify-disabled",
                title="SSL verification disabled in Pipfile.lock source",
                description=f"Source '{src.get('name', '')}' has verify_ssl set to false.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-295",
                owasp="A02:2021 Cryptographic Failures",
                file_path=rel_path,
                ecosystem="pypi",
                evidence=_redact_url(url),
            ))
        if _is_http_insecure(url):
            issues.append(SupplyChainIssue(
                kind="pip-insecure-index",
                title="Insecure HTTP source in Pipfile.lock",
                description="Pipfile.lock source uses plaintext HTTP.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-319",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                ecosystem="pypi",
                evidence=_redact_url(url),
            ))

    for section, is_dev in (("default", False), ("develop", True)):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name, entry in block.items():
            if not isinstance(entry, dict):
                continue
            pkg = normalize_package_name("pypi", name)
            ver = str(entry.get("version") or "").lstrip("=").strip()
            raw_hashes = entry.get("hashes") if isinstance(entry.get("hashes"), list) else []
            hashes: List[Tuple[str, str]] = []
            if not raw_hashes:
                issues.append(SupplyChainIssue(
                    kind="lockfile-missing-integrity",
                    title=f"Missing hashes for {pkg}=={ver}",
                    description="Pipfile.lock entry has an empty hashes list.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-353",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=pkg,
                    version=ver,
                    ecosystem="pypi",
                ))
            else:
                has_strong = False
                weak_alg = ""
                for h in raw_hashes:
                    status, alg, digest_hex = _validate_prefixed_hash(str(h))
                    if status == "ok" and alg and digest_hex:
                        has_strong = True
                        hashes.append((alg, digest_hex))
                    elif status == "weak" and alg:
                        weak_alg = alg
                        if digest_hex:
                            hashes.append((alg, digest_hex))
                if not has_strong and weak_alg:
                    issues.append(SupplyChainIssue(
                        kind="lockfile-weak-hash",
                        title=f"Weak {weak_alg} hash for {pkg}=={ver}",
                        description=f"Pipfile.lock entry only contains weak {weak_alg} hash(es).",
                        severity=Severity.MEDIUM,
                        confidence="LIKELY",
                        cwe="CWE-328",
                        owasp="A02:2021 Cryptographic Failures",
                        file_path=rel_path,
                        package=pkg,
                        version=ver,
                        ecosystem="pypi",
                    ))
                elif not has_strong:
                    issues.append(SupplyChainIssue(
                        kind="lockfile-malformed-integrity",
                        title=f"Malformed hash for {pkg}=={ver}",
                        description="Pipfile.lock entry hashes failed format/length validation.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-354",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        package=pkg,
                        version=ver,
                        ecosystem="pypi",
                    ))
            deps.append(Dependency(
                name=pkg, version=ver, ecosystem="pypi", source_file=rel_path,
                hashes=hashes, dev=is_dev,
            ))
    return deps, registries


def _parse_poetry_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps, registries

    # Check source tables (either [source] or [[package]] source)
    raw_sources = data.get("source")
    source_list = raw_sources if isinstance(raw_sources, list) else ([raw_sources] if isinstance(raw_sources, dict) else [])
    for src in source_list:
        if not isinstance(src, dict):
            continue
        url = str(src.get("url") or "")
        stype = str(src.get("type") or "").lower()
        reg = _extract_registry_base(url)
        if reg:
            registries.add(reg)
        if stype == "supplemental" or (reg and _extract_host(url) not in _PUBLIC_PYPI_HOSTS):
            issues.append(SupplyChainIssue(
                kind="poetry-supplemental-source",
                title="Supplemental/private package source in poetry.lock",
                description="poetry.lock references a supplemental or non-PyPI source; verify package priority to prevent dependency confusion.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-427",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                ecosystem="pypi",
                evidence=_redact_url(url),
            ))

    packages = data.get("package") if isinstance(data.get("package"), list) else []
    legacy_files = (data.get("metadata") or {}).get("files") if isinstance(data.get("metadata"), dict) else {}
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        pkg = normalize_package_name("pypi", str(entry.get("name") or ""))
        ver = str(entry.get("version") or "")
        if not pkg:
            continue
        pkg_source = entry.get("source") if isinstance(entry.get("source"), dict) else {}
        if pkg_source:
            s_url = str(pkg_source.get("url") or "")
            if s_url:
                reg = _extract_registry_base(s_url)
                if reg:
                    registries.add(reg)
                if str(pkg_source.get("type") or "").lower() == "legacy" and _extract_host(s_url) not in _PUBLIC_PYPI_HOSTS:
                    issues.append(SupplyChainIssue(
                        kind="poetry-supplemental-source",
                        title=f"Non-PyPI source for {pkg} in poetry.lock",
                        description=f"Package {pkg} resolves from a custom source.",
                        severity=Severity.MEDIUM,
                        confidence="LIKELY",
                        cwe="CWE-427",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        package=pkg,
                        version=ver,
                        ecosystem="pypi",
                        evidence=_redact_url(s_url),
                    ))
        files = entry.get("files") if isinstance(entry.get("files"), list) else None
        if files is None and isinstance(legacy_files, dict):
            files = legacy_files.get(pkg) or legacy_files.get(str(entry.get("name") or "")) or []
        files = files or []
        hashes: List[Tuple[str, str]] = []
        if not files:
            issues.append(SupplyChainIssue(
                kind="lockfile-missing-integrity",
                title=f"Missing file hashes for {pkg}=={ver}",
                description="poetry.lock package entry has no artifact hashes.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-353",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                package=pkg,
                version=ver,
                ecosystem="pypi",
            ))
        else:
            has_strong = False
            weak_alg = ""
            for f in files:
                if not isinstance(f, dict):
                    continue
                status, alg, digest_hex = _validate_prefixed_hash(str(f.get("hash") or ""))
                if status == "ok" and alg and digest_hex:
                    has_strong = True
                    hashes.append((alg, digest_hex))
                elif status == "weak" and alg:
                    weak_alg = alg
                    if digest_hex:
                        hashes.append((alg, digest_hex))
            if not has_strong and weak_alg:
                issues.append(SupplyChainIssue(
                    kind="lockfile-weak-hash",
                    title=f"Weak {weak_alg} hash for {pkg}=={ver}",
                    description=f"poetry.lock package only contains weak {weak_alg} hash(es).",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-328",
                    owasp="A02:2021 Cryptographic Failures",
                    file_path=rel_path,
                    package=pkg,
                    version=ver,
                    ecosystem="pypi",
                ))
        deps.append(Dependency(
            name=pkg, version=ver, ecosystem="pypi", source_file=rel_path,
            hashes=hashes, optional=bool(entry.get("optional")),
        ))
    return deps, registries


def _parse_composer_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return deps, registries
    if not isinstance(data, dict):
        return deps, registries
    for section, is_dev in (("packages", False), ("packages-dev", True)):
        pkgs = data.get(section)
        if not isinstance(pkgs, list):
            continue
        for entry in pkgs:
            if not isinstance(entry, dict):
                continue
            pkg = normalize_package_name("composer", str(entry.get("name") or ""))
            ver = str(entry.get("version") or "").lstrip("vV")
            dist = entry.get("dist") if isinstance(entry.get("dist"), dict) else {}
            source = entry.get("source") if isinstance(entry.get("source"), dict) else {}
            dist_url = str(dist.get("url") or "")
            shasum = str(dist.get("shasum") or "").strip()
            hashes: List[Tuple[str, str]] = []
            if not shasum:
                issues.append(SupplyChainIssue(
                    kind="lockfile-missing-integrity",
                    title=f"Missing dist.shasum for {pkg}@{ver}",
                    description="composer.lock entry has no dist.shasum integrity checksum.",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-353",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=pkg,
                    version=ver,
                    ecosystem="composer",
                ))
            elif not re.fullmatch(r"[0-9a-fA-F]{40}", shasum):
                issues.append(SupplyChainIssue(
                    kind="lockfile-malformed-integrity",
                    title=f"Malformed dist.shasum for {pkg}@{ver}",
                    description="composer.lock dist.shasum is not a valid 40-char SHA-1 hex string.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-354",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=pkg,
                    version=ver,
                    ecosystem="composer",
                ))
            else:
                hashes.append(("sha1", shasum.lower()))
            _check_resolved_url(
                issues, url=dist_url, file_path=rel_path,
                pkg=pkg, version=ver, ecosystem="composer",
            )
            src_ref = str(source.get("reference") or "").strip()
            if src_ref and _FLOATING_GIT_REF_RE.match(src_ref):
                issues.append(SupplyChainIssue(
                    kind="lockfile-unpinned-vcs",
                    title=f"Unpinned VCS reference for {pkg}",
                    description=f"composer.lock source.reference '{src_ref}' is a mutable branch name.",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-494",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=pkg,
                    version=ver,
                    ecosystem="composer",
                    evidence=src_ref,
                ))
            reg = _extract_registry_base(dist_url) if dist_url.startswith(("http://", "https://")) else ""
            if reg:
                registries.add(reg)
            deps.append(Dependency(
                name=pkg, version=ver, ecosystem="composer", source_file=rel_path,
                resolved_url=dist_url, registry=reg, hashes=hashes, dev=is_dev,
            ))
    return deps, registries


def _parse_gemfile_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> Tuple[List[Dependency], Set[str]]:
    deps: List[Dependency] = []
    registries: Set[str] = set()
    lines = text.splitlines()
    section = ""
    has_checksums = False
    for ln, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped in ("GEM", "GIT", "PATH", "PLATFORMS", "DEPENDENCIES", "BUNDLED WITH", "CHECKSUMS"):
            section = stripped
            if stripped == "CHECKSUMS":
                has_checksums = True
            continue
        if section == "GEM":
            if stripped.startswith("remote:"):
                remote = stripped.split(":", 1)[1].strip()
                reg = _extract_registry_base(remote)
                if reg:
                    registries.add(reg)
                if _is_http_insecure(remote):
                    issues.append(SupplyChainIssue(
                        kind="lockfile-insecure-url",
                        title="Insecure HTTP remote in Gemfile.lock",
                        description=f"Gemfile.lock remote '{_redact_url(remote)}' uses plaintext HTTP.",
                        severity=Severity.HIGH,
                        confidence="LIKELY",
                        cwe="CWE-319",
                        owasp="A08:2021 Software and Data Integrity Failures",
                        file_path=rel_path,
                        line_number=ln,
                        ecosystem="gem",
                        evidence=_redact_url(remote),
                    ))
            elif line.startswith("    ") and not line.startswith("      "):
                m = re.match(r"^([A-Za-z0-9._-]+)\s+\(([^)]+)\)", stripped)
                if m:
                    deps.append(Dependency(
                        name=m.group(1), version=m.group(2), ecosystem="gem",
                        source_file=rel_path, line_number=ln,
                    ))
    if deps and not has_checksums:
        issues.append(SupplyChainIssue(
            kind="gemfile-missing-checksums",
            title="Gemfile.lock lacks CHECKSUMS section",
            description="No CHECKSUMS section is present in Gemfile.lock (Bundler 2.6+ checksum locking).",
            severity=Severity.LOW,
            confidence="LIKELY",
            cwe="CWE-353",
            owasp="A08:2021 Software and Data Integrity Failures",
            file_path=rel_path,
            ecosystem="gem",
            remediation="Run `bundle lock --add-checksums` to lock gem SHA-256 digests.",
        ))
    return deps, registries


def _parse_go_mod_requires(text: str) -> Set[Tuple[str, str]]:
    """(module, version) pairs in go.mod require directives."""
    required: Set[Tuple[str, str]] = set()
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//")[0].strip()
        if line == "require (":
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        parts = line.split()
        if len(parts) >= 2:
            required.add((parts[0], parts[1]))
    return required


def _parse_go_sum(
    rel_path: str, text: str, issues: List[SupplyChainIssue],
    required: Optional[Set[Tuple[str, str]]] = None,
) -> List[Dependency]:
    deps: List[Dependency] = []
    seen_zip: Dict[Tuple[str, str], int] = {}
    seen_mod: Set[Tuple[str, str]] = set()
    for ln, line in enumerate(text.splitlines(), start=1):
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        mod, ver_raw, digest = parts[0], parts[1], parts[2]
        is_mod = ver_raw.endswith("/go.mod")
        ver = ver_raw[:-len("/go.mod")] if is_mod else ver_raw
        # Validate h1:<b64(32 bytes)>
        valid_h1 = False
        digest_hex = ""
        if digest.startswith("h1:"):
            try:
                raw = base64.b64decode(digest[3:], validate=True)
                if len(raw) == 32:
                    valid_h1 = True
                    digest_hex = raw.hex()
            except (binascii.Error, ValueError):
                pass
        if not valid_h1:
            issues.append(SupplyChainIssue(
                kind="lockfile-malformed-integrity",
                title=f"Malformed go.sum hash for {mod}@{ver}",
                description="go.sum entry does not contain a valid SHA-256 h1: digest.",
                severity=Severity.HIGH,
                confidence="LIKELY",
                cwe="CWE-354",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=ln,
                package=mod,
                version=ver,
                ecosystem="golang",
                evidence=f"{mod} {ver_raw} {digest[:32]}",
            ))
        if is_mod:
            seen_mod.add((mod, ver))
        else:
            seen_zip[(mod, ver)] = ln
            hashes = [("sha256", digest_hex)] if digest_hex else []
            deps.append(Dependency(
                name=mod, version=ver, ecosystem="golang", source_file=rel_path,
                integrity=digest, hashes=hashes, line_number=ln,
            ))
    for (mod, ver), ln in sorted(seen_zip.items()):
        # Dogfood (Wave 15, gin): graph pruning (go >= 1.17) leaves
        # archive hashes for transitive test deps that are not in
        # go.mod requires and legitimately have no /go.mod companion
        # hash. Only a required module missing its companion is a
        # finding; without a sibling go.mod we cannot tell, so the
        # check keeps firing.
        if required is not None and (mod, ver) not in required:
            continue
        if (mod, ver) not in seen_mod:
            issues.append(SupplyChainIssue(
                kind="gosum-missing-gomod-hash",
                title=f"Missing go.mod companion hash for {mod}@{ver}",
                description="go.sum has a module archive hash without its matching /go.mod h1: checksum.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-353",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path,
                line_number=ln,
                package=mod,
                version=ver,
                ecosystem="golang",
                evidence=f"{mod} {ver}",
            ))
    return deps


def _parse_cargo_lock(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> List[Dependency]:
    deps: List[Dependency] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    pkgs = data.get("package") if isinstance(data.get("package"), list) else []
    for entry in pkgs:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        ver = str(entry.get("version") or "")
        source = str(entry.get("source") or "")
        checksum = str(entry.get("checksum") or "").strip()
        if not name:
            continue
        hashes: List[Tuple[str, str]] = []
        if source.startswith("registry+"):
            if not checksum:
                issues.append(SupplyChainIssue(
                    kind="lockfile-missing-integrity",
                    title=f"Missing checksum for {name}@{ver}",
                    description="Cargo.lock registry crate lacks a SHA-256 checksum.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-353",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=name,
                    version=ver,
                    ecosystem="cargo",
                ))
            elif not re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
                issues.append(SupplyChainIssue(
                    kind="lockfile-malformed-integrity",
                    title=f"Malformed checksum for {name}@{ver}",
                    description="Cargo.lock checksum is not a valid 64-char SHA-256 hex digest.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-354",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=name,
                    version=ver,
                    ecosystem="cargo",
                    evidence=checksum[:40],
                ))
            else:
                hashes.append(("sha256", checksum.lower()))
        elif source.startswith("git+"):
            if _is_unpinned_git_url(source):
                issues.append(SupplyChainIssue(
                    kind="lockfile-unpinned-vcs",
                    title=f"Unpinned git source for {name}@{ver}",
                    description="Cargo.lock git source lacks a pinned commit hash.",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-494",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=rel_path,
                    package=name,
                    version=ver,
                    ecosystem="cargo",
                    evidence=_redact_url(source),
                ))
        deps.append(Dependency(
            name=name, version=ver, ecosystem="cargo", source_file=rel_path,
            resolved_url=source, integrity=checksum, hashes=hashes,
        ))
    return deps



def _spec_base_version(spec: str) -> str:
    m = re.search(r"\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.\-]+)?", spec or "")
    return m.group(0) if m else ""


def _range_unpinned_issue(rel_path: str, ecosystem: str,
                          specs: List[str], severity: Severity,
                          title: str, description: str
                          ) -> SupplyChainIssue:
    return SupplyChainIssue(
        kind="manifest-range-unpinned", title=title,
        description=description, severity=severity,
        confidence="LIKELY", cwe="CWE-1104",
        owasp="A08:2021 Software and Data Integrity Failures",
        file_path=rel_path, ecosystem=ecosystem,
        evidence=f"{len(specs)} range specs",
        remediation="Pin exact versions or bounded ranges and "
                    "commit a lockfile with integrity hashes; "
                    "never use * or unbounded >= specs.",
        metadata={"packages": specs,
                  "aggregated_count": len(specs)})


def _parse_cargo_toml(
    rel_path: str, text: str, issues: List[SupplyChainIssue],
    has_lock: bool = False,
) -> List[Dependency]:
    """Cargo.toml manifest deps (Wave 15 dogfood FN: tokio crate
    scanned 0 files -- only Cargo.lock was known, and published
    crates never ship one). Bounded caret/tilde ranges in a
    library crate are intended resolution, mirroring the npm
    discipline; wildcard/unbounded specs are MEDIUM anywhere, and
    a binary crate's bounded ranges without Cargo.lock are LOW.
    """
    deps: List[Dependency] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    if not isinstance(data, dict):
        return deps
    sections: List[Tuple[Dict[str, Any], bool]] = []
    for key, is_dev in (("dependencies", False),
                        ("dev-dependencies", True),
                        ("build-dependencies", True)):
        block = data.get(key)
        if isinstance(block, dict):
            sections.append((block, is_dev))
    workspace = data.get("workspace")
    if isinstance(workspace, dict) and isinstance(
            workspace.get("dependencies"), dict):
        sections.append((workspace["dependencies"], False))
    target = data.get("target")
    if isinstance(target, dict):
        for cfg in target.values():
            if isinstance(cfg, dict):
                for key, is_dev in (("dependencies", False),
                                    ("dev-dependencies", True),
                                    ("build-dependencies", True)):
                    if isinstance(cfg.get(key), dict):
                        sections.append((cfg[key], is_dev))
    wide: List[str] = []
    bounded: List[str] = []
    seen: Set[str] = set()
    for block, is_dev in sections:
        for name, spec in sorted(block.items()):
            if not isinstance(name, str) or name in seen:
                continue
            seen.add(name)
            version_spec = ""
            optional = False
            if isinstance(spec, str):
                version_spec = spec.strip()
            elif isinstance(spec, dict):
                version_spec = str(spec.get("version") or "").strip()
                optional = spec.get("optional") is True
                git = str(spec.get("git") or "")
                if git:
                    if not spec.get("rev"):
                        issues.append(SupplyChainIssue(
                            kind="manifest-unpinned-git-dependency",
                            title="Unpinned git dependency in "
                                  f"manifest: {name}",
                            description=f"'{name}' is declared in "
                            f"{rel_path} as a git dependency "
                            "without a pinned rev, so builds can "
                            "silently pick up new code.",
                            severity=Severity.MEDIUM,
                            confidence="LIKELY", cwe="CWE-1104",
                            owasp="A08:2021 Software and Data "
                                  "Integrity Failures",
                            file_path=rel_path, package=name,
                            version=git, ecosystem="cargo",
                            evidence=f"{name}: git",
                            remediation="Pin the git dependency "
                                        "to a full rev SHA."))
                    deps.append(Dependency(
                        name=name, version=_spec_base_version(
                            version_spec), ecosystem="cargo",
                        source_file=rel_path, direct=True,
                        dev=is_dev, optional=optional,
                        pinned=bool(spec.get("rev"))))
                    continue
                if spec.get("path") and not version_spec:
                    continue  # workspace-local path dep
            if not version_spec:
                continue
            exact = bool(re.fullmatch(
                r"=\s*\d+(?:\.\d+){1,2}(?:-[0-9A-Za-z.\-]+)?",
                version_spec))
            if version_spec in ("*", "") or (
                    version_spec.startswith(">=")
                    and "<" not in version_spec):
                wide.append(f"{name}@{version_spec}")
            elif not exact:
                bounded.append(f"{name}@{version_spec}")
            deps.append(Dependency(
                name=name,
                version=_spec_base_version(version_spec),
                ecosystem="cargo", source_file=rel_path,
                direct=True, dev=is_dev, optional=optional,
                pinned=exact))
    if wide:
        issues.append(_range_unpinned_issue(
            rel_path, "cargo", wide, Severity.MEDIUM,
            f"{len(wide)} cargo dependencies with unbounded/wide "
            f"version ranges in {rel_path}",
            "These specs float to whatever is newest ("
            + ", ".join(wide[:12])
            + "), so a build or lockfile update can silently pull "
              "unreviewed, potentially compromised code."))
    is_binary = bool(data.get("bin"))
    if bounded and is_binary and not has_lock:
        issues.append(_range_unpinned_issue(
            rel_path, "cargo", bounded, Severity.LOW,
            f"{len(bounded)} cargo dependencies range-pinned "
            f"without a lockfile in {rel_path}",
            "This binary crate declares caret/tilde ranges ("
            + ", ".join(bounded[:12])
            + ") and no Cargo.lock was provided, so builds "
              "resolve to whatever is newest inside each range."))
    return deps


_GEMSPEC_DEP_RE = re.compile(
    r"add_(runtime_|development_)?dependency\s+"
    r"[\"']([A-Za-z0-9._\-]+)[\"']"
    r"((?:\s*,\s*[\"'][^\"']*[\"'])*)")


def _parse_gemspec(
    rel_path: str, text: str, issues: List[SupplyChainIssue]
) -> List[Dependency]:
    """*.gemspec manifest deps (Wave 15 dogfood: the gem ecosystem
    was only visible via Gemfile.lock, which a published gem does
    not ship). Constraint ranges are normal Ruby practice; only a
    dependency with no version constraint at all is flagged,
    aggregated LOW.
    """
    deps: List[Dependency] = []
    unconstrained: List[str] = []
    seen: Set[str] = set()
    for m in _GEMSPEC_DEP_RE.finditer(text):
        name = m.group(2)
        if name in seen:
            continue
        seen.add(name)
        constraints = re.findall(r"[\"']([^\"']*)[\"']",
                                 m.group(3) or "")
        spec = ", ".join(constraints)
        if not constraints:
            unconstrained.append(name)
        deps.append(Dependency(
            name=name, version=_spec_base_version(spec),
            ecosystem="gem", source_file=rel_path, direct=True,
            dev=m.group(1) == "development_",
            pinned=bool(re.fullmatch(
                r"=\s*\d+(?:\.\d+)+", spec.strip()))))
    if unconstrained:
        issues.append(_range_unpinned_issue(
            rel_path, "gem", unconstrained, Severity.LOW,
            f"{len(unconstrained)} gem dependencies without a "
            f"version constraint in {rel_path}",
            "These dependencies declare no version constraint ("
            + ", ".join(unconstrained[:12])
            + "), so installs resolve to whatever is newest."))
    return deps


def _parse_pom_xml(rel_path: str, text: str) -> List[Dependency]:
    deps: List[Dependency] = []
    # Refuse DTD/ENTITY declarations to stay XXE-safe with stdlib ET
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        return deps
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return deps
    for elem in root.iter():
        tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
        if tag != "dependency":
            continue
        fields: Dict[str, str] = {}
        for child in elem:
            ctag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
            if child.text:
                fields[ctag] = child.text.strip()
        artifact = fields.get("artifactId", "")
        group = fields.get("groupId", "")
        ver = fields.get("version", "")
        if artifact and ver and not ver.startswith("${"):
            deps.append(Dependency(
                name=artifact, version=ver, ecosystem="maven",
                group=group, source_file=rel_path, direct=True,
            ))
    return deps


# ---------------------------------------------------------------------------
# Dependency confusion & manifest/lockfile drift checks
# ---------------------------------------------------------------------------

def _check_npm_dependency_confusion(
    issues: List[SupplyChainIssue],
    npmrc_infos: List[Dict[str, Any]],
    deps: List[Dependency],
    declared_npm: Dict[str, Tuple[str, str, bool, bool]],
    registries: Set[str],
) -> None:
    # Gather all scoped npm packages seen across manifests and lockfiles
    scopes: Set[str] = set()
    for name in declared_npm:
        if name.startswith("@") and "/" in name:
            scopes.add(name.split("/", 1)[0].lower())
    for d in deps:
        if d.ecosystem == "npm" and d.name.startswith("@") and "/" in d.name:
            scopes.add(d.name.split("/", 1)[0].lower())

    mapped_scopes: Set[str] = set()
    for info in npmrc_infos:
        fp = info["file_path"]
        default_reg = info["default_registry"]
        scoped_regs = info["scoped_registries"]
        mapped_scopes.update(scoped_regs.keys())

        if default_reg:
            url, ln = default_reg
            host = _extract_host(url)
            if _is_http_insecure(url):
                issues.append(SupplyChainIssue(
                    kind="npmrc-insecure-registry",
                    title="Insecure HTTP registry in .npmrc",
                    description="Default npm registry uses plaintext HTTP, exposing downloads and tokens.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-319",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=fp,
                    line_number=ln,
                    ecosystem="npm",
                    evidence=_redact_url(url),
                ))
            if host and host not in _PUBLIC_NPM_HOSTS:
                issues.append(SupplyChainIssue(
                    kind="npmrc-unscoped-private-registry",
                    title="Unscoped private default registry in .npmrc",
                    description=(
                        f"Default registry points to non-public host '{host}' without scoping "
                        "internal packages, risking dependency confusion if public/private registries overlap."
                    ),
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-427",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=fp,
                    line_number=ln,
                    ecosystem="npm",
                    evidence=_redact_url(url),
                    remediation="Set default registry to https://registry.npmjs.org/ and map internal scopes via @org:registry=...",
                ))
        for scope, (url, ln) in scoped_regs.items():
            if _is_http_insecure(url):
                issues.append(SupplyChainIssue(
                    kind="npmrc-insecure-registry",
                    title=f"Insecure HTTP scoped registry for {scope}",
                    description=f"Scoped registry for {scope} uses plaintext HTTP.",
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    cwe="CWE-319",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=fp,
                    line_number=ln,
                    ecosystem="npm",
                    evidence=f"{scope}={_redact_url(url)}",
                ))
        for key, ln in info["auth_tokens"]:
            issues.append(SupplyChainIssue(
                kind="npmrc-exposed-auth-token",
                title="Registry authentication token in .npmrc",
                description=(
                    f".npmrc contains a hardcoded auth credential ({key}; value redacted). "
                    "Committed or web-exposed .npmrc credentials enable package publishing takeover."
                ),
                severity=Severity.CRITICAL,
                confidence="LIKELY",
                cwe="CWE-798",
                owasp="A07:2021 Identification and Authentication Failures",
                file_path=fp,
                line_number=ln,
                ecosystem="npm",
                evidence=f"{key}=[redacted]",
                remediation="Rotate the token and reference an environment variable (${NPM_TOKEN}) instead.",
            ))

    if scopes and (npmrc_infos or any(_extract_host(r) not in _PUBLIC_NPM_HOSTS for r in registries)):
        unmapped = sorted(s for s in scopes if s not in mapped_scopes)
        for scope in unmapped:
            fp = npmrc_infos[0]["file_path"] if npmrc_infos else "package.json"
            issues.append(SupplyChainIssue(
                kind="npmrc-missing-scope-registry",
                title=f"Missing .npmrc scope registry mapping for {scope}",
                description=(
                    f"Scoped packages under {scope} are declared, but no '{scope}:registry=' "
                    "mapping is configured in .npmrc."
                ),
                severity=Severity.HIGH,
                confidence="POSSIBLE",
                cwe="CWE-427",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=fp,
                ecosystem="npm",
                evidence=scope,
                remediation=f"Add '{scope}:registry=https://<private-registry>/' to .npmrc.",
            ))


def _check_registry_catalog_overlap(
    issues: List[SupplyChainIssue],
    deps: List[Dependency],
    registries: Set[str],
    catalog: Dict[str, Dict[str, Dict[str, Any]]],
) -> None:
    if not catalog:
        return
    has_private_npm = any(_extract_host(r) not in _PUBLIC_NPM_HOSTS for r in registries if r)
    has_private_pypi = any(_extract_host(r) not in _PUBLIC_PYPI_HOSTS for r in registries if r)

    seen: Set[Tuple[str, str]] = set()
    for d in deps:
        eco = d.ecosystem.lower()
        eco_cat = catalog.get(eco)
        if not eco_cat:
            continue
        norm = normalize_package_name(eco, d.name)
        entry = eco_cat.get(norm)
        if not entry:
            continue
        key = (eco, norm)
        if key in seen:
            continue
        pub_ver = str(entry.get("version") or "").strip()
        # Only flag dependency confusion overlap when:
        #   - unscoped internal-looking name OR private registry context AND
        #   - public catalog holds a HIGHER version than what is locked
        is_internal_looking = bool(_INTERNAL_NAME_RE.search(norm))
        has_private_ctx = (has_private_npm if eco == "npm" else (has_private_pypi if eco == "pypi" else True))
        cmp_val = _compare_versions(pub_ver, d.version) if (pub_ver and d.version) else None
        if (is_internal_looking or (d.registry and _extract_host(d.registry) not in (_PUBLIC_NPM_HOSTS | _PUBLIC_PYPI_HOSTS))) and (
            has_private_ctx or is_internal_looking
        ) and (cmp_val is None or cmp_val > 0):
            seen.add(key)
            issues.append(SupplyChainIssue(
                kind="dependency-confusion-public-overlap",
                title=f"Potential dependency confusion: {d.name} overlaps public registry",
                description=(
                    f"Package '{d.name}' ({d.version or 'unpinned'}) matches an entry in the offline "
                    f"public {eco} registry catalog at version {pub_ver or 'unknown'}."
                ),
                severity=Severity.HIGH if (cmp_val is not None and cmp_val > 0) else Severity.MEDIUM,
                confidence="POSSIBLE" if not is_internal_looking else "LIKELY",
                cwe="CWE-427",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=d.source_file,
                line_number=d.line_number,
                package=d.name,
                version=d.version,
                ecosystem=eco,
                evidence=f"local={d.version or 'unpinned'} public={pub_ver}",
                remediation="Claim the package name on the public registry, use a scoped namespace, and isolate registry resolution.",
            ))


def _npm_spec_class(spec: str) -> str:
    """Classify an npm version spec: exact | bounded | wide |
    unbounded | non_registry.

    exact     1.2.3 / =1.2.3 / v1.2.3 (+prerelease/build)
    bounded   ^1.2.3 ~1.2.3 ^1.2 1.2.x >=1.2.0 <2.0.0 (one major line)
    wide      1.x 1 ^1 ~1 1.2 - 2.3.4 >=1.0.0 <3.0.0 a||b (cross-major)
    unbounded * x latest >=1.0.0 >1.0.0 <2.0.0 dist-tags (next/beta)
    """
    s = (spec or "").strip()
    if not s:
        return "unbounded"
    low = s.lower()
    if low.startswith(("file:", "link:", "workspace:", "portal:",
                       "catalog:", "npm:", "git+", "git:", "github:",
                       "gitlab:", "bitbucket:", "http://", "https://")):
        return "non_registry"
    if "||" in s:
        classes = [_npm_spec_class(part) for part in s.split("||")]
        if "unbounded" in classes:
            return "unbounded"
        return "wide"
    if re.fullmatch(r"v?=?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?"
                    r"(?:\+[0-9A-Za-z.\-]+)?", s):
        return "exact"
    if low in ("*", "x", "latest"):
        return "unbounded"
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9.\-]*", s):
        return "unbounded"  # dist-tag: next/beta/canary/...
    if re.search(r"\s-\s", s):
        return "wide"  # hyphen range
    comparators = s.split()
    if len(comparators) > 1 or s.startswith((">", "<")):
        has_upper = any(c.startswith("<") for c in comparators)
        has_lower = any(c.startswith(">") for c in comparators)
        if has_lower and not has_upper:
            return "unbounded"
        if has_upper and not has_lower:
            return "unbounded"
        majors = [int(m) for m in re.findall(r"[<>=]+\s*v?(\d+)", s)]
        if majors and max(majors) - min(majors) > 1:
            return "wide"
        return "bounded"
    m = re.fullmatch(r"([\^~]?)\s*v?(\d+)(?:\.(\d+|x|X|\*))?"
                     r"(?:\.(\d+|x|X|\*))?(?:-[0-9A-Za-z.\-]+)?", s)
    if m:
        _op, _major, minor, patch = m.groups()
        if minor is None or minor.lower() in ("x", "*"):
            return "wide"
        if patch is None or patch.lower() in ("x", "*"):
            return "bounded"
        return "bounded"  # ^/~ full version
    return "wide"


def _check_npm_range_unpinned(
    issues: List[SupplyChainIssue],
    manifests: List[Tuple[str, Dict[str, Any],
                          Dict[str, Tuple[str, str, bool, bool]]]],
    lock_dirs: Set[str],
) -> None:
    """npm range-unpinned dependencies (Wave 13 dogfood FN).

    Previously ``^``/``*``/``>=``/``latest`` specs in package.json
    produced no finding at all.  Discipline so the dogfood matrix
    stays at 0 FP: unbounded/wide specs are MEDIUM anywhere (even a
    library must not float across majors or to ``latest``);
    bounded caret/tilde ranges are one aggregated LOW per manifest
    only for app manifests (private, or no library entry points)
    with no lockfile in the manifest's directory or an ancestor
    (workspace root).  A published library's caret ranges (axios
    tarball) and a locked app's ranges are intended resolution,
    not findings.  peerDependencies ranges are intentional and
    never flagged.  One aggregated issue per manifest per tier --
    never one finding per package.
    """
    for rel_path, meta, declared in manifests:
        manifest_dir = rel_path.replace("\\", "/").rsplit("/", 1)[0] \
            if "/" in rel_path.replace("\\", "/") else ""
        locked = any(
            manifest_dir == d or manifest_dir.startswith(d + "/")
            if d else True
            for d in lock_dirs)
        wide: List[str] = []
        bounded: List[str] = []
        for pkg, (spec, section, _dev, _opt) in sorted(declared.items()):
            if section == "peerDependencies":
                continue
            cls = _npm_spec_class(spec)
            if cls in ("unbounded", "wide"):
                wide.append(f"{pkg}@{spec}")
            elif cls == "bounded":
                bounded.append(f"{pkg}@{spec}")
        if wide:
            issues.append(SupplyChainIssue(
                kind="manifest-range-unpinned",
                title=f"{len(wide)} npm dependencies with unbounded/"
                      f"wide version ranges in {rel_path}",
                description=(
                    "These specs float across major versions or to "
                    "whatever is newest ("
                    + ", ".join(wide[:12])
                    + (" ..." if len(wide) > 12 else "")
                    + "), so an install or lockfile update can "
                      "silently pull unreviewed, potentially "
                      "compromised code."),
                severity=Severity.MEDIUM, confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path, ecosystem="npm",
                evidence=f"{len(wide)} wide/unbounded specs",
                remediation="Pin exact versions or bounded ranges "
                            "and commit a lockfile with integrity "
                            "hashes; never use *, latest, or "
                            "unbounded >= specs.",
                metadata={"packages": wide,
                          "aggregated_count": len(wide),
                          "lockfile_present": locked}))
        if bounded and not locked and not meta.get("is_library"):
            issues.append(SupplyChainIssue(
                kind="manifest-range-unpinned",
                title=f"{len(bounded)} npm dependencies range-pinned "
                      f"without a lockfile in {rel_path}",
                description=(
                    "This app manifest declares caret/tilde ranges ("
                    + ", ".join(bounded[:12])
                    + (" ..." if len(bounded) > 12 else "")
                    + ") and no lockfile was provided, so installs "
                      "resolve to whatever version is newest inside "
                      "each range at install time."),
                severity=Severity.LOW, confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=rel_path, ecosystem="npm",
                evidence=f"{len(bounded)} bounded ranges, no lockfile",
                remediation="Commit package-lock.json (npm ci in CI) "
                            "or pin exact versions.",
                metadata={"packages": bounded,
                          "aggregated_count": len(bounded),
                          "lockfile_present": False}))


def _check_manifest_lockfile_drift(
    issues: List[SupplyChainIssue],
    declared_npm: Dict[str, Tuple[str, str, bool, bool]],
    locked_npm: Dict[str, str],
    manifest_file: str,
) -> None:
    if not declared_npm:
        return
    # Unpinned git manifest deps are a finding even with an empty/absent
    # lockfile entry, so check them before the drift guard below.
    for pkg, (spec, section, _dev, _opt) in sorted(declared_npm.items()):
        if spec.startswith(("git+", "github:", "gitlab:", "bitbucket:")) \
                and _is_unpinned_git_url(spec):
            issues.append(SupplyChainIssue(
                kind="manifest-unpinned-git-dependency",
                title=f"Unpinned git dependency in manifest: {pkg}",
                description=f"'{pkg}' is declared in {section} of {manifest_file} as a git dependency without a pinned commit, so installs can silently pick up new code.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=manifest_file,
                package=pkg,
                version=spec,
                ecosystem="npm",
                evidence=f"{pkg}: {spec}",
                remediation="Pin the git dependency to a full commit SHA or publish it to a registry with integrity hashes.",
            ))
    if not locked_npm:
        return
    for pkg, (spec, section, _dev, _opt) in sorted(declared_npm.items()):
        if spec.startswith(("file:", "link:", "workspace:")):
            continue
        if spec.startswith(("git+", "github:", "gitlab:", "bitbucket:")):
            continue  # handled above
        if pkg not in locked_npm:
            issues.append(SupplyChainIssue(
                kind="manifest-lockfile-missing",
                title=f"Manifest dependency missing from lockfile: {pkg}",
                description=f"'{pkg}' ({spec}) is declared in {section} of {manifest_file} but absent from package-lock.json.",
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                cwe="CWE-1104",
                owasp="A08:2021 Software and Data Integrity Failures",
                file_path=manifest_file,
                package=pkg,
                version=spec,
                ecosystem="npm",
                evidence=f"{pkg}: {spec}",
                remediation="Run npm install to synchronize package.json and package-lock.json.",
            ))
            continue
        locked_ver = locked_npm[pkg]
        # Exact version pin mismatch check (skip floating ranges like ^/~/>/<)
        if re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?", spec):
            if _compare_versions(spec, locked_ver) != 0:
                issues.append(SupplyChainIssue(
                    kind="manifest-lockfile-mismatch",
                    title=f"Manifest/lockfile version mismatch for {pkg}",
                    description=f"package.json pins {pkg} at {spec} but package-lock.json locks {locked_ver}.",
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    cwe="CWE-354",
                    owasp="A08:2021 Software and Data Integrity Failures",
                    file_path=manifest_file,
                    package=pkg,
                    version=locked_ver,
                    ecosystem="npm",
                    evidence=f"manifest={spec} lockfile={locked_ver}",
                    remediation="Re-run npm install / npm ci to reconcile manifest and lockfile versions.",
                ))


# ---------------------------------------------------------------------------
# Offline vulnerability matching (curated + advisory feed + intel.db KEV)
# ---------------------------------------------------------------------------

def _match_osv_ranges(version: str, affected_entry: Dict[str, Any]) -> Tuple[bool, str]:
    """Check a simplified OSV affected[] entry; returns `(is_affected, fixed_version)`."""
    if version in (affected_entry.get("versions") or []):
        return True, ""
    for rng in affected_entry.get("ranges") or []:
        if not isinstance(rng, dict):
            continue
        events = rng.get("events") or []
        introduced = ""
        fixed = ""
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                introduced = str(ev["introduced"])
            if "fixed" in ev:
                fixed = str(ev["fixed"])
        if introduced:
            lo_ok = (introduced == "0") or (_compare_versions(version, introduced) in (0, 1))
            hi_ok = (not fixed) or (_compare_versions(version, fixed) == -1)
            if lo_ok and hi_ok:
                return True, fixed
    return False, ""


def _resolve_intel_db_path(intel_db_path: Optional[str]) -> Optional[Path]:
    if intel_db_path:
        p = Path(intel_db_path)
        return p if p.is_file() else None
    bundled = Path(__file__).resolve().parent / "intelligence" / "intel.db"
    return bundled if bundled.is_file() else None


def _match_kev_db(
    deps: Sequence[Dependency], db_path: Path
) -> List[SupplyChainIssue]:
    issues: List[SupplyChainIssue] = []
    try:
        conn = sqlite3.connect(str(db_path), timeout=5)
    except sqlite3.Error:
        return issues
    try:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='cisa_kev'")
        if not cur.fetchone():
            return issues
        rows = cur.execute(
            "SELECT cve_id, vendor, product, vuln_name, short_description, required_action, cwes FROM cisa_kev"
        ).fetchall()
    except sqlite3.Error:
        return issues
    finally:
        try:
            conn.close()
        except Exception:
            pass

    # Index KEV rows by normalized exact product name
    by_product: Dict[str, List[Tuple[str, str, str, str, str, str, str]]] = {}
    for row in rows:
        prod_norm = re.sub(r"[^a-z0-9]+", " ", str(row[2] or "").lower()).strip()
        if not prod_norm:
            continue
        by_product.setdefault(prod_norm, []).append(row)

    for dep in deps:
        if not dep.version:
            continue
        norm = normalize_package_name(dep.ecosystem, dep.name)
        candidate_products: List[str] = []
        if norm in _KEV_PRODUCT_ALIASES:
            candidate_products.extend(_KEV_PRODUCT_ALIASES[norm])
        else:
            # Strict guard: skip short/generic names to avoid appliance FPs
            clean_tok = re.sub(r"[^a-z0-9]+", " ", norm).strip()
            if len(clean_tok) >= 6 and norm not in _GENERIC_PACKAGE_STOPWORDS and clean_tok not in _GENERIC_PACKAGE_STOPWORDS:
                candidate_products.append(clean_tok)
        matched_rows = []
        for cp in candidate_products:
            cp_norm = re.sub(r"[^a-z0-9]+", " ", cp.lower()).strip()
            if cp_norm in by_product:
                matched_rows.extend(by_product[cp_norm])
        for cve_id, vendor, product, vuln_name, desc, req_act, cwes in matched_rows[:3]:
            # Known-fixed guard: skip Log4j2 >= 2.17.1, Struts >= 2.5.33
            if norm in ("log4j-core", "log4j") and cve_id == "CVE-2021-44228":
                if _compare_versions(dep.version, "2.17.1") in (0, 1):
                    continue
            if norm in ("struts2-core", "struts") and cve_id == "CVE-2023-50164":
                if _compare_versions(dep.version, "2.5.33") in (0, 1):
                    continue
            issues.append(SupplyChainIssue(
                kind="vulnerable-dependency",
                title=f"{cve_id} (CISA KEV): {dep.name} {dep.version}",
                description=f"{vuln_name}. {desc}"[:400],
                severity=Severity.HIGH,
                confidence="POSSIBLE",
                cwe=(str(cwes or "").split(",")[0].strip() or "CWE-1395"),
                owasp="A06:2021 Vulnerable and Outdated Components",
                file_path=dep.source_file,
                line_number=dep.line_number,
                package=dep.name,
                version=dep.version,
                ecosystem=dep.ecosystem,
                evidence=f"{dep.purl} matched CISA KEV {vendor} {product} ({cve_id})",
                remediation=str(req_act or f"Review {cve_id} and upgrade {dep.name}."),
                cvss=8.0,
                vuln_id=str(cve_id),
                source="offline-intel:cisa-kev",
                metadata={"purl": dep.purl, "vendor": vendor, "product": product},
            ))
    return issues


def match_offline_vulnerabilities(
    dependencies: Sequence[Dependency],
    *,
    advisory_feed: Optional[Sequence[Dict[str, Any]]] = None,
    intel_db_path: Optional[str] = None,
    use_intel_db: bool = True,
) -> List[SupplyChainIssue]:
    """Match dependencies against curated offline DB, optional feed, and intel.db KEV."""
    issues: List[SupplyChainIssue] = []
    seen: Set[Tuple[str, str, str]] = set()

    def _emit(issue: SupplyChainIssue) -> None:
        key = (issue.vuln_id, normalize_package_name(issue.ecosystem, issue.package), issue.version)
        if key in seen:
            return
        seen.add(key)
        issues.append(issue)

    # Index dependencies once: advisory/curated matching is then linear in
    # (deps + advisories + matches) instead of deps x advisories with a
    # name normalisation per pair.
    deps_by_key: Dict[Tuple[str, str], List[Dependency]] = {}
    for dep in dependencies:
        if dep.version:
            eco = dep.ecosystem.lower()
            deps_by_key.setdefault(
                (eco, normalize_package_name(eco, dep.name)), []).append(dep)
    curated_by_key: Dict[Tuple[str, str], list] = {}
    for entry in _CURATED_VULNS:
        curated_by_key.setdefault((entry[0], entry[1]), []).append(entry)

    # 1. Curated multi-ecosystem offline table
    for dep in dependencies:
        if not dep.version:
            continue
        eco = dep.ecosystem.lower()
        norm = normalize_package_name(eco, dep.name)
        for v_eco, v_pkg, v_range, vuln_id, cvss, cwe, fix_ver, summary, aliases in curated_by_key.get((eco, norm), ()):
            if _version_in_range(dep.version, v_range):
                _emit(SupplyChainIssue(
                    kind="vulnerable-dependency",
                    title=f"{vuln_id}: {dep.name} {dep.version}",
                    description=f"{summary}. Detected version {dep.version} is affected (fixed in {fix_ver}).",
                    severity=_sev_from_cvss(cvss),
                    confidence="LIKELY",
                    cwe=cwe,
                    owasp="A06:2021 Vulnerable and Outdated Components",
                    file_path=dep.source_file,
                    line_number=dep.line_number,
                    package=dep.name,
                    version=dep.version,
                    ecosystem=eco,
                    evidence=f"{dep.purl} matches {vuln_id} ({v_range}, CVSS {cvss})",
                    remediation=f"Upgrade {dep.name} to {fix_ver} or later.",
                    cvss=cvss,
                    vuln_id=vuln_id,
                    aliases=list(aliases),
                    fix_version=fix_ver,
                    source="offline-intel:curated",
                    metadata={"purl": dep.purl},
                ))

    # 2. Optional operator-supplied offline advisory feed (WebRipper or OSV format)
    for adv in advisory_feed or []:
        adv_id = str(adv.get("id") or adv.get("cve_id") or "")
        if not adv_id:
            continue
        aliases = [str(a) for a in (adv.get("aliases") or [])]
        summary = str(adv.get("summary") or adv.get("description") or "")
        cvss = float(adv.get("cvss") or 0.0)
        cwe = str(adv.get("cwe") or "CWE-1395")

        if isinstance(adv.get("affected"), list):
            # OSV-style entry
            for aff in adv["affected"]:
                if not isinstance(aff, dict):
                    continue
                pkg_obj = aff.get("package") if isinstance(aff.get("package"), dict) else {}
                a_eco = str(pkg_obj.get("ecosystem") or "").lower()
                a_eco = {"go": "golang", "crates.io": "cargo", "rubygems": "gem", "packagist": "composer"}.get(a_eco, a_eco)
                a_pkg = normalize_package_name(a_eco, str(pkg_obj.get("name") or ""))
                for dep in deps_by_key.get((a_eco, a_pkg), ()):
                    hit, fixed = _match_osv_ranges(dep.version, aff)
                    if hit:
                        _emit(SupplyChainIssue(
                            kind="vulnerable-dependency",
                            title=f"{adv_id}: {dep.name} {dep.version}",
                            description=f"{summary} (fixed in {fixed})." if fixed else summary,
                            severity=_sev_from_cvss(cvss),
                            confidence="LIKELY",
                            cwe=cwe,
                            owasp="A06:2021 Vulnerable and Outdated Components",
                            file_path=dep.source_file,
                            line_number=dep.line_number,
                            package=dep.name,
                            version=dep.version,
                            ecosystem=dep.ecosystem,
                            evidence=f"{dep.purl} matches {adv_id}",
                            remediation=f"Upgrade {dep.name} to {fixed} or later." if fixed else f"Review {adv_id}.",
                            cvss=cvss,
                            vuln_id=adv_id,
                            aliases=aliases,
                            fix_version=fixed,
                            source="offline-intel:advisory-feed",
                            metadata={"purl": dep.purl},
                        ))
        else:
            # WebRipper simplified advisory format
            a_eco = str(adv.get("ecosystem") or "").lower()
            a_pkg = normalize_package_name(a_eco, str(adv.get("package") or ""))
            v_range = str(adv.get("vulnerable_range") or "")
            fixed = str(adv.get("fixed_version") or "")
            for dep in deps_by_key.get((a_eco, a_pkg), ()):
                if _version_in_range(dep.version, v_range):
                    _emit(SupplyChainIssue(
                        kind="vulnerable-dependency",
                        title=f"{adv_id}: {dep.name} {dep.version}",
                        description=f"{summary} (fixed in {fixed})." if fixed else summary,
                        severity=_sev_from_cvss(cvss),
                        confidence="LIKELY",
                        cwe=cwe,
                        owasp="A06:2021 Vulnerable and Outdated Components",
                        file_path=dep.source_file,
                        line_number=dep.line_number,
                        package=dep.name,
                        version=dep.version,
                        ecosystem=dep.ecosystem,
                        evidence=f"{dep.purl} matches {adv_id} ({v_range})",
                        remediation=f"Upgrade {dep.name} to {fixed} or later." if fixed else f"Review {adv_id}.",
                        cvss=cvss,
                        vuln_id=adv_id,
                        aliases=aliases,
                        fix_version=fixed,
                        source="offline-intel:advisory-feed",
                        metadata={"purl": dep.purl},
                    ))

    # 3. Bundled WebRipper offline CISA KEV SQLite DB
    if use_intel_db:
        db_file = _resolve_intel_db_path(intel_db_path)
        if db_file is not None:
            for kev_issue in _match_kev_db(dependencies, db_file):
                _emit(kev_issue)

    return issues


# ---------------------------------------------------------------------------
# SBOM generators (CycloneDX 1.5 JSON & SPDX 2.3 JSON)
# ---------------------------------------------------------------------------

def _dedupe_and_sort_deps(dependencies: Sequence[Dependency]) -> List[Dependency]:
    merged: Dict[str, Dependency] = {}
    for dep in dependencies:
        key = dep.purl or f"{dep.ecosystem}:{dep.name}:{dep.version}"
        if key not in merged:
            merged[key] = dep
        else:
            existing = merged[key]
            if not existing.hashes and dep.hashes:
                existing.hashes = list(dep.hashes)
            if not existing.resolved_url and dep.resolved_url:
                existing.resolved_url = dep.resolved_url
            if dep.direct:
                existing.direct = True
    return sorted(merged.values(), key=lambda d: (d.purl, d.ecosystem, d.name, d.version))


def generate_cyclonedx_sbom(
    dependencies: Sequence[Dependency],
    *,
    issues: Optional[Sequence[SupplyChainIssue]] = None,
    project_name: str = "application",
    project_version: str = "0.0.0",
    timestamp: str = "",
) -> Dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM."""
    sorted_deps = _dedupe_and_sort_deps(dependencies)
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest_seed = "|".join(d.purl for d in sorted_deps) or f"{project_name}@{project_version}"
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"webripper:sbom:{project_name}:{digest_seed}")

    root_ref = f"root:{project_name}@{project_version}"
    components: List[Dict[str, Any]] = []
    dep_graph: List[Dict[str, Any]] = []
    direct_refs: List[str] = []
    name_to_ref: Dict[str, str] = {}
    purl_to_ref: Dict[str, str] = {}

    for dep in sorted_deps:
        bom_ref = dep.purl
        name_to_ref[f"{dep.ecosystem}:{normalize_package_name(dep.ecosystem, dep.name)}"] = bom_ref
        purl_to_ref[dep.purl] = bom_ref
        if dep.direct:
            direct_refs.append(bom_ref)
        comp: Dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": dep.name,
            "version": dep.version or "0.0.0",
            "purl": dep.purl,
            "scope": "optional" if dep.optional else "required",
            "properties": [
                {"name": "webripper:ecosystem", "value": dep.ecosystem},
                {"name": "webripper:source_file", "value": dep.source_file},
            ],
        }
        if dep.group:
            comp["group"] = dep.group
        elif dep.ecosystem == "npm" and dep.name.startswith("@") and "/" in dep.name:
            comp["group"] = dep.name.split("/", 1)[0]
        if dep.registry:
            comp["properties"].append({"name": "webripper:registry", "value": _redact_url(dep.registry)})
        if dep.resolved_url:
            comp["externalReferences"] = [
                {"type": "distribution", "url": _redact_url(dep.resolved_url)}
            ]
        cdx_hashes = []
        for alg, hex_val in dep.hashes:
            cdx_alg = _CDX_HASH_ALGS.get(alg.lower())
            if cdx_alg and hex_val:
                cdx_hashes.append({"alg": cdx_alg, "content": hex_val})
        if cdx_hashes:
            comp["hashes"] = cdx_hashes
        components.append(comp)

    dep_graph.append({"ref": root_ref, "dependsOn": sorted(set(direct_refs))})
    for dep in sorted_deps:
        children = []
        for child_name in dep.dependencies:
            ref = name_to_ref.get(f"{dep.ecosystem}:{normalize_package_name(dep.ecosystem, child_name)}")
            if ref:
                children.append(ref)
        if children:
            dep_graph.append({"ref": dep.purl, "dependsOn": sorted(set(children))})

    cdx: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [{"vendor": "WebRipper", "name": "WebRipper-Recon", "version": __version__}],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": project_name,
                "version": project_version,
            },
        },
        "components": components,
        "dependencies": dep_graph,
    }

    vulns: List[Dict[str, Any]] = []
    seen_vulns: Set[Tuple[str, str]] = set()
    for issue in issues or []:
        if issue.kind != "vulnerable-dependency" or not issue.vuln_id:
            continue
        target_purl = issue.metadata.get("purl") or build_purl(issue.ecosystem, issue.package, issue.version)
        vkey = (issue.vuln_id, target_purl)
        if vkey in seen_vulns:
            continue
        seen_vulns.add(vkey)
        entry: Dict[str, Any] = {
            "id": issue.vuln_id,
            "source": {"name": issue.source},
            "description": issue.description,
            "recommendation": issue.remediation,
            "affects": [{"ref": purl_to_ref.get(target_purl, target_purl)}],
            "ratings": [
                {
                    "severity": issue.severity.value.lower(),
                    "score": issue.cvss,
                    "method": "CVSSv31" if issue.cvss > 0 else "other",
                }
            ],
        }
        if issue.cwe and issue.cwe.upper().startswith("CWE-"):
            cwe_num = issue.cwe.split("-", 1)[1]
            if cwe_num.isdigit():
                entry["cwes"] = [int(cwe_num)]
        if issue.aliases:
            entry["references"] = [{"id": a} for a in issue.aliases]
        vulns.append(entry)
    vulns.sort(key=lambda v: (v["id"], v["affects"][0]["ref"]))
    if vulns:
        cdx["vulnerabilities"] = vulns

    return cdx


def generate_spdx_sbom(
    dependencies: Sequence[Dependency],
    *,
    project_name: str = "application",
    project_version: str = "0.0.0",
    timestamp: str = "",
) -> Dict[str, Any]:
    """Generate an SPDX 2.3 JSON SBOM."""
    sorted_deps = _dedupe_and_sort_deps(dependencies)
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest_seed = "|".join(d.purl for d in sorted_deps) or f"{project_name}@{project_version}"
    ns_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"webripper:spdx:{project_name}:{digest_seed}")

    root_id = "SPDXRef-Root"
    packages: List[Dict[str, Any]] = [
        {
            "SPDXID": root_id,
            "name": project_name,
            "versionInfo": project_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
    ]
    relationships: List[Dict[str, str]] = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}
    ]
    name_to_id: Dict[str, str] = {}

    for dep in sorted_deps:
        safe_id = hashlib.sha256(dep.purl.encode("utf-8")).hexdigest()[:16]
        spdx_id = f"SPDXRef-Pkg-{safe_id}"
        name_to_id[f"{dep.ecosystem}:{normalize_package_name(dep.ecosystem, dep.name)}"] = spdx_id
        pkg: Dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": dep.name,
            "versionInfo": dep.version or "NOASSERTION",
            "downloadLocation": _redact_url(dep.resolved_url) if dep.resolved_url else "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": dep.purl,
                }
            ],
        }
        checksums = []
        for alg, hex_val in dep.hashes:
            spdx_alg = _SPDX_HASH_ALGS.get(alg.lower())
            if spdx_alg and hex_val:
                checksums.append({"algorithm": spdx_alg, "checksumValue": hex_val})
        if checksums:
            pkg["checksums"] = checksums
        packages.append(pkg)
        if dep.direct:
            relationships.append({
                "spdxElementId": root_id,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id,
            })

    for dep in sorted_deps:
        parent_id = name_to_id.get(f"{dep.ecosystem}:{normalize_package_name(dep.ecosystem, dep.name)}")
        if not parent_id:
            continue
        for child_name in dep.dependencies:
            child_id = name_to_id.get(f"{dep.ecosystem}:{normalize_package_name(dep.ecosystem, child_name)}")
            if child_id:
                relationships.append({
                    "spdxElementId": parent_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": child_id,
                })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": project_name,
        "documentNamespace": f"https://webripper.local/spdx/{quote(project_name, safe='-._')}/{ns_uuid}",
        "creationInfo": {
            "created": ts,
            "creators": [f"Tool: WebRipper-Recon-{__version__}"],
        },
        "packages": packages,
        "relationships": relationships,
    }


# ---------------------------------------------------------------------------
# Wave 3 wiring: reachability / provenance / snapshot / SBOM / registry-live
# ---------------------------------------------------------------------------

_SOURCE_EXTS_W3 = (".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs",
                   ".cjs", ".go", ".java")
_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM,
                   Severity.HIGH, Severity.CRITICAL]


def _shift_severity(sev: Severity, steps: int,
                    floor: Severity = Severity.INFO) -> Severity:
    idx = _SEVERITY_ORDER.index(sev) + steps
    idx = max(_SEVERITY_ORDER.index(floor),
              min(idx, len(_SEVERITY_ORDER) - 1))
    return _SEVERITY_ORDER[idx]


def _wave3_issue(f: Wave3Finding) -> SupplyChainIssue:
    meta = {"check_id": f.kind, "lane": "supply_chain", "tier": f.tier}
    meta.update(f.metadata or {})
    return SupplyChainIssue(
        kind=f.kind, title=f.title, description=f.description,
        severity=Severity(f.severity), confidence=f.confidence,
        cwe=f.cwe, owasp="A08:2021 Software and Data Integrity Failures",
        file_path=f.file_path, package=f.package, version=f.version,
        ecosystem=f.ecosystem, evidence=f.evidence,
        remediation=f.remediation, source="wave3:provided-data",
        metadata=meta)


def _advisory_functions(advisory_feed) -> Dict[Tuple[str, str, str], List[str]]:
    """(eco, norm package, vuln id) -> vulnerable function names."""
    out: Dict[Tuple[str, str, str], List[str]] = {}
    for adv in advisory_feed or []:
        if not isinstance(adv, dict):
            continue
        funcs = []
        for key in ("vulnerable_functions", "functions", "symbols",
                    "vulnerable_symbols"):
            val = adv.get(key)
            if isinstance(val, (list, tuple)):
                funcs.extend(str(v) for v in val if str(v or ""))
            elif isinstance(val, str) and val:
                funcs.append(val)
        if not funcs:
            continue
        vuln_id = str(adv.get("id") or adv.get("cve_id") or "")
        targets = []
        if isinstance(adv.get("affected"), list):
            for aff in adv["affected"]:
                if isinstance(aff, dict) and isinstance(
                        aff.get("package"), dict):
                    targets.append((str(aff["package"].get(
                        "ecosystem") or "").lower(),
                        str(aff["package"].get("name") or "")))
        else:
            targets.append((str(adv.get("ecosystem") or "").lower(),
                            str(adv.get("package") or "")))
        for eco, pkg in targets:
            eco = {"go": "golang", "crates.io": "cargo",
                   "rubygems": "gem"}.get(eco, eco)
            out[(eco, _wave3_norm_name(eco, pkg), vuln_id)] = funcs
            out.setdefault((eco, _wave3_norm_name(eco, pkg), ""), funcs)
    return out


def _is_sbom_file(rel_path: str, content: str) -> bool:
    base = rel_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not base.endswith(".json"):
        return False
    if any(tok in base for tok in ("sbom", "vex", ".cdx.", ".spdx.",
                                   "cyclonedx")):
        return True
    head = content[:4096]
    return ('"bomFormat"' in head or '"spdxVersion"' in head
            or "openvex" in head)



# ---------------------------------------------------------------------------
# Wave 30 D4 bundle routing (app.supply_diff)
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("supply_corpus", "supply_chain_corpus",
                "package_snapshots", "artifact_snapshots")
_AGGREGATE_KEYS = ("supply_activity_aggregates",
                   "activity_aggregates", "download_aggregates",
                   "install_aggregates", "publish_aggregates")
_BASELINE_KEYS = ("supply_baseline_snapshot", "baseline_snapshot",
                  "snapshot_baseline")
_CURRENT_KEYS = ("supply_current_snapshot", "current_snapshot",
                 "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_supply_corpus(corpus, *, events=()):
    """Corpus discovery over package snapshots + activity
    aggregates (app.supply_diff, corpus-seeded offline, provided
    data only, no registry API called, no credential used)."""
    from .supply_diff import discover_supply_corpus as _discover
    return _discover(corpus, events=events)


def analyze_supply_differential(baseline, current):
    """Snapshot differential between two package corpora
    (app.supply_diff)."""
    from .supply_diff import analyze_supply_differential as _diff
    return _diff(baseline, current)


# Lane-name aliases.
discover_supply_chain_corpus = discover_supply_corpus
analyze_supply_chain_differential = analyze_supply_differential


def _split_bundle(data):
    """Split a corpus/differential bundle dict.

    Returns (discovery, differential, extra_issues).  The bundle
    keys are consumed here only; manifest/lockfile analysis of the
    surrounding files is untouched.
    """
    bundle = dict(data) if isinstance(data, dict) else {}
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    aggregates = []
    for key in _AGGREGATE_KEYS:
        if bundle.get(key):
            aggregates = bundle.pop(key)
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
    extra: List[SupplyChainIssue] = []
    if corpus is not None or aggregates:
        found, discovery = discover_supply_corpus(
            corpus if corpus is not None else [],
            events=aggregates if isinstance(aggregates, list)
            else [aggregates])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_supply_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra


def _merge_bundle_findings(issues, extra):
    """Additive merge: bundle issues appended, deduplicated by
    (check_id/kind, subject/title) against base issues and each
    other; base issues are never altered or dropped."""
    seen = set()
    for issue in issues:
        meta = issue.metadata if isinstance(
            issue.metadata, dict) else {}
        seen.add((str(meta.get("check_id", "") or issue.kind),
                  str(meta.get("subject", "") or issue.title)))
    for issue in extra:
        meta = issue.metadata if isinstance(
            issue.metadata, dict) else {}
        key = (str(meta.get("check_id", "") or issue.kind),
               str(meta.get("subject", "") or issue.title))
        if key in seen:
            continue
        seen.add(key)
        issues.append(issue)


def _bundles_from_files(files):
    """Bounded bundle-JSON detection inside a files mapping.

    Only ``.json`` files whose head names a bundle key are parsed
    (size-capped); anything else is left to the manifest/SBOM
    lanes exactly as before.
    """
    bundles = []
    for rel_path, content in sorted(files.items()):
        if not rel_path.replace("\\", "/").lower().endswith(
                ".json"):
            continue
        if len(content) > _MAX_FILE_BYTES:
            continue
        head = content[:8192]
        if not any(f'"{key}"' in head for key in _BUNDLE_KEYS):
            continue
        try:
            doc = json.loads(content)
        except (ValueError, RecursionError):
            continue
        if isinstance(doc, dict) and any(
                key in doc for key in _BUNDLE_KEYS):
            bundles.append(doc)
        if len(bundles) >= 20:
            break
    return bundles


# ---------------------------------------------------------------------------
# High-level orchestration
# ---------------------------------------------------------------------------

def analyse_supply_chain_files(
    files: Dict[str, str],
    *,
    source_label: str = "<memory>",
    registry_catalog: Optional[Dict[str, Dict[str, Dict[str, Any]]]] = None,
    advisory_feed: Optional[Sequence[Dict[str, Any]]] = None,
    intel_db_path: Optional[str] = None,
    use_intel_db: bool = True,
    source_files: Optional[Dict[str, str]] = None,
    package_metadata: Any = None,
    registry_snapshot: Any = None,
    baseline_dependencies: Any = None,
    sbom_documents: Optional[Sequence[Any]] = None,
    registry_live: Any = None,
    include_test_fixtures: bool = False,
    supply_corpus: Any = None,
    supply_activity_aggregates: Any = None,
    supply_baseline_snapshot: Any = None,
    supply_current_snapshot: Any = None,
) -> SupplyChainResult:
    """Analyze an in-memory mapping of `{relative_path: text_content}`.

    Wave 3 provided-data inputs (all offline): ``source_files`` (source
    tree for reachability; auto-collected from ``files`` when omitted),
    ``package_metadata`` (registry/provenance records),
    ``registry_snapshot`` (offline public-registry snapshot for
    typosquat/confusion), ``baseline_dependencies`` (previous lockfile
    state for poisoning drift), ``sbom_documents`` (CycloneDX/SPDX/VEX
    dicts or JSON text; auto-detected in ``files``), and
    ``registry_live`` (``RegistryLiveConfig``/dict; disabled and
    dry-run by default, fail-closed without allowlist+authorized).

    Wave 30 provided-data inputs (all offline, corpus-seeded):
    ``supply_corpus`` (package/registry/build-artifact/SBOM
    snapshot exports), ``supply_activity_aggregates``
    (download/install/publish aggregates), and
    ``supply_baseline_snapshot``/``supply_current_snapshot`` for
    the snapshot differential (``app.supply_diff``).  The same
    bundle may instead arrive as a JSON file inside ``files``
    (``supply_corpus``/``package_snapshots``/
    ``supply_activity_aggregates``/``baseline_snapshot``/
    ``current_snapshot`` keys).  Bundle findings merge additively
    with dedup; base findings are untouched, aggregates are
    provided data and never VERIFIED, and no registry call is
    made and no credential used.
    """
    if len(files) > _MAX_FILES:
        files = dict(sorted(files.items())[:_MAX_FILES])
    result = SupplyChainResult(
        source_dir=source_label, files_scanned=len(files),
        include_test_fixtures=bool(include_test_fixtures))
    npmrc_infos: List[Dict[str, Any]] = []
    declared_npm: Dict[str, Tuple[str, str, bool, bool]] = {}
    locked_npm: Dict[str, str] = {}
    npm_manifest_file = ""
    npm_manifests: List[Tuple[str, Dict[str, Any],
                              Dict[str, Tuple[str, str, bool, bool]]]] = []
    npm_lock_dirs: Set[str] = set()
    project_name = "application"
    project_version = "0.0.0"
    registries: Set[str] = set()

    def _dir_of(path: str) -> str:
        norm = path.replace("\\", "/")
        return norm.rsplit("/", 1)[0] if "/" in norm else ""

    gomod_requires: Dict[str, Set[Tuple[str, str]]] = {}
    cargo_lock_dirs: Set[str] = set()
    for _rp, _content in files.items():
        _base = _rp.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if _base == "go.mod":
            gomod_requires[_dir_of(_rp)] = \
                _parse_go_mod_requires(_content)
        elif _base == "cargo.lock":
            cargo_lock_dirs.add(_dir_of(_rp))

    for rel_path, content in sorted(files.items()):
        if len(content) > _MAX_FILE_BYTES:
            content = content[:_MAX_FILE_BYTES]
        canon = _canonical_filename(rel_path)
        if canon not in _KNOWN_FILES:
            continue
        if not include_test_fixtures and is_fixture_path(rel_path):
            # Planted detector-fixture manifests are not headline
            # findings; source files stay collected for reachability.
            result.excluded_test_fixture_files.append(rel_path)
            continue
        result.files_matched.append(rel_path)
        if canon in ("package-lock.json", "npm-shrinkwrap.json",
                     "yarn.lock", "pnpm-lock.yaml"):
            _norm = rel_path.replace("\\", "/")
            npm_lock_dirs.add(_norm.rsplit("/", 1)[0]
                              if "/" in _norm else "")
        if canon == "package.json":
            meta, decl = _parse_package_json(rel_path, content)
            if meta.get("name") and project_name == "application":
                project_name = meta["name"]
                project_version = meta.get("version") or "0.0.0"
            declared_npm.update(decl)
            npm_manifests.append((rel_path, meta, decl))
            if not npm_manifest_file:
                npm_manifest_file = rel_path
        elif canon in ("package-lock.json", "npm-shrinkwrap.json"):
            p_deps, p_locked, p_regs = _parse_package_lock(rel_path, content, result.issues)
            result.dependencies.extend(p_deps)
            locked_npm.update(p_locked)
            registries.update(p_regs)
        elif canon == "yarn.lock":
            y_deps, y_regs = _parse_yarn_lock(rel_path, content, result.issues)
            result.dependencies.extend(y_deps)
            registries.update(y_regs)
        elif canon == "pnpm-lock.yaml":
            pn_deps, pn_regs = _parse_pnpm_lock(rel_path, content, result.issues)
            result.dependencies.extend(pn_deps)
            registries.update(pn_regs)
        elif canon == ".npmrc":
            info = _parse_npmrc(rel_path, content)
            npmrc_infos.append(info)
            if info["default_registry"]:
                reg = _extract_registry_base(info["default_registry"][0])
                if reg:
                    registries.add(reg)
            for _scope, (s_url, _ln) in info["scoped_registries"].items():
                reg = _extract_registry_base(s_url)
                if reg:
                    registries.add(reg)
        elif canon == "requirements.txt":
            r_deps, r_regs = _parse_requirements_txt(rel_path, content, result.issues)
            result.dependencies.extend(r_deps)
            registries.update(r_regs)
        elif canon == "pip.conf":
            registries.update(_parse_pip_conf(rel_path, content, result.issues))
        elif canon == "pipfile.lock":
            pf_deps, pf_regs = _parse_pipfile_lock(rel_path, content, result.issues)
            result.dependencies.extend(pf_deps)
            registries.update(pf_regs)
        elif canon == "poetry.lock":
            po_deps, po_regs = _parse_poetry_lock(rel_path, content, result.issues)
            result.dependencies.extend(po_deps)
            registries.update(po_regs)
        elif canon == "composer.lock":
            c_deps, c_regs = _parse_composer_lock(rel_path, content, result.issues)
            result.dependencies.extend(c_deps)
            registries.update(c_regs)
        elif canon == "gemfile.lock":
            g_deps, g_regs = _parse_gemfile_lock(rel_path, content, result.issues)
            result.dependencies.extend(g_deps)
            registries.update(g_regs)
        elif canon == "go.sum":
            result.dependencies.extend(_parse_go_sum(
                rel_path, content, result.issues,
                required=gomod_requires.get(_dir_of(rel_path))))
        elif canon == "cargo.lock":
            result.dependencies.extend(_parse_cargo_lock(rel_path, content, result.issues))
        elif canon == "cargo.toml":
            result.dependencies.extend(_parse_cargo_toml(
                rel_path, content, result.issues,
                has_lock=_dir_of(rel_path) in cargo_lock_dirs))
        elif canon == "gemspec":
            result.dependencies.extend(_parse_gemspec(
                rel_path, content, result.issues))
        elif canon == "pom.xml":
            result.dependencies.extend(_parse_pom_xml(rel_path, content))
        elif canon == "pyproject.toml":
            result.dependencies.extend(
                _parse_pyproject_toml(rel_path, content, result.issues))
        elif canon == "setup.py":
            setup_deps = _parse_setup_py(rel_path, content,
                                         result.issues)
            if not setup_deps and not re.search(
                    r"install_requires|extras_require|setup_requires",
                    content):
                # A module that merely shares the name (no setup()
                # dependency declaration) is not a manifest.
                result.files_matched.remove(rel_path)
            result.dependencies.extend(setup_deps)

    # If only package.json exists without a lockfile, still populate dependencies for SBOM / vuln checks
    if declared_npm and not any(d.ecosystem == "npm" for d in result.dependencies):
        for pkg, (spec, _sec, is_dev, is_opt) in sorted(declared_npm.items()):
            m = re.match(r"^[\^~>=<]*\s*(\d+(?:\.\d+){1,2}(?:-[0-9A-Za-z.\-]+)?)$", spec)
            ver = m.group(1) if m else ""
            result.dependencies.append(Dependency(
                name=pkg, version=ver, ecosystem="npm", source_file=npm_manifest_file,
                direct=True, dev=is_dev, optional=is_opt, pinned=bool(re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?", spec)),
            ))

    # --- Wave 3: source tree + SBOM/VEX ingest (before vuln matching) ---
    collected_source: Dict[str, str] = {}
    auto_sbom: List[Any] = []
    for rel_path, content in sorted(files.items()):
        canon = _canonical_filename(rel_path)
        if canon in _KNOWN_FILES:
            continue
        lower = rel_path.replace("\\", "/").lower()
        if lower.endswith(_SOURCE_EXTS_W3) or lower.rsplit("/", 1)[-1] == "go.mod":
            collected_source[rel_path] = content[:512_000]
        elif _is_sbom_file(rel_path, content):
            auto_sbom.append(content)
    if source_files:
        for rel_path, content in list(source_files.items())[:2000]:
            collected_source[str(rel_path)] = str(content or "")[:512_000]
    sbom_docs = list(sbom_documents or []) + auto_sbom
    ingest = ingest_sbom(sbom_docs) if sbom_docs else None
    wave3_findings: List[Wave3Finding] = []
    dep_edges: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
    if ingest is not None:
        result.errors.extend(ingest.errors)
        wave3_findings.extend(ingest.findings)
        dep_edges = {k: set(v) for k, v in ingest.edges.items()}
        existing = {(d.ecosystem.lower(),
                     _wave3_norm_name(d.ecosystem, d.name), d.version): d
                    for d in result.dependencies}
        for comp in ingest.components:
            key = (comp["ecosystem"],
                   _wave3_norm_name(comp["ecosystem"], comp["name"]),
                   comp.get("version") or "")
            if key in existing:
                dep = existing[key]
                if not dep.hashes and comp.get("hashes"):
                    dep.hashes = list(comp["hashes"])
                if not dep.group and comp.get("group"):
                    dep.group = comp["group"]
                continue
            dep = Dependency(
                name=comp["name"], version=comp.get("version") or "",
                ecosystem=comp["ecosystem"],
                source_file=comp.get("source_file") or "sbom",
                group=comp.get("group") or "",
                purl=comp.get("purl") or "",
                hashes=list(comp.get("hashes") or []),
                extra={"sbom_ingest": True})
            result.dependencies.append(dep)
            existing[key] = dep
        result.sbom_ingest = {
            "documents": ingest.documents,
            "components": len(ingest.components),
            "vex_statements": len(ingest.vex),
        }
    # Dependency graph edges from lockfile dependency lists too.
    for dep in result.dependencies:
        for child in dep.dependencies or []:
            dep_edges.setdefault(
                (dep.ecosystem.lower(),
                 _wave3_norm_name(dep.ecosystem, dep.name)), set()).add(
                (dep.ecosystem.lower(),
                 _wave3_norm_name(dep.ecosystem, child)))

    _check_npm_dependency_confusion(result.issues, npmrc_infos, result.dependencies, declared_npm, registries)
    _check_manifest_lockfile_drift(result.issues, declared_npm, locked_npm, npm_manifest_file)
    _check_npm_range_unpinned(result.issues, npm_manifests, npm_lock_dirs)
    if registry_catalog:
        _check_registry_catalog_overlap(result.issues, result.dependencies, registries, registry_catalog)

    vuln_issues = match_offline_vulnerabilities(
        result.dependencies,
        advisory_feed=advisory_feed,
        intel_db_path=intel_db_path,
        use_intel_db=use_intel_db,
    )
    result.issues.extend(vuln_issues)

    # --- Wave 3: VEX, reachability, provenance, snapshot, live rails ---
    metadata_records = normalize_metadata(package_metadata) \
        if package_metadata else []
    metadata_by_key = metadata_index(metadata_records)
    deps_by_key: Dict[Tuple[str, str], List[Dependency]] = {}
    for dep in result.dependencies:
        deps_by_key.setdefault(
            (dep.ecosystem.lower(),
             _wave3_norm_name(dep.ecosystem, dep.name)), []).append(dep)

    if ingest is not None:
        known_vulns = {(i.vuln_id, i.ecosystem.lower(),
                        _wave3_norm_name(i.ecosystem, i.package))
                       for i in vuln_issues}
        for declared in ingest.declared_vulns:
            dkey = (declared["vuln_id"], declared["ecosystem"],
                    _wave3_norm_name(declared["ecosystem"],
                                     declared["package"]))
            if dkey not in known_vulns and declared["package"]:
                wave3_findings.append(Wave3Finding(
                    kind="supply_chain.sbom_vulnerable_component",
                    title="SBOM/VEX declares a vulnerable component",
                    description=f"SBOM declares {declared['vuln_id']} "
                                f"affecting {declared['package']}.",
                    severity="MEDIUM", cwe="CWE-1104",
                    file_path=declared.get("source_file") or "sbom",
                    package=declared["package"],
                    ecosystem=declared["ecosystem"],
                    evidence=declared["vuln_id"], tier="simulated",
                    remediation="Upgrade the affected component or "
                                "record a justified VEX statement."))
        for stmt in ingest.vex:
            status = str(stmt.get("status") or "").lower()
            justified = bool(stmt.get("justification")
                             or stmt.get("impact_statement"))
            matched = [i for i in vuln_issues
                       if (not stmt.get("vuln_id")
                           or i.vuln_id == stmt["vuln_id"]
                           or stmt["vuln_id"] in (i.aliases or []))
                       and _wave3_norm_name(i.ecosystem, i.package)
                       == _wave3_norm_name(stmt.get("ecosystem")
                                           or i.ecosystem,
                                           stmt.get("package") or "")]
            if status in ("not_affected", "false_positive"):
                if not justified:
                    wave3_findings.append(Wave3Finding(
                        kind="supply_chain.vex_not_affected_unjustified",
                        title="VEX not_affected without justification",
                        description=f"VEX claims {stmt.get('package')} "
                                    f"is not affected by "
                                    f"{stmt.get('vuln_id') or 'a vuln'} "
                                    "without justification/impact "
                                    "statement; not applied.",
                        severity="MEDIUM", cwe="CWE-1104",
                        file_path=stmt.get("source_file") or "vex",
                        package=str(stmt.get("package") or ""),
                        ecosystem=str(stmt.get("ecosystem") or ""),
                        evidence=str(stmt.get("vuln_id") or ""),
                        tier="simulated",
                        remediation="Add a justification/impact "
                                    "statement or treat as applicable."))
                else:
                    for issue in matched:
                        issue.severity = _shift_severity(
                            issue.severity, -1, floor=Severity.LOW)
                        issue.metadata["vex"] = {
                            "status": "not_affected",
                            "justification": stmt.get("justification"),
                            "impact_statement":
                                stmt.get("impact_statement")}
            elif status == "affected":
                for issue in matched:
                    issue.metadata["vex"] = {"status": "affected"}

    vuln_dicts = []
    func_map = _advisory_functions(advisory_feed)
    for issue in vuln_issues:
        eco = issue.ecosystem.lower()
        norm = _wave3_norm_name(eco, issue.package)
        funcs = func_map.get((eco, norm, issue.vuln_id)) \
            or func_map.get((eco, norm, "")) or []
        rec_meta = metadata_by_key.get((eco, norm)) or {}
        if not funcs and rec_meta.get("vulnerable_functions"):
            funcs = [str(f) for f in rec_meta["vulnerable_functions"]]
        vuln_dicts.append({"ecosystem": eco, "package": issue.package,
                           "version": issue.version,
                           "vuln_id": issue.vuln_id, "functions": funcs})

    if collected_source and vuln_issues:
        graph = ImportGraph(collected_source)
        records = triage_reachability(graph, vuln_dicts,
                                      result.dependencies,
                                      metadata_by_key, dep_edges)
        result.reachability = records
        for issue, rec in zip(vuln_issues, records):
            issue.metadata["reachability"] = rec
            chain = " -> ".join(rec.get("chain") or [])
            if rec["status"] == "reachable":
                issue.severity = _shift_severity(issue.severity, 1)
                issue.confidence = "LIKELY"
                kind = "supply_chain.vuln_reachable"
                sev = issue.severity.value
            elif rec["status"] == "unreachable":
                issue.severity = _shift_severity(
                    issue.severity, -2, floor=Severity.LOW)
                kind = "supply_chain.vuln_unreachable_downgraded"
                sev = "LOW"
            else:
                kind = "supply_chain.vuln_reachability_unknown"
                sev = "INFO"
            wave3_findings.append(Wave3Finding(
                kind=kind,
                title=f"{issue.vuln_id or 'Vulnerability'} in "
                      f"{issue.package}: {rec['status']}",
                description=f"Reachability triage for "
                            f"{issue.package}@{issue.version}: "
                            f"{rec['reason']}. The vulnerability "
                            "finding is retained"
                            + (" and escalated." if rec["status"]
                               == "reachable" else
                               " and downgraded." if rec["status"]
                               == "unreachable" else " unchanged."),
                severity=sev, confidence="POSSIBLE", cwe="CWE-1104",
                file_path=issue.file_path, package=issue.package,
                version=issue.version, ecosystem=issue.ecosystem,
                evidence=chain[:400] or rec["reason"],
                remediation="Upgrade the dependency; prioritise "
                            "reachable findings.",
                tier="simulated",
                metadata={"reachability": rec,
                          "vuln_id": issue.vuln_id}))

    if metadata_records:
        wave3_findings.extend(check_metadata(metadata_records,
                                             deps_by_key))
    if baseline_dependencies or metadata_records:
        wave3_findings.extend(check_lockfile_poisoning(
            result.dependencies, baseline_dependencies, metadata_by_key))
    if registry_snapshot:
        wave3_findings.extend(check_registry_snapshot(
            result.dependencies, registry_snapshot, metadata_by_key))
    if collected_source:
        wave3_findings.extend(check_vendored(
            collected_source, vuln_dicts, result.dependencies,
            metadata_by_key))
    if registry_live is not None:
        live_findings, live_meta = run_registry_live(
            result.dependencies, metadata_by_key, registry_live)
        wave3_findings.extend(live_findings)
        result.registry_live = live_meta

    seen_wave3: Set[Tuple[str, str, str, str, str]] = set()
    for finding in wave3_findings:
        sig = (finding.kind, finding.package, finding.version,
               finding.file_path, finding.evidence)
        if sig in seen_wave3:
            continue
        seen_wave3.add(sig)
        result.issues.append(_wave3_issue(finding))
    # --- Wave 30: corpus discovery + snapshot differential bundle ---
    _bundles = _bundles_from_files(files)
    if supply_corpus is not None or \
            supply_activity_aggregates is not None or \
            supply_baseline_snapshot is not None or \
            supply_current_snapshot is not None:
        _kw_bundle: Dict[str, Any] = {}
        if supply_corpus is not None:
            _kw_bundle["supply_corpus"] = supply_corpus
        if supply_activity_aggregates is not None:
            _kw_bundle["supply_activity_aggregates"] = \
                supply_activity_aggregates
        if supply_baseline_snapshot is not None:
            _kw_bundle["supply_baseline_snapshot"] = \
                supply_baseline_snapshot
        if supply_current_snapshot is not None:
            _kw_bundle["supply_current_snapshot"] = \
                supply_current_snapshot
        _bundles.append(_kw_bundle)
    for _bundle in _bundles:
        _disc, _diff, _extra = _split_bundle(_bundle)
        if _disc:
            result.discovery = _disc
        if _diff:
            result.differential = _diff
        _merge_bundle_findings(result.issues, _extra)
    result.registries = sorted(registries)
    # The same unpinned spec declared in several manifests
    # (requirements.txt + pyproject.toml + setup.py) is one issue,
    # not one per file (dogfood rerun: 14 of 30 unpinned findings
    # were cross-manifest duplicates). Keep the first location and
    # record the rest; a different spec for the same package stays
    # a separate issue.
    deduped_issues: List[SupplyChainIssue] = []
    unpinned_by_spec: Dict[Tuple[str, str, str], SupplyChainIssue] = {}
    for issue in result.issues:
        if issue.kind == "requirements-unpinned" and issue.package:
            key = (issue.ecosystem, issue.package,
                   re.sub(r"\s+", "", issue.evidence).lower())
            kept = unpinned_by_spec.get(key)
            if kept is not None:
                also = kept.metadata.setdefault(
                    "also_declared_in", [])
                loc = f"{issue.file_path}:{issue.line_number}"
                if loc not in also:
                    also.append(loc)
                continue
            unpinned_by_spec[key] = issue
        deduped_issues.append(issue)
    result.issues = deduped_issues
    # A pinned manifest without hashes is ONE issue, not one per
    # package (dogfood: Scrapy's uv-compiled docs/requirements.txt
    # produced 80 MEDIUM 'Missing hash' findings). Small manifests
    # keep per-package findings; >=5 in one file aggregate with the
    # full package list in metadata.
    by_manifest: Dict[Tuple[str, str], List[SupplyChainIssue]] = {}
    for issue in result.issues:
        if issue.kind == "lockfile-missing-integrity":
            by_manifest.setdefault(
                (issue.file_path, issue.ecosystem), []).append(issue)
    aggregated: List[SupplyChainIssue] = []
    collapsed = set()
    for issue in result.issues:
        group = by_manifest.get((issue.file_path, issue.ecosystem), [])
        if issue.kind == "lockfile-missing-integrity" and len(group) >= 5:
            key = (issue.file_path, issue.ecosystem)
            if key in collapsed:
                continue
            collapsed.add(key)
            pkgs = sorted({f"{i.package}=={i.version}" if i.version
                           else i.package for i in group})
            issue.title = (
                f"Missing hashes for {len(group)} pinned "
                f"requirements in {issue.file_path}")
            issue.description = (
                f"{len(group)} pinned requirements in "
                f"{issue.file_path} lack integrity hashes "
                "(--hash=sha256:... / lockfile integrity), so a "
                "compromised or substituted artifact would install "
                "undetected. Packages: " + ", ".join(pkgs[:20])
                + (" ..." if len(pkgs) > 20 else ""))
            issue.metadata["packages"] = pkgs
            issue.metadata["aggregated_count"] = len(group)
            issue.evidence = f"{len(group)} entries without hashes"
        aggregated.append(issue)
    result.issues = aggregated
    for issue in result.issues:
        if is_fixture_path(issue.file_path):
            issue.metadata["fixture"] = True
            issue.metadata["scope"] = "test-fixture"
    for dep in result.dependencies:
        if is_fixture_path(dep.source_file):
            dep.extra["fixture"] = True

    result.sbom_cyclonedx = generate_cyclonedx_sbom(
        result.dependencies,
        issues=result.issues,
        project_name=project_name,
        project_version=project_version,
    )
    result.sbom_spdx = generate_spdx_sbom(
        result.dependencies,
        project_name=project_name,
        project_version=project_version,
    )
    return result


def analyse_supply_chain(
    source_dir: str,
    *,
    registry_catalog: Optional[Dict[str, Dict[str, Dict[str, Any]]]] = None,
    advisory_feed: Optional[Sequence[Dict[str, Any]]] = None,
    intel_db_path: Optional[str] = None,
    use_intel_db: bool = True,
    source_files: Optional[Dict[str, str]] = None,
    package_metadata: Any = None,
    registry_snapshot: Any = None,
    baseline_dependencies: Any = None,
    sbom_documents: Optional[Sequence[Any]] = None,
    registry_live: Any = None,
    include_test_fixtures: bool = False,
    supply_corpus: Any = None,
    supply_activity_aggregates: Any = None,
    supply_baseline_snapshot: Any = None,
    supply_current_snapshot: Any = None,
) -> SupplyChainResult:
    """Scan a local directory offline (manifests/lockfiles plus, for
    Wave 3 reachability/SBOM ingest, bounded source and SBOM files)."""
    root = Path(source_dir or "").expanduser()
    if not root.exists():
        res = SupplyChainResult(source_dir=str(root))
        res.errors.append(f"source directory does not exist: {root}")
        return res

    files: Dict[str, str] = {}
    if root.is_file():
        candidates = [root]
        base = root.parent
    else:
        candidates = []
        base = root
        source_count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            # vendor/third_party stay walkable (bounded) so vendored
            # copies are visible; other heavy dirs remain skipped.
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in _SKIP_DIRS or d in ("vendor", "third_party"))
            for fn in sorted(filenames):
                lower = fn.lower()
                if _canonical_filename(fn) in _KNOWN_FILES:
                    if len(candidates) < _MAX_FILES:
                        candidates.append(Path(dirpath) / fn)
                elif lower.endswith(_SOURCE_EXTS_W3) or lower == "go.mod" \
                        or any(tok in lower for tok in
                               ("sbom", "vex", ".cdx.", ".spdx.")) \
                        or (lower.endswith(".json") and any(
                            tok in lower for tok in
                            ("supply", "corpus", "snapshot",
                             "bundle"))):
                    if source_count < _MAX_FILES:
                        candidates.append(Path(dirpath) / fn)
                        source_count += 1
            if len(candidates) >= _MAX_FILES * 2:
                dirnames[:] = []
                break

    for path in candidates[:_MAX_FILES * 2]:
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        try:
            rel = str(path.relative_to(base)).replace("\\", "/")
        except ValueError:
            rel = str(path).replace("\\", "/")
        files[rel] = raw.decode("utf-8", errors="ignore")

    return analyse_supply_chain_files(
        files,
        source_label=str(root),
        registry_catalog=registry_catalog,
        advisory_feed=advisory_feed,
        source_files=source_files,
        package_metadata=package_metadata,
        registry_snapshot=registry_snapshot,
        baseline_dependencies=baseline_dependencies,
        sbom_documents=sbom_documents,
        registry_live=registry_live,
        intel_db_path=intel_db_path,
        use_intel_db=use_intel_db,
        include_test_fixtures=include_test_fixtures,
        supply_corpus=supply_corpus,
        supply_activity_aggregates=supply_activity_aggregates,
        supply_baseline_snapshot=supply_baseline_snapshot,
        supply_current_snapshot=supply_current_snapshot,
    )
