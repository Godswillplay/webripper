"""Container image / SBOM + RBAC path-graph lane (Wave 2, lane B).

Offline analysis of *provided data only*: image config / ``docker
inspect`` JSON, OCI image-layout listings (index/manifest/config
blobs), docker-save listings and tar member listings, layer file
listings, package-manager listings found in provided files
(dpkg/apk/pip/npm), Kubernetes RBAC/NetworkPolicy/workload manifests,
and operator-provided advisory data.  Nothing is fetched, no registry,
daemon or cluster is contacted, no layer is extracted to disk (tar
members are listed in memory, bounded; only small JSON/package-db
members are read).

Depth beyond ``app.container_k8s`` (manifest audit): package inventory
extraction with CycloneDX SBOM emission and a CVE-match hook reusing
``app.supply_chain``'s public API (``Dependency``,
``generate_cyclonedx_sbom``, ``match_offline_vulnerabilities`` with the
bundled intel DB disabled -- provided advisories plus the curated
offline table only), a transitive RBAC escalation graph on
``app.graph_engine.Graph`` (subjects -> bindings -> roles ->
capabilities -> cluster-admin, including can-run-as / impersonate /
token edges into service accounts), Pod Security Standards
baseline/restricted simulation, and NetworkPolicy egress-to-metadata
analysis that honours ``except`` blocks and default-deny policies.

Tiering: config/listing facts are ``observed``; escalation paths, PSS
admission outcomes and metadata reachability are ``simulated`` (shown
from the definitions, not executed).  Absence findings (no User set,
no package inventory, dangling role reference, no egress policy) are
``POSSIBLE``: a partial export can explain an absence.  Nothing here
is ever VERIFIED.  Secret values are redacted from all evidence.
Deterministic: sorted output, fixed SBOM timestamp derivation, and an
EOL table snapshotted at 2026-01-01 (no wall clock).
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import re
import tarfile
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _forensics_redact
from .graph_engine import Graph
from .models import Finding, ScanResult, Severity
from .supply_chain import (
    Dependency,
    build_purl,
    generate_cyclonedx_sbom,
    match_offline_vulnerabilities,
    normalize_package_name,
)
from .templates.yaml_loader import YamlParseError, load_yaml

MAX_FINDINGS = 1000
MAX_FILES = 500
MAX_WALK_DIRS = 5000
MAX_FILE_BYTES = 4_000_000
MAX_TEXT_CHARS = 2_000_000
MAX_LISTING_PATHS = 20_000
MAX_PACKAGES = 20_000
MAX_DOCS = 5_000
MAX_WALK_NODES = 200_000
MAX_TAR_BYTES = 256_000_000
MAX_TAR_MEMBERS = 50_000
MAX_MEMBER_READ = 4_000_000
EVIDENCE_CHARS = 400

CATEGORY = "container_image"

CHECK_IDS = (
    "container_image.layer_secret_file",
    "container_image.env_secret",
    "container_image.label_secret",
    "container_image.history_secret",
    "container_image.history_curl_pipe_shell",
    "container_image.root_user",
    "container_image.sensitive_exposed_port",
    "container_image.base_image_eol",
    "container_image.base_image_unpinned",
    "container_image.package_inventory_absent",
    "container_image.vulnerable_package",
    "container_image.rbac_cluster_admin_path",
    "container_image.rbac_wildcard",
    "container_image.rbac_impersonate",
    "container_image.rbac_bind_escalate",
    "container_image.rbac_pods_create",
    "container_image.rbac_pods_exec",
    "container_image.rbac_secrets_read",
    "container_image.rbac_sa_token_create",
    "container_image.rbac_anonymous_subject",
    "container_image.rbac_dangling_binding",
    "container_image.pss_baseline_violation",
    "container_image.pss_restricted_violation",
    "container_image.netpol_metadata_egress",
    "container_image.netpol_no_egress_policy",
)

_REMEDIATION = {
    "image": "Rebuild the image without secrets in layers/env/labels/"
             "history, run as a non-root user, pin the base image by "
             "digest on a supported release, and rotate any exposed "
             "credential.",
    "packages": "Upgrade the package to the fixed version (or rebuild "
                "on a current base image) and re-scan the SBOM.",
    "rbac": "Scope verbs/resources/resourceNames to the minimum, "
            "prefer namespaced Roles, and remove impersonate/bind/"
            "escalate, wildcard, pods-create/exec, secrets-read and "
            "token-create grants that are not strictly required.",
    "pss": "Meet the restricted profile: runAsNonRoot, "
           "allowPrivilegeEscalation=false, drop ALL capabilities, "
           "RuntimeDefault seccomp, no privileged/host namespaces/"
           "hostPath.",
    "netpol": "Default-deny egress per namespace, allow only required "
              "destinations/ports, and except the cloud metadata "
              "addresses (169.254.169.254/32, fd00:ec2::254/128).",
}

_SECRET_NAME_RE = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|client[_-]?secret|auth[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|session[_-]?key)")
_SECRET_NAME_SUFFIX_OK = ("_FILE", "_PATH", "_DIR", "_NAME", "_ID", "_URL",
                          "_ENDPOINT", "_HOST")
_SECRET_VALUE_RES = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
               r"[A-Za-z0-9_-]{5,}\b"),
)
_PLACEHOLDERS = {
    "", "null", "none", "changeme", "change-me", "example", "placeholder",
    "redacted", "xxx", "xxxx", "todo", "your-secret", "your_secret",
    "insert-here", "not-set", "unset", "default", "true", "false",
}
_SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 2375: "Docker daemon (plaintext)",
    2376: "Docker daemon (TLS)", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 6443: "Kubernetes API", 9200: "Elasticsearch",
    10250: "kubelet", 11211: "memcached", 27017: "MongoDB",
    2379: "etcd", 2380: "etcd peer", 8500: "Consul",
    15672: "RabbitMQ mgmt", 11211: "memcached",
}

_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w.-]{0,48}?(?:password|passwd|pwd|secret|token|"
    r"api[_-]?key|credential|private[_-]?key)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"'\]]+)")
_REF_VALUE_RE = re.compile(
    r"(?i)^(?:\$\{\{\s*secrets\.|credentials\(|\$\(|\$\{|vault:|"
    r"secretref|keyvault|masked|redacted|\[redacted\]|\*\*\*)")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secret values (not references) and bound length."""
    text = str(value or "")[:65536]

    def _sub(m: "re.Match[str]") -> str:
        if _REF_VALUE_RE.match(m.group(3).strip("\"'")):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}[redacted]"

    text = _SECRET_KV_RE.sub(_sub, text)
    return _forensics_redact(text, max_chars)


def _is_placeholder(value: str) -> bool:
    text = str(value or "").strip().strip("'\"")
    if text.lower() in _PLACEHOLDERS:
        return True
    return text.startswith(("$", "{{", "<")) or "${" in text


def _looks_like_secret(name: str, value: Any) -> bool:
    if value is None or isinstance(value, (dict, list)):
        return False
    text = str(value).strip()
    if _is_placeholder(text) or len(text) < 4:
        return False
    nm = str(name or "")
    if _SECRET_NAME_RE.search(nm) and not nm.upper().endswith(
            _SECRET_NAME_SUFFIX_OK):
        return True
    return any(rx.search(text) for rx in _SECRET_VALUE_RES)


def _secret_shape(text: str) -> bool:
    return any(rx.search(text or "") for rx in _SECRET_VALUE_RES)


# --------------------------------------------------------------------------
# Finding plumbing
# --------------------------------------------------------------------------

_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finding(sev: Severity, area: str, check: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", tier: str = "observed",
             source: str = "", extra: Optional[Dict[str, Any]] = None
             ) -> Finding:
    check_id = f"container_image.{check}"
    metadata: Dict[str, Any] = {
        "tier": tier, "mode_lane": CATEGORY, "check_id": check_id,
        "kind": check_id, "area": area, "source": source,
    }
    if extra:
        metadata.update(extra)
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence),
                   file_path=source, confidence=confidence,
                   metadata=metadata, tier=tier,
                   remediation=_REMEDIATION.get(area, _REMEDIATION["image"]))


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("check_id"), f.file_path, f.title, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                            str(f.metadata.get("check_id")),
                            f.file_path, f.title, f.evidence))
    return out[:MAX_FINDINGS]


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)[:MAX_DOCS]
    return [value]


def _as_str_list(value: Any) -> List[str]:
    return [str(v) for v in _as_list(value) if v is not None]


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return False


# --------------------------------------------------------------------------
# Package inventory extraction (dpkg / apk / pip / npm listings)
# --------------------------------------------------------------------------

_ECO_ALIASES = {
    "debian": "deb", "ubuntu": "deb", "dpkg": "deb", "deb": "deb",
    "alpine": "apk", "apk": "apk", "pypi": "pypi", "pip": "pypi",
    "python": "pypi", "npm": "npm", "node": "npm",
}


def _norm_eco(eco: Any) -> str:
    text = str(eco or "generic").strip().lower().split(":")[0]
    return _ECO_ALIASES.get(text, text or "generic")


def _pkg(name: str, version: str, eco: str, source: str) -> Optional[Dict[str, Any]]:
    name = str(name or "").strip()
    version = str(version or "").strip().strip("'\"")
    if not name or len(name) > 256 or len(version) > 128:
        return None
    eco = _norm_eco(eco)
    if eco == "deb":
        name = name.split(":")[0]  # strip :amd64 arch qualifier
    display = normalize_package_name(eco, name) if eco in (
        "pypi", "npm") else name
    return {
        "name": display, "version": version, "ecosystem": eco,
        "purl": build_purl(eco, display, version),
        "source_file": source,
    }


def _dedupe_packages(packages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for p in packages:
        key = (p["ecosystem"], p["name"].lower(), p["version"])
        seen.setdefault(key, p)
    out = [seen[k] for k in sorted(seen)]
    return out[:MAX_PACKAGES]


_DPKG_STATUS_RE = re.compile(
    r"(?m)^Package:\s*(\S+)\s*\n(?:^[A-Za-z-]+:.*\n)*?^Version:\s*(\S+)",
    )
_DPKG_LIST_RE = re.compile(
    r"(?m)^ii\s+([A-Za-z0-9][A-Za-z0-9+._:-]*)\s+(\S+)\s+\S+\s")
_APK_DB_RE = re.compile(r"(?m)^P:(\S+)\s*\nV:(\S+)")
_APK_LIST_RE = re.compile(
    r"(?m)^([A-Za-z0-9][A-Za-z0-9+._-]*?)-(\d[0-9A-Za-z.]*-r\d+)"
    r"(?:\s|$)")
_PIP_FREEZE_RE = re.compile(
    r"(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([0-9][^\s;]*)")
_NPM_TREE_RE = re.compile(
    r"(?m)^[│├└─\s]*(@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|"
    r"[A-Za-z0-9][A-Za-z0-9._-]*)@(\d[^\s]*)\s*$")


def _packages_from_text(text: str, source: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    text = text[:MAX_TEXT_CHARS]
    for m in _DPKG_STATUS_RE.finditer(text):
        p = _pkg(m.group(1), m.group(2), "deb", source)
        if p:
            out.append(p)
    for m in _DPKG_LIST_RE.finditer(text):
        p = _pkg(m.group(1), m.group(2), "deb", source)
        if p:
            out.append(p)
    for m in _APK_DB_RE.finditer(text):
        p = _pkg(m.group(1), m.group(2), "apk", source)
        if p:
            out.append(p)
    # apk info -v / apk list lines (only when not already a db stanza);
    # require the -rN revision suffix so plain words never match.
    for m in _APK_LIST_RE.finditer(text):
        p = _pkg(m.group(1), m.group(2), "apk", source)
        if p:
            out.append(p)
    for m in _PIP_FREEZE_RE.finditer(text):
        p = _pkg(m.group(1), m.group(2), "pypi", source)
        if p:
            out.append(p)
    # pip list table: header then rows of exactly name + version
    lines = text.splitlines()
    for i, line in enumerate(lines[:50]):
        if re.match(r"\s*Package\s+Version\s*$", line):
            for row in lines[i + 1:i + 5000]:
                m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s+"
                             r"(\d[^\s]*)\s*$", row)
                if m:
                    p = _pkg(m.group(1), m.group(2), "pypi", source)
                    if p:
                        out.append(p)
                elif row.strip() and not set(row.strip()) <= {"-", " "}:
                    break
            break
    for m in _NPM_TREE_RE.finditer(text):
        p = _pkg(m.group(1), m.group(2), "npm", source)
        if p:
            out.append(p)
    return out


def _packages_from_npm_tree(node: Any, source: str,
                            out: List[Dict[str, Any]], depth: int = 0
                            ) -> None:
    """npm ls --json / package-lock-ish dependency trees."""
    if depth > 32 or len(out) > MAX_PACKAGES or not isinstance(node, dict):
        return
    deps = node.get("dependencies")
    if isinstance(deps, dict):
        for name, entry in list(deps.items())[:MAX_PACKAGES]:
            if isinstance(entry, dict):
                version = str(entry.get("version") or "")
                if version:
                    p = _pkg(str(name), version, "npm", source)
                    if p:
                        out.append(p)
                _packages_from_npm_tree(entry, source, out, depth + 1)
            elif isinstance(entry, str) and re.match(r"^\d", entry):
                p = _pkg(str(name), entry, "npm", source)
                if p:
                    out.append(p)
    packages = node.get("packages")  # package-lock v2/v3
    if isinstance(packages, dict):
        for key, entry in list(packages.items())[:MAX_PACKAGES]:
            if not key or not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or
                       str(key).rsplit("node_modules/", 1)[-1])
            version = str(entry.get("version") or "")
            if name and version:
                p = _pkg(name, version, "npm", source)
                if p:
                    out.append(p)


def _packages_from_structured(data: Any, source: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        _packages_from_npm_tree(data, source, out)
        raw = data.get("packages")
        if isinstance(raw, list):
            for entry in raw[:MAX_PACKAGES]:
                if isinstance(entry, dict) and entry.get("name"):
                    p = _pkg(str(entry["name"]),
                             str(entry.get("version") or ""),
                             str(entry.get("ecosystem")
                                 or entry.get("type") or "generic"),
                             str(entry.get("source_file") or source))
                    if p:
                        out.append(p)
        elif isinstance(raw, dict) and not any(
                "node_modules/" in str(k) for k in list(raw)[:5]):
            for name, version in list(raw.items())[:MAX_PACKAGES]:
                if isinstance(version, (str, int, float)):
                    p = _pkg(str(name), str(version),
                             str(data.get("ecosystem") or "generic"), source)
                    if p:
                        out.append(p)
    elif isinstance(data, list):
        for entry in data[:MAX_PACKAGES]:
            if isinstance(entry, dict) and entry.get("name") \
                    and ("version" in entry or "ecosystem" in entry) \
                    and "kind" not in entry:
                p = _pkg(str(entry["name"]),
                         str(entry.get("version") or ""),
                         str(entry.get("ecosystem")
                             or entry.get("type") or "generic"), source)
                if p:
                    out.append(p)
    return out


def extract_packages(data: Any, source: str = "") -> List[Dict[str, Any]]:
    """Extract a package inventory from provided listing data.

    Accepts dpkg status / ``dpkg -l``, apk installed-db / ``apk info
    -v`` / ``apk list``, pip freeze / ``pip list``, npm ls JSON/tree,
    structured ``packages`` lists, or a bundle containing any of those
    (including a ``files`` map with package-db paths).  Returns sorted
    ``{name, version, ecosystem, purl, source_file}`` dicts -- the
    shape ``app.supply_chain.Dependency`` is built from.
    """
    src = source or "provided"
    collector = _Collector()
    collector.add_data(data, src)
    return _dedupe_packages(collector.packages)


# --------------------------------------------------------------------------
# Input collection: normalise every provided shape into one bundle
# --------------------------------------------------------------------------

_IMAGE_CONFIG_KEYS = {
    "Env", "Entrypoint", "Cmd", "ExposedPorts", "User", "Labels",
    "WorkingDir", "Volumes", "Healthcheck", "OnBuild", "Shell",
}
_K8S_KINDS_HINT = {
    "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding",
    "NetworkPolicy", "Pod", "Deployment", "StatefulSet", "DaemonSet",
    "ReplicaSet", "Job", "CronJob", "ServiceAccount", "Namespace",
    "Service", "ConfigMap", "Secret", "Ingress",
}
_PACKAGE_DB_PATHS = (
    "var/lib/dpkg/status", "lib/apk/db/installed", "etc/os-release",
    "usr/lib/os-release",
)


def _is_k8s_doc(data: Any) -> bool:
    return isinstance(data, dict) and isinstance(data.get("kind"), str) \
        and bool(data.get("kind")) and (
            "apiVersion" in data or "metadata" in data
            or data["kind"] in _K8S_KINDS_HINT)


def _image_config_of(data: Any) -> Optional[Tuple[Dict[str, Any],
                                                  Dict[str, Any]]]:
    if not isinstance(data, dict):
        return None
    for key in ("config", "Config"):
        cfg = data.get(key)
        if isinstance(cfg, dict) and (_IMAGE_CONFIG_KEYS & set(cfg)):
            return data, cfg
    if _IMAGE_CONFIG_KEYS & set(data) and (
            "Env" in data or "Entrypoint" in data
            or "ExposedPorts" in data or "history" in data):
        return data, data
    return None


class _Collector:
    def __init__(self) -> None:
        self.image_configs: List[Tuple[Dict[str, Any], Dict[str, Any],
                                       str]] = []
        self._config_hashes: Set[str] = set()
        self.listings: List[Tuple[List[str], str]] = []
        self.file_contents: List[Tuple[str, str, str]] = []  # path, text, src
        self.packages: List[Dict[str, Any]] = []
        self.k8s_docs: List[Tuple[Dict[str, Any], str]] = []
        self.advisories: List[Dict[str, Any]] = []
        self.image_refs: List[str] = []
        self.os_releases: List[Tuple[Dict[str, str], str]] = []
        self.errors: List[str] = []
        self.sources: List[str] = []
        self.truncated = False
        self.layers = 0
        self._walk_budget = MAX_WALK_NODES

    # -- primitives -------------------------------------------------------

    def _add_config(self, outer: Dict[str, Any], cfg: Dict[str, Any],
                    source: str) -> None:
        try:
            canonical = json.dumps(outer, sort_keys=True, default=str)
        except (TypeError, ValueError, RecursionError):
            canonical = repr(sorted(cfg))[:4096]
        digest = hashlib.sha256(canonical.encode(
            "utf-8", "ignore")).hexdigest()
        if digest in self._config_hashes:
            return
        self._config_hashes.add(digest)
        self.image_configs.append((outer, cfg, source))
        for tag in _as_str_list(outer.get("RepoTags")):
            self.image_refs.append(tag)
        rootfs = outer.get("rootfs")
        if isinstance(rootfs, dict):
            self.layers += len(_as_list(rootfs.get("diff_ids")))

    def _add_listing(self, paths: Sequence[Any], source: str) -> None:
        clean: List[str] = []
        for p in paths:
            if isinstance(p, dict):
                p = p.get("path") or p.get("name") or ""
            text = str(p or "").strip()
            if text:
                clean.append(text[:1024])
            if len(clean) >= MAX_LISTING_PATHS:
                self.truncated = True
                break
        if len(paths) > MAX_LISTING_PATHS:
            self.truncated = True
        if clean:
            self.listings.append((clean, source))
            # node_modules/<pkg>/package.json paths give name-only
            # inventory entries when no content was provided.
            for path in clean:
                m = re.search(
                    r"node_modules/(@[^/]+/[^/]+|[^/]+)/package\.json$",
                    path)
                if m:
                    p = _pkg(m.group(1), "", "npm", source)
                    if p:
                        self.packages.append(p)

    def _add_file_content(self, path: str, text: str, source: str) -> None:
        path = str(path or "")[:1024]
        text = str(text or "")[:MAX_TEXT_CHARS]
        self.file_contents.append((path, text, source))
        self._add_listing([path], source)
        norm = path.lstrip("./")
        if norm.endswith("etc/os-release") or norm.endswith("os-release"):
            fields = dict(re.findall(
                r"(?m)^([A-Z_]+)=\"?([^\"\n]*)\"?\s*$", text))
            if fields.get("ID"):
                self.os_releases.append((fields, source))
            return
        if "node_modules/" in norm and norm.endswith("package.json"):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, dict) and doc.get("name"):
                p = _pkg(str(doc["name"]), str(doc.get("version") or ""),
                         "npm", source)
                if p:
                    self.packages.append(p)
            return
        if any(norm.endswith(suffix) for suffix in _PACKAGE_DB_PATHS) \
                or "dpkg" in norm or "apk" in norm:
            self.packages.extend(_packages_from_text(text, source))

    def _add_k8s(self, doc: Dict[str, Any], source: str) -> None:
        stack = [doc]
        while stack:
            entry = stack.pop()
            if isinstance(entry, dict) \
                    and str(entry.get("kind") or "").endswith("List") \
                    and isinstance(entry.get("items"), list):
                stack.extend(reversed(entry["items"][:MAX_DOCS]))
                continue
            if not _is_k8s_doc(entry):
                continue
            if len(self.k8s_docs) >= MAX_DOCS:
                self.truncated = True
                return
            self.k8s_docs.append((entry, source))

    # -- structured data ----------------------------------------------------

    def add_data(self, data: Any, source: str, depth: int = 0) -> None:
        if depth > 10 or self._walk_budget <= 0:
            if depth > 10:
                self.truncated = True
            return
        self._walk_budget -= 1
        if data is None or isinstance(data, (int, float, bool)):
            return
        if isinstance(data, str):
            self.add_text(data, source)
            return
        if isinstance(data, (list, tuple)):
            items = list(data)
            if items and all(isinstance(x, str) for x in items[:50]):
                # a listing or package-list lines
                self.add_text("\n".join(items[:MAX_LISTING_PATHS]), source)
                if len(items) > MAX_LISTING_PATHS:
                    self.truncated = True
                return
            for item in items[:MAX_DOCS]:
                self.add_data(item, source, depth + 1)
            if len(items) > MAX_DOCS:
                self.truncated = True
            return
        if not isinstance(data, dict):
            self.errors.append(
                f"{source}: unsupported input {type(data).__name__}")
            return

        if _is_k8s_doc(data):
            self._add_k8s(data, source)
            return
        found = _image_config_of(data)
        if found:
            self._add_config(found[0], found[1], source)
            # fall through: the same bundle may carry files/packages
        self.packages.extend(_packages_from_structured(data, source))

        # docker-save manifest.json shape: {"manifest.json": [...], ...}
        manifest = data.get("manifest.json")
        if isinstance(manifest, list):
            for entry in manifest[:100]:
                if isinstance(entry, dict):
                    for tag in _as_str_list(entry.get("RepoTags")):
                        self.image_refs.append(tag)
                    self.layers += len(_as_list(entry.get("Layers")))
        # OCI index / manifest shapes
        manifests = data.get("manifests")
        if isinstance(manifests, list):
            for entry in manifests[:MAX_DOCS]:
                if _is_k8s_doc(entry):
                    self._add_k8s(entry, source)
                elif isinstance(entry, dict):
                    ann = entry.get("annotations")
                    if isinstance(ann, dict):
                        ref = ann.get("org.opencontainers.image.ref.name")
                        if ref:
                            self.image_refs.append(str(ref))
                    for key in ("config_blob", "manifest_blob", "config",
                                "manifest"):
                        if isinstance(entry.get(key), dict):
                            self.add_data(entry[key], source, depth + 1)
        if isinstance(data.get("layers"), list) and isinstance(
                data.get("config"), dict) and "digest" in data["config"]:
            self.layers += len(data["layers"])  # OCI manifest
        for key in ("config_blob", "manifest_blob", "image", "index"):
            if isinstance(data.get(key), (dict, list)):
                self.add_data(data[key], source, depth + 1)
        for key in ("images", "documents", "resources", "k8s",
                    "network_policies", "rbac"):
            if isinstance(data.get(key), (dict, list)):
                self.add_data(data[key], source, depth + 1)
        for key in ("advisories", "advisory_feed", "vulnerabilities"):
            adv = data.get(key)
            if isinstance(adv, list):
                self.advisories.extend(
                    a for a in adv[:MAX_DOCS] if isinstance(a, dict))
        for key in ("base_image", "baseImage", "from", "image_ref",
                    "ref"):
            if isinstance(data.get(key), str) and data[key]:
                self.image_refs.append(str(data[key]))
        # layers with file listings
        layers = data.get("layers")
        if isinstance(layers, list):
            for layer in layers[:1000]:
                if isinstance(layer, dict) and isinstance(
                        layer.get("files"), (list, dict)):
                    self.layers += 1
                    self._add_files(layer["files"], source)
                elif isinstance(layer, list):
                    self.layers += 1
                    self._add_listing(layer, source)
        for key in ("files", "file_contents", "layer_files", "listing",
                    "paths"):
            if isinstance(data.get(key), (list, dict)):
                self._add_files(data[key], source)
        # embedded named JSON members (docker-save bundle dict)
        for key, value in list(data.items())[:200]:
            if isinstance(key, str) and key.endswith(".json") \
                    and isinstance(value, (dict, list)) \
                    and key != "manifest.json":
                self.add_data(value, f"{source}:{key}", depth + 1)

    def _add_files(self, files: Any, source: str) -> None:
        if isinstance(files, dict):
            paths = []
            for path, content in list(files.items())[:MAX_LISTING_PATHS]:
                if isinstance(content, str) and content:
                    self._add_file_content(str(path), content, source)
                elif isinstance(content, dict):
                    self._add_file_content(
                        str(path),
                        str(content.get("content") or ""), source)
                else:
                    paths.append(str(path))
            if len(files) > MAX_LISTING_PATHS:
                self.truncated = True
            self._add_listing(paths, source)
        elif isinstance(files, list):
            paths = []
            for entry in files[:MAX_LISTING_PATHS]:
                if isinstance(entry, dict) and (
                        entry.get("path") or entry.get("name")):
                    path = str(entry.get("path") or entry.get("name"))
                    if isinstance(entry.get("content"), str) \
                            and entry["content"]:
                        self._add_file_content(path, entry["content"],
                                               source)
                    else:
                        paths.append(path)
                elif isinstance(entry, str):
                    paths.append(entry)
            if len(files) > MAX_LISTING_PATHS:
                self.truncated = True
            self._add_listing(paths, source)

    # -- text ---------------------------------------------------------------

    def add_text(self, text: str, source: str) -> None:
        if not isinstance(text, str) or not text.strip():
            return
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS]
            self.truncated = True
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                doc = json.loads(stripped)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)):
                self.add_data(doc, source)
                return
            if source.lower().endswith(".json"):
                self.errors.append(f"{source}: invalid JSON")
                return
        if re.search(r"(?m)^(apiVersion|kind):\s*\S+", text) or \
                source.lower().endswith((".yaml", ".yml")):
            if self._add_yaml(text, source):
                return
        # os-release content
        if re.search(r"(?m)^ID=[\"']?[\w.-]+", text) and \
                "VERSION_ID" in text:
            self._add_file_content("/etc/os-release", text, source)
            return
        # package listings (precise patterns; safe to always try)
        self.packages.extend(_packages_from_text(text, source))
        # path listing lines
        paths = []
        for line in text.splitlines()[:MAX_LISTING_PATHS]:
            candidate = line.strip()
            if candidate and " " not in candidate and (
                    candidate.startswith(("/", "./", "../"))
                    or ("/" in candidate
                        and not candidate.startswith("#"))):
                paths.append(candidate)
        if len(text.splitlines()) > MAX_LISTING_PATHS:
            self.truncated = True
        self._add_listing(paths, source)

    def _add_yaml(self, text: str, source: str) -> bool:
        segments: List[Tuple[str, int]] = []
        current: List[str] = []
        start = 1
        for idx, line in enumerate(text.split("\n"), start=1):
            if re.match(r"^---\s*$", line):
                if any(l.strip() for l in current):
                    segments.append(("\n".join(current), start))
                current, start = [], idx + 1
            else:
                current.append(line)
        if any(l.strip() for l in current):
            segments.append(("\n".join(current), start))
        added = False
        for segment, _start in segments[:MAX_DOCS]:
            try:
                doc = load_yaml(segment)
            except (YamlParseError, RecursionError) as exc:
                self.errors.append(redact_text(
                    f"{source}: YAML parse: {exc}", 200))
                continue
            if isinstance(doc, (dict, list)):
                self.add_data(doc, source)
                added = True
        return added


# --------------------------------------------------------------------------
# Image config / layer analysis
# --------------------------------------------------------------------------

# EOL snapshot 2026-01-01: (repo basename, version prefixes, eol, label).
# Only releases already end-of-life at the snapshot are listed, so the
# result never depends on the wall clock.
_EOL_BASES: Tuple[Tuple[str, Tuple[str, ...], str], ...] = (
    ("debian", ("8", "9", "10", "jessie", "stretch", "buster"),
     "Debian <=10 (buster)"),
    ("ubuntu", ("14.04", "16.04", "18.04", "20.04",
                "trusty", "xenial", "bionic", "focal"),
     "Ubuntu <=20.04 (standard support)"),
    ("centos", ("6", "7", "8"), "CentOS <=8"),
    ("alpine", ("3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14",
                "3.15", "3.16", "3.17", "3.18", "3.19"),
     "Alpine <=3.19"),
    ("python", ("2.7", "3.5", "3.6", "3.7", "3.8", "3.9"),
     "Python <=3.9"),
    ("node", ("10", "12", "14", "16", "18"), "Node.js <=18"),
    ("php", ("5.6", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1"),
     "PHP <=8.1"),
    ("ruby", ("2.5", "2.6", "2.7", "3.0", "3.1"), "Ruby <=3.1"),
    ("golang", ("1.16", "1.17", "1.18", "1.19", "1.20", "1.21", "1.22"),
     "Go <=1.22"),
    ("go", ("1.16", "1.17", "1.18", "1.19", "1.20", "1.21", "1.22"),
     "Go <=1.22"),
)


def _parse_image_ref(ref: str) -> Tuple[str, str, str]:
    """(repository basename, tag, digest)."""
    text = str(ref or "").strip()
    digest = ""
    if "@" in text:
        text, digest = text.split("@", 1)
    last = text.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = text.rsplit(":", 1)
    else:
        repo, tag = text, ""
    return repo.rsplit("/", 1)[-1].lower(), tag.lower(), digest


def _eol_match(repo: str, tag: str) -> Optional[str]:
    for base, prefixes, label in _EOL_BASES:
        if repo != base:
            continue
        for prefix in prefixes:
            if tag == prefix or tag.startswith(prefix + ".") \
                    or tag.startswith(prefix + "-"):
                return label
    return None


def _check_image_ref(findings: List[Finding], ref: str, source: str,
                     *, is_base: bool) -> None:
    ref = str(ref or "").strip()
    if not ref or ref == "scratch" or "$" in ref or "{{" in ref:
        return
    repo, tag, digest = _parse_image_ref(ref)
    label = _eol_match(repo, tag)
    if label:
        findings.append(_finding(
            Severity.MEDIUM, "image", "base_image_eol",
            f"End-of-life base image: {ref} ({label})",
            "The base release no longer receives security updates "
            "(EOL snapshot 2026-01-01); known CVEs in its packages "
            "will not be patched upstream.",
            evidence=f"base image: {ref}", source=source))
    if not digest and (not tag or tag == "latest"):
        findings.append(_finding(
            Severity.MEDIUM, "image", "base_image_unpinned",
            f"{'Base image' if is_base else 'Image'} reference is "
            f"unpinned: {ref}",
            "'latest'/untagged references are mutable; what runs can "
            "change without a config change and cannot be audited "
            "against an SBOM.",
            evidence=f"image ref: {ref}", source=source))


_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)=([^\s'\";|&]+)")
_BEARER_RE = re.compile(r"(?i)authorization:\s*bearer\s+([^\s'\"]+)")
_CURL_PIPE_RE = re.compile(
    r"(?i)\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?"
    r"(sh|bash|zsh|python\d?|perl|ruby|node)\b")


def _analyze_image_config(findings: List[Finding],
                          outer: Dict[str, Any], cfg: Dict[str, Any],
                          source: str) -> None:
    user = str(cfg.get("User") or "").strip()
    if user.split(":")[0] in ("", "root", "0"):
        findings.append(_finding(
            Severity.HIGH if user else Severity.MEDIUM, "image",
            "root_user",
            "Image runs as root" + (f" (User={user})" if user
                                    else " (no User set)"),
            "Containers from this image start as root unless the "
            "orchestrator overrides the user, so a container escape "
            "or app compromise starts with full in-container privilege."
            + ("" if user else " Absence in the provided config; a "
               "runtime override may exist."),
            evidence=f"User={user or '(empty)'}", source=source,
            confidence="LIKELY" if user else "POSSIBLE"))
    env = cfg.get("Env")
    env_pairs: List[Tuple[str, str]] = []
    if isinstance(env, dict):
        env_pairs = [(str(k), str(v)) for k, v in env.items()]
    else:
        for entry in _as_str_list(env):
            if "=" in entry:
                name, value = entry.split("=", 1)
                env_pairs.append((name, value))
    for name, value in env_pairs:
        if _looks_like_secret(name, value):
            findings.append(_finding(
                Severity.HIGH, "image", "env_secret",
                f"Secret in image config Env: {name}",
                "Env values in image config are readable by anyone "
                "who can pull/inspect the image, and persist in every "
                "layer's metadata.",
                evidence=f"{name}=[redacted]", source=source))
    labels = cfg.get("Labels") if isinstance(cfg.get("Labels"), dict) \
        else {}
    for name, value in labels.items():
        if _looks_like_secret(str(name), value):
            findings.append(_finding(
                Severity.HIGH, "image", "label_secret",
                f"Secret in image label: {name}",
                "Labels are stored in image config and readable by "
                "anyone who can pull the image.",
                evidence=f"{name}=[redacted]", source=source))
    exposed = cfg.get("ExposedPorts")
    ports: List[str] = []
    if isinstance(exposed, dict):
        ports = [str(k) for k in exposed]
    elif isinstance(exposed, list):
        ports = _as_str_list(exposed)
    for port_key in sorted(ports):
        port_text = port_key.split("/")[0]
        if port_text.isdigit() and int(port_text) in _SENSITIVE_PORTS:
            port = int(port_text)
            findings.append(_finding(
                Severity.MEDIUM, "image", "sensitive_exposed_port",
                f"Sensitive port exposed in image config: {port} "
                f"({_SENSITIVE_PORTS[port]})",
                "Publishing this port can expose an admin/data "
                "service that was only meant to be internal.",
                evidence=f"ExposedPorts: {port_key}", source=source))
    history = outer.get("history") or outer.get("History") or []
    for layer in _as_list(history):
        if not isinstance(layer, dict):
            continue
        created_by = str(layer.get("created_by")
                         or layer.get("createdBy") or "")
        if not created_by:
            continue
        hit: Optional[str] = None
        for m in _ASSIGN_RE.finditer(created_by):
            if _looks_like_secret(m.group(1), m.group(2)):
                hit = m.group(1)
                break
        if hit is None and (_BEARER_RE.search(created_by)
                            or _secret_shape(created_by)):
            hit = "credential"
        if hit is not None:
            findings.append(_finding(
                Severity.HIGH, "image", "history_secret",
                f"Secret in image layer history ({hit})",
                "Layer history (created_by) is stored in the image "
                "config and readable by anyone who can pull it, even "
                "if a later layer removes the file.",
                evidence=f"history created_by: {hit}=[redacted]",
                source=source))
        if _CURL_PIPE_RE.search(created_by):
            findings.append(_finding(
                Severity.MEDIUM, "image", "history_curl_pipe_shell",
                "Image layer history shows curl|sh build step",
                "A layer was built by piping a remote script into a "
                "shell without integrity verification; the layer "
                "content is whatever the URL served at build time.",
                evidence="history created_by: curl/wget ... | sh",
                source=source))
        from_match = re.search(r"(?i)\bFROM\s+(\S+)", created_by)
        if from_match:
            _check_image_ref(findings, from_match.group(1), source,
                             is_base=True)
    base_label = labels.get("org.opencontainers.image.base.name")
    if base_label:
        _check_image_ref(findings, str(base_label), source, is_base=True)
    for tag in _as_str_list(outer.get("RepoTags")):
        _check_image_ref(findings, tag, source, is_base=False)


_SECRET_FILE_RE = re.compile(
    r"(?i)(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)(\..*)?|"
    r"[^/]*\.(pem|key|p12|pfx|keystore|jks)|credentials(\..*)?|"
    r"\.aws/credentials|\.kube/config|kubeconfig|"
    r"\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|"
    r"[^/]*_rsa|service[-_]account[^/]*\.json)$")
_SECRET_FILE_EXCLUDE_RE = re.compile(
    r"(?i)(\.(example|sample|template|dist|pub|crt|cer|md|txt)$|"
    r"\.env\.(example|sample|template|dist)$|ca-certificates|"
    r"(^|/)certs?/[^/]*\.(crt|cer|pem)$)")


def _is_secret_path(path: str) -> bool:
    norm = "/" + str(path or "").strip().lstrip("./")
    if _SECRET_FILE_EXCLUDE_RE.search(norm):
        return False
    return bool(_SECRET_FILE_RE.search(norm))


def _analyze_listings(findings: List[Finding], collector: _Collector
                      ) -> None:
    # path -> (source, listing index); whiteouts tracked separately
    present: Dict[str, Tuple[str, int]] = {}
    whiteouts: Dict[str, Tuple[str, int]] = {}
    for idx, (paths, source) in enumerate(collector.listings):
        for path in paths:
            base = path.rsplit("/", 1)[-1]
            if base.startswith(".wh."):
                target = path[:len(path) - len(base)] + base[4:]
                whiteouts.setdefault(target, (source, idx))
            elif _is_secret_path(path):
                present.setdefault(path, (source, idx))
    for path in sorted(present):
        source, idx = present[path]
        deleted_later = any(
            w_idx >= idx for w_path, (_s, w_idx) in whiteouts.items()
            if w_path == path or w_path.lstrip("/") == path.lstrip("/"))
        findings.append(_finding(
            Severity.HIGH, "image", "layer_secret_file",
            f"Secret-bearing file in image layer: {path}",
            "The file is baked into an image layer and extractable "
            "by anyone who can pull the image."
            + (" A whiteout deletes it in a later layer, but it "
               "remains in the earlier layer tar." if deleted_later
               else " Rotate the credential and rebuild without it."),
            evidence=f"layer file: {path}"
                     + (" (deleted in later layer, still in earlier "
                        "layer)" if deleted_later else ""),
            source=source))
    for path in sorted(whiteouts):
        if _is_secret_path(path) and path not in present and not any(
                p.lstrip("/") == path.lstrip("/") for p in present):
            source, _idx = whiteouts[path]
            findings.append(_finding(
                Severity.MEDIUM, "image", "layer_secret_file",
                f"Whiteout for secret file in image layers: {path}",
                "A later layer deletes this secret-bearing path, so "
                "an earlier (unprovided) layer likely contains it "
                "and remains extractable.",
                evidence=f"whiteout: {path}", source=source,
                confidence="POSSIBLE"))
    # high-precision secret shapes inside provided file contents
    for path, text, source in collector.file_contents:
        if _is_secret_path(path):
            continue  # already reported by path
        if _secret_shape(text):
            findings.append(_finding(
                Severity.HIGH, "image", "layer_secret_file",
                f"Credential-shaped content in image file: {path}",
                "Provided file content contains a private-key/token "
                "shaped value baked into the image (value redacted).",
                evidence=f"file: {path} contains credential shape",
                source=source))


# --------------------------------------------------------------------------
# RBAC path graph (subjects -> bindings -> roles -> caps -> cluster-admin)
# --------------------------------------------------------------------------

_BUILTIN_ROLES = {"cluster-admin", "admin", "edit", "view"}
_WORKLOAD_RESOURCES = {
    "pods", "deployments", "statefulsets", "daemonsets", "replicasets",
    "jobs", "cronjobs",
}


def _doc_meta(doc: Dict[str, Any]) -> Tuple[str, str, str]:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) \
        else {}
    return (str(doc.get("kind") or ""), str(meta.get("name") or ""),
            str(meta.get("namespace") or ""))


def _subject_id(subject: Dict[str, Any], binding_ns: str) -> str:
    kind = str(subject.get("kind") or "User")
    name = str(subject.get("name") or "(unnamed)")
    if kind == "ServiceAccount":
        ns = str(subject.get("namespace") or binding_ns or "default")
        return f"subject:ServiceAccount/{ns}/{name}"
    return f"subject:{kind}/{name}"


def _rule_caps(rule: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Capability kinds granted by one rule (scope applied by caller)."""
    verbs = {v.lower() for v in _as_str_list(rule.get("verbs"))}
    resources = {r.lower() for r in _as_str_list(rule.get("resources"))}
    names = _as_str_list(rule.get("resourceNames"))
    caps: List[Tuple[str, Dict[str, Any]]] = []

    def verb_ok(*wanted: str) -> bool:
        return "*" in verbs or bool(verbs & set(wanted))

    def res_ok(*wanted: str) -> bool:
        return "*" in resources or bool(resources & set(wanted))

    if "*" in verbs and "*" in resources:
        caps.append(("wildcard", {}))
    if res_ok("secrets") and verb_ok("get", "list", "watch"):
        caps.append(("secrets_read", {}))
    if resources & _WORKLOAD_RESOURCES and verb_ok("create") \
            or ("*" in resources and verb_ok("create")):
        caps.append(("pods_create",
                     {"resources": sorted(resources
                                          & _WORKLOAD_RESOURCES)
                      or ["*"]}))
    if res_ok("pods/exec", "pods/attach") and verb_ok("create", "get"):
        caps.append(("pods_exec", {}))
    if "impersonate" in verbs:
        caps.append(("impersonate",
                     {"resources": sorted(resources),
                      "resource_names": names}))
    if verbs & {"bind", "escalate"} and res_ok("roles", "clusterroles"):
        caps.append(("bind_escalate",
                     {"verbs": sorted(verbs & {"bind", "escalate"})}))
    if res_ok("serviceaccounts/token") and verb_ok("create"):
        caps.append(("sa_token_create", {}))
    return caps


def _builtin_caps(role_name: str) -> List[Tuple[str, Dict[str, Any]]]:
    # Approximation of the aggregated built-in roles, documented as such.
    if role_name == "cluster-admin":
        return [("wildcard", {})]
    if role_name == "admin":
        return [("secrets_read", {}), ("pods_create",
                                       {"resources": ["pods"]}),
                ("pods_exec", {})]
    if role_name == "edit":
        return [("pods_create", {"resources": ["pods"]})]
    return []  # view: read-only, excludes secrets


_CAP_FINDING = {
    "wildcard": ("rbac_wildcard", Severity.CRITICAL,
                 "wildcard verbs on wildcard resources"),
    "impersonate": ("rbac_impersonate", Severity.CRITICAL,
                    "impersonate permission"),
    "bind_escalate": ("rbac_bind_escalate", Severity.CRITICAL,
                      "bind/escalate permission on RBAC objects"),
    "pods_create": ("rbac_pods_create", Severity.HIGH,
                    "workload creation (run pods as namespace "
                    "service accounts / with host mounts if admission "
                    "allows)"),
    "pods_exec": ("rbac_pods_exec", Severity.HIGH,
                  "pods/exec (or attach) access"),
    "secrets_read": ("rbac_secrets_read", Severity.HIGH,
                     "read access to Secrets"),
    "sa_token_create": ("rbac_sa_token_create", Severity.HIGH,
                        "service-account token creation"),
}


class _RbacResult:
    def __init__(self) -> None:
        self.graph = Graph()
        self.findings: List[Finding] = []
        self.paths: List[Dict[str, Any]] = []
        self.subjects: Set[str] = set()


def _build_rbac(docs: List[Tuple[Dict[str, Any], str]]) -> _RbacResult:
    result = _RbacResult()
    graph = result.graph
    roles: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    bindings: List[Tuple[Dict[str, Any], str]] = []
    known_sas: Set[Tuple[str, str]] = set()  # (ns, name)
    workload_sas: Dict[str, Set[str]] = {}   # ns -> SA names used by pods
    for doc, source in docs:
        kind, name, ns = _doc_meta(doc)
        if kind in ("Role", "ClusterRole"):
            roles[(kind, ns if kind == "Role" else "", name)] = doc
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            bindings.append((doc, source))
        elif kind == "ServiceAccount" and name:
            known_sas.add((ns or "default", name))
        spec = _pod_spec(doc)
        if spec is not None:
            sa_name = str(spec.get("serviceAccountName")
                          or spec.get("serviceAccount") or "")
            if sa_name:
                workload_sas.setdefault(ns or "default",
                                        set()).add(sa_name)
                known_sas.add((ns or "default", sa_name))
    for doc, _src in bindings:
        kind, _name, ns = _doc_meta(doc)
        for subject in _as_list(doc.get("subjects")):
            if isinstance(subject, dict) \
                    and subject.get("kind") == "ServiceAccount":
                known_sas.add((str(subject.get("namespace")
                                   or (ns if kind == "RoleBinding"
                                       else "default")),
                               str(subject.get("name") or "")))

    def role_rules(role_kind: str, role_ns: str, role_name: str,
                   seen: Optional[Set[Tuple[str, str, str]]] = None
                   ) -> Optional[List[Dict[str, Any]]]:
        """Rules for a role incl. aggregation; None if undefined."""
        key = (role_kind, role_ns, role_name)
        seen = seen or set()
        if key in seen:
            return []
        seen.add(key)
        doc = roles.get(key)
        if doc is None:
            return None
        rules = [r for r in _as_list(doc.get("rules"))
                 if isinstance(r, dict)]
        agg = doc.get("aggregationRule")
        if role_kind == "ClusterRole" and isinstance(agg, dict):
            for selector in _as_list(agg.get("clusterRoleSelectors")):
                if not isinstance(selector, dict):
                    continue
                match = selector.get("matchLabels")
                if not isinstance(match, dict):
                    continue
                for (k2, _ns2, n2), member in sorted(roles.items()):
                    if k2 != "ClusterRole" or n2 == role_name:
                        continue
                    meta = member.get("metadata") \
                        if isinstance(member.get("metadata"), dict) else {}
                    labels = meta.get("labels") \
                        if isinstance(meta.get("labels"), dict) else {}
                    if all(str(labels.get(mk)) == str(mv)
                           for mk, mv in match.items()):
                        graph.add_node(
                            f"role:ClusterRole/{role_name}",
                            type="role")
                        graph.add_node(f"role:ClusterRole/{n2}",
                                       type="role")
                        graph.add_edge(
                            f"role:ClusterRole/{role_name}",
                            f"role:ClusterRole/{n2}", "aggregates",
                            citation="aggregationRule matchLabels "
                                     + ",".join(sorted(match)))
                        sub = role_rules("ClusterRole", "", n2, seen)
                        rules.extend(sub or [])
        return rules

    # (subject, cap, scope) -> citations, for one finding per aggregate
    cap_citations: Dict[Tuple[str, str, str], Set[str]] = {}
    cap_sources: Dict[Tuple[str, str, str], str] = {}

    for doc, source in bindings:
        kind, name, ns = _doc_meta(doc)
        binding_ns = ns if kind == "RoleBinding" else ""
        scope = binding_ns or "cluster"
        role_ref = doc.get("roleRef") \
            if isinstance(doc.get("roleRef"), dict) else {}
        role_kind = str(role_ref.get("kind") or "")
        role_name = str(role_ref.get("name") or "")
        binding_id = f"binding:{kind}/{(binding_ns + '/') if binding_ns else ''}{name}"
        graph.add_node(binding_id, type="binding")
        role_id = (f"role:{role_kind}/"
                   f"{(binding_ns + '/') if role_kind == 'Role' else ''}"
                   f"{role_name}")
        graph.add_node(role_id, type="role")
        graph.add_edge(binding_id, role_id, "grants_role",
                       citation=f"{kind}/{name} roleRef")

        lookup_ns = binding_ns if role_kind == "Role" else ""
        rules = role_rules(role_kind, lookup_ns, role_name) \
            if role_kind in ("Role", "ClusterRole") else None
        caps: List[Tuple[str, Dict[str, Any]]] = []
        raw_rules: List[Dict[str, Any]] = []
        if rules is not None:
            raw_rules = rules
            for rule in rules:
                caps.extend(_rule_caps(rule))
        elif role_kind == "ClusterRole" and role_name in _BUILTIN_ROLES:
            caps = _builtin_caps(role_name)
        elif role_name.startswith("system:"):
            caps = []  # built-in system role, contents not provided
        else:
            result.findings.append(_finding(
                Severity.MEDIUM, "rbac", "rbac_dangling_binding",
                f"{kind}/{name} references undefined "
                f"{role_kind}/{role_name}",
                "The referenced role is not in the provided set and "
                "is not a known built-in; its permissions cannot be "
                "assessed from this export.",
                evidence=f"roleRef: {role_kind}/{role_name}",
                source=source, confidence="POSSIBLE"))
        # A namespaced Role named cluster-admin is NOT cluster-admin:
        # only a ClusterRole (built-in or wildcard) at cluster scope is.
        subjects = [s for s in _as_list(doc.get("subjects"))
                    if isinstance(s, dict)]
        subject_ids = []
        for subject in subjects:
            sid = _subject_id(subject, binding_ns)
            subject_ids.append(sid)
            result.subjects.add(sid)
            graph.add_node(sid, type="subject")
            graph.add_edge(sid, binding_id, "bound_via",
                           citation=f"{kind}/{name}")
            sname = str(subject.get("name") or "")
            if sname in ("system:anonymous", "system:unauthenticated"):
                result.findings.append(_finding(
                    Severity.CRITICAL, "rbac", "rbac_anonymous_subject",
                    f"{kind}/{name} grants permissions to {sname}",
                    "Unauthenticated/anonymous subjects receive these "
                    "permissions without any credential.",
                    evidence=f"subject: {sid}; role: "
                             f"{role_kind}/{role_name}",
                    source=source))
            if sname == "system:masters":
                graph.add_node("cap:cluster-admin", type="capability")
                graph.add_edge(sid, "cap:cluster-admin", "bypasses_rbac",
                               citation="system:masters group")
        # capability nodes + escalation edges (binding-scoped, so a
        # ClusterRole bound in one namespace cannot leak cluster caps)
        cap_kinds = {c for c, _ in caps}
        for cap, attrs in caps:
            cap_id = f"cap:{cap}@{scope}"
            graph.add_node(cap_id, type="capability")
            graph.add_edge(binding_id, cap_id, "grants",
                           citation=f"{role_kind}/{role_name} "
                                    f"scope={scope}")
            for sid in subject_ids:
                key = (sid, cap, scope)
                cap_citations.setdefault(key, set()).add(
                    f"{kind}/{name} -> {role_kind}/{role_name}")
                cap_sources.setdefault(key, source)
            if scope == "cluster" and cap in (
                    "wildcard", "bind_escalate"):
                graph.add_node("cap:cluster-admin", type="capability")
                graph.add_edge(cap_id, "cap:cluster-admin", "escalates_to",
                               citation=f"{cap} at cluster scope")
            if cap == "impersonate":
                names = attrs.get("resource_names") or []
                resources = attrs.get("resources") or []
                privileged_names = {"system:masters", "cluster-admin",
                                    "system:kube-controller-manager",
                                    "system:kube-scheduler"}
                if scope == "cluster" and (
                        set(names) & privileged_names
                        or (not names and (
                            not resources or "*" in resources
                            or set(resources) & {"users", "groups"}))):
                    graph.add_node("cap:cluster-admin",
                                   type="capability")
                    graph.add_edge(cap_id, "cap:cluster-admin",
                                   "escalates_to",
                                   citation="impersonate users/groups "
                                            "at cluster scope")
                if not resources or "*" in resources \
                        or "serviceaccounts" in resources:
                    targets = [(sa_ns, sa_name)
                               for sa_ns, sa_name in sorted(known_sas)
                               if scope == "cluster" or sa_ns == scope]
                    for sa_ns, sa_name in targets:
                        if names and sa_name not in names:
                            continue
                        sid = (f"subject:ServiceAccount/"
                               f"{sa_ns}/{sa_name}")
                        graph.add_node(sid, type="subject")
                        graph.add_edge(cap_id, sid, "can_impersonate",
                                       citation="impersonate "
                                                "serviceaccounts")
            if cap in ("pods_create", "sa_token_create"):
                targets = [(sa_ns, sa_name)
                           for sa_ns, sa_name in sorted(known_sas)
                           if scope == "cluster" or sa_ns == scope]
                for sa_ns, sa_name in targets:
                    sid = f"subject:ServiceAccount/{sa_ns}/{sa_name}"
                    graph.add_node(sid, type="subject")
                    graph.add_edge(
                        cap_id, sid,
                        "can_run_as" if cap == "pods_create"
                        else "can_mint_token_for",
                        citation=f"{cap} in "
                                 f"{'cluster' if scope == 'cluster' else 'namespace ' + scope}")
            if cap == "pods_exec":
                for sa_ns, names_set in sorted(workload_sas.items()):
                    if scope != "cluster" and sa_ns != scope:
                        continue
                    for sa_name in sorted(names_set):
                        sid = (f"subject:ServiceAccount/"
                               f"{sa_ns}/{sa_name}")
                        graph.add_node(sid, type="subject")
                        graph.add_edge(cap_id, sid, "can_exec_as",
                                       citation="pods/exec where "
                                                "workloads run as "
                                                "this SA")
            if cap == "secrets_read" and scope in ("cluster",
                                                   "kube-system"):
                graph.add_node("cap:cluster-admin", type="capability")
                graph.add_edge(
                    cap_id, "cap:cluster-admin", "escalates_to",
                    attrs={"possible": "true"},
                    citation="secrets read at "
                             f"{scope} scope may include SA tokens")
        # combo: create clusterrolebindings + bind clusterroles.
        # Either alone is insufficient (k8s requires bind/escalate to
        # grant permissions you do not hold).
        if scope == "cluster" and raw_rules:
            creates_crb = any(
                {v.lower() for v in _as_str_list(r.get("verbs"))}
                & {"create", "*"}
                and {x.lower() for x in _as_str_list(r.get("resources"))}
                & {"clusterrolebindings", "*"}
                for r in raw_rules)
            if creates_crb and "bind_escalate" in cap_kinds:
                graph.add_node("cap:cluster-admin", type="capability")
                graph.add_edge(binding_id, "cap:cluster-admin",
                               "escalates_to",
                               citation="create clusterrolebindings + "
                                        "bind clusterroles")

    for (sid, cap, scope), citations in sorted(cap_citations.items()):
        check, severity, label = _CAP_FINDING[cap]
        if scope != "cluster" and severity == Severity.CRITICAL:
            severity = Severity.HIGH  # namespace-scoped
        result.findings.append(_finding(
            severity, "rbac", check,
            f"{sid} has {label} ({'cluster-wide' if scope == 'cluster' else 'namespace ' + scope})",
            "Granted via " + "; ".join(sorted(citations)) + ". "
            "Capability shown from the provided RBAC definitions, "
            "not exercised.",
            evidence=f"subject {sid}: {cap}@{scope} via "
                     + ", ".join(sorted(citations)),
            source=cap_sources.get((sid, cap, scope), ""),
            tier="simulated",
            extra={"subject": sid, "capability": cap, "scope": scope}))

    if "cap:cluster-admin" in graph.nodes:
        paths = graph.paths_to_targets(
            ["cap:cluster-admin"], sources=sorted(result.subjects),
            max_depth=12, max_paths=200)
        for path in paths:
            possible = any(dict(e.attrs).get("possible") == "true"
                           for e in path.edges)
            result.paths.append(path.to_dict())
            result.findings.append(_finding(
                Severity.CRITICAL, "rbac", "rbac_cluster_admin_path",
                f"RBAC path to cluster-admin: {path.source}",
                "Transitive escalation path shown from the provided "
                "RBAC definitions (not exercised): " + path.to_text()
                + (". One step is possible rather than certain "
                   "(secrets may not contain SA tokens)."
                   if possible else ""),
                evidence=path.to_text(), tier="simulated",
                confidence="POSSIBLE" if possible else "LIKELY",
                extra={"subject": path.source,
                       "path": path.to_text(),
                       "path_length": path.length}))
    return result


def build_rbac_graph(data: Any, source: str = "") -> Graph:
    """Build the RBAC escalation graph from provided manifests."""
    collector = _Collector()
    collector.add_data(data, source or "provided")
    return _build_rbac(collector.k8s_docs).graph


# --------------------------------------------------------------------------
# Pod Security Standards simulation
# --------------------------------------------------------------------------

_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet",
                   "ReplicaSet", "Job", "CronJob"}
_BASELINE_CAPS = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
    "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP",
    "SETUID", "SYS_CHROOT",
}
_RESTRICTED_VOLUME_TYPES = {
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
    "persistentVolumeClaim", "projected", "secret",
}
_SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range",
    "net.ipv4.ip_unprivileged_port_start",
}


def _pod_spec(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    kind = str(doc.get("kind") or "")
    if kind not in _WORKLOAD_KINDS:
        return None
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = spec.get("jobTemplate") \
            if isinstance(spec.get("jobTemplate"), dict) else {}
        job_spec = job.get("spec") \
            if isinstance(job.get("spec"), dict) else {}
        template = job_spec.get("template") \
            if isinstance(job_spec.get("template"), dict) else {}
    else:
        template = spec.get("template") \
            if isinstance(spec.get("template"), dict) else {}
    pod_spec = template.get("spec") \
        if isinstance(template.get("spec"), dict) else None
    return pod_spec


def _containers(pod_spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for entry in _as_list(pod_spec.get(key)):
            if isinstance(entry, dict):
                out.append(entry)
    return out


def _simulate_pss_doc(doc: Dict[str, Any], enforce: str) -> Dict[str, Any]:
    kind, name, ns = _doc_meta(doc)
    pod_spec = _pod_spec(doc) or {}
    pod_sc = pod_spec.get("securityContext") \
        if isinstance(pod_spec.get("securityContext"), dict) else {}
    baseline: List[str] = []
    restricted: List[str] = []

    for field_name in ("hostNetwork", "hostPID", "hostIPC"):
        if _truthy(pod_spec.get(field_name)):
            baseline.append(field_name)
    windows = pod_sc.get("windowsOptions") \
        if isinstance(pod_sc.get("windowsOptions"), dict) else {}
    if _truthy(windows.get("hostProcess")):
        baseline.append("windowsOptions.hostProcess")
    for sysctl in _as_list(pod_sc.get("sysctls")):
        if isinstance(sysctl, dict) \
                and str(sysctl.get("name")) not in _SAFE_SYSCTLS:
            baseline.append(f"unsafe sysctl {sysctl.get('name')}")
    for volume in _as_list(pod_spec.get("volumes")):
        if not isinstance(volume, dict):
            continue
        types = [k for k in volume if k != "name"]
        if "hostPath" in types:
            restricted.append(
                f"hostPath volume {volume.get('name')}")
        for vtype in types:
            if vtype not in _RESTRICTED_VOLUME_TYPES \
                    and vtype != "hostPath":
                restricted.append(f"volume type {vtype}")
    pod_seccomp = (pod_sc.get("seccompProfile") or {}).get("type") \
        if isinstance(pod_sc.get("seccompProfile"), dict) else None
    for container in _containers(pod_spec):
        cname = str(container.get("name") or "container")
        csc = container.get("securityContext") \
            if isinstance(container.get("securityContext"), dict) else {}
        if _truthy(csc.get("privileged")):
            baseline.append(f"{cname}: privileged")
        for port in _as_list(container.get("ports")):
            if isinstance(port, dict) and port.get("hostPort"):
                baseline.append(f"{cname}: hostPort {port['hostPort']}")
        caps = csc.get("capabilities") \
            if isinstance(csc.get("capabilities"), dict) else {}
        added = {str(c).upper() for c in _as_str_list(caps.get("add"))}
        dropped = {str(c).upper() for c in _as_str_list(caps.get("drop"))}
        beyond_baseline = sorted(added - _BASELINE_CAPS)
        if beyond_baseline:
            baseline.append(
                f"{cname}: capabilities add {','.join(beyond_baseline)}")
        if str(csc.get("procMount") or "") == "Unmasked":
            baseline.append(f"{cname}: procMount Unmasked")
        # restricted-only
        run_as_non_root = csc.get("runAsNonRoot",
                                  pod_sc.get("runAsNonRoot"))
        if run_as_non_root is not True:
            restricted.append(f"{cname}: runAsNonRoot not true")
        run_as_user = csc.get("runAsUser", pod_sc.get("runAsUser"))
        if run_as_user is not None and str(run_as_user) in ("0", "root"):
            restricted.append(f"{cname}: runAsUser 0")
        if csc.get("allowPrivilegeEscalation") is not False:
            restricted.append(
                f"{cname}: allowPrivilegeEscalation not false")
        if "ALL" not in dropped:
            restricted.append(f"{cname}: capabilities drop ALL missing")
        beyond_restricted = sorted(added - {"NET_BIND_SERVICE"})
        if beyond_restricted:
            restricted.append(
                f"{cname}: capabilities add beyond NET_BIND_SERVICE "
                f"({','.join(beyond_restricted)})")
        seccomp = (csc.get("seccompProfile") or {}).get("type") \
            if isinstance(csc.get("seccompProfile"), dict) else None
        if (seccomp or pod_seccomp) not in ("RuntimeDefault", "Localhost"):
            restricted.append(f"{cname}: seccompProfile not "
                              "RuntimeDefault/Localhost")
    return {
        "workload": f"{kind}/{name}", "namespace": ns or "default",
        "baseline": sorted(set(baseline)),
        "restricted": sorted(set(baseline + restricted)),
        "enforce": enforce,
    }


def simulate_pss(data: Any, source: str = "") -> List[Dict[str, Any]]:
    """Simulate PSS baseline/restricted admission for provided workloads.

    Returns one dict per workload: ``{workload, namespace, baseline:
    [violations], restricted: [violations], enforce}``.  Restricted
    includes baseline violations (it is the stricter profile).
    """
    collector = _Collector()
    collector.add_data(data, source or "provided")
    return [sim for sim, _src in _pss_results(collector.k8s_docs)]


def _pss_results(docs: List[Tuple[Dict[str, Any], str]]
                 ) -> List[Tuple[Dict[str, Any], str]]:
    enforce_by_ns: Dict[str, str] = {}
    for doc, _src in docs:
        kind, name, _ns = _doc_meta(doc)
        if kind == "Namespace":
            meta = doc.get("metadata") \
                if isinstance(doc.get("metadata"), dict) else {}
            labels = meta.get("labels") \
                if isinstance(meta.get("labels"), dict) else {}
            level = labels.get("pod-security.kubernetes.io/enforce")
            if level:
                enforce_by_ns[name] = str(level)
    out = []
    for doc, source in docs:
        if _pod_spec(doc) is None:
            continue
        _kind, _name, ns = _doc_meta(doc)
        out.append((_simulate_pss_doc(
            doc, enforce_by_ns.get(ns or "default", "")), source))
    return out


def _analyze_pss(findings: List[Finding],
                 docs: List[Tuple[Dict[str, Any], str]]
                 ) -> List[Dict[str, Any]]:
    results = []
    for sim, source in _pss_results(docs):
        results.append(sim)
        if sim["baseline"]:
            findings.append(_finding(
                Severity.HIGH, "pss", "pss_baseline_violation",
                f"PSS baseline violation: {sim['workload']} "
                f"(namespace {sim['namespace']})",
                "Simulated Pod Security Standards baseline admission "
                "would reject this workload"
                + (f" (namespace enforce={sim['enforce']})"
                   if sim["enforce"] else "")
                + ": " + "; ".join(sim["baseline"]),
                evidence="; ".join(sim["baseline"]),
                source=source, tier="simulated",
                extra={"workload": sim["workload"],
                       "namespace": sim["namespace"],
                       "pss_enforce": sim["enforce"],
                       "violations": sim["baseline"]}))
        if sim["restricted"]:
            findings.append(_finding(
                Severity.MEDIUM, "pss", "pss_restricted_violation",
                f"PSS restricted violation: {sim['workload']} "
                f"(namespace {sim['namespace']})",
                "Simulated Pod Security Standards restricted "
                "admission would reject this workload"
                + (f" (namespace enforce={sim['enforce']})"
                   if sim["enforce"] else "")
                + ": " + "; ".join(sim["restricted"]),
                evidence="; ".join(sim["restricted"]),
                source=source, tier="simulated",
                extra={"workload": sim["workload"],
                       "namespace": sim["namespace"],
                       "pss_enforce": sim["enforce"],
                       "violations": sim["restricted"]}))
    return results


# --------------------------------------------------------------------------
# NetworkPolicy egress-to-metadata
# --------------------------------------------------------------------------

_METADATA_IPS = ("169.254.169.254", "100.100.100.200", "fd00:ec2::254")


def _cidr_contains(cidr: str, ip_text: str) -> bool:
    try:
        network = ipaddress.ip_network(str(cidr).strip(), strict=False)
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return network.version == ip.version and ip in network


def _rule_allows_metadata(rule: Dict[str, Any]) -> Optional[str]:
    """Metadata address reachable by one egress rule, or None."""
    ports = _as_list(rule.get("ports"))
    if ports:
        http_ok = False
        for entry in ports:
            if not isinstance(entry, dict):
                continue
            port = entry.get("port")
            end = entry.get("endPort")
            if isinstance(port, int) and port <= 80 <= (
                    end if isinstance(end, int) else port):
                http_ok = True
            if str(port).lower() in ("http", "80"):
                http_ok = True
        if not http_ok:
            return None
    destinations = _as_list(rule.get("to"))
    if not destinations:
        return _METADATA_IPS[0]  # empty to: = all destinations
    for dest in destinations:
        if not isinstance(dest, dict):
            continue
        ip_block = dest.get("ipBlock")
        if not isinstance(ip_block, dict):
            continue  # pod/namespace selectors are not the metadata IP
        cidr = str(ip_block.get("cidr") or "")
        excepts = _as_str_list(ip_block.get("except"))
        # A world-open CIDR that excepts the primary metadata IP is
        # the recommended pattern; do not re-flag it via secondary
        # cloud-specific addresses.  Narrow CIDRs are checked against
        # every known metadata address.
        try:
            broad = ipaddress.ip_network(
                cidr.strip(), strict=False).prefixlen == 0
        except ValueError:
            broad = False
        candidates = (_METADATA_IPS[0], _METADATA_IPS[2]) if broad \
            else _METADATA_IPS
        for ip_text in candidates:
            if _cidr_contains(cidr, ip_text) and not any(
                    _cidr_contains(exc, ip_text) for exc in excepts):
                return ip_text
    return None


def _analyze_netpol(findings: List[Finding],
                    docs: List[Tuple[Dict[str, Any], str]]) -> int:
    policies = 0
    egress_namespaces: Set[str] = set()
    workload_namespaces: Dict[str, str] = {}
    for doc, source in docs:
        kind, name, ns = _doc_meta(doc)
        ns = ns or "default"
        if _pod_spec(doc) is not None \
                and ns not in ("kube-system", "kube-public"):
            workload_namespaces.setdefault(ns, source)
        if kind != "NetworkPolicy":
            continue
        policies += 1
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        types = {str(t) for t in _as_str_list(spec.get("policyTypes"))}
        if not types:
            types = {"Ingress"}
            if spec.get("egress") is not None:
                types.add("Egress")
        if "Egress" in types:
            egress_namespaces.add(ns)
        for rule in _as_list(spec.get("egress")):
            if not isinstance(rule, dict):
                continue
            metadata_ip = _rule_allows_metadata(rule)
            if metadata_ip:
                findings.append(_finding(
                    Severity.HIGH, "netpol", "netpol_metadata_egress",
                    f"NetworkPolicy {name} (namespace {ns}) allows "
                    f"egress to cloud metadata {metadata_ip}",
                    "Pods selected by this policy can reach the cloud "
                    "instance metadata service over HTTP, which can "
                    "yield node/cloud credentials (SSRF). Shown from "
                    "the policy definition, not probed. Note "
                    "NetworkPolicies are additive: a default-deny "
                    "policy elsewhere does not subtract this allow.",
                    evidence=f"egress rule allows {metadata_ip}:80",
                    source=source, tier="simulated",
                    extra={"namespace": ns, "policy": name,
                           "metadata_ip": metadata_ip}))
                break  # one finding per policy
    for ns in sorted(workload_namespaces):
        if ns not in egress_namespaces:
            findings.append(_finding(
                Severity.MEDIUM, "netpol", "netpol_no_egress_policy",
                f"Namespace {ns} has workloads but no egress "
                "NetworkPolicy",
                "Without an egress policy, pods can reach the cloud "
                "metadata service and arbitrary external addresses "
                "by default. Absence in the provided manifests; a "
                "policy may exist outside the export.",
                evidence=f"namespace {ns}: no Egress NetworkPolicy",
                source=workload_namespaces[ns], tier="simulated",
                confidence="POSSIBLE", extra={"namespace": ns}))
    return policies


# --------------------------------------------------------------------------
# SBOM emission + CVE match hook (app.supply_chain public API)
# --------------------------------------------------------------------------

def _normalise_advisories(advisories: Sequence[Dict[str, Any]]
                          ) -> List[Dict[str, Any]]:
    """Map OSV ecosystem spellings (Debian:11, Alpine:v3.18, PyPI)
    onto the inventory ecosystems (deb/apk/pypi) supply_chain keys on."""
    out: List[Dict[str, Any]] = []
    for adv in advisories[:MAX_DOCS]:
        if not isinstance(adv, dict):
            continue
        adv = dict(adv)
        if isinstance(adv.get("affected"), list):
            affected = []
            for aff in adv["affected"]:
                if not isinstance(aff, dict):
                    continue
                aff = dict(aff)
                pkg = aff.get("package")
                if isinstance(pkg, dict):
                    pkg = dict(pkg)
                    pkg["ecosystem"] = _norm_eco(pkg.get("ecosystem"))
                    aff["package"] = pkg
                affected.append(aff)
            adv["affected"] = affected
        elif adv.get("ecosystem"):
            adv["ecosystem"] = _norm_eco(adv.get("ecosystem"))
        out.append(adv)
    return out


def _sbom_and_cves(findings: List[Finding],
                   packages: List[Dict[str, Any]],
                   advisories: List[Dict[str, Any]],
                   project_name: str, timestamp: str
                   ) -> Dict[str, Any]:
    deps = [Dependency(name=p["name"], version=p["version"],
                       ecosystem=p["ecosystem"],
                       source_file=p["source_file"])
            for p in packages]
    sbom = generate_cyclonedx_sbom(
        deps, project_name=project_name or "container-image",
        timestamp=timestamp)
    issues = match_offline_vulnerabilities(
        deps, advisory_feed=_normalise_advisories(advisories),
        use_intel_db=False)
    for issue in issues:
        findings.append(_finding(
            issue.severity, "packages", "vulnerable_package",
            f"Vulnerable package in image: {issue.title}",
            issue.description
            + " Matched offline against provided/curated advisory "
              "data; distro backports can make a version-only match "
              "a false positive, so confirm against the vendor "
              "advisory before reporting.",
            evidence=issue.evidence, source=issue.file_path,
            confidence="LIKELY",
            extra={"vuln_id": issue.vuln_id, "package": issue.package,
                   "version": issue.version,
                   "ecosystem": issue.ecosystem,
                   "fix_version": issue.fix_version,
                   "cvss": issue.cvss}))
    return sbom


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class ContainerImageAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    packages: List[Dict[str, Any]] = field(default_factory=list)
    sbom: Dict[str, Any] = field(default_factory=dict)
    graph: Dict[str, Any] = field(default_factory=dict)
    rbac_paths: List[Dict[str, Any]] = field(default_factory=list)
    pss: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "packages": list(self.packages),
            "sbom": self.sbom,
            "graph": self.graph,
            "rbac_paths": list(self.rbac_paths),
            "pss": list(self.pss),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": str(getattr(f.confidence, "value",
                                           f.confidence)),
                 "tier": f.tier, "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self, scanner_name: str = "container_image"
                       ) -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="Container image/SBOM + RBAC path graph, PSS "
                        "simulation and NetworkPolicy metadata-egress "
                        "analysis of provided data (offline; "
                        "observed/simulated tiers)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "packages": list(self.packages),
                      "sbom": self.sbom,
                      "rbac_paths": list(self.rbac_paths)})


def _finalize(collector: _Collector,
              advisories: Optional[Sequence[Dict[str, Any]]]
              ) -> ContainerImageAnalysis:
    findings: List[Finding] = []
    for outer, cfg, source in collector.image_configs:
        _analyze_image_config(findings, outer, cfg, source)
    seen_refs: Set[str] = set()
    config_refs = {tag for outer, _c, _s in collector.image_configs
                   for tag in _as_str_list(outer.get("RepoTags"))}
    for ref in collector.image_refs:
        if ref in seen_refs or ref in config_refs:
            continue
        seen_refs.add(ref)
        _check_image_ref(findings, ref, collector.sources[0]
                         if collector.sources else "provided",
                         is_base=False)
    for fields, source in collector.os_releases:
        repo = str(fields.get("ID") or "").lower()
        version = str(fields.get("VERSION_ID") or "").strip("\"'")
        label = _eol_match(repo, version)
        if label:
            findings.append(_finding(
                Severity.MEDIUM, "image", "base_image_eol",
                f"End-of-life base OS: {repo} {version} ({label})",
                "os-release in the provided files shows an "
                "end-of-life release (snapshot 2026-01-01) that no "
                "longer receives security updates.",
                evidence=f"os-release ID={repo} VERSION_ID={version}",
                source=source))
    _analyze_listings(findings, collector)

    packages = _dedupe_packages(collector.packages)
    if collector.image_configs and not packages:
        findings.append(_finding(
            Severity.LOW, "packages", "package_inventory_absent",
            "No package inventory could be extracted from the image",
            "No dpkg/apk/pip/npm listing or structured package data "
            "was provided, so the SBOM is empty and CVE matching "
            "cannot run. Provide the package-db files or a listing.",
            evidence="packages extracted: 0",
            source=collector.sources[0] if collector.sources
            else "provided",
            confidence="POSSIBLE"))
    all_advisories = list(collector.advisories) + [
        a for a in (advisories or []) if isinstance(a, dict)]
    project_name = "container-image"
    timestamp = "1970-01-01T00:00:00Z"
    for outer, _cfg, _src in collector.image_configs:
        tags = _as_str_list(outer.get("RepoTags"))
        if tags:
            project_name = tags[0]
        created = str(outer.get("created") or outer.get("Created")
                      or "")
        if re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", created):
            timestamp = created[:19] + "Z"
        break
    sbom = _sbom_and_cves(findings, packages, all_advisories,
                          project_name, timestamp)

    rbac = _build_rbac(collector.k8s_docs)
    findings.extend(rbac.findings)
    pss = _analyze_pss(findings, collector.k8s_docs)
    policies = _analyze_netpol(findings, collector.k8s_docs)

    unique = _dedupe(findings)
    kinds = Counter(_doc_meta(d)[0] for d, _s in collector.k8s_docs)
    summary = {
        "sources": list(collector.sources),
        "findings": len(unique),
        "by_severity": dict(sorted(Counter(
            f.severity.value for f in unique).items())),
        "by_check_id": dict(sorted(Counter(
            str(f.metadata.get("check_id")) for f in unique).items())),
        "by_tier": dict(sorted(Counter(f.tier for f in unique).items())),
        "checks_catalog": list(CHECK_IDS),
        "checks_total": len(CHECK_IDS),
        "image_configs": len(collector.image_configs),
        "layers": collector.layers,
        "listings": len(collector.listings),
        "packages": len(packages),
        "packages_by_ecosystem": dict(sorted(Counter(
            p["ecosystem"] for p in packages).items())),
        "k8s_docs": len(collector.k8s_docs),
        "k8s_kinds": dict(sorted(kinds.items())),
        "rbac_subjects": len(rbac.subjects),
        "rbac_paths_to_cluster_admin": len(rbac.paths),
        "graph": rbac.graph.summary(),
        "pss_workloads": len(pss),
        "pss_baseline_violations": sum(1 for p in pss if p["baseline"]),
        "pss_restricted_violations": sum(
            1 for p in pss if p["restricted"]),
        "network_policies": policies,
        "advisories_provided": len(all_advisories),
        "truncated": collector.truncated,
        "errors": len(collector.errors),
    }
    return ContainerImageAnalysis(
        findings=unique, summary=summary, errors=collector.errors,
        sources=collector.sources, packages=packages, sbom=sbom,
        graph=rbac.graph.to_dict(), rbac_paths=rbac.paths, pss=pss)


def analyze_container_image(
        data: Any, source: str = "",
        *, advisories: Optional[Sequence[Dict[str, Any]]] = None
        ) -> ContainerImageAnalysis:
    """Analyse one provided bundle.

    Accepted shapes: image config / docker-inspect dict or list, OCI
    index/manifest dict (with embedded ``config_blob``), docker-save
    manifest bundle, layer/file listings, package listings
    (dpkg/apk/pip/npm text or structured), Kubernetes manifests
    (dict/list/YAML/JSON text), or a bundle dict combining them under
    ``files``/``layers``/``packages``/``advisories``/``documents``
    keys.  ``advisories`` is provided OSV-shaped or simplified
    advisory data for the CVE-match hook.
    """
    collector = _Collector()
    src = source or "provided"
    collector.sources.append(src)
    if isinstance(data, str) and not data.strip():
        return _finalize(collector, advisories)
    collector.add_data(data, src)
    return _finalize(collector, advisories)


# --------------------------------------------------------------------------
# Paths: files, directories, OCI layouts, docker-save tars (listing only)
# --------------------------------------------------------------------------

_RECOGNISED_SUFFIXES = (".json", ".yaml", ".yml", ".txt", ".list",
                        ".tar", ".tgz", ".tar.gz")
_RECOGNISED_NAMES = {
    "index.json", "oci-layout", "manifest.json", "os-release",
    "status", "installed", "dpkg-list.txt", "apk-list.txt",
}
_PRUNE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
               ".tox", "vendor", "target", "dist", "build"}


def _recognised(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name in _RECOGNISED_NAMES:
        return True
    if name.endswith(_RECOGNISED_SUFFIXES):
        return True
    return any(token in name for token in
               ("dpkg", "apk", "pip-", "pip_", "npm-", "listing",
                "image-config", "inspect"))


def _read_tar_listing(collector: _Collector, path: str) -> None:
    """List a docker-save / layer tar in memory; read only small
    JSON and package-db members.  Nothing is extracted to disk."""
    try:
        if os.path.getsize(path) > MAX_TAR_BYTES:
            collector.errors.append(f"{path}: skipped, exceeds tar cap")
            collector.truncated = True
            return
        with tarfile.open(path, "r:*") as archive:
            _consume_tar(collector, archive, path, depth=0)
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        collector.errors.append(redact_text(
            f"{path}: tar listing failed: {type(exc).__name__}", 200))


def _consume_tar(collector: _Collector, archive: tarfile.TarFile,
                 source: str, depth: int) -> None:
    paths: List[str] = []
    members = 0
    for member in archive:
        members += 1
        if members > MAX_TAR_MEMBERS:
            collector.truncated = True
            break
        name = member.name.lstrip("./")
        if not member.isfile():
            continue
        paths.append("/" + name if not name.startswith("/") else name)
        lower = name.lower()
        is_layer = lower.endswith("layer.tar") or (
            depth == 0 and lower.endswith(".tar"))
        if is_layer and depth < 2 and member.size <= 64_000_000:
            handle = archive.extractfile(member)
            if handle is not None:
                try:
                    payload = handle.read(64_000_000)
                    with tarfile.open(fileobj=io.BytesIO(payload),
                                      mode="r:*") as inner:
                        collector.layers += 1
                        _consume_tar(collector, inner,
                                     f"{source}:{name}", depth + 1)
                except (tarfile.TarError, EOFError, ValueError):
                    pass  # not a real layer tar; name already listed
            continue
        wants_read = lower.endswith(".json") or any(
            lower.endswith(suffix) for suffix in _PACKAGE_DB_PATHS)
        if wants_read and member.size <= MAX_MEMBER_READ:
            handle = archive.extractfile(member)
            if handle is not None:
                text = handle.read(MAX_MEMBER_READ).decode(
                    "utf-8", "ignore")
                if lower.endswith(".json"):
                    collector.add_text(text, f"{source}:{name}")
                else:
                    collector._add_file_content("/" + name, text, source)
    collector._add_listing(paths, source)


def _add_path_file(collector: _Collector, path: str) -> None:
    lower = path.lower()
    if lower.endswith((".tar", ".tgz", ".tar.gz")):
        _read_tar_listing(collector, path)
        return
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            collector.errors.append(f"{path}: skipped, exceeds size cap")
            collector.truncated = True
            return
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES)
    except OSError as exc:
        collector.errors.append(f"{path}: {exc.strerror or exc}")
        return
    if b"\x00" in raw[:4096]:
        return  # binary blob (e.g. OCI layer); listing-only lane
    collector.add_text(raw.decode("utf-8", "ignore"), path)


def analyze_container_image_paths(
        paths: Sequence[str],
        *, advisories: Optional[Sequence[Dict[str, Any]]] = None
        ) -> ContainerImageAnalysis:
    """Analyse provided files/directories as one bundle.

    Directories are walked (bounded) for recognised image/manifest/
    listing files, including OCI layouts (``index.json`` +
    ``blobs/sha256/*`` JSON blobs) and docker-save tars.  An
    explicitly named file is always analysed.  Cross-file RBAC/PSS/
    NetworkPolicy passes run over the whole bundle.
    """
    collector = _Collector()
    files: List[str] = []
    dirs_seen = 0
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs_seen += 1
                if dirs_seen > MAX_WALK_DIRS:
                    dirs[:] = []
                    collector.truncated = True
                    break
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in _PRUNE_DIRS
                    and not os.path.islink(os.path.join(root, d)))
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, name)
                    in_blobs = os.path.basename(root) == "sha256"
                    if (_recognised(full) or in_blobs) \
                            and not os.path.islink(full):
                        files.append(full)
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    collector.truncated = True
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            collector.errors.append(f"{path}: not found")
    for path in files[:MAX_FILES]:
        collector.sources.append(path)
        _add_path_file(collector, path)
    return _finalize(collector, advisories)


class ContainerImageScanner:
    """Scanner wrapper (same shape as the cicd_pipeline lane)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "container_image"

    @property
    def description(self) -> str:
        return ("Container image/SBOM + RBAC path graph, PSS "
                "simulation and NetworkPolicy metadata-egress "
                "analysis of provided data (offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "container_image_paths", [])
                     or [])
        if not paths:
            result = ScanResult(scanner_name="container_image",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        advisories = list(getattr(
            self._settings, "container_image_advisories", []) or [])
        analysis = analyze_container_image_paths(
            paths, advisories=advisories or None)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
