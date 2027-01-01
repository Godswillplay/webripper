"""Container/K8s corpus discovery + snapshot differential (Wave 31 D4).

Single-workload analysis (``app.container_k8s`` /
``app.container_image``) scores one Dockerfile / image config /
compose file / manifest set in isolation.  Dedicated container
platforms also answer two cross-workload questions, offline, from
data the operator already holds (cluster / workload / image /
registry snapshot exports -- workload, namespace, environment,
owner, image-signature / admission-policy / Pod Security /
NetworkPolicy default-deny / runtime-monitoring / registry-
scanning / audit-logging posture, audit retention, service-
account token age, namespace count, image and base image,
support state, image-pull-secret and admission-policy
fingerprints, container component lists and the manifest export
itself -- plus admission/deploy/pull activity aggregates):

* **Discovery** -- given a corpus of workload snapshots plus
  activity aggregates, discover the workload/namespace/credential/
  policy graph inside it.  Each workload's export is run through
  the real base analyzer
  (``app.container_k8s.analyze_container_k8s_files``), then
  correlated across the corpus: image signature verification,
  admission policy, Pod Security enforcement, NetworkPolicy
  default-deny, runtime monitoring, registry scanning and audit
  logging off, short audit retention, stale service-account
  tokens and namespace sprawl in prod workloads, unpinned-image /
  privileged-container / root-user / host-namespace / EOL-base-
  image / vulnerable-image indicators in prod workloads, silent
  or stale-reviewed critical workloads, image-pull-secret
  fingerprints shared across namespaces (and between prod and
  non-prod), admission-policy fingerprints shared across
  workloads, posture-policy drift outliers, ownerless/
  terminated-owner/decommissioned-but-running workloads,
  duplicate identities, and activity aggregates for unknown
  workloads or recording a successful privileged deploy action.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: signature/admission/Pod-Security/default-deny/
  runtime-monitoring/registry-scanning/audit-logging lost,
  retention, token age or namespace count crossing threshold,
  exposure indicators appearing, support ending, pull secrets
  newly shared, owners lost, decommissioned workloads newly
  running, review staleness crossing threshold and new shadow
  activity sources.  Identical snapshots and improvements
  produce no findings (twin controls).

Nothing is connected to, fetched or probed; no cluster, registry
or daemon API is called and no credential is used or read (only
operator-supplied fingerprints match, and fingerprint/secret
values are never echoed).  Findings are static observations at
POSSIBLE confidence (``tier="observed"``), never VERIFIED --
activity aggregates are provided data, not live collection by
this lane.  Absence findings require explicit fields: a partial
export that omits admission, scanning or owner settings invents
nothing.  Discovery is corpus-seeded offline by design: it finds
relationships inside supplied snapshots/aggregates, it does not
crawl a cluster or registry, and a workload absent from the
supplied corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from .models import Finding, Severity

CONTAINER_INTEL_VERSION = "2027-01-01.1"
MAX_WORKLOADS = 500
MAX_EVENTS = 20000
MAX_COMPONENTS = 1000
REVIEW_STALE_DAYS = 365
RETENTION_MIN_DAYS = 90
TOKEN_AGE_MAX_DAYS = 90
NAMESPACE_COUNT_MAX = 50
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
    "container_k8s.discovery.image_signature_verification_disabled_prod_workload",
    "container_k8s.discovery.admission_policy_enforcement_disabled_prod_workload",
    "container_k8s.discovery.pod_security_enforcement_disabled_prod_workload",
    "container_k8s.discovery.network_policy_default_deny_disabled_prod_workload",
    "container_k8s.discovery.runtime_monitoring_disabled_prod_workload",
    "container_k8s.discovery.registry_scanning_disabled_prod_workload",
    "container_k8s.discovery.audit_logging_disabled_prod_workload",
    "container_k8s.discovery.short_audit_retention_prod_workload",
    "container_k8s.discovery.stale_service_account_token_prod_workload",
    "container_k8s.discovery.namespace_sprawl_prod_workload",
    "container_k8s.discovery.unpinned_image_indicator_prod_workload",
    "container_k8s.discovery.privileged_container_indicator_prod_workload",
    "container_k8s.discovery.root_user_indicator_prod_workload",
    "container_k8s.discovery.host_namespace_indicator_prod_workload",
    "container_k8s.discovery.eol_base_image_indicator_prod_workload",
    "container_k8s.discovery.vulnerable_image_indicator_prod_workload",
    "container_k8s.discovery.image_pull_secret_fingerprint_shared_across_namespaces",
    "container_k8s.discovery.image_pull_secret_fingerprint_shared_prod_nonprod",
    "container_k8s.discovery.admission_policy_fingerprint_shared_across_workloads",
    "container_k8s.discovery.policy_drift_outlier",
    "container_k8s.discovery.ownerless_prod_workload",
    "container_k8s.discovery.terminated_owner_active_workload",
    "container_k8s.discovery.decommissioned_workload_still_running",
    "container_k8s.discovery.duplicate_workload_identity",
    "container_k8s.discovery.stale_review_critical_workload",
    "container_k8s.discovery.silent_critical_workload",
    "container_k8s.discovery.activity_unknown_workload",
    "container_k8s.discovery.activity_privileged_deploy_aggregate",
    "container_k8s.diff.image_signature_verification_disabled",
    "container_k8s.diff.admission_policy_enforcement_disabled",
    "container_k8s.diff.pod_security_enforcement_disabled",
    "container_k8s.diff.network_policy_default_deny_disabled",
    "container_k8s.diff.runtime_monitoring_disabled",
    "container_k8s.diff.registry_scanning_disabled",
    "container_k8s.diff.audit_logging_disabled",
    "container_k8s.diff.retention_crossed_threshold",
    "container_k8s.diff.service_account_token_age_crossed_threshold",
    "container_k8s.diff.namespace_count_crossed_threshold",
    "container_k8s.diff.unpinned_image_indicator_appeared",
    "container_k8s.diff.privileged_container_indicator_appeared",
    "container_k8s.diff.root_user_indicator_appeared",
    "container_k8s.diff.host_namespace_indicator_appeared",
    "container_k8s.diff.support_ended",
    "container_k8s.diff.image_pull_secret_fingerprint_newly_shared",
    "container_k8s.diff.workload_became_ownerless_or_terminated",
    "container_k8s.diff.decommissioned_workload_newly_running",
    "container_k8s.diff.review_staleness_crossed_threshold",
    "container_k8s.diff.new_shadow_activity_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful aggregate statuses, support
# end-of-life states, floating image tags, known public registry
# hosts, dangerous capabilities, EOL base-image prefixes,
# privileged deploy actions, base-analyzer indicator kind
# families, and first-party workload prefixes whose activity is
# expected even when a workload export omits them
# (kube-system/platform/system/monitoring/logging).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "pci", "cde"}
_DECOMMISSIONED = {"decommissioned", "archived", "retired",
                   "sunset", "closed", "deleted", "suspended"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "observed", "recorded",
            "detected", "permitted", "active", "deployed",
            "admitted", "pulled", "applied", "created"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented"}
_SUPPORT_EOL = {"eol", "endoflife", "unsupported", "endofsale",
                "endofsupport", "discontinued", "deprecated",
                "yanked", "abandoned"}
FLOATING_TAGS = frozenset({
    "latest", "stable", "main", "master", "head", "nightly",
    "canary", "next", "edge", "dev", "development", "trunk",
    "default", "current", "rolling",
})
PUBLIC_REGISTRY_HOSTS = frozenset({
    "docker.io", "registry-1.docker.io", "index.docker.io",
    "ghcr.io", "quay.io", "gcr.io", "registry.k8s.io",
    "k8s.gcr.io", "public.ecr.aws", "mcr.microsoft.com",
    "registry.gitlab.com", "codeberg.org",
})
DANGEROUS_CAPABILITIES = frozenset({
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE",
    "DAC_READ_SEARCH", "SETUID", "SETGID", "SYS_MODULE",
    "SYS_RAWIO", "SYS_TIME", "NET_RAW", "MKNOD", "AUDIT_CONTROL",
    "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND",
    "LEASE", "LINUX_IMMUTABLE",
})
# Base images past upstream support (repository:tag prefixes,
# matched on the final path component).  A base image merely
# absent from this table is never claimed EOL.
EOL_BASE_IMAGES = (
    "ubuntu:14.04", "ubuntu:16.04", "ubuntu:18.04",
    "ubuntu:19.10", "ubuntu:20.10", "ubuntu:21.04",
    "debian:8", "debian:9", "debian:10", "debian:stretch",
    "debian:buster", "centos:6", "centos:7", "centos:8",
    "alpine:3.8", "alpine:3.9", "alpine:3.10", "alpine:3.11",
    "alpine:3.12", "alpine:3.13", "alpine:3.14",
    "python:2.7", "python:3.6", "python:3.7", "python:3.8",
    "node:10", "node:12", "node:14", "node:16",
    "golang:1.16", "golang:1.17", "golang:1.18",
    "openjdk:8", "openjdk:11", "ruby:2.7", "ruby:3.0",
    "php:7.4", "php:8.0", "nginx:1.18", "nginx:1.20",
    "postgres:9", "postgres:10", "postgres:11",
    "mysql:5.7", "redis:5", "redis:6",
)
# Privileged deploy-side actions (normalised) whose successful
# appearance in provided activity aggregates is itself a finding.
PRIVILEGED_ACTIONS = frozenset({
    "deployprivileged", "privilegeddeploy", "applyprivileged",
    "createclusterrolebinding", "clusterrolebindingcreate",
    "grantclusteradmin", "bindclusteradmin", "podsexec",
    "execpod", "impersonate", "impersonateserviceaccount",
    "createserviceaccounttoken", "tokenrequest",
    "deletenamespace", "createprivilegedpod",
    "disableadmission", "bypassadmission", "disablepss",
    "grantprivileged", "escalaterbac", "rbacescalate",
    "bindescalate", "createsecret", "readsecrets",
    "patchclusterrole", "deleteclusterrolebinding",
})
_PRIVILEGED_KINDS = {"privilegeddeploy", "privilegedaction",
                     "privilegedadmission", "rbacchange",
                     "privilegedactivity", "privilegedoperation"}
KNOWN_WORKLOAD_PREFIXES = (
    "kube-system-", "kube-public-", "system-", "platform-",
    "monitoring-", "logging-", "ingress-", "cert-manager-",
    "kube-", "cluster-",
)
_BASE_INDICATORS: Dict[str, Set[str]] = {
    "unpinned": {
        "k8s.image_unpinned", "compose.image_unpinned",
        "dockerfile.base_image_unpinned", "image.unpinned_tag",
        "container_image.base_image_unpinned"},
    "privileged": {
        "k8s.privileged_container", "compose.privileged",
        "k8s.dangerous_capability", "compose.dangerous_capability",
        "dockerfile.privileged_instruction",
        "k8s.allow_privilege_escalation",
        "container_image.pss_restricted_violation"},
    "root": {
        "k8s.run_as_root", "compose.root_user",
        "dockerfile.root_user", "image.root_user",
        "container_image.root_user"},
    "host_namespace": {
        "k8s.host_network", "k8s.host_pid", "k8s.host_ipc",
        "compose.host_namespace", "compose.host_network",
        "compose.host_pid", "compose.host_ipc"},
    "eol": {"container_image.base_image_eol"},
    "vulnerable": {"container_image.vulnerable_package"},
}


def _known_workload(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_WORKLOAD_PREFIXES)


def _sanitize_evidence(text: str, limit: int = 400) -> str:
    """Bounded evidence with URL userinfo / token-shaped values
    redacted; fingerprint and secret values are never included
    by callers in the first place."""
    out = re.sub(r"://[^/@\s]+@", "://[redacted]@", str(text or ""))
    out = re.sub(r"(?i)(token|secret|password|auth)[=:]\S+",
                 r"\1=[redacted]", out)
    return out[:limit]


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "", workload: str = "",
             namespace: str = "") -> Finding:
    return Finding(
        severity=sev, category="container_k8s",
        title=title[:200], description=desc[:600],
        evidence=_sanitize_evidence(evidence, 400),
        file_path="container-corpus", remediation=remediation,
        confidence="POSSIBLE",
        metadata={"check_id": check_id, "kind": check_id,
                  "container_kind": check_id,
                  "lane": "container_k8s",
                  "mode_lane": "container_k8s",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject, "resource": workload[:200],
                  "namespace": namespace[:200],
                  "source": "wave31:provided-data",
                  **({"cwe": cwe} if cwe else {}),
                  **({"attack": attack} if attack else {})},
        tier="observed")


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            attack: str = "", workload: str = "",
            namespace: str = "") -> None:
        check_id = f"container_k8s.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject, workload=workload,
            namespace=namespace))


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(entry: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on", "required",
                 "allowed", "present", "complete", "active",
                 "enforced", "restricted", "baseline"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete", "inactive",
                 "not_enforced", "privileged", "permissive"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError, OverflowError):
        return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    out = dict(raw)
    for section in sections:
        sub = raw.get(section)
        if isinstance(sub, dict):
            for key, value in sub.items():
                out.setdefault(key, value)
    return out


def _flag(src: Dict[str, Any], pos: Tuple[str, ...],
          neg: Tuple[str, ...] = ()) -> Optional[bool]:
    """Explicit boolean posture: positive keys state the control,
    negative keys state its absence.  Unstated stays None.  When
    aliases conflict, an explicit disable wins over a stale
    enable (exports merge fields from several collectors)."""
    values = []
    for key in pos:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                values.append(parsed)
    for key in neg:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                values.append(not parsed)
    if not values:
        return None
    return all(values)


def _num_worst(src: Dict[str, Any], keys: Tuple[str, ...],
               mode: str) -> Optional[float]:
    """Numeric posture across aliases: worst explicit value wins
    (shortest retention, largest age/count/staleness/silence)."""
    values = [v for v in (_num(src.get(k)) for k in keys)
              if v is not None]
    if not values:
        return None
    if mode == "min":
        return min(values)
    return max(values)


_BUNDLE_KEYS = ("container_corpus", "container_k8s_corpus",
                "workload_snapshots", "cluster_snapshots",
                "container_activity_aggregates",
                "activity_aggregates", "admission_aggregates",
                "deploy_aggregates", "pull_aggregates",
                "baseline_snapshot", "current_snapshot",
                "container_baseline_snapshot",
                "container_current_snapshot")


def _export_files(raw: Dict[str, Any]) -> Dict[str, str]:
    """Nested manifest export as {path: text}, bounded."""
    for key in ("export", "files", "manifest_files",
                "manifests", "bundle_files"):
        value = raw.get(key)
        if isinstance(value, dict) and value:
            out: Dict[str, str] = {}
            for path, text in list(value.items())[:200]:
                if isinstance(text, str) and text and not any(
                        f'"{key}"' in text[:8192]
                        for key in _BUNDLE_KEYS):
                    out[str(path)[:200]] = text[:2_000_000]
            if out:
                return out
    return {}


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested export."""
    files = _export_files(raw)
    if not files:
        return set()
    from .container_k8s import analyze_container_k8s_files
    kinds: Set[str] = set()
    try:
        result = analyze_container_k8s_files(files)
        for issue in result.findings:
            meta = issue.metadata if isinstance(
                issue.metadata, dict) else {}
            kinds.add(str(meta.get("check_id", "")))
    except Exception:
        return kinds
    return kinds


def _fingerprints(raw: Dict[str, Any], *keys: str) -> Set[str]:
    """Fingerprint values for matching only; never echoed.  Stored
    hashed so a stray repr of the normalised record cannot leak
    the operator-supplied value either."""
    fps: Set[str] = set()
    for key in keys:
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(hashlib.sha256(
                    value.strip().encode("utf-8")).hexdigest())
    return fps


def _host_of(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").lower()
        except ValueError:
            return ""
    return text.split("/")[0].split(":")[0].lower()


def _image_parts(image: Any) -> Tuple[str, str, str]:
    """(repository-final-component, tag, digest)."""
    ref = str(image or "").strip()
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = last.rsplit(":", 1)
    else:
        repo, tag = last, ""
    return repo.lower(), tag.lower(), digest


def _image_unpinned(image: Any) -> bool:
    ref = str(image or "").strip()
    if not ref or ref == "scratch" or "$" in ref or "{{" in ref:
        return False
    _repo, tag, digest = _image_parts(ref)
    if digest:
        return False
    return not tag or tag in FLOATING_TAGS


def _image_eol(image: Any) -> bool:
    repo, tag, _digest = _image_parts(image)
    if not repo or not tag:
        return False
    name = f"{repo}:{tag}"
    return any(name == eol or name.startswith(eol + ".")
               or name.startswith(eol + "-")
               for eol in EOL_BASE_IMAGES)


def _component_indicators(src: Dict[str, Any]) -> Dict[str, bool]:
    """Indicators from container/image component lists inside the
    snapshot (bounded); explicit fields only."""
    found = {"unpinned": False, "privileged": False,
             "root": False, "host_namespace": False,
             "eol": False, "vulnerable": False}
    components: List[Dict[str, Any]] = []
    for key in ("containers", "images", "components",
                "workloads_list"):
        components.extend(_dicts(src.get(key)))
    for comp in components[:MAX_COMPONENTS]:
        if _image_unpinned(_first(comp, "image", "image_ref")) or \
                _flag(comp, ("pinned",)) is False:
            found["unpinned"] = True
        caps = {str(c).upper() for c in
                _as_list(comp.get("capabilities"))}
        if _flag(comp, ("privileged",)) is True or \
                caps & DANGEROUS_CAPABILITIES:
            found["privileged"] = True
        if str(_first(comp, "run_as_user", "user")) in \
                ("0", "root") or \
                _flag(comp, ("run_as_non_root",)) is False:
            found["root"] = True
        if _flag(comp, ("host_network", "host_pid", "host_ipc",
                        "host_namespace")) is True:
            found["host_namespace"] = True
        if _image_eol(_first(comp, "base_image", "image")):
            found["eol"] = True
        if _flag(comp, ("vulnerable", "kev",
                        "vulnerable_indicator")) is True or \
                _as_list(_first(comp, "vuln_ids", "cves",
                                "vulnerabilities")):
            found["vulnerable"] = True
    return found


def _normalise_workload(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "container", "cluster_posture",
                  "policy", "controls", "metadata")
    name = str(_first(src, "workload", "name", "workload_name",
                      "deployment", "cluster", "workload_id", "id")
               or "unnamed-workload")
    workload_id = str(_first(src, "workload_id", "cluster_id",
                             "uid", "id", "guid") or name)
    namespace = str(_first(src, "namespace", "ns") or "default")
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    retention = _num_worst(
        src, ("audit_retention_days", "log_retention_days",
              "retention_days"), "min")
    token_age = _num_worst(
        src, ("service_account_token_age_days", "sa_token_age_days",
              "token_age_days", "oldest_token_age_days",
              "credential_age_days"), "max")
    namespace_count = _num_worst(
        src, ("namespace_count", "namespaces_count",
              "namespace_total"), "max")
    support_days = _num(_first(src, "support_days_remaining",
                               "maintenance_days_remaining"))
    support_state = _norm_token(_first(
        src, "support_status", "maintenance_status",
        "support_state", "base_image_support_status"))
    base_image = _first(src, "base_image", "base")
    image = _first(src, "image", "image_ref", "container_image")
    eol_image = _image_eol(base_image) or _image_eol(image)
    support_eol = (
        support_state in _SUPPORT_EOL
        or (support_days is not None and support_days < 0)
        or eol_image
        or _flag(src, ("deprecated", "support_eol",
                       "base_image_eol")) is True)
    support_known = bool(support_state) or \
        support_days is not None or bool(base_image) or \
        _flag(src, ("deprecated", "support_eol",
                    "base_image_eol")) is not None
    kinds = _base_kinds(raw)
    indicators: Dict[str, bool] = {}
    flag_keys = {
        "unpinned": ("unpinned_indicator",
                     "unpinned_image_indicator",
                     "floating_tag_indicator"),
        "privileged": ("privileged_indicator",
                       "privileged_container_indicator"),
        "root": ("root_indicator", "root_user_indicator",
                 "runs_as_root"),
        "host_namespace": ("host_namespace_indicator",
                           "host_network_indicator"),
        "eol": ("eol_indicator", "eol_base_image_indicator",
                "base_image_eol"),
        "vulnerable": ("vulnerable_indicator",
                       "vulnerable_image_indicator", "kev"),
    }
    component = _component_indicators(src)
    for family, base_kinds in _BASE_INDICATORS.items():
        indicators[family] = bool(kinds & base_kinds) or \
            _flag(src, flag_keys[family]) is True or \
            component[family]
    # Own intel over explicit fields: floating image tags,
    # dangerous capabilities, root users, host namespaces, EOL
    # base images and declared vulnerabilities.
    if _image_unpinned(image) or \
            _flag(src, ("pinned", "image_pinned")) is False:
        indicators["unpinned"] = True
    caps = {str(c).upper() for c in
            _as_list(src.get("capabilities"))}
    if _flag(src, ("privileged", "privileged_container")) is True \
            or caps & DANGEROUS_CAPABILITIES:
        indicators["privileged"] = True
    if str(_first(src, "run_as_user", "user")) in \
            ("0", "root") or \
            _flag(src, ("run_as_non_root",)) is False:
        indicators["root"] = True
    if _flag(src, ("host_network", "host_pid", "host_ipc",
                   "host_namespace", "hostNetwork", "hostPID",
                   "hostIPC")) is True:
        indicators["host_namespace"] = True
    if eol_image:
        indicators["eol"] = True
    if _as_list(_first(src, "vuln_ids", "cves",
                       "vulnerabilities")) or \
            (_num(_first(src, "vulnerable_component_count",
                          "vuln_count")) or 0) > 0:
        indicators["vulnerable"] = True
    return {
        "name": name, "id": workload_id,
        "key": workload_id.lower(), "namespace": namespace,
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "active", "running",
                               "workload_enabled", "deployed")),
        "signature": _flag(
            src, ("image_signature_verification_enabled",
                  "signature_verification_enabled",
                  "image_signing_enforced", "cosign_enforced"),
            ("signature_verification_disabled",
             "unsigned_images_allowed")),
        "admission": _flag(
            src, ("admission_policy_enforced",
                  "admission_controller_enabled",
                  "policy_enforcement_enabled",
                  "kyverno_enforced", "gatekeeper_enforced"),
            ("admission_policy_disabled",
             "admission_bypass_allowed")),
        "pod_security": _flag(
            src, ("pod_security_enforced",
                  "pod_security_standards_enforced",
                  "pss_enforced", "pod_security_admission_enabled"),
            ("pod_security_disabled", "pss_not_enforced")),
        "default_deny": _flag(
            src, ("network_policy_default_deny_enabled",
                  "default_deny_enabled",
                  "network_policy_enforced"),
            ("default_deny_disabled",
             "network_policy_not_enforced")),
        "runtime_monitoring": _flag(
            src, ("runtime_monitoring_enabled",
                  "runtime_security_enabled", "falco_enabled",
                  "tetragon_enabled"),
            ("runtime_monitoring_disabled",
             "runtime_security_disabled")),
        "registry_scanning": _flag(
            src, ("registry_scanning_enabled",
                  "image_scanning_enabled",
                  "vulnerability_scanning_enabled"),
            ("registry_scanning_disabled",
             "image_scanning_disabled")),
        "audit_logging": _flag(
            src, ("audit_logging_enabled", "audit_log_enabled",
                  "kube_audit_enabled"),
            ("audit_logging_disabled", "audit_log_disabled")),
        "retention_days": retention,
        "token_age_days": token_age,
        "namespace_count": namespace_count,
        "support_eol": support_eol,
        "support_known": support_known,
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_access_review_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_activity_days_ago", "last_deploy_days_ago",
                  "silent_days", "days_since_last_activity",
                  "last_seen_days_ago"), "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "posture_policy", "policy")
                            or ""),
        "pull_secret_fps": _fingerprints(
            src, "image_pull_secret_fingerprints",
            "pull_secret_fingerprints",
            "registry_credential_fingerprints",
            "credential_fingerprints", "fingerprints"),
        "policy_fps": _fingerprints(
            src, "admission_policy_fingerprints",
            "policy_fingerprints", "policy_hashes"),
        "indicators": indicators,
        "base_kinds": kinds,
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "workload", "source", "name",
                      "workload_id", "deployment", "namespace")
               or "")
    status = _norm_token(_first(raw, "status", "outcome",
                                "result"))
    kind = _norm_token(_first(raw, "kind", "event", "event_type",
                              "type"))
    action = _norm_token(_first(raw, "action", "operation",
                                "verb"))
    return {"source": name, "key": name.lower(), "status": status,
            "kind": kind, "action": action,
            "privileged": kind in _PRIVILEGED_KINDS or
            action in PRIVILEGED_ACTIONS,
            "successful": status in _SUCCESS or not status,
            "failed": status in _FAILED}


_WORKLOAD_KEYS = ("container_corpus", "container_k8s_corpus",
                  "workload_snapshots", "cluster_snapshots",
                  "workloads", "clusters")
_EVENT_KEYS = ("container_activity_aggregates",
               "activity_aggregates", "admission_aggregates",
               "deploy_aggregates", "pull_aggregates",
               "activity_events", "events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_workloads: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _WORKLOAD_KEYS:
            if corpus.get(key):
                raw_workloads = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_workloads = _dicts(list(corpus))
    workloads = [_normalise_workload(w)
                 for w in raw_workloads[:MAX_WORKLOADS]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return workloads, normalised_events


def _inventory(workloads: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "workloads": len(workloads),
        "events": len(events),
        "activity_aggregates": len(events),
        "prod_workloads": sum(1 for w in workloads if w["prod"]),
        "critical_workloads": sum(
            1 for w in workloads if w["critical"]),
        "namespaces": len({w["namespace"] for w in workloads}),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": CONTAINER_INTEL_VERSION,
    }


def _shared_fps(workloads: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for workload in workloads:
        for fp in workload[field]:
            if workload not in by_fp[fp]:
                by_fp[fp].append(workload)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(workloads: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {w["name"].lower() for w in workloads} | \
        {w["id"].lower() for w in workloads} | \
        {w["namespace"].lower() for w in workloads}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_workload(e["source"])]


# (field, discovery check, severity, title, remediation, cwe, attack)
_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str, str], ...] = (
    ("signature",
     "discovery.image_signature_verification_disabled_prod_workload",
     Severity.HIGH,
     "Image signature verification disabled in prod workload",
     "Verify image signatures (cosign/Sigstore) in admission "
     "before prod workloads run.", "CWE-347", "T1195.002"),
    ("admission",
     "discovery.admission_policy_enforcement_disabled_prod_workload",
     Severity.HIGH,
     "Admission policy enforcement disabled in prod workload",
     "Enforce admission policy (Kyverno/Gatekeeper/Validating-"
     "AdmissionPolicy) on prod namespaces.", "CWE-862", "T1611"),
    ("pod_security",
     "discovery.pod_security_enforcement_disabled_prod_workload",
     Severity.HIGH,
     "Pod Security enforcement disabled in prod workload",
     "Enforce Pod Security Standards (restricted) on prod "
     "namespaces.", "CWE-250", "T1611"),
    ("default_deny",
     "discovery.network_policy_default_deny_disabled_prod_workload",
     Severity.HIGH,
     "NetworkPolicy default-deny disabled in prod workload",
     "Apply default-deny ingress/egress NetworkPolicies, then "
     "allowlist flows.", "CWE-284", "T1021"),
    ("runtime_monitoring",
     "discovery.runtime_monitoring_disabled_prod_workload",
     Severity.MEDIUM,
     "Runtime monitoring disabled in prod workload",
     "Run runtime security monitoring (Falco/Tetragon class) "
     "on prod nodes.", "CWE-778", "T1562.001"),
    ("registry_scanning",
     "discovery.registry_scanning_disabled_prod_workload",
     Severity.HIGH,
     "Registry scanning disabled in prod workload",
     "Scan images in the registry and gate deploys on "
     "critical findings.", "CWE-1104", "T1190"),
    ("audit_logging",
     "discovery.audit_logging_disabled_prod_workload",
     Severity.HIGH,
     "Audit logging disabled in prod workload",
     "Enable Kubernetes API audit logging for prod clusters.",
     "CWE-778", "T1562.001"),
)

_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("unpinned",
     "discovery.unpinned_image_indicator_prod_workload",
     Severity.MEDIUM, "Unpinned image indicator in prod workload",
     "Pin images by digest; never float on latest/stable tags "
     "in prod.", "CWE-1104", "T1195.002"),
    ("privileged",
     "discovery.privileged_container_indicator_prod_workload",
     Severity.CRITICAL,
     "Privileged container indicator in prod workload",
     "Drop privileged mode and dangerous capabilities; use "
     "the narrowest securityContext that works.", "CWE-250",
     "T1611"),
    ("root",
     "discovery.root_user_indicator_prod_workload",
     Severity.HIGH, "Root user indicator in prod workload",
     "Run as a dedicated non-root user (runAsNonRoot).",
     "CWE-250", "T1611"),
    ("host_namespace",
     "discovery.host_namespace_indicator_prod_workload",
     Severity.HIGH,
     "Host namespace indicator in prod workload",
     "Remove hostNetwork/hostPID/hostIPC; keep pods in their "
     "own namespaces.", "CWE-250", "T1611"),
    ("eol",
     "discovery.eol_base_image_indicator_prod_workload",
     Severity.HIGH, "EOL base image indicator in prod workload",
     "Rebase onto a supported base image and rebuild.",
     "CWE-1104", "T1190"),
    ("vulnerable",
     "discovery.vulnerable_image_indicator_prod_workload",
     Severity.HIGH,
     "Vulnerable image indicator in prod workload",
     "Rebuild on patched packages or replace the image.",
     "CWE-1104", "T1190"),
)


def discover_container_corpus(corpus: Any, *,
                              events: Sequence[Any] = ()
                              ) -> Tuple[List[Finding],
                                         Dict[str, Any]]:
    """Corpus discovery over workload snapshots + activity
    aggregates (corpus-seeded offline, provided data only)."""
    workloads, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for w in workloads:
        subject = f"workload:{w['key']}"
        active = not w["decommissioned"] or w["enabled"] is True
        if w["prod"] and active:
            for field, check, sev, title, fix, cwe, attack in \
                    _POSTURE:
                if w[field] is False:
                    c.add(sev, check, f"{title} {w['name']}",
                          "Explicit posture export states the "
                          "control is off on a production "
                          "workload. Provided data only; no "
                          "cluster or registry API was called "
                          "and no credential used.",
                          subject=subject,
                          evidence=f"workload={w['name']} "
                                   f"namespace={w['namespace']} "
                                   f"{field}=disabled",
                          remediation=fix, cwe=cwe, attack=attack,
                          workload=w["name"],
                          namespace=w["namespace"])
            if w["retention_days"] is not None and \
                    w["retention_days"] < RETENTION_MIN_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.short_audit_retention_prod_workload",
                      f"Short audit retention in prod "
                      f"workload {w['name']}",
                      "Audit/log retention is below ninety "
                      "days on a production workload, so older "
                      "admission/deploy history cannot be "
                      "reconstructed from it.",
                      subject=subject,
                      evidence=f"workload={w['name']} "
                               f"retention_days="
                               f"{int(w['retention_days'])}",
                      remediation="Retain audit logs at least "
                                  "90 days.",
                      cwe="CWE-778", attack="T1070",
                      workload=w["name"],
                      namespace=w["namespace"])
            if w["token_age_days"] is not None and \
                    w["token_age_days"] > TOKEN_AGE_MAX_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.stale_service_account_token_prod_workload",
                      f"Stale service-account token in prod "
                      f"workload {w['name']}",
                      "Oldest service-account token in a "
                      "production workload is over ninety days "
                      "old: long-lived tokens outlive their "
                      "need and their custodians.",
                      subject=subject,
                      evidence=f"workload={w['name']} "
                               f"token_age_days="
                               f"{int(w['token_age_days'])}",
                      remediation="Use projected short-lived "
                                  "tokens; rotate legacy "
                                  "service-account secrets.",
                      cwe="CWE-798", attack="T1552.007",
                      workload=w["name"],
                      namespace=w["namespace"])
            if w["namespace_count"] is not None and \
                    w["namespace_count"] > NAMESPACE_COUNT_MAX:
                c.add(Severity.MEDIUM,
                      "discovery.namespace_sprawl_prod_workload",
                      f"Namespace sprawl in prod workload "
                      f"{w['name']}",
                      "More than fifty namespaces on a "
                      "production cluster/workload export: "
                      "tenancy sprawl beyond review capacity.",
                      subject=subject,
                      evidence=f"workload={w['name']} "
                               f"namespace_count="
                               f"{int(w['namespace_count'])}",
                      remediation="Consolidate namespaces; "
                                  "expire unused tenancies.",
                      cwe="CWE-269", attack="T1611",
                      workload=w["name"],
                      namespace=w["namespace"])
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if w["indicators"][family]:
                    c.add(sev, check, f"{title} {w['name']}",
                          "The workload export (run through "
                          "the base container/K8s analyzer), "
                          "its container components or its "
                          "explicit indicator fields record "
                          "this on a production workload. "
                          "Provided data only, never VERIFIED.",
                          subject=subject,
                          evidence=f"workload={w['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          workload=w["name"],
                          namespace=w["namespace"])
            if w["owner_present"] and not w["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_workload",
                      f"Prod workload has no owner {w['name']}",
                      "Production workload with an explicitly "
                      "empty owner: nobody is accountable for "
                      "its deploys or advisories.",
                      subject=subject,
                      evidence=f"workload={w['name']} owner=",
                      remediation="Assign an owning team or "
                                  "decommission the workload.",
                      cwe="CWE-862", attack="T1611",
                      workload=w["name"],
                      namespace=w["namespace"])
        if not w["decommissioned"] and \
                w["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_workload",
                  f"Active workload owned by terminated holder "
                  f"{w['name']}",
                  "Active workload whose owner has left: "
                  "deploy and credential custody are unowned "
                  "in practice.",
                  subject=subject,
                  evidence=f"workload={w['name']} "
                           f"owner_status={w['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "pull secrets and tokens.",
                  cwe="CWE-613", attack="T1611",
                  workload=w["name"], namespace=w["namespace"])
        if w["decommissioned"] and w["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_workload_still_running",
                  f"Decommissioned workload still running "
                  f"{w['name']}",
                  "Decommissioned workload still running: "
                  "an unowned workload with live network "
                  "and credential reach remains deployed.",
                  subject=subject,
                  evidence=f"workload={w['name']} "
                           f"status={w['status']} running=true",
                  remediation="Scale to zero / delete, or "
                              "un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1611",
                  workload=w["name"], namespace=w["namespace"])
        if w["critical"] and active and \
                w["review_days"] is not None and \
                w["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_workload",
                  f"Stale review in critical workload "
                  f"{w['name']}",
                  "Critical workload not reviewed for over "
                  "a year: RBAC, image and policy "
                  "assumptions are unverified.",
                  subject=subject,
                  evidence=f"workload={w['name']} "
                           f"review_days={int(w['review_days'])}",
                  remediation="Run the workload/RBAC review.",
                  cwe="CWE-778", attack="T1611",
                  workload=w["name"], namespace=w["namespace"])
        if w["critical"] and not w["decommissioned"] and \
                w["silent_days"] is not None and \
                w["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_workload",
                  f"Silent critical workload {w['name']}",
                  "Critical workload has produced no "
                  "admission/deploy/pull activity for over "
                  "two weeks: collection may be broken or "
                  "the workload abandoned, and the gap is "
                  "itself a blind spot.",
                  subject=subject,
                  evidence=f"workload={w['name']} "
                           f"silent_days={int(w['silent_days'])}",
                  remediation="Restore activity collection "
                              "and account for the gap.",
                  cwe="CWE-778", attack="T1562.001",
                  workload=w["name"], namespace=w["namespace"])

    for fp, holders in _shared_fps(workloads,
                                   "pull_secret_fps").items():
        if len({h["namespace"].lower() for h in holders}) < 2:
            continue
        names = sorted(h["name"] for h in holders)
        subject = "workloads:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.image_pull_secret_fingerprint_shared_across_namespaces",
              "Image-pull-secret fingerprint shared across "
              "namespaces " + ", ".join(names[:4]),
              "One image-pull-secret fingerprint appears in "
              "multiple namespaces: compromise of one "
              "namespace pulls as the others. Fingerprints "
              "only; no credential value was read.",
              subject=subject,
              evidence="workloads=" + ",".join(names[:6]),
              remediation="One pull secret per namespace; "
                          "rotate.",
              cwe="CWE-798", attack="T1552.007",
              workload=names[0] if names else "")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.image_pull_secret_fingerprint_shared_prod_nonprod",
                  "Prod image-pull-secret fingerprint also in "
                  "non-prod workload " + ", ".join(names[:4]),
                  "A production pull-secret fingerprint also "
                  "appears on a non-prod workload, bridging "
                  "the trust boundary.",
                  subject=subject,
                  evidence="workloads=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod pull "
                              "secrets; rotate.",
                  cwe="CWE-798", attack="T1552.007",
                  workload=names[0] if names else "")

    for fp, holders in _shared_fps(workloads, "policy_fps").items():
        if not any(h["prod"] for h in holders):
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.MEDIUM,
              "discovery.admission_policy_fingerprint_shared_across_workloads",
              "Admission-policy fingerprint shared across "
              "workloads " + ", ".join(names[:4]),
              "The same admission-policy fingerprint runs "
              "on multiple workloads including a production "
              "one: one over-broad policy grant replicates "
              "across all of them. Fingerprints only.",
              subject="workloads:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="workloads=" + ",".join(names[:6]),
              remediation="Deduplicate admission-policy "
                          "ownership; scope once, deploy "
                          "deliberately.",
              cwe="CWE-710", attack="T1611",
              workload=names[0] if names else "")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for w in workloads:
        by_id[w["id"].lower()].append(w)
    for workload_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_workload_identity",
                  f"Duplicate workload identity {workload_id}",
                  "Two cluster records share one workload "
                  "identity under different names, so "
                  "activity attribution between them is "
                  "ambiguous.",
                  subject=f"workload-id:{workload_id}",
                  evidence="workloads=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate cluster "
                              "records.",
                  cwe="CWE-1059", attack="T1036",
                  workload=sorted(
                      h["name"] for h in holders)[0])

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for w in workloads:
        if w["policy_group"]:
            groups[w["policy_group"]].append(w)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for w in members:
            retention = w["retention_days"]
            tuples[w["key"]] = (
                w["signature"], w["admission"],
                w["pod_security"], w["default_deny"],
                w["runtime_monitoring"], w["registry_scanning"],
                None if retention is None else
                retention >= RETENTION_MIN_DAYS)
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for w in members:
            if tuples[w["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Posture policy drift outlier workload "
                      f"{w['name']}",
                      "Workload diverges from the posture "
                      "policy shared by the rest of its group "
                      "(signature/admission/Pod-Security/"
                      "default-deny/runtime/scanning/"
                      "retention tuple).",
                      subject=f"workload:{w['key']}",
                      evidence=f"workload={w['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group posture "
                                  "baseline.",
                      cwe="CWE-778", attack="T1562.001",
                      workload=w["name"],
                      namespace=w["namespace"])

    for event in _shadow_events(workloads, normalised_events):
        c.add(Severity.HIGH, "discovery.activity_unknown_workload",
              f"Activity aggregate for unknown workload "
              f"{event['source']}",
              "Successful admission/deploy/pull aggregates "
              "reference a workload absent from the corpus: "
              "a shadow workload or unregistered deployment. "
              "Aggregates are provided data, not live "
              "collection.",
              subject=f"workload:{event['key']}",
              evidence=f"workload={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the workload or remove it.",
              cwe="CWE-862", attack="T1611",
              workload=event["source"])
    for event in normalised_events:
        if event["privileged"] and event["successful"] and \
                not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.activity_privileged_deploy_aggregate",
                  f"Privileged deploy aggregate for "
                  f"{event['source'] or 'unknown workload'}",
                  "Activity aggregates record a successful "
                  "privileged deploy-side action (privileged "
                  "deploy, cluster-admin binding, pods/exec, "
                  "impersonation or admission-bypass class). "
                  "Aggregates are provided data, not live "
                  "collection.",
                  subject=f"workload:{event['key']}",
                  evidence=f"workload={event['source']} "
                           f"kind={event['kind']} "
                           f"action={event['action']}",
                  remediation="Verify the action was approved; "
                              "prefer GitOps with admission "
                              "policy.",
                  cwe="CWE-269", attack="T1611",
                  workload=event["source"])

    return c.findings, _inventory(workloads, normalised_events)


_DIFF_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str,
                           str], ...] = (
    ("signature",
     "diff.image_signature_verification_disabled",
     Severity.HIGH,
     "Image signature verification disabled since baseline",
     "Re-enable image signature verification.", "CWE-347",
     "T1195.002"),
    ("admission",
     "diff.admission_policy_enforcement_disabled",
     Severity.HIGH,
     "Admission policy enforcement disabled since baseline",
     "Re-enable admission policy enforcement.", "CWE-862",
     "T1611"),
    ("pod_security",
     "diff.pod_security_enforcement_disabled",
     Severity.HIGH,
     "Pod Security enforcement disabled since baseline",
     "Re-enable Pod Security enforcement.", "CWE-250", "T1611"),
    ("default_deny",
     "diff.network_policy_default_deny_disabled",
     Severity.HIGH,
     "NetworkPolicy default-deny disabled since baseline",
     "Re-apply default-deny NetworkPolicies.", "CWE-284",
     "T1021"),
    ("runtime_monitoring", "diff.runtime_monitoring_disabled",
     Severity.MEDIUM,
     "Runtime monitoring disabled since baseline",
     "Re-enable runtime monitoring.", "CWE-778", "T1562.001"),
    ("registry_scanning", "diff.registry_scanning_disabled",
     Severity.HIGH,
     "Registry scanning disabled since baseline",
     "Re-enable registry scanning.", "CWE-1104", "T1190"),
    ("audit_logging", "diff.audit_logging_disabled",
     Severity.HIGH, "Audit logging disabled since baseline",
     "Re-enable audit logging.", "CWE-778", "T1562.001"),
)

_DIFF_INDICATORS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("unpinned", "diff.unpinned_image_indicator_appeared",
     Severity.MEDIUM, "Unpinned image indicator appeared",
     "Pin images by digest.", "CWE-1104", "T1195.002"),
    ("privileged", "diff.privileged_container_indicator_appeared",
     Severity.CRITICAL, "Privileged container indicator appeared",
     "Drop privileged mode and dangerous capabilities.",
     "CWE-250", "T1611"),
    ("root", "diff.root_user_indicator_appeared",
     Severity.HIGH, "Root user indicator appeared",
     "Run as a dedicated non-root user.", "CWE-250", "T1611"),
    ("host_namespace", "diff.host_namespace_indicator_appeared",
     Severity.HIGH, "Host namespace indicator appeared",
     "Remove hostNetwork/hostPID/hostIPC.", "CWE-250", "T1611"),
)


def analyze_container_differential(baseline: Any, current: Any
                                   ) -> Tuple[List[Finding],
                                              Dict[str, Any]]:
    """Snapshot differential between two workload corpora.
    Regressions only: identical snapshots and improvements are
    quiet (twin controls)."""
    base_workloads, base_events = _split_corpus(baseline, ())
    cur_workloads, cur_events = _split_corpus(current, ())
    base_by_key = {w["key"]: w for w in base_workloads}
    c = _Collector()
    for cur in cur_workloads:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"workload:{cur['key']}"
        for field, check, sev, title, fix, cwe, attack in \
                _DIFF_POSTURE:
            if base[field] is True and cur[field] is False:
                c.add(sev, check, f"{title} in {cur['name']}",
                      "Container/K8s posture regressed "
                      "between snapshots. Provided data only; "
                      "no cluster or registry API was called "
                      "and no credential used.",
                      subject=subject,
                      evidence=f"workload={cur['name']} "
                               f"{field}=disabled",
                      remediation=fix, cwe=cwe, attack=attack,
                      workload=cur["name"],
                      namespace=cur["namespace"])
        if base["retention_days"] is not None and \
                cur["retention_days"] is not None and \
                base["retention_days"] >= RETENTION_MIN_DAYS and \
                cur["retention_days"] < RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.retention_crossed_threshold",
                  f"Audit retention crossed threshold in "
                  f"{cur['name']}",
                  "Audit retention fell below ninety days "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"workload={cur['name']} "
                           f"retention_days="
                           f"{int(cur['retention_days'])}",
                  remediation="Restore retention to at least "
                              "90 days.",
                  cwe="CWE-778", attack="T1070",
                  workload=cur["name"],
                  namespace=cur["namespace"])
        if base["token_age_days"] is not None and \
                cur["token_age_days"] is not None and \
                base["token_age_days"] <= TOKEN_AGE_MAX_DAYS and \
                cur["token_age_days"] > TOKEN_AGE_MAX_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.service_account_token_age_crossed_threshold",
                  f"Service-account token age crossed "
                  f"threshold in {cur['name']}",
                  "Oldest service-account token crossed "
                  "ninety days between snapshots.",
                  subject=subject,
                  evidence=f"workload={cur['name']} "
                           f"token_age_days="
                           f"{int(cur['token_age_days'])}",
                  remediation="Rotate the token; use "
                              "projected short-lived tokens.",
                  cwe="CWE-798", attack="T1552.007",
                  workload=cur["name"],
                  namespace=cur["namespace"])
        if base["namespace_count"] is not None and \
                cur["namespace_count"] is not None and \
                base["namespace_count"] <= \
                NAMESPACE_COUNT_MAX and \
                cur["namespace_count"] > NAMESPACE_COUNT_MAX:
            c.add(Severity.MEDIUM,
                  "diff.namespace_count_crossed_threshold",
                  f"Namespace count crossed threshold in "
                  f"{cur['name']}",
                  "Namespace count crossed fifty between "
                  "snapshots: tenancy sprawled.",
                  subject=subject,
                  evidence=f"workload={cur['name']} "
                           f"namespace_count="
                           f"{int(cur['namespace_count'])}",
                  remediation="Consolidate namespaces; "
                              "expire unused tenancies.",
                  cwe="CWE-269", attack="T1611",
                  workload=cur["name"],
                  namespace=cur["namespace"])
        if cur["prod"]:
            for family, check, sev, title, fix, cwe, attack in \
                    _DIFF_INDICATORS:
                if cur["indicators"][family] and \
                        not base["indicators"][family]:
                    c.add(sev, check, f"{title} in {cur['name']}",
                          "An exposure indicator absent from "
                          "the baseline export appears in the "
                          "current one. Provided data only, "
                          "never VERIFIED.",
                          subject=subject,
                          evidence=f"workload={cur['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          workload=cur["name"],
                          namespace=cur["namespace"])
        if base["support_known"] and not base["support_eol"] \
                and cur["support_eol"]:
            c.add(Severity.HIGH, "diff.support_ended",
                  f"Support ended for {cur['name']}",
                  "A workload crossed end of support "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"workload={cur['name']} support=eol",
                  remediation="Rebase onto a supported image.",
                  cwe="CWE-1104", attack="T1190",
                  workload=cur["name"],
                  namespace=cur["namespace"])
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.workload_became_ownerless_or_terminated",
                  f"Workload became ownerless in {cur['name']}",
                  "Workload ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"workload={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098",
                  workload=cur["name"],
                  namespace=cur["namespace"])
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_workload_newly_running",
                  f"Decommissioned workload newly running "
                  f"{cur['name']}",
                  "A decommissioned workload resumed "
                  "running between snapshots.",
                  subject=subject,
                  evidence=f"workload={cur['name']} running=true",
                  remediation="Scale to zero / delete, or "
                              "un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1611",
                  workload=cur["name"],
                  namespace=cur["namespace"])
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Workload review age crossed one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"workload={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the workload review.",
                  cwe="CWE-778", attack="T1611",
                  workload=cur["name"],
                  namespace=cur["namespace"])

    base_shared = set(_shared_fps(base_workloads,
                                  "pull_secret_fps"))
    for fp, holders in _shared_fps(cur_workloads,
                                   "pull_secret_fps").items():
        if fp in base_shared:
            continue
        if len({h["namespace"].lower() for h in holders}) < 2:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.image_pull_secret_fingerprint_newly_shared",
              "Image-pull-secret fingerprint newly shared "
              "across namespaces " + ", ".join(names[:4]),
              "A pull-secret fingerprint became shared "
              "between snapshots. Fingerprints only; no "
              "credential value was read.",
              subject="workloads:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="workloads=" + ",".join(names[:6]),
              remediation="One pull secret per namespace; "
                          "rotate.",
              cwe="CWE-798", attack="T1552.007",
              workload=names[0] if names else "")

    base_shadow = {e["key"] for e in _shadow_events(
        base_workloads, base_events)}
    for event in _shadow_events(cur_workloads, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_source",
              f"New shadow activity source {event['source']}",
              "Activity aggregates for a workload absent "
              "from the corpus appeared since baseline: a "
              "shadow workload or unregistered deployment. "
              "Aggregates are provided data, not live "
              "collection.",
              subject=f"workload:{event['key']}",
              evidence=f"workload={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the workload or remove it.",
              cwe="CWE-862", attack="T1611",
              workload=event["source"])

    inventory = _inventory(cur_workloads, cur_events)
    inventory["baseline_workloads"] = len(base_workloads)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory


# Lane-name aliases (entrypoint parity with other D4 lanes).
discover_container_k8s_corpus = discover_container_corpus
analyze_container_k8s_differential = analyze_container_differential
