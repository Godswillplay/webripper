"""Supply-chain corpus discovery + snapshot differential (Wave 30 D4).

Single-project analysis (``app.supply_chain`` /
``app.supply_reachability``) scores one manifest/lockfile/SBOM set
in isolation.  Dedicated supply-chain platforms also answer two
cross-package questions, offline, from data the operator already
holds (package / registry / build-artifact / SBOM snapshot exports
-- package, ecosystem, environment, owner, attestation /
signature / hash-integrity / namespace-isolation /
trusted-publishing / install-script-policy / SBOM posture,
provenance retention, signing-credential age, publisher count,
support state, signing and build-policy fingerprints, dependency
and SBOM component lists and the manifest/lockfile export itself
-- plus download/install/publish activity aggregates):

* **Discovery** -- given a corpus of package snapshots plus
  activity aggregates, discover the package/signing/policy graph
  inside it.  Each package's export is run through the real base
  analyzer (``app.supply_chain.analyse_supply_chain_files``), then
  correlated across the corpus: attestation, signature, hash
  integrity, namespace isolation, trusted publishing,
  install-script policy and SBOM generation off, short provenance
  retention, stale signing credentials and publisher sprawl in
  prod packages, unpinned-version / dependency-confusion /
  weak-integrity / install-script / vulnerable-component
  indicators in prod packages, end-of-support and silent or
  stale-reviewed critical packages, signing fingerprints shared
  across packages (and between prod and non-prod), build-policy
  fingerprints shared across packages, posture-policy drift
  outliers, ownerless/terminated-owner/decommissioned-but-enabled
  packages, duplicate identities, and activity aggregates for
  unknown packages or recording a successful privileged publish
  action.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: attestation/signature/hash/namespace/trusted-
  publishing/install-script-policy/SBOM lost, retention,
  signing-credential age or publisher count crossing threshold,
  exposure indicators appearing, support ending, signing
  credentials newly shared, owners lost, decommissioned packages
  newly enabled, review staleness crossing threshold and new
  shadow activity sources.  Identical snapshots and improvements
  produce no findings (twin controls).

Nothing is connected to, fetched or probed; no registry API is
called and no credential is used or read (only operator-supplied
fingerprints match, and fingerprint/secret values are never
echoed).  Findings are static observations at POSSIBLE confidence
(``tier="observed"``), never VERIFIED -- activity aggregates are
provided data, not live collection by this lane.  Absence findings
require explicit fields: a partial export that omits attestation,
SBOM or owner settings invents nothing.  Discovery is
corpus-seeded offline by design: it finds relationships inside
supplied snapshots/aggregates, it does not crawl a registry, and
a package absent from the supplied corpus is invisible to it.
That limit is published in ``app/lane_depth.py`` alongside the D4
rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from .models import Severity
from .supply_chain import SupplyChainIssue

SUPPLY_INTEL_VERSION = "2027-01-01.1"
MAX_PACKAGES = 500
MAX_EVENTS = 20000
MAX_COMPONENTS = 1000
REVIEW_STALE_DAYS = 365
RETENTION_MIN_DAYS = 90
CREDENTIAL_AGE_MAX_DAYS = 90
PUBLISHER_COUNT_MAX = 10
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
    "supply_chain.discovery.attestation_enforcement_disabled_prod_package",
    "supply_chain.discovery.signature_verification_disabled_prod_package",
    "supply_chain.discovery.hash_integrity_enforcement_disabled_prod_package",
    "supply_chain.discovery.namespace_isolation_disabled_prod_package",
    "supply_chain.discovery.trusted_publishing_enforcement_disabled_prod_package",
    "supply_chain.discovery.install_script_policy_disabled_prod_package",
    "supply_chain.discovery.sbom_generation_disabled_prod_package",
    "supply_chain.discovery.short_provenance_retention_prod_package",
    "supply_chain.discovery.stale_signing_credential_prod_package",
    "supply_chain.discovery.publisher_sprawl_prod_package",
    "supply_chain.discovery.unpinned_version_indicator_prod_package",
    "supply_chain.discovery.dependency_confusion_indicator_prod_package",
    "supply_chain.discovery.weak_integrity_indicator_prod_package",
    "supply_chain.discovery.install_script_indicator_prod_package",
    "supply_chain.discovery.vulnerable_component_indicator_prod_package",
    "supply_chain.discovery.support_eol_critical_package",
    "supply_chain.discovery.signing_fingerprint_shared_across_packages",
    "supply_chain.discovery.signing_fingerprint_shared_prod_nonprod",
    "supply_chain.discovery.build_policy_fingerprint_shared_across_packages",
    "supply_chain.discovery.policy_drift_outlier",
    "supply_chain.discovery.ownerless_prod_package",
    "supply_chain.discovery.terminated_owner_active_package",
    "supply_chain.discovery.decommissioned_package_still_enabled",
    "supply_chain.discovery.duplicate_package_identity",
    "supply_chain.discovery.stale_review_critical_package",
    "supply_chain.discovery.silent_critical_package",
    "supply_chain.discovery.activity_unknown_package",
    "supply_chain.discovery.activity_privileged_publish_aggregate",
    "supply_chain.diff.attestation_enforcement_disabled",
    "supply_chain.diff.signature_verification_disabled",
    "supply_chain.diff.hash_integrity_enforcement_disabled",
    "supply_chain.diff.namespace_isolation_disabled",
    "supply_chain.diff.trusted_publishing_enforcement_disabled",
    "supply_chain.diff.install_script_policy_disabled",
    "supply_chain.diff.sbom_generation_disabled",
    "supply_chain.diff.retention_crossed_threshold",
    "supply_chain.diff.signing_credential_age_crossed_threshold",
    "supply_chain.diff.publisher_count_crossed_threshold",
    "supply_chain.diff.unpinned_version_indicator_appeared",
    "supply_chain.diff.dependency_confusion_indicator_appeared",
    "supply_chain.diff.weak_integrity_indicator_appeared",
    "supply_chain.diff.install_script_indicator_appeared",
    "supply_chain.diff.support_ended",
    "supply_chain.diff.signing_fingerprint_newly_shared",
    "supply_chain.diff.package_became_ownerless_or_terminated",
    "supply_chain.diff.decommissioned_package_newly_enabled",
    "supply_chain.diff.review_staleness_crossed_threshold",
    "supply_chain.diff.new_shadow_activity_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful aggregate statuses, support
# end-of-life states, floating version tokens, weak hash
# algorithms, known public registry hosts, install-script risk
# tokens, privileged publish actions, base-analyzer indicator kind
# families, popular package names (typosquat-ish neighbour check)
# and first-party package prefixes whose activity is expected even
# when a package registry export omits them
# (registry/mirror/SBOM/provenance/platform/system).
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
            "detected", "permitted", "active", "published",
            "downloaded", "installed"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented"}
_SUPPORT_EOL = {"eol", "endoflife", "unsupported", "endofsale",
                "endofsupport", "discontinued", "deprecated",
                "yanked", "abandoned"}
FLOATING_VERSION_TOKENS = frozenset({
    "latest", "*", "x", "main", "master", "head", "snapshot",
    "nightly", "canary", "next", "beta", "alpha", "dev",
    "development", "trunk", "default",
})
WEAK_HASH_ALGORITHMS = frozenset({
    "md5", "sha1", "crc32", "crc", "none", "null", "adler32",
})
PUBLIC_REGISTRY_HOSTS = frozenset({
    "registry.npmjs.org", "registry.yarnpkg.com",
    "registry.npmmirror.com", "pypi.org",
    "files.pythonhosted.org", "pypi.python.org", "crates.io",
    "static.crates.io", "rubygems.org", "repo.maven.apache.org",
    "repo1.maven.org", "central.maven.org", "nuget.org",
    "api.nuget.org", "packagist.org", "repo.packagist.org",
    "proxy.golang.org", "sum.golang.org", "hex.pm",
    "pub.dev", "registry.hub.docker.com", "docker.io",
    "ghcr.io", "quay.io",
})
_INSTALL_RISK_TOKENS = (
    "curl", "wget", "bash", "sh -c", "powershell", "eval(",
    "child_process", "os.system", "subprocess", "chmod +x",
    "http://", "https://", "base64", "node -e", "python -c",
)
# Privileged publish-side actions (normalised) whose successful
# appearance in provided activity aggregates is itself a finding.
PRIVILEGED_ACTIONS = frozenset({
    "publish", "publishpackage", "npmpublish", "twineupload",
    "cargopublish", "gempush", "dockerpush", "pushimage",
    "unpublish", "yankversion", "deleteversion", "deletepackage",
    "addmaintainer", "addowner", "removemaintainer",
    "transferownership", "addpublisher", "removepublisher",
    "disttagadd", "disttag", "createtoken", "createpublishtoken",
    "promoteartifact", "bypasssigning", "disableattestation",
    "disableprovenance", "grantpublish", "publishbypass",
})
_PRIVILEGED_KINDS = {"privilegedaction", "privilegedpublish",
                     "publishaction", "ownershiptransfer",
                     "maintainerchange", "privilegedactivity",
                     "privilegedoperation"}
KNOWN_PACKAGE_PREFIXES = (
    "registry-", "mirror-", "sbom-", "provenance-",
    "platform-", "system-", "internal-registry-",
    "artifact-registry-", "package-registry-",
)
# Popular package names for the typosquat-ish neighbour check: a
# corpus name one edit away from (but not equal to) one of these
# is a dependency-confusion indicator.  A name merely absent from
# this table is never claimed a typosquat.
POPULAR_PACKAGES = frozenset({
    "requests", "urllib3", "numpy", "pandas", "django", "flask",
    "lodash", "express", "react", "axios", "chalk", "debug",
    "commander", "moment", "underscore", "async", "webpack",
    "typescript", "eslint", "prettier", "jest", "mocha",
    "serde", "tokio", "rails", "spring", "log4j", "junit",
    "gson", "guava", "boto3", "setuptools", "pip", "wheel",
    "cryptography", "pillow", "sqlalchemy", "pytest",
})
_BASE_INDICATORS: Dict[str, Set[str]] = {
    "unpinned": {
        "requirements-unpinned", "manifest-range-unpinned",
        "manifest-unpinned-git-dependency", "lockfile-unpinned-vcs",
        "supply_chain.sbom_component_unpinned"},
    "confusion": {
        "dependency-confusion-public-overlap",
        "supply_chain.dependency_confusion_snapshot",
        "supply_chain.dependency_typosquat",
        "npmrc-missing-scope-registry",
        "npmrc-unscoped-private-registry",
        "pip-extra-index-url", "pipfile-multi-source",
        "poetry-supplemental-source"},
    "weak_integrity": {
        "lockfile-weak-hash", "lockfile-missing-integrity",
        "lockfile-malformed-integrity",
        "requirements-mixed-hashes",
        "supply_chain.lockfile_integrity_absent",
        "supply_chain.sbom_integrity_missing",
        "gemfile-missing-checksums", "gosum-missing-gomod-hash"},
    "install_script": {
        "supply_chain.install_script_risk",
        "supply_chain.binary_blob_in_package",
        "supply_chain.vendored_copy_risk"},
    "vulnerable": {
        "vulnerable-dependency",
        "supply_chain.sbom_vulnerable_component",
        "supply_chain.vuln_reachable",
        "supply_chain.vex_not_affected_unjustified"},
}


def _known_package(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_PACKAGE_PREFIXES)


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
             subject: str = "", package: str = "",
             ecosystem: str = "") -> SupplyChainIssue:
    issue = SupplyChainIssue(
        kind=check_id, title=title[:200],
        description=desc[:600], severity=sev,
        confidence="POSSIBLE", cwe=cwe,
        owasp="A08:2021 Software and Data Integrity Failures",
        file_path="supply-corpus", package=package[:200],
        ecosystem=ecosystem[:64],
        evidence=_sanitize_evidence(evidence, 400),
        remediation=remediation, source="wave30:provided-data",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "supply_kind": check_id,
                  "lane": "supply_chain",
                  "mode_lane": "supply_chain",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {}),
                  **({"attack": attack} if attack else {})})
    # Parity with Finding.tier for harness/report consumers; the
    # metadata copy above is the durable record.
    issue.tier = "observed"  # type: ignore[attr-defined]
    return issue


class _Collector:
    def __init__(self) -> None:
        self.findings: List[SupplyChainIssue] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            attack: str = "", package: str = "",
            ecosystem: str = "") -> None:
        check_id = f"supply_chain.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject, package=package, ecosystem=ecosystem))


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
                 "enforced"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete", "inactive",
                 "not_enforced"):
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


_BUNDLE_KEYS = ("supply_corpus", "supply_chain_corpus",
                "package_snapshots", "artifact_snapshots",
                "supply_activity_aggregates",
                "activity_aggregates", "download_aggregates",
                "install_aggregates", "publish_aggregates",
                "baseline_snapshot", "current_snapshot",
                "supply_baseline_snapshot",
                "supply_current_snapshot")


def _export_files(raw: Dict[str, Any]) -> Dict[str, str]:
    """Nested manifest/lockfile export as {path: text}, bounded."""
    for key in ("export", "files", "manifest_files",
                "lockfiles", "bundle_files"):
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
    from .supply_chain import analyse_supply_chain_files
    kinds: Set[str] = set()
    try:
        result = analyse_supply_chain_files(
            files, use_intel_db=False)
        for issue in result.issues:
            kinds.add(str(issue.kind or ""))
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


def _floating_spec(value: Any) -> bool:
    spec = str(value or "").strip().lower()
    if not spec:
        return False
    if spec in FLOATING_VERSION_TOKENS:
        return True
    if spec.startswith(("^", "~", ">=", ">", "<=", "<", "!=")):
        return True
    if "*" in spec or re.search(r"(^|[.\-])x($|[.\-])", spec):
        return True
    if spec.endswith(("-snapshot", "@latest", ":latest")):
        return True
    # VCS reference to a moving branch rather than a commit SHA.
    if ("git+" in spec or spec.startswith("git@")) and \
            not re.search(r"[0-9a-f]{40}", spec):
        return True
    return False


def _one_edit_away(a: str, b: str) -> bool:
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    short, long = (a, b) if len(a) < len(b) else (b, a)
    i = j = edits = 0
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        else:
            edits += 1
            j += 1
            if edits > 1:
                return False
    return True


def _typosquatish(name: str) -> bool:
    base = name.strip().lower().rsplit("/", 1)[-1]
    base = re.sub(r"[-_.]+", "", base)
    if len(base) < 4 or base in POPULAR_PACKAGES:
        return False
    return any(_one_edit_away(base, popular)
               for popular in POPULAR_PACKAGES)


def _script_risky(value: Any) -> bool:
    texts: List[str] = []
    if isinstance(value, dict):
        for key, script in value.items():
            if _norm_token(key) in ("preinstall", "install",
                                    "postinstall", "prepare",
                                    "prepublish", "setup"):
                texts.append(str(script or ""))
    elif isinstance(value, (list, tuple)):
        texts.extend(str(v or "") for v in value)
    elif isinstance(value, str):
        texts.append(value)
    for text in texts[:50]:
        low = text[:4096].lower()
        if any(token in low for token in _INSTALL_RISK_TOKENS):
            return True
    return False


def _component_indicators(raw: Dict[str, Any],
                          src: Dict[str, Any]) -> Dict[str, bool]:
    """Indicators from dependency / SBOM component lists inside
    the snapshot (bounded); explicit fields only."""
    found = {"unpinned": False, "confusion": False,
             "weak_integrity": False, "install_script": False,
             "vulnerable": False}
    components: List[Dict[str, Any]] = []
    for key in ("dependencies", "components", "packages_list",
                "sbom_components"):
        components.extend(_dicts(src.get(key)))
    sbom = src.get("sbom")
    if isinstance(sbom, dict):
        components.extend(_dicts(sbom.get("components")))
        components.extend(_dicts(sbom.get("packages")))
    for comp in components[:MAX_COMPONENTS]:
        spec = _first(comp, "version_spec", "spec", "version",
                      "versionInfo", "resolved_version")
        if _floating_spec(spec) or \
                _flag(comp, ("pinned",)) is False:
            found["unpinned"] = True
        if _flag(comp, ("public_registry_overlap",
                        "dependency_confusion_indicator",
                        "typosquat_indicator")) is True or \
                _first(comp, "typosquat_of", "similar_package"):
            found["confusion"] = True
        algorithms = {_norm_token(comp.get(key)) for key in
                      ("hash_algorithm", "integrity_algorithm",
                       "checksum_algorithm")}
        if algorithms & WEAK_HASH_ALGORITHMS or \
                _flag(comp, ("integrity_present",
                             "checksum_present",
                             "hash_present")) is False or \
                comp.get("hashes") == [] or \
                comp.get("checksums") == []:
            found["weak_integrity"] = True
        if _flag(comp, ("install_script_indicator",
                        "install_script_risk")) is True or \
                _script_risky(comp.get("scripts")) or \
                _script_risky(comp.get("install_scripts")):
            found["install_script"] = True
        if _flag(comp, ("vulnerable", "kev",
                        "vulnerable_indicator")) is True or \
                _as_list(_first(comp, "vuln_ids", "cves",
                                "vulnerabilities")):
            found["vulnerable"] = True
    return found


def _normalise_package(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "supply", "package_posture",
                  "policy", "controls", "metadata")
    name = str(_first(src, "package", "name", "package_name",
                      "artifact", "component", "package_id", "id")
               or "unnamed-package")
    package_id = str(_first(src, "package_id", "artifact_id",
                            "purl", "id", "guid") or name)
    ecosystem = str(_first(src, "ecosystem", "registry_type")
                    or "").lower()
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    retention = _num_worst(
        src, ("provenance_retention_days",
              "artifact_retention_days", "sbom_retention_days",
              "retention_days"), "min")
    credential_age = _num_worst(
        src, ("signing_key_age_days", "signing_credential_age_days",
              "publish_token_age_days", "credential_age_days",
              "key_age_days", "oldest_key_age_days"), "max")
    publisher_count = _num_worst(
        src, ("publisher_count", "maintainer_count",
              "maintainers_count", "admin_count"), "max")
    support_days = _num(_first(src, "support_days_remaining",
                               "maintenance_days_remaining"))
    support_state = _norm_token(_first(
        src, "support_status", "maintenance_status",
        "support_state"))
    support_eol = (
        support_state in _SUPPORT_EOL
        or (support_days is not None and support_days < 0)
        or _flag(src, ("deprecated", "yanked",
                       "support_eol")) is True)
    support_known = bool(support_state) or \
        support_days is not None or \
        _flag(src, ("deprecated", "yanked",
                    "support_eol")) is not None
    kinds = _base_kinds(raw)
    indicators: Dict[str, bool] = {}
    flag_keys = {
        "unpinned": ("unpinned_indicator",
                     "floating_version_indicator",
                     "unpinned_version"),
        "confusion": ("dependency_confusion_indicator",
                      "public_registry_overlap",
                      "typosquat_indicator",
                      "confusion_indicator"),
        "weak_integrity": ("weak_integrity_indicator",
                           "weak_hash_indicator",
                           "missing_integrity_indicator"),
        "install_script": ("install_script_indicator",
                           "install_script_risk"),
        "vulnerable": ("vulnerable_indicator",
                       "vulnerable_component_indicator", "kev"),
    }
    component = _component_indicators(raw, src)
    for family, base_kinds in _BASE_INDICATORS.items():
        indicators[family] = bool(kinds & base_kinds) or \
            _flag(src, flag_keys[family]) is True or \
            component[family]
    # Own intel over explicit fields: floating version specs,
    # public-registry resolution of a private package,
    # typosquat-ish names, weak hash algorithms, risky install
    # scripts and declared vulnerabilities.
    spec = _first(src, "version_spec", "spec", "version",
                  "resolved_version", "dist_tag")
    if _floating_spec(spec) or _flag(src, ("pinned",)) is False:
        indicators["unpinned"] = True
    host = _host_of(_first(src, "registry_url", "registry",
                           "resolved_url", "download_url",
                           "registry_host"))
    is_private = _flag(src, ("private", "internal",
                             "private_package")) is True or \
        _norm_token(_first(src, "visibility", "scope_kind")) in (
            "private", "internal")
    if _first(src, "typosquat_of", "similar_package") or \
            (is_private and host in PUBLIC_REGISTRY_HOSTS) or \
            _typosquatish(name):
        indicators["confusion"] = True
    algorithms = {_norm_token(src.get(key)) for key in
                  ("hash_algorithm", "integrity_algorithm",
                   "checksum_algorithm")}
    if algorithms & WEAK_HASH_ALGORITHMS or \
            _flag(src, ("integrity_present", "checksum_present",
                        "hash_present")) is False:
        indicators["weak_integrity"] = True
    if _script_risky(src.get("scripts")) or \
            _script_risky(src.get("install_scripts")) or \
            _script_risky(_first(src, "install_script",
                                 "postinstall_script")):
        indicators["install_script"] = True
    if _as_list(_first(src, "vuln_ids", "cves",
                       "vulnerabilities")) or \
            (_num(_first(src, "vulnerable_component_count",
                          "vuln_count")) or 0) > 0:
        indicators["vulnerable"] = True
    return {
        "name": name, "id": package_id,
        "key": package_id.lower(),
        "ecosystem": ecosystem,
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "active",
                               "package_enabled",
                               "publishing_enabled")),
        "attestation": _flag(
            src, ("attestation_enforced", "attestation_required",
                  "provenance_required", "provenance_enforced",
                  "attestation_verification_enabled"),
            ("attestation_disabled", "provenance_disabled",
             "attestation_not_required")),
        "signature": _flag(
            src, ("signature_verification_enabled",
                  "signature_required",
                  "sigstore_verification_enabled",
                  "artifact_signing_enforced"),
            ("signature_verification_disabled",
             "unsigned_artifacts_allowed")),
        "hash_integrity": _flag(
            src, ("hash_verification_enabled",
                  "lockfile_integrity_enforced",
                  "integrity_required",
                  "checksum_verification_enabled"),
            ("hash_verification_disabled",
             "integrity_not_required")),
        "namespace_isolation": _flag(
            src, ("namespace_isolation_enabled",
                  "private_registry_isolation_enabled",
                  "registry_isolation_enforced",
                  "dependency_confusion_protection_enabled"),
            ("namespace_isolation_disabled",
             "registry_isolation_disabled")),
        "trusted_publishing": _flag(
            src, ("trusted_publishing_enforced",
                  "trusted_publishing_required",
                  "oidc_publishing_enforced"),
            ("trusted_publishing_disabled",
             "long_lived_publish_tokens_allowed")),
        "install_script_policy": _flag(
            src, ("install_scripts_disabled",
                  "install_script_policy_enforced",
                  "ignore_scripts_enforced"),
            ("install_scripts_allowed",
             "install_script_policy_disabled")),
        "sbom": _flag(
            src, ("sbom_generation_enabled", "sbom_required",
                  "sbom_enforced"),
            ("sbom_generation_disabled", "sbom_not_required")),
        "retention_days": retention,
        "credential_age_days": credential_age,
        "publisher_count": publisher_count,
        "support_eol": support_eol,
        "support_known": support_known,
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_access_review_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_activity_days_ago",
                  "last_publish_days_ago", "silent_days",
                  "days_since_last_activity",
                  "last_seen_days_ago"), "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "posture_policy", "policy")
                            or ""),
        "signing_fps": _fingerprints(
            src, "signing_fingerprints",
            "signing_key_fingerprints",
            "credential_fingerprints", "key_fingerprints",
            "fingerprints"),
        "policy_fps": _fingerprints(
            src, "build_policy_fingerprints",
            "policy_fingerprints", "recipe_fingerprints",
            "policy_hashes"),
        "indicators": indicators,
        "base_kinds": kinds,
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "package", "source", "name",
                      "package_id", "artifact", "component")
               or "")
    status = _norm_token(_first(raw, "status", "outcome",
                                "result"))
    kind = _norm_token(_first(raw, "kind", "event", "event_type",
                              "type"))
    action = _norm_token(_first(raw, "action", "operation",
                                "api_action"))
    return {"source": name, "key": name.lower(), "status": status,
            "kind": kind, "action": action,
            "privileged": kind in _PRIVILEGED_KINDS or
            action in PRIVILEGED_ACTIONS,
            "successful": status in _SUCCESS or not status,
            "failed": status in _FAILED}


_PACKAGE_KEYS = ("supply_corpus", "supply_chain_corpus",
                 "package_snapshots", "artifact_snapshots",
                 "packages", "artifacts")
_EVENT_KEYS = ("supply_activity_aggregates",
               "activity_aggregates", "download_aggregates",
               "install_aggregates", "publish_aggregates",
               "activity_events", "events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_packages: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _PACKAGE_KEYS:
            if corpus.get(key):
                raw_packages = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_packages = _dicts(list(corpus))
    packages = [_normalise_package(p)
                for p in raw_packages[:MAX_PACKAGES]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return packages, normalised_events


def _inventory(packages: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "packages": len(packages),
        "events": len(events),
        "activity_aggregates": len(events),
        "prod_packages": sum(1 for p in packages if p["prod"]),
        "critical_packages": sum(
            1 for p in packages if p["critical"]),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": SUPPLY_INTEL_VERSION,
    }


def _shared_fps(packages: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for package in packages:
        for fp in package[field]:
            if package not in by_fp[fp]:
                by_fp[fp].append(package)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(packages: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {p["name"].lower() for p in packages} | \
        {p["id"].lower() for p in packages}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_package(e["source"])]


# (field, discovery check, severity, title, remediation, cwe, attack)
_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str, str], ...] = (
    ("attestation",
     "discovery.attestation_enforcement_disabled_prod_package",
     Severity.HIGH,
     "Attestation enforcement disabled in prod package",
     "Require SLSA/Sigstore attestation for prod artifacts and "
     "verify it at install time.", "CWE-345", "T1195.002"),
    ("signature",
     "discovery.signature_verification_disabled_prod_package",
     Severity.HIGH,
     "Signature verification disabled in prod package",
     "Verify artifact signatures (Sigstore/minisign/registry "
     "signing) before install.", "CWE-347", "T1195.002"),
    ("hash_integrity",
     "discovery.hash_integrity_enforcement_disabled_prod_package",
     Severity.HIGH,
     "Hash integrity enforcement disabled in prod package",
     "Enforce lockfile/SBOM hash verification on every install.",
     "CWE-353", "T1195.002"),
    ("namespace_isolation",
     "discovery.namespace_isolation_disabled_prod_package",
     Severity.HIGH,
     "Namespace isolation disabled in prod package",
     "Isolate private namespaces from public registries; claim "
     "or scope private names.", "CWE-427", "T1195.002"),
    ("trusted_publishing",
     "discovery.trusted_publishing_enforcement_disabled_prod_package",
     Severity.MEDIUM,
     "Trusted publishing enforcement disabled in prod package",
     "Publish via OIDC trusted publishing; remove long-lived "
     "publish tokens.", "CWE-798", "T1195.002"),
    ("install_script_policy",
     "discovery.install_script_policy_disabled_prod_package",
     Severity.HIGH,
     "Install-script policy disabled in prod package",
     "Install with scripts disabled (--ignore-scripts) or "
     "allowlist audited scripts only.", "CWE-829", "T1195.002"),
    ("sbom",
     "discovery.sbom_generation_disabled_prod_package",
     Severity.MEDIUM, "SBOM generation disabled in prod package",
     "Generate and retain a CycloneDX/SPDX SBOM per release.",
     "CWE-1104", "T1195"),
)

_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("unpinned",
     "discovery.unpinned_version_indicator_prod_package",
     Severity.MEDIUM, "Unpinned version indicator in prod package",
     "Pin exact versions with integrity hashes; never float on "
     "latest/ranges/branches in prod.", "CWE-1104", "T1195.002"),
    ("confusion",
     "discovery.dependency_confusion_indicator_prod_package",
     Severity.HIGH,
     "Dependency confusion indicator in prod package",
     "Claim/scope the name, pin resolution to the private "
     "registry, and isolate namespaces.", "CWE-427", "T1195.002"),
    ("weak_integrity",
     "discovery.weak_integrity_indicator_prod_package",
     Severity.HIGH, "Weak integrity indicator in prod package",
     "Require sha256+ integrity hashes for every artifact.",
     "CWE-328", "T1195.002"),
    ("install_script",
     "discovery.install_script_indicator_prod_package",
     Severity.HIGH, "Install-script indicator in prod package",
     "Install with scripts disabled or replace the package; "
     "audit what the script downloads/executes.", "CWE-829",
     "T1195.002"),
    ("vulnerable",
     "discovery.vulnerable_component_indicator_prod_package",
     Severity.HIGH,
     "Vulnerable component indicator in prod package",
     "Upgrade the affected component or record a justified VEX "
     "not_affected statement.", "CWE-1104", "T1190"),
)


def discover_supply_corpus(corpus: Any, *,
                           events: Sequence[Any] = ()
                           ) -> Tuple[List[SupplyChainIssue],
                                      Dict[str, Any]]:
    """Corpus discovery over package snapshots + activity
    aggregates (corpus-seeded offline, provided data only)."""
    packages, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for p in packages:
        subject = f"package:{p['key']}"
        active = not p["decommissioned"] or p["enabled"] is True
        if p["prod"] and active:
            for field, check, sev, title, fix, cwe, attack in \
                    _POSTURE:
                if p[field] is False:
                    c.add(sev, check, f"{title} {p['name']}",
                          "Explicit posture export states the "
                          "control is off on a production "
                          "package. Provided data only; no "
                          "registry API was called and no "
                          "credential used.",
                          subject=subject,
                          evidence=f"package={p['name']} "
                                   f"{field}=disabled",
                          remediation=fix, cwe=cwe, attack=attack,
                          package=p["name"],
                          ecosystem=p["ecosystem"])
            if p["retention_days"] is not None and \
                    p["retention_days"] < RETENTION_MIN_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.short_provenance_retention_prod_package",
                      f"Short provenance retention in prod "
                      f"package {p['name']}",
                      "Provenance/artifact retention is below "
                      "ninety days on a production package, so "
                      "older releases cannot be re-verified "
                      "from it.",
                      subject=subject,
                      evidence=f"package={p['name']} "
                               f"retention_days="
                               f"{int(p['retention_days'])}",
                      remediation="Retain provenance/SBOM "
                                  "artifacts at least 90 days.",
                      cwe="CWE-778", attack="T1070",
                      package=p["name"],
                      ecosystem=p["ecosystem"])
            if p["credential_age_days"] is not None and \
                    p["credential_age_days"] > \
                    CREDENTIAL_AGE_MAX_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.stale_signing_credential_prod_package",
                      f"Stale signing credential in prod "
                      f"package {p['name']}",
                      "Oldest signing/publish credential in a "
                      "production package is over ninety days "
                      "old: long-lived publish keys outlive "
                      "their need and their custodians.",
                      subject=subject,
                      evidence=f"package={p['name']} "
                               f"credential_age_days="
                               f"{int(p['credential_age_days'])}",
                      remediation="Rotate signing/publish "
                                  "credentials every 90 days or "
                                  "use short-lived OIDC "
                                  "publishing.",
                      cwe="CWE-798", attack="T1552",
                      package=p["name"],
                      ecosystem=p["ecosystem"])
            if p["publisher_count"] is not None and \
                    p["publisher_count"] > PUBLISHER_COUNT_MAX:
                c.add(Severity.HIGH,
                      "discovery.publisher_sprawl_prod_package",
                      f"Publisher sprawl in prod package "
                      f"{p['name']}",
                      "More than ten publishers/maintainers on "
                      "a production package: standing publish "
                      "privilege far beyond release need.",
                      subject=subject,
                      evidence=f"package={p['name']} "
                               f"publisher_count="
                               f"{int(p['publisher_count'])}",
                      remediation="Cut standing publishers; "
                                  "publish from CI via trusted "
                                  "publishing.",
                      cwe="CWE-269", attack="T1195.002",
                      package=p["name"],
                      ecosystem=p["ecosystem"])
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if p["indicators"][family]:
                    c.add(sev, check, f"{title} {p['name']}",
                          "The package export (run through the "
                          "base supply-chain analyzer), its "
                          "dependency/SBOM components or its "
                          "explicit indicator fields record "
                          "this on a production package. "
                          "Provided data only, never VERIFIED.",
                          subject=subject,
                          evidence=f"package={p['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          package=p["name"],
                          ecosystem=p["ecosystem"])
            if p["owner_present"] and not p["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_package",
                      f"Prod package has no owner {p['name']}",
                      "Production package with an explicitly "
                      "empty owner: nobody is accountable for "
                      "its releases or advisories.",
                      subject=subject,
                      evidence=f"package={p['name']} owner=",
                      remediation="Assign an owning team or "
                                  "deprecate the package.",
                      cwe="CWE-862", attack="T1195.002",
                      package=p["name"],
                      ecosystem=p["ecosystem"])
        if p["critical"] and active and p["support_eol"]:
            c.add(Severity.HIGH,
                  "discovery.support_eol_critical_package",
                  f"End-of-support critical package {p['name']}",
                  "A critical package is deprecated, yanked or "
                  "past vendor/maintainer support, so its "
                  "vulnerabilities will go unpatched.",
                  subject=subject,
                  evidence=f"package={p['name']} support=eol",
                  remediation="Migrate to a supported package "
                              "or fork with an owner.",
                  cwe="CWE-1104", attack="T1190",
                  package=p["name"], ecosystem=p["ecosystem"])
        if not p["decommissioned"] and \
                p["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_package",
                  f"Active package owned by terminated holder "
                  f"{p['name']}",
                  "Active package whose owner has left: "
                  "release and signing custody are unowned in "
                  "practice.",
                  subject=subject,
                  evidence=f"package={p['name']} "
                           f"owner_status={p['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "signing/publish credentials.",
                  cwe="CWE-613", attack="T1195.002",
                  package=p["name"], ecosystem=p["ecosystem"])
        if p["decommissioned"] and p["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_package_still_enabled",
                  f"Decommissioned package still enabled "
                  f"{p['name']}",
                  "Decommissioned package still enabled for "
                  "publishing/install: an unowned package "
                  "with live publish rights remains "
                  "reachable.",
                  subject=subject,
                  evidence=f"package={p['name']} "
                           f"status={p['status']} enabled=true",
                  remediation="Disable publishing or "
                              "un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1195.002",
                  package=p["name"], ecosystem=p["ecosystem"])
        if p["critical"] and active and \
                p["review_days"] is not None and \
                p["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_package",
                  f"Stale review in critical package "
                  f"{p['name']}",
                  "Critical package not reviewed for over a "
                  "year: maintainer, provenance and "
                  "vulnerability assumptions are unverified.",
                  subject=subject,
                  evidence=f"package={p['name']} "
                           f"review_days={int(p['review_days'])}",
                  remediation="Run the package/maintainer "
                              "review.",
                  cwe="CWE-778", attack="T1195.002",
                  package=p["name"], ecosystem=p["ecosystem"])
        if p["critical"] and not p["decommissioned"] and \
                p["silent_days"] is not None and \
                p["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_package",
                  f"Silent critical package {p['name']}",
                  "Critical package has produced no "
                  "download/install/publish activity for over "
                  "two weeks: collection may be broken or "
                  "the package abandoned, and the gap is "
                  "itself a blind spot.",
                  subject=subject,
                  evidence=f"package={p['name']} "
                           f"silent_days={int(p['silent_days'])}",
                  remediation="Restore activity collection "
                              "and account for the gap.",
                  cwe="CWE-778", attack="T1562.001",
                  package=p["name"], ecosystem=p["ecosystem"])

    for fp, holders in _shared_fps(packages,
                                   "signing_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "packages:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.signing_fingerprint_shared_across_packages",
              "Signing fingerprint shared across packages "
              + ", ".join(names[:4]),
              "One signing/publish credential fingerprint "
              "appears on multiple packages: compromise of one "
              "publishes as the others. Fingerprints only; no "
              "credential value was read.",
              subject=subject,
              evidence="packages=" + ",".join(names[:6]),
              remediation="One signing identity per package; "
                          "rotate.",
              cwe="CWE-798", attack="T1552",
              package=names[0] if names else "")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.signing_fingerprint_shared_prod_nonprod",
                  "Prod signing fingerprint also in non-prod "
                  "package " + ", ".join(names[:4]),
                  "A production signing fingerprint also "
                  "appears on a non-prod package, bridging the "
                  "trust boundary.",
                  subject=subject,
                  evidence="packages=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod signing "
                              "identities; rotate.",
                  cwe="CWE-798", attack="T1552",
                  package=names[0] if names else "")

    for fp, holders in _shared_fps(packages, "policy_fps").items():
        if not any(h["prod"] for h in holders):
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.MEDIUM,
              "discovery.build_policy_fingerprint_shared_across_packages",
              "Build-policy fingerprint shared across packages "
              + ", ".join(names[:4]),
              "The same build-policy/recipe fingerprint runs "
              "on multiple packages including a production "
              "one: one over-broad build grant replicates "
              "across all of them. Fingerprints only.",
              subject="packages:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="packages=" + ",".join(names[:6]),
              remediation="Deduplicate build-policy ownership; "
                          "scope once, deploy deliberately.",
              cwe="CWE-710", attack="T1195.002",
              package=names[0] if names else "")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for p in packages:
        by_id[p["id"].lower()].append(p)
    for package_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_package_identity",
                  f"Duplicate package identity {package_id}",
                  "Two registry records share one package "
                  "identity under different names, so activity "
                  "attribution between them is ambiguous.",
                  subject=f"package-id:{package_id}",
                  evidence="packages=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate registry "
                              "records.",
                  cwe="CWE-1059", attack="T1036",
                  package=sorted(
                      h["name"] for h in holders)[0])

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for p in packages:
        if p["policy_group"]:
            groups[p["policy_group"]].append(p)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for p in members:
            retention = p["retention_days"]
            tuples[p["key"]] = (
                p["attestation"], p["signature"],
                p["hash_integrity"], p["namespace_isolation"],
                p["trusted_publishing"], p["sbom"],
                None if retention is None else
                retention >= RETENTION_MIN_DAYS)
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for p in members:
            if tuples[p["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Posture policy drift outlier package "
                      f"{p['name']}",
                      "Package diverges from the posture "
                      "policy shared by the rest of its group "
                      "(attestation/signature/hash/namespace/"
                      "trusted-publishing/SBOM/retention "
                      "tuple).",
                      subject=f"package:{p['key']}",
                      evidence=f"package={p['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group posture "
                                  "baseline.",
                      cwe="CWE-778", attack="T1562.001",
                      package=p["name"],
                      ecosystem=p["ecosystem"])

    for event in _shadow_events(packages, normalised_events):
        c.add(Severity.HIGH, "discovery.activity_unknown_package",
              f"Activity aggregate for unknown package "
              f"{event['source']}",
              "Successful download/install/publish aggregates "
              "reference a package absent from the corpus: a "
              "shadow package or unregistered artifact. "
              "Aggregates are provided data, not live "
              "collection.",
              subject=f"package:{event['key']}",
              evidence=f"package={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the package or remove it.",
              cwe="CWE-862", attack="T1195.002",
              package=event["source"])
    for event in normalised_events:
        if event["privileged"] and event["successful"] and \
                not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.activity_privileged_publish_aggregate",
                  f"Privileged publish aggregate for "
                  f"{event['source'] or 'unknown package'}",
                  "Activity aggregates record a successful "
                  "privileged publish-side action (publish, "
                  "maintainer/owner change, token creation "
                  "or signing-bypass class). Aggregates are "
                  "provided data, not live collection.",
                  subject=f"package:{event['key']}",
                  evidence=f"package={event['source']} "
                           f"kind={event['kind']} "
                           f"action={event['action']}",
                  remediation="Verify the action was approved; "
                              "prefer CI trusted publishing.",
                  cwe="CWE-269", attack="T1195.002",
                  package=event["source"])

    return c.findings, _inventory(packages, normalised_events)


_DIFF_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str,
                           str], ...] = (
    ("attestation", "diff.attestation_enforcement_disabled",
     Severity.HIGH,
     "Attestation enforcement disabled since baseline",
     "Re-enable attestation enforcement.", "CWE-345",
     "T1195.002"),
    ("signature", "diff.signature_verification_disabled",
     Severity.HIGH,
     "Signature verification disabled since baseline",
     "Re-enable signature verification.", "CWE-347",
     "T1195.002"),
    ("hash_integrity", "diff.hash_integrity_enforcement_disabled",
     Severity.HIGH,
     "Hash integrity enforcement disabled since baseline",
     "Re-enable hash integrity enforcement.", "CWE-353",
     "T1195.002"),
    ("namespace_isolation", "diff.namespace_isolation_disabled",
     Severity.HIGH, "Namespace isolation disabled since baseline",
     "Re-enable namespace isolation.", "CWE-427", "T1195.002"),
    ("trusted_publishing",
     "diff.trusted_publishing_enforcement_disabled",
     Severity.MEDIUM,
     "Trusted publishing enforcement disabled since baseline",
     "Re-enforce OIDC trusted publishing.", "CWE-798",
     "T1195.002"),
    ("install_script_policy",
     "diff.install_script_policy_disabled",
     Severity.HIGH,
     "Install-script policy disabled since baseline",
     "Re-enable the install-script policy.", "CWE-829",
     "T1195.002"),
    ("sbom", "diff.sbom_generation_disabled",
     Severity.MEDIUM, "SBOM generation disabled since baseline",
     "Re-enable SBOM generation.", "CWE-1104", "T1195"),
)

_DIFF_INDICATORS: Tuple[Tuple[str, str, Severity, str, str, str,
                              str], ...] = (
    ("unpinned", "diff.unpinned_version_indicator_appeared",
     Severity.MEDIUM, "Unpinned version indicator appeared",
     "Pin exact versions with integrity hashes.", "CWE-1104",
     "T1195.002"),
    ("confusion", "diff.dependency_confusion_indicator_appeared",
     Severity.HIGH, "Dependency confusion indicator appeared",
     "Claim/scope the name and isolate resolution.", "CWE-427",
     "T1195.002"),
    ("weak_integrity", "diff.weak_integrity_indicator_appeared",
     Severity.HIGH, "Weak integrity indicator appeared",
     "Require sha256+ integrity hashes.", "CWE-328",
     "T1195.002"),
    ("install_script", "diff.install_script_indicator_appeared",
     Severity.HIGH, "Install-script indicator appeared",
     "Disable install scripts or audit the script.",
     "CWE-829", "T1195.002"),
)


def analyze_supply_differential(baseline: Any, current: Any
                                ) -> Tuple[List[SupplyChainIssue],
                                           Dict[str, Any]]:
    """Snapshot differential between two package corpora.
    Regressions only: identical snapshots and improvements are
    quiet (twin controls)."""
    base_packages, base_events = _split_corpus(baseline, ())
    cur_packages, cur_events = _split_corpus(current, ())
    base_by_key = {p["key"]: p for p in base_packages}
    c = _Collector()
    for cur in cur_packages:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"package:{cur['key']}"
        for field, check, sev, title, fix, cwe, attack in \
                _DIFF_POSTURE:
            if base[field] is True and cur[field] is False:
                c.add(sev, check, f"{title} in {cur['name']}",
                      "Supply-chain posture regressed between "
                      "snapshots. Provided data only; no "
                      "registry API was called and no "
                      "credential used.",
                      subject=subject,
                      evidence=f"package={cur['name']} "
                               f"{field}=disabled",
                      remediation=fix, cwe=cwe, attack=attack,
                      package=cur["name"],
                      ecosystem=cur["ecosystem"])
        if base["retention_days"] is not None and \
                cur["retention_days"] is not None and \
                base["retention_days"] >= RETENTION_MIN_DAYS and \
                cur["retention_days"] < RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.retention_crossed_threshold",
                  f"Provenance retention crossed threshold in "
                  f"{cur['name']}",
                  "Provenance retention fell below ninety days "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"package={cur['name']} "
                           f"retention_days="
                           f"{int(cur['retention_days'])}",
                  remediation="Restore retention to at least "
                              "90 days.",
                  cwe="CWE-778", attack="T1070",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])
        if base["credential_age_days"] is not None and \
                cur["credential_age_days"] is not None and \
                base["credential_age_days"] <= \
                CREDENTIAL_AGE_MAX_DAYS and \
                cur["credential_age_days"] > \
                CREDENTIAL_AGE_MAX_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.signing_credential_age_crossed_threshold",
                  f"Signing credential age crossed threshold "
                  f"in {cur['name']}",
                  "Oldest signing/publish credential crossed "
                  "ninety days between snapshots.",
                  subject=subject,
                  evidence=f"package={cur['name']} "
                           f"credential_age_days="
                           f"{int(cur['credential_age_days'])}",
                  remediation="Rotate the credential.",
                  cwe="CWE-798", attack="T1552",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])
        if base["publisher_count"] is not None and \
                cur["publisher_count"] is not None and \
                base["publisher_count"] <= \
                PUBLISHER_COUNT_MAX and \
                cur["publisher_count"] > PUBLISHER_COUNT_MAX:
            c.add(Severity.HIGH,
                  "diff.publisher_count_crossed_threshold",
                  f"Publisher count crossed threshold in "
                  f"{cur['name']}",
                  "Publisher/maintainer count crossed ten "
                  "between snapshots: standing publish "
                  "privilege sprawled.",
                  subject=subject,
                  evidence=f"package={cur['name']} "
                           f"publisher_count="
                           f"{int(cur['publisher_count'])}",
                  remediation="Cut standing publishers; use "
                              "CI trusted publishing.",
                  cwe="CWE-269", attack="T1195.002",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])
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
                          evidence=f"package={cur['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          package=cur["name"],
                          ecosystem=cur["ecosystem"])
        if base["support_known"] and not base["support_eol"] \
                and cur["support_eol"]:
            c.add(Severity.HIGH, "diff.support_ended",
                  f"Support ended for {cur['name']}",
                  "A package crossed end of support between "
                  "snapshots.",
                  subject=subject,
                  evidence=f"package={cur['name']} support=eol",
                  remediation="Migrate to a supported package.",
                  cwe="CWE-1104", attack="T1190",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.package_became_ownerless_or_terminated",
                  f"Package became ownerless in {cur['name']}",
                  "Package ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"package={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_package_newly_enabled",
                  f"Decommissioned package newly enabled "
                  f"{cur['name']}",
                  "A decommissioned package resumed activity "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"package={cur['name']} enabled=true",
                  remediation="Disable publishing or "
                              "un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1195.002",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Package review age crossed one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"package={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the package review.",
                  cwe="CWE-778", attack="T1195.002",
                  package=cur["name"],
                  ecosystem=cur["ecosystem"])

    base_shared = set(_shared_fps(base_packages, "signing_fps"))
    for fp, holders in _shared_fps(cur_packages,
                                   "signing_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.signing_fingerprint_newly_shared",
              "Signing fingerprint newly shared across "
              "packages " + ", ".join(names[:4]),
              "A signing fingerprint became shared between "
              "snapshots. Fingerprints only; no credential "
              "value was read.",
              subject="packages:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="packages=" + ",".join(names[:6]),
              remediation="One signing identity per package; "
                          "rotate.",
              cwe="CWE-798", attack="T1552",
              package=names[0] if names else "")

    base_shadow = {e["key"] for e in _shadow_events(
        base_packages, base_events)}
    for event in _shadow_events(cur_packages, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_source",
              f"New shadow activity source {event['source']}",
              "Activity aggregates for a package absent from "
              "the corpus appeared since baseline: a shadow "
              "package or unregistered artifact. Aggregates "
              "are provided data, not live collection.",
              subject=f"package:{event['key']}",
              evidence=f"package={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the package or remove it.",
              cwe="CWE-862", attack="T1195.002",
              package=event["source"])

    inventory = _inventory(cur_packages, cur_events)
    inventory["baseline_packages"] = len(base_packages)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory


# Lane-name aliases (entrypoint parity with other D4 lanes).
discover_supply_chain_corpus = discover_supply_corpus
analyze_supply_chain_differential = analyze_supply_differential
