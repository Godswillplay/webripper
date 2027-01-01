"""Cloud corpus discovery + snapshot differential (Wave 29 D4).

Single-account analysis (``app.cloud`` / ``app.cloud_ciem``) scores
one AWS/Azure/GCP posture export in isolation.  Dedicated cloud
posture / CIEM platforms also answer two cross-account questions,
offline, from data the operator already holds (cloud account /
tenant / subscription / project snapshot exports -- account,
provider, environment, owner, audit-logging / threat-detection /
public-access-block / encryption-by-default / MFA-enforcement /
key-rotation / config-recording posture, log retention, credential
age, admin count, runtime support state, credential and policy
fingerprints and the posture export itself -- plus activity/audit
aggregates):

* **Discovery** -- given a corpus of account snapshots plus
  activity aggregates, discover the account/credential/policy
  graph inside it.  Each account's export is run through the real
  base analyzer (``app.cloud.analyze_cloud_data``), then correlated
  across the corpus: audit logging, threat detection, account
  public-access block, encryption by default, MFA enforcement,
  key rotation and config recording off, short log retention,
  stale credentials and admin sprawl in prod accounts,
  public-exposure / wildcard-admin / external-access /
  weak-encryption / metadata-service indicators in prod accounts,
  end-of-life runtimes and silent or stale-reviewed critical
  accounts, credential fingerprints shared across accounts (and
  between prod and non-prod), policy fingerprints shared across
  accounts, posture-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-enabled accounts,
  duplicate identities, and activity aggregates for unknown
  accounts or recording a successful privileged action.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: audit/threat-detection/public-access-block/
  encryption/MFA/key-rotation/config-recording lost, retention,
  credential age or admin count crossing threshold, exposure
  indicators appearing, runtime support ending, credentials newly
  shared, owners lost, decommissioned accounts newly enabled,
  review staleness crossing threshold and new shadow activity
  sources.  Identical snapshots and improvements produce no
  findings (twin controls).

Nothing is connected to, fetched or probed; no cloud API is called
and no credential is used or read (only operator-supplied
fingerprints match).  Findings are static observations at POSSIBLE
confidence (``tier="observed"``), never VERIFIED -- activity
aggregates are provided data, not live collection by this lane.
Absence findings require explicit fields: a partial export that
omits audit, MFA or owner settings invents nothing.  Discovery is
corpus-seeded offline by design: it finds relationships inside
supplied snapshots/aggregates, it does not crawl a cloud
organisation, and an account absent from the supplied corpus is
invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .cloud import _sanitize_evidence
from .models import Finding, Severity

CLOUD_INTEL_VERSION = "2027-01-01.1"
MAX_ACCOUNTS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
RETENTION_MIN_DAYS = 90
CREDENTIAL_AGE_MAX_DAYS = 90
ADMIN_COUNT_MAX = 10
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
    "cloud.discovery.audit_logging_disabled_prod_account",
    "cloud.discovery.threat_detection_disabled_prod_account",
    "cloud.discovery.public_access_block_disabled_prod_account",
    "cloud.discovery.encryption_by_default_disabled_prod_account",
    "cloud.discovery.mfa_enforcement_disabled_prod_account",
    "cloud.discovery.key_rotation_disabled_prod_account",
    "cloud.discovery.config_recording_disabled_prod_account",
    "cloud.discovery.short_log_retention_prod_account",
    "cloud.discovery.stale_credential_prod_account",
    "cloud.discovery.admin_sprawl_prod_account",
    "cloud.discovery.public_exposure_indicator_prod_account",
    "cloud.discovery.wildcard_admin_indicator_prod_account",
    "cloud.discovery.external_access_indicator_prod_account",
    "cloud.discovery.weak_encryption_indicator_prod_account",
    "cloud.discovery.metadata_service_indicator_prod_account",
    "cloud.discovery.runtime_eol_critical_account",
    "cloud.discovery.credential_fingerprint_shared_across_accounts",
    "cloud.discovery.credential_fingerprint_shared_prod_nonprod",
    "cloud.discovery.policy_fingerprint_shared_across_accounts",
    "cloud.discovery.policy_drift_outlier",
    "cloud.discovery.ownerless_prod_account",
    "cloud.discovery.terminated_owner_active_account",
    "cloud.discovery.decommissioned_account_still_enabled",
    "cloud.discovery.duplicate_account_identity",
    "cloud.discovery.stale_review_critical_account",
    "cloud.discovery.silent_critical_account",
    "cloud.discovery.activity_unknown_account",
    "cloud.discovery.activity_privileged_action_aggregate",
    "cloud.diff.audit_logging_disabled",
    "cloud.diff.threat_detection_disabled",
    "cloud.diff.public_access_block_disabled",
    "cloud.diff.encryption_by_default_disabled",
    "cloud.diff.mfa_enforcement_disabled",
    "cloud.diff.key_rotation_disabled",
    "cloud.diff.config_recording_disabled",
    "cloud.diff.retention_crossed_threshold",
    "cloud.diff.credential_age_crossed_threshold",
    "cloud.diff.admin_count_crossed_threshold",
    "cloud.diff.public_exposure_indicator_appeared",
    "cloud.diff.wildcard_admin_indicator_appeared",
    "cloud.diff.external_access_indicator_appeared",
    "cloud.diff.weak_encryption_indicator_appeared",
    "cloud.diff.runtime_support_ended",
    "cloud.diff.credential_fingerprint_newly_shared",
    "cloud.diff.account_became_ownerless_or_terminated",
    "cloud.diff.decommissioned_account_newly_enabled",
    "cloud.diff.review_staleness_crossed_threshold",
    "cloud.diff.new_shadow_activity_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful aggregate statuses, runtime
# end-of-life states and runtimes, weak TLS/encryption values,
# public-principal tokens, privileged-action names, base-analyzer
# indicator kind families, and first-party account prefixes whose
# activity is expected even when an account registry export omits
# them (management/security/log-archive/audit/shared-services).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "pci", "cde"}
_DECOMMISSIONED = {"decommissioned", "archived", "deprecated",
                   "retired", "sunset", "eol", "closed", "deleted",
                   "suspended"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "observed", "recorded",
            "detected", "permitted", "active"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented"}
_RUNTIME_EOL = {"eol", "endoflife", "unsupported", "endofsale",
                "endofsupport", "discontinued", "deprecated"}
# Runtime identifiers past vendor support in the intel snapshot
# (normalised: lower-case, separators stripped).  A runtime merely
# absent from this table is never claimed end-of-life.
EOL_RUNTIMES = frozenset({
    "python27", "python36", "python37", "python38",
    "nodejs10x", "nodejs12x", "nodejs14x", "nodejs16x",
    "node10", "node12", "node14", "node16",
    "ruby25", "ruby27", "php74", "dotnetcore31", "dotnet5",
    "go116", "go117", "java8al1",
})
_WEAK_TLS = {"sslv3", "ssl3", "tls10", "tls11", "10", "11",
             "tlsv10", "tlsv11"}
_WEAK_ENCRYPTION = {"des", "3des", "rc4", "md5", "none",
                    "cleartext", "plaintext"}
_PUBLIC_PRINCIPALS = {"public", "anonymous", "allusers",
                      "allauthenticatedusers", "authenticatedusers",
                      "everyone", "internet"}
# Privileged control-plane actions (normalised) whose successful
# appearance in provided activity aggregates is itself a finding.
PRIVILEGED_ACTIONS = frozenset({
    "iamattachuserpolicy", "iamattachrolepolicy",
    "iamputuserpolicy", "iamputrolepolicy",
    "iamcreateaccesskey", "iamcreateloginprofile",
    "iamupdateassumerolepolicy", "iamcreatepolicyversion",
    "organizationsleaveorganization", "cloudtraildeletetrail",
    "cloudtrailstoplogging", "guarddutydisabledetector",
    "rootlogin", "consoleloginroot",
    "microsoftauthorizationroleassignmentswrite",
    "setiampolicy", "googlecloudresourcemanagerv1setiampolicy",
})
_PRIVILEGED_KINDS = {"privilegedaction", "rootlogin",
                     "adminaction", "privilegedactivity",
                     "privilegedoperation"}
KNOWN_ACCOUNT_PREFIXES = (
    "management-", "security-", "log-archive-", "audit-",
    "shared-services-", "network-", "org-", "aws-org-",
    "gcp-org-", "azure-management-", "cloudtrail-",
    "guardduty-", "defender-", "scc-",
)
_BASE_INDICATORS: Dict[str, Set[str]] = {
    "public_exposure": {
        "aws.s3.public_policy", "aws.s3.public_acl",
        "aws.ebs.snapshot_public", "aws.rds.publicly_accessible",
        "aws.lambda.public_resource_policy",
        "azure.storage.public_blob_access",
        "azure.sql.public_access", "azure.sql.firewall_world_open",
        "gcp.storage.public_binding", "gcp.sql.public_ip",
        "gcp.sql.authorized_network_world",
        "gcp.iam.public_member"},
    "wildcard_admin": {
        "aws.iam.wildcard_admin",
        "aws.iam.managed_admin_policy",
        "azure.rbac.custom_role_wildcard",
        "azure.rbac.overbroad_role",
        "gcp.iam.custom_role_dangerous",
        "gcp.iam.primitive_role"},
    "external_access": {
        "aws.s3.external_principal", "aws.kms.external_access",
        "aws.iam.trust_cross_account_no_external_id",
        "aws.iam.trust_wildcard_principal",
        "azure.rbac.guest_privileged",
        "gcp.iam.workload_identity_unrestricted"},
    "weak_encryption": {
        "aws.s3.encryption_disabled", "aws.ebs.unencrypted",
        "aws.rds.unencrypted", "aws.s3.transport_not_enforced",
        "azure.storage.tls_outdated", "azure.sql.tls_outdated",
        "azure.storage.http_allowed",
        "gcp.sql.ssl_not_required"},
    "metadata_service": {
        "aws.metadata.imdsv1_enabled",
        "aws.metadata.eks_imdsv1_or_hop_limit",
        "azure.metadata.imds_unrestricted",
        "azure.metadata.managed_identity_overbroad",
        "gcp.metadata.legacy_endpoints_enabled",
        "gcp.metadata.default_sa_full_scopes"},
}


def _known_account(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_ACCOUNT_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="cloud", title=title[:200],
        description=desc[:600],
        evidence=_sanitize_evidence(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "cloud_kind": check_id,
                  "lane": "cloud",
                  "mode_lane": "cloud",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {}),
                  **({"attack": attack} if attack else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "",
            attack: str = "") -> None:
        check_id = f"cloud.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject))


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


_BUNDLE_KEYS = ("cloud_corpus", "account_snapshots",
                "tenant_snapshots", "activity_aggregates",
                "cloud_activity_aggregates", "audit_aggregates",
                "baseline_snapshot", "current_snapshot")


def _export_of(raw: Dict[str, Any]) -> Optional[Any]:
    for key in ("export", "cloud_export", "posture_export",
                "bundle"):
        value = raw.get(key)
        if isinstance(value, (dict, list, str)) and value:
            return value
    # A snapshot may carry its provider export inline.
    inline = {k: raw[k] for k in ("aws", "azure", "gcp",
                                  "terraform_plan")
              if isinstance(raw.get(k), dict) and raw[k]}
    return inline or None


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested posture export."""
    export = _export_of(raw)
    if not export or not isinstance(export, dict):
        return set()
    export = {k: v for k, v in export.items()
              if k not in _BUNDLE_KEYS}
    if not export:
        return set()
    from .cloud import analyze_cloud_data
    kinds: Set[str] = set()
    try:
        for finding in analyze_cloud_data(None, export).findings:
            kinds.add(str(finding.metadata.get("kind", "")))
            kinds.add(str(finding.metadata.get("check_id", "")))
    except Exception:
        return kinds
    return kinds


def _fingerprints(raw: Dict[str, Any], *keys: str) -> Set[str]:
    fps: Set[str] = set()
    for key in keys:
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _normalise_account(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "cloud", "account_posture",
                  "policy", "controls")
    name = str(_first(src, "account", "name", "account_name",
                      "tenant", "subscription", "project",
                      "account_id", "tenant_id", "id")
               or "unnamed-account")
    account_id = str(_first(src, "account_id", "tenant_id",
                            "subscription_id", "project_id", "id",
                            "guid") or name)
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    retention = _num_worst(src, ("log_retention_days",
                                 "retention_days",
                                 "audit_log_retention_days"), "min")
    credential_age = _num_worst(
        src, ("credential_age_days", "max_credential_age_days",
              "access_key_age_days", "key_age_days",
              "oldest_key_age_days"), "max")
    admin_count = _num_worst(
        src, ("admin_count", "administrator_count",
              "privileged_account_count", "admins"), "max")
    support_days = _num(_first(src, "support_days_remaining",
                               "runtime_support_days_remaining"))
    runtime_state = _norm_token(_first(
        src, "runtime_status", "support_status",
        "runtime_support"))
    runtimes = {_norm_token(v) for v in
                _as_list(_first(src, "runtimes", "runtime",
                                "runtime_version"))
                if str(v or "").strip()}
    runtime_eol = (
        runtime_state in _RUNTIME_EOL
        or bool(runtimes & EOL_RUNTIMES)
        or (support_days is not None and support_days < 0)
        or _flag(src, ("runtime_eol",)) is True)
    runtime_known = bool(runtime_state) or bool(runtimes) or \
        support_days is not None or \
        _flag(src, ("runtime_eol",)) is not None
    kinds = _base_kinds(raw)
    indicators: Dict[str, bool] = {}
    flag_keys = {
        "public_exposure": ("public_exposure_indicator",
                            "public_resource_indicator",
                            "public_exposure"),
        "wildcard_admin": ("wildcard_admin_indicator",
                           "admin_policy_indicator",
                           "wildcard_admin"),
        "external_access": ("external_access_indicator",
                            "external_principal_indicator",
                            "cross_account_access_indicator"),
        "weak_encryption": ("weak_encryption_indicator",
                            "weak_tls_indicator",
                            "unencrypted_indicator"),
        "metadata_service": ("metadata_indicator",
                             "imdsv1_indicator",
                             "legacy_metadata_indicator",
                             "metadata_service_unrestricted"),
    }
    for family, base_kinds in _BASE_INDICATORS.items():
        indicators[family] = bool(kinds & base_kinds) or \
            _flag(src, flag_keys[family]) is True
    # Own intel over explicit fields: public principals, weak
    # TLS floors and weak encryption algorithms.
    principals = {_norm_token(v) for v in _as_list(
        _first(src, "public_principals", "principals"))
        if str(v or "").strip()}
    if principals & _PUBLIC_PRINCIPALS:
        indicators["public_exposure"] = True
    tls = _norm_token(_first(src, "min_tls_version",
                             "tls_version", "minimum_tls_version"))
    if tls in _WEAK_TLS:
        indicators["weak_encryption"] = True
    algorithm = _norm_token(_first(src, "encryption_algorithm",
                                   "encryption"))
    if algorithm in _WEAK_ENCRYPTION:
        indicators["weak_encryption"] = True
    return {
        "name": name, "id": account_id,
        "key": account_id.lower(),
        "provider": _norm_token(_first(src, "provider",
                                       "cloud_provider")),
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "active",
                               "account_enabled")),
        "audit_logging": _flag(
            src, ("audit_logging_enabled", "cloudtrail_enabled",
                  "activity_log_enabled", "audit_logs_enabled",
                  "logging_enabled"),
            ("audit_logging_disabled", "cloudtrail_disabled",
             "logging_disabled")),
        "threat_detection": _flag(
            src, ("threat_detection_enabled", "guardduty_enabled",
                  "defender_enabled",
                  "security_command_center_enabled",
                  "scc_enabled"),
            ("threat_detection_disabled", "guardduty_disabled",
             "defender_disabled")),
        "public_access_block": _flag(
            src, ("public_access_block_enabled",
                  "account_public_access_block",
                  "block_public_access",
                  "public_access_prevention_enforced"),
            ("public_access_block_disabled",
             "block_public_access_disabled")),
        "encryption_by_default": _flag(
            src, ("encryption_by_default",
                  "default_encryption_enabled",
                  "encryption_at_rest_enabled"),
            ("encryption_by_default_disabled",
             "default_encryption_disabled")),
        "mfa_enforcement": _flag(
            src, ("mfa_enforced", "mfa_enforcement_enabled",
                  "root_mfa_enabled", "privileged_mfa_enforced"),
            ("mfa_enforcement_disabled", "mfa_not_enforced",
             "root_mfa_disabled")),
        "key_rotation": _flag(
            src, ("key_rotation_enabled",
                  "kms_key_rotation_enabled",
                  "automatic_key_rotation"),
            ("key_rotation_disabled",)),
        "config_recording": _flag(
            src, ("config_recording_enabled", "aws_config_enabled",
                  "config_enabled", "asset_inventory_enabled",
                  "policy_recording_enabled"),
            ("config_recording_disabled", "aws_config_disabled",
             "config_disabled")),
        "log_retention_days": retention,
        "credential_age_days": credential_age,
        "admin_count": admin_count,
        "runtime_eol": runtime_eol,
        "runtime_known": runtime_known,
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_access_review_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_activity_days_ago",
                  "last_audit_event_days_ago", "silent_days",
                  "days_since_last_activity",
                  "last_seen_days_ago"), "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "posture_policy", "policy")
                            or ""),
        "credential_fps": _fingerprints(
            src, "credential_fingerprints",
            "access_key_fingerprints", "key_fingerprints",
            "fingerprints"),
        "policy_fps": _fingerprints(
            src, "policy_fingerprints", "policy_logic_fingerprints",
            "iam_policy_fingerprints", "policy_hashes"),
        "indicators": indicators,
        "base_kinds": kinds,
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "account", "source", "name",
                      "account_id", "tenant", "project",
                      "subscription") or "")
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


_ACCOUNT_KEYS = ("cloud_corpus", "account_snapshots",
                 "tenant_snapshots", "cloud_accounts", "accounts",
                 "tenants")
_EVENT_KEYS = ("activity_aggregates",
               "cloud_activity_aggregates", "audit_aggregates",
               "activity_events", "audit_events", "events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_accounts: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _ACCOUNT_KEYS:
            if corpus.get(key):
                raw_accounts = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_accounts = _dicts(list(corpus))
    accounts = [_normalise_account(a)
                for a in raw_accounts[:MAX_ACCOUNTS]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return accounts, normalised_events


def _inventory(accounts: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "accounts": len(accounts),
        "events": len(events),
        "activity_aggregates": len(events),
        "prod_accounts": sum(1 for a in accounts if a["prod"]),
        "critical_accounts": sum(
            1 for a in accounts if a["critical"]),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": CLOUD_INTEL_VERSION,
    }


def _shared_fps(accounts: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for account in accounts:
        for fp in account[field]:
            if account not in by_fp[fp]:
                by_fp[fp].append(account)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(accounts: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {a["name"].lower() for a in accounts} | \
        {a["id"].lower() for a in accounts}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_account(e["source"])]


# (field, discovery check, severity, title, remediation, cwe, attack)
_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str, str], ...] = (
    ("audit_logging",
     "discovery.audit_logging_disabled_prod_account",
     Severity.HIGH, "Audit logging disabled in prod account",
     "Enable organisation audit logging (CloudTrail/activity/"
     "audit logs) to a locked destination.", "CWE-778",
     "T1562.008"),
    ("threat_detection",
     "discovery.threat_detection_disabled_prod_account",
     Severity.HIGH, "Threat detection disabled in prod account",
     "Enable GuardDuty/Defender/Security Command Center.",
     "CWE-778", "T1562.001"),
    ("public_access_block",
     "discovery.public_access_block_disabled_prod_account",
     Severity.HIGH,
     "Public access block disabled in prod account",
     "Enable account-level public access block / public access "
     "prevention.", "CWE-276", "T1537"),
    ("encryption_by_default",
     "discovery.encryption_by_default_disabled_prod_account",
     Severity.MEDIUM,
     "Encryption by default disabled in prod account",
     "Enable default encryption at rest for new resources.",
     "CWE-311", "T1537"),
    ("mfa_enforcement",
     "discovery.mfa_enforcement_disabled_prod_account",
     Severity.HIGH, "MFA enforcement disabled in prod account",
     "Enforce phishing-resistant MFA for root/privileged "
     "identities.", "CWE-308", "T1078.004"),
    ("key_rotation",
     "discovery.key_rotation_disabled_prod_account",
     Severity.MEDIUM, "Key rotation disabled in prod account",
     "Enable automatic key rotation.", "CWE-324", "T1552.004"),
    ("config_recording",
     "discovery.config_recording_disabled_prod_account",
     Severity.MEDIUM, "Config recording disabled in prod account",
     "Enable config/asset recording for all resource types.",
     "CWE-778", "T1562.008"),
)

_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("public_exposure",
     "discovery.public_exposure_indicator_prod_account",
     Severity.HIGH, "Public exposure indicator in prod account",
     "Remove public grants; block public access at account "
     "level.", "CWE-276", "T1537"),
    ("wildcard_admin",
     "discovery.wildcard_admin_indicator_prod_account",
     Severity.HIGH, "Wildcard admin indicator in prod account",
     "Replace wildcard admin with scoped policies.",
     "CWE-269", "T1078.004"),
    ("external_access",
     "discovery.external_access_indicator_prod_account",
     Severity.HIGH, "External access indicator in prod account",
     "Remove or constrain external principals with org/"
     "external-id conditions.", "CWE-346", "T1199"),
    ("weak_encryption",
     "discovery.weak_encryption_indicator_prod_account",
     Severity.HIGH, "Weak encryption indicator in prod account",
     "Require modern TLS and encryption at rest everywhere.",
     "CWE-327", "T1040"),
    ("metadata_service",
     "discovery.metadata_service_indicator_prod_account",
     Severity.HIGH, "Metadata service indicator in prod account",
     "Enforce IMDSv2 / workload identity; restrict metadata "
     "access.", "CWE-918", "T1552.005"),
)


def discover_cloud_corpus(corpus: Any, *,
                          events: Sequence[Any] = ()
                          ) -> Tuple[List[Finding],
                                     Dict[str, Any]]:
    """Corpus discovery over cloud account snapshots + activity
    aggregates (corpus-seeded offline, provided data only)."""
    accounts, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for a in accounts:
        subject = f"account:{a['key']}"
        active = not a["decommissioned"] or a["enabled"] is True
        if a["prod"] and active:
            for field, check, sev, title, fix, cwe, attack in \
                    _POSTURE:
                if a[field] is False:
                    c.add(sev, check, f"{title} {a['name']}",
                          "Explicit posture export states the "
                          "control is off on a production cloud "
                          "account. Provided data only; no cloud "
                          "API was called and no credential used.",
                          subject=subject,
                          evidence=f"account={a['name']} "
                                   f"{field}=disabled",
                          remediation=fix, cwe=cwe, attack=attack)
            if a["log_retention_days"] is not None and \
                    a["log_retention_days"] < RETENTION_MIN_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.short_log_retention_prod_account",
                      f"Short log retention in prod account "
                      f"{a['name']}",
                      "Audit log retention is below ninety days "
                      "on a production account, so older "
                      "activity is unrecoverable from it.",
                      subject=subject,
                      evidence=f"account={a['name']} "
                               f"log_retention_days="
                               f"{int(a['log_retention_days'])}",
                      remediation="Retain audit logs at least "
                                  "90 days (longer if critical).",
                      cwe="CWE-778", attack="T1070")
            if a["credential_age_days"] is not None and \
                    a["credential_age_days"] > \
                    CREDENTIAL_AGE_MAX_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.stale_credential_prod_account",
                      f"Stale credential in prod account "
                      f"{a['name']}",
                      "Oldest credential in a production "
                      "account is over ninety days old: long-"
                      "lived keys outlive their need and their "
                      "custodians.",
                      subject=subject,
                      evidence=f"account={a['name']} "
                               f"credential_age_days="
                               f"{int(a['credential_age_days'])}",
                      remediation="Rotate keys every 90 days or "
                                  "replace with short-lived "
                                  "federated credentials.",
                      cwe="CWE-798", attack="T1552.004")
            if a["admin_count"] is not None and \
                    a["admin_count"] > ADMIN_COUNT_MAX:
                c.add(Severity.HIGH,
                      "discovery.admin_sprawl_prod_account",
                      f"Admin sprawl in prod account {a['name']}",
                      "More than ten administrators on a "
                      "production account: standing privilege "
                      "far beyond break-glass need.",
                      subject=subject,
                      evidence=f"account={a['name']} "
                               f"admin_count="
                               f"{int(a['admin_count'])}",
                      remediation="Cut standing admins; use "
                                  "just-in-time elevation.",
                      cwe="CWE-269", attack="T1078.004")
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if a["indicators"][family]:
                    c.add(sev, check, f"{title} {a['name']}",
                          "The account export (run through the "
                          "base cloud analyzer) or its explicit "
                          "indicator fields record this on a "
                          "production account. Provided data "
                          "only, never VERIFIED.",
                          subject=subject,
                          evidence=f"account={a['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack)
            if a["owner_present"] and not a["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_account",
                      f"Prod account has no owner {a['name']}",
                      "Production cloud account with an "
                      "explicitly empty owner: nobody is "
                      "accountable for its posture or billing.",
                      subject=subject,
                      evidence=f"account={a['name']} owner=",
                      remediation="Assign an owning team or "
                                  "decommission the account.",
                      cwe="CWE-862", attack="T1078.004")
        if a["critical"] and active and a["runtime_eol"]:
            c.add(Severity.HIGH,
                  "discovery.runtime_eol_critical_account",
                  f"End-of-life runtime in critical account "
                  f"{a['name']}",
                  "A runtime in a critical account is past "
                  "vendor support, so its vulnerabilities will "
                  "go unpatched.",
                  subject=subject,
                  evidence=f"account={a['name']} runtime=eol",
                  remediation="Upgrade to a supported runtime.",
                  cwe="CWE-1104", attack="T1190")
        if not a["decommissioned"] and \
                a["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_account",
                  f"Active account owned by terminated holder "
                  f"{a['name']}",
                  "Active cloud account whose owner has left: "
                  "posture and credential custody are unowned "
                  "in practice.",
                  subject=subject,
                  evidence=f"account={a['name']} "
                           f"owner_status={a['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "credentials.",
                  cwe="CWE-613", attack="T1078.004")
        if a["decommissioned"] and a["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_account_still_enabled",
                  f"Decommissioned account still enabled "
                  f"{a['name']}",
                  "Decommissioned cloud account still enabled: "
                  "an unowned account with live credentials "
                  "remains reachable.",
                  subject=subject,
                  evidence=f"account={a['name']} "
                           f"status={a['status']} enabled=true",
                  remediation="Close it or un-archive with "
                              "owner and baseline.",
                  cwe="CWE-862", attack="T1078.004")
        if a["critical"] and active and \
                a["review_days"] is not None and \
                a["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_account",
                  f"Stale access review in critical account "
                  f"{a['name']}",
                  "Critical account not reviewed for over a "
                  "year: privilege and exposure assumptions "
                  "are unverified.",
                  subject=subject,
                  evidence=f"account={a['name']} "
                           f"review_days={int(a['review_days'])}",
                  remediation="Run the access/posture review.",
                  cwe="CWE-778", attack="T1078.004")
        if a["critical"] and not a["decommissioned"] and \
                a["silent_days"] is not None and \
                a["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_account",
                  f"Silent critical account {a['name']}",
                  "Critical account has produced no audit "
                  "activity for over two weeks: logging may "
                  "be broken or suppressed, and the gap is "
                  "itself a blind spot.",
                  subject=subject,
                  evidence=f"account={a['name']} "
                           f"silent_days={int(a['silent_days'])}",
                  remediation="Restore audit logging and "
                              "account for the gap.",
                  cwe="CWE-778", attack="T1562.008")

    for fp, holders in _shared_fps(accounts,
                                   "credential_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "accounts:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_across_accounts",
              "Credential fingerprint shared across accounts "
              + ", ".join(names[:4]),
              "One credential fingerprint appears on multiple "
              "cloud accounts: compromise of one impersonates "
              "the others. Fingerprints only; no credential "
              "value was read.",
              subject=subject,
              evidence="accounts=" + ",".join(names[:6]),
              remediation="One credential per account; rotate.",
              cwe="CWE-798", attack="T1552.004")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_prod_nonprod",
                  "Prod credential fingerprint also in non-prod "
                  "account " + ", ".join(names[:4]),
                  "A production credential fingerprint also "
                  "appears on a non-prod account, bridging the "
                  "trust boundary.",
                  subject=subject,
                  evidence="accounts=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod "
                              "credentials; rotate.",
                  cwe="CWE-798", attack="T1552.004")

    for fp, holders in _shared_fps(accounts, "policy_fps").items():
        if not any(h["prod"] for h in holders):
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.MEDIUM,
              "discovery.policy_fingerprint_shared_across_accounts",
              "Policy fingerprint shared across accounts "
              + ", ".join(names[:4]),
              "The same policy-logic fingerprint runs on "
              "multiple accounts including a production one: "
              "one over-broad grant replicates across all of "
              "them. Fingerprints only.",
              subject="accounts:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="accounts=" + ",".join(names[:6]),
              remediation="Deduplicate policy ownership; scope "
                          "once, deploy deliberately.",
              cwe="CWE-710", attack="T1078.004")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for a in accounts:
        by_id[a["id"].lower()].append(a)
    for account_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_account_identity",
                  f"Duplicate account identity {account_id}",
                  "Two registry records share one account "
                  "identity under different names, so activity "
                  "attribution between them is ambiguous.",
                  subject=f"account-id:{account_id}",
                  evidence="accounts=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate registry "
                              "records.",
                  cwe="CWE-1059", attack="T1036")

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for a in accounts:
        if a["policy_group"]:
            groups[a["policy_group"]].append(a)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for a in members:
            retention = a["log_retention_days"]
            tuples[a["key"]] = (
                a["audit_logging"], a["threat_detection"],
                a["public_access_block"],
                a["encryption_by_default"], a["mfa_enforcement"],
                a["config_recording"],
                None if retention is None else
                retention >= RETENTION_MIN_DAYS)
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for a in members:
            if tuples[a["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Posture policy drift outlier account "
                      f"{a['name']}",
                      "Account diverges from the posture "
                      "policy shared by the rest of its group "
                      "(audit/threat-detection/public-access-"
                      "block/encryption/MFA/config/retention "
                      "tuple).",
                      subject=f"account:{a['key']}",
                      evidence=f"account={a['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group posture "
                                  "baseline.",
                      cwe="CWE-778", attack="T1562.008")

    for event in _shadow_events(accounts, normalised_events):
        c.add(Severity.HIGH, "discovery.activity_unknown_account",
              f"Activity aggregate for unknown account "
              f"{event['source']}",
              "Successful activity aggregates reference an "
              "account absent from the corpus: a shadow "
              "account or unregistered tenant. Aggregates "
              "are provided data, not live collection.",
              subject=f"account:{event['key']}",
              evidence=f"account={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the account or close it.",
              cwe="CWE-862", attack="T1078.004")
    for event in normalised_events:
        if event["privileged"] and event["successful"] and \
                not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.activity_privileged_action_aggregate",
                  f"Privileged action aggregate for "
                  f"{event['source'] or 'unknown account'}",
                  "Activity aggregates record a successful "
                  "privileged control-plane action (admin "
                  "grant, key creation, root login or audit "
                  "tampering class). Aggregates are provided "
                  "data, not live collection.",
                  subject=f"account:{event['key']}",
                  evidence=f"account={event['source']} "
                           f"kind={event['kind']} "
                           f"action={event['action']}",
                  remediation="Verify the action was approved; "
                              "prefer just-in-time elevation.",
                  cwe="CWE-269", attack="T1078.004")

    return c.findings, _inventory(accounts, normalised_events)


_DIFF_POSTURE: Tuple[Tuple[str, str, Severity, str, str, str,
                           str], ...] = (
    ("audit_logging", "diff.audit_logging_disabled",
     Severity.HIGH, "Audit logging disabled since baseline",
     "Re-enable organisation audit logging.", "CWE-778",
     "T1562.008"),
    ("threat_detection", "diff.threat_detection_disabled",
     Severity.HIGH, "Threat detection disabled since baseline",
     "Re-enable GuardDuty/Defender/SCC.", "CWE-778",
     "T1562.001"),
    ("public_access_block", "diff.public_access_block_disabled",
     Severity.HIGH,
     "Public access block disabled since baseline",
     "Re-enable account public access block.", "CWE-276",
     "T1537"),
    ("encryption_by_default",
     "diff.encryption_by_default_disabled",
     Severity.MEDIUM,
     "Encryption by default disabled since baseline",
     "Re-enable default encryption at rest.", "CWE-311",
     "T1537"),
    ("mfa_enforcement", "diff.mfa_enforcement_disabled",
     Severity.HIGH, "MFA enforcement disabled since baseline",
     "Re-enforce MFA for root/privileged identities.",
     "CWE-308", "T1078.004"),
    ("key_rotation", "diff.key_rotation_disabled",
     Severity.MEDIUM, "Key rotation disabled since baseline",
     "Re-enable automatic key rotation.", "CWE-324",
     "T1552.004"),
    ("config_recording", "diff.config_recording_disabled",
     Severity.MEDIUM, "Config recording disabled since baseline",
     "Re-enable config/asset recording.", "CWE-778",
     "T1562.008"),
)

_DIFF_INDICATORS: Tuple[Tuple[str, str, Severity, str, str, str,
                              str], ...] = (
    ("public_exposure",
     "diff.public_exposure_indicator_appeared",
     Severity.HIGH, "Public exposure indicator appeared",
     "Remove public grants.", "CWE-276", "T1537"),
    ("wildcard_admin", "diff.wildcard_admin_indicator_appeared",
     Severity.HIGH, "Wildcard admin indicator appeared",
     "Replace wildcard admin with scoped policies.",
     "CWE-269", "T1078.004"),
    ("external_access",
     "diff.external_access_indicator_appeared",
     Severity.HIGH, "External access indicator appeared",
     "Remove or constrain external principals.",
     "CWE-346", "T1199"),
    ("weak_encryption",
     "diff.weak_encryption_indicator_appeared",
     Severity.HIGH, "Weak encryption indicator appeared",
     "Require modern TLS and encryption at rest.",
     "CWE-327", "T1040"),
)


def analyze_cloud_differential(baseline: Any, current: Any
                               ) -> Tuple[List[Finding],
                                          Dict[str, Any]]:
    """Snapshot differential between two cloud-account corpora.
    Regressions only: identical snapshots and improvements are
    quiet (twin controls)."""
    base_accounts, base_events = _split_corpus(baseline, ())
    cur_accounts, cur_events = _split_corpus(current, ())
    base_by_key = {a["key"]: a for a in base_accounts}
    c = _Collector()
    for cur in cur_accounts:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"account:{cur['key']}"
        for field, check, sev, title, fix, cwe, attack in \
                _DIFF_POSTURE:
            if base[field] is True and cur[field] is False:
                c.add(sev, check, f"{title} in {cur['name']}",
                      "Cloud posture regressed between "
                      "snapshots. Provided data only; no cloud "
                      "API was called and no credential used.",
                      subject=subject,
                      evidence=f"account={cur['name']} "
                               f"{field}=disabled",
                      remediation=fix, cwe=cwe, attack=attack)
        if base["log_retention_days"] is not None and \
                cur["log_retention_days"] is not None and \
                base["log_retention_days"] >= \
                RETENTION_MIN_DAYS and \
                cur["log_retention_days"] < RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.retention_crossed_threshold",
                  f"Log retention crossed threshold in "
                  f"{cur['name']}",
                  "Audit log retention fell below ninety days "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"account={cur['name']} "
                           f"log_retention_days="
                           f"{int(cur['log_retention_days'])}",
                  remediation="Restore retention to at least "
                              "90 days.",
                  cwe="CWE-778", attack="T1070")
        if base["credential_age_days"] is not None and \
                cur["credential_age_days"] is not None and \
                base["credential_age_days"] <= \
                CREDENTIAL_AGE_MAX_DAYS and \
                cur["credential_age_days"] > \
                CREDENTIAL_AGE_MAX_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.credential_age_crossed_threshold",
                  f"Credential age crossed threshold in "
                  f"{cur['name']}",
                  "Oldest credential crossed ninety days "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"account={cur['name']} "
                           f"credential_age_days="
                           f"{int(cur['credential_age_days'])}",
                  remediation="Rotate the credential.",
                  cwe="CWE-798", attack="T1552.004")
        if base["admin_count"] is not None and \
                cur["admin_count"] is not None and \
                base["admin_count"] <= ADMIN_COUNT_MAX and \
                cur["admin_count"] > ADMIN_COUNT_MAX:
            c.add(Severity.HIGH,
                  "diff.admin_count_crossed_threshold",
                  f"Admin count crossed threshold in "
                  f"{cur['name']}",
                  "Administrator count crossed ten between "
                  "snapshots: standing privilege sprawled.",
                  subject=subject,
                  evidence=f"account={cur['name']} "
                           f"admin_count="
                           f"{int(cur['admin_count'])}",
                  remediation="Cut standing admins; use "
                              "just-in-time elevation.",
                  cwe="CWE-269", attack="T1078.004")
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
                          evidence=f"account={cur['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack)
        if base["runtime_known"] and not base["runtime_eol"] \
                and cur["runtime_eol"]:
            c.add(Severity.HIGH, "diff.runtime_support_ended",
                  f"Runtime support ended for {cur['name']}",
                  "A runtime crossed end of support between "
                  "snapshots.",
                  subject=subject,
                  evidence=f"account={cur['name']} runtime=eol",
                  remediation="Upgrade to a supported runtime.",
                  cwe="CWE-1104", attack="T1190")
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.account_became_ownerless_or_terminated",
                  f"Account became ownerless in {cur['name']}",
                  "Account ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"account={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098")
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_account_newly_enabled",
                  f"Decommissioned account newly enabled "
                  f"{cur['name']}",
                  "A decommissioned account resumed activity "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"account={cur['name']} enabled=true",
                  remediation="Close it or un-archive with "
                              "owner and baseline.",
                  cwe="CWE-862", attack="T1078.004")
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Access review age crossed one year between "
                  "snapshots.",
                  subject=subject,
                  evidence=f"account={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the access/posture review.",
                  cwe="CWE-778", attack="T1078.004")

    base_shared = set(_shared_fps(base_accounts,
                                  "credential_fps"))
    for fp, holders in _shared_fps(cur_accounts,
                                   "credential_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across "
              "accounts " + ", ".join(names[:4]),
              "A credential fingerprint became shared between "
              "snapshots. Fingerprints only; no credential "
              "value was read.",
              subject="accounts:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="accounts=" + ",".join(names[:6]),
              remediation="One credential per account; rotate.",
              cwe="CWE-798", attack="T1552.004")

    base_shadow = {e["key"] for e in _shadow_events(
        base_accounts, base_events)}
    for event in _shadow_events(cur_accounts, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_source",
              f"New shadow activity source {event['source']}",
              "Activity aggregates for an account absent from "
              "the corpus appeared since baseline: a shadow "
              "account or unregistered tenant. Aggregates are "
              "provided data, not live collection.",
              subject=f"account:{event['key']}",
              evidence=f"account={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the account or close it.",
              cwe="CWE-862", attack="T1078.004")

    inventory = _inventory(cur_accounts, cur_events)
    inventory["baseline_accounts"] = len(base_accounts)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory
