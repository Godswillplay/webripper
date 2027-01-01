"""Privacy corpus discovery + snapshot differential (Wave 33 D4).

Single-surface analysis (``app.privacy``) scores one provided
dataset/page/cookie/consent/retention/policy/DSAR surface in
isolation.  Dedicated privacy programmes also answer two
cross-system questions, offline, from data the operator already
holds (processing-system / records-of-processing snapshots --
system, environment, owner, consent defaults and dark-pattern
signals, pre-consent and post-reject tracking, GPC handling,
retention, deletion/DSR/opt-out mechanisms, sale/share,
sensitive and children's data, biometric/emotion inference,
session replay and fingerprinting, tracker/SDK sprawl,
international transfers, personal-data egress and bulk
datasets, re-identification risk, DSAR response periods,
precise geolocation / advertising IDs, subject-identifier
fingerprints and the nested privacy export itself -- plus
data-activity aggregates):

* **Discovery** -- given a corpus of processing-system
  snapshots plus data-activity aggregates, discover the
  system/subject/policy graph inside it.  Each snapshot's
  nested export is run through the real base analyzer
  (``app.privacy.analyze_privacy``), then correlated across
  the corpus: consent default/auto-granted, pre-consent and
  post-reject/withdrawal tracking, GPC not honoured, consent
  dark patterns, indefinite or excessive retention, absent
  deletion/DSR mechanisms, sale/share without opt-out,
  sensitive or children's data without limit-use/parental
  consent, biometric/emotion/sensitive inference, session
  replay or fingerprinting, tracker sprawl or ungated SDKs,
  international transfer without a safeguard signal,
  personal-data egress or bulk-dataset indicators,
  re-identification risk, overdue DSAR response and precise
  geolocation / advertising-ID collection in prod systems,
  silent or stale-reviewed critical systems, subject-
  identifier fingerprints shared across systems (and between
  prod and non-prod), posture-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-active
  systems, duplicate identities, and activity aggregates for
  unknown systems or recording a successful sensitive-data
  export/sale/share action.
* **Differential** -- given baseline and current snapshots,
  prove what regressed: consent/tracking/GPC/dark-pattern
  posture lost, retention or tracker count crossing
  threshold, rights mechanisms removed or DSAR response
  becoming overdue, exposure indicators appearing, subject
  fingerprints newly shared, owners lost, decommissioned
  systems newly active, review staleness crossing threshold
  and new shadow activity sources.  Identical snapshots and
  improvements produce no findings (twin controls).

Nothing is fetched, probed or contacted; no consent flow is
crawled and no third party is reached.  Raw personal data is
never read into a finding: subject identifiers match only as
operator-supplied fingerprints (stored hashed, never echoed)
and every title/evidence string passes the base lane's PII
redaction, so only masked shapes can appear.  Findings are
static observations at POSSIBLE confidence
(``tier="observed"``), never VERIFIED -- activity aggregates
are provided data, not live collection by this lane, and
this is a surface review, not legal advice.  Absence
findings require explicit fields: a partial export that
omits consent, retention or rights settings invents nothing.
Discovery is corpus-seeded offline by design: it finds
relationships inside supplied snapshots/aggregates, it does
not crawl a consent flow, and a system absent from the
supplied corpus is invisible to it.  That limit is published
in ``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import Finding, Severity

PRIVACY_INTEL_VERSION = "2027-01-01.1"
MAX_SYSTEMS = 500
MAX_EVENTS = 20000
MAX_COMPONENTS = 1000
REVIEW_STALE_DAYS = 365
RETENTION_MAX_DAYS = 1825
TRACKER_MAX = 20
DSAR_MAX_DAYS = 45
BULK_RECORD_MIN = 100000
SILENT_MAX_DAYS = 14
K_ANONYMITY_MIN = 5

CHECK_IDS: Tuple[str, ...] = (
    "privacy.discovery.consent_default_granted_prod_system",
    "privacy.discovery.pre_consent_tracking_indicator_prod_system",
    "privacy.discovery.post_reject_tracking_indicator_prod_system",
    "privacy.discovery.gpc_not_honored_prod_system",
    "privacy.discovery.consent_dark_pattern_prod_system",
    "privacy.discovery.indefinite_or_excessive_retention_prod_system",
    "privacy.discovery.deletion_or_dsr_mechanism_absent_prod_system",
    "privacy.discovery.sale_share_without_opt_out_prod_system",
    "privacy.discovery.sensitive_or_childrens_data_unprotected_prod_system",
    "privacy.discovery.biometric_emotion_or_inferred_sensitive_prod_system",
    "privacy.discovery.session_replay_or_fingerprinting_prod_system",
    "privacy.discovery.tracker_sprawl_or_ungated_sdk_prod_system",
    "privacy.discovery.international_transfer_without_safeguard_prod_system",
    "privacy.discovery.pii_egress_or_bulk_dataset_prod_system",
    "privacy.discovery.reidentification_risk_prod_system",
    "privacy.discovery.dsar_response_overdue_prod_system",
    "privacy.discovery.precise_geolocation_or_ad_id_prod_system",
    "privacy.discovery.subject_fingerprint_shared_across_systems",
    "privacy.discovery.subject_fingerprint_shared_prod_nonprod",
    "privacy.discovery.policy_drift_outlier",
    "privacy.discovery.ownerless_prod_system",
    "privacy.discovery.terminated_owner_active_system",
    "privacy.discovery.decommissioned_system_still_active",
    "privacy.discovery.duplicate_system_identity",
    "privacy.discovery.stale_review_critical_system",
    "privacy.discovery.silent_critical_system",
    "privacy.discovery.activity_unknown_system",
    "privacy.discovery.activity_sensitive_export_aggregate",
    "privacy.diff.consent_default_granted",
    "privacy.diff.pre_consent_tracking_appeared",
    "privacy.diff.post_reject_tracking_appeared",
    "privacy.diff.gpc_honoring_lost",
    "privacy.diff.consent_dark_pattern_appeared",
    "privacy.diff.retention_crossed_threshold",
    "privacy.diff.rights_mechanism_removed",
    "privacy.diff.sale_share_without_opt_out_appeared",
    "privacy.diff.sensitive_childrens_unprotected_appeared",
    "privacy.diff.biometric_emotion_appeared",
    "privacy.diff.session_replay_fingerprinting_appeared",
    "privacy.diff.tracker_sprawl_appeared",
    "privacy.diff.transfer_safeguard_lost",
    "privacy.diff.pii_egress_bulk_appeared",
    "privacy.diff.reidentification_appeared",
    "privacy.diff.subject_fingerprint_newly_shared",
    "privacy.diff.system_became_ownerless_or_terminated",
    "privacy.diff.decommissioned_system_newly_active",
    "privacy.diff.review_staleness_crossed_threshold",
    "privacy.diff.new_shadow_activity_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful aggregate statuses,
# sensitive data-category tokens, sensitive-export actions and
# first-party/CMP sources whose activity is expected even when
# a snapshot export omits them.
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
            "detected", "permitted", "active", "granted",
            "applied", "created", "exported", "shared", "sold"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented"}
SENSITIVE_CATEGORIES = frozenset({
    "health", "medical", "biometric", "biometrics", "genetic",
    "genetics", "political", "religious", "religion",
    "sexualorientation", "sexuallife", "race", "ethnicity",
    "racial", "tradeunion", "preciselocation",
    "precisegeolocation", "financialvulnerability",
    "mentalhealth", "diagnosis",
})
CHILD_CATEGORIES = frozenset({
    "children", "childrens", "child", "minors", "minor",
    "under13", "under16", "kids",
})
SENSITIVE_EXPORT_ACTIONS = frozenset({
    "bulkexport", "exportpersonaldata", "personaldataexport",
    "piiexport", "exportpii", "datasale", "sellpersonaldata",
    "saleofpersonaldata", "sharepersonaldata",
    "sharingpersonaldata", "sensitivedataexport",
    "exportsensitivedata", "downloaddataset", "datasetdownload",
    "bulkdownload", "childrensdataaccess", "biometricexport",
    "exportbiometrics", "preciselocationexport",
    "exportpreciselocation", "dsarexportdownload",
    "exportallusers", "alluserexport", "customerdataexport",
    "exportcustomerdata",
})
_SENSITIVE_KINDS = {"sensitiveexport", "bulkexport", "datasale",
                    "datashare", "personaldataexport",
                    "sensitiveactivity", "sensitiveoperation"}
KNOWN_SOURCE_PREFIXES = (
    "system-", "platform-", "monitoring-", "logging-",
    "privacy-", "consent-", "cmp-", "consent-management",
    "privacy-center", "privacy-centre",
)


def _known_source(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SOURCE_PREFIXES)


def _redact(text: Any, limit: int = 400) -> str:
    """Masked-only evidence: the base lane's PII redaction, so a
    raw email/card/ID/coordinate in a system label can never
    reach a finding unmasked."""
    from .privacy import redact_text
    return redact_text(str(text or ""), limit)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "", system: str = "") -> Finding:
    return Finding(
        severity=sev, category="privacy",
        title=_redact(title, 200), description=_redact(desc, 600),
        evidence=_redact(evidence, 400),
        file_path="privacy-corpus", remediation=remediation,
        confidence="POSSIBLE",
        metadata={"check_id": check_id, "kind": check_id,
                  "privacy_kind": check_id,
                  "lane": "privacy", "mode_lane": "privacy",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": _redact(subject, 200),
                  "resource": _redact(system, 200),
                  "system": _redact(system, 200),
                  "source": "wave33:provided-data",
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
            attack: str = "", system: str = "") -> None:
        check_id = f"privacy.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject, system=system))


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
                 "enforced", "always", "granted", "accepted",
                 "honored", "honoured", "available"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete", "inactive",
                 "not_enforced", "never", "not required",
                 "optional", "denied", "rejected", "ignored",
                 "unavailable", "indefinite"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip().rstrip("%").replace(",", ""))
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
    (longest retention/response, largest count/staleness)."""
    values = [v for v in (_num(src.get(k)) for k in keys)
              if v is not None]
    if not values:
        return None
    if mode == "min":
        return min(values)
    return max(values)


_BUNDLE_KEYS = ("privacy_corpus", "processing_corpus",
                "system_snapshots", "processing_snapshots",
                "privacy_snapshots", "corpus",
                "privacy_activity_aggregates",
                "data_activity_aggregates", "activity_aggregates",
                "events", "baseline_snapshot", "current_snapshot",
                "privacy_baseline_snapshot",
                "privacy_current_snapshot", "baseline", "current")


def _export_data(raw: Dict[str, Any]) -> Any:
    """Nested privacy export as a base-analyzer payload, bounded;
    bundle-shaped exports are not re-routed."""
    for key in ("export", "privacy_export", "surface_export",
                "snapshot_export"):
        value = raw.get(key)
        if isinstance(value, dict) and value and not any(
                k in value for k in _BUNDLE_KEYS):
            return value
        if isinstance(value, str) and value.strip():
            return value[:200000]
    return None


# Base-analyzer kind -> indicator family.  Kinds that already
# encode the missing safeguard (no-limit-use, no-consent-signal,
# no-safeguard) map directly; sale/share needs the opt-out
# absence kind alongside it before it counts.
_BASE_KIND_FAMILY = {
    "privacy-consent-default-granted": "consent_default",
    "privacy-consent-auto-granted": "consent_default",
    "privacy-pre-consent-tracker-request": "pre_consent",
    "privacy-pre-consent-tracking-cookie": "pre_consent",
    "privacy-pre-consent-storage-identifier": "pre_consent",
    "privacy-pre-consent-pii-egress": "pre_consent",
    "privacy-pre-consent-tcf-mismatch": "pre_consent",
    "privacy-trackers-without-consent-signal": "pre_consent",
    "privacy-consent-event-before-decision": "pre_consent",
    "privacy-post-reject-tracker-continues": "post_reject",
    "privacy-post-reject-cookie-persists": "post_reject",
    "privacy-post-reject-storage-persists": "post_reject",
    "privacy-consent-withdrawal-ineffective": "post_reject",
    "privacy-consent-partial-ignored": "post_reject",
    "privacy-gpc-not-honored": "gpc",
    "privacy-gpc-ignored-in-capture": "gpc",
    "privacy-consent-no-reject-option": "dark_pattern",
    "privacy-bundled-consent": "dark_pattern",
    "privacy-consent-prechecked": "dark_pattern",
    "privacy-cookie-wall": "dark_pattern",
    "privacy-consent-accept-reject-asymmetry": "dark_pattern",
    "privacy-retention-indefinite": "retention",
    "privacy-retention-excessive-period": "retention",
    "privacy-log-retention-indefinite": "retention",
    "privacy-backup-retention-indefinite": "retention",
    "privacy-soft-delete-never-purged": "retention",
    "privacy-erasure-backup-lag": "retention",
    "privacy-no-deletion-mechanism": "rights_absent",
    "privacy-no-dsr-mechanism": "rights_absent",
    "privacy-deletion-disabled": "rights_absent",
    "privacy-dsr-disabled": "rights_absent",
    "privacy-dsr-barrier": "rights_absent",
    "privacy-sensitive-data-no-limit-use": "sensitive_childrens",
    "privacy-childrens-data-no-consent-signal":
        "sensitive_childrens",
    "privacy-inferred-minor-targeting": "sensitive_childrens",
    "privacy-emotion-recognition": "biometric_emotion",
    "privacy-sensitive-inference": "biometric_emotion",
    "privacy-discriminatory-targeting": "biometric_emotion",
    "privacy-session-replay": "replay_fingerprint",
    "privacy-browser-fingerprinting": "replay_fingerprint",
    "privacy-tracker-sdk-no-consent-gate": "tracker_sprawl",
    "privacy-transfer-no-safeguard-signal": "transfer",
    "privacy-pii-egress-third-party": "egress_bulk",
    "privacy-pii-egress-cleartext": "egress_bulk",
    "privacy-pii-bulk-dataset": "egress_bulk",
    "privacy-hashed-identifier-shared": "egress_bulk",
    "privacy-reidentification-risk": "reidentification",
    "privacy-reidentification-homogeneity": "reidentification",
    "privacy-anonymisation-ineffective": "reidentification",
    "privacy-dsar-response-period-excessive": "dsar_overdue",
    "privacy-precise-geolocation": "precise_geo_adid",
    "privacy-ad-id-collection": "precise_geo_adid",
    "privacy-sdk-sensitive-permission-combo": "precise_geo_adid",
}


def _base_signals(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Run the real base analyzer over the nested export and map
    its findings onto indicator signals.  Only kinds are read;
    base evidence (already masked) is never copied across."""
    signals: Dict[str, Any] = {"kinds": set(), "families": set()}
    export = _export_data(raw)
    if export is None:
        return signals
    from .privacy import analyze_privacy
    try:
        result = analyze_privacy(export)
    except Exception:
        return signals
    for issue in result.findings:
        meta = issue.metadata if isinstance(
            issue.metadata, dict) else {}
        kind = str(meta.get("kind") or meta.get("check_id") or "")
        if not kind:
            continue
        signals["kinds"].add(kind)
        family = _BASE_KIND_FAMILY.get(kind)
        if family:
            signals["families"].add(family)
    if ("privacy-sale-share-signal" in signals["kinds"]
            and "privacy-no-opt-out-mechanism"
            in signals["kinds"]):
        signals["families"].add("sale_share_no_optout")
    return signals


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


def _names(value: Any) -> List[str]:
    out = []
    for item in _as_list(value):
        if isinstance(item, dict):
            item = _first(item, "name", "category", "value",
                          "tracker", "sdk")
        if item not in (None, ""):
            out.append(str(item))
    return out


def _bad_flag(src: Dict[str, Any],
              keys: Tuple[str, ...]) -> bool:
    """Bad-state indicator flag: any explicit enable wins over
    a stale disable alias from another collector."""
    return any(_bool(src.get(k)) is True for k in keys
               if src.get(k) is not None)


def _indicator(src: Dict[str, Any], flag_keys: Tuple[str, ...],
               list_keys: Tuple[str, ...] = (),
               count_keys: Tuple[str, ...] = ()) -> bool:
    if _bad_flag(src, flag_keys):
        return True
    for key in list_keys:
        if [v for v in _as_list(src.get(key))
                if v not in (None, "")]:
            return True
    for key in count_keys:
        if (_num(src.get(key)) or 0) > 0:
            return True
    return False


def _categories(src: Dict[str, Any]) -> Set[str]:
    cats: Set[str] = set()
    for key in ("data_categories", "categories",
                "personal_data_categories", "collected_data",
                "data_types"):
        for name in _names(src.get(key)):
            cats.add(_norm_token(name))
    return cats


def _indicators(src: Dict[str, Any],
                base_families: Set[str]) -> Dict[str, bool]:
    """Indicator families from explicit fields only.  A control
    stated present (limit-use available, parental consent,
    transfer safeguard, opt-out available) defeats the paired
    exposure; an omitted control invents nothing."""
    cats = _categories(src)
    sensitive_present = bool(cats & SENSITIVE_CATEGORIES) or \
        _bad_flag(src, ("sensitive_data", "sensitive_categories",
                        "special_category_data"))
    childrens_present = bool(cats & CHILD_CATEGORIES) or \
        _bad_flag(src, ("childrens_data", "children_data",
                        "minors_data", "child_data"))
    limit_use = _flag(
        src, ("limit_use_available", "limit_use_mechanism",
              "sensitive_limit_use"),
        ("sensitive_data_no_limit_use", "no_limit_use"))
    parental = _flag(
        src, ("parental_consent", "parental_consent_mechanism",
              "verifiable_parental_consent"),
        ("childrens_data_no_parental_consent",
         "no_parental_consent"))
    sale_share = True if _bad_flag(
        src, ("sale_share", "sells_personal_data",
              "shares_personal_data", "sale_or_share")) else None
    opt_out = _flag(
        src, ("opt_out_available", "opt_out_mechanism",
              "do_not_sell_available"),
        ("no_opt_out_mechanism", "opt_out_disabled"))
    transfer = True if _bad_flag(
        src, ("international_transfer", "cross_border_transfer",
              "transfers_internationally")) else None
    safeguards = _names(_first(
        src, "transfer_safeguards", "safeguards",
        "transfer_mechanisms"))
    safeguard = _flag(
        src, ("transfer_safeguard", "transfer_safeguard_signal",
              "scc_in_place", "adequacy_decision"),
        ("transfer_no_safeguard", "no_transfer_safeguard"))
    if safeguards:
        safeguard = True
    retention_days = _num_worst(
        src, ("retention_days", "data_retention_days",
              "retention_period_days", "max_retention_days"),
        "max")
    tracker_count = _num_worst(
        src, ("tracker_count", "third_party_tracker_count",
              "tracker_sdk_count", "sdk_count"), "max")
    tracker_names = _names(_first(
        src, "trackers", "third_party_trackers", "tracker_sdks",
        "sdks"))
    if tracker_names:
        tracker_count = max(tracker_count or 0,
                            float(len(tracker_names)))
    consent_default_value = _norm_token(_first(
        src, "consent_default", "default_consent",
        "consent_default_state"))
    dsar_days = _num_worst(
        src, ("dsar_response_days", "dsr_response_days",
              "data_request_response_days",
              "dsar_response_period_days"), "max")
    k_value = _num_worst(
        src, ("k_anonymity", "k_value", "anonymity_k"), "min")
    record_count = _num_worst(
        src, ("record_count", "records", "subject_count",
              "data_subject_count", "row_count"), "max")
    found = {
        "consent_default": bool(
            _indicator(src, (
                "consent_default_granted", "consent_auto_granted",
                "auto_granted_consent", "default_opted_in",
                "consent_default_indicator"))
            or consent_default_value in (
                "granted", "accepted", "optedin", "true",
                "allowed", "on")),
        "pre_consent": _indicator(
            src, ("pre_consent_tracking",
                  "tracking_before_consent",
                  "pre_consent_tracker_indicator",
                  "trackers_before_consent"),
            ("pre_consent_trackers", "pre_consent_cookies"),
            ("pre_consent_tracker_count",)),
        "post_reject": _indicator(
            src, ("post_reject_tracking",
                  "tracking_after_reject",
                  "consent_withdrawal_ineffective",
                  "withdrawal_tracking",
                  "post_reject_tracker_indicator"),
            ("post_reject_trackers",),
            ("post_reject_tracker_count",)),
        "gpc": bool(
            _flag(src, ("gpc_honored", "gpc_honoured",
                        "global_privacy_control_honored",
                        "gpc_respected"),
                  ("gpc_ignored", "gpc_not_honored",
                   "global_privacy_control_ignored")) is False),
        "dark_pattern": bool(
            _indicator(src, (
                "bundled_consent", "prechecked_consent",
                "cookie_wall", "consent_dark_pattern",
                "accept_reject_asymmetry",
                "forced_marketing_consent"))
            or _flag(src, ("reject_option_available",
                           "reject_all_available",
                           "consent_reject_option"),
                     ("no_reject_option",
                      "consent_no_reject_option")) is False),
        "retention": bool(
            _indicator(src, (
                "retention_indefinite", "indefinite_retention",
                "log_retention_indefinite",
                "backup_retention_indefinite",
                "soft_delete_never_purged",
                "retention_indicator"))
            or (retention_days is not None
                and retention_days > RETENTION_MAX_DAYS)),
        "rights_absent": bool(
            _flag(src, ("deletion_mechanism",
                        "deletion_available",
                        "account_deletion_available",
                        "dsr_mechanism", "dsar_mechanism",
                        "data_access_mechanism",
                        "export_mechanism"),
                  ("deletion_disabled", "dsr_disabled",
                   "dsar_disabled", "no_deletion_mechanism",
                   "no_dsr_mechanism")) is False),
        "sale_share_no_optout": bool(
            _indicator(src, ("sale_share_without_opt_out",
                             "sale_share_no_opt_out_indicator"))
            or (sale_share is True and opt_out is False)),
        "sensitive_childrens": bool(
            _indicator(src, (
                "sensitive_data_no_limit_use",
                "childrens_data_no_parental_consent",
                "sensitive_childrens_indicator"))
            or (sensitive_present and limit_use is False)
            or (childrens_present and parental is False)),
        "biometric_emotion": _indicator(
            src, ("biometric_identification",
                  "emotion_recognition",
                  "biometric_categorisation",
                  "biometric_categorization",
                  "sensitive_inference",
                  "inferred_sensitive_categories",
                  "discriminatory_targeting",
                  "inferred_minor_targeting",
                  "biometric_emotion_indicator"),
            ("biometric_uses", "inferred_categories"),
            ("biometric_use_count",)),
        "replay_fingerprint": _indicator(
            src, ("session_replay", "keystroke_capture",
                  "browser_fingerprinting", "fingerprinting",
                  "device_fingerprinting",
                  "replay_fingerprint_indicator"),
            ("session_replay_tools",),
            ("session_replay_count",)),
        "tracker_sprawl": bool(
            _indicator(src, ("tracker_sdk_no_consent_gate",
                             "ungated_tracker_sdks",
                             "tracker_sprawl_indicator"),
                       (), ("ungated_sdk_count",))
            or (tracker_count is not None
                and tracker_count > TRACKER_MAX)
            or (_flag(src, ("sdk_consent_gate",
                            "tracker_consent_gate"),
                      ("no_sdk_consent_gate",)) is False
                and bool(tracker_names))),
        "transfer": bool(
            _indicator(src, ("transfer_without_safeguard",
                             "international_transfer_no_safeguard",
                             "transfer_indicator"))
            or (transfer is True and safeguard is False)),
        "egress_bulk": bool(
            _indicator(src, (
                "pii_egress_third_party", "personal_data_egress",
                "pii_egress_cleartext", "bulk_dataset",
                "bulk_personal_dataset",
                "hashed_identifier_shared",
                "egress_bulk_indicator"),
                ("pii_egress_destinations",),
                ("bulk_dataset_count",))
            or (record_count is not None
                and record_count >= BULK_RECORD_MIN
                and bool(cats))),
        "reidentification": bool(
            _indicator(src, (
                "reidentification_risk",
                "anonymisation_ineffective",
                "anonymization_ineffective",
                "reidentification_indicator"))
            or (k_value is not None and k_value < K_ANONYMITY_MIN)
            or _flag(src, ("anonymisation_effective",
                           "anonymization_effective")) is False),
        "dsar_overdue": bool(
            _indicator(src, ("dsar_overdue_indicator",), (),
                       ("dsar_overdue_count",
                        "overdue_data_requests"))
            or (dsar_days is not None
                and dsar_days > DSAR_MAX_DAYS)),
        "precise_geo_adid": bool(
            _indicator(src, (
                "precise_geolocation", "precise_location",
                "advertising_id_collection", "ad_id_collection",
                "idfa_collection", "gaid_collection",
                "precise_geo_adid_indicator"))
            or _norm_token(_first(
                src, "location_precision",
                "geolocation_precision")) in (
                    "precise", "fine", "exact", "gps")),
    }
    for family in base_families:
        if family in found:
            found[family] = True
    # Component blocks (SDKs, datasets, data stores, processing
    # activities) carry the same explicit fields; an ungated SDK
    # or a bulk dataset inside the snapshot counts for the
    # system.  Bounded, explicit fields only.
    components: List[Dict[str, Any]] = []
    for key in ("sdks", "tracker_sdks", "datasets", "data_stores",
                "processing_activities", "components"):
        components.extend(_dicts(src.get(key)))
    for component in components[:MAX_COMPONENTS]:
        merged = _merged(component, "posture", "controls",
                         "metadata")
        if _flag(merged, ("consent_gate", "consent_gated"),
                 ("no_consent_gate",)) is False:
            found["tracker_sprawl"] = True
        sub = _indicators_shallow(merged)
        for family, value in sub.items():
            if value:
                found[family] = True
    return found


def _indicators_shallow(src: Dict[str, Any]) -> Dict[str, bool]:
    """Component-level indicators without recursing into nested
    components again."""
    stripped = {k: v for k, v in src.items()
                if k not in ("sdks", "tracker_sdks", "datasets",
                             "data_stores",
                             "processing_activities",
                             "components", "export",
                             "privacy_export")}
    return _indicators(stripped, set())


def _normalise_system(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "privacy_posture", "controls",
                  "metadata")
    name = str(_first(src, "system", "name", "system_name",
                      "processing_system", "application", "app",
                      "service", "system_id", "id")
               or "unnamed-system")
    system_id = str(_first(src, "system_id", "id", "guid",
                           "record_id") or name)
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    base = _base_signals(raw)
    return {
        "name": name, "id": system_id,
        "key": system_id.lower(),
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "active", "running",
                               "system_enabled", "deployed",
                               "collecting")),
        "retention_days": _num_worst(
            src, ("retention_days", "data_retention_days",
                  "retention_period_days",
                  "max_retention_days"), "max"),
        "tracker_count": _num_worst(
            src, ("tracker_count", "third_party_tracker_count",
                  "tracker_sdk_count", "sdk_count"), "max"),
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_privacy_review_days_ago",
                  "last_assessment_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_activity_days_ago", "silent_days",
                  "days_since_last_activity",
                  "last_seen_days_ago",
                  "last_collection_days_ago"), "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "posture_policy", "policy")
                            or ""),
        "subject_fps": _fingerprints(
            src, "subject_fingerprints",
            "subject_identifier_fingerprints",
            "hashed_identifier_fingerprints",
            "identifier_fingerprints", "fingerprints"),
        "indicators": _indicators(src, base.get("families", set())),
        "base_kinds": base.get("kinds", set()),
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "system", "source", "name",
                      "system_id", "application", "service")
               or "")
    status = _norm_token(_first(raw, "status", "outcome",
                                "result"))
    kind = _norm_token(_first(raw, "kind", "event", "event_type",
                              "type"))
    action = _norm_token(_first(raw, "action", "operation",
                                "verb"))
    return {"source": name, "key": name.lower(), "status": status,
            "kind": kind, "action": action,
            "sensitive": kind in _SENSITIVE_KINDS or
            action in SENSITIVE_EXPORT_ACTIONS,
            "successful": status in _SUCCESS or not status,
            "failed": status in _FAILED}


_SYSTEM_KEYS = ("privacy_corpus", "processing_corpus",
                "system_snapshots", "processing_snapshots",
                "privacy_snapshots", "corpus", "systems",
                "processing_systems")
_EVENT_KEYS = ("privacy_activity_aggregates",
               "data_activity_aggregates", "activity_aggregates",
               "events", "activity_events", "data_events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_systems: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _SYSTEM_KEYS:
            if corpus.get(key):
                raw_systems = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_systems = _dicts(list(corpus))
    systems = [_normalise_system(s)
               for s in raw_systems[:MAX_SYSTEMS]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return systems, normalised_events


def _inventory(systems: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "systems": len(systems),
        "events": len(events),
        "activity_aggregates": len(events),
        "prod_systems": sum(1 for s in systems if s["prod"]),
        "critical_systems": sum(
            1 for s in systems if s["critical"]),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": PRIVACY_INTEL_VERSION,
    }


def _shared_fps(systems: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for system in systems:
        for fp in system[field]:
            if system not in by_fp[fp]:
                by_fp[fp].append(system)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(systems: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {s["name"].lower() for s in systems} | \
        {s["id"].lower() for s in systems}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_source(e["source"])]


# (family, discovery check, severity, title, fix, cwe, attack)
_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("consent_default",
     "discovery.consent_default_granted_prod_system",
     Severity.HIGH,
     "Consent default or auto-granted in prod system",
     "Default every non-essential purpose to denied; grant "
     "only on an affirmative opt-in.",
     "CWE-359", "T1119"),
    ("pre_consent",
     "discovery.pre_consent_tracking_indicator_prod_system",
     Severity.HIGH,
     "Pre-consent tracking indicator in prod system",
     "Load no tracker, cookie or storage identifier before "
     "the consent decision.",
     "CWE-359", "T1119"),
    ("post_reject",
     "discovery.post_reject_tracking_indicator_prod_system",
     Severity.HIGH,
     "Post-reject or withdrawal tracking indicator in prod "
     "system",
     "Stop trackers and clear identifiers on reject and on "
     "consent withdrawal.",
     "CWE-359", "T1119"),
    ("gpc", "discovery.gpc_not_honored_prod_system",
     Severity.HIGH,
     "Global Privacy Control not honoured in prod system",
     "Honour Sec-GPC as an opt-out of sale/share and "
     "targeted advertising.",
     "CWE-359", "T1119"),
    ("dark_pattern",
     "discovery.consent_dark_pattern_prod_system",
     Severity.MEDIUM,
     "Consent dark pattern in prod system",
     "Offer reject-all with equal prominence; no bundled, "
     "pre-checked or cookie-wall consent.",
     "CWE-451", "T1119"),
    ("retention",
     "discovery.indefinite_or_excessive_retention_prod_system",
     Severity.MEDIUM,
     "Indefinite or excessive retention in prod system",
     "Set per-category retention periods and hard-delete "
     "on expiry, backups included.",
     "CWE-359", "T1005"),
    ("rights_absent",
     "discovery.deletion_or_dsr_mechanism_absent_prod_system",
     Severity.MEDIUM,
     "Deletion or DSR mechanism absent in prod system",
     "Provide working access/export and deletion "
     "mechanisms and honour them within the statutory "
     "window.",
     "CWE-862", "T1005"),
    ("sale_share_no_optout",
     "discovery.sale_share_without_opt_out_prod_system",
     Severity.HIGH,
     "Sale/share without opt-out in prod system",
     "Provide a do-not-sell/share opt-out and propagate "
     "it to every recipient.",
     "CWE-359", "T1048"),
    ("sensitive_childrens",
     "discovery.sensitive_or_childrens_data_unprotected_"
     "prod_system",
     Severity.HIGH,
     "Sensitive or children's data unprotected in prod "
     "system",
     "Offer sensitive-data limit-use and verifiable "
     "parental consent; minimise both categories.",
     "CWE-359", "T1005"),
    ("biometric_emotion",
     "discovery.biometric_emotion_or_inferred_sensitive_"
     "prod_system",
     Severity.HIGH,
     "Biometric, emotion or inferred-sensitive processing "
     "in prod system",
     "Remove emotion/biometric categorisation and "
     "sensitive inference, or establish a lawful basis "
     "with explicit consent and an objection path.",
     "CWE-359", "T1119"),
    ("replay_fingerprint",
     "discovery.session_replay_or_fingerprinting_prod_system",
     Severity.HIGH,
     "Session replay or fingerprinting in prod system",
     "Disable replay/keystroke capture and fingerprinting "
     "or gate them behind opt-in with field masking.",
     "CWE-359", "T1119"),
    ("tracker_sprawl",
     "discovery.tracker_sprawl_or_ungated_sdk_prod_system",
     Severity.MEDIUM,
     "Tracker sprawl or ungated SDK in prod system",
     "Prune trackers/SDKs and consent-gate every "
     "non-essential one.",
     "CWE-359", "T1119"),
    ("transfer",
     "discovery.international_transfer_without_safeguard_"
     "prod_system",
     Severity.MEDIUM,
     "International transfer without safeguard signal in "
     "prod system",
     "Put SCCs/adequacy/derogation in place and record "
     "the transfer mechanism.",
     "CWE-359", "T1048"),
    ("egress_bulk",
     "discovery.pii_egress_or_bulk_dataset_prod_system",
     Severity.HIGH,
     "Personal-data egress or bulk dataset indicator in "
     "prod system",
     "Stop third-party personal-data egress; tokenise or "
     "aggregate bulk datasets and restrict access.",
     "CWE-200", "T1048"),
    ("reidentification",
     "discovery.reidentification_risk_prod_system",
     Severity.HIGH,
     "Re-identification risk in prod system",
     "Raise k-anonymity, suppress quasi-identifiers and "
     "re-test anonymisation claims.",
     "CWE-359", "T1005"),
    ("dsar_overdue",
     "discovery.dsar_response_overdue_prod_system",
     Severity.MEDIUM,
     "DSAR response overdue in prod system",
     "Answer data-subject requests inside the statutory "
     "window and clear the overdue queue.",
     "CWE-862", "T1005"),
    ("precise_geo_adid",
     "discovery.precise_geolocation_or_ad_id_prod_system",
     Severity.MEDIUM,
     "Precise geolocation or advertising-ID collection in "
     "prod system",
     "Coarsen location, drop advertising IDs or gate "
     "both behind opt-in.",
     "CWE-359", "T1119"),
)


def discover_privacy_corpus(corpus: Any, *,
                            events: Sequence[Any] = ()
                            ) -> Tuple[List[Finding],
                                       Dict[str, Any]]:
    """Corpus discovery over processing-system snapshots +
    data-activity aggregates (corpus-seeded offline, provided
    data only, PII masked)."""
    systems, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for s in systems:
        subject = f"system:{s['key']}"
        active = not s["decommissioned"] or s["enabled"] is True
        if s["prod"] and active:
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if s["indicators"][family]:
                    c.add(sev, check, f"{title} {s['name']}",
                          "The system export (run through the "
                          "base privacy analyzer), its "
                          "components or its explicit "
                          "indicator fields record this on a "
                          "production system. Provided data "
                          "only, never VERIFIED; no consent "
                          "flow was crawled, no third party "
                          "contacted and no raw personal "
                          "data is shown.",
                          subject=subject,
                          evidence=f"system={s['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          system=s["name"])
            if s["owner_present"] and not s["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_system",
                      f"Prod system has no owner {s['name']}",
                      "Production processing system with an "
                      "explicitly empty owner: nobody is "
                      "accountable for its records of "
                      "processing or data-subject requests.",
                      subject=subject,
                      evidence=f"system={s['name']} owner=",
                      remediation="Assign an owning team or "
                                  "decommission the system.",
                      cwe="CWE-862", attack="T1078",
                      system=s["name"])
        if not s["decommissioned"] and \
                s["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_system",
                  f"Active system owned by terminated holder "
                  f"{s['name']}",
                  "Active processing system whose owner has "
                  "left: privacy custody is unowned in "
                  "practice.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"owner_status={s['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "export/access credentials.",
                  cwe="CWE-613", attack="T1078",
                  system=s["name"])
        if s["decommissioned"] and s["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_system_still_active",
                  f"Decommissioned system still active "
                  f"{s['name']}",
                  "Decommissioned processing system still "
                  "active: an unowned collector with live "
                  "personal-data reach remains in place.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"status={s['status']} active=true",
                  remediation="Stop collection and erase or "
                              "archive the data, or "
                              "un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1078",
                  system=s["name"])
        if s["critical"] and active and \
                s["review_days"] is not None and \
                s["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_system",
                  f"Stale review in critical system {s['name']}",
                  "Critical processing system not privacy-"
                  "reviewed for over a year: lawful-basis, "
                  "retention and recipient assumptions are "
                  "unverified.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"review_days={int(s['review_days'])}",
                  remediation="Run the privacy review / "
                              "DPIA refresh.",
                  cwe="CWE-778", attack="T1078",
                  system=s["name"])
        if s["critical"] and not s["decommissioned"] and \
                s["silent_days"] is not None and \
                s["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_system",
                  f"Silent critical system {s['name']}",
                  "Critical processing system has produced "
                  "no data activity for over two weeks: "
                  "collection may be broken or the system "
                  "abandoned with data still held, and the "
                  "gap is itself a blind spot.",
                  subject=subject,
                  evidence=f"system={s['name']} "
                           f"silent_days={int(s['silent_days'])}",
                  remediation="Restore activity collection "
                              "and account for the gap and "
                              "the data still held.",
                  cwe="CWE-778", attack="T1562.001",
                  system=s["name"])

    for fp, holders in _shared_fps(systems,
                                   "subject_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "systems:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.subject_fingerprint_shared_across_systems",
              "Subject fingerprint shared across systems "
              + ", ".join(names[:4]),
              "One subject-identifier fingerprint appears in "
              "multiple systems: records can be linked "
              "across contexts the subject never joined. "
              "Fingerprints only; no identifier value was "
              "read or is shown.",
              subject=subject,
              evidence="systems=" + ",".join(names[:6]),
              remediation="Use per-system pseudonyms; break "
                          "the shared identifier.",
              cwe="CWE-359", attack="T1005",
              system=names[0] if names else "")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.subject_fingerprint_shared_"
                  "prod_nonprod",
                  "Prod subject fingerprint also in non-prod "
                  "system " + ", ".join(names[:4]),
                  "A production subject-identifier "
                  "fingerprint also appears on a non-prod "
                  "system, bridging the trust boundary "
                  "with linkable records.",
                  subject=subject,
                  evidence="systems=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod "
                              "identifiers; purge non-prod "
                              "copies.",
                  cwe="CWE-359", attack="T1005",
                  system=names[0] if names else "")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in systems:
        by_id[s["id"].lower()].append(s)
    for system_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_system_identity",
                  f"Duplicate system identity {system_id}",
                  "Two processing records share one system "
                  "identity under different names, so "
                  "activity attribution between them is "
                  "ambiguous.",
                  subject=f"system-id:{system_id}",
                  evidence="systems=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate processing "
                              "records.",
                  cwe="CWE-1059", attack="T1036",
                  system=sorted(h["name"] for h in holders)[0])

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in systems:
        if s["policy_group"]:
            groups[s["policy_group"]].append(s)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for s in members:
            ind = s["indicators"]
            tuples[s["key"]] = (
                ind["consent_default"], ind["pre_consent"],
                ind["post_reject"], ind["gpc"],
                ind["dark_pattern"], ind["retention"],
                ind["rights_absent"])
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for s in members:
            if tuples[s["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Posture policy drift outlier system "
                      f"{s['name']}",
                      "System diverges from the privacy "
                      "posture shared by the rest of its "
                      "group (consent-default/pre-consent/"
                      "post-reject/GPC/dark-pattern/"
                      "retention/rights tuple).",
                      subject=f"system:{s['key']}",
                      evidence=f"system={s['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group "
                                  "privacy baseline.",
                      cwe="CWE-778", attack="T1562.001",
                      system=s["name"])

    for event in _shadow_events(systems, normalised_events):
        c.add(Severity.HIGH, "discovery.activity_unknown_system",
              f"Activity aggregate for unknown system "
              f"{event['source']}",
              "Successful data-activity aggregates reference "
              "a system absent from the corpus: a shadow "
              "collector or unregistered processor. "
              "Aggregates are provided data, not live "
              "collection.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the system/processor or "
                          "stop the collection.",
              cwe="CWE-862", attack="T1078",
              system=event["source"])
    for event in normalised_events:
        if event["sensitive"] and event["successful"] and \
                not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.activity_sensitive_export_aggregate",
                  f"Sensitive export aggregate for "
                  f"{event['source'] or 'unknown system'}",
                  "Activity aggregates record a successful "
                  "sensitive-data export, bulk download or "
                  "sale/share action. Aggregates are "
                  "provided data, not live collection; no "
                  "exported values are shown.",
                  subject=f"system:{event['key']}",
                  evidence=f"system={event['source']} "
                           f"kind={event['kind']} "
                           f"action={event['action']}",
                  remediation="Verify the export was "
                              "approved, minimised and "
                              "logged; prefer scoped access.",
                  cwe="CWE-200", attack="T1048",
                  system=event["source"])

    return c.findings, _inventory(systems, normalised_events)


# (indicator families, diff check, severity, title, fix, cwe,
#  attack) -- DSAR-overdue mirrors into rights, precise-geo
# into sensitive/children's, as one differential check each.
_DIFF_INDICATORS: Tuple[Tuple[Tuple[str, ...], str, Severity,
                              str, str, str, str], ...] = (
    (("consent_default",), "diff.consent_default_granted",
     Severity.HIGH, "Consent default granted since baseline",
     "Default non-essential purposes to denied again.",
     "CWE-359", "T1119"),
    (("pre_consent",), "diff.pre_consent_tracking_appeared",
     Severity.HIGH, "Pre-consent tracking appeared",
     "Load no tracker before the consent decision.",
     "CWE-359", "T1119"),
    (("post_reject",), "diff.post_reject_tracking_appeared",
     Severity.HIGH, "Post-reject tracking appeared",
     "Stop trackers on reject/withdrawal again.",
     "CWE-359", "T1119"),
    (("gpc",), "diff.gpc_honoring_lost",
     Severity.HIGH, "GPC honoring lost since baseline",
     "Honour Sec-GPC as an opt-out again.",
     "CWE-359", "T1119"),
    (("dark_pattern",), "diff.consent_dark_pattern_appeared",
     Severity.MEDIUM, "Consent dark pattern appeared",
     "Restore equal reject-all; remove bundled/pre-checked "
     "consent.", "CWE-451", "T1119"),
    (("retention",), "diff.retention_crossed_threshold",
     Severity.MEDIUM, "Retention crossed threshold",
     "Restore bounded per-category retention and purge.",
     "CWE-359", "T1005"),
    (("rights_absent", "dsar_overdue"),
     "diff.rights_mechanism_removed",
     Severity.MEDIUM,
     "Rights mechanism removed or DSAR overdue since "
     "baseline",
     "Restore deletion/DSR mechanisms and answer inside "
     "the statutory window.", "CWE-862", "T1005"),
    (("sale_share_no_optout",),
     "diff.sale_share_without_opt_out_appeared",
     Severity.HIGH, "Sale/share without opt-out appeared",
     "Provide and propagate the do-not-sell/share opt-out.",
     "CWE-359", "T1048"),
    (("sensitive_childrens", "precise_geo_adid"),
     "diff.sensitive_childrens_unprotected_appeared",
     Severity.HIGH,
     "Sensitive/children's or precise-location exposure "
     "appeared",
     "Restore limit-use/parental consent; coarsen "
     "location and drop advertising IDs.",
     "CWE-359", "T1005"),
    (("biometric_emotion",), "diff.biometric_emotion_appeared",
     Severity.HIGH,
     "Biometric/emotion/inferred-sensitive processing "
     "appeared",
     "Remove the inference or establish lawful basis with "
     "explicit consent.", "CWE-359", "T1119"),
    (("replay_fingerprint",),
     "diff.session_replay_fingerprinting_appeared",
     Severity.HIGH, "Session replay/fingerprinting appeared",
     "Disable or opt-in-gate replay and fingerprinting.",
     "CWE-359", "T1119"),
    (("tracker_sprawl",), "diff.tracker_sprawl_appeared",
     Severity.MEDIUM, "Tracker sprawl or ungated SDK appeared",
     "Prune trackers and consent-gate every SDK.",
     "CWE-359", "T1119"),
    (("transfer",), "diff.transfer_safeguard_lost",
     Severity.MEDIUM, "Transfer safeguard lost since baseline",
     "Restore SCCs/adequacy and record the mechanism.",
     "CWE-359", "T1048"),
    (("egress_bulk",), "diff.pii_egress_bulk_appeared",
     Severity.HIGH, "Personal-data egress/bulk dataset appeared",
     "Stop the egress; tokenise/aggregate the dataset.",
     "CWE-200", "T1048"),
    (("reidentification",), "diff.reidentification_appeared",
     Severity.HIGH, "Re-identification risk appeared",
     "Raise k-anonymity and suppress quasi-identifiers.",
     "CWE-359", "T1005"),
)


def analyze_privacy_differential(baseline: Any, current: Any
                                 ) -> Tuple[List[Finding],
                                            Dict[str, Any]]:
    """Snapshot differential between two processing-system
    corpora.  Regressions only: identical snapshots and
    improvements are quiet (twin controls)."""
    base_systems, base_events = _split_corpus(baseline, ())
    cur_systems, cur_events = _split_corpus(current, ())
    base_by_key = {s["key"]: s for s in base_systems}
    c = _Collector()
    for cur in cur_systems:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"system:{cur['key']}"
        if cur["prod"]:
            for families, check, sev, title, fix, cwe, attack \
                    in _DIFF_INDICATORS:
                if any(cur["indicators"][f] for f in families) \
                        and not any(base["indicators"][f]
                                    for f in families):
                    c.add(sev, check,
                          f"{title} in {cur['name']}",
                          "An exposure indicator absent from "
                          "the baseline export appears in the "
                          "current one. Provided data only, "
                          "never VERIFIED; no raw personal "
                          "data is shown.",
                          subject=subject,
                          evidence=f"system={cur['name']} "
                                   f"indicator="
                                   f"{'+'.join(families)}",
                          remediation=fix, cwe=cwe,
                          attack=attack, system=cur["name"])
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.system_became_ownerless_or_terminated",
                  f"System became ownerless in {cur['name']}",
                  "System ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098",
                  system=cur["name"])
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_system_newly_active",
                  f"Decommissioned system newly active "
                  f"{cur['name']}",
                  "A decommissioned processing system resumed "
                  "activity between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} active=true",
                  remediation="Stop collection and erase, or "
                              "un-archive with owner.",
                  cwe="CWE-862", attack="T1078",
                  system=cur["name"])
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Privacy review age crossed one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"system={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the privacy review.",
                  cwe="CWE-778", attack="T1078",
                  system=cur["name"])

    base_shared = set(_shared_fps(base_systems, "subject_fps"))
    for fp, holders in _shared_fps(cur_systems,
                                   "subject_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.subject_fingerprint_newly_shared",
              "Subject fingerprint newly shared across "
              "systems " + ", ".join(names[:4]),
              "A subject-identifier fingerprint became shared "
              "between snapshots. Fingerprints only; no "
              "identifier value was read or is shown.",
              subject="systems:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="systems=" + ",".join(names[:6]),
              remediation="Use per-system pseudonyms; break "
                          "the shared identifier.",
              cwe="CWE-359", attack="T1005",
              system=names[0] if names else "")

    base_shadow = {e["key"] for e in _shadow_events(
        base_systems, base_events)}
    for event in _shadow_events(cur_systems, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_source",
              f"New shadow activity source {event['source']}",
              "Activity aggregates for a system absent from "
              "the corpus appeared since baseline: a shadow "
              "collector or unregistered processor. "
              "Aggregates are provided data, not live "
              "collection.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the system/processor or "
                          "stop the collection.",
              cwe="CWE-862", attack="T1078",
              system=event["source"])

    inventory = _inventory(cur_systems, cur_events)
    inventory["baseline_systems"] = len(base_systems)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory


# Lane-name aliases (entrypoint parity with other D4 lanes).
discover_processing_corpus = discover_privacy_corpus
analyze_processing_differential = analyze_privacy_differential
