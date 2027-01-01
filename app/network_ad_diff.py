"""Network/AD corpus discovery + snapshot differential (Wave 32 D4).

Single-export analysis (``app.network_ad``) scores one provided
SMB/LDAP/Kerberos/AD-graph/ADCS/DNS export in isolation.
Dedicated directory platforms also answer two cross-domain
questions, offline, from data the operator already holds
(directory/domain/DC snapshot exports -- domain, forest,
environment, owner, SMB signing/encryption, LDAP signing/
channel-binding/anonymous-bind, audit logging/retention,
password policy, privileged-group counts, Kerberos encryption
types, delegation/roastable/stale-privileged/DCSync/shadow-
credential/ADCS-ESC/tiering/attack-path/DNS/legacy-auth
indicators, credential fingerprints and the nested directory
export itself -- plus auth/directory-event aggregates):

* **Discovery** -- given a corpus of domain snapshots plus
  auth/directory-event aggregates, discover the domain/forest/
  credential/policy graph inside it.  Each snapshot's nested
  export is run through the real base analyzer
  (``app.network_ad.analyze_network_ad_data``), then correlated
  across the corpus: SMB signing/encryption, LDAP signing/
  channel binding and audit logging off, anonymous LDAP bind,
  short audit retention, weak password policy and privileged-
  group sprawl in prod domains, Kerberos RC4/DES, unconstrained
  delegation, AS-REP-roastable, Kerberoastable-SPN, stale or
  never-expiring privileged-account, DCSync/shadow-credential,
  ADCS ESC, tiering/attack-path, DNS zone-transfer/unsigned and
  NTLMv1/LLMNR/NBT-NS legacy indicators in prod domains, silent
  (incl. stale-DC replication) or stale-reviewed critical
  domains, credential fingerprints shared across domains (and
  between prod and non-prod), posture-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-active domains,
  duplicate identities, and activity aggregates for unknown
  domains or recording a successful privileged directory action.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: SMB/LDAP posture or audit logging lost,
  anonymous bind enabled, retention or privileged-group count
  crossing threshold, password policy weakened, exposure
  indicators appearing, credential fingerprints newly shared,
  owners lost, decommissioned domains newly active, review
  staleness crossing threshold and new shadow activity sources.
  Identical snapshots and improvements produce no findings
  (twin controls).

Nothing is connected to, fetched or probed; no directory, DC or
DNS service is contacted, no bind/authentication is attempted
and no credential is used or read (only operator-supplied
fingerprints match, and fingerprint/secret values are never
echoed).  Findings are static observations at POSSIBLE
confidence (``tier="observed"``), never VERIFIED -- activity
aggregates are provided data, not live collection by this lane.
Absence findings require explicit fields: a partial export that
omits SMB, LDAP or owner settings invents nothing.  Discovery
is corpus-seeded offline by design: it finds relationships
inside supplied snapshots/aggregates, it does not collect from
a directory, and a domain absent from the supplied corpus is
invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import Finding, Severity

NETWORK_AD_INTEL_VERSION = "2027-01-01.1"
MAX_DOMAINS = 500
MAX_EVENTS = 20000
MAX_COMPONENTS = 1000
REVIEW_STALE_DAYS = 365
RETENTION_MIN_DAYS = 90
PRIVILEGED_GROUP_MAX = 20
SILENT_MAX_DAYS = 14
STALE_PRIVILEGED_DAYS = 180

CHECK_IDS: Tuple[str, ...] = (
    "network_ad.discovery.smb_signing_or_encryption_disabled_prod_domain",
    "network_ad.discovery.ldap_signing_or_channel_binding_disabled_prod_domain",
    "network_ad.discovery.anonymous_ldap_bind_prod_domain",
    "network_ad.discovery.audit_logging_disabled_prod_domain",
    "network_ad.discovery.short_audit_retention_prod_domain",
    "network_ad.discovery.weak_password_policy_prod_domain",
    "network_ad.discovery.privileged_group_sprawl_prod_domain",
    "network_ad.discovery.kerberos_weak_encryption_indicator_prod_domain",
    "network_ad.discovery.unconstrained_delegation_indicator_prod_domain",
    "network_ad.discovery.asrep_roastable_indicator_prod_domain",
    "network_ad.discovery.kerberoastable_spn_indicator_prod_domain",
    "network_ad.discovery.stale_privileged_account_indicator_prod_domain",
    "network_ad.discovery.dcsync_shadow_credential_indicator_prod_domain",
    "network_ad.discovery.adcs_esc_indicator_prod_domain",
    "network_ad.discovery.tiering_attack_path_indicator_prod_domain",
    "network_ad.discovery.dns_zone_transfer_unsigned_indicator_prod_domain",
    "network_ad.discovery.legacy_auth_name_resolution_indicator_prod_domain",
    "network_ad.discovery.credential_fingerprint_shared_across_domains",
    "network_ad.discovery.credential_fingerprint_shared_prod_nonprod",
    "network_ad.discovery.policy_drift_outlier",
    "network_ad.discovery.ownerless_prod_domain",
    "network_ad.discovery.terminated_owner_active_domain",
    "network_ad.discovery.decommissioned_domain_still_active",
    "network_ad.discovery.duplicate_domain_identity",
    "network_ad.discovery.stale_review_critical_domain",
    "network_ad.discovery.silent_critical_domain",
    "network_ad.discovery.activity_unknown_domain",
    "network_ad.discovery.activity_privileged_auth_aggregate",
    "network_ad.diff.smb_signing_or_encryption_disabled",
    "network_ad.diff.ldap_signing_or_channel_binding_disabled",
    "network_ad.diff.anonymous_ldap_bind_enabled",
    "network_ad.diff.audit_logging_disabled",
    "network_ad.diff.retention_crossed_threshold",
    "network_ad.diff.password_policy_weakened",
    "network_ad.diff.privileged_group_count_crossed_threshold",
    "network_ad.diff.kerberos_weak_encryption_indicator_appeared",
    "network_ad.diff.unconstrained_delegation_indicator_appeared",
    "network_ad.diff.roastable_account_indicator_appeared",
    "network_ad.diff.stale_privileged_account_indicator_appeared",
    "network_ad.diff.dcsync_shadow_credential_indicator_appeared",
    "network_ad.diff.adcs_esc_indicator_appeared",
    "network_ad.diff.tiering_attack_path_indicator_appeared",
    "network_ad.diff.legacy_dns_auth_indicator_appeared",
    "network_ad.diff.credential_fingerprint_newly_shared",
    "network_ad.diff.domain_became_ownerless_or_terminated",
    "network_ad.diff.decommissioned_domain_newly_active",
    "network_ad.diff.review_staleness_crossed_threshold",
    "network_ad.diff.new_shadow_activity_source",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful aggregate statuses, weak
# Kerberos encryption types, expected DCSync/delegation holders
# (DCs and built-in replication principals), privileged directory
# actions, and first-party/system sources whose activity is
# expected even when a snapshot export omits them.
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
            "detected", "permitted", "active", "authenticated",
            "granted", "applied", "created"}
_FAILED = {"failed", "failure", "denied", "rejected", "error",
           "blocked", "prevented"}
WEAK_KERBEROS_TYPES = frozenset({"RC4", "DES", "DES-CBC-CRC",
                                 "DES-CBC-MD5", "RC4-HMAC",
                                 "ARCFOUR", "ARCFOUR-HMAC"})
# Principals expected to hold replication (DCSync) rights or
# unconstrained delegation by design; their presence alone is
# not an indicator.
EXPECTED_REPLICATION_HOLDERS = frozenset({
    "krbtgt", "domaincontrollers", "enterprisedomaincontrollers",
    "enterprisereadonlydomaincontrollers",
    "readonlydomaincontrollers", "system", "builtin",
    "ntauthoritysystem", "domaincontroller",
})
_DC_NAME = re.compile(r"(?i)(^|[\\._-])dc\d*($|[\\._-])|"
                      r"domain[ _-]?controller")
PRIVILEGED_ACTIONS = frozenset({
    "dcsync", "replicationchanges", "replicationchangesall",
    "getchangesall", "addtodomainadmins", "grantdomainadmin",
    "addtoenterpriseadmins", "grantenterpriseadmin",
    "shadowcredentialadd", "addshadowcredential",
    "modifyacl", "writedacl", "writeowner", "genericallgrant",
    "addspn", "disablepreauth", "grantunconstraineddelegation",
    "goldenticket", "silverticket", "passthehash",
    "ntlmrelay", "ldaprelay", "kerberoast", "asreproast",
    "adcsescenroll", "enrollesc1", "certificatetemplatemodify",
    "modifygpo", "grantreplication",
    "resetkrbtgt", "addtoschemadmins", "addtoschemaadmins",
    "privilegedauth", "privilegeddirectorychange",
})
_PRIVILEGED_KINDS = {"privilegedauth", "privilegedaction",
                     "directorychange", "privilegedactivity",
                     "privilegedoperation", "replication"}
KNOWN_SOURCE_PREFIXES = (
    "nt authority", "builtin", "krbtgt", "domain controllers",
    "enterprise domain controllers", "system-", "platform-",
    "monitoring-", "logging-",
)


def _known_source(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SOURCE_PREFIXES)


def _sanitize_evidence(text: str, limit: int = 400) -> str:
    """Bounded evidence with token-shaped values redacted;
    fingerprint and secret values are never included by callers
    in the first place."""
    out = re.sub(r"://[^/@\s]+@", "://[redacted]@", str(text or ""))
    out = re.sub(r"(?i)(token|secret|password|auth|hash)[=:]\S+",
                 r"\1=[redacted]", out)
    return out[:limit]


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "", domain: str = "",
             forest: str = "") -> Finding:
    return Finding(
        severity=sev, category="network_ad",
        title=title[:200], description=desc[:600],
        evidence=_sanitize_evidence(evidence, 400),
        file_path="network-ad-corpus", remediation=remediation,
        confidence="POSSIBLE",
        metadata={"check_id": check_id, "kind": check_id,
                  "network_ad_kind": check_id,
                  "lane": "network_ad",
                  "mode_lane": "network_ad",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject, "resource": domain[:200],
                  "domain": domain[:200], "forest": forest[:200],
                  "source": "wave32:provided-data",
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
            attack: str = "", domain: str = "",
            forest: str = "") -> None:
        check_id = f"network_ad.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, attack=attack,
            subject=subject, domain=domain, forest=forest))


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
                 "enforced", "always", "signed"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete", "inactive",
                 "not_enforced", "never", "not required",
                 "optional", "unsigned"):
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


def _combine(*values: Optional[bool]) -> Optional[bool]:
    """Worst explicit component wins; unstated stays None."""
    stated = [v for v in values if v is not None]
    if not stated:
        return None
    return all(stated)


def _num_worst(src: Dict[str, Any], keys: Tuple[str, ...],
               mode: str) -> Optional[float]:
    """Numeric posture across aliases: worst explicit value wins
    (shortest retention, largest count/staleness/silence)."""
    values = [v for v in (_num(src.get(k)) for k in keys)
              if v is not None]
    if not values:
        return None
    if mode == "min":
        return min(values)
    return max(values)


_BUNDLE_KEYS = ("network_ad_corpus", "directory_corpus",
                "domain_snapshots", "directory_snapshots",
                "dc_snapshots", "corpus",
                "network_ad_activity_aggregates",
                "auth_aggregates", "directory_event_aggregates",
                "activity_aggregates", "auth_event_aggregates",
                "events", "baseline_snapshot", "current_snapshot",
                "network_ad_baseline_snapshot",
                "network_ad_current_snapshot", "baseline",
                "current")


def _export_data(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Nested directory export as a base-analyzer payload,
    bounded; bundle-shaped exports are not re-routed."""
    for key in ("export", "directory_export", "ad_export",
                "snapshot_export"):
        value = raw.get(key)
        if isinstance(value, dict) and value and not any(
                k in value for k in _BUNDLE_KEYS):
            return value
    return {}


def _base_signals(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Run the real base analyzer over the nested export and map
    its findings onto posture/indicator signals."""
    signals: Dict[str, Any] = {"kinds": set()}
    export = _export_data(raw)
    if not export:
        return signals
    from .network_ad import analyze_network_ad_data
    try:
        result = analyze_network_ad_data(None, export)
    except Exception:
        return signals
    for issue in result.findings:
        meta = issue.metadata if isinstance(
            issue.metadata, dict) else {}
        kind = str(meta.get("check_id", ""))
        title = str(issue.title or "").lower()
        if kind:
            signals["kinds"].add(kind)
        if "smb signing" in title or "smb encryption" in title:
            signals["smb"] = False
        if "ldap signing" in title or \
                "ldap channel binding" in title:
            signals["ldap"] = False
        if "ldap anonymous bind" in title:
            signals["anonymous_ldap"] = True
        if "kerberos des" in title or "kerberos rc4" in title:
            signals["weak_kerberos"] = True
        if "unconstrained delegation" in title:
            signals["unconstrained"] = True
        if "pre-auth disabled" in title or \
                "as-rep" in title:
            signals["asrep"] = True
        if "spn service account" in title:
            signals["kerberoastable"] = True
        if "stale privileged" in title:
            signals["stale_privileged"] = True
        if "weak domain password policy" in title:
            signals["weak_policy"] = True
        if kind.startswith("network_ad.adcs_esc"):
            signals["adcs"] = True
        if kind in ("network_ad.dcsync_holder",
                    "network_ad.shadow_credential_writer"):
            signals["dcsync_shadow"] = True
        if kind in ("network_ad.tiering_violation",
                    "network_ad.attack_path"):
            signals["tiering_path"] = True
        if "dns zone transfer" in title or \
                "dnssec not enabled" in title:
            signals["dns"] = True
        if "smbv1" in title:
            signals["legacy"] = True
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
            item = _first(item, "name", "account", "principal",
                          "holder", "value")
        if item not in (None, ""):
            out.append(str(item))
    return out


def _unexpected_holders(names: List[str]) -> List[str]:
    """DCSync/delegation holders beyond the expected DC/built-in
    replication principals."""
    out = []
    for name in names:
        token = _norm_token(name.split("\\")[-1])
        if token in EXPECTED_REPLICATION_HOLDERS:
            continue
        if _DC_NAME.search(name):
            continue
        out.append(name)
    return out


def _indicator(src: Dict[str, Any], flag_keys: Tuple[str, ...],
               list_keys: Tuple[str, ...] = (),
               count_keys: Tuple[str, ...] = (),
               filter_holders: bool = False) -> bool:
    if _flag(src, flag_keys) is True:
        return True
    for key in list_keys:
        raw = [v for v in _as_list(src.get(key))
               if v not in (None, "")]
        if filter_holders:
            if _unexpected_holders(_names(raw)):
                return True
        elif raw:
            return True
    for key in count_keys:
        if (_num(src.get(key)) or 0) > 0:
            return True
    return False


def _weak_policy(src: Dict[str, Any]) -> Optional[bool]:
    """Weak password policy from explicit policy fields only.
    Returns True (weak), False (explicitly strong), or None
    (unstated -- invents nothing).  Worst explicit alias wins
    when collectors disagree."""
    if _flag(src, ("weak_password_policy",
                   "weak_password_policy_indicator")) is True:
        return True
    policy = src.get("password_policy")
    policy = policy if isinstance(policy, dict) else {}
    sources = [policy, src]

    def nums(*keys):
        return [v for v in (_num(s.get(k)) for s in sources
                            for k in keys) if v is not None]

    def bools(*keys):
        return [v for v in (_bool(s.get(k)) for s in sources
                            for k in keys) if v is not None]

    weak = False
    strong = False
    min_lens = nums("min_length", "min_password_length",
                    "minimum_password_length")
    if min_lens:
        weak = weak or min(min_lens) < 12
        strong = strong or min(min_lens) >= 12
    complexity = bools("complexity_enabled", "password_complexity",
                       "password_complexity_enabled")
    if complexity:
        weak = weak or not all(complexity)
        strong = strong or all(complexity)
    lockouts = nums("lockout_threshold",
                    "account_lockout_threshold")
    if lockouts:
        weak = weak or min(lockouts) == 0
        strong = strong or min(lockouts) > 0
    max_ages = nums("max_password_age_days",
                    "maximum_password_age_days")
    if max_ages:
        weak = weak or min(max_ages) == 0
        strong = strong or min(max_ages) > 0
    histories = nums("password_history", "history_count")
    if histories:
        weak = weak or min(histories) < 5
        strong = strong or min(histories) >= 5
    never = nums("password_never_expires_privileged_count")
    if never and max(never) > 0:
        weak = True
    if weak:
        return True
    return False if strong else None


def _account_indicators(src: Dict[str, Any]) -> Dict[str, bool]:
    """Indicators from account component lists inside the
    snapshot (bounded); explicit fields only.  gMSA / AES-only
    young SPN accounts and DC delegation are expected shapes."""
    found = {"weak_kerberos": False, "unconstrained": False,
             "asrep": False, "kerberoastable": False,
             "stale_privileged": False,
             "dcsync_shadow": False}
    accounts: List[Dict[str, Any]] = []
    for key in ("accounts", "directory_accounts",
                "privileged_accounts", "service_accounts"):
        accounts.extend(_dicts(src.get(key)))
    for acct in accounts[:MAX_COMPONENTS]:
        if _bool(acct.get("enabled")) is False:
            continue
        name = str(_first(acct, "name", "account",
                          "sam_account_name") or "")
        privileged = bool(_num(acct.get("admin_count"))) or \
            _flag(acct, ("privileged", "is_admin",
                         "domain_admin")) is True
        types = {str(t).upper() for t in _names(_first(
            acct, "encryption_types",
            "supported_encryption_types",
            "msds_supported_encryption_types"))}
        if types & WEAK_KERBEROS_TYPES or any(
                "RC4" in t or t.startswith("DES") for t in types):
            found["weak_kerberos"] = True
        is_dc = _flag(acct, ("is_domain_controller",
                             "domain_controller")) is True or \
            bool(_DC_NAME.search(name))
        if _flag(acct, ("unconstrained_delegation",
                        "trusted_for_delegation")) is True \
                and not is_dc:
            found["unconstrained"] = True
        if _flag(acct, ("dont_require_preauth",
                        "preauth_disabled",
                        "asrep_roastable")) is True:
            found["asrep"] = True
        spns = _names(_first(acct, "spn", "spns",
                             "service_principal_names"))
        gmsa = _flag(acct, ("gmsa", "is_gmsa",
                            "group_managed_service_account",
                            "managed_service_account")) is True \
            or name.endswith("$")
        age = _num(_first(acct, "password_age_days",
                          "pwd_age_days"))
        never = _flag(acct, ("password_never_expires",
                             "pwd_never_expires")) is True
        if spns and not gmsa and (privileged or never or
                                  (age is not None and
                                   age > 365)):
            found["kerberoastable"] = True
        last = _num(_first(acct, "last_logon_days_ago",
                           "days_since_last_logon"))
        if privileged and ((last is not None and
                            last > STALE_PRIVILEGED_DAYS)
                           or never):
            found["stale_privileged"] = True
        if _flag(acct, ("dcsync", "replication_rights",
                        "shadow_credential_writer",
                        "can_write_shadow_credentials")) is True \
                and _unexpected_holders([name]):
            found["dcsync_shadow"] = True
    return found


def _host_posture(src: Dict[str, Any]) -> Dict[str, Optional[bool]]:
    """SMB/LDAP posture from per-host component blocks (worst
    explicit host wins)."""
    smb_values: List[Optional[bool]] = []
    ldap_values: List[Optional[bool]] = []
    anon_values: List[Optional[bool]] = []
    for host in _dicts(src.get("hosts"))[:MAX_COMPONENTS]:
        smb = host.get("smb") if isinstance(
            host.get("smb"), dict) else {}
        ldap = host.get("ldap") if isinstance(
            host.get("ldap"), dict) else {}
        if smb:
            smb_values.append(_combine(
                _flag(smb, ("signing_required", "signing",
                            "require_signing",
                            "message_signing_required")),
                _flag(smb, ("encryption_required",
                            "require_encryption"))))
        if ldap:
            ldap_values.append(_combine(
                _flag(ldap, ("signing_required",
                             "require_signing", "ldap_signing")),
                _flag(ldap, ("channel_binding",
                             "channel_binding_required", "epa",
                             "extended_protection"))))
            anon_values.append(_flag(
                ldap, ("anonymous_bind", "anonymous_bind_allowed",
                       "anon_bind")))
    return {
        "smb": _combine(*smb_values) if smb_values else None,
        "ldap": _combine(*ldap_values) if ldap_values else None,
        "anonymous_ldap": (True if any(v is True
                                       for v in anon_values)
                           else False if anon_values and
                           all(v is False for v in anon_values)
                           else None),
    }


def _normalise_domain(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "domain_posture", "controls",
                  "metadata")
    name = str(_first(src, "domain", "name", "domain_name",
                      "dc", "hostname", "host", "domain_id", "id")
               or "unnamed-domain")
    domain_id = str(_first(src, "domain_id", "id", "guid", "sid",
                           "domain_sid") or name)
    forest = str(_first(src, "forest", "forest_name") or "")
    env = _norm_token(_first(src, "environment", "env", "tier"))
    criticality = _norm_token(_first(src, "criticality",
                                     "classification"))
    status = _norm_token(_first(src, "status", "state",
                                "lifecycle"))
    owner_present = "owner" in src or "owner_team" in src
    owner = str(_first(src, "owner", "owner_team") or "")
    smb_block = src.get("smb") if isinstance(
        src.get("smb"), dict) else {}
    ldap_block = src.get("ldap") if isinstance(
        src.get("ldap"), dict) else {}
    dns_block = src.get("dns") if isinstance(
        src.get("dns"), dict) else {}
    kerb_block = src.get("kerberos") if isinstance(
        src.get("kerberos"), dict) else {}
    hosts = _host_posture(src)
    base = _base_signals(raw)
    smb = _combine(
        _flag(src, ("smb_signing_required",
                    "smb_signing_enforced"),
              ("smb_signing_disabled",)),
        _flag(src, ("smb_encryption_required",),
              ("smb_encryption_disabled",)),
        _flag(smb_block, ("signing_required", "signing",
                          "require_signing",
                          "message_signing_required")),
        _flag(smb_block, ("encryption_required",
                          "require_encryption")),
        hosts["smb"], base.get("smb"))
    ldap = _combine(
        _flag(src, ("ldap_signing_required",
                    "ldap_signing_enforced"),
              ("ldap_signing_disabled",)),
        _flag(src, ("ldap_channel_binding_required",
                    "channel_binding_required",
                    "ldap_channel_binding", "channel_binding"),
              ("ldap_channel_binding_disabled",)),
        _flag(ldap_block, ("signing_required", "require_signing",
                           "ldap_signing")),
        _flag(ldap_block, ("channel_binding",
                           "channel_binding_required", "epa",
                           "extended_protection")),
        hosts["ldap"], base.get("ldap"))
    anon_values = [
        _bool(src.get(key)) for key in
        ("anonymous_ldap_bind", "ldap_anonymous_bind",
         "anonymous_bind_allowed", "anonymous_ldap_enabled")
        if src.get(key) is not None]
    anon_values += [
        _bool(ldap_block.get(key)) for key in
        ("anonymous_bind", "anonymous_bind_allowed", "anon_bind")
        if ldap_block.get(key) is not None]
    anon_values = [v for v in anon_values if v is not None]
    # A bad-state indicator: any explicit enable wins over a
    # stale disable alias from another collector.
    anon_flag = (True if any(anon_values)
                 else False if anon_values else None)
    anonymous_ldap = (True if anon_flag is True or
                      hosts["anonymous_ldap"] is True or
                      base.get("anonymous_ldap") is True
                      else anon_flag if anon_flag is not None
                      else hosts["anonymous_ldap"])
    audit = _flag(src, ("audit_logging_enabled",
                        "audit_log_enabled",
                        "directory_audit_enabled",
                        "advanced_audit_enabled"),
                  ("audit_logging_disabled",
                   "audit_log_disabled"))
    retention = _num_worst(
        src, ("audit_retention_days", "log_retention_days",
              "retention_days"), "min")
    privileged_count = _num_worst(
        src, ("privileged_group_member_count",
              "domain_admins_count", "domain_admin_count",
              "privileged_account_count",
              "privileged_group_count",
              "enterprise_admins_count"), "max")
    weak_policy = _weak_policy(src)
    if base.get("weak_policy") is True:
        weak_policy = True
    enc_types = {str(t).upper() for t in _names(_first(
        src, "kerberos_encryption_types", "encryption_types",
        "supported_encryption_types"))}
    enc_types |= {str(t).upper() for t in _names(_first(
        kerb_block, "encryption_types",
        "supported_encryption_types",
        "allowed_encryption_types"))}
    accounts = _account_indicators(src)
    indicators: Dict[str, bool] = {
        "weak_kerberos": bool(
            enc_types & WEAK_KERBEROS_TYPES
            or any("RC4" in t or t.startswith("DES")
                   for t in enc_types)
            or _flag(src, ("kerberos_rc4_enabled", "rc4_enabled",
                           "kerberos_des_enabled", "des_enabled",
                           "weak_kerberos_encryption_indicator"))
            is True
            or accounts["weak_kerberos"]
            or base.get("weak_kerberos")),
        "unconstrained": bool(
            _indicator(
                src, ("unconstrained_delegation_indicator",
                      "unconstrained_delegation_enabled"),
                ("unconstrained_delegation_accounts",
                 "unconstrained_delegation"),
                ("unconstrained_delegation_count",),
                filter_holders=True)
            or accounts["unconstrained"]
            or base.get("unconstrained")),
        "asrep": bool(
            _indicator(
                src, ("asrep_roastable_indicator",
                      "preauth_disabled_indicator"),
                ("asrep_roastable_accounts",
                 "dont_require_preauth_accounts",
                 "preauth_disabled_accounts"),
                ("asrep_roastable_count",))
            or accounts["asrep"] or base.get("asrep")),
        "kerberoastable": bool(
            _indicator(
                src, ("kerberoastable_indicator",
                      "kerberoastable_spn_indicator"),
                ("kerberoastable_accounts",
                 "risky_spn_accounts",
                 "kerberoastable_spn_accounts"),
                ("kerberoastable_count",))
            or accounts["kerberoastable"]
            or base.get("kerberoastable")),
        "stale_privileged": bool(
            _indicator(
                src, ("stale_privileged_account_indicator",
                      "password_never_expires_indicator"),
                ("stale_privileged_accounts",
                 "password_never_expires_privileged_accounts",
                 "never_expires_privileged_accounts"),
                ("stale_privileged_account_count",
                 "password_never_expires_privileged_count"))
            or accounts["stale_privileged"]
            or base.get("stale_privileged")),
        "dcsync_shadow": bool(
            _indicator(
                src, ("dcsync_indicator",
                      "shadow_credential_indicator",
                      "dcsync_shadow_credential_indicator"),
                ("dcsync_holders", "replication_rights_holders",
                 "shadow_credential_writers",
                 "shadow_credentials_writers"),
                ("dcsync_holder_count",
                 "shadow_credential_writer_count"),
                filter_holders=True)
            or accounts["dcsync_shadow"]
            or base.get("dcsync_shadow")),
        "adcs": bool(
            _indicator(
                src, ("adcs_esc_indicator", "esc_indicator"),
                ("adcs_esc_indicators", "esc_findings",
                 "vulnerable_certificate_templates",
                 "adcs_vulnerable_templates"),
                ("adcs_esc_count", "esc_count"))
            or base.get("adcs")),
        "tiering_path": bool(
            _indicator(
                src, ("tiering_violation_indicator",
                      "attack_path_indicator"),
                ("tiering_violations", "attack_paths"),
                ("tiering_violation_count",
                 "attack_path_count"))
            or base.get("tiering_path")),
        "dns": bool(
            _flag(src, ("dns_zone_transfer_allowed",
                        "zone_transfer_allowed",
                        "axfr_allowed")) is True
            or _flag(dns_block, ("zone_transfer_allowed",
                                 "axfr_allowed")) is True
            or _flag(src, ("dnssec_enabled", "zone_signed",
                           "dns_zone_signed")) is False
            or _flag(dns_block, ("dnssec_enabled",)) is False
            or _indicator(src, ("dns_zone_transfer_indicator",
                                "unsigned_zone_indicator"),
                          (), ("dns_zone_transfer_count",))
            or base.get("dns")),
        "legacy": bool(
            _flag(src, ("ntlmv1_enabled", "ntlm_v1_enabled",
                        "llmnr_enabled", "nbt_ns_enabled",
                        "netbios_name_service_enabled",
                        "smbv1_enabled", "legacy_auth_enabled",
                        "legacy_name_resolution_enabled"))
            is True
            or _indicator(
                src, ("legacy_auth_indicator",
                      "legacy_name_resolution_indicator"),
                (), ("legacy_auth_count",))
            or any(token in _norm_token(name) for name in
                   _names(_first(
                       src, "legacy_auth_protocols",
                       "legacy_name_resolution_protocols"))
                   for token in ("ntlmv1", "llmnr", "nbtns",
                                 "netbios", "smbv1"))
            or base.get("legacy")),
    }
    return {
        "name": name, "id": domain_id,
        "key": domain_id.lower(), "forest": forest,
        "env": env, "criticality": criticality, "status": status,
        "prod": env in _PROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or env in _PROD,
        "decommissioned": status in _DECOMMISSIONED,
        "owner": owner, "owner_present": owner_present,
        "owner_status": _norm_token(_first(src, "owner_status")),
        "enabled": _flag(src, ("enabled", "active", "running",
                               "domain_enabled", "deployed")),
        "smb": smb, "ldap": ldap,
        "anonymous_ldap": anonymous_ldap,
        "audit_logging": audit,
        "retention_days": retention,
        "weak_policy": weak_policy,
        "privileged_count": privileged_count,
        "review_days": _num_worst(
            src, ("last_review_days_ago", "review_days_ago",
                  "last_access_review_days_ago"), "max"),
        "silent_days": _num_worst(
            src, ("last_activity_days_ago",
                  "last_auth_days_ago", "silent_days",
                  "days_since_last_activity",
                  "last_seen_days_ago",
                  "last_replication_days_ago",
                  "dc_last_seen_days_ago",
                  "replication_lag_days"), "max"),
        "policy_group": str(_first(src, "policy_group",
                                   "posture_policy", "policy")
                            or ""),
        "credential_fps": _fingerprints(
            src, "credential_fingerprints",
            "service_account_credential_fingerprints",
            "password_fingerprints", "fingerprints"),
        "policy_fps": _fingerprints(
            src, "policy_fingerprints", "gpo_fingerprints",
            "policy_hashes"),
        "indicators": indicators,
        "base_kinds": base.get("kinds", set()),
    }


def _normalise_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "domain", "source", "name",
                      "domain_id", "dc", "forest")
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


_DOMAIN_KEYS = ("network_ad_corpus", "directory_corpus",
                "domain_snapshots", "directory_snapshots",
                "dc_snapshots", "corpus", "domains",
                "directory_domains")
_EVENT_KEYS = ("network_ad_activity_aggregates",
               "auth_aggregates", "directory_event_aggregates",
               "activity_aggregates", "auth_event_aggregates",
               "events", "activity_events", "auth_events")


def _split_corpus(corpus: Any, events: Sequence[Any]
                  ) -> Tuple[List[Dict[str, Any]],
                             List[Dict[str, Any]]]:
    raw_domains: List[Dict[str, Any]] = []
    raw_events: List[Dict[str, Any]] = _dicts(list(events or ()))
    if isinstance(corpus, dict):
        for key in _DOMAIN_KEYS:
            if corpus.get(key):
                raw_domains = _dicts(corpus[key])
                break
        if not raw_events:
            for key in _EVENT_KEYS:
                if corpus.get(key):
                    raw_events = _dicts(corpus[key])
                    break
    elif isinstance(corpus, (list, tuple)):
        raw_domains = _dicts(list(corpus))
    domains = [_normalise_domain(d)
               for d in raw_domains[:MAX_DOMAINS]]
    normalised_events = [_normalise_event(e)
                         for e in raw_events[:MAX_EVENTS]]
    return domains, normalised_events


def _inventory(domains: List[Dict[str, Any]],
               events: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "domains": len(domains),
        "events": len(events),
        "activity_aggregates": len(events),
        "prod_domains": sum(1 for d in domains if d["prod"]),
        "critical_domains": sum(
            1 for d in domains if d["critical"]),
        "forests": len({d["forest"] for d in domains
                        if d["forest"]}),
        "corpus_seeded_offline": True,
        "provided_data_only": True,
        "intel_version": NETWORK_AD_INTEL_VERSION,
    }


def _shared_fps(domains: List[Dict[str, Any]], field: str
                ) -> Dict[str, List[Dict[str, Any]]]:
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for domain in domains:
        for fp in domain[field]:
            if domain not in by_fp[fp]:
                by_fp[fp].append(domain)
    return {fp: holders for fp, holders in by_fp.items()
            if len({h["key"] for h in holders}) >= 2}


def _shadow_events(domains: List[Dict[str, Any]],
                   events: List[Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    known = {d["name"].lower() for d in domains} | \
        {d["id"].lower() for d in domains} | \
        {d["forest"].lower() for d in domains if d["forest"]}
    return [e for e in events
            if e["source"] and e["successful"] and not e["failed"]
            and e["key"] not in known
            and not _known_source(e["source"])]


# (field, bad value, discovery check, severity, title, fix, cwe,
#  attack)
_POSTURE: Tuple[Tuple[str, bool, str, Severity, str, str, str,
                       str], ...] = (
    ("smb", False,
     "discovery.smb_signing_or_encryption_disabled_prod_domain",
     Severity.HIGH,
     "SMB signing or encryption disabled in prod domain",
     "Require SMB signing and encryption on DCs and servers; "
     "unsigned SMB is relayable.", "CWE-347", "T1557.001"),
    ("ldap", False,
     "discovery.ldap_signing_or_channel_binding_disabled_prod_domain",
     Severity.HIGH,
     "LDAP signing or channel binding disabled in prod domain",
     "Require LDAP signing and channel binding (EPA=Always) "
     "on domain controllers.", "CWE-347", "T1557.001"),
    ("anonymous_ldap", True,
     "discovery.anonymous_ldap_bind_prod_domain",
     Severity.HIGH,
     "Anonymous LDAP bind allowed in prod domain",
     "Disable anonymous LDAP bind/search; require "
     "authenticated, signed binds.", "CWE-862", "T1087.002"),
    ("audit_logging", False,
     "discovery.audit_logging_disabled_prod_domain",
     Severity.HIGH,
     "Audit logging disabled in prod domain",
     "Enable advanced directory-service auditing on DCs and "
     "forward the events.", "CWE-778", "T1562.001"),
)

_INDICATOR_CHECKS: Tuple[Tuple[str, str, Severity, str, str, str,
                               str], ...] = (
    ("weak_kerberos",
     "discovery.kerberos_weak_encryption_indicator_prod_domain",
     Severity.HIGH,
     "Kerberos RC4/DES weak encryption indicator in prod domain",
     "Allow AES128/AES256 only; retire RC4/DES and reset "
     "affected keys.", "CWE-327", "T1558.003"),
    ("unconstrained",
     "discovery.unconstrained_delegation_indicator_prod_domain",
     Severity.HIGH,
     "Unconstrained delegation indicator in prod domain",
     "Remove unconstrained delegation from non-DCs; use "
     "constrained/RBCD scoped to specific services.",
     "CWE-269", "T1558.001"),
    ("asrep",
     "discovery.asrep_roastable_indicator_prod_domain",
     Severity.HIGH,
     "AS-REP roastable account indicator in prod domain",
     "Enable Kerberos pre-authentication on every account.",
     "CWE-862", "T1558.004"),
    ("kerberoastable",
     "discovery.kerberoastable_spn_indicator_prod_domain",
     Severity.HIGH,
     "Kerberoastable SPN account indicator in prod domain",
     "Use gMSA or long random rotated passwords; remove "
     "privilege from SPN service accounts.",
     "CWE-521", "T1558.003"),
    ("stale_privileged",
     "discovery.stale_privileged_account_indicator_prod_domain",
     Severity.MEDIUM,
     "Stale or never-expiring privileged account indicator "
     "in prod domain",
     "Disable or de-privilege stale privileged accounts; "
     "expire privileged passwords, use just-in-time elevation.",
     "CWE-613", "T1078.002"),
    ("dcsync_shadow",
     "discovery.dcsync_shadow_credential_indicator_prod_domain",
     Severity.CRITICAL,
     "DCSync or shadow-credential holder indicator in prod "
     "domain",
     "Remove replication rights and shadow-credential write "
     "access from non-DC principals; audit ACLs.",
     "CWE-269", "T1003.006"),
    ("adcs",
     "discovery.adcs_esc_indicator_prod_domain",
     Severity.CRITICAL,
     "ADCS ESC indicator in prod domain",
     "Fix the ESC template/CA configuration (subject supply, "
     "EKU, enrollment ACLs, web enrollment EPA).",
     "CWE-295", "T1649"),
    ("tiering_path",
     "discovery.tiering_attack_path_indicator_prod_domain",
     Severity.HIGH,
     "Tiering violation or attack-path indicator in prod "
     "domain",
     "Enforce tiering (no privileged logon to lower tiers) "
     "and break the modelled attack paths at choke points.",
     "CWE-269", "T1078.002"),
    ("dns",
     "discovery.dns_zone_transfer_unsigned_indicator_prod_domain",
     Severity.MEDIUM,
     "DNS zone transfer or unsigned zone indicator in prod "
     "domain",
     "Restrict AXFR/IXFR to authorised secondaries; sign "
     "the zone (DNSSEC) and publish DS.",
     "CWE-200", "T1046"),
    ("legacy",
     "discovery.legacy_auth_name_resolution_indicator_prod_domain",
     Severity.HIGH,
     "NTLMv1 or LLMNR/NBT-NS legacy indicator in prod domain",
     "Disable NTLMv1, LLMNR and NBT-NS; require Kerberos/"
     "NTLMv2 with signing and EPA.", "CWE-327", "T1557.001"),
)


def discover_network_ad_corpus(corpus: Any, *,
                               events: Sequence[Any] = ()
                               ) -> Tuple[List[Finding],
                                          Dict[str, Any]]:
    """Corpus discovery over domain snapshots + auth/directory
    aggregates (corpus-seeded offline, provided data only)."""
    domains, normalised_events = _split_corpus(corpus, events)
    c = _Collector()
    for d in domains:
        subject = f"domain:{d['key']}"
        active = not d["decommissioned"] or d["enabled"] is True
        if d["prod"] and active:
            for field, bad, check, sev, title, fix, cwe, attack \
                    in _POSTURE:
                if d[field] is bad:
                    c.add(sev, check, f"{title} {d['name']}",
                          "Explicit posture export states the "
                          "condition on a production domain. "
                          "Provided data only; no directory was "
                          "contacted, no bind attempted and no "
                          "credential used.",
                          subject=subject,
                          evidence=f"domain={d['name']} "
                                   f"forest={d['forest']} "
                                   f"{field}={bad}",
                          remediation=fix, cwe=cwe, attack=attack,
                          domain=d["name"], forest=d["forest"])
            if d["retention_days"] is not None and \
                    d["retention_days"] < RETENTION_MIN_DAYS:
                c.add(Severity.MEDIUM,
                      "discovery.short_audit_retention_prod_domain",
                      f"Short audit retention in prod "
                      f"domain {d['name']}",
                      "Audit/log retention is below ninety "
                      "days on a production domain, so older "
                      "directory-change history cannot be "
                      "reconstructed from it.",
                      subject=subject,
                      evidence=f"domain={d['name']} "
                               f"retention_days="
                               f"{int(d['retention_days'])}",
                      remediation="Retain directory audit logs "
                                  "at least 90 days.",
                      cwe="CWE-778", attack="T1070",
                      domain=d["name"], forest=d["forest"])
            if d["weak_policy"] is True:
                c.add(Severity.HIGH,
                      "discovery.weak_password_policy_prod_domain",
                      f"Weak password policy in prod "
                      f"domain {d['name']}",
                      "Explicit password-policy fields (short "
                      "minimum length, complexity/lockout off, "
                      "never-expiring or never-expiring "
                      "privileged passwords) weaken guessing "
                      "resistance in a production domain.",
                      subject=subject,
                      evidence=f"domain={d['name']} "
                               f"weak_password_policy=true",
                      remediation="Raise minimum length to "
                                  "12+, enable complexity and "
                                  "lockout, keep history >= 24.",
                      cwe="CWE-521", attack="T1110.003",
                      domain=d["name"], forest=d["forest"])
            if d["privileged_count"] is not None and \
                    d["privileged_count"] > PRIVILEGED_GROUP_MAX:
                c.add(Severity.MEDIUM,
                      "discovery.privileged_group_sprawl_prod_domain",
                      f"Privileged group sprawl in prod "
                      f"domain {d['name']}",
                      "More than twenty privileged-group "
                      "members on a production domain export: "
                      "standing privilege beyond review "
                      "capacity.",
                      subject=subject,
                      evidence=f"domain={d['name']} "
                               f"privileged_count="
                               f"{int(d['privileged_count'])}",
                      remediation="Prune Domain/Enterprise "
                                  "Admins; use just-in-time "
                                  "elevation.",
                      cwe="CWE-269", attack="T1078.002",
                      domain=d["name"], forest=d["forest"])
            for family, check, sev, title, fix, cwe, attack in \
                    _INDICATOR_CHECKS:
                if d["indicators"][family]:
                    c.add(sev, check, f"{title} {d['name']}",
                          "The domain export (run through the "
                          "base network/AD analyzer), its "
                          "account/host components or its "
                          "explicit indicator fields record "
                          "this on a production domain. "
                          "Provided data only, never VERIFIED; "
                          "no ticket, bind or replication was "
                          "attempted.",
                          subject=subject,
                          evidence=f"domain={d['name']} "
                                   f"indicator={family}",
                          remediation=fix, cwe=cwe, attack=attack,
                          domain=d["name"], forest=d["forest"])
            if d["owner_present"] and not d["owner"]:
                c.add(Severity.MEDIUM,
                      "discovery.ownerless_prod_domain",
                      f"Prod domain has no owner {d['name']}",
                      "Production domain with an explicitly "
                      "empty owner: nobody is accountable for "
                      "its DCs, policy or advisories.",
                      subject=subject,
                      evidence=f"domain={d['name']} owner=",
                      remediation="Assign an owning team or "
                                  "decommission the domain.",
                      cwe="CWE-862", attack="T1078.002",
                      domain=d["name"], forest=d["forest"])
        if not d["decommissioned"] and \
                d["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_domain",
                  f"Active domain owned by terminated holder "
                  f"{d['name']}",
                  "Active domain whose owner has left: DC and "
                  "credential custody are unowned in practice.",
                  subject=subject,
                  evidence=f"domain={d['name']} "
                           f"owner_status={d['owner_status']}",
                  remediation="Reassign ownership; rotate "
                              "privileged credentials.",
                  cwe="CWE-613", attack="T1078.002",
                  domain=d["name"], forest=d["forest"])
        if d["decommissioned"] and d["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_domain_still_active",
                  f"Decommissioned domain still active "
                  f"{d['name']}",
                  "Decommissioned domain still active: an "
                  "unowned directory with live trust and "
                  "credential reach remains in place.",
                  subject=subject,
                  evidence=f"domain={d['name']} "
                           f"status={d['status']} active=true",
                  remediation="Demote/remove DCs and trusts, "
                              "or un-archive with owner and "
                              "baseline.",
                  cwe="CWE-862", attack="T1078.002",
                  domain=d["name"], forest=d["forest"])
        if d["critical"] and active and \
                d["review_days"] is not None and \
                d["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_domain",
                  f"Stale review in critical domain {d['name']}",
                  "Critical domain not reviewed for over a "
                  "year: privileged-group, delegation and "
                  "policy assumptions are unverified.",
                  subject=subject,
                  evidence=f"domain={d['name']} "
                           f"review_days={int(d['review_days'])}",
                  remediation="Run the directory access/"
                              "posture review.",
                  cwe="CWE-778", attack="T1078.002",
                  domain=d["name"], forest=d["forest"])
        if d["critical"] and not d["decommissioned"] and \
                d["silent_days"] is not None and \
                d["silent_days"] > SILENT_MAX_DAYS:
            c.add(Severity.HIGH,
                  "discovery.silent_critical_domain",
                  f"Silent critical domain {d['name']}",
                  "Critical domain has produced no auth/"
                  "directory activity (or DC replication) "
                  "for over two weeks: collection may be "
                  "broken, a DC stale, or the domain "
                  "abandoned, and the gap is itself a "
                  "blind spot.",
                  subject=subject,
                  evidence=f"domain={d['name']} "
                           f"silent_days={int(d['silent_days'])}",
                  remediation="Restore activity/replication "
                              "collection and account for "
                              "the gap.",
                  cwe="CWE-778", attack="T1562.001",
                  domain=d["name"], forest=d["forest"])

    for fp, holders in _shared_fps(domains,
                                   "credential_fps").items():
        names = sorted(h["name"] for h in holders)
        subject = "domains:" + ",".join(
            sorted(h["key"] for h in holders))
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_across_domains",
              "Credential fingerprint shared across domains "
              + ", ".join(names[:4]),
              "One credential fingerprint appears in multiple "
              "domains: compromise of one domain authenticates "
              "as the others. Fingerprints only; no credential "
              "value was read.",
              subject=subject,
              evidence="domains=" + ",".join(names[:6]),
              remediation="One credential per domain; rotate.",
              cwe="CWE-798", attack="T1078.002",
              domain=names[0] if names else "")
        if any(h["prod"] for h in holders) and \
                any(h["nonprod"] for h in holders):
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_prod_nonprod",
                  "Prod credential fingerprint also in non-prod "
                  "domain " + ", ".join(names[:4]),
                  "A production credential fingerprint also "
                  "appears on a non-prod domain, bridging the "
                  "trust boundary.",
                  subject=subject,
                  evidence="domains=" + ",".join(names[:6]),
                  remediation="Separate prod/non-prod "
                              "credentials; rotate.",
                  cwe="CWE-798", attack="T1078.002",
                  domain=names[0] if names else "")

    by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for d in domains:
        by_id[d["id"].lower()].append(d)
    for domain_id, holders in by_id.items():
        if len({h["name"].lower() for h in holders}) >= 2:
            c.add(Severity.MEDIUM,
                  "discovery.duplicate_domain_identity",
                  f"Duplicate domain identity {domain_id}",
                  "Two directory records share one domain "
                  "identity under different names, so activity "
                  "attribution between them is ambiguous.",
                  subject=f"domain-id:{domain_id}",
                  evidence="domains=" + ",".join(
                      sorted(h["name"] for h in holders)[:6]),
                  remediation="Reconcile duplicate directory "
                              "records.",
                  cwe="CWE-1059", attack="T1036",
                  domain=sorted(h["name"] for h in holders)[0])

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for d in domains:
        if d["policy_group"]:
            groups[d["policy_group"]].append(d)
    for group, members in groups.items():
        if len(members) < 4:
            continue
        tuples = {}
        for d in members:
            retention = d["retention_days"]
            tuples[d["key"]] = (
                d["smb"], d["ldap"], d["anonymous_ldap"],
                d["audit_logging"],
                None if retention is None else
                retention >= RETENTION_MIN_DAYS,
                d["weak_policy"])
        counts = Counter(tuples.values())
        common, common_count = counts.most_common(1)[0]
        if common_count < len(members) - 1 or common_count < 3:
            continue
        for d in members:
            if tuples[d["key"]] != common:
                c.add(Severity.MEDIUM,
                      "discovery.policy_drift_outlier",
                      f"Posture policy drift outlier domain "
                      f"{d['name']}",
                      "Domain diverges from the posture "
                      "policy shared by the rest of its group "
                      "(SMB/LDAP/anonymous-bind/audit/"
                      "retention/password-policy tuple).",
                      subject=f"domain:{d['key']}",
                      evidence=f"domain={d['name']} "
                               f"policy_group={group}",
                      remediation="Re-apply the group posture "
                                  "baseline (GPO).",
                      cwe="CWE-778", attack="T1562.001",
                      domain=d["name"], forest=d["forest"])

    for event in _shadow_events(domains, normalised_events):
        c.add(Severity.HIGH, "discovery.activity_unknown_domain",
              f"Activity aggregate for unknown domain "
              f"{event['source']}",
              "Successful auth/directory aggregates reference "
              "a domain absent from the corpus: a shadow "
              "domain/DC or unregistered trust. Aggregates "
              "are provided data, not live collection.",
              subject=f"domain:{event['key']}",
              evidence=f"domain={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the domain/DC or remove "
                          "the trust.",
              cwe="CWE-862", attack="T1078.002",
              domain=event["source"])
    for event in normalised_events:
        if event["privileged"] and event["successful"] and \
                not event["failed"]:
            c.add(Severity.HIGH,
                  "discovery.activity_privileged_auth_aggregate",
                  f"Privileged auth aggregate for "
                  f"{event['source'] or 'unknown domain'}",
                  "Activity aggregates record a successful "
                  "privileged directory action (DCSync/"
                  "replication, Domain Admins grant, shadow-"
                  "credential write, ACL/GPO modification or "
                  "ticket-forgery class). Aggregates are "
                  "provided data, not live collection.",
                  subject=f"domain:{event['key']}",
                  evidence=f"domain={event['source']} "
                           f"kind={event['kind']} "
                           f"action={event['action']}",
                  remediation="Verify the action was approved; "
                              "prefer just-in-time elevation "
                              "with auditing.",
                  cwe="CWE-269", attack="T1078.002",
                  domain=event["source"])

    return c.findings, _inventory(domains, normalised_events)


# (field, baseline-good, current-bad, diff check, severity, title,
#  fix, cwe, attack)
_DIFF_POSTURE: Tuple[Tuple[str, bool, bool, str, Severity, str,
                           str, str, str], ...] = (
    ("smb", True, False,
     "diff.smb_signing_or_encryption_disabled",
     Severity.HIGH,
     "SMB signing or encryption disabled since baseline",
     "Require SMB signing and encryption again.",
     "CWE-347", "T1557.001"),
    ("ldap", True, False,
     "diff.ldap_signing_or_channel_binding_disabled",
     Severity.HIGH,
     "LDAP signing or channel binding disabled since baseline",
     "Require LDAP signing and channel binding (EPA) again.",
     "CWE-347", "T1557.001"),
    ("anonymous_ldap", False, True,
     "diff.anonymous_ldap_bind_enabled",
     Severity.HIGH,
     "Anonymous LDAP bind enabled since baseline",
     "Disable anonymous LDAP bind/search again.",
     "CWE-862", "T1087.002"),
    ("audit_logging", True, False,
     "diff.audit_logging_disabled",
     Severity.HIGH, "Audit logging disabled since baseline",
     "Re-enable directory audit logging.",
     "CWE-778", "T1562.001"),
)

# (indicator families, diff check, severity, title, fix, cwe,
#  attack) -- roastable and legacy/DNS families mirror as one
# differential check each.
_DIFF_INDICATORS: Tuple[Tuple[Tuple[str, ...], str, Severity,
                              str, str, str, str], ...] = (
    (("weak_kerberos",),
     "diff.kerberos_weak_encryption_indicator_appeared",
     Severity.HIGH,
     "Kerberos weak encryption indicator appeared",
     "Allow AES only; retire RC4/DES.", "CWE-327", "T1558.003"),
    (("unconstrained",),
     "diff.unconstrained_delegation_indicator_appeared",
     Severity.HIGH,
     "Unconstrained delegation indicator appeared",
     "Remove unconstrained delegation from non-DCs.",
     "CWE-269", "T1558.001"),
    (("asrep", "kerberoastable"),
     "diff.roastable_account_indicator_appeared",
     Severity.HIGH,
     "Roastable account indicator appeared",
     "Enable pre-authentication; use gMSA/long random "
     "passwords for SPN accounts.", "CWE-521", "T1558.003"),
    (("stale_privileged",),
     "diff.stale_privileged_account_indicator_appeared",
     Severity.MEDIUM,
     "Stale privileged account indicator appeared",
     "Disable or de-privilege stale privileged accounts.",
     "CWE-613", "T1078.002"),
    (("dcsync_shadow",),
     "diff.dcsync_shadow_credential_indicator_appeared",
     Severity.CRITICAL,
     "DCSync or shadow-credential indicator appeared",
     "Remove replication/shadow-credential rights from "
     "non-DC principals.", "CWE-269", "T1003.006"),
    (("adcs",), "diff.adcs_esc_indicator_appeared",
     Severity.CRITICAL, "ADCS ESC indicator appeared",
     "Fix the ESC template/CA configuration.",
     "CWE-295", "T1649"),
    (("tiering_path",),
     "diff.tiering_attack_path_indicator_appeared",
     Severity.HIGH,
     "Tiering or attack-path indicator appeared",
     "Enforce tiering; break the attack path.",
     "CWE-269", "T1078.002"),
    (("dns", "legacy"),
     "diff.legacy_dns_auth_indicator_appeared",
     Severity.HIGH,
     "Legacy DNS/auth indicator appeared",
     "Restrict zone transfer, sign the zone, disable "
     "NTLMv1/LLMNR/NBT-NS.", "CWE-327", "T1557.001"),
)


def analyze_network_ad_differential(baseline: Any, current: Any
                                    ) -> Tuple[List[Finding],
                                               Dict[str, Any]]:
    """Snapshot differential between two domain corpora.
    Regressions only: identical snapshots and improvements are
    quiet (twin controls)."""
    base_domains, base_events = _split_corpus(baseline, ())
    cur_domains, cur_events = _split_corpus(current, ())
    base_by_key = {d["key"]: d for d in base_domains}
    c = _Collector()
    for cur in cur_domains:
        base = base_by_key.get(cur["key"])
        if base is None:
            continue
        subject = f"domain:{cur['key']}"
        for field, good, bad, check, sev, title, fix, cwe, \
                attack in _DIFF_POSTURE:
            if base[field] is good and cur[field] is bad:
                c.add(sev, check, f"{title} in {cur['name']}",
                      "Directory posture regressed between "
                      "snapshots. Provided data only; no "
                      "directory was contacted and no "
                      "credential used.",
                      subject=subject,
                      evidence=f"domain={cur['name']} "
                               f"{field}={bad}",
                      remediation=fix, cwe=cwe, attack=attack,
                      domain=cur["name"], forest=cur["forest"])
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
                  evidence=f"domain={cur['name']} "
                           f"retention_days="
                           f"{int(cur['retention_days'])}",
                  remediation="Restore retention to at least "
                              "90 days.",
                  cwe="CWE-778", attack="T1070",
                  domain=cur["name"], forest=cur["forest"])
        if base["weak_policy"] is False and \
                cur["weak_policy"] is True:
            c.add(Severity.HIGH, "diff.password_policy_weakened",
                  f"Password policy weakened in {cur['name']}",
                  "Password policy crossed from explicitly "
                  "strong to weak between snapshots (length, "
                  "complexity, lockout, expiry or history).",
                  subject=subject,
                  evidence=f"domain={cur['name']} "
                           f"weak_password_policy=true",
                  remediation="Restore the strong password "
                              "policy.",
                  cwe="CWE-521", attack="T1110.003",
                  domain=cur["name"], forest=cur["forest"])
        if base["privileged_count"] is not None and \
                cur["privileged_count"] is not None and \
                base["privileged_count"] <= \
                PRIVILEGED_GROUP_MAX and \
                cur["privileged_count"] > PRIVILEGED_GROUP_MAX:
            c.add(Severity.MEDIUM,
                  "diff.privileged_group_count_crossed_threshold",
                  f"Privileged group count crossed threshold "
                  f"in {cur['name']}",
                  "Privileged-group membership crossed "
                  "twenty between snapshots: standing "
                  "privilege sprawled.",
                  subject=subject,
                  evidence=f"domain={cur['name']} "
                           f"privileged_count="
                           f"{int(cur['privileged_count'])}",
                  remediation="Prune privileged groups; use "
                              "just-in-time elevation.",
                  cwe="CWE-269", attack="T1078.002",
                  domain=cur["name"], forest=cur["forest"])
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
                          "never VERIFIED.",
                          subject=subject,
                          evidence=f"domain={cur['name']} "
                                   f"indicator="
                                   f"{'+'.join(families)}",
                          remediation=fix, cwe=cwe, attack=attack,
                          domain=cur["name"],
                          forest=cur["forest"])
        base_owned = bool(base["owner"]) and \
            base["owner_status"] not in _TERMINATED
        cur_unowned = (cur["owner_present"] and not cur["owner"]) \
            or cur["owner_status"] in _TERMINATED
        if base_owned and cur_unowned:
            c.add(Severity.MEDIUM,
                  "diff.domain_became_ownerless_or_terminated",
                  f"Domain became ownerless in {cur['name']}",
                  "Domain ownership was lost or its owner "
                  "left between snapshots.",
                  subject=subject,
                  evidence=f"domain={cur['name']} "
                           f"owner_status={cur['owner_status']}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862", attack="T1098",
                  domain=cur["name"], forest=cur["forest"])
        if cur["decommissioned"] and base["enabled"] is False and \
                cur["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_domain_newly_active",
                  f"Decommissioned domain newly active "
                  f"{cur['name']}",
                  "A decommissioned domain resumed activity "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"domain={cur['name']} active=true",
                  remediation="Demote/remove DCs and trusts, "
                              "or un-archive with owner.",
                  cwe="CWE-862", attack="T1078.002",
                  domain=cur["name"], forest=cur["forest"])
        if base["review_days"] is not None and \
                cur["review_days"] is not None and \
                base["review_days"] <= REVIEW_STALE_DAYS and \
                cur["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in "
                  f"{cur['name']}",
                  "Domain review age crossed one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"domain={cur['name']} "
                           f"review_days={int(cur['review_days'])}",
                  remediation="Run the directory review.",
                  cwe="CWE-778", attack="T1078.002",
                  domain=cur["name"], forest=cur["forest"])

    base_shared = set(_shared_fps(base_domains,
                                  "credential_fps"))
    for fp, holders in _shared_fps(cur_domains,
                                   "credential_fps").items():
        if fp in base_shared:
            continue
        names = sorted(h["name"] for h in holders)
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across "
              "domains " + ", ".join(names[:4]),
              "A credential fingerprint became shared between "
              "snapshots. Fingerprints only; no credential "
              "value was read.",
              subject="domains:" + ",".join(
                  sorted(h["key"] for h in holders)),
              evidence="domains=" + ",".join(names[:6]),
              remediation="One credential per domain; rotate.",
              cwe="CWE-798", attack="T1078.002",
              domain=names[0] if names else "")

    base_shadow = {e["key"] for e in _shadow_events(
        base_domains, base_events)}
    for event in _shadow_events(cur_domains, cur_events):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_source",
              f"New shadow activity source {event['source']}",
              "Activity aggregates for a domain absent from "
              "the corpus appeared since baseline: a shadow "
              "domain/DC or unregistered trust. Aggregates "
              "are provided data, not live collection.",
              subject=f"domain:{event['key']}",
              evidence=f"domain={event['source']} "
                       f"kind={event['kind']}",
              remediation="Register the domain/DC or remove "
                          "the trust.",
              cwe="CWE-862", attack="T1078.002",
              domain=event["source"])

    inventory = _inventory(cur_domains, cur_events)
    inventory["baseline_domains"] = len(base_domains)
    inventory["baseline_events"] = len(base_events)
    return c.findings, inventory


# Lane-name aliases (entrypoint parity with other D4 lanes).
discover_directory_corpus = discover_network_ad_corpus
analyze_directory_differential = analyze_network_ad_differential
