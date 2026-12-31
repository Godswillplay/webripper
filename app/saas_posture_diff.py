"""SaaS corpus discovery + snapshot differential (Wave 21 D4).

Single-export analysis (``app.saas_posture``) scores one tenant admin
export in isolation.  Dedicated SaaS-posture (SSPM) platforms also
answer two cross-tenant questions, offline, from data the operator
already holds (tenant/workspace/org snapshot exports -- platform,
environment, owner, sharing/guest defaults, domain allowlists,
marketplace/OAuth grants, MFA/SSO enforcement switches, audit/DLP/
retention posture, admin counts, app-credential fingerprints and the
admin export itself -- plus sharing/consent activity aggregates):

* **Discovery** -- given a corpus of tenant snapshots plus activity
  aggregates, discover the tenant/app/credential graph inside it.
  Each tenant's export is run through the real base analyzer, then
  correlated across the corpus: anyone-link/external sharing and
  unrestricted guests, public invites and marketplace installs in
  prod tenants, broad-scope OAuth apps shared across tenants,
  unverified apps granted in prod, broad domain-wide delegation,
  app-credential fingerprints shared across tenants (and between
  prod and non-prod), consumer domains in critical allowlists,
  MFA/SSO enforcement off in prod/critical tenants, audit logging
  disabled or short-retained, DLP not enforced and retention absent
  (explicit fields only), admin sprawl in prod, sharing-policy drift
  outliers, ownerless/terminated-owner/archived-but-enabled tenants,
  duplicate identities, stale access reviews, and activity events
  for unknown tenants or external shares by guests.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: anyone-link sharing introduced in prod, external
  sharing/guest access broadened, marketplace installs unrestricted,
  broad OAuth grants introduced, credentials newly shared, consumer
  domains added to allowlists, MFA/SSO enforcement or audit logging
  removed, audit retention shortened below threshold, DLP weakened,
  retention removed, admin sprawl crossing threshold, owners lost,
  archived tenants newly enabled, access-review staleness crossing
  threshold, and new shadow activity events.  Identical snapshots
  and improvements produce no findings (twin controls).

Nothing is contacted or changed; credential values are never read
(only operator-supplied fingerprints match).  MFA/SSO here are the
tenant enforcement switches in the provided export (the GitHub-org
2FA precedent); IdP policy analysis stays in ``identity_sso``.
Findings are static observations at POSSIBLE confidence
(``tier="observed"``), never VERIFIED -- activity aggregates are
provided data, not a live probe by this lane.  Absence findings
require explicit fields: a partial export that omits sharing, audit,
DLP, retention or owner settings invents nothing.  Discovery is
corpus-seeded offline by design: it finds relationships inside
supplied snapshots/events, it does not crawl a tenant or a network,
and a tenant absent from the supplied corpus is invisible to it.
That limit is published in ``app/lane_depth.py`` alongside the D4
rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

SAAS_INTEL_VERSION = "2027-01-01.1"
MAX_TENANTS = 200
MAX_APPS_PER_TENANT = 500
MAX_EVENTS = 20000
AUDIT_RETENTION_MIN_DAYS = 180
ADMIN_SPRAWL_THRESHOLD = 5
ACCESS_REVIEW_STALE_DAYS = 365

CHECK_IDS: Tuple[str, ...] = (
    "saas.discovery.anyone_link_sharing_prod_tenant",
    "saas.discovery.external_sharing_unrestricted_critical_tenant",
    "saas.discovery.guest_access_unrestricted_prod_tenant",
    "saas.discovery.public_invite_link_prod_workspace",
    "saas.discovery.marketplace_install_unrestricted_prod_tenant",
    "saas.discovery.oauth_broad_scope_app_shared_across_tenants",
    "saas.discovery.oauth_unverified_app_granted_prod",
    "saas.discovery.domain_wide_delegation_broad_prod_tenant",
    "saas.discovery.app_credential_fingerprint_shared_across_tenants",
    "saas.discovery.app_credential_fingerprint_shared_prod_nonprod",
    "saas.discovery.consumer_domain_in_sharing_allowlist_critical",
    "saas.discovery.mfa_not_enforced_prod_tenant",
    "saas.discovery.sso_not_enforced_critical_tenant",
    "saas.discovery.audit_log_disabled_prod_tenant",
    "saas.discovery.audit_retention_short_critical_tenant",
    "saas.discovery.dlp_not_enforced_critical_tenant",
    "saas.discovery.retention_policy_absent_critical_tenant",
    "saas.discovery.admin_sprawl_prod_tenant",
    "saas.discovery.sharing_policy_drift_outlier",
    "saas.discovery.ownerless_prod_tenant",
    "saas.discovery.terminated_owner_active_tenant",
    "saas.discovery.archived_tenant_still_enabled",
    "saas.discovery.duplicate_tenant_identity",
    "saas.discovery.stale_access_review_critical_tenant",
    "saas.discovery.activity_event_unknown_tenant",
    "saas.discovery.activity_event_external_share_by_guest",
    "saas.diff.anyone_link_sharing_introduced_prod",
    "saas.diff.external_sharing_broadened",
    "saas.diff.guest_access_broadened",
    "saas.diff.marketplace_install_unrestricted_introduced",
    "saas.diff.oauth_broad_scope_grant_introduced_prod",
    "saas.diff.app_credential_fingerprint_newly_shared",
    "saas.diff.consumer_domain_added_to_allowlist",
    "saas.diff.mfa_enforcement_removed",
    "saas.diff.sso_enforcement_removed",
    "saas.diff.audit_log_disabled_since_baseline",
    "saas.diff.audit_retention_shortened_below_threshold",
    "saas.diff.dlp_enforcement_weakened",
    "saas.diff.retention_policy_removed",
    "saas.diff.admin_sprawl_crossed_threshold",
    "saas.diff.tenant_became_ownerless_or_terminated",
    "saas.diff.archived_tenant_newly_enabled",
    "saas.diff.access_review_staleness_crossed_threshold",
    "saas.diff.new_shadow_activity_event",
)

# Own intel: environment/criticality tokens, archived and
# terminated-owner states, successful activity statuses, sharing/
# guest rank vocabularies, and first-party system tenant prefixes
# whose activity events are expected even when a tenant registry
# export omits them.  Consumer domains and broad OAuth scopes come
# from the base lane.
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod"}
_ARCHIVED = {"archived", "deprecated", "retired", "decommissioned",
             "sunset", "eol", "closed", "deleted"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "granted", "shared"}
_GUEST_ACTORS = {"guest", "external", "anonymous", "outside",
                 "externaluser", "guestuser"}
KNOWN_SYSTEM_TENANT_PREFIXES = (
    "system-", "system_", "platform-", "infra-", "scanner-",
    "monitoring-", "vendor-support", "microsoft-", "google-",
)


def _known_system_tenant(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_TENANT_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="saas_posture", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id.split(".", 2)[-1],
                  "lane": "saas_posture",
                  "mode_lane": "saas_posture",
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
        check_id = f"saas.{check}"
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


def _present(entry: Dict[str, Any], *keys: str) -> bool:
    return any(k in entry and entry[k] is not None for k in keys)


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = re.sub(r"[^a-z0-9]", "", value.strip().lower())
        if low in ("true", "yes", "on", "enabled", "1", "present",
                   "active", "enforced", "required", "blocking",
                   "unrestricted", "public", "open", "anyone"):
            return True
        if low in ("false", "no", "off", "disabled", "0", "absent",
                   "none", "never", "inactive", "notenforced",
                   "notrequired", "optional", "restricted",
                   "private", "blocked"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+(?:\.\d+)?", value)
        if match:
            return float(match.group(0))
    return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9#+]", "", str(value or "").lower())


def _str_set(value: Any) -> Set[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value.strip())
    return {str(v).strip()[:200] for v in _as_list(value)
            if str(v).strip()}


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    """Flat view: section dicts under flat keys (flat wins)."""
    out: Dict[str, Any] = {}
    for section in sections:
        if isinstance(raw.get(section), dict):
            out.update(raw[section])
    for key, value in raw.items():
        if value is not None and not isinstance(value, (dict, list)):
            out[key] = value
    return out


def _flag(src: Dict[str, Any], *keys: str) -> Optional[bool]:
    return _bool(_first(src, *keys))


def _section(raw: Dict[str, Any], *names: str) -> Dict[str, Any]:
    for name in names:
        if isinstance(raw.get(name), dict):
            return raw[name]
    return {}


def _export_of(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("export", "admin_export", "settings_export",
                "tenant_export", "posture_export"):
        if isinstance(raw.get(key), dict) and raw[key]:
            return raw[key]
    return None


def _base_checks(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the tenant's admin export."""
    export = _export_of(raw)
    if not export:
        return set()
    if any(k in export for k in _CORPUS_KEYS + _EVENT_KEYS
           + _BASELINE_KEYS):
        return set()  # a bundle, not an export; never recurse
    from .saas_posture import analyze_saas_posture
    try:
        result = analyze_saas_posture(export, source="tenant-export")
    except Exception:  # base lane is bounded; never crash here
        return set()
    return {str(f.metadata.get("check_id") or "")
            for f in result.findings
            if str(f.metadata.get("check_id") or "").startswith(
                "saas_posture.")}


def _rank(value: Any, table: Dict[str, int]) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    token = _norm_token(value)
    if token in table:
        return table[token]
    for key, rank in table.items():
        if key and key in token:
            return rank
    return None


_SHARING_RANK = {
    "disabled": 0, "private": 0, "specificpeople": 0, "none": 0,
    "orgonly": 1, "organizationonly": 1, "allowlist": 1,
    "domainrestricted": 1, "restricted": 1, "approveddomains": 1,
    "partnerdomains": 1,
    "unrestricted": 2, "anydomain": 2, "anyone": 2, "public": 2,
    "alldomains": 2, "everyone": 2, "open": 2,
}
_GUEST_RANK = {
    "disabled": 0, "none": 0, "blocked": 0,
    "allowlist": 1, "approved": 1, "domainrestricted": 1,
    "restricted": 1, "approvalrequired": 1,
    "unrestricted": 2, "anydomain": 2, "anyone": 2,
    "allchannels": 2, "public": 2, "open": 2,
}
_DLP_RANK = {
    "disabled": 0, "off": 0, "absent": 0, "none": 0,
    "monitor": 1, "monitoronly": 1, "auditonly": 1, "test": 1,
    "simulate": 1, "simulation": 1,
    "enforced": 2, "enforce": 2, "block": 2, "blocking": 2,
    "warn": 2,
}


def _apps(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    from .saas_posture import _broad_scope
    entries: List[Dict[str, Any]] = []
    for key in ("oauth_grants", "apps", "connected_apps", "grants",
                "marketplace_apps", "third_party_apps",
                "oauth_apps"):
        entries.extend(_dicts(raw.get(key)))
    out: List[Dict[str, Any]] = []
    for entry in entries[:MAX_APPS_PER_TENANT]:
        app_id = str(_first(entry, "app_id", "id", "client_id",
                            "name", "app", "application") or ""
                     ).strip()[:200]
        scopes = _str_set(_first(entry, "scopes", "scope",
                                 "permissions_granted",
                                 "oauth_scopes"))
        verified = _flag(entry, "verified_publisher",
                         "publisher_verified", "verified",
                         "is_verified", "app_verified")
        if _flag(entry, "unverified_publisher", "unverified_app"):
            verified = False
        fp = _first(entry, "fingerprint", "credential_fingerprint",
                    "token_fingerprint", "hash", "sha256")
        out.append({
            "app_id": app_id, "key": app_id.lower(),
            "verified": verified, "scopes": scopes,
            "broad": any(_broad_scope(s.lower()) for s in scopes),
            "fingerprint": str(fp).strip().lower()[:128]
            if fp else "",
        })
    return out


def _fingerprints(raw: Dict[str, Any],
                  apps: List[Dict[str, Any]]) -> Set[str]:
    """Operator-supplied fingerprints only; values are never read."""
    out = {a["fingerprint"] for a in apps if a["fingerprint"]}
    for key in ("credential_fingerprints",
                "app_credential_fingerprints", "token_fingerprints",
                "secret_fingerprints"):
        out |= {fp.lower()[:128] for fp in _str_set(raw.get(key))}
    for entry in _dicts(_first(raw, "credentials", "app_credentials",
                               "tokens")):
        fp = _first(entry, "fingerprint", "hash", "sha256", "digest",
                    "value_fingerprint")
        if fp:
            out.add(str(fp).strip().lower()[:128])
    out.discard("")
    return out


def _normalise_tenant(raw: Dict[str, Any]) -> Dict[str, Any]:
    from .saas_posture import _CONSUMER_DOMAINS, _broad_scope
    src = _merged(raw, "settings", "security", "posture",
                  "authentication", "sharing_settings",
                  "guest_settings", "app_settings",
                  "marketplace_settings", "policies")
    sharing = _section(raw, "sharing", "drive_sharing",
                       "sharepoint_sharing")
    guests = _section(raw, "guests", "guest_settings_section",
                      "external_access")
    marketplace = _section(raw, "marketplace", "app_marketplace")
    audit = _section(raw, "audit", "audit_logs", "audit_settings")
    dlp = _section(raw, "dlp", "dlp_settings")
    retention = _section(raw, "retention", "retention_settings")
    base = _base_checks(raw)

    name = str(_first(raw, "tenant", "workspace", "org",
                      "organization", "name", "tenant_name",
                      "workspace_name", "id") or "tenant"
               ).strip()[:200]
    tenant_id = str(_first(raw, "tenant_id", "workspace_id",
                           "org_id", "organization_id", "url",
                           "tenant_url") or "").strip()[:300]
    env = _norm_token(_first(raw, "environment", "env"))
    criticality = _norm_token(_first(raw, "criticality", "tier"))
    status = _norm_token(_first(raw, "status", "lifecycle", "state")
                         or "active")
    archived = status in _ARCHIVED
    enabled = _flag(src, "tenant_enabled", "enabled", "active",
                    "workspace_enabled")
    owner_present = any(k in raw for k in
                        ("owner", "owners", "team", "owning_team",
                         "admin_owner"))
    owners = {o.lower() for o in _str_set(
        _first(raw, "owners", "owner", "team", "owning_team",
               "admin_owner"))}

    # Sharing / guests / marketplace (structured fields or base lane).
    anyone_link = _flag(src, "anyone_with_link_enabled",
                        "anyone_link_enabled", "allow_anyone_with_link",
                        "anyone_with_the_link")
    if anyone_link is None and sharing:
        anyone_link = _flag(sharing, "anyone_with_link_enabled",
                            "anyone_link_enabled",
                            "allow_anyone_with_link")
    link_type = _first(src, "default_link_type", "link_type",
                       "default_sharing_link", "link_sharing") \
        or _first(sharing, "default_link_type", "link_type",
                  "default_sharing_link")
    if link_type is not None:
        token = _norm_token(link_type)
        anyone_link = token in ("anyonewiththelink", "anyone",
                                "anonymous", "public", "anyonewithlink")
    if "saas_posture.sharing_anyone_with_link" in base:
        anyone_link = True

    sharing_value = _first(src, "external_sharing",
                           "external_file_sharing",
                           "sharing_external", "sharing_policy") \
        or _first(sharing, "external_sharing", "policy",
                  "external_file_sharing")
    sharing_rank = _rank(sharing_value, _SHARING_RANK)
    if "saas_posture.external_sharing_unrestricted" in base:
        sharing_rank = 2

    allowlist_present = _present(
        raw, "allowed_domains", "sharing_allowlist",
        "domain_allowlist", "allowed_external_domains",
        "external_sharing_domains") or _present(
        sharing, "allowed_domains", "domain_allowlist") or _present(
        src, "allowed_domains", "sharing_allowlist",
        "domain_allowlist")
    allowed_domains = {d.lower() for d in _str_set(
        _first(raw, "allowed_domains", "sharing_allowlist",
               "domain_allowlist", "allowed_external_domains",
               "external_sharing_domains")
        or _first(sharing, "allowed_domains", "domain_allowlist")
        or _first(src, "allowed_domains", "sharing_allowlist",
                  "domain_allowlist"))}
    consumer_domains = allowed_domains & _CONSUMER_DOMAINS
    if "saas_posture.sharing_consumer_domain_allowed" in base \
            and not consumer_domains:
        consumer_domains = {"(export allowlist)"}

    guest_value = _first(src, "guest_access", "external_guest_access",
                         "guest_policy") \
        or _first(guests, "guest_access", "policy", "access")
    guest_rank = _rank(guest_value, _GUEST_RANK)
    if _flag(src, "guests_can_access_all_channels",
             "guest_access_all"):
        guest_rank = 2
    if "saas_posture.guest_access_unrestricted" in base:
        guest_rank = 2

    public_invite = _flag(src, "anyone_can_join",
                          "anyone_can_join_via_link",
                          "public_join_enabled")
    invite_value = _first(src, "invite_link", "workspace_invite_link",
                          "public_invite_link", "invite_policy")
    if invite_value is not None:
        public_invite = _norm_token(invite_value) in (
            "public", "anyone", "open", "anyonewithlink", "enabled",
            "true", "publiclink")
    if "saas_posture.public_invite_link" in base:
        public_invite = True

    marketplace_unrestricted = _flag(
        src, "users_can_install_apps", "users_can_install",
        "allow_user_app_install", "can_install_apps")
    if marketplace_unrestricted is None and marketplace:
        marketplace_unrestricted = _flag(
            marketplace, "users_can_install_apps", "users_can_install")
    app_policy = _first(src, "third_party_app_access",
                        "app_install_policy", "marketplace_access",
                        "third_party_apps") \
        or _first(marketplace, "policy", "access")
    if app_policy is not None:
        marketplace_unrestricted = _norm_token(app_policy) in (
            "unrestricted", "anyone", "allusers", "allowall", "open")
    if _flag(src, "app_approval_required") is False:
        marketplace_unrestricted = True
    if "saas_posture.marketplace_app_install_unrestricted" in base:
        marketplace_unrestricted = True

    apps = _apps(raw)
    dwd_broad = "saas_posture.domain_wide_delegation_broad" in base
    for entry in _dicts(raw.get("domain_wide_delegation")):
        scopes = _str_set(_first(entry, "scopes", "scope"))
        if any(_broad_scope(s.lower()) or re.search(
                r"auth/(?:drive|gmail|admin|calendar|contacts)"
                r"(?![\w.-]*readonly)", s.lower()) for s in scopes):
            dwd_broad = True
    if _flag(src, "domain_wide_delegation_broad"):
        dwd_broad = True

    mfa_enforced = _flag(src, "mfa_enforced", "mfa_required",
                         "two_factor_enforced", "2fa_enforced",
                         "two_factor_required", "mfa_enforcement")
    if mfa_enforced is None and \
            "saas_posture.github_2fa_not_enforced" in base:
        mfa_enforced = False
    sso_enforced = _flag(src, "sso_enforced", "sso_required",
                         "saml_enforced", "oidc_enforced",
                         "sso_enforcement")

    audit_enabled = _flag(src, "audit_log_enabled",
                          "unified_audit_log_enabled",
                          "audit_logging_enabled", "audit_enabled")
    if audit_enabled is None and audit:
        audit_enabled = _flag(audit, "enabled", "audit_log_enabled",
                              "unified_audit_log_enabled")
    if "saas_posture.audit_log_disabled" in base:
        audit_enabled = False
    audit_retention = _num(_first(
        src, "audit_retention_days", "audit_log_retention_days")
        or _first(audit, "retention_days", "audit_retention_days"))

    dlp_rank: Optional[int] = None
    dlp_value = _first(src, "dlp_mode", "dlp_enforcement") \
        or _first(dlp, "mode", "enforcement", "dlp_mode")
    if dlp_value is not None:
        dlp_rank = _rank(dlp_value, _DLP_RANK)
    dlp_enabled = _flag(src, "dlp_enabled")
    if dlp_enabled is None and dlp:
        dlp_enabled = _flag(dlp, "enabled", "dlp_enabled")
    if dlp_enabled is False:
        dlp_rank = 0
    elif dlp_enabled is True and dlp_rank is None:
        dlp_rank = 2
    dlp_policies = raw.get("dlp_policies", dlp.get("policies"))
    if isinstance(dlp_policies, list):
        dlp_rank = 0 if not dlp_policies else (
            dlp_rank if dlp_rank is not None else 2)
    if "saas_posture.dlp_not_enforced" in base:
        dlp_rank = min(dlp_rank, 1) if dlp_rank is not None else 1
    if "saas_posture.dlp_absent" in base and dlp_rank is None:
        dlp_rank = 0

    retention_present: Optional[bool] = None
    retention_policies = raw.get(
        "retention_policies", retention.get("policies"))
    if isinstance(retention_policies, list):
        retention_present = bool(retention_policies)
    retention_enabled = _flag(src, "retention_enabled",
                              "retention_policies_enabled")
    if retention_enabled is not None:
        retention_present = retention_enabled
    if "saas_posture.retention_policy_absent" in base \
            and retention_present is None:
        retention_present = False

    admin_count = _num(_first(src, "admin_count", "global_admin_count",
                              "super_admin_count", "org_admin_count",
                              "workspace_admin_count"))
    if admin_count is None and isinstance(raw.get("admins"), list):
        admin_count = float(len(raw["admins"]))
    if "saas_posture.admin_role_sprawl" in base \
            and admin_count is None:
        admin_count = float(ADMIN_SPRAWL_THRESHOLD + 1)

    prod = env in _PROD or criticality in _PROD
    return {
        "name": name, "key": name.lower(), "tenant_id": tenant_id,
        "platform": _norm_token(_first(raw, "platform", "provider")),
        "env": env, "criticality": criticality, "status": status,
        "archived": archived, "enabled": enabled,
        "active": not archived and enabled is not False,
        "prod": prod and env not in _NONPROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or prod,
        "owner_present": owner_present, "owners": owners,
        "owner_status": _norm_token(_first(
            raw, "owner_status", "team_status")),
        "policy_group": str(_first(
            raw, "policy_group", "sharing_policy_group", "group")
            or "").strip()[:200],
        "base_checks": base, "apps": apps,
        "fingerprints": _fingerprints(raw, apps),
        "anyone_link": anyone_link, "sharing_rank": sharing_rank,
        "allowlist_present": allowlist_present,
        "allowed_domains": allowed_domains,
        "consumer_domains": consumer_domains,
        "guest_rank": guest_rank, "public_invite": public_invite,
        "marketplace_unrestricted": marketplace_unrestricted,
        "dwd_broad": dwd_broad,
        "unverified_app": any(a["verified"] is False for a in apps)
        or "saas_posture.oauth_app_unverified" in base,
        "mfa_enforced": mfa_enforced, "sso_enforced": sso_enforced,
        "audit_enabled": audit_enabled,
        "audit_retention_days": audit_retention,
        "dlp_rank": dlp_rank, "retention_present": retention_present,
        "admin_count": admin_count,
        "access_review_days": _num(_first(
            src, "last_access_review_days_ago",
            "access_review_age_days", "days_since_access_review",
            "last_review_days_ago")),
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    status = _norm_token(_first(entry, "status", "result",
                                "outcome", "state") or "")
    action = _norm_token(_first(entry, "action", "event",
                                "event_type", "type", "activity"))
    return {
        "tenant": str(_first(entry, "tenant", "workspace", "org",
                             "organization", "tenant_name", "name")
                      or "").strip()[:200],
        "action": action, "status": status,
        "success": status in _SUCCESS,
        "actor_type": _norm_token(_first(
            entry, "actor_type", "actor_kind", "user_type")),
        "actor": str(_first(entry, "actor", "user", "principal")
                     or "").strip()[:200],
        "external": _flag(entry, "external", "shared_externally",
                          "external_share", "to_external"),
        "target_domain": str(_first(
            entry, "target_domain", "recipient_domain", "domain")
            or "").strip().lower()[:200],
        "app": str(_first(entry, "app", "app_id", "application")
                   or "").strip()[:200],
    }


_EVENT_KEYS = ("activity_events", "saas_activity_events",
               "sharing_events", "consent_events",
               "activity_aggregates", "saas_events")
_CORPUS_KEYS = ("tenant_corpus", "saas_tenants", "tenant_snapshots",
                "workspace_corpus", "saas_corpus", "org_corpus")
_SNAPSHOT_CORPUS_KEYS = _CORPUS_KEYS + ("tenants", "workspaces",
                                       "orgs", "organizations")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    tenants_raw: List[Dict[str, Any]] = []
    events_raw: List[Any] = []
    events_present = False
    if isinstance(data, (list, tuple)):
        items = _dicts(list(data))
        if items and all(any(k in i for k in _SNAPSHOT_CORPUS_KEYS)
                         for i in items):
            for item in items:
                tenants_raw.extend(_dicts(_first(
                    item, *_SNAPSHOT_CORPUS_KEYS)))
                for key in _EVENT_KEYS:
                    if key in item:
                        events_present = True
                        events_raw.extend(_as_list(item.get(key)))
        else:
            tenants_raw = items
    elif isinstance(data, dict):
        corpus = _first(data, *_SNAPSHOT_CORPUS_KEYS)
        if isinstance(corpus, list):
            tenants_raw = _dicts(corpus)
        elif any(k in data for k in ("tenant", "workspace", "org",
                                     "name", "export",
                                     "admin_export")):
            tenants_raw = [data]
        for key in _EVENT_KEYS:
            if key in data:
                events_present = True
                events_raw = _as_list(data.get(key))
                break
    return {
        "tenants": [_normalise_tenant(t)
                    for t in tenants_raw[:MAX_TENANTS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]
                   if isinstance(e, dict)],
        "events_present": events_present,
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    tenants = snap["tenants"]
    return {
        "tenants": len(tenants),
        "active_tenants": sum(1 for t in tenants if t["active"]),
        "prod_tenants": sum(1 for t in tenants
                            if t["prod"] and t["active"]),
        "critical_tenants": sum(1 for t in tenants
                                if t["critical"] and t["active"]),
        "apps": sum(len(t["apps"]) for t in tenants),
        "credential_fingerprints": len({
            fp for t in tenants for fp in t["fingerprints"]}),
        "activity_events": len(snap["events"]),
        "intel_version": SAAS_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _kind(tenant: Dict[str, Any]) -> str:
    if tenant["prod"] and not tenant["nonprod"]:
        return "prod"
    if tenant["nonprod"]:
        return "nonprod"
    return "unknown"


def _fingerprint_holders(snap: Dict[str, Any]
                         ) -> Dict[str, Set[Tuple[str, str]]]:
    holders: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    for tenant in snap["tenants"]:
        if not tenant["active"]:
            continue
        for fp in tenant["fingerprints"]:
            holders[fp].add((tenant["name"], _kind(tenant)))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _fingerprint_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _broad_app_holders(snap: Dict[str, Any]
                       ) -> Dict[str, Set[str]]:
    holders: Dict[str, Set[str]] = defaultdict(set)
    for tenant in snap["tenants"]:
        if not tenant["active"]:
            continue
        for app in tenant["apps"]:
            if app["broad"] and app["key"]:
                holders[app["key"]].add(tenant["name"])
    return holders


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = {t["key"] for t in snap["tenants"]}
    known |= {t["tenant_id"].lower() for t in snap["tenants"]
              if t["tenant_id"]}
    return [e for e in snap["events"]
            if e["success"] and e["tenant"]
            and e["tenant"].lower() not in known
            and not _known_system_tenant(e["tenant"])]


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_saas_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over tenant snapshots + activity.

    ``corpus`` is a list of tenant snapshots (or a snapshot dict with
    ``tenant_corpus``/``tenants``); ``events`` is sharing/consent
    activity aggregates.  Returns (findings, inventory).  Nothing is
    contacted or changed.
    """
    from .saas_posture import _CONSUMER_DOMAINS
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    tenants = snap["tenants"]

    # Broad-scope OAuth apps granted in more than one tenant.
    for app_key, names in sorted(_broad_app_holders(snap).items()):
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.oauth_broad_scope_app_shared_across_tenants",
              f"Broad-scope OAuth app {app_key} granted across "
              f"{len(names)} tenants",
              "The same broad-scope app holds grants in more than "
              "one tenant, so one compromised or malicious app "
              "inherits reach into every one of them.",
              subject=f"app:{app_key}",
              evidence=f"{app_key} in "
                       + "; ".join(sorted(names))[:250],
              remediation="Revoke or narrow the grant per tenant; "
                          "admin-approve apps and scopes centrally.",
              cwe="CWE-862", attack="T1078")

    # Credential fingerprints shared across tenants / prod-nonprod.
    for fp, holders in sorted(_fingerprint_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.app_credential_fingerprint_shared_across_"
              "tenants",
              "App credential fingerprint shared across tenants",
              "The same app credential fingerprint appears in more "
              "than one tenant, so one leaked token/secret reaches "
              "every tenant holding it. Fingerprint match only; "
              "values are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One scoped credential per tenant; rotate "
                          "the shared value everywhere.",
              cwe="CWE-798", attack="T1552")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.app_credential_fingerprint_shared_"
                  "prod_nonprod",
                  "Prod app credential fingerprint also in "
                  "non-prod tenant",
                  "A production app credential is also present in "
                  "a non-production tenant, where weaker controls "
                  "expose prod data access.",
                  subject=f"fingerprint:{fp[:32]}",
                  evidence="; ".join(sorted(names))[:250],
                  remediation="Separate prod/non-prod credentials; "
                              "rotate the shared value.",
                  cwe="CWE-798", attack="T1552")

    # Sharing-policy drift outliers within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for tenant in tenants:
        if tenant["active"] and tenant["policy_group"] \
                and tenant["sharing_rank"] is not None:
            groups[tenant["policy_group"]].append(tenant)
    for group, members in sorted(groups.items()):
        bad = [t for t in members if t["sharing_rank"] == 2]
        good = [t for t in members if t["sharing_rank"] < 2]
        if len(members) >= 4 and len(bad) == 1 and len(good) >= 3:
            tenant = bad[0]
            c.add(Severity.MEDIUM,
                  "discovery.sharing_policy_drift_outlier",
                  f"Unrestricted external sharing drift outlier "
                  f"in {tenant['name']}",
                  "One tenant in the sharing policy group allows "
                  "unrestricted external sharing while its peers "
                  "restrict it, suggesting local drift from the "
                  "group baseline.",
                  subject=f"tenant:{tenant['key']}",
                  evidence=f"group={group} tenant={tenant['name']} "
                           f"peers_restricted={len(good)}",
                  remediation="Re-apply the group sharing baseline "
                              "or record an approved exception.",
                  cwe="CWE-200", attack="T1567")

    # Duplicate tenant identities.
    by_id: Dict[str, Set[str]] = defaultdict(set)
    for tenant in tenants:
        if tenant["tenant_id"]:
            by_id[tenant["tenant_id"].lower()].add(tenant["name"])
    for tenant_id, names in sorted(by_id.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM, "discovery.duplicate_tenant_identity",
              "Duplicate tenant identity in corpus",
              "Two corpus records carry the same tenant id under "
              "different names, so posture for that tenant may be "
              "split or double-counted.",
              subject=f"tenant-id:{tenant_id}",
              evidence="; ".join(sorted(names))[:250],
              remediation="Reconcile duplicate registry records.",
              cwe="CWE-1059")

    for tenant in tenants:
        name, subject = tenant["name"], f"tenant:{tenant['key']}"
        if tenant["archived"] and tenant["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.archived_tenant_still_enabled",
                  f"Archived tenant {name} still enabled",
                  "The tenant/workspace is marked archived or "
                  "deprecated but remains enabled, keeping its "
                  "sharing, guests and app grants reachable.",
                  subject=subject, evidence=f"tenant={name} "
                  f"status={tenant['status']} enabled=true",
                  remediation="Disable the tenant, revoke grants, "
                              "or un-archive with an owner.",
                  cwe="CWE-862")
        if not tenant["active"]:
            continue
        if tenant["prod"] and tenant["anyone_link"] is True:
            c.add(Severity.HIGH,
                  "discovery.anyone_link_sharing_prod_tenant",
                  f"Anyone-with-the-link sharing in prod tenant "
                  f"{name}",
                  "Link sharing in a production tenant lets anyone "
                  "holding a URL read content with no sign-in; "
                  "links leak via forwarding, logs and referrers.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Default links to organization or "
                              "specific people; scope anyone-links "
                              "to approved sites with expiry.",
                  cwe="CWE-200", attack="T1567")
        if tenant["critical"] and tenant["sharing_rank"] == 2:
            c.add(Severity.HIGH,
                  "discovery.external_sharing_unrestricted_"
                  "critical_tenant",
                  f"External sharing unrestricted in critical "
                  f"tenant {name}",
                  "Content in a critical tenant can be shared to "
                  "any external domain, so one mistake or "
                  "compromised account can exfiltrate to an "
                  "attacker-controlled tenant.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Restrict external sharing to an "
                              "allowlist of partner domains.",
                  cwe="CWE-200", attack="T1567")
        if tenant["prod"] and tenant["guest_rank"] == 2:
            c.add(Severity.HIGH,
                  "discovery.guest_access_unrestricted_prod_tenant",
                  f"Guest access unrestricted in prod tenant {name}",
                  "Guests can reach production content without "
                  "domain or approval restrictions.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Restrict guests to allowlisted "
                              "domains and approved sites/channels "
                              "with periodic review.",
                  cwe="CWE-862", attack="T1078")
        if tenant["prod"] and tenant["public_invite"] is True:
            c.add(Severity.HIGH,
                  "discovery.public_invite_link_prod_workspace",
                  f"Public invite link on prod workspace {name}",
                  "Anyone with the invite link can join the "
                  "production workspace; links leak and former "
                  "members retain them.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Disable public invite links; invite "
                              "named users or verified domains "
                              "with admin approval.",
                  cwe="CWE-862", attack="T1078")
        if tenant["prod"] \
                and tenant["marketplace_unrestricted"] is True:
            c.add(Severity.HIGH,
                  "discovery.marketplace_install_unrestricted_"
                  "prod_tenant",
                  f"Marketplace installs unrestricted in prod "
                  f"tenant {name}",
                  "Users can grant third-party apps access to "
                  "production tenant data without admin review "
                  "(consent phishing / shadow SaaS).",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Require admin approval for "
                              "marketplace apps; allowlist "
                              "reviewed apps and scopes.",
                  cwe="CWE-862", attack="T1078")
        if tenant["prod"] and tenant["unverified_app"]:
            c.add(Severity.MEDIUM,
                  "discovery.oauth_unverified_app_granted_prod",
                  f"Unverified-publisher app granted in prod "
                  f"tenant {name}",
                  "An app from an unverified publisher holds a "
                  "grant in a production tenant, with no "
                  "assurance who controls it.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Review and revoke unverified "
                              "grants unless explicitly approved.",
                  cwe="CWE-862", attack="T1078")
        if tenant["prod"] and tenant["dwd_broad"]:
            c.add(Severity.CRITICAL,
                  "discovery.domain_wide_delegation_broad_prod_"
                  "tenant",
                  f"Broad domain-wide delegation in prod tenant "
                  f"{name}",
                  "A client with domain-wide delegation and broad "
                  "Drive/Gmail/Admin scopes can impersonate any "
                  "user; compromise is tenant-wide.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Remove broad delegation; scope "
                              "clients to the narrowest API scopes.",
                  cwe="CWE-269", attack="T1078")
        if tenant["critical"] and tenant["consumer_domains"]:
            c.add(Severity.MEDIUM,
                  "discovery.consumer_domain_in_sharing_allowlist_"
                  "critical",
                  f"Consumer domain in sharing allowlist of "
                  f"critical tenant {name}",
                  "A consumer email domain in the allowlist "
                  "effectively allows sharing to anyone, since "
                  "anyone can register an address there.",
                  subject=subject,
                  evidence=f"tenant={name} domains="
                           + ",".join(sorted(
                               tenant["consumer_domains"]))[:200],
                  remediation="Remove consumer domains; allow "
                              "specific partner domains only.",
                  cwe="CWE-200", attack="T1567")
        if tenant["prod"] and tenant["mfa_enforced"] is False:
            c.add(Severity.HIGH,
                  "discovery.mfa_not_enforced_prod_tenant",
                  f"MFA not enforced in prod tenant {name}",
                  "The tenant export shows MFA/2FA enforcement "
                  "off for a production tenant, so a phished or "
                  "reused password is enough to sign in. IdP "
                  "policy detail belongs to identity_sso.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Enforce MFA for all members; "
                              "prefer passkeys/security keys.",
                  cwe="CWE-308", attack="T1078")
        if tenant["critical"] and tenant["sso_enforced"] is False:
            c.add(Severity.HIGH,
                  "discovery.sso_not_enforced_critical_tenant",
                  f"SSO not enforced in critical tenant {name}",
                  "Local passwords remain usable in a critical "
                  "tenant because SSO enforcement is off, "
                  "bypassing central authentication policy. IdP "
                  "policy detail belongs to identity_sso.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Enforce SSO and disable local "
                              "password sign-in where supported.",
                  cwe="CWE-287", attack="T1078")
        if tenant["prod"] and tenant["audit_enabled"] is False:
            c.add(Severity.HIGH,
                  "discovery.audit_log_disabled_prod_tenant",
                  f"Audit logging disabled in prod tenant {name}",
                  "Admin actions, sharing changes and data access "
                  "in a production tenant leave no tenant-side "
                  "record.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Enable unified audit logging and "
                              "export logs beyond tenant-admin "
                              "reach (SIEM).",
                  cwe="CWE-778", attack="T1562.001")
        if tenant["critical"] \
                and tenant["audit_retention_days"] is not None \
                and 0 <= tenant["audit_retention_days"] \
                < AUDIT_RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.audit_retention_short_critical_tenant",
                  f"Audit retention short in critical tenant {name}",
                  "Audit logs are retained for less than "
                  f"{AUDIT_RETENTION_MIN_DAYS} days, so incidents "
                  "discovered late cannot be investigated.",
                  subject=subject,
                  evidence=f"tenant={name} retention_days="
                           f"{int(tenant['audit_retention_days'])}",
                  remediation="Retain audit logs at least 365 "
                              "days (export to SIEM if capped).",
                  cwe="CWE-778")
        if tenant["critical"] and tenant["dlp_rank"] is not None \
                and tenant["dlp_rank"] < 2:
            c.add(Severity.MEDIUM,
                  "discovery.dlp_not_enforced_critical_tenant",
                  f"DLP not enforced in critical tenant {name}",
                  "DLP is explicitly disabled, absent or in "
                  "monitor/test mode in a critical tenant, so "
                  "sensitive-data sharing is not prevented.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Deploy DLP with enforcement "
                              "(block/warn) on external sharing.",
                  cwe="CWE-359")
        if tenant["critical"] \
                and tenant["retention_present"] is False:
            c.add(Severity.MEDIUM,
                  "discovery.retention_policy_absent_critical_"
                  "tenant",
                  f"No retention policy in critical tenant {name}",
                  "The export explicitly shows no retention "
                  "policies in a critical tenant; data may be "
                  "deleted too early or kept forever.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Define retention per data class/"
                              "workload with legal requirements.",
                  cwe="CWE-359", attack="T1490")
        if tenant["prod"] and tenant["admin_count"] is not None \
                and tenant["admin_count"] > ADMIN_SPRAWL_THRESHOLD:
            c.add(Severity.HIGH,
                  "discovery.admin_sprawl_prod_tenant",
                  f"Admin sprawl in prod tenant {name}",
                  "Many standing global/super-admin accounts in "
                  "a production tenant multiply the blast radius "
                  "of any single compromise.",
                  subject=subject,
                  evidence=f"tenant={name} admin_count="
                           f"{int(tenant['admin_count'])}",
                  remediation="Reduce standing admins to a small "
                              "break-glass set; use scoped roles "
                              "and just-in-time elevation.",
                  cwe="CWE-269")
        if tenant["prod"] and tenant["owner_present"] \
                and not tenant["owners"]:
            c.add(Severity.MEDIUM, "discovery.ownerless_prod_tenant",
                  f"Prod tenant {name} has no owner",
                  "A production tenant with an explicitly empty "
                  "owner has nobody accountable for sharing, "
                  "guests and app grants.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Assign an owning team or disable "
                              "the tenant.",
                  cwe="CWE-862")
        if tenant["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_tenant",
                  f"Active tenant {name} owned by terminated holder",
                  "The accountable owner has left, so sharing and "
                  "grant reviews for this tenant are unlikely to "
                  "happen and ownership may be recoverable by "
                  "the former holder.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Reassign ownership; re-review "
                              "guests and app grants.",
                  cwe="CWE-613")
        if tenant["critical"] \
                and tenant["access_review_days"] is not None \
                and tenant["access_review_days"] \
                > ACCESS_REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_access_review_critical_tenant",
                  f"Stale access review in critical tenant {name}",
                  "Guest/app/admin access in a critical tenant "
                  f"has not been reviewed for over "
                  f"{ACCESS_REVIEW_STALE_DAYS} days, so stale "
                  "grants accumulate unnoticed.",
                  subject=subject,
                  evidence=f"tenant={name} review_age_days="
                           f"{int(tenant['access_review_days'])}",
                  remediation="Run an access review of guests, "
                              "apps and admins; schedule it.",
                  cwe="CWE-778")

    # Activity aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH, "discovery.activity_event_unknown_tenant",
              f"Activity event for unknown tenant {event['tenant']}",
              "Sharing/consent activity aggregates show successful "
              "activity in a tenant absent from the corpus "
              "(shadow tenant/workspace). Provided aggregate data, "
              "not a live probe.",
              subject=f"event:{event['tenant'].lower()}:"
                      f"{event['action']}",
              evidence=f"tenant={event['tenant']} "
                       f"action={event['action'] or '-'} "
                       f"actor={event['actor'] or '-'}",
              remediation="Register the tenant in the corpus or "
                          "disable it; audit its sharing/grants.",
              cwe="CWE-862")
    for event in snap["events"]:
        if not event["success"]:
            continue
        if event["actor_type"] not in _GUEST_ACTORS:
            continue
        if not any(token in event["action"]
                   for token in ("share", "sharing")):
            continue
        external = event["external"] is True \
            or event["target_domain"] in _CONSUMER_DOMAINS \
            or "external" in event["action"]
        if not external:
            continue
        c.add(Severity.HIGH,
              "discovery.activity_event_external_share_by_guest",
              f"External share by guest in {event['tenant'] or '-'}",
              "Activity aggregates show a guest/external actor "
              "successfully sharing content externally, a path "
              "for data to leave without a member's involvement. "
              "Provided aggregate data, not a live probe.",
              subject=f"event:{event['tenant'].lower()}:"
                      f"{event['actor'].lower() or 'guest'}",
              evidence=f"tenant={event['tenant'] or '-'} "
                       f"action={event['action']} "
                       f"target_domain={event['target_domain'] or '-'}",
              remediation="Restrict guest resharing; review the "
                          "shared content and guest access.",
              cwe="CWE-200", attack="T1567")

    summary = _inventory(snap)
    summary["findings"] = len(c.findings)
    return c.findings, summary


# ---------------------------------------------------------------------------
# Differential
# ---------------------------------------------------------------------------

def analyze_saas_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential: what posture regressed since baseline.

    Tenants are matched by name (then tenant id).  Improvements,
    identical snapshots, tenant removals and benign growth produce
    no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()

    base_by_key = {t["key"]: t for t in base["tenants"]}
    base_by_id = {t["tenant_id"].lower(): t for t in base["tenants"]
                  if t["tenant_id"]}

    # Credentials newly shared across tenants.
    base_shared = _shared_fingerprints(base)
    for fp in sorted(_shared_fingerprints(cur) - base_shared):
        holders = _fingerprint_holders(cur)[fp]
        names = {name for name, _ in holders}
        c.add(Severity.HIGH,
              "diff.app_credential_fingerprint_newly_shared",
              "App credential fingerprint newly shared across "
              "tenants",
              "An app credential fingerprint that was confined to "
              "one tenant (or absent) at baseline is now shared "
              "across tenants. Fingerprint match only; values "
              "are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One scoped credential per tenant; "
                          "rotate the shared value.",
              cwe="CWE-798", attack="T1552")

    for tenant in cur["tenants"]:
        before = base_by_key.get(tenant["key"]) or (
            base_by_id.get(tenant["tenant_id"].lower())
            if tenant["tenant_id"] else None)
        if before is None:
            continue  # benign growth; discovery scores new tenants
        name, subject = tenant["name"], f"tenant:{tenant['key']}"

        if tenant["prod"] and tenant["anyone_link"] is True \
                and before["anyone_link"] is False:
            c.add(Severity.HIGH,
                  "diff.anyone_link_sharing_introduced_prod",
                  f"Anyone-link sharing introduced in prod tenant "
                  f"{name}",
                  "Anyone-with-the-link sharing was off at "
                  "baseline and is on now in a production tenant.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Restore organization/specific-people "
                              "link defaults.",
                  cwe="CWE-200", attack="T1567")
        if tenant["sharing_rank"] is not None \
                and before["sharing_rank"] is not None \
                and tenant["sharing_rank"] > before["sharing_rank"]:
            c.add(Severity.HIGH, "diff.external_sharing_broadened",
                  f"External sharing broadened in {name}",
                  "External sharing moved to a broader setting "
                  "since baseline (toward unrestricted).",
                  subject=subject,
                  evidence=f"tenant={name} rank "
                           f"{before['sharing_rank']}->"
                           f"{tenant['sharing_rank']}",
                  remediation="Restore the baseline sharing "
                              "restriction/allowlist.",
                  cwe="CWE-200", attack="T1567")
        if tenant["guest_rank"] is not None \
                and before["guest_rank"] is not None \
                and tenant["guest_rank"] > before["guest_rank"]:
            c.add(Severity.HIGH, "diff.guest_access_broadened",
                  f"Guest access broadened in {name}",
                  "Guest access moved to a broader setting since "
                  "baseline (toward unrestricted).",
                  subject=subject,
                  evidence=f"tenant={name} rank "
                           f"{before['guest_rank']}->"
                           f"{tenant['guest_rank']}",
                  remediation="Restore guest domain/approval "
                              "restrictions.",
                  cwe="CWE-862", attack="T1078")
        if tenant["marketplace_unrestricted"] is True \
                and before["marketplace_unrestricted"] is False:
            c.add(Severity.HIGH,
                  "diff.marketplace_install_unrestricted_introduced",
                  f"Marketplace installs became unrestricted in "
                  f"{name}",
                  "Users could not install third-party apps "
                  "without approval at baseline and can now.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Restore admin approval for "
                              "marketplace apps.",
                  cwe="CWE-862", attack="T1078")
        if tenant["prod"]:
            before_broad = {a["key"] for a in before["apps"]
                            if a["broad"] and a["key"]}
            for app in tenant["apps"]:
                if app["broad"] and app["key"] \
                        and app["key"] not in before_broad:
                    c.add(Severity.HIGH,
                          "diff.oauth_broad_scope_grant_introduced_"
                          "prod",
                          f"Broad-scope OAuth grant introduced in "
                          f"prod tenant {name}",
                          f"App {app['app_id']} gained a "
                          "broad-scope grant in a production "
                          "tenant since baseline.",
                          subject=f"tenant:{tenant['key']}:"
                                  f"app:{app['key']}",
                          evidence=f"tenant={name} "
                                   f"app={app['app_id']}",
                          remediation="Revoke or narrow the grant "
                                      "to least-privilege scopes.",
                          cwe="CWE-862", attack="T1078")
        if tenant["allowlist_present"] \
                and before["allowlist_present"]:
            added = tenant["consumer_domains"] \
                - before["consumer_domains"]
            if added:
                c.add(Severity.MEDIUM,
                      "diff.consumer_domain_added_to_allowlist",
                      f"Consumer domain added to sharing allowlist "
                      f"of {name}",
                      "A consumer email domain joined the sharing "
                      "allowlist since baseline, effectively "
                      "allowing sharing to anyone.",
                      subject=subject,
                      evidence=f"tenant={name} domains="
                               + ",".join(sorted(added))[:200],
                      remediation="Remove consumer domains from "
                                  "the allowlist.",
                      cwe="CWE-200", attack="T1567")
        if before["mfa_enforced"] is True \
                and tenant["mfa_enforced"] is False:
            c.add(Severity.HIGH, "diff.mfa_enforcement_removed",
                  f"MFA enforcement removed in {name}",
                  "MFA/2FA enforcement was on at baseline and is "
                  "off now.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Re-enforce MFA for all members.",
                  cwe="CWE-308", attack="T1078")
        if before["sso_enforced"] is True \
                and tenant["sso_enforced"] is False:
            c.add(Severity.HIGH, "diff.sso_enforcement_removed",
                  f"SSO enforcement removed in {name}",
                  "SSO enforcement was on at baseline and is off "
                  "now, re-enabling local password sign-in.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Re-enforce SSO; disable local "
                              "password sign-in.",
                  cwe="CWE-287", attack="T1078")
        if before["audit_enabled"] is True \
                and tenant["audit_enabled"] is False:
            c.add(Severity.HIGH,
                  "diff.audit_log_disabled_since_baseline",
                  f"Audit logging disabled in {name} since baseline",
                  "Audit logging was on at baseline and is off "
                  "now, so admin/sharing activity leaves no "
                  "tenant-side record.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Re-enable unified audit logging; "
                              "investigate the gap window.",
                  cwe="CWE-778", attack="T1562.001")
        if before["audit_retention_days"] is not None \
                and tenant["audit_retention_days"] is not None \
                and before["audit_retention_days"] \
                >= AUDIT_RETENTION_MIN_DAYS \
                and tenant["audit_retention_days"] \
                < AUDIT_RETENTION_MIN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.audit_retention_shortened_below_threshold",
                  f"Audit retention shortened below threshold in "
                  f"{name}",
                  f"Audit retention dropped from "
                  f"{int(before['audit_retention_days'])} to "
                  f"{int(tenant['audit_retention_days'])} days, "
                  f"below the {AUDIT_RETENTION_MIN_DAYS}-day "
                  "floor.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Restore at least 365-day audit "
                              "retention (SIEM export if capped).",
                  cwe="CWE-778")
        if tenant["dlp_rank"] is not None \
                and before["dlp_rank"] is not None \
                and tenant["dlp_rank"] < before["dlp_rank"]:
            c.add(Severity.MEDIUM, "diff.dlp_enforcement_weakened",
                  f"DLP enforcement weakened in {name}",
                  "DLP moved from enforcement toward monitor/"
                  "disabled since baseline.",
                  subject=subject,
                  evidence=f"tenant={name} rank "
                           f"{before['dlp_rank']}->"
                           f"{tenant['dlp_rank']}",
                  remediation="Restore DLP enforcement "
                              "(block/warn).",
                  cwe="CWE-359")
        if before["retention_present"] is True \
                and tenant["retention_present"] is False:
            c.add(Severity.MEDIUM, "diff.retention_policy_removed",
                  f"Retention policy removed in {name}",
                  "Retention policies existed at baseline and are "
                  "explicitly absent now.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Restore retention policies per "
                              "data class/workload.",
                  cwe="CWE-359", attack="T1490")
        if before["admin_count"] is not None \
                and tenant["admin_count"] is not None \
                and before["admin_count"] <= ADMIN_SPRAWL_THRESHOLD \
                and tenant["admin_count"] > ADMIN_SPRAWL_THRESHOLD:
            c.add(Severity.HIGH,
                  "diff.admin_sprawl_crossed_threshold",
                  f"Admin sprawl crossed threshold in {name}",
                  f"Standing admin count rose from "
                  f"{int(before['admin_count'])} to "
                  f"{int(tenant['admin_count'])}, past the "
                  f"{ADMIN_SPRAWL_THRESHOLD}-admin threshold.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Reduce standing admins; use "
                              "scoped roles and JIT elevation.",
                  cwe="CWE-269")
        owner_lost = before["owners"] and tenant["owner_present"] \
            and not tenant["owners"]
        owner_terminated = before["owner_status"] not in _TERMINATED \
            and tenant["owner_status"] in _TERMINATED \
            and tenant["active"]
        if owner_lost or owner_terminated:
            c.add(Severity.MEDIUM,
                  "diff.tenant_became_ownerless_or_terminated",
                  f"Tenant {name} became ownerless/terminated-owned",
                  "The tenant had an active owner at baseline and "
                  "is now explicitly ownerless or owned by a "
                  "terminated holder.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Assign an active owning team; "
                              "re-review guests and grants.",
                  cwe="CWE-862")
        if tenant["archived"] and tenant["enabled"] is True \
                and before["enabled"] is False:
            c.add(Severity.HIGH,
                  "diff.archived_tenant_newly_enabled",
                  f"Archived tenant {name} newly enabled",
                  "An archived tenant that was disabled at "
                  "baseline is enabled now, reviving its sharing, "
                  "guests and app grants.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Disable it or un-archive with an "
                              "owner and grant review.",
                  cwe="CWE-862")
        if tenant["critical"] \
                and before["access_review_days"] is not None \
                and tenant["access_review_days"] is not None \
                and before["access_review_days"] \
                <= ACCESS_REVIEW_STALE_DAYS \
                and tenant["access_review_days"] \
                > ACCESS_REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.access_review_staleness_crossed_threshold",
                  f"Access-review staleness crossed threshold in "
                  f"{name}",
                  "Guest/app/admin access review age crossed "
                  f"{ACCESS_REVIEW_STALE_DAYS} days since "
                  "baseline in a critical tenant.",
                  subject=subject, evidence=f"tenant={name}",
                  remediation="Run an access review; schedule it "
                              "at least annually.",
                  cwe="CWE-778")

    before_shadow = {(e["tenant"].lower(), e["action"])
                     for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if (event["tenant"].lower(), event["action"]) \
                in before_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_activity_event",
              f"New shadow activity event for unknown tenant "
              f"{event['tenant']}",
              "Activity aggregates gained successful activity in "
              "a tenant absent from the corpus since baseline. "
              "Provided aggregate data, not a live probe.",
              subject=f"event:{event['tenant'].lower()}:"
                      f"{event['action']}",
              evidence=f"tenant={event['tenant']} "
                       f"action={event['action'] or '-'} "
                       f"actor={event['actor'] or '-'}",
              remediation="Register the tenant or disable it; "
                          "audit its sharing/grants.",
              cwe="CWE-862")

    summary = _inventory(cur)
    summary["baseline_tenants"] = len(base["tenants"])
    summary["findings"] = len(c.findings)
    return c.findings, summary
