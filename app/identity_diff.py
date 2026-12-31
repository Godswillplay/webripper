"""Identity corpus discovery + snapshot differential (Wave 16 D4 organ).

Single-export analysis (``app.identity_sso``) scores one IdP config
export in isolation.  Dedicated identity-posture tools also answer
two cross-tenant questions, offline, from data the operator already
holds (directory/tenant snapshot exports, app-consent and credential
registries, sign-in aggregates):

* **Discovery** -- given a corpus of tenant snapshots plus sign-in
  aggregates, discover the identity graph inside it: guests holding
  privileged roles, dormant privileged accounts, privileged users
  without phishing-resistant MFA, service principals holding
  directory roles, orphaned privileged apps, unverified-publisher
  high-privilege consent, app credentials shared across tenants or
  across prod/non-prod, stale active app credentials, group-owner
  and dynamic-group privilege-escalation paths, federation trusts
  that accept an external MFA claim, privileged apps redirecting to
  foreign hosts, and successful sign-ins that are legacy-protocol,
  privileged-without-MFA, from principals absent from the directory,
  from disabled accounts, or high-risk without conditional access.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: new privileged assignments, guests gaining
  privilege, privileged accounts re-enabled, MFA/legacy-auth/
  consent/guest-access/password/session posture weakening, new
  high-privilege app consent, long-lived app credentials added,
  federation trusts added or MFA-trusted, conditional-access
  policies weakened, group escalation paths added, app assignment
  requirements removed, SAML/OIDC flow weakening, and new shadow
  sign-in principals.  Identical snapshots and improvements produce
  no findings (twin controls).

Nothing is fetched, resolved or probed; credential values are never
read (only operator-supplied fingerprints, shown truncated).
Findings are static observations (``tier="observed"``), never
VERIFIED -- sign-in aggregates are provided data, not a live probe
by this lane.  Discovery is corpus-seeded offline by design: it
finds relationships inside supplied snapshots/sign-ins, it does not
crawl a directory, and a principal/app absent from the supplied
corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .models import Finding, Severity

IDENTITY_INTEL_VERSION = "2026-12-31.1"
MAX_TENANTS = 200
MAX_PRINCIPALS = 20000
MAX_SIGNINS = 20000

CHECK_IDS: Tuple[str, ...] = (
    "identity_sso.discovery.guest_with_privileged_role",
    "identity_sso.discovery.dormant_privileged_account",
    "identity_sso.discovery.privileged_without_phishing_resistant_mfa",
    "identity_sso.discovery.service_principal_privileged_role",
    "identity_sso.discovery.orphaned_privileged_app",
    "identity_sso.discovery.unverified_publisher_high_privilege_consent",
    "identity_sso.discovery.app_credential_shared_across_tenants",
    "identity_sso.discovery.credential_shared_prod_nonprod",
    "identity_sso.discovery.stale_active_app_credential",
    "identity_sso.discovery.group_owner_privilege_escalation",
    "identity_sso.discovery.dynamic_group_privileged_broad_rule",
    "identity_sso.discovery.federation_mfa_claim_trusted",
    "identity_sso.discovery.privileged_app_foreign_redirect_host",
    "identity_sso.discovery.signin_legacy_protocol_success",
    "identity_sso.discovery.signin_privileged_without_mfa",
    "identity_sso.discovery.signin_unknown_principal",
    "identity_sso.discovery.signin_disabled_account_success",
    "identity_sso.discovery.high_risk_signin_success_without_ca",
    "identity_sso.diff.new_privileged_assignment",
    "identity_sso.diff.new_guest_privileged_access",
    "identity_sso.diff.privileged_account_reenabled",
    "identity_sso.diff.mfa_requirement_weakened",
    "identity_sso.diff.legacy_auth_reenabled",
    "identity_sso.diff.user_consent_relaxed",
    "identity_sso.diff.guest_access_relaxed",
    "identity_sso.diff.password_policy_weakened",
    "identity_sso.diff.session_lifetime_increased",
    "identity_sso.diff.new_high_privilege_app_consent",
    "identity_sso.diff.app_credential_added_long_lived",
    "identity_sso.diff.federation_trust_added_or_mfa_trusted",
    "identity_sso.diff.conditional_access_policy_weakened",
    "identity_sso.diff.group_privilege_escalation_added",
    "identity_sso.diff.app_assignment_requirement_removed",
    "identity_sso.diff.saml_oidc_flow_weakened",
    "identity_sso.diff.new_shadow_signin_principal",
)

# Own intel: directory roles whose holder can take over or reshape
# the tenant (Entra ID / Okta / Google Workspace / Keycloak naming,
# normalised alphanumerically); OAuth application permissions that
# amount to tenant-wide data or directory control; MFA methods that
# are not phishing-resistant vs those that are; legacy protocols
# that bypass MFA/conditional access; first-party sync/system
# principals whose sign-ins are expected even when a directory
# export omits them.
PRIVILEGED_ROLES = {
    "globaladministrator", "globaladmin", "superadmin",
    "superadministrator", "privilegedroleadministrator",
    "privilegedauthenticationadministrator",
    "applicationadministrator", "cloudapplicationadministrator",
    "authenticationadministrator", "conditionalaccessadministrator",
    "securityadministrator", "useradministrator",
    "exchangeadministrator", "sharepointadministrator",
    "intuneadministrator", "domainadmins", "domainadministrator",
    "enterpriseadmins", "organizationmanagement", "orgadmin",
    "organizationadministrator", "directoryadministrator",
    "identitygovernanceadministrator", "helpdeskadministrator",
    "passwordadministrator", "billingadministrator",
    "complianceadministrator", "groupsadministrator",
    "realmadmin", "manageusers", "managerealm",
}
HIGH_PRIVILEGE_SCOPES = {
    "directory.readwrite.all", "rolemanagement.readwrite.directory",
    "application.readwrite.all", "mail.readwrite", "mail.send",
    "files.readwrite.all", "sites.fullcontrol.all",
    "user.readwrite.all", "group.readwrite.all",
    "full_access_as_app", "ews.accessasuser.all",
    "calendars.readwrite", "contacts.readwrite",
    "directory.accessasuser.all", "user_impersonation",
    "api://.default", "*",
}
STRONG_MFA_METHODS = {
    "fido2", "passkey", "passkeys", "webauthn", "windowshello",
    "windowshelloforbusiness", "certificate", "certificatebased",
    "certificatebasedauthentication", "smartcard", "securitykey",
    "platformcredential", "tap", "temporaryaccesspass",
}
WEAK_MFA_METHODS = {
    "sms", "voice", "phone", "phonecall", "textmessage", "email",
    "emailotp", "securityquestions", "oath", "totp",
    "authenticator", "push", "microsoftauthenticator",
    "googleauthenticator", "softwareoath",
}
LEGACY_PROTOCOLS = {
    "imap", "imap4", "pop", "pop3", "smtpauth", "smtp", "basic",
    "basicauth", "basicauthentication", "eas",
    "exchangeactivesync", "mapi", "rpc", "otherclients",
    "legacy", "autodiscover", "exchangewebservices",
}
KNOWN_SYSTEM_PRINCIPAL_PREFIXES = (
    "directorysync", "onpremisesdirectorysync",
    "microsoftgraph", "office365", "aadconnect",
)


def _known_system_principal(principal: str) -> bool:
    """First-party sync/system accounts (Entra Connect ``sync_*``)."""
    if principal.startswith("sync_"):
        return True
    norm = _norm_token(principal)
    return any(norm.startswith(prefix)
               for prefix in KNOWN_SYSTEM_PRINCIPAL_PREFIXES)
_BROAD_RULE_PATTERNS = (
    re.compile(r"(?i)\ball\s*users?\b"),
    re.compile(r"(?i)usertype\s*-?eq\s*['\"]?guest"),
    re.compile(r"(?i)-ne\s*\$?null"),
    re.compile(r"(?i)\btrue\b"),
    re.compile(r"(?i)accountenabled\s*-?eq\s*true\s*$"),
)
_NONPROD_ENVS = {"dev", "development", "test", "qa", "staging",
                 "stage", "sandbox", "nonprod", "non-prod", "uat"}


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="identity_sso", title=title[:200],
        description=desc[:600], evidence=evidence[:400],
        remediation=remediation,
        confidence="LIKELY" if sev != Severity.INFO else "INFO",
        tier="observed",
        metadata={"check_id": check_id, "kind": check_id,
                  "lane": "identity_sso", "mode_lane": "identity_sso",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "") -> None:
        check_id = f"identity_sso.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, subject=subject))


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
        low = value.strip().lower()
        if low in ("true", "yes", "on", "enabled", "1"):
            return True
        if low in ("false", "no", "off", "disabled", "0"):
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
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _str_set(value: Any) -> Set[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value.strip())
    return {str(v).strip() for v in _as_list(value) if str(v).strip()}


def _privileged_roles(roles: Set[str]) -> Set[str]:
    return {r for r in roles if _norm_token(r) in PRIVILEGED_ROLES}


def _high_privilege_scopes(scopes: Set[str]) -> Set[str]:
    out = set()
    for scope in scopes:
        low = scope.strip().lower()
        if low in HIGH_PRIVILEGE_SCOPES or \
                low.endswith(".readwrite.all") or \
                low.endswith("fullcontrol.all"):
            out.add(scope)
    return out


def _principal_id(entry: Dict[str, Any]) -> str:
    return str(_first(entry, "upn", "user_principal_name", "email",
                      "id", "principal", "name", "username")
               or "").strip().lower()


def _normalise_user(raw: Dict[str, Any]) -> Dict[str, Any]:
    uid = _principal_id(raw)
    utype = str(_first(raw, "type", "user_type", "account_type")
                or "").lower()
    guest = utype in ("guest", "external", "b2b", "federated") or \
        "#ext#" in uid
    enabled = _bool(_first(raw, "enabled", "account_enabled",
                           "active"))
    if enabled is None:
        enabled = _bool(raw.get("disabled")) is not True
    last = _num(_first(raw, "last_signin_days_ago",
                       "days_since_signin", "idle_days"))
    never = _bool(_first(raw, "never_signed_in",
                         "never_signedin")) is True or \
        str(raw.get("last_signin") or "").strip().lower() == "never"
    methods = {_norm_token(m) for m in _str_set(_first(
        raw, "mfa_methods", "auth_methods", "authentication_methods",
        "methods"))}
    if _bool(_first(raw, "mfa_registered", "mfa_enrolled")) is True \
            and not methods:
        methods = {"authenticator"}
    return {
        "id": uid, "guest": guest, "enabled": enabled,
        "roles": _str_set(_first(raw, "roles", "directory_roles",
                                 "role_assignments")),
        "groups": {g.lower() for g in _str_set(
            _first(raw, "groups", "group_memberships"))},
        "mfa_methods": methods,
        "last_signin_days": last, "never_signed_in": never and
        last is None,
        "break_glass": _bool(_first(
            raw, "break_glass", "is_break_glass",
            "emergency_access")) is True,
        "synced": _bool(_first(raw, "synced", "on_premises_synced",
                               "dir_synced")) is True,
    }


def _normalise_group(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "name", "id", "display_name")
               or "group").strip()
    rule = str(_first(raw, "membership_rule", "dynamic_rule",
                      "rule") or "")
    dynamic = _bool(_first(raw, "dynamic", "is_dynamic")) is True \
        or bool(rule)
    return {
        "name": name, "key": name.lower(),
        "members": {m.lower() for m in _str_set(
            _first(raw, "members", "member_ids"))},
        "owners": {o.lower() for o in _str_set(
            _first(raw, "owners", "owner_ids", "owner"))},
        "roles": _str_set(_first(raw, "roles", "directory_roles",
                                 "privileged_roles")),
        "role_assignable": _bool(_first(
            raw, "role_assignable", "is_assignable_to_role",
            "assignable_to_role")) is True,
        "dynamic": dynamic, "rule": rule,
    }


def _normalise_app(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "name", "display_name", "app_id", "id")
               or "app").strip()
    scopes = _str_set(_first(raw, "permissions", "scopes",
                             "app_permissions", "api_permissions",
                             "granted_scopes"))
    consent = str(_first(raw, "consent", "consent_type",
                         "grant_type") or "").lower()
    consent_granted = _bool(_first(
        raw, "consent_granted", "admin_consent_granted",
        "granted")) is True or consent in (
            "admin", "user", "admin_consent", "user_consent",
            "granted")
    creds = []
    for entry in _dicts(_first(raw, "credentials", "secrets",
                               "certificates", "keys")):
        expires = _first(entry, "expires_at", "expiry", "expires")
        creds.append({
            "fingerprint": str(_first(
                entry, "fingerprint", "key_hash", "hash",
                "thumbprint") or "").lower(),
            "active": _bool(_first(entry, "active", "enabled"))
            is not False and _bool(entry.get("revoked")) is not True
            and _bool(entry.get("expired")) is not True,
            "last_used_days": _num(_first(
                entry, "last_used_days_ago", "days_since_use",
                "idle_days")),
            "never_used": _bool(entry.get("never_used")) is True,
            "age_days": _num(_first(entry, "age_days",
                                    "created_days_ago")),
            "never_expires": _bool(_first(
                entry, "never_expires", "no_expiry")) is True or
            (expires is not None and str(expires).strip().lower()
             in ("never", "none", "no_expiry", "non_expiring")),
            "expires_present": any(k in entry for k in (
                "expires_at", "expiry", "expires")),
            "validity_days": _num(_first(
                entry, "validity_days", "lifetime_days")),
            "lifetime_years": _num(entry.get("lifetime_years")),
        })
    return {
        "name": name,
        "key": str(_first(raw, "app_id", "id", "client_id")
                   or name).strip().lower(),
        "owners": {o.lower() for o in _str_set(
            _first(raw, "owners", "owner", "owner_ids"))},
        "scopes": scopes, "consent": consent,
        "consent_granted": consent_granted,
        "publisher": str(raw.get("publisher") or ""),
        "verified_publisher": _bool(_first(
            raw, "verified_publisher", "publisher_verified",
            "is_verified_publisher")) is True,
        "multi_tenant": _bool(_first(
            raw, "multi_tenant", "multitenant")) is True or
        str(raw.get("sign_in_audience") or "").lower() in (
            "azureadmultipleorgs", "multiple", "multi_tenant"),
        "assignment_required": _bool(_first(
            raw, "assignment_required",
            "app_role_assignment_required")),
        "redirect_uris": [str(u) for u in _as_list(_first(
            raw, "redirect_uris", "reply_urls", "redirect_urls"))],
        "roles": _str_set(_first(raw, "roles", "directory_roles")),
        "enabled": _bool(_first(raw, "enabled", "account_enabled"))
        is not False,
        "credentials": creds,
    }


def _consent_rank(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return 2 if value else 0
    low = str(value).strip().lower()
    if low in ("disabled", "admin_only", "admin", "none", "off",
               "require_admin_consent"):
        return 0
    if low in ("verified_publishers", "low_risk", "verified",
               "low_risk_only", "selected"):
        return 1
    if low in ("all_users", "unrestricted", "any", "enabled",
               "user", "allow"):
        return 2
    return None


def _guest_rank(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        return 2 if value else 0
    low = str(value).strip().lower()
    if low in ("admins_only", "disabled", "none", "off",
               "specific_admins"):
        return 0
    if low in ("members", "member_users", "allowlisted_domains",
               "approved_domains"):
        return 1
    if low in ("anyone", "all_users", "guests", "unrestricted",
               "enabled", "allow"):
        return 2
    return None


def _normalise_settings(raw: Dict[str, Any]) -> Dict[str, Any]:
    src: Dict[str, Any] = {}
    if isinstance(raw.get("settings"), dict):
        src.update(raw["settings"])
    if isinstance(raw.get("policies"), dict):
        src.update(raw["policies"])
    for key, value in raw.items():
        src.setdefault(key, value)

    def flag(*keys: str) -> Optional[bool]:
        return _bool(_first(src, *keys))

    legacy_blocked = flag("legacy_auth_blocked",
                          "block_legacy_auth")
    legacy_enabled = flag("legacy_auth_enabled", "legacy_auth")
    if legacy_blocked is None and legacy_enabled is not None:
        legacy_blocked = not legacy_enabled
    return {
        "mfa_for_admins": flag("mfa_for_admins",
                               "require_mfa_for_admins",
                               "admin_mfa_required"),
        "legacy_auth_blocked": legacy_blocked,
        "user_consent_rank": _consent_rank(_first(
            src, "user_consent", "consent_policy",
            "allow_user_consent")),
        "guest_invite_rank": _guest_rank(_first(
            src, "guest_invite", "guest_invitation",
            "who_can_invite_guests")),
        "cross_tenant_sync": flag("cross_tenant_sync",
                                  "cross_tenant_synchronisation",
                                  "cross_tenant_synchronization"),
        "password_min_length": _num(_first(
            src, "password_min_length", "min_password_length")),
        "banned_passwords": flag("banned_passwords",
                                 "banned_password_protection"),
        "smart_lockout": flag("smart_lockout"),
        "session_lifetime_hours": _num(_first(
            src, "session_lifetime_hours", "sign_in_frequency_hours",
            "session_hours")),
        "refresh_token_days": _num(_first(
            src, "refresh_token_days", "refresh_token_lifetime_days")),
        "access_token_minutes": _num(_first(
            src, "access_token_minutes",
            "access_token_lifetime_minutes")),
        "saml_assertions_signed": flag(
            "saml_assertions_signed", "want_assertions_signed",
            "require_signed_assertions"),
        "saml_signing_algorithm": str(_first(
            src, "saml_signing_algorithm", "signing_algorithm")
            or "").lower(),
        "oidc_implicit_enabled": flag("oidc_implicit_enabled",
                                      "implicit_flow_enabled",
                                      "implicit_enabled"),
        "pkce_required": flag("pkce_required", "require_pkce"),
    }


def _normalise_tenant(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "tenant", "tenant_id", "id", "name",
                      "domain") or "tenant").strip()
    env = str(_first(raw, "environment", "env") or "prod").lower()
    users = {}
    for entry in _dicts(_first(raw, "users", "principals",
                               "accounts"))[:MAX_PRINCIPALS]:
        user = _normalise_user(entry)
        if user["id"]:
            users[user["id"]] = user
    groups = {}
    for entry in _dicts(_first(raw, "groups")):
        group = _normalise_group(entry)
        groups[group["key"]] = group
    apps = {}
    for entry in _dicts(_first(
            raw, "service_principals", "apps", "applications",
            "enterprise_apps")):
        app = _normalise_app(entry)
        apps[app["key"]] = app
    # role assignments merge standing roles into principals/apps
    assignments = []
    for entry in _dicts(_first(raw, "role_assignments",
                               "assignments")):
        principal = str(_first(entry, "principal", "principal_id",
                               "user", "upn") or "").strip().lower()
        role = str(_first(entry, "role", "role_name") or "").strip()
        atype = str(_first(entry, "assignment_type", "type")
                    or "standing").lower()
        if not principal or not role:
            continue
        assignments.append({"principal": principal, "role": role,
                            "type": atype})
        if atype in ("eligible", "pim_eligible", "just_in_time",
                     "jit"):
            continue  # eligible-only is not standing privilege
        if principal in users:
            users[principal]["roles"].add(role)
        for app in apps.values():
            if principal in (app["key"], app["name"].lower()):
                app["roles"].add(role)
    # group membership confers group roles on members
    for group in groups.values():
        members = set(group["members"])
        for uid, user in users.items():
            if group["key"] in user["groups"] or \
                    group["name"].lower() in user["groups"]:
                members.add(uid)
        group["member_ids"] = members
        if group["roles"]:
            for uid in members:
                if uid in users:
                    users[uid]["roles"].update(group["roles"])
    trusts = {}
    for entry in _dicts(_first(raw, "federation_trusts", "trusts",
                               "federation", "external_idps")):
        partner = str(_first(entry, "partner", "domain", "name",
                             "issuer") or "partner").strip()
        trusts[partner.lower()] = {
            "partner": partner,
            "mfa_trusted": _bool(_first(
                entry, "mfa_trusted", "accept_mfa_claim",
                "trust_mfa_claim", "accepts_mfa")) is True,
            "auto_accept": _bool(_first(
                entry, "auto_accept", "auto_redeem",
                "automatic_redemption")) is True,
        }
    ca_policies = {}
    for entry in _dicts(_first(raw, "conditional_access_policies",
                               "ca_policies",
                               "conditional_access")):
        pname = str(_first(entry, "name", "id")
                    or "policy").strip()
        state = str(_first(entry, "state", "status")
                    or "enabled").lower()
        if _bool(entry.get("enabled")) is False:
            state = "disabled"
        ca_policies[pname.lower()] = {
            "name": pname, "state": state,
            "requires_mfa": _bool(_first(
                entry, "requires_mfa", "mfa_required",
                "grant_mfa")) is True or
            "mfa" in str(entry.get("grant_controls") or "").lower(),
        }
    domains = {str(d).strip().lower().lstrip("@") for d in _str_set(
        _first(raw, "owned_domains", "verified_domains", "domains"))}
    return {
        "name": name, "key": name.lower(), "environment": env,
        "users": users, "groups": groups, "apps": apps,
        "assignments": assignments, "trusts": trusts,
        "ca_policies": ca_policies, "domains": domains,
        "settings": _normalise_settings(raw),
    }


def _normalise_signin(entry: Dict[str, Any]) -> Dict[str, Any]:
    result = str(_first(entry, "result", "status", "outcome")
                 or "success").lower()
    success = result in ("success", "succeeded", "ok", "200",
                         "successful") or \
        _bool(entry.get("success")) is True
    if _bool(entry.get("success")) is False:
        success = False
    return {
        "principal": str(_first(entry, "principal", "user", "upn",
                                "user_principal_name", "account")
                         or "").strip().lower(),
        "tenant": str(entry.get("tenant") or "").lower(),
        "app": str(_first(entry, "app", "application",
                          "client_app") or ""),
        "success": success,
        "protocol": _norm_token(_first(
            entry, "protocol", "auth_protocol", "client_app_type",
            "client_protocol")),
        "mfa_satisfied": _bool(_first(
            entry, "mfa_satisfied", "mfa", "mfa_completed")),
        "risk": str(_first(entry, "risk", "risk_level")
                    or "").lower(),
        "ca_applied": _bool(_first(
            entry, "conditional_access_applied", "ca_applied",
            "conditional_access")),
        "count": _num(entry.get("count")) or 1,
    }


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    """Snapshot -> {tenants, signins, signins_present}."""
    tenants_raw: List[Dict[str, Any]] = []
    signins_raw: List[Any] = []
    signins_present = False
    if isinstance(data, (list, tuple)):
        tenants_raw = _dicts(list(data))
    elif isinstance(data, dict):
        tenants = _first(data, "tenants", "identity_corpus",
                         "tenant_corpus", "corpus")
        if isinstance(tenants, list):
            tenants_raw = _dicts(tenants)
        elif any(k in data for k in ("users", "groups",
                                     "service_principals", "apps",
                                     "tenant", "tenant_id")):
            tenants_raw = [data]
        for key in ("signins", "signin_aggregates", "sign_in_logs",
                    "sign_in_aggregates"):
            if key in data:
                signins_present = True
                signins_raw = _as_list(data.get(key))
                break
        if tenants_raw and not signins_present:
            for tenant in tenants_raw:
                for key in ("signins", "signin_aggregates"):
                    if key in tenant:
                        signins_present = True
                        signins_raw.extend(_as_list(tenant.get(key)))
    return {
        "tenants": [_normalise_tenant(t)
                    for t in tenants_raw[:MAX_TENANTS]],
        "signins": [_normalise_signin(s)
                    for s in signins_raw[:MAX_SIGNINS]
                    if isinstance(s, dict)],
        "signins_present": signins_present,
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    tenants = snap["tenants"]
    return {
        "tenants": len(tenants),
        "users": sum(len(t["users"]) for t in tenants),
        "guests": sum(1 for t in tenants for u in t["users"].values()
                      if u["guest"]),
        "privileged_users": sum(
            1 for t in tenants for u in t["users"].values()
            if _privileged_roles(u["roles"])),
        "groups": sum(len(t["groups"]) for t in tenants),
        "apps": sum(len(t["apps"]) for t in tenants),
        "federation_trusts": sum(len(t["trusts"]) for t in tenants),
        "signins": len(snap["signins"]),
        "intel_version": IDENTITY_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_identity_corpus(
        corpus: Any, *, signins: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over tenant snapshots + sign-ins.

    ``corpus`` is a list of tenant snapshots (or a snapshot dict
    with ``tenants``); ``signins`` is sign-in aggregates.  Returns
    (findings, inventory).  Nothing is probed or fetched.
    """
    snap = _normalise_snapshot(corpus)
    if signins:
        snap["signins"] = [_normalise_signin(s)
                           for s in list(signins)[:MAX_SIGNINS]
                           if isinstance(s, dict)]
        snap["signins_present"] = True
    tenants = snap["tenants"]
    c = _Collector()

    # credential fingerprint -> {(tenant, env, app)}
    cred_map: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
    for tenant in tenants:
        for app in tenant["apps"].values():
            for cred in app["credentials"]:
                if cred["fingerprint"] and cred["active"]:
                    cred_map[cred["fingerprint"]].add(
                        (tenant["name"], tenant["environment"],
                         app["name"]))
    for fingerprint, holders in sorted(cred_map.items()):
        tenant_names = {h[0] for h in holders}
        envs = {h[1] for h in holders}
        subject = f"cred:{fingerprint[:8]}"
        evidence = "; ".join(sorted(
            f"{t}/{e}/{a}" for t, e, a in holders))[:300]
        if len(tenant_names) >= 2:
            c.add(Severity.HIGH,
                  "discovery.app_credential_shared_across_tenants",
                  "App credential fingerprint present in multiple "
                  f"tenants ({', '.join(sorted(tenant_names))})",
                  "The same application credential fingerprint is "
                  "active in more than one tenant, so one leak "
                  "compromises every tenant holding it.",
                  subject=subject, evidence=evidence,
                  remediation="Issue per-tenant credentials and "
                              "rotate the shared one everywhere.",
                  cwe="CWE-321")
        if envs & _NONPROD_ENVS and envs - _NONPROD_ENVS:
            c.add(Severity.HIGH,
                  "discovery.credential_shared_prod_nonprod",
                  "Production app credential also present in "
                  "non-production",
                  "The same credential fingerprint is active in a "
                  "production tenant and a non-production tenant, "
                  "where controls and monitoring are weaker.",
                  subject=subject, evidence=evidence,
                  remediation="Separate credentials per environment; "
                              "rotate the production credential.",
                  cwe="CWE-321")

    all_users: Dict[str, Dict[str, Any]] = {}
    for tenant in tenants:
        tname = tenant["name"]
        for user in tenant["users"].values():
            all_users.setdefault(user["id"], user)
            priv = _privileged_roles(user["roles"])
            if not priv or not user["enabled"]:
                continue
            subject = f"{tname}:{user['id']}"
            roles_ev = ",".join(sorted(priv))
            if user["guest"]:
                c.add(Severity.HIGH,
                      "discovery.guest_with_privileged_role",
                      f"Guest/external account holds privileged "
                      f"role: {user['id']}",
                      "A guest (B2B/external) identity holds a "
                      "directory role that can reshape the tenant; "
                      "its home-tenant compromise becomes this "
                      "tenant's compromise.",
                      subject=subject, evidence=f"roles={roles_ev}",
                      remediation="Remove privileged roles from "
                                  "guests; use PIM-eligible member "
                                  "accounts with approval.",
                      cwe="CWE-732")
            dormant = user["never_signed_in"] or (
                user["last_signin_days"] is not None
                and user["last_signin_days"] > 90)
            if dormant and not user["break_glass"]:
                c.add(Severity.MEDIUM,
                      "discovery.dormant_privileged_account",
                      f"Dormant privileged account: {user['id']}",
                      "An enabled privileged account has not signed "
                      "in for over 90 days (or never), so misuse "
                      "would not stand out against its own history.",
                      subject=subject,
                      evidence=f"roles={roles_ev} "
                               f"last_signin_days="
                               f"{user['last_signin_days']}",
                      remediation="Disable or de-privilege dormant "
                                  "admins; re-enable via PIM/JIT "
                                  "when needed.",
                      cwe="CWE-613")
            if not (user["mfa_methods"] & STRONG_MFA_METHODS):
                c.add(Severity.HIGH,
                      "discovery."
                      "privileged_without_phishing_resistant_mfa",
                      f"Privileged account without phishing-"
                      f"resistant MFA: {user['id']}",
                      "A privileged account's registered methods "
                      "include no FIDO2/passkey/certificate method, "
                      "so push/SMS phishing can still take it over.",
                      subject=subject,
                      evidence=f"roles={roles_ev} methods="
                               f"{sorted(user['mfa_methods'])}",
                      remediation="Register FIDO2/passkey for every "
                                  "privileged account and require "
                                  "it in conditional access.",
                      cwe="CWE-308")
        for group in tenant["groups"].values():
            gpriv = _privileged_roles(group["roles"])
            if gpriv or group["role_assignable"]:
                for owner in sorted(group["owners"]):
                    owner_user = tenant["users"].get(owner)
                    if owner_user is not None and (
                            not owner_user["enabled"] or
                            _privileged_roles(owner_user["roles"])):
                        continue  # already privileged: no escalation
                    c.add(Severity.HIGH,
                          "discovery.group_owner_privilege_escalation",
                          f"Non-privileged owner of privileged "
                          f"group '{group['name']}': {owner}",
                          "The group carries a privileged role (or "
                          "is role-assignable) and a non-privileged "
                          "owner can add themselves to it, a direct "
                          "privilege-escalation path.",
                          subject=f"{tname}:{group['key']}:{owner}",
                          evidence=f"roles={sorted(gpriv)} "
                                   f"role_assignable="
                                   f"{group['role_assignable']}",
                          remediation="Restrict group ownership to "
                                      "privileged admins with "
                                      "approval/alerting on "
                                      "membership changes.",
                          cwe="CWE-732")
            if gpriv and group["dynamic"] and group["rule"] and \
                    any(p.search(group["rule"])
                        for p in _BROAD_RULE_PATTERNS):
                c.add(Severity.HIGH,
                      "discovery.dynamic_group_privileged_broad_rule",
                      f"Dynamic group with privileged role and "
                      f"broad membership rule: '{group['name']}'",
                      "Membership is computed from a rule broad "
                      "enough to sweep in guests or effectively "
                      "everyone, and the group confers a privileged "
                      "role on whoever matches.",
                      subject=f"{tname}:{group['key']}",
                      evidence=f"roles={sorted(gpriv)} "
                               f"rule={group['rule'][:160]}",
                      remediation="Narrow the rule to named "
                                  "attributes and exclude guests; "
                                  "prefer PIM-eligible assignment.",
                      cwe="CWE-732")
        for app in tenant["apps"].values():
            if not app["enabled"]:
                continue
            subject = f"{tname}:{app['key']}"
            high = _high_privilege_scopes(app["scopes"])
            apriv = _privileged_roles(app["roles"])
            if apriv:
                c.add(Severity.CRITICAL,
                      "discovery.service_principal_privileged_role",
                      f"Service principal holds privileged "
                      f"directory role: {app['name']}",
                      "An application/service principal holds a "
                      "directory role that can reshape the tenant; "
                      "its credential is a standing tenant-takeover "
                      "key with no MFA in front of it.",
                      subject=subject,
                      evidence=f"roles={sorted(apriv)}",
                      remediation="Remove directory roles from "
                                  "service principals; grant scoped "
                                  "API permissions only.",
                      cwe="CWE-732")
            if not app["owners"] and (high or apriv):
                c.add(Severity.MEDIUM,
                      "discovery.orphaned_privileged_app",
                      f"Privileged app with no owner: {app['name']}",
                      "A high-privilege application has no recorded "
                      "owner, so consent, credentials and continued "
                      "need are reviewed by nobody.",
                      subject=subject,
                      evidence=f"scopes={sorted(high)} "
                               f"roles={sorted(apriv)}",
                      remediation="Assign an accountable owner or "
                                  "remove the consent/credentials.",
                      cwe="CWE-862")
            if high and app["consent_granted"] and \
                    not app["verified_publisher"]:
                c.add(Severity.HIGH,
                      "discovery."
                      "unverified_publisher_high_privilege_consent",
                      f"Unverified-publisher app granted "
                      f"high-privilege consent: {app['name']}",
                      "Consent is granted for tenant-wide scopes "
                      "to an app whose publisher is not verified, "
                      "the classic illicit-consent-grant shape.",
                      subject=subject,
                      evidence=f"scopes={sorted(high)} "
                               f"consent={app['consent'] or 'granted'} "
                               f"publisher={app['publisher'] or '-'}",
                      remediation="Revoke consent pending publisher "
                                  "verification and business review; "
                                  "restrict user consent.",
                      cwe="CWE-862")
            for cred in app["credentials"]:
                if not cred["active"]:
                    continue
                stale = (cred["last_used_days"] is not None
                         and cred["last_used_days"] > 180) or (
                             cred["never_used"]
                             and (cred["age_days"] or 0) > 180)
                if stale:
                    c.add(Severity.MEDIUM,
                          "discovery.stale_active_app_credential",
                          f"Stale active app credential: "
                          f"{app['name']}",
                          "An active application credential has "
                          "not been used for over 180 days (or "
                          "never, and is old), so it is pure "
                          "standing attack surface.",
                          subject=f"{subject}:"
                                  f"{cred['fingerprint'][:8]}",
                          evidence=f"last_used_days="
                                   f"{cred['last_used_days']} "
                                   f"never_used={cred['never_used']} "
                                   f"age_days={cred['age_days']}",
                          remediation="Revoke dormant credentials; "
                                      "prefer managed identity / "
                                      "federated credentials.",
                          cwe="CWE-613")
            if high and tenant["domains"]:
                for uri in app["redirect_uris"]:
                    host = (urlparse(uri).hostname or "").lower()
                    if not host or host in ("localhost",) or \
                            host.startswith("127."):
                        continue
                    if any(host == d or host.endswith("." + d)
                           for d in tenant["domains"]):
                        continue
                    c.add(Severity.MEDIUM,
                          "discovery."
                          "privileged_app_foreign_redirect_host",
                          f"Privileged app redirects to foreign "
                          f"host: {app['name']} -> {host}",
                          "A high-privilege application registers a "
                          "redirect URI outside the tenant's owned "
                          "domains, where authorization codes could "
                          "be harvested if the host changes hands.",
                          subject=f"{subject}:{host}",
                          evidence=f"redirect_host={host} "
                                   f"scopes={sorted(high)}",
                          remediation="Confirm the host is "
                                      "controlled by the app owner "
                                      "or remove the redirect URI.",
                          cwe="CWE-601")
                    break
        for trust in tenant["trusts"].values():
            if trust["mfa_trusted"]:
                c.add(Severity.HIGH,
                      "discovery.federation_mfa_claim_trusted",
                      f"Federation trust accepts external MFA "
                      f"claim: {trust['partner']}",
                      "The tenant trusts the partner IdP's MFA "
                      "assertion, so the partner's MFA strength "
                      "(and its compromise) satisfies this tenant's "
                      "MFA requirements.",
                      subject=f"{tname}:{trust['partner'].lower()}",
                      evidence=f"auto_accept={trust['auto_accept']}",
                      remediation="Require MFA in this tenant for "
                                  "privileged access; do not accept "
                                  "external MFA claims blindly.",
                      cwe="CWE-862")

    known_principals = set(all_users)
    for tenant in tenants:
        for app in tenant["apps"].values():
            known_principals.add(app["key"])
            known_principals.add(app["name"].lower())
    for rec in snap["signins"]:
        if not rec["success"] or not rec["principal"]:
            continue
        principal = rec["principal"]
        user = all_users.get(principal)
        evidence = (f"app={rec['app'] or '-'} "
                    f"protocol={rec['protocol'] or '-'} "
                    f"count={int(rec['count'])}")
        if rec["protocol"] in LEGACY_PROTOCOLS:
            c.add(Severity.HIGH,
                  "discovery.signin_legacy_protocol_success",
                  f"Successful legacy-protocol sign-in: {principal}",
                  "Sign-in aggregates record successful legacy/"
                  "basic-auth protocol use, which bypasses MFA and "
                  "conditional access (provided data, not a live "
                  "probe).",
                  subject=principal, evidence=evidence,
                  remediation="Block legacy authentication in "
                              "conditional access; migrate the "
                              "client to modern auth.",
                  cwe="CWE-308")
        if user is not None and _privileged_roles(user["roles"]) \
                and rec["mfa_satisfied"] is False:
            c.add(Severity.HIGH,
                  "discovery.signin_privileged_without_mfa",
                  f"Privileged sign-in without MFA: {principal}",
                  "A privileged account signed in successfully "
                  "with MFA not satisfied, so a conditional-access "
                  "gap or exclusion covers it.",
                  subject=principal, evidence=evidence,
                  remediation="Close the CA exclusion/gap for "
                              "privileged accounts; review the "
                              "sign-in.",
                  cwe="CWE-308")
        if user is not None and not user["enabled"]:
            c.add(Severity.HIGH,
                  "discovery.signin_disabled_account_success",
                  f"Successful sign-in by disabled account: "
                  f"{principal}",
                  "The directory snapshot shows this account "
                  "disabled yet sign-in aggregates record success, "
                  "so disablement is not effective everywhere.",
                  subject=principal, evidence=evidence,
                  remediation="Revoke sessions/tokens, confirm "
                              "disablement in every connected "
                              "system, and investigate.",
                  cwe="CWE-862")
        if principal not in known_principals and \
                not _known_system_principal(principal):
            c.add(Severity.MEDIUM,
                  "discovery.signin_unknown_principal",
                  f"Successful sign-in by principal absent from "
                  f"directory corpus: {principal}",
                  "Sign-in aggregates record success for a "
                  "principal no supplied tenant snapshot contains "
                  "(shadow identity, or an incomplete export).",
                  subject=principal, evidence=evidence,
                  remediation="Identify the principal or complete "
                              "the directory export; disable "
                              "unaccounted identities.",
                  cwe="CWE-862")
        if rec["risk"] in ("high", "critical") and \
                rec["ca_applied"] is False:
            c.add(Severity.MEDIUM,
                  "discovery.high_risk_signin_success_without_ca",
                  f"High-risk sign-in succeeded without "
                  f"conditional access: {principal}",
                  "A high-risk sign-in succeeded with no "
                  "conditional-access policy applied, so risk "
                  "signals are not gating access.",
                  subject=principal,
                  evidence=evidence + f" risk={rec['risk']}",
                  remediation="Apply risk-based CA (block or "
                              "require MFA/password change) to "
                              "high-risk sign-ins.",
                  cwe="CWE-862")

    findings = sorted(c.findings, key=lambda f: (
        {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
         "INFO": 4}.get(f.severity.value, 9),
        f.metadata.get("check_id", ""), f.title))
    inventory = _inventory(snap)
    inventory["findings"] = len(findings)
    return findings, inventory


# ---------------------------------------------------------------------------
# Differential
# ---------------------------------------------------------------------------

def _pair_tenants(base: List[Dict], cur: List[Dict],
                  ) -> List[Tuple[Dict, Dict]]:
    pairs = []
    cur_by_key = {t["key"]: t for t in cur}
    used = set()
    for tenant in base:
        match = cur_by_key.get(tenant["key"])
        if match is not None:
            pairs.append((tenant, match))
            used.add(match["key"])
    if not pairs and len(base) == 1 and len(cur) == 1:
        pairs.append((base[0], cur[0]))
    return pairs


def analyze_identity_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two identity corpora.

    Returns (findings, summary).  Only regressions fire: identical
    snapshots and posture improvements produce no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()

    for b_tenant, c_tenant in _pair_tenants(base["tenants"],
                                            cur["tenants"]):
        tname = c_tenant["name"]

        def subject(kind: str, key: str) -> str:
            return f"{tname}:{kind}:{key}"

        # -- principals -------------------------------------------------
        for uid, c_user in sorted(c_tenant["users"].items()):
            if not c_user["enabled"]:
                continue
            c_priv = _privileged_roles(c_user["roles"])
            if not c_priv:
                continue
            b_user = b_tenant["users"].get(uid)
            b_priv = _privileged_roles(b_user["roles"]) \
                if b_user else set()
            gained = c_priv - b_priv
            if gained:
                c.add(Severity.HIGH, "diff.new_privileged_assignment",
                      f"New privileged assignment: {uid} gained "
                      f"{', '.join(sorted(gained))}",
                      "A principal holds a privileged directory "
                      "role in the current snapshot that it did not "
                      "hold in the baseline.",
                      subject=subject("user", uid),
                      evidence=f"gained={sorted(gained)}",
                      remediation="Confirm the assignment was "
                                  "approved; prefer PIM-eligible "
                                  "with expiry.",
                      cwe="CWE-732")
                if c_user["guest"]:
                    c.add(Severity.HIGH,
                          "diff.new_guest_privileged_access",
                          f"Guest gained privileged access: {uid}",
                          "A guest/external identity gained a "
                          "privileged role since the baseline.",
                          subject=subject("guest", uid),
                          evidence=f"gained={sorted(gained)}",
                          remediation="Remove guest privilege; use "
                                      "a member account under PIM.",
                          cwe="CWE-732")
            if b_user is not None and not b_user["enabled"]:
                c.add(Severity.MEDIUM,
                      "diff.privileged_account_reenabled",
                      f"Privileged account re-enabled: {uid}",
                      "A privileged account disabled in the "
                      "baseline is enabled in the current snapshot.",
                      subject=subject("user", uid),
                      evidence=f"roles={sorted(c_priv)}",
                      remediation="Confirm re-enablement was "
                                  "approved and credentials/MFA "
                                  "were reset.",
                      cwe="CWE-862")

        # -- settings ---------------------------------------------------
        b_set, c_set = b_tenant["settings"], c_tenant["settings"]

        def weakened_bool(key: str) -> bool:
            return b_set.get(key) is True and c_set.get(key) is False

        def enabled_bool(key: str) -> bool:
            return b_set.get(key) is False and c_set.get(key) is True

        # CA policies first: MFA-policy weakening feeds the MFA check.
        mfa_policy_weakened = []
        for key, b_pol in sorted(b_tenant["ca_policies"].items()):
            if b_pol["state"] != "enabled":
                continue
            c_pol = c_tenant["ca_policies"].get(key)
            if c_pol is None or c_pol["state"] in (
                    "report_only", "reportonly", "disabled", "off"):
                c.add(Severity.HIGH,
                      "diff.conditional_access_policy_weakened",
                      f"Conditional-access policy weakened/removed: "
                      f"{b_pol['name']}",
                      "A policy enforced in the baseline is "
                      "report-only, disabled or absent in the "
                      "current snapshot.",
                      subject=subject("ca", key),
                      evidence=f"baseline=enabled current="
                               f"{c_pol['state'] if c_pol else 'absent'}",
                      remediation="Restore the policy to enforced "
                                  "or document the replacement.",
                      cwe="CWE-862")
                if b_pol["requires_mfa"]:
                    mfa_policy_weakened.append(b_pol["name"])
        if weakened_bool("mfa_for_admins") or mfa_policy_weakened:
            c.add(Severity.HIGH, "diff.mfa_requirement_weakened",
                  "MFA requirement for administrators weakened",
                  "MFA-for-admins was required in the baseline "
                  "and is relaxed (setting or MFA conditional-"
                  "access policy) in the current snapshot.",
                  subject=subject("settings", "mfa"),
                  evidence=f"mfa_for_admins {b_set.get('mfa_for_admins')}"
                           f" -> {c_set.get('mfa_for_admins')}; "
                           f"policies={mfa_policy_weakened}",
                  remediation="Restore MFA (phishing-resistant) "
                              "for every privileged account.",
                  cwe="CWE-308")
        if weakened_bool("legacy_auth_blocked"):
            c.add(Severity.HIGH, "diff.legacy_auth_reenabled",
                  "Legacy authentication re-enabled",
                  "Legacy/basic auth was blocked in the baseline "
                  "and is allowed in the current snapshot, "
                  "reopening the MFA bypass.",
                  subject=subject("settings", "legacy_auth"),
                  remediation="Re-block legacy protocols in "
                              "conditional access.",
                  cwe="CWE-308")
        if b_set.get("user_consent_rank") is not None and \
                c_set.get("user_consent_rank") is not None and \
                c_set["user_consent_rank"] > \
                b_set["user_consent_rank"]:
            c.add(Severity.MEDIUM, "diff.user_consent_relaxed",
                  "User consent policy relaxed",
                  "Users can consent to more applications/scopes "
                  "than in the baseline, widening illicit-consent "
                  "exposure.",
                  subject=subject("settings", "user_consent"),
                  evidence=f"rank {b_set['user_consent_rank']} -> "
                           f"{c_set['user_consent_rank']}",
                  remediation="Restrict user consent to verified "
                              "publishers/low-risk scopes.",
                  cwe="CWE-862")
        guest_relaxed = (
            b_set.get("guest_invite_rank") is not None
            and c_set.get("guest_invite_rank") is not None
            and c_set["guest_invite_rank"] >
            b_set["guest_invite_rank"]) or \
            enabled_bool("cross_tenant_sync")
        if guest_relaxed:
            c.add(Severity.MEDIUM, "diff.guest_access_relaxed",
                  "Guest/external access relaxed",
                  "Guest invitation widened or cross-tenant sync "
                  "was enabled since the baseline.",
                  subject=subject("settings", "guest_access"),
                  evidence=f"guest_invite_rank "
                           f"{b_set.get('guest_invite_rank')} -> "
                           f"{c_set.get('guest_invite_rank')}; "
                           f"cross_tenant_sync "
                           f"{b_set.get('cross_tenant_sync')} -> "
                           f"{c_set.get('cross_tenant_sync')}",
                  remediation="Restrict invitations to approved "
                              "inviters/domains; scope cross-"
                              "tenant sync.",
                  cwe="CWE-284")
        password_weakened = (
            b_set.get("password_min_length") is not None
            and c_set.get("password_min_length") is not None
            and c_set["password_min_length"] <
            b_set["password_min_length"]) or \
            weakened_bool("banned_passwords") or \
            weakened_bool("smart_lockout")
        if password_weakened:
            c.add(Severity.MEDIUM, "diff.password_policy_weakened",
                  "Password policy weakened",
                  "Minimum length shrank, or banned-password / "
                  "smart-lockout protection was turned off, since "
                  "the baseline.",
                  subject=subject("settings", "password"),
                  evidence=f"min_length "
                           f"{b_set.get('password_min_length')} -> "
                           f"{c_set.get('password_min_length')}; "
                           f"banned {b_set.get('banned_passwords')} "
                           f"-> {c_set.get('banned_passwords')}; "
                           f"lockout {b_set.get('smart_lockout')} "
                           f"-> {c_set.get('smart_lockout')}",
                  remediation="Restore length >= 12-14 with "
                              "banned-password screening and "
                              "smart lockout.",
                  cwe="CWE-521")
        lifetime_growth = []
        for key in ("session_lifetime_hours", "refresh_token_days",
                    "access_token_minutes"):
            if b_set.get(key) is not None and \
                    c_set.get(key) is not None and \
                    c_set[key] > b_set[key]:
                lifetime_growth.append(
                    f"{key} {b_set[key]} -> {c_set[key]}")
        if lifetime_growth:
            c.add(Severity.MEDIUM, "diff.session_lifetime_increased",
                  "Session/token lifetime increased",
                  "Session or token lifetimes grew since the "
                  "baseline, lengthening the window a stolen "
                  "token stays useful.",
                  subject=subject("settings", "session_lifetime"),
                  evidence="; ".join(lifetime_growth),
                  remediation="Restore baseline lifetimes; use "
                              "sign-in frequency for sensitive "
                              "apps.",
                  cwe="CWE-613")
        flow_weakened = []
        if weakened_bool("saml_assertions_signed"):
            flow_weakened.append("saml_assertions_signed off")
        if c_set.get("saml_signing_algorithm") in (
                "sha1", "rsa-sha1", "md5", "rsa-md5") and \
                b_set.get("saml_signing_algorithm") not in (
                    "sha1", "rsa-sha1", "md5", "rsa-md5"):
            flow_weakened.append("weak SAML signing algorithm")
        if enabled_bool("oidc_implicit_enabled"):
            flow_weakened.append("implicit flow enabled")
        if weakened_bool("pkce_required"):
            flow_weakened.append("PKCE no longer required")
        if flow_weakened:
            c.add(Severity.HIGH, "diff.saml_oidc_flow_weakened",
                  "SAML/OIDC flow posture weakened",
                  "Assertion signing, signing algorithm, implicit "
                  "flow or PKCE posture regressed since the "
                  "baseline.",
                  subject=subject("settings", "saml_oidc"),
                  evidence="; ".join(flow_weakened),
                  remediation="Require signed assertions "
                              "(RSA-SHA256+), disable implicit "
                              "flow, require PKCE S256.",
                  cwe="CWE-347")

        # -- apps -------------------------------------------------------
        for key, c_app in sorted(c_tenant["apps"].items()):
            if not c_app["enabled"]:
                continue
            b_app = b_tenant["apps"].get(key)
            c_high = _high_privilege_scopes(c_app["scopes"])
            b_high = _high_privilege_scopes(b_app["scopes"]) \
                if b_app else set()
            if c_high and c_app["consent_granted"] and (
                    b_app is None or not b_app["consent_granted"]
                    or c_high - b_high):
                c.add(Severity.HIGH,
                      "diff.new_high_privilege_app_consent",
                      f"New high-privilege app consent: "
                      f"{c_app['name']}",
                      "An application gained granted tenant-wide "
                      "scopes since the baseline (new app, new "
                      "consent, or new high-privilege scope).",
                      subject=subject("app", key),
                      evidence=f"scopes={sorted(c_high)} "
                               f"new={sorted(c_high - b_high)}",
                      remediation="Review publisher, need and "
                                  "scope; revoke if unapproved.",
                      cwe="CWE-862")
            b_fps = {cred["fingerprint"]
                     for cred in (b_app["credentials"] if b_app
                                  else []) if cred["fingerprint"]}
            for cred in c_app["credentials"]:
                if not cred["active"] or \
                        cred["fingerprint"] in b_fps:
                    continue
                long_lived = cred["never_expires"] or \
                    (cred["validity_days"] or 0) > 730 or \
                    (cred["lifetime_years"] or 0) > 2 or \
                    (b_app is not None and cred["expires_present"]
                     is False and cred["fingerprint"])
                if long_lived:
                    c.add(Severity.MEDIUM,
                          "diff.app_credential_added_long_lived",
                          f"Long-lived app credential added: "
                          f"{c_app['name']}",
                          "A new application credential with no "
                          "expiry (or validity over two years) "
                          "appeared since the baseline.",
                          subject=subject(
                              "app_cred",
                              f"{key}:{cred['fingerprint'][:8]}"),
                          evidence=f"never_expires="
                                   f"{cred['never_expires']} "
                                   f"validity_days="
                                   f"{cred['validity_days']}",
                          remediation="Expire credentials within a "
                                      "year; prefer managed/"
                                      "federated identity.",
                          cwe="CWE-613")
            if b_app is not None and \
                    b_app["assignment_required"] is True and \
                    c_app["assignment_required"] is False and c_high:
                c.add(Severity.MEDIUM,
                      "diff.app_assignment_requirement_removed",
                      f"App assignment requirement removed: "
                      f"{c_app['name']}",
                      "A high-privilege app that required user "
                      "assignment in the baseline now admits any "
                      "tenant user.",
                      subject=subject("app", key),
                      evidence=f"scopes={sorted(c_high)}",
                      remediation="Restore assignment-required and "
                                  "assign only needed users/groups.",
                      cwe="CWE-862")

        # -- groups -----------------------------------------------------
        for key, c_group in sorted(c_tenant["groups"].items()):
            c_priv = _privileged_roles(c_group["roles"])
            if not c_priv and not c_group["role_assignable"]:
                continue
            b_group = b_tenant["groups"].get(key)
            b_priv = _privileged_roles(b_group["roles"]) \
                if b_group else set()
            gained = c_priv - b_priv
            assignable_gained = c_group["role_assignable"] and \
                not (b_group and b_group["role_assignable"])
            if gained or assignable_gained:
                c.add(Severity.HIGH,
                      "diff.group_privilege_escalation_added",
                      f"Group gained privilege path: "
                      f"'{c_group['name']}'",
                      "A group gained a privileged role or became "
                      "role-assignable since the baseline, so its "
                      "owners/members gained an escalation path.",
                      subject=subject("group", key),
                      evidence=f"gained={sorted(gained)} "
                               f"role_assignable="
                               f"{c_group['role_assignable']}",
                      remediation="Confirm approval; protect "
                                  "membership changes with "
                                  "approval/alerting.",
                      cwe="CWE-732")

        # -- federation -------------------------------------------------
        for key, c_trust in sorted(c_tenant["trusts"].items()):
            b_trust = b_tenant["trusts"].get(key)
            if b_trust is None or (c_trust["mfa_trusted"]
                                   and not b_trust["mfa_trusted"]):
                c.add(Severity.HIGH,
                      "diff.federation_trust_added_or_mfa_trusted",
                      f"Federation trust added or MFA-trusted: "
                      f"{c_trust['partner']}",
                      "A new external IdP trust appeared, or an "
                      "existing trust began accepting the partner's "
                      "MFA claim, since the baseline.",
                      subject=subject("trust", key),
                      evidence=f"new={b_trust is None} "
                               f"mfa_trusted={c_trust['mfa_trusted']}",
                      remediation="Confirm the partner and pinned "
                                  "metadata; require local MFA for "
                                  "privilege.",
                      cwe="CWE-862")

    # -- shadow sign-in principals --------------------------------------
    if base["signins_present"] and cur["signins_present"]:
        known = set()
        for tenant in cur["tenants"]:
            known.update(tenant["users"])
            for app in tenant["apps"].values():
                known.add(app["key"])
                known.add(app["name"].lower())
        base_principals = {r["principal"] for r in base["signins"]
                           if r["success"]}
        for rec in cur["signins"]:
            principal = rec["principal"]
            if not rec["success"] or not principal:
                continue
            if principal in known or principal in base_principals:
                continue
            if _known_system_principal(principal):
                continue
            c.add(Severity.MEDIUM,
                  "diff.new_shadow_signin_principal",
                  f"New shadow sign-in principal: {principal}",
                  "Successful sign-ins by a principal absent from "
                  "the directory corpus appeared since the "
                  "baseline aggregates.",
                  subject=principal,
                  evidence=f"app={rec['app'] or '-'} "
                           f"count={int(rec['count'])}",
                  remediation="Identify/disable the principal or "
                              "complete the directory export.",
                  cwe="CWE-862")

    findings = sorted(c.findings, key=lambda f: (
        {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
         "INFO": 4}.get(f.severity.value, 9),
        f.metadata.get("check_id", ""), f.title))
    summary = {
        "baseline": _inventory(base), "current": _inventory(cur),
        "findings": len(findings),
        "intel_version": IDENTITY_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }
    return findings, summary
