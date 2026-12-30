"""Identity / SSO lane over operator-provided IdP exports.

Everything here analyses artifacts the operator already has -- Entra ID /
Okta / Google Workspace / Keycloak / Auth0 config exports (JSON or
YAML-ish dicts/text), SAML metadata XML text, OIDC discovery documents
and SCIM provisioning config.  Nothing is fetched, probed or contacted:
no IdP endpoint is touched and no credential is tried.

Findings are tiered ``observed`` and never ``VERIFIED`` from provided
data alone.  Direct configuration facts (a setting explicitly off, a
wildcard redirect URI, a plaintext client secret) cap at ``LIKELY``;
absence findings (no PKCE mention in a discovery doc, no banned-password
setting in a password-policy export) are ``POSSIBLE`` with wording that
a partial export may explain the absence.  Secrets/tokens in the input
are never echoed: evidence is redacted and secret-bearing lines are
replaced wholesale.  Ingest is bounded in files, bytes, lines, flatten
nodes and findings.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
MAX_FILE_BYTES = 5_000_000
MAX_FILES = 200
MAX_FLATTEN_NODES = 50_000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "identity_sso"
AREAS = ("saml", "oidc", "mfa", "ca", "federation", "scim", "roles",
         "consent", "password")

# check_id -> (area, severity, cwe, title, remediation)
_CATALOG: Dict[str, Tuple[str, Severity, str, str, str]] = {}


def _check(area: str, name: str, sev: Severity, cwe: str, title: str,
           remediation: str) -> None:
    _CATALOG[f"identity_sso.{area}.{name}"] = (area, sev, cwe, title,
                                               remediation)


_check("saml", "unsigned_assertions", Severity.HIGH, "CWE-347",
       "SAML assertion signature validation off or absent",
       "Require signed assertions (WantAssertionsSigned) and validate the "
       "signature against the IdP metadata certificate; reject unsigned "
       "or invalidly signed assertions.")
_check("saml", "assertion_encryption_absent", Severity.MEDIUM, "CWE-311",
       "SAML assertion encryption absent",
       "Encrypt assertions to the SP certificate so attributes are not "
       "exposed in browser POST bodies and logs.")
_check("saml", "nameid_persistent", Severity.LOW, "CWE-359",
       "SAML persistent NameID format (cross-SP correlation)",
       "Prefer transient NameID; persistent identifiers let services "
       "correlate the same user across SPs.")
_check("saml", "nameid_unspecified", Severity.LOW, "CWE-359",
       "SAML unspecified NameID format",
       "Use an explicit NameID format (transient preferred) so identity "
       "semantics are not implementation-defined.")
_check("saml", "idp_initiated_allowed", Severity.MEDIUM, "CWE-862",
       "IdP-initiated (unsolicited) SAML SSO allowed",
       "Disable IdP-initiated SSO / unsolicited responses; require "
       "SP-initiated flows bound to an AuthnRequest (InResponseTo).")
_check("saml", "weak_signing_algorithm", Severity.MEDIUM, "CWE-327",
       "Weak SAML signing algorithm (SHA-1/MD5)",
       "Use RSA-SHA256 or stronger for SAML signatures and metadata.")
_check("saml", "metadata_cert_expired", Severity.HIGH, "CWE-295",
       "SAML metadata/signing certificate expired",
       "Roll the IdP signing certificate and republish metadata before "
       "expiry; expired certs break or weaken signature validation.")
_check("saml", "metadata_cert_expiring", Severity.MEDIUM, "CWE-295",
       "SAML metadata/signing certificate expiring soon",
       "Schedule certificate rollover and metadata republication now; "
       "test SPs against the new cert before the old one expires.")
_check("saml", "authn_request_unsigned", Severity.LOW, "CWE-347",
       "SAML AuthnRequests not signed",
       "Sign AuthnRequests so the IdP can authenticate the SP and reject "
       "forged requests.")
_check("saml", "metadata_no_signing_cert", Severity.MEDIUM, "CWE-295",
       "SAML metadata carries no signing certificate",
       "Publish metadata with the IdP signing KeyDescriptor/X509 "
       "certificate so SPs can validate assertion signatures.")
_check("saml", "private_key_in_config", Severity.HIGH, "CWE-798",
       "SAML private key present in provided config",
       "Remove private keys from config exports, store them in a "
       "keystore/HSM, and rotate any key that was exported.")
_check("oidc", "implicit_flow_enabled", Severity.MEDIUM, "CWE-359",
       "OIDC/OAuth implicit flow enabled",
       "Disable implicit flow; use authorization code with PKCE so "
       "tokens are not exposed in URLs/browser history.")
_check("oidc", "pkce_not_required", Severity.MEDIUM, "CWE-862",
       "PKCE not required for authorization code flow",
       "Require PKCE (S256) for all authorization-code clients, "
       "especially public/native/SPA clients.")
_check("oidc", "pkce_plain_method", Severity.LOW, "CWE-327",
       "PKCE plain code-challenge method allowed",
       "Allow only S256 code challenges; plain exposes the verifier "
       "equivalent in the authorization request.")
_check("oidc", "redirect_uri_wildcard", Severity.HIGH, "CWE-601",
       "Wildcard redirect URI registered",
       "Register exact redirect URIs only; wildcards let attackers "
       "steer authorization codes/tokens to attacker hosts.")
_check("oidc", "redirect_uri_http", Severity.MEDIUM, "CWE-319",
       "Plain-HTTP redirect URI registered",
       "Use HTTPS redirect URIs (loopback excepted for native apps) so "
       "codes are not sent in cleartext.")
_check("oidc", "access_token_lifetime_long", Severity.MEDIUM, "CWE-613",
       "Long access-token lifetime",
       "Keep access tokens short (<= 1 hour); rely on refresh-token "
       "rotation for session longevity.")
_check("oidc", "id_token_lifetime_long", Severity.LOW, "CWE-613",
       "Long ID-token lifetime",
       "Keep ID tokens short (<= 1 hour); they are authentication "
       "assertions, not session credentials.")
_check("oidc", "refresh_token_lifetime_long", Severity.MEDIUM, "CWE-613",
       "Long refresh-token lifetime",
       "Cap refresh-token lifetime (<= 30 days, shorter for sensitive "
       "apps) and bind it to device/session signals where possible.")
_check("oidc", "refresh_rotation_disabled", Severity.MEDIUM, "CWE-613",
       "Refresh-token rotation disabled",
       "Enable refresh-token rotation so each use issues a new token "
       "and replay of an old one is detectable.")
_check("oidc", "refresh_reuse_detection_disabled", Severity.MEDIUM,
       "CWE-613", "Refresh-token reuse detection disabled",
       "Enable automatic reuse detection: replay of a rotated refresh "
       "token should revoke the token family.")
_check("oidc", "client_secret_in_config", Severity.HIGH, "CWE-798",
       "OAuth client secret present in provided config",
       "Remove client secrets from config exports, reference them from "
       "a vault, and rotate any secret that was exported.")
_check("oidc", "public_client_with_secret", Severity.HIGH, "CWE-522",
       "Public OAuth client configured with a client secret",
       "Public clients cannot keep secrets: remove the secret and rely "
       "on PKCE; treat the exposed secret as compromised and rotate it.")
_check("mfa", "legacy_auth_enabled", Severity.HIGH, "CWE-308",
       "Legacy / basic authentication enabled",
       "Block legacy protocols (IMAP/POP3/SMTP AUTH/basic auth) which "
       "bypass MFA and conditional access.")
_check("mfa", "no_mfa_for_admins", Severity.HIGH, "CWE-308",
       "MFA not required for administrator accounts",
       "Require MFA (phishing-resistant for admins) via conditional "
       "access/security defaults for every privileged role.")
_check("ca", "no_conditional_access", Severity.HIGH, "CWE-862",
       "Conditional access disabled or no policies",
       "Enable conditional access with at least MFA-for-admins, "
       "legacy-auth block and risk/device policies enforced.")
_check("ca", "report_only_policy", Severity.MEDIUM, "CWE-862",
       "Conditional-access policy in report-only mode",
       "Move report-only policies to enforced once impact is reviewed; "
       "report-only provides logging, not protection.")
_check("ca", "break_glass_unmonitored", Severity.HIGH, "CWE-862",
       "Break-glass account excluded/unmonitored",
       "Keep break-glass accounts excluded from CA only with alerting "
       "on every use, strong unique credentials and regular review.")
_check("mfa", "phishing_resistant_coverage_low", Severity.MEDIUM,
       "CWE-308", "Phishing-resistant MFA coverage low or absent",
       "Roll out FIDO2/passkeys/Windows Hello/certificate-based auth, "
       "prioritising admins and high-risk users.")
_check("mfa", "push_without_number_matching", Severity.MEDIUM, "CWE-308",
       "Push MFA without number matching",
       "Enable number matching (and app/context display) on push MFA "
       "to resist MFA-fatigue approval attacks.")
_check("mfa", "sms_voice_only", Severity.MEDIUM, "CWE-308",
       "Only SMS/voice MFA methods available",
       "Offer authenticator-app/FIDO2 methods; SMS/voice are "
       "interceptable (SIM swap, SS7) and should be a fallback only.")
_check("federation", "guest_access_broad", Severity.MEDIUM, "CWE-284",
       "Guest/external access broadly open",
       "Restrict guest invitations to allowlisted domains and approved "
       "inviters; review existing guests regularly.")
_check("federation", "cross_tenant_sync", Severity.MEDIUM, "CWE-284",
       "Cross-tenant synchronisation enabled",
       "Disable cross-tenant sync unless required; if required, scope "
       "it to named tenants/groups and audit provisioned users.")
_check("federation", "any_idp_trusted", Severity.HIGH, "CWE-862",
       "Any external identity provider trusted",
       "Trust only named federation partners with pinned metadata/"
       "certificates; never accept assertions from arbitrary IdPs.")
_check("scim", "token_broad_scope", Severity.HIGH, "CWE-732",
       "SCIM token with broad/full scope",
       "Scope SCIM tokens to the single target application's "
       "provisioning operations only.")
_check("scim", "token_long_lived", Severity.MEDIUM, "CWE-613",
       "Long-lived or non-expiring SCIM token",
       "Expire SCIM tokens within a year and rotate them on a "
       "schedule; prefer short-lived client-credential flows.")
_check("scim", "token_in_config", Severity.HIGH, "CWE-798",
       "SCIM token present in provided config",
       "Remove SCIM tokens from config exports, reference them from a "
       "vault, and rotate any token that was exported.")
_check("scim", "deprovisioning_disabled", Severity.HIGH, "CWE-862",
       "SCIM deprovisioning disabled",
       "Enable deprovisioning so disabled/departed users lose access "
       "in downstream applications automatically.")
_check("scim", "deprovisioning_lag", Severity.MEDIUM, "CWE-862",
       "SCIM deprovisioning/sync lag over 24 hours",
       "Sync/deprovision at least daily (ideally near-real-time) so "
       "departed users do not retain access for days.")
_check("roles", "standing_privileged_assignment", Severity.MEDIUM,
       "CWE-732", "Standing (permanent) privileged role assignment",
       "Make privileged assignments eligible via PIM/JIT with "
       "approval, MFA and time bounds instead of permanent.")
_check("roles", "role_assignable_group", Severity.MEDIUM, "CWE-732",
       "Role-assignable group present",
       "Limit role-assignable groups, protect their membership "
       "changes with approval/alerting, and review members often.")
_check("roles", "too_many_global_admins", Severity.MEDIUM, "CWE-732",
       "Excessive number of global administrators",
       "Keep global admins to a small named set (<= 5); delegate "
       "scoped admin roles for day-to-day work.")
_check("consent", "user_consent_unrestricted", Severity.MEDIUM, "CWE-862",
       "Users can consent to arbitrary applications",
       "Restrict user consent to verified publishers/low-risk scopes "
       "and route everything else through admin consent.")
_check("consent", "user_consent_high_privilege_scopes", Severity.HIGH,
       "CWE-862", "User consent possible for high-privilege scopes",
       "Require admin consent for high-privilege scopes such as "
       "Mail.ReadWrite/Files.ReadWrite.All; audit existing grants.")
_check("consent", "admin_consent_workflow_disabled", Severity.MEDIUM,
       "CWE-862", "Admin consent workflow disabled or absent",
       "Enable the admin consent workflow so user consent requests "
       "are reviewed instead of self-approved.")
_check("password", "policy_weak", Severity.MEDIUM, "CWE-521",
       "Weak password minimum length",
       "Require at least 12-14 characters (long passphrases) with "
       "banned-password screening and MFA.")
_check("password", "complexity_disabled", Severity.LOW, "CWE-521",
       "Password complexity requirements disabled",
       "Prefer length plus banned-password screening; if complexity "
       "is off, ensure length and screening compensate.")
_check("password", "banned_passwords_disabled", Severity.MEDIUM, "CWE-521",
       "Banned/common password protection disabled or absent",
       "Enable banned-password lists (global + custom org terms) to "
       "block predictable passwords.")
_check("password", "smart_lockout_disabled", Severity.MEDIUM, "CWE-307",
       "Smart lockout disabled or absent",
       "Enable smart lockout / throttling to slow password spraying "
       "without locking out legitimate users.")

CHECK_IDS = tuple(sorted(_CATALOG))

# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w.-]{0,48}?(?:password|passwd|pwd|passphrase|secret|"
    r"token|api[_-]?key|private[_-]?key)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_CERT_RE = re.compile(r"(?is)<X509Certificate>.*?</X509Certificate>")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secrets from a snippet and bound its length."""
    text = str(value or "")[:65536]
    text = _CERT_RE.sub("<X509Certificate>[redacted]</X509Certificate>", text)
    text = _BEARER_RE.sub(r"\1 [redacted]", text)
    text = _SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    return _forensics_redact(text, max_chars)


_PLACEHOLDERS = {
    "", "none", "null", "redacted", "[redacted]", "***", "set",
    "configured", "required", "true", "false", "yes", "no", "on", "off",
    "example", "changeme", "change-me", "placeholder", "n/a", "na",
    "vault", "keyvault", "secretmanager",
}


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'").lower()
    if v in _PLACEHOLDERS or len(v) < 4:
        return True
    return v.startswith(("vault://", "vault:", "env:", "${", "{{", "<",
                         "ref:", "reference:", "kv://", "arn:aws:secrets",
                         "projects/")) or "reference" in v


# --------------------------------------------------------------------------
# Input normalisation: dict / JSON / YAML-ish / XML text -> key=value lines
# --------------------------------------------------------------------------

@dataclass
class _Line:
    source: str
    no: int
    text: str
    path: str = ""      # flattened key path, "" for raw text/XML lines
    key: str = ""       # normalised last key segment
    value: str = ""     # raw value after = or :
    parents: Tuple[str, ...] = ()

    @property
    def path_norm(self) -> str:
        return _norm(self.path)

    @property
    def value_norm(self) -> str:
        return self.value.strip().strip("\"'").lower()


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _flatten(data: Any, prefix: str, out: List[str], budget: List[int],
             _depth: int = 0) -> None:
    if budget[0] <= 0 or _depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        if not data and prefix:
            out.append(f"{prefix} = {{}}")
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, _depth + 1)
    elif isinstance(data, (list, tuple)):
        if not data and prefix:
            out.append(f"{prefix} = []")
        for idx, val in enumerate(list(data)[:2000]):
            _flatten(val, f"{prefix}[{idx}]"[:512], out, budget, _depth + 1)
    elif isinstance(data, str):
        if "\n" in data:
            out.extend(data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES])
        elif prefix:
            out.append(f"{prefix} = {data}")
        else:
            out.append(data)
    elif isinstance(data, bool):
        out.append(f"{prefix} = {str(data).lower()}")
    elif data is None:
        out.append(f"{prefix} = none")
    elif isinstance(data, (int, float)):
        out.append(f"{prefix} = {data}")
    else:
        try:
            out.append(f"{prefix} = {data}")
        except Exception:  # pragma: no cover - exotic objects
            out.append(f"{prefix} = <unprintable>")


_DOC_KEYS = {"docs", "doc", "documentation", "description", "notes", "note",
             "comment", "comments", "help", "example", "examples",
             "readme", "displayname", "friendlyname"}


def _parse_line(source: str, no: int, raw: str,
                inherited_key: str) -> Optional[_Line]:
    text = raw[:MAX_LINE_CHARS].rstrip()
    stripped = text.strip()
    if not stripped or stripped.startswith(("#", ";", "//")):
        return None
    # YAML list item inherits the last mapping key: "- implicit"
    if stripped.startswith("- ") and inherited_key:
        value = stripped[2:].strip()
        return _Line(source, no, f"{inherited_key} = {value}",
                     path=inherited_key, key=_norm(inherited_key),
                     value=value)
    if " = " in text and not stripped.startswith("<"):
        path, _, value = text.partition(" = ")
        path = path.strip()
        segments = [re.sub(r"\[\d+\]$", "", s) for s in path.split(".")]
        return _Line(source, no, text, path=path,
                     key=_norm(segments[-1]) if segments else "",
                     value=value.strip(),
                     parents=tuple(_norm(s) for s in segments[:-1]))
    # YAML-ish "key: value" (not a URL, not XML)
    m = re.match(r"^([A-Za-z][\w .-]{0,80}?)\s*:\s*(.*)$", stripped)
    if m and not stripped.startswith("<") and "://" not in stripped[:40]:
        key_raw, value = m.group(1).strip(), m.group(2).strip()
        return _Line(source, no, text, path=key_raw, key=_norm(key_raw),
                     value=value)
    return _Line(source, no, text)


def _to_lines(data: Any, source: str) -> Tuple[List[_Line], List[str]]:
    errors: List[str] = []
    raw: List[str] = []
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data[:MAX_FILE_BYTES]).decode("utf-8", "ignore")
    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES].strip()
        doc = None
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
        if isinstance(doc, (dict, list)):
            _flatten(doc, "", raw, [MAX_FLATTEN_NODES])
        else:
            raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
    elif isinstance(data, (dict, list, tuple)):
        _flatten(data, "", raw, [MAX_FLATTEN_NODES])
    else:
        errors.append(f"unsupported identity_sso input: "
                      f"{type(data).__name__}")
        return [], errors
    lines: List[_Line] = []
    inherited = ""
    for idx, item in enumerate(raw[:MAX_LINES], start=1):
        stripped = str(item).strip()
        # track YAML parent key ("grantTypes:" then "- implicit")
        m = re.match(r"^([A-Za-z][\w.-]{0,80})\s*:\s*$", stripped)
        if m:
            inherited = m.group(1)
        line = _parse_line(source, idx, str(item), inherited)
        if line is not None:
            lines.append(line)
    return lines, errors


# --------------------------------------------------------------------------
# Value helpers
# --------------------------------------------------------------------------

_OFF = {"false", "off", "disabled", "disable", "no", "none", "never",
        "notset", "unset", "notconfigured", "notrequired", "0", "[]",
        "{}", "absent", "missing"}
_ON = {"true", "on", "enabled", "enable", "yes", "allowed", "allow",
       "required", "require", "1", "enforced", "active"}


def _is_off(line: _Line) -> bool:
    return _norm(line.value) in _OFF or line.value_norm in _OFF


def _is_on(line: _Line) -> bool:
    return _norm(line.value) in _ON or line.value_norm in _ON


def _number(value: str) -> Optional[float]:
    m = re.search(r"-?\d+(?:\.\d+)?", value or "")
    return float(m.group(0)) if m else None


def _duration_seconds(line: _Line) -> Optional[float]:
    """Duration from value units / ISO-8601 / key suffix; plain = seconds."""
    v = line.value_norm
    if v in ("never", "noexpiry", "none", "unlimited", "infinite"):
        return float("inf")
    m = re.fullmatch(r"p(?:(\d+(?:\.\d+)?)d)?(?:t(?:(\d+(?:\.\d+)?)h)?"
                     r"(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s)?)?", v)
    if m and any(m.groups()):
        d, h, mi, s = (float(g or 0) for g in m.groups())
        return d * 86400 + h * 3600 + mi * 60 + s
    m = re.fullmatch(r"(\d+):(\d{2}):(\d{2})", v)
    if m:
        h, mi, sec = (int(g) for g in m.groups())
        return h * 3600 + mi * 60 + sec
    num = _number(v)
    if num is None:
        return None
    if re.search(r"\b(days?|d)\b", v) or v.endswith("d"):
        return num * 86400
    if re.search(r"\b(hours?|hrs?|h)\b", v):
        return num * 3600
    if re.search(r"\b(minutes?|mins?|m)\b", v):
        return num * 60
    if re.search(r"\b(weeks?|w)\b", v):
        return num * 7 * 86400
    if re.search(r"\b(years?|y)\b", v):
        return num * 365 * 86400
    key = line.key
    if key.endswith(("days", "day")):
        return num * 86400
    if key.endswith(("hours", "hour", "hrs")):
        return num * 3600
    if key.endswith(("minutes", "minute", "mins")):
        return num * 60
    if key.endswith(("weeks", "week")):
        return num * 7 * 86400
    return num  # seconds (OAuth convention for plain lifetimes)


def _parse_date(value: str) -> Optional[datetime]:
    text = (value or "").strip().strip("\"'")
    m = re.search(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?"
                  r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?", text)
    if not m:
        return None
    raw = m.group(0).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _tokens(value: str) -> List[str]:
    return [t.strip().strip("\"'[]").lower()
            for t in re.split(r"[\s,;]+", value or "") if t.strip()]


_HIGH_PRIV_SCOPES = {
    "mail.readwrite", "mail.send", "files.readwrite.all",
    "sites.readwrite.all", "directory.readwrite.all",
    "rolemanagement.readwrite.directory", "application.readwrite.all",
    "full_access_as_user", "user.readwrite.all", "group.readwrite.all",
    "mailboxsettings.readwrite", "calendars.readwrite",
    "https://graph.microsoft.com/mail.readwrite",
}
_PHISHING_RESISTANT = {"fido2", "webauthn", "passkey", "passkeys",
                       "windowshello", "windowshelloforbusiness",
                       "certificatebased", "certificatebasedauth",
                       "securitykey", "platformcredential"}


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

class _Analyzer:
    def __init__(self, lines: List[_Line]) -> None:
        # documentation/description lines never drive findings
        self.lines = [ln for ln in lines if ln.key not in _DOC_KEYS]
        self.doc = "\n".join(ln.text for ln in self.lines).lower()
        self.doc_norm = _norm(self.doc)
        self.findings: List[Finding] = []
        self.fired: Set[str] = set()
        # context flags for absence checks
        self.saml_config_lines = 0
        self.saml_sig_mention = False
        self.saml_enc_mention = False
        self.discovery = False
        self.pkce_mention = False
        self.ca_enabled_policy = False
        self.ca_admin_targeted = False
        self.ca_mfa_grant = False
        self.password_policy = False
        self.banned_mention = False
        self.lockout_mention = False
        self.consent_section = False
        self.admin_consent_mention = False
        self.scim_present = False
        self.deprovision_mention = False
        self.refresh_present = False
        self.rotation_mention = False
        self.push_present = False
        self.number_matching_mention = False
        self.break_glass_present = False
        self.break_glass_monitored = False
        self.break_glass_monitor_off: Optional[_Line] = None
        self.user_consent_allowed = False
        self.high_priv_scope_line: Optional[_Line] = None
        self.method_groups: Dict[str, Set[str]] = {}
        self.pkce_methods: Set[str] = set()
        self.pkce_plain_line: Optional[_Line] = None
        self.secret_groups: Dict[str, _Line] = {}
        self.public_groups: Dict[str, _Line] = {}
        self.areas: Set[str] = set()

    def fire(self, check_id: str, line: Optional[_Line],
             confidence: str = "LIKELY", evidence: str = "",
             severity: Optional[Severity] = None,
             detail: str = "") -> None:
        area, sev, cwe, title, remediation = _CATALOG[check_id]
        self.fired.add(check_id)
        self.areas.add(area)
        ev = evidence or (line.text if line else "")
        desc = title + (f" -- {detail}" if detail else "") + \
            " (observed in provided export; not live-verified)."
        if confidence == "POSSIBLE":
            desc += " Absence-based: a partial export may explain it."
        self.findings.append(Finding(
            severity=severity or sev, category=CATEGORY, title=title,
            description=desc[:600], evidence=redact_text(ev),
            file_path=(line.source if line else "")[:300],
            line_number=line.no if line else 0,
            confidence=confidence,
            metadata={"tier": TIER, "mode_lane": CATEGORY,
                      "check_id": check_id, "kind": check_id,
                      "area": area, "cwe": cwe,
                      "source": line.source if line else "",
                      "line": line.no if line else 0},
            tier=TIER, remediation=remediation))

    # -- per-line direct checks -------------------------------------------
    def run(self) -> List[Finding]:
        for line in self.lines:
            self._line(line)
        self._absence()
        return self.findings

    def _line(self, ln: _Line) -> None:
        key, path, val = ln.key, ln.path_norm, ln.value_norm
        text_low = ln.text.lower()
        group = ln.path.rsplit(".", 1)[0] if "." in ln.path else ""

        # area presence (for summary)
        for area, markers in (
                ("saml", ("saml", "entitydescriptor", "nameid")),
                ("oidc", ("oidc", "oauth", "granttype", "redirecturi",
                          "authorizationendpoint", "pkce")),
                ("mfa", ("mfa", "multifactor", "legacyauth")),
                ("ca", ("conditionalaccess", "capolic", "breakglass")),
                ("federation", ("guest", "federation", "crosstenant")),
                ("scim", ("scim",)),
                ("roles", ("roleassignment", "assignabletorole", "pim")),
                ("consent", ("consent",)),
                ("password", ("password", "smartlockout"))):
            if any(m in path or m in _norm(text_low) for m in markers):
                self.areas.add(area)

        self._saml(ln, key, path, val, text_low)
        self._oidc(ln, key, path, val, group)
        self._mfa_ca(ln, key, path, val)
        self._federation_scim(ln, key, path, val)
        self._roles_consent_password(ln, key, path, val)

    def _saml(self, ln: _Line, key: str, path: str, val: str,
              text_low: str) -> None:
        is_xml = ln.text.lstrip().startswith("<")
        if not is_xml and ("saml" in path or key in (
                "entityid", "acsurl", "assertionconsumerserviceurl",
                "nameidformat", "wantassertionssigned")):
            self.saml_config_lines += 1
        if any(k in key for k in ("wantassertionssigned", "signassertions",
                                  "requiresignedassertions",
                                  "validatesignature",
                                  "signaturevalidation",
                                  "signedassertionsrequired",
                                  "assertionsigned")):
            self.saml_sig_mention = True
            if _is_off(ln):
                self.fire("identity_sso.saml.unsigned_assertions", ln)
        if key == "signature" and "assertion" in path:
            self.saml_sig_mention = True
            if _is_off(ln):
                self.fire("identity_sso.saml.unsigned_assertions", ln)
        if key in ("encrypt", "encryption") and "saml" in path:
            self.saml_enc_mention = True
            if _is_off(ln):
                self.fire("identity_sso.saml.assertion_encryption_absent",
                          ln)
        if key in ("allowunsignedassertions", "acceptunsignedassertions") \
                and _is_on(ln):
            self.saml_sig_mention = True
            self.fire("identity_sso.saml.unsigned_assertions", ln)
        m = re.search(r"wantassertionssigned\s*=\s*[\"'](false|0)[\"']",
                      text_low)
        if m:
            self.saml_sig_mention = True
            self.fire("identity_sso.saml.unsigned_assertions", ln)
        if any(k in key for k in ("encryptassertions", "assertionencryption",
                                  "encryptedassertions",
                                  "encryptionalgorithm")):
            self.saml_enc_mention = True
            if _is_off(ln) or val in ("none", "disabled"):
                self.fire("identity_sso.saml.assertion_encryption_absent", ln)
        if "nameid" in key or "nameid-format" in text_low:
            if "persistent" in val or "nameid-format:persistent" in text_low:
                self.fire("identity_sso.saml.nameid_persistent", ln)
            if "unspecified" in val or \
                    "nameid-format:unspecified" in text_low:
                self.fire("identity_sso.saml.nameid_unspecified", ln)
        if any(k in key for k in ("idpinitiated", "unsolicitedresponse",
                                  "allowunsolicited")) and _is_on(ln):
            self.fire("identity_sso.saml.idp_initiated_allowed", ln)
        if ("signaturealgorithm" in key or "signingalgorithm" in key
                or "signaturemethod" in text_low) and re.search(
                r"(rsa-sha1|dsa-sha1|sha1withrsa|md5withrsa|#sha1\b|"
                r"\bsha1\b|\bmd5\b)", val + " " + text_low):
            if "sha256" not in val and "sha384" not in val \
                    and "sha512" not in val:
                self.fire("identity_sso.saml.weak_signing_algorithm", ln)
        if any(k in key for k in ("wantauthnrequestssigned",
                                  "authnrequestssigned",
                                  "signauthnrequests")) and _is_off(ln):
            self.fire("identity_sso.saml.authn_request_unsigned", ln)
        m = re.search(r"wantauthnrequestssigned\s*=\s*[\"'](false|0)[\"']",
                      text_low)
        if m:
            self.fire("identity_sso.saml.authn_request_unsigned", ln)
        # certificate expiry: keyed fields and metadata validUntil
        expiry_val = ""
        if any(k in key for k in ("certexpir", "certificateexpir",
                                  "notafter", "validuntil",
                                  "signingcertexpir", "metadatavaliduntil")):
            expiry_val = ln.value
        else:
            m = re.search(r"validuntil\s*=\s*[\"']([^\"']+)[\"']", text_low)
            if m:
                expiry_val = m.group(1)
        if expiry_val:
            dt = _parse_date(expiry_val)
            if dt is not None:
                now = datetime.now(timezone.utc)
                if dt < now:
                    self.fire("identity_sso.saml.metadata_cert_expired", ln,
                              detail=f"expiry {dt.date().isoformat()}")
                elif dt < now + timedelta(days=30):
                    self.fire("identity_sso.saml.metadata_cert_expiring", ln,
                              detail=f"expiry {dt.date().isoformat()}")
        if "privatekey" in key and not _is_placeholder(ln.value) \
                and "reference" not in key:
            self.fire("identity_sso.saml.private_key_in_config", ln,
                      evidence=f"{ln.path} = [redacted]")

    def _oidc(self, ln: _Line, key: str, path: str, val: str,
              group: str) -> None:
        if key in ("issuer", "authorizationendpoint", "tokenendpoint",
                   "jwksuri"):
            self.discovery = True
        if "pkce" in key or "codechallenge" in key:
            self.pkce_mention = True
        # implicit flow
        if key in ("granttypes", "granttype", "responsetypes",
                   "responsetype"):
            toks = _tokens(val)
            if "implicit" in toks or "token" in toks or \
                    ("id_token" in toks and len(toks) > 1):
                self.fire("identity_sso.oidc.implicit_flow_enabled", ln)
        if key in ("granttypessupported", "responsetypessupported"):
            self.discovery = True
            toks = _tokens(val)
            if "implicit" in toks or "token" in toks:
                self.fire("identity_sso.oidc.implicit_flow_enabled", ln,
                          confidence="POSSIBLE", severity=Severity.LOW,
                          detail="listed in discovery supported types")
        if any(k in key for k in ("implicitflowenabled", "allowimplicit",
                                  "implicitflowallowed")) and _is_on(ln):
            self.fire("identity_sso.oidc.implicit_flow_enabled", ln)
        # PKCE
        if any(k in key for k in ("pkcerequired", "requirepkce",
                                  "requirecodechallenge",
                                  "pkceenforced")) and _is_off(ln):
            self.fire("identity_sso.oidc.pkce_not_required", ln)
        if "codechallengemethods" in key:
            if _is_off(ln):
                self.fire("identity_sso.oidc.pkce_not_required", ln)
            for tok in _tokens(val):
                self.pkce_methods.add(_norm(tok))
                if _norm(tok) == "plain":
                    self.pkce_plain_line = ln
        # redirect URIs
        if any(k in key for k in ("redirecturi", "callbackurl",
                                  "postlogoutredirecturi")):
            for url in re.findall(r"https?://[^\s\"',\]]+", ln.value):
                if "*" in url:
                    self.fire("identity_sso.oidc.redirect_uri_wildcard", ln)
                host = re.sub(r"^https?://", "", url).split("/")[0] \
                    .split(":")[0].lower()
                if url.lower().startswith("http://") and host not in (
                        "localhost", "127.0.0.1", "[::1]", "::1"):
                    self.fire("identity_sso.oidc.redirect_uri_http", ln)
            if "*" in val and "://" not in val:
                self.fire("identity_sso.oidc.redirect_uri_wildcard", ln)
        # token lifetimes
        if key == "tokenlifetime" and "refresh" not in path \
                and "idtoken" not in path:
            secs = _duration_seconds(ln)
            if secs is not None and secs > 3600:
                self.fire("identity_sso.oidc.access_token_lifetime_long", ln,
                          detail=f"lifetime ~{int(secs)}s")
        if "accesstoken" in key and any(
                k in key for k in ("lifetime", "expires", "expiry",
                                   "duration", "ttl", "validity")):
            secs = _duration_seconds(ln)
            if secs is not None and secs > 3600:
                self.fire("identity_sso.oidc.access_token_lifetime_long", ln,
                          detail=f"lifetime ~{int(secs)}s")
        if "idtoken" in key and any(
                k in key for k in ("lifetime", "expires", "expiry",
                                   "duration", "ttl", "validity")):
            secs = _duration_seconds(ln)
            if secs is not None and secs > 3600:
                self.fire("identity_sso.oidc.id_token_lifetime_long", ln)
        if "refreshtoken" in key or ("refreshtoken" in path and key in (
                "lifetime", "expires", "expiry", "duration", "ttl")):
            self.refresh_present = True
            if any(k in key for k in ("lifetime", "expires", "expiry",
                                      "duration", "ttl", "validity")):
                secs = _duration_seconds(ln)
                if secs is not None and secs > 30 * 86400:
                    self.fire(
                        "identity_sso.oidc.refresh_token_lifetime_long", ln,
                        detail=f"lifetime ~{int(secs // 86400)}d")
        if "rotation" in key and ("refresh" in path or "refresh" in key
                                  or "oidc" in path or "oauth" in path):
            self.rotation_mention = True
            if _is_off(ln):
                self.fire("identity_sso.oidc.refresh_rotation_disabled", ln)
        if key == "rotationtype":
            self.rotation_mention = True
            if _norm(val) in ("nonrotating", "none", "disabled", "off"):
                self.fire("identity_sso.oidc.refresh_rotation_disabled", ln)
        if "reuse" in key and "detection" in key and _is_off(ln):
            self.fire(
                "identity_sso.oidc.refresh_reuse_detection_disabled", ln)
        # client secret / public client
        if key in ("clientsecret", "appsecret", "secret", "secrettext",
                   "clientsecretvalue") and "reference" not in key \
                and not _is_placeholder(ln.value):
            self.secret_groups[group] = ln
            self.fire("identity_sso.oidc.client_secret_in_config", ln,
                      evidence=f"{ln.path or key} = [redacted]")
        if (key in ("publicclient", "ispublicclient") and _is_on(ln)) or \
                (key in ("clienttype", "applicationtype")
                 and val in ("public", "spa", "native", "browser")) or \
                (key == "tokenendpointauthmethod" and val == "none"):
            self.public_groups[group] = ln

    def _mfa_ca(self, ln: _Line, key: str, path: str, val: str) -> None:
        blocked = any(k in key for k in ("block", "deny", "disallow",
                                         "disabledprotocols"))
        if not blocked and any(k in key for k in (
                "legacyauthenabled", "allowlegacyauth", "legacyauthallowed",
                "basicauthenabled", "allowbasicauth",
                "legacyprotocolsenabled")) and _is_on(ln):
            self.fire("identity_sso.mfa.legacy_auth_enabled", ln)
        if not blocked and key in ("allowedprotocols", "enabledprotocols",
                                   "authenticationprotocols",
                                   "legacyprotocols"):
            if set(_tokens(val)) & {"imap", "pop3", "smtpauth", "smtp",
                                    "basic", "basicauth", "mapi", "ews"}:
                self.fire("identity_sso.mfa.legacy_auth_enabled", ln)
        if any(k in key for k in ("requiremfaforadmins", "adminmfarequired",
                                  "mfaforadmins", "requiremfaadmin",
                                  "adminmfaenabled")) and _is_off(ln):
            self.fire("identity_sso.mfa.no_mfa_for_admins", ln)
        # conditional access presence / state
        if key in ("conditionalaccessenabled", "conditionalaccess") \
                and _is_off(ln):
            self.fire("identity_sso.ca.no_conditional_access", ln)
        if key in ("conditionalaccesspolicies", "capolicies",
                   "conditionalaccesspolicycount", "capolicycount") \
                and (_is_off(ln) or val in ("0", "[]", "none")):
            self.fire("identity_sso.ca.no_conditional_access", ln)
        if key in ("state", "status", "mode", "policystate") and val in (
                "reportonly", "report-only",
                "enabledforreportingbutnotenforced", "auditonly") \
                and ("polic" in path or "conditionalaccess" in path
                     or "ca" in ln.parents):
            self.fire("identity_sso.ca.report_only_policy", ln)
        if key in ("state", "status", "policystate") and _is_on(ln) \
                and ("polic" in path or "conditionalaccess" in path):
            self.ca_enabled_policy = True
        if "includeroles" in key or "targetroles" in key or \
                ("admin" in val and "role" in key):
            if "admin" in val:
                self.ca_admin_targeted = True
        if "grantcontrol" in path or "builtincontrols" in key:
            if "mfa" in _tokens(val) or val == "mfa":
                self.ca_mfa_grant = True
        if key in ("requiremfa", "mfarequired") and _is_on(ln):
            self.ca_mfa_grant = True
        # break-glass
        if "breakglass" in path or "breakglass" in key:
            self.break_glass_present = True
            if any(k in key for k in ("monitor", "alert", "watch")):
                if _is_on(ln):
                    self.break_glass_monitored = True
                elif _is_off(ln):
                    self.break_glass_monitor_off = ln
        # phishing-resistant coverage
        if "phishingresistant" in key and any(
                k in key for k in ("coverage", "percent", "ratio",
                                   "fraction", "adoption")):
            num = _number(val)
            if num is not None:
                pct = num * 100 if ("ratio" in key or "fraction" in key) \
                    and num <= 1 else num
                if pct < 50:
                    self.fire(
                        "identity_sso.mfa.phishing_resistant_coverage_low",
                        ln, detail=f"coverage {pct:g}%")
        # MFA methods
        if key in ("allowedmethods", "mfamethods", "authenticationmethods",
                   "authmethods", "allowedmfamethods", "methods") and \
                any(m in path for m in ("mfa", "auth", "method")):
            grp = ln.path.rsplit(".", 1)[0] if "." in ln.path else ""
            toks = {_norm(t) for t in _tokens(val)}
            self.method_groups.setdefault(grp, set()).update(toks)
            if "push" in toks:
                self.push_present = True
        if key in ("pushenabled", "pushmfaenabled", "pushnotifications") \
                and _is_on(ln):
            self.push_present = True
        if "numbermatching" in key:
            self.number_matching_mention = True
            if _is_off(ln):
                self.fire("identity_sso.mfa.push_without_number_matching",
                          ln)
        if key in ("smsonly", "smsvoiceonly") and _is_on(ln):
            self.fire("identity_sso.mfa.sms_voice_only", ln)

    def _federation_scim(self, ln: _Line, key: str, path: str,
                         val: str) -> None:
        broad = {"anyone", "everyone", "all", "anydomain", "anydomains",
                 "unrestricted", "open", "any", "anyuser", "public"}
        if any(k in key for k in ("guestaccess", "guestinvite",
                                  "allowinvitesfrom", "externalaccess",
                                  "guestusers", "externalcollaboration")) \
                and _norm(val) in {_norm(b) for b in broad}:
            self.fire("identity_sso.federation.guest_access_broad", ln)
        if "crosstenantsync" in key and _is_on(ln):
            self.fire("identity_sso.federation.cross_tenant_sync", ln)
        if any(k in key for k in ("allowanyexternalidp", "allowanyidp",
                                  "anyidptrusted", "externalidps",
                                  "trustedidps")) and (
                _is_on(ln) or _norm(val) in ("any", "all", "anyidp")):
            self.fire("identity_sso.federation.any_idp_trusted", ln)
        # SCIM
        if "scim" in path or "scim" in key:
            self.scim_present = True
            if key in ("scope", "scopes", "permissions", "tokenscope"):
                toks = set(_tokens(val))
                if toks & {"*", "full", "admin", "all", "fullaccess",
                           "readwrite.all", "scim:full", "write:all"}:
                    self.fire("identity_sso.scim.token_broad_scope", ln)
            if "token" in key and any(k in key for k in (
                    "lifetime", "expires", "expiry", "duration", "ttl")):
                secs = _duration_seconds(ln)
                if secs is not None and secs > 365 * 86400:
                    self.fire("identity_sso.scim.token_long_lived", ln)
                else:
                    dt = _parse_date(ln.value)
                    if dt is not None and dt > datetime.now(timezone.utc) \
                            + timedelta(days=365):
                        self.fire("identity_sso.scim.token_long_lived", ln)
            if key in ("token", "accesstoken", "apitoken", "bearertoken") \
                    and not _is_placeholder(ln.value):
                self.fire("identity_sso.scim.token_in_config", ln,
                          evidence=f"{ln.path or key} = [redacted]")
        if any(k in key for k in ("deprovision", "deleteondisable",
                                  "removeontermination",
                                  "disableondisable")):
            self.deprovision_mention = True
            if _is_off(ln):
                self.fire("identity_sso.scim.deprovisioning_disabled", ln)
            elif any(k in key for k in ("lag", "delay", "interval")):
                secs = _duration_seconds(ln)
                if secs is not None and secs > 24 * 3600:
                    self.fire("identity_sso.scim.deprovisioning_lag", ln,
                              detail=f"lag ~{int(secs // 3600)}h")
        if key in ("syncintervalhours", "provisioningintervalhours",
                   "syncinterval", "provisioninginterval") \
                and "scim" in path:
            secs = _duration_seconds(ln)
            if secs is not None and secs > 24 * 3600:
                self.fire("identity_sso.scim.deprovisioning_lag", ln)

    def _roles_consent_password(self, ln: _Line, key: str, path: str,
                                val: str) -> None:
        if key in ("assignmenttype", "assignment", "roletype") and \
                _norm(val) in ("permanent", "standing", "direct",
                               "permanentlyassigned"):
            self.fire("identity_sso.roles.standing_privileged_assignment",
                      ln)
        if key in ("pimrequired", "jitrequired", "pimenabled") \
                and _is_off(ln) and ("role" in path or "pim" in path
                                     or "privileged" in path):
            self.fire("identity_sso.roles.standing_privileged_assignment",
                      ln)
        if key in ("isassignabletorole", "assignabletorole",
                   "roleassignable") and _is_on(ln):
            self.fire("identity_sso.roles.role_assignable_group", ln)
        if any(k in key for k in ("globaladmincount",
                                  "privilegedadmincount",
                                  "superadmincount")):
            num = _number(val)
            if num is not None and num > 5:
                self.fire("identity_sso.roles.too_many_global_admins", ln,
                          detail=f"count {int(num)}")
        # consent
        if "consent" in path or "consent" in key:
            self.consent_section = True
        if key in ("allowuserconsent", "userconsentallowed",
                   "canuserconsent", "userconsent") and _is_on(ln):
            self.user_consent_allowed = True
            self.fire("identity_sso.consent.user_consent_unrestricted", ln)
        if key in ("userconsentpolicy", "consentpolicy") and _norm(val) in (
                "allowall", "unrestricted", "anyapp", "allusers",
                "allowuserconsent", "userscanconsenttoanyapp"):
            self.user_consent_allowed = True
            self.fire("identity_sso.consent.user_consent_unrestricted", ln)
        if "scope" in key or "permission" in key:
            for tok in _tokens(val):
                if tok in _HIGH_PRIV_SCOPES and (
                        "userconsent" in path or "consent" in path
                        or self.user_consent_allowed):
                    self.high_priv_scope_line = \
                        self.high_priv_scope_line or ln
        if "adminconsent" in key:
            self.admin_consent_mention = True
            if _is_off(ln):
                self.fire(
                    "identity_sso.consent.admin_consent_workflow_disabled",
                    ln)
        # password policy
        if "password" in path or "password" in key:
            self.password_policy = True
        if key in ("minlength", "passwordminlength", "minpasswordlength",
                   "minimumlength") and "password" in path:
            num = _number(val)
            if num is not None and num < 12:
                self.fire("identity_sso.password.policy_weak", ln,
                          severity=Severity.HIGH if num < 8 else None,
                          detail=f"minLength {int(num)}")
        if any(k in key for k in ("complexityrequired",
                                  "passwordcomplexity",
                                  "requirecomplexity")) and _is_off(ln):
            self.fire("identity_sso.password.complexity_disabled", ln)
        if "bannedpassword" in key or "passwordprotection" in key:
            self.banned_mention = True
            if _is_off(ln):
                self.fire("identity_sso.password.banned_passwords_disabled",
                          ln)
        if "smartlockout" in key or "lockoutthreshold" in key:
            self.lockout_mention = True
            if _is_off(ln) or val in ("0", "none"):
                self.fire("identity_sso.password.smart_lockout_disabled", ln)

    # -- absence / cross-line checks (POSSIBLE) ---------------------------
    def _absence(self) -> None:
        first = self.lines[0] if self.lines else None
        # public client + secret (same client group, or whole doc)
        for grp, secret_line in self.secret_groups.items():
            if grp in self.public_groups or (
                    self.public_groups and grp == ""):
                self.fire("identity_sso.oidc.public_client_with_secret",
                          secret_line,
                          evidence=f"{secret_line.path} = [redacted] "
                                   f"(public client)")
                break
        if self.pkce_plain_line is not None \
                and "s256" not in self.pkce_methods:
            self.fire("identity_sso.oidc.pkce_plain_method",
                      self.pkce_plain_line)
        # SMS/voice-only method groups
        for grp, methods in self.method_groups.items():
            if methods and methods <= {"sms", "voice", "phone",
                                       "textmessage", "phonecall"}:
                self.fire("identity_sso.mfa.sms_voice_only", first,
                          evidence=f"mfa methods = {sorted(methods)}")
                break
        # high-privilege user-consent scopes
        if self.high_priv_scope_line is not None and (
                self.user_consent_allowed
                or "userconsent" in self.high_priv_scope_line.path_norm):
            self.fire(
                "identity_sso.consent.user_consent_high_privilege_scopes",
                self.high_priv_scope_line)
        # break-glass monitoring
        if self.break_glass_present and not self.break_glass_monitored:
            if self.break_glass_monitor_off is not None:
                self.fire("identity_sso.ca.break_glass_unmonitored",
                          self.break_glass_monitor_off)
            else:
                self.fire("identity_sso.ca.break_glass_unmonitored", first,
                          confidence="POSSIBLE",
                          evidence="break-glass account present; no "
                                   "monitoring/alerting setting in export")
        # SAML absence (recognisable SP config, not bare metadata XML)
        if self.saml_config_lines >= 2:
            if not self.saml_sig_mention and \
                    "identity_sso.saml.unsigned_assertions" not in self.fired:
                self.fire("identity_sso.saml.unsigned_assertions", first,
                          confidence="POSSIBLE",
                          evidence="SAML SP config with no assertion-"
                                   "signature validation setting")
            if not self.saml_enc_mention and \
                    "identity_sso.saml.assertion_encryption_absent" \
                    not in self.fired:
                self.fire("identity_sso.saml.assertion_encryption_absent",
                          first, confidence="POSSIBLE",
                          evidence="SAML SP config with no assertion-"
                                   "encryption setting")
        if "entitydescriptor" in self.doc_norm and \
                "keydescriptor" not in self.doc_norm and \
                "x509certificate" not in self.doc_norm:
            self.fire("identity_sso.saml.metadata_no_signing_cert", first,
                      confidence="POSSIBLE",
                      evidence="SAML metadata EntityDescriptor without "
                               "KeyDescriptor/X509Certificate")
        # OIDC discovery without PKCE
        if self.discovery and not self.pkce_mention and \
                "identity_sso.oidc.pkce_not_required" not in self.fired:
            self.fire("identity_sso.oidc.pkce_not_required", first,
                      confidence="POSSIBLE",
                      evidence="OIDC discovery doc with no "
                               "code_challenge_methods_supported")
        # CA enabled for admins but no MFA grant anywhere
        if self.ca_enabled_policy and self.ca_admin_targeted \
                and not self.ca_mfa_grant and \
                "identity_sso.mfa.no_mfa_for_admins" not in self.fired:
            self.fire("identity_sso.mfa.no_mfa_for_admins", first,
                      confidence="POSSIBLE",
                      evidence="CA policy targets admins; no MFA grant "
                               "control in provided export")
        # phishing-resistant absence when methods are listed
        all_methods: Set[str] = set()
        for methods in self.method_groups.values():
            all_methods.update(methods)
        if all_methods and not (all_methods & _PHISHING_RESISTANT) and \
                "identity_sso.mfa.phishing_resistant_coverage_low" \
                not in self.fired:
            self.fire("identity_sso.mfa.phishing_resistant_coverage_low",
                      first, confidence="POSSIBLE",
                      evidence=f"mfa methods = {sorted(all_methods)}; no "
                               f"FIDO2/passkey/WebAuthn method")
        if self.push_present and not self.number_matching_mention and \
                "identity_sso.mfa.push_without_number_matching" \
                not in self.fired:
            self.fire("identity_sso.mfa.push_without_number_matching",
                      first, confidence="POSSIBLE",
                      evidence="push MFA present; no number-matching "
                               "setting in export")
        if self.consent_section and not self.admin_consent_mention and \
                "identity_sso.consent.admin_consent_workflow_disabled" \
                not in self.fired:
            self.fire("identity_sso.consent.admin_consent_workflow_disabled",
                      first, confidence="POSSIBLE",
                      evidence="consent config with no admin-consent "
                               "workflow setting")
        if self.password_policy:
            if not self.banned_mention and \
                    "identity_sso.password.banned_passwords_disabled" \
                    not in self.fired:
                self.fire("identity_sso.password.banned_passwords_disabled",
                          first, confidence="POSSIBLE",
                          evidence="password policy with no banned-"
                                   "password setting")
            if not self.lockout_mention and \
                    "identity_sso.password.smart_lockout_disabled" \
                    not in self.fired:
                self.fire("identity_sso.password.smart_lockout_disabled",
                          first, confidence="POSSIBLE",
                          evidence="password policy with no smart-"
                                   "lockout setting")
        if self.refresh_present and not self.rotation_mention and \
                "identity_sso.oidc.refresh_rotation_disabled" \
                not in self.fired:
            self.fire("identity_sso.oidc.refresh_rotation_disabled", first,
                      confidence="POSSIBLE",
                      evidence="refresh tokens configured; no rotation "
                               "setting in export")
        if self.scim_present and not self.deprovision_mention and \
                "identity_sso.scim.deprovisioning_disabled" \
                not in self.fired:
            self.fire("identity_sso.scim.deprovisioning_disabled", first,
                      confidence="POSSIBLE",
                      evidence="SCIM config with no deprovisioning setting")


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class IdentitySsoAnalysis:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary, "sources": list(self.sources),
            "errors": list(self.errors),
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata} for f in self.findings],
        }

    def to_scan_result(self,
                       scanner_name: str = "identity_sso") -> ScanResult:
        return ScanResult(
            scanner_name=scanner_name,
            description="Identity/SSO analysis of provided IdP exports, "
                        "SAML metadata, OIDC discovery and SCIM config "
                        "(observed tier, offline, nothing contacted)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finalize(findings: List[Finding], sources: List[str],
              errors: List[str], areas: Set[str],
              lines: int) -> IdentitySsoAnalysis:
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.metadata.get("check_id"), f.file_path, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("check_id"))))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "lines": lines,
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_check_id": dict(Counter(
            str(f.metadata.get("check_id")) for f in unique)),
        "by_area": dict(Counter(str(f.metadata.get("area"))
                                for f in unique)),
        "check_ids": sorted({str(f.metadata.get("check_id"))
                             for f in unique}),
        "areas_present": [a for a in AREAS if a in areas],
        "sources": list(sources),
        "tier": TIER,
        "catalog_checks": len(_CATALOG),
    }
    return IdentitySsoAnalysis(findings=unique, summary=summary,
                               errors=errors, sources=sources)


def analyze_identity_sso(data: Any, source: str = "") -> IdentitySsoAnalysis:
    """Analyse one provided IdP export / metadata / discovery document.

    Accepts a dict/list config, a JSON string, SAML metadata XML text,
    YAML-ish config text, or an OIDC discovery JSON document.
    """
    src = source or "provided"
    lines, errors = _to_lines(data, src)
    analyzer = _Analyzer(lines)
    findings = analyzer.run() if lines else []
    return _finalize(findings, [src], errors, analyzer.areas, len(lines))


def analyze_identity_sso_paths(paths: Sequence[str]) -> IdentitySsoAnalysis:
    """Analyse provided files/directories of IdP exports (bounded).

    Each file is analysed as its own export (absence checks are scoped
    per file); unreadable/oversized paths land in ``errors``.
    """
    errors: List[str] = []
    files: List[str] = []
    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    files.append(os.path.join(root, name))
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
        else:
            errors.append(f"{path}: not found")
    findings: List[Finding] = []
    sources: List[str] = []
    areas: Set[str] = set()
    total_lines = 0
    for path in files[:MAX_FILES]:
        name = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                errors.append(f"{name}: skipped, exceeds size cap")
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            continue
        sources.append(name)
        lines, file_errors = _to_lines(text, name)
        errors.extend(file_errors)
        total_lines += len(lines)
        analyzer = _Analyzer(lines)
        findings.extend(analyzer.run() if lines else [])
        areas.update(analyzer.areas)
    result = _finalize(findings, sources, errors, areas, total_lines)
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class IdentitySsoScanner:
    """Scanner wrapper (same shape as the physical/email lanes)."""

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "identity_sso"

    @property
    def description(self) -> str:
        return ("Identity/SSO analysis of provided IdP exports, SAML "
                "metadata, OIDC discovery and SCIM config "
                "(observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "identity_sso_paths", [])
                     or [])
        if not paths:
            result = ScanResult(scanner_name="identity_sso",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_identity_sso_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
