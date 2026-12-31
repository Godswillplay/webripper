"""Identity / SSO lane over operator-provided IdP exports.

Everything here analyses artifacts the operator already has -- Entra ID /
Okta / Google Workspace / Keycloak / Auth0 config exports (JSON or
YAML-ish dicts/text), SAML metadata XML text, OIDC discovery documents
and SCIM provisioning config.  The offline analysis fetches nothing;
the optional live discovery mode at the end of this module performs
bounded read-only GETs of OIDC/OAuth/SAML metadata documents behind
the shared live-specialist rails (allowlist, authorized + approval,
dry-run default, kill switch, audit; no credentials ever sent).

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
         "consent", "password", "discovery", "differential")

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
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary, "sources": list(self.sources),
            "errors": list(self.errors),
            "discovery": self.discovery,
            "differential": self.differential,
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
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finalize(findings: List[Finding], sources: List[str],
              errors: List[str], areas: Set[str],
              lines: int,
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None,
              ) -> IdentitySsoAnalysis:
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
                               errors=errors, sources=sources,
                               discovery=discovery or {},
                               differential=differential or {})


_CORPUS_KEYS = ("identity_corpus", "tenant_corpus", "tenants",
                "corpus")
_SIGNIN_KEYS = ("signins", "signin_aggregates", "sign_in_logs",
                "sign_in_aggregates")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")


def discover_identity_corpus(corpus, *, signins=()):
    """Corpus discovery over tenant snapshots + sign-ins
    (app.identity_diff, corpus-seeded offline, nothing probed)."""
    from .identity_diff import discover_identity_corpus as _discover
    return _discover(corpus, signins=signins)


def analyze_identity_differential(baseline, current):
    """Snapshot differential between two identity corpora
    (app.identity_diff)."""
    from .identity_diff import analyze_identity_differential as _diff
    return _diff(baseline, current)


def analyze_identity_sso(data: Any, source: str = "") -> IdentitySsoAnalysis:
    """Analyse one provided IdP export / metadata / discovery document.

    Accepts a dict/list config, a JSON string, SAML metadata XML text,
    YAML-ish config text, or an OIDC discovery JSON document.  A dict
    may also carry ``identity_corpus``/``tenants`` (tenant snapshots)
    plus ``signins`` aggregates for Wave 16 corpus discovery, and
    ``baseline_snapshot`` + ``current_snapshot`` for the snapshot
    differential; those keys are analysed by app.identity_diff and
    excluded from the line-level export analysis.
    """
    src = source or "provided"
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    extra_areas: Set[str] = set()
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = parsed
    if isinstance(data, dict) and any(
            k in data for k in _CORPUS_KEYS + _SIGNIN_KEYS
            + _BASELINE_KEYS + _CURRENT_KEYS):
        bundle = dict(data)
        corpus = None
        for key in _CORPUS_KEYS:
            if bundle.get(key):
                corpus = bundle.pop(key)
                break
            bundle.pop(key, None)
        signins = []
        for key in _SIGNIN_KEYS:
            if bundle.get(key):
                signins = bundle.pop(key)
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
        if corpus is not None or signins:
            extra_areas.add("discovery")
            found, discovery = discover_identity_corpus(
                corpus if corpus is not None else [],
                signins=signins if isinstance(signins, list)
                else [signins])
            extra_findings.extend(found)
        if baseline is not None and current is not None:
            extra_areas.add("differential")
            found, differential = analyze_identity_differential(
                baseline, current)
            extra_findings.extend(found)
        data = bundle
    lines, errors = _to_lines(data, src)
    analyzer = _Analyzer(lines)
    findings = analyzer.run() if lines else []
    findings.extend(extra_findings)
    return _finalize(findings, [src], errors,
                     analyzer.areas | extra_areas, len(lines),
                     discovery=discovery, differential=differential)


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
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _BASELINE_KEYS):
            sub = analyze_identity_sso(parsed, source=name)
            findings.extend(sub.findings)
            areas.update(sub.summary.get("areas_present") or [])
            errors.extend(sub.errors)
            continue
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
        live_targets = [str(t) for t in
                        (getattr(self._settings,
                                 "live_identity_sso_targets", []) or [])
                        if str(t or "").strip()]
        if not paths and not live_targets:
            result = ScanResult(scanner_name="identity_sso",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        if paths:
            scan = analyze_identity_sso_paths(paths).to_scan_result()
        else:
            scan = ScanResult(scanner_name="identity_sso",
                              description=self.description,
                              metadata={"summary": {"findings": 0},
                                        "sources": [], "errors": []})
        live_meta: Dict[str, Any] = {}
        if live_targets:
            from .live_specialists import (LiveCheckContext,
                                           live_denied_metadata)
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_identity_sso_live(
                    live_targets, ctx=live_ctx)
                scan.findings.extend(live_result.findings)
                live_meta = live_result.metadata.get("live") or {}
            except Exception as exc:  # rails denial recorded, not a crash
                live_meta = live_denied_metadata(
                    "identity_sso", "live_identity_sso", live_targets,
                    exc, live_ctx)
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        scan.metadata["live"] = live_meta
        summary = dict(scan.metadata.get("summary") or {})
        summary["findings"] = len(scan.findings)
        scan.metadata["summary"] = summary
        return scan


# ---------------------------------------------------------------------------
# Authorized live discovery (bounded, approval-gated; see live_specialists)
#
# Read-only GETs of the metadata documents an IdP publishes for relying
# parties: OIDC discovery, OAuth authorization-server metadata, SAML
# metadata (two conventional locations), plus the JWKS document the
# discovery doc names.  No credential, token or client secret is ever
# sent or requested; response bodies are never stored -- findings
# record markers and counts only, and key/certificate material is
# measured (modulus size, presence), never copied.
# ---------------------------------------------------------------------------

LIVE_IDENTITY_PATHS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/saml/metadata",
    "/federationmetadata/2007-06/federationmetadata.xml",
)
_OIDC_ENDPOINT_FIELDS = (
    "issuer", "authorization_endpoint", "token_endpoint",
    "userinfo_endpoint", "jwks_uri", "revocation_endpoint",
    "introspection_endpoint", "end_session_endpoint",
    "registration_endpoint", "pushed_authorization_request_endpoint",
)


def _live_is_loopback(host: str) -> bool:
    host = (host or "").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def _live_base(target: str) -> str:
    base = target.rstrip("/")
    for suffix in ("/.well-known/openid-configuration",
                   "/.well-known/oauth-authorization-server"):
        if base.lower().endswith(suffix):
            return base[: -len(suffix)]
    return base


def _live_host(url: str) -> str:
    from urllib.parse import urlparse
    return (urlparse(str(url or "")).hostname or "").lower()


def _live_cleartext(url: str) -> bool:
    from urllib.parse import urlparse
    parsed = urlparse(str(url or ""))
    return parsed.scheme.lower() == "http" and not _live_is_loopback(
        parsed.hostname or "")


def _oidc_live_findings(checker, target: str, url: str,
                        doc: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    add = lambda *a, **k: out.append(checker.finding(*a, **k))  # noqa: E731
    issuer = str(doc.get("issuer") or "")
    if issuer and _live_host(issuer) != _live_host(target):
        add(Severity.MEDIUM, "identity_sso.live.oidc_issuer_mismatch",
            f"OIDC issuer host differs from discovery target: {url}",
            "The discovery document names an issuer on a different host "
            "than the one queried; relying parties that pin the issuer "
            "will reject tokens, and unpinned ones may accept tokens "
            "from an unexpected authority.",
            url=url, category=CATEGORY,
            evidence=f"issuer_host={_live_host(issuer)} "
                     f"target_host={_live_host(target)}",
            remediation="Publish discovery from the issuer host itself "
                        "and pin the exact issuer in relying parties.")
    cleartext = [f for f in _OIDC_ENDPOINT_FIELDS
                 if _live_cleartext(str(doc.get(f) or ""))]
    if cleartext:
        add(Severity.HIGH, "identity_sso.live.oidc_cleartext_endpoints",
            f"OIDC discovery advertises cleartext endpoints: {url}",
            "One or more advertised endpoints use plain HTTP on a "
            "non-loopback host; codes/tokens sent there are exposed "
            "in transit.",
            url=url, category=CATEGORY,
            evidence=f"cleartext_fields={','.join(cleartext)}",
            remediation="Serve every advertised endpoint over HTTPS "
                        "and republish discovery.")
    response_types = [str(v).lower() for v in
                      doc.get("response_types_supported") or []]
    implicit = [rt for rt in response_types
                if {"token", "id_token"} & set(rt.split())]
    if implicit:
        add(Severity.MEDIUM, "identity_sso.live.oidc_implicit_flow",
            f"OIDC implicit/hybrid flow advertised: {url}",
            "Discovery advertises response types that return tokens "
            "from the authorization endpoint (URL fragment exposure).",
            url=url, category=CATEGORY,
            evidence=f"implicit_response_types={len(implicit)}",
            remediation="Disable implicit/hybrid flows; use "
                        "authorization code with PKCE (S256).")
    grants = [str(v).lower() for v in
              doc.get("grant_types_supported") or []]
    if "password" in grants:
        add(Severity.MEDIUM, "identity_sso.live.oidc_password_grant",
            f"OAuth password (ROPC) grant advertised: {url}",
            "The resource-owner password credentials grant trains "
            "users to hand passwords to clients and bypasses MFA/"
            "conditional-access flows.",
            url=url, category=CATEGORY,
            evidence="grant_types_supported includes password",
            remediation="Disable the password grant; use authorization "
                        "code with PKCE.")
    pkce = [str(v) for v in
            doc.get("code_challenge_methods_supported") or []]
    if not pkce:
        add(Severity.MEDIUM, "identity_sso.live.oidc_pkce_not_advertised",
            f"OIDC discovery does not advertise PKCE: {url}",
            "No code_challenge_methods_supported in discovery; PKCE "
            "may be unsupported or unenforced for public clients.",
            url=url, category=CATEGORY, confidence="POSSIBLE",
            evidence="code_challenge_methods_supported absent/empty",
            remediation="Support and require PKCE S256 for "
                        "authorization-code clients.")
    elif "S256" not in pkce:
        add(Severity.LOW, "identity_sso.live.oidc_pkce_plain_only",
            f"OIDC PKCE plain method only: {url}",
            "Discovery advertises PKCE without S256; the plain method "
            "exposes the verifier equivalent in the request.",
            url=url, category=CATEGORY,
            evidence=f"code_challenge_methods={','.join(pkce[:4])}",
            remediation="Advertise and require S256 code challenges.")
    algs = [str(v) for v in
            doc.get("id_token_signing_alg_values_supported") or []]
    weak = [a for a in algs if a.lower() == "none"
            or a.upper().startswith("HS")]
    if weak:
        add(Severity.HIGH if any(a.lower() == "none" for a in weak)
            else Severity.MEDIUM,
            "identity_sso.live.oidc_weak_id_token_alg",
            f"Weak ID-token signing algorithm advertised: {url}",
            "Discovery advertises 'none' and/or HMAC ID-token "
            "signing; HMAC lets every client holding the shared "
            "secret forge ID tokens.",
            url=url, category=CATEGORY,
            evidence=f"weak_algs={','.join(weak[:4])}",
            remediation="Sign ID tokens with RS256/ES256 or stronger; "
                        "never accept alg=none.")
    auth_methods = [str(v).lower() for v in
                    doc.get("token_endpoint_auth_methods_supported") or []]
    if "none" in auth_methods:
        add(Severity.LOW, "identity_sso.live.oidc_token_auth_none",
            f"Token endpoint allows unauthenticated clients: {url}",
            "token_endpoint_auth_methods_supported includes 'none'; "
            "public clients must then rely entirely on PKCE and "
            "redirect-URI pinning.",
            url=url, category=CATEGORY, confidence="POSSIBLE",
            evidence="token_endpoint_auth_methods includes none",
            remediation="Require client authentication where clients "
                        "can hold credentials; enforce PKCE otherwise.")
    return out


def _jwks_live_findings(checker, url: str, doc: Any) -> List[Finding]:
    out: List[Finding] = []
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list) or not keys:
        out.append(checker.finding(
            Severity.MEDIUM, "identity_sso.live.jwks_unreachable",
            f"JWKS document empty or malformed: {url}",
            "The advertised jwks_uri returned no usable keys; token "
            "signature validation cannot succeed (or is being "
            "skipped) for relying parties.",
            url=url, category=CATEGORY,
            evidence="keys absent/empty",
            remediation="Publish a valid JWKS with current signing "
                        "keys at the advertised URI."))
        return out
    import base64 as _b64
    weak = 0
    missing_kid = 0
    for key in keys[:64]:
        if not isinstance(key, dict):
            continue
        if not key.get("kid"):
            missing_kid += 1
        if str(key.get("alg") or "").lower() == "none":
            weak += 1
            continue
        if str(key.get("kty") or "").upper() == "RSA" and key.get("n"):
            try:
                raw = _b64.urlsafe_b64decode(
                    str(key["n"]) + "=" * (-len(str(key["n"])) % 4))
                if int.from_bytes(raw, "big").bit_length() < 2048:
                    weak += 1
            except Exception:
                continue
        if str(key.get("crv") or "") in ("P-192", "secp192r1"):
            weak += 1
    if weak:
        out.append(checker.finding(
            Severity.HIGH, "identity_sso.live.jwks_weak_key",
            f"JWKS publishes weak signing key(s): {url}",
            "One or more published keys are undersized (RSA < 2048 "
            "bits / P-192) or use alg=none; signatures are forgeable "
            "with feasible effort.",
            url=url, category=CATEGORY,
            evidence=f"keys={len(keys)} weak_keys={weak}",
            remediation="Rotate to RSA >= 2048 (prefer 3072) or "
                        "P-256+ signing keys and republish JWKS."))
    if missing_kid:
        out.append(checker.finding(
            Severity.LOW, "identity_sso.live.jwks_missing_kid",
            f"JWKS keys without kid: {url}",
            "Keys without a key id make rotation and key selection "
            "ambiguous for relying parties.",
            url=url, category=CATEGORY,
            evidence=f"keys={len(keys)} missing_kid={missing_kid}",
            remediation="Publish a stable kid per key."))
    return out


def _saml_live_findings(checker, url: str, text: str) -> List[Finding]:
    out: List[Finding] = []
    add = lambda *a, **k: out.append(checker.finding(*a, **k))  # noqa: E731
    signing = re.search(
        r"(?is)KeyDescriptor[^>]*use=[\"']signing[\"'].*?"
        r"<(?:\w+:)?X509Certificate>\s*[^<\s]", text)
    any_cert = re.search(
        r"(?is)<(?:\w+:)?X509Certificate>\s*[^<\s]", text)
    if not signing and not any_cert:
        add(Severity.MEDIUM, "identity_sso.live.saml_no_signing_cert",
            f"SAML metadata carries no signing certificate: {url}",
            "Published metadata has no X509 signing certificate, so "
            "service providers cannot validate assertion signatures "
            "from metadata.",
            url=url, category=CATEGORY,
            evidence="no X509Certificate in metadata",
            remediation="Publish metadata with the IdP signing "
                        "KeyDescriptor/X509 certificate.")
    sso_locations = re.findall(
        r"(?is)SingleSignOnService[^>]*Location=[\"']([^\"']+)[\"']", text)
    if any(_live_cleartext(loc) for loc in sso_locations):
        add(Severity.HIGH, "identity_sso.live.saml_cleartext_sso",
            f"SAML SSO endpoint is cleartext HTTP: {url}",
            "A SingleSignOnService location uses plain HTTP on a "
            "non-loopback host; assertions traverse it in cleartext.",
            url=url, category=CATEGORY,
            evidence=f"sso_endpoints={len(sso_locations)} "
                     "cleartext>=1",
            remediation="Serve SSO endpoints over HTTPS and "
                        "republish metadata.")
    valid_until = re.search(r"validUntil=[\"']([^\"']+)[\"']", text)
    if valid_until:
        expiry = _parse_date(valid_until.group(1))
        if expiry is not None and expiry < datetime.now(timezone.utc):
            add(Severity.HIGH, "identity_sso.live.saml_metadata_expired",
                f"SAML metadata past validUntil: {url}",
                "Published metadata has expired; strict SPs reject "
                "it and lenient ones may accept stale keys/endpoints.",
                url=url, category=CATEGORY,
                evidence=f"validUntil={valid_until.group(1)[:32]}",
                remediation="Republish metadata with a current "
                            "validUntil and rolled keys if needed.")
    if re.search(r"(?i)(?:rsa-sha1|dsa-sha1|hmac-sha1|md5)", text):
        add(Severity.MEDIUM, "identity_sso.live.saml_weak_signature_alg",
            f"Weak SAML signature algorithm in metadata: {url}",
            "Metadata references a SHA-1/MD5 signature algorithm.",
            url=url, category=CATEGORY,
            evidence="weak SignatureMethod marker present",
            remediation="Use RSA-SHA256 or stronger for SAML "
                        "signatures and metadata.")
    if "nameid-format:persistent" in text:
        add(Severity.LOW, "identity_sso.live.saml_persistent_nameid",
            f"SAML persistent NameID format advertised: {url}",
            "Persistent NameIDs let services correlate the same user "
            "across SPs.",
            url=url, category=CATEGORY,
            evidence="persistent NameIDFormat present",
            remediation="Prefer transient NameID format.")
    if re.search(r"WantAuthnRequestsSigned=[\"']false[\"']", text,
                 re.IGNORECASE):
        add(Severity.LOW,
            "identity_sso.live.saml_authn_requests_unsigned",
            f"SAML AuthnRequests not required signed: {url}",
            "Metadata says WantAuthnRequestsSigned=false; the IdP "
            "cannot authenticate the SP from the request.",
            url=url, category=CATEGORY,
            evidence="WantAuthnRequestsSigned=false",
            remediation="Require signed AuthnRequests.")
    return out


def analyze_identity_sso_live(targets, ctx=None,
                              transport=None) -> ScanResult:
    """Live OIDC/SAML metadata discovery for operator-named IdP bases.

    Bounded read-only GETs of the conventional metadata locations
    (plus the advertised JWKS, re-validated against the allowlist
    before fetching).  Raises on rails denial (dry-run included);
    scanners record that as ``denied``.
    """
    from .live_specialists import LiveCheckContext, LiveChecker
    ctx = ctx or LiveCheckContext()
    checker = LiveChecker("identity_sso", "live_identity_sso", ctx,
                          transport)
    planned: List[str] = []
    for raw in targets or []:
        base = _live_base(str(raw or "").strip().rstrip("/"))
        planned.extend(base + path for path in LIVE_IDENTITY_PATHS)
    checker.prepare(list(targets or []), planned)
    started = time.time()
    findings: List[Finding] = []
    seen = set()

    def emit(new: List[Finding], target: str) -> None:
        for f in new:
            key = (f.metadata.get("check_id"), target)
            if key not in seen:
                seen.add(key)
                findings.append(f)

    for target in checker.targets:
        base = _live_base(target)
        if _live_cleartext(target) and not ctx.dry_run:
            emit([checker.finding(
                Severity.MEDIUM, "identity_sso.live.cleartext_target",
                f"IdP discovery target is cleartext HTTP: {target}",
                "Discovery metadata fetched over HTTP can be "
                "substituted in transit, redirecting relying parties "
                "to attacker endpoints/keys.",
                url=target, category=CATEGORY,
                evidence="scheme=http non-loopback",
                remediation="Publish and fetch discovery over HTTPS.")],
                target)
        docs: List[Tuple[str, Dict[str, Any]]] = []
        invalid_200 = False
        saml_seen = False
        for path in LIVE_IDENTITY_PATHS:
            url = base + path
            resp = checker.get(url)
            if resp is None or resp.status != 200:
                continue
            text = resp.text
            if path.endswith((".xml", "/metadata")) or \
                    "EntityDescriptor" in text[:4096]:
                if "EntityDescriptor" in text:
                    saml_seen = True
                    emit(_saml_live_findings(checker, url, text), target)
                continue
            try:
                doc = json.loads(text)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and (
                    doc.get("issuer") or doc.get("token_endpoint")
                    or doc.get("authorization_endpoint")):
                docs.append((url, doc))
            else:
                invalid_200 = True
        if docs:
            url, doc = docs[0]
            emit(_oidc_live_findings(checker, target, url, doc), target)
            jwks_uri = str(doc.get("jwks_uri") or "")
            if jwks_uri and not ctx.dry_run:
                from urllib.parse import urljoin as _urljoin
                jwks_uri = _urljoin(url, jwks_uri)
                checker.planned.append(f"GET {jwks_uri} (discovered)")
                try:
                    resp = checker.get(jwks_uri)
                except ValueError as exc:
                    checker.errors.append(
                        f"jwks_uri refused: {exc}")
                    resp = None
                if resp is not None:
                    if resp.status != 200:
                        emit([checker.finding(
                            Severity.MEDIUM,
                            "identity_sso.live.jwks_unreachable",
                            f"Advertised JWKS not fetchable: {jwks_uri}",
                            "The jwks_uri from discovery did not return "
                            "200; relying parties cannot validate token "
                            "signatures.",
                            url=jwks_uri, category=CATEGORY,
                            evidence=f"status={resp.status}",
                            remediation="Publish JWKS at the advertised "
                                        "URI.")], target)
                    else:
                        try:
                            jwks_doc = json.loads(resp.text)
                        except ValueError:
                            jwks_doc = None
                        emit(_jwks_live_findings(checker, jwks_uri,
                                                 jwks_doc), target)
        elif invalid_200 and not ctx.dry_run:
            emit([checker.finding(
                Severity.MEDIUM, "identity_sso.live.oidc_discovery_invalid",
                f"OIDC discovery returns 200 but no discovery document: "
                f"{base}",
                "The well-known discovery URL answers 200 with "
                "non-discovery content (SPA fallback / soft-404), "
                "masking a missing or misrouted IdP configuration.",
                url=base + LIVE_IDENTITY_PATHS[0], category=CATEGORY,
                evidence="status=200 invalid discovery document",
                remediation="Serve a valid discovery document or "
                            "return 404 for unknown well-known paths.")],
                target)
        elif not saml_seen and not ctx.dry_run:
            emit([checker.finding(
                Severity.INFO, "identity_sso.live.discovery_missing",
                f"No OIDC/SAML discovery metadata found: {base}",
                "None of the conventional metadata locations "
                "answered; the target may not be an IdP, or metadata "
                "lives at a non-conventional URL.",
                url=base, category=CATEGORY, confidence="POSSIBLE",
                evidence="no metadata document at conventional paths",
                remediation="Confirm the issuer/base URL; publish "
                            "discovery at the well-known location.")],
                target)
    return ScanResult(
        scanner_name="identity_sso",
        description="Authorized live identity/SSO metadata discovery "
                    "(OIDC/OAuth/SAML/JWKS, read-only GET, observed)",
        scan_time=time.time() - started, findings=findings,
        metadata={"tier": "observed", "live": checker.metadata()})
