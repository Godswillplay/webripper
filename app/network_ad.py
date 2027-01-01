"""Network / Active Directory depth over operator-provided data.

Clean-room, offline analysis of supplied scan / config / graph snapshots:
SMB, LDAP and Kerberos posture, AD attack-path modelling over a provided
principal/ACL graph, and DNS posture (zone transfer, dangling records,
SPF/DMARC/DKIM, DNSSEC, wildcard, open resolver, record inventory).

Nothing here contacts a host, binds, authenticates, or uses credentials.
Posture findings are tier ``observed`` (seen in provided data); graph
attack paths and choke points are tier ``simulated`` (modelled over the
provided graph, never presented as live proof).  Secret-looking values in
the input are redacted before they can reach evidence or metadata.

Wave 32 D4 adds offline corpus discovery over directory/domain/DC
snapshots plus auth/directory-event aggregates and a snapshot
differential (``app.network_ad_diff``); aggregates are provided
data, never VERIFIED, and discovery makes no directory calls,
binds or authentication attempts and uses no credentials.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter, defaultdict, deque
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity

# ---------------------------------------------------------------------------
# Helpers: coercion, redaction, finding factory
# ---------------------------------------------------------------------------

_MAX_LIST = 10000          # any single provided list (accounts, records...)
_MAX_HOSTS = 5000
_MAX_GRAPH_NODES = 20000
_MAX_GRAPH_EDGES = 100000
_MAX_PATH_STEPS = 200000   # total materialised attack-path steps
_MAX_VIOLATIONS = 5000

_SECRET_KEY = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|"
    r"ntlm|hash|credential|sas|signature_value|bind_pw)")
_SECRET_VALUE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|secret|token|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|credential)[\"']?)"
    r"\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|\S+)")
_HEX_HASH = re.compile(r"\b[0-9a-fA-F]{32,}\b")


def _redact_value(value: Any) -> str:
    text = str(value or "")
    digest = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(text)}]"


def sanitize(obj: Any, _depth: int = 0) -> Any:
    """Deep-copy *obj* with secret-looking keys/values redacted."""
    if _depth > 8:
        return "[truncated]"
    if isinstance(obj, dict):
        return {str(k): (_redact_value(v) if _SECRET_KEY.search(str(k))
                         and not isinstance(v, (dict, list))
                         else sanitize(v, _depth + 1))
                for k, v in list(obj.items())[:200]}
    if isinstance(obj, (list, tuple)):
        return [sanitize(v, _depth + 1) for v in obj[:200]]
    if isinstance(obj, str):
        clean = _SECRET_VALUE.sub(
            lambda m: f"{m.group(1)}={_redact_value(m.group(0))}", obj)
        return _HEX_HASH.sub(lambda m: _redact_value(m.group(0)), clean)
    return obj


def _evidence(obj: Any, limit: int = 600) -> str:
    try:
        return json.dumps(sanitize(obj), default=str)[:limit]
    except (TypeError, ValueError):
        return str(sanitize(obj))[:limit]


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)[:_MAX_LIST]
    return [value]


def _str_list(value: Any) -> List[str]:
    out = []
    for item in _as_list(value):
        if isinstance(item, dict):
            item = (item.get("name") or item.get("account") or
                    item.get("principal") or item.get("value") or "")
        if item not in (None, ""):
            out.append(str(item))
    return out


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "enabled", "required", "always",
                   "allowed", "on"):
            return True
        if low in ("false", "0", "no", "disabled", "optional", "never",
                   "not required", "not_required", "off", "none"):
            return False
    return None


def _first(data: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def _num(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _finding(sev: Severity, category: str, title: str, description: str,
             *, tier: str = "observed", confidence: str = "LIKELY",
             evidence: Any = "", remediation: str = "",
             **meta: Any) -> Finding:
    metadata = {"tier": tier, "lane": "network_ad"}
    metadata.update(sanitize(meta))
    return Finding(
        severity=sev, category=category, title=title,
        description=description,
        evidence=_evidence(evidence) if not isinstance(evidence, str)
        else sanitize(evidence)[:600],
        remediation=remediation, confidence=confidence,
        metadata=metadata, tier=tier)


# ---------------------------------------------------------------------------
# SMB posture
# ---------------------------------------------------------------------------

_BROAD_PRINCIPALS = {
    "everyone", "anonymous", "anonymous logon", "guest", "domain users",
    "authenticated users", "domain computers", "users", "builtin\\users",
    "nt authority\\authenticated users", "nt authority\\anonymous logon",
}
_WRITE_RIGHTS = ("write", "full", "modify", "change", "create", "delete",
                 "all", "w")
_SENSITIVE_SHARE = re.compile(
    r"(?i)(sysvol|netlogon|backup|finance|payroll|hr\b|password|secret|"
    r"admin|confidential|private|cert|gpo|scripts)")


def _principal_name(raw: Any) -> str:
    name = str(raw or "").strip()
    return name.split("\\")[-1].strip().lower() if "\\" in name else name.lower()


def _rights_text(raw: Any) -> str:
    if isinstance(raw, (list, tuple)):
        return " ".join(str(r) for r in raw).lower()
    return str(raw or "").lower()


def _has_write(rights: str) -> bool:
    tokens = re.split(r"[^a-z]+", rights)
    return any(t in _WRITE_RIGHTS or t.startswith("full") for t in tokens
               if t)


def analyze_smb(host: str, smb: Dict[str, Any],
                *, role: str = "") -> List[Finding]:
    """SMB posture from a provided per-host ``smb`` block."""
    if not isinstance(smb, dict) or not smb:
        return []
    out: List[Finding] = []
    is_dc = "domain_controller" in role or _bool(
        smb.get("is_domain_controller")) is True

    dialects = [str(d) for d in _as_list(_first(
        smb, "dialects", "protocols", "supported_dialects"))]
    single = _first(smb, "dialect", "negotiated_dialect", "version")
    if single:
        dialects.append(str(single))
    norm = [re.sub(r"[^a-z0-9.]", "", d.lower()) for d in dialects]
    smbv1 = (_bool(_first(smb, "smbv1_enabled", "smb1_enabled",
                          "smbv1")) is True
             or any(d in ("smbv1", "smb1", "ntlm0.12", "1", "1.0")
                    or "ntlm012" in d for d in norm))
    if smbv1:
        out.append(_finding(
            Severity.HIGH, "smb", f"SMBv1 enabled on {host}",
            "SMBv1 is obsolete, lacks modern protections, and old builds "
            "carry remotely exploitable flaws; its presence in provided "
            "data is an observed exposure, not a live test result.",
            evidence={"host": host, "dialects": dialects},
            remediation="Disable SMBv1 server and client; require SMB 3.x.",
            host=host, dialects=dialects))

    max_dialect = _first(smb, "max_dialect", "highest_dialect")
    if max_dialect:
        m = re.search(r"(\d+(?:\.\d+)?)", str(max_dialect))
        if m and float(m.group(1)) < 3.0 and not smbv1:
            out.append(_finding(
                Severity.LOW, "smb",
                f"SMB max dialect {max_dialect} on {host} predates SMB 3.x",
                "No SMB 3.x dialect means no SMB encryption or secure "
                "dialect negotiation on this host.",
                confidence="POSSIBLE",
                evidence={"host": host, "max_dialect": str(max_dialect)},
                remediation="Enable SMB 3.1.1 and disable pre-3.x dialects "
                            "where clients allow.",
                host=host, max_dialect=str(max_dialect)))

    signing = _bool(_first(smb, "signing_required", "signing",
                           "require_signing", "message_signing_required"))
    if signing is False:
        out.append(_finding(
            Severity.HIGH if is_dc else Severity.MEDIUM, "smb",
            f"SMB signing not required on {host}",
            "Unsigned SMB sessions can be relayed to this host; signing "
            "being optional in provided data is the observed condition.",
            evidence={"host": host, "signing_required": False},
            remediation="Require SMB signing (and EPA where applicable) "
                        "on servers, starting with domain controllers.",
            host=host, relay_surface=True))

    if _bool(_first(smb, "encryption_required",
                    "require_encryption")) is False:
        out.append(_finding(
            Severity.LOW, "smb", f"SMB encryption not required on {host}",
            "SMB traffic to this host may travel unencrypted.",
            confidence="POSSIBLE",
            evidence={"host": host, "encryption_required": False},
            remediation="Require SMB encryption for sensitive shares.",
            host=host))

    if _bool(_first(smb, "null_session", "null_session_allowed",
                    "anonymous_session", "anonymous_access")) is True:
        out.append(_finding(
            Severity.MEDIUM, "smb", f"SMB null session allowed on {host}",
            "Unauthenticated sessions can enumerate shares, users and "
            "policy from this host.",
            evidence={"host": host, "null_session": True},
            remediation="Disable null/anonymous sessions "
                        "(RestrictAnonymous, RestrictNullSessAccess).",
            host=host))
    if _bool(_first(smb, "guest_enabled", "guest_access",
                    "guest_account_enabled")) is True:
        out.append(_finding(
            Severity.MEDIUM, "smb", f"SMB guest access enabled on {host}",
            "Guest fallback lets unauthenticated clients reach shares "
            "that grant guest/everyone access.",
            evidence={"host": host, "guest_enabled": True},
            remediation="Disable the guest account and insecure guest "
                        "logons.",
            host=host))

    for share in _as_list(smb.get("shares")):
        if not isinstance(share, dict):
            continue
        name = str(share.get("name") or share.get("share") or "?")
        anon = _rights_text(_first(share, "anonymous_access",
                                   "guest_access", "unauthenticated_access"))
        if anon and anon not in ("none", "denied", "false"):
            sev = Severity.HIGH if _has_write(anon) else Severity.MEDIUM
            out.append(_finding(
                sev, "smb",
                f"Share {name} on {host} allows anonymous {anon} access",
                "Unauthenticated clients can reach this share.",
                evidence={"host": host, "share": name,
                          "anonymous_access": anon},
                remediation="Remove anonymous/guest share access.",
                host=host, share=name))
        for perm in _as_list(_first(share, "permissions", "acl",
                                    "access", "aces")):
            if not isinstance(perm, dict):
                continue
            if str(perm.get("type") or "allow").lower() == "deny":
                continue
            principal = str(_first(perm, "principal", "identity",
                                   "account", "trustee") or "")
            rights = _rights_text(_first(perm, "access", "rights",
                                         "permission", "permissions"))
            if _principal_name(principal) not in _BROAD_PRINCIPALS:
                continue
            write = _has_write(rights)
            sensitive = bool(_SENSITIVE_SHARE.search(name))
            admin_share = name.upper() in ("C$", "ADMIN$", "IPC$")
            if not write and not sensitive and not admin_share:
                continue  # broad read on an ordinary share: not flagged
            sev = (Severity.CRITICAL if write and (sensitive or admin_share)
                   else Severity.HIGH if write else Severity.MEDIUM)
            out.append(_finding(
                sev, "smb",
                f"Share {name} on {host} grants {principal} "
                f"{rights or 'access'}",
                "A broad principal holds "
                + ("write access, enabling tampering/planting content "
                   "other users or systems may execute or trust."
                   if write else
                   "read access to a sensitive share."),
                evidence={"host": host, "share": name,
                          "principal": principal, "rights": rights},
                remediation="Scope share and NTFS permissions to the "
                            "specific groups that need them.",
                host=host, share=name, principal=principal,
                rights=rights))
    return out


# ---------------------------------------------------------------------------
# LDAP posture
# ---------------------------------------------------------------------------

def analyze_ldap(host: str, ldap: Dict[str, Any]) -> List[Finding]:
    """LDAP/LDAPS posture from a provided per-host ``ldap`` block."""
    if not isinstance(ldap, dict) or not ldap:
        return []
    out: List[Finding] = []

    if _bool(_first(ldap, "anonymous_bind", "anonymous_bind_allowed",
                    "anon_bind")) is True:
        search = _bool(_first(ldap, "anonymous_search",
                              "anonymous_enumeration"))
        out.append(_finding(
            Severity.HIGH if search else Severity.MEDIUM, "ldap",
            f"LDAP anonymous bind allowed on {host}",
            "Directory objects may be enumerable without credentials"
            + ("; anonymous search is also permitted." if search else "."),
            evidence={"host": host, "anonymous_bind": True,
                      "anonymous_search": bool(search)},
            remediation="Disable anonymous LDAP bind/search; require "
                        "authenticated, signed binds.",
            host=host))

    if _bool(_first(ldap, "signing_required", "require_signing",
                    "ldap_signing")) is False:
        out.append(_finding(
            Severity.MEDIUM, "ldap",
            f"LDAP signing not required on {host}",
            "Unsigned LDAP sessions can be relayed to this directory "
            "service.",
            evidence={"host": host, "signing_required": False},
            remediation="Require LDAP signing (Domain controller: LDAP "
                        "server signing requirements = Require signing).",
            host=host, relay_surface=True))

    cb = _first(ldap, "channel_binding", "channel_binding_required",
                "epa", "extended_protection")
    cb_bool = _bool(cb)
    if cb_bool is False or str(cb or "").lower() in (
            "never", "disabled", "not required", "off"):
        out.append(_finding(
            Severity.MEDIUM, "ldap",
            f"LDAP channel binding not required on {host}",
            "Without channel binding (EPA), relayed LDAPS authentication "
            "is not tied to the TLS channel.",
            evidence={"host": host, "channel_binding": str(cb)},
            remediation="Set LDAP channel binding to Always (EPA) after "
                        "client compatibility checks.",
            host=host, relay_surface=True))

    if _bool(_first(ldap, "simple_bind_cleartext",
                    "cleartext_simple_bind", "simple_bind_allowed",
                    "simple_bind_on_389")) is True:
        out.append(_finding(
            Severity.HIGH, "ldap",
            f"LDAP simple bind in cleartext allowed on {host}",
            "Simple binds over plaintext LDAP expose reusable passwords "
            "to network observers.",
            evidence={"host": host, "simple_bind_cleartext": True},
            remediation="Refuse simple binds without TLS; require "
                        "LDAPS/StartTLS or SASL signing/sealing.",
            host=host))

    if _bool(_first(ldap, "tls_available", "ldaps_available")) is False:
        out.append(_finding(
            Severity.MEDIUM, "ldap", f"LDAPS not available on {host}",
            "No TLS-protected directory endpoint is present in the data.",
            confidence="POSSIBLE",
            evidence={"host": host, "ldaps_available": False},
            remediation="Deploy a valid DC certificate and enable LDAPS.",
            host=host))

    cert = _first(ldap, "ldaps_certificate", "certificate", "tls_certificate")
    if isinstance(cert, dict) and cert:
        problems: List[str] = []
        sev = Severity.MEDIUM
        if _bool(cert.get("expired")) is True:
            problems.append("expired")
            sev = Severity.HIGH
        days = _num(_first(cert, "days_until_expiry", "days_to_expiry",
                           "expires_in_days"))
        if days is not None and days < 0:
            problems.append("expired")
            sev = Severity.HIGH
        elif days is not None and days < 30:
            problems.append(f"expires in {int(days)} days")
        if _bool(cert.get("not_yet_valid")) is True:
            problems.append("not yet valid")
        if _bool(cert.get("self_signed")) is True:
            problems.append("self-signed")
        if _bool(_first(cert, "hostname_mismatch", "name_mismatch")) is True:
            problems.append("hostname mismatch")
            sev = Severity.HIGH
        bits = _num(_first(cert, "key_bits", "key_size", "rsa_bits"))
        if bits is not None and bits < 2048:
            problems.append(f"weak {int(bits)}-bit key")
            sev = Severity.HIGH if bits < 1024 else sev
        sig = str(_first(cert, "signature_algorithm", "sig_alg") or "")
        if re.search(r"(?i)\b(md5|sha-?1)\b", sig):
            problems.append(f"weak signature {sig}")
        if problems:
            out.append(_finding(
                sev, "ldap",
                f"LDAPS certificate issue on {host}: "
                + ", ".join(sorted(set(problems))),
                "Clients cannot reliably validate this LDAPS endpoint, "
                "which invites downgrade or interception.",
                evidence={"host": host, "problems": sorted(set(problems))},
                remediation="Issue a CA-signed LDAPS certificate matching "
                            "the DC FQDN with a >=2048-bit key.",
                host=host, problems=sorted(set(problems))))
    return out


# ---------------------------------------------------------------------------
# Kerberos / directory account posture
# ---------------------------------------------------------------------------

_UAC = {
    "account_disable": 0x2, "passwd_notreqd": 0x20,
    "encrypted_text_pwd_allowed": 0x80, "dont_expire_password": 0x10000,
    "trusted_for_delegation": 0x80000, "not_delegated": 0x100000,
    "dont_req_preauth": 0x400000,
    "trusted_to_auth_for_delegation": 0x1000000,
}


def _uac(account: Dict[str, Any], flag: str) -> bool:
    raw = _first(account, "user_account_control", "uac",
                 "userAccountControl")
    val = _num(raw)
    return val is not None and bool(int(val) & _UAC[flag])


def _acct_name(account: Dict[str, Any]) -> str:
    return str(_first(account, "name", "sam_account_name", "account",
                      "username", "id") or "?")


def _is_dc_account(account: Dict[str, Any]) -> bool:
    return (_bool(_first(account, "is_domain_controller", "is_dc")) is True
            or "domain controller" in str(
                account.get("role") or "").lower()
            or _acct_name(account).lower() in ("krbtgt",))


def analyze_kerberos(kerb: Dict[str, Any], *, host: str = "",
                     accounts: Optional[Sequence[Dict[str, Any]]] = None,
                     password_policy: Optional[Dict[str, Any]] = None,
                     ) -> List[Finding]:
    """Kerberos + account posture from provided directory data.

    Surfaces are reported as observations (e.g. an account that does not
    require pre-authentication); no ticket is requested or claimed.
    """
    kerb = kerb if isinstance(kerb, dict) else {}
    accts: List[Dict[str, Any]] = [a for a in _as_list(
        accounts if accounts is not None else kerb.get("accounts"))
        if isinstance(a, dict)]
    out: List[Finding] = []
    where = f" on {host}" if host else ""

    # --- pre-authentication disabled -------------------------------------
    preauth = set(_str_list(_first(
        kerb, "preauth_disabled_accounts", "dont_require_preauth_accounts",
        "asrep_roastable_accounts")))
    for acct in accts:
        if (_bool(_first(acct, "dont_require_preauth",
                         "preauth_disabled",
                         "kerberos_preauth_required")) is True
                or _bool(acct.get("kerberos_preauth_required")) is False
                or _uac(acct, "dont_req_preauth")):
            if _bool(acct.get("enabled")) is not False:
                preauth.add(_acct_name(acct))
    # kerberos_preauth_required=True must not count via the first clause
    preauth = {p for p in preauth if p}
    for acct in accts:
        if _bool(acct.get("kerberos_preauth_required")) is True and not (
                _bool(_first(acct, "dont_require_preauth",
                             "preauth_disabled")) is True
                or _uac(acct, "dont_req_preauth")):
            preauth.discard(_acct_name(acct))
    if preauth:
        names = sorted(preauth)
        out.append(_finding(
            Severity.HIGH, "kerberos",
            f"Kerberos pre-auth disabled for {len(names)} account(s){where}",
            "Accounts not requiring Kerberos pre-authentication expose "
            "an AS-REP roastable surface (offline password guessing "
            "material) in the provided data: " + ", ".join(names[:15])
            + ". No ticket was requested by this analysis.",
            evidence={"accounts": names[:25]},
            remediation="Enable Kerberos pre-authentication on every "
                        "account; use long random passwords where legacy "
                        "exceptions remain.",
            accounts=names[:25], surface="asrep_roastable"))

    # --- encryption types --------------------------------------------------
    enc = [str(e).upper() for e in _str_list(_first(
        kerb, "encryption_types", "supported_encryption_types",
        "allowed_encryption_types"))]
    rc4_accts, des_accts = [], []
    for acct in accts:
        types = [str(e).upper() for e in _str_list(_first(
            acct, "encryption_types", "supported_encryption_types",
            "msds_supported_encryption_types"))]
        if any("RC4" in t for t in types):
            rc4_accts.append(_acct_name(acct))
        if any("DES" in t for t in types):
            des_accts.append(_acct_name(acct))
    if any("DES" in e for e in enc) or des_accts:
        out.append(_finding(
            Severity.HIGH, "kerberos",
            f"Kerberos DES encryption enabled{where}",
            "DES Kerberos keys are trivially weak by modern standards"
            + (f"; accounts: {', '.join(sorted(des_accts)[:10])}."
               if des_accts else " in domain encryption types."),
            evidence={"encryption_types": enc,
                      "accounts": sorted(des_accts)[:25]},
            remediation="Remove DES from allowed Kerberos encryption "
                        "types; reset affected account keys.",
            accounts=sorted(des_accts)[:25]))
    if any("RC4" in e for e in enc) or rc4_accts or \
            _bool(kerb.get("rc4_enabled")) is True:
        out.append(_finding(
            Severity.LOW, "kerberos",
            f"Kerberos RC4 encryption enabled{where}",
            "RC4 tickets are cheaper to attack offline than AES and "
            "weaken Kerberoasting resistance"
            + (f"; accounts: {', '.join(sorted(rc4_accts)[:10])}."
               if rc4_accts else "."),
            confidence="POSSIBLE",
            evidence={"encryption_types": enc,
                      "accounts": sorted(rc4_accts)[:25]},
            remediation="Prefer AES128/AES256 only; retire RC4 after "
                        "service compatibility checks and key resets.",
            accounts=sorted(rc4_accts)[:25]))

    # --- delegation ---------------------------------------------------------
    unconstrained = set(_str_list(_first(
        kerb, "unconstrained_delegation_accounts",
        "unconstrained_delegation")))
    constrained: List[Tuple[str, List[str], bool]] = []
    rbcd: List[Tuple[str, List[str]]] = []
    for acct in accts:
        name = _acct_name(acct)
        if (_bool(_first(acct, "unconstrained_delegation",
                         "trusted_for_delegation")) is True
                or _uac(acct, "trusted_for_delegation")):
            if not _is_dc_account(acct):
                unconstrained.add(name)
        targets = _str_list(_first(
            acct, "constrained_delegation", "allowed_to_delegate_to",
            "msds_allowed_to_delegate_to"))
        if targets:
            transition = (
                _bool(_first(acct, "protocol_transition",
                             "trusted_to_auth_for_delegation")) is True
                or _uac(acct, "trusted_to_auth_for_delegation"))
            constrained.append((name, targets, transition))
        actors = _str_list(_first(
            acct, "allowed_to_act_on_behalf",
            "msds_allowed_to_act_on_behalf_of_other_identity", "rbcd"))
        if actors:
            rbcd.append((name, actors))
    dc_names = {_acct_name(a) for a in accts if _is_dc_account(a)}
    unconstrained -= dc_names
    if unconstrained:
        names = sorted(unconstrained)
        out.append(_finding(
            Severity.HIGH, "kerberos",
            f"Unconstrained delegation on {len(names)} non-DC "
            f"account(s){where}",
            "These principals can impersonate any user who authenticates "
            "to them, including privileged users: "
            + ", ".join(names[:15]) + ".",
            evidence={"accounts": names[:25]},
            remediation="Remove unconstrained delegation; use "
                        "constrained/RBCD scoped to specific services "
                        "and mark privileged accounts not delegatable.",
            accounts=names[:25]))
    for name, targets, transition in sorted(constrained):
        out.append(_finding(
            Severity.HIGH if transition else Severity.MEDIUM, "kerberos",
            f"Constrained delegation for {name}"
            + (" with protocol transition" if transition else ""),
            f"{name} may delegate to {', '.join(targets[:8])}"
            + (" and can obtain tickets for arbitrary users via "
               "protocol transition (S4U2Self)." if transition else "."),
            evidence={"account": name, "targets": targets[:15],
                      "protocol_transition": transition},
            remediation="Scope delegation targets tightly; disable "
                        "protocol transition unless strictly required.",
            account=name, targets=targets[:15],
            protocol_transition=transition))
    for name, actors in sorted(rbcd):
        out.append(_finding(
            Severity.MEDIUM, "kerberos",
            f"Resource-based constrained delegation on {name}",
            f"{', '.join(actors[:8])} may act on behalf of other "
            f"identities to {name}; write access to this attribute is "
            "a known privilege-escalation primitive.",
            evidence={"account": name, "actors": actors[:15]},
            remediation="Review who can write the RBCD attribute and "
                        "which principals it lists.",
            account=name, actors=actors[:15]))

    # --- SPN service accounts ------------------------------------------------
    spn_names = set(_str_list(_first(kerb, "spn_accounts",
                                     "kerberoastable_accounts")))
    risky_spn: List[str] = []
    clean_spn: set = set()
    for acct in accts:
        spns = _str_list(_first(acct, "spns", "service_principal_names",
                                "spn"))
        if not spns:
            continue
        name = _acct_name(acct)
        age = _num(_first(acct, "password_age_days",
                          "pwd_age_days"))
        privileged = bool(_num(acct.get("admin_count"))) or _bool(
            _first(acct, "privileged", "is_admin")) is True
        never = (_bool(_first(acct, "password_never_expires",
                              "pwd_never_expires")) is True
                 or _uac(acct, "dont_expire_password"))
        # Crackability scoring: a gMSA / long-password / AES-only
        # account with a young password is not a finding at all
        # (the old presence-only LOW was the clean-control FP).
        types = [str(e).upper() for e in _str_list(_first(
            acct, "encryption_types", "supported_encryption_types",
            "msds_supported_encryption_types"))]
        aes_only = bool(types) and all("AES" in t for t in types)
        gmsa = (_bool(_first(acct, "gmsa", "is_gmsa",
                             "group_managed_service_account",
                             "managed_service_account")) is True
                or "gmsa" in str(acct.get("type") or "").lower()
                or "msds-groupmanagedserviceaccount" in str(
                    acct.get("object_class") or "").lower())
        pw_length = _num(_first(acct, "password_length",
                                "pwd_length"))
        long_password = (pw_length is not None and pw_length >= 25) \
            or _bool(_first(acct, "long_random_password",
                            "password_long_random")) is True
        if privileged or (age is not None and age > 365 and not (
                gmsa or long_password)) or (never and not (
                gmsa or long_password)):
            risky_spn.append(name)
        elif gmsa or long_password or (aes_only and age is not None
                                       and age <= 180):
            clean_spn.add(name)  # managed/long/AES+young
        else:
            spn_names.add(name)
    spn_names -= set(risky_spn)
    spn_names -= clean_spn
    if risky_spn:
        names = sorted(set(risky_spn))
        out.append(_finding(
            Severity.HIGH, "kerberos",
            f"High-risk SPN service account(s){where}: "
            + ", ".join(names[:10]),
            "SPN accounts that are privileged, stale-password, or "
            "never-expiring present a Kerberoastable surface with high "
            "impact if the password falls. Observed from provided data "
            "only; no ticket was requested.",
            evidence={"accounts": names[:25]},
            remediation="Use group-managed service accounts (gMSA) or "
                        "long random rotated passwords; remove privilege "
                        "from service accounts.",
            accounts=names[:25], surface="kerberoastable"))
    elif spn_names:
        names = sorted(spn_names)
        out.append(_finding(
            Severity.LOW, "kerberos",
            f"SPN service accounts present{where}: "
            + ", ".join(names[:10]),
            "Accounts with SPNs present a Kerberoastable surface; "
            "password strength/age in the data does not mark these "
            "high-risk. Observed only; no ticket was requested.",
            confidence="POSSIBLE",
            evidence={"accounts": names[:25]},
            remediation="Prefer gMSA / long random passwords for SPN "
                        "accounts.",
            accounts=names[:25], surface="kerberoastable"))

    # --- account hygiene ------------------------------------------------------
    no_pass, reversible, stale_priv = [], [], []
    for acct in accts:
        name = _acct_name(acct)
        if _bool(acct.get("enabled")) is False:
            continue
        if (_bool(_first(acct, "password_not_required",
                         "passwd_notreqd")) is True
                or _uac(acct, "passwd_notreqd")):
            no_pass.append(name)
        if (_bool(_first(acct, "reversible_encryption",
                         "encrypted_text_password")) is True
                or _uac(acct, "encrypted_text_pwd_allowed")):
            reversible.append(name)
        last = _num(_first(acct, "last_logon_days_ago",
                           "days_since_last_logon"))
        privileged = bool(_num(acct.get("admin_count"))) or _bool(
            _first(acct, "privileged", "is_admin")) is True
        if privileged and last is not None and last > 180:
            stale_priv.append(name)
    if no_pass:
        out.append(_finding(
            Severity.HIGH, "kerberos",
            f"Password not required for {len(no_pass)} account(s){where}",
            "PASSWD_NOTREQD accounts may have empty passwords: "
            + ", ".join(sorted(no_pass)[:15]) + ".",
            evidence={"accounts": sorted(no_pass)[:25]},
            remediation="Clear PASSWD_NOTREQD and set strong passwords.",
            accounts=sorted(no_pass)[:25]))
    if reversible:
        out.append(_finding(
            Severity.HIGH, "kerberos",
            f"Reversible password encryption for {len(reversible)} "
            f"account(s){where}",
            "Passwords for these accounts are stored recoverably: "
            + ", ".join(sorted(reversible)[:15]) + ".",
            evidence={"accounts": sorted(reversible)[:25]},
            remediation="Disable reversible encryption and reset the "
                        "affected passwords.",
            accounts=sorted(reversible)[:25]))
    if stale_priv:
        out.append(_finding(
            Severity.MEDIUM, "kerberos",
            f"Stale privileged account(s){where}: "
            + ", ".join(sorted(stale_priv)[:10]),
            "Privileged accounts unused for over 180 days widen the "
            "standing attack surface.",
            confidence="POSSIBLE",
            evidence={"accounts": sorted(stale_priv)[:25]},
            remediation="Disable or de-privilege stale privileged "
                        "accounts; use just-in-time elevation.",
            accounts=sorted(stale_priv)[:25]))

    # --- krbtgt ----------------------------------------------------------------
    krbtgt_age = _num(_first(kerb, "krbtgt_password_age_days",
                             "krbtgt_age_days"))
    if krbtgt_age is None:
        for acct in accts:
            if _acct_name(acct).lower() == "krbtgt":
                krbtgt_age = _num(_first(acct, "password_age_days",
                                         "pwd_age_days"))
    if krbtgt_age is not None and krbtgt_age > 180:
        out.append(_finding(
            Severity.CRITICAL if krbtgt_age > 365 else Severity.HIGH,
            "kerberos",
            f"krbtgt password is {int(krbtgt_age)} days old{where}",
            "A long-lived krbtgt key extends the useful life of any "
            "forged-ticket material derived from an old compromise.",
            evidence={"krbtgt_password_age_days": int(krbtgt_age)},
            remediation="Rotate krbtgt twice (with replication waits) on "
                        "a regular cadence and after incidents.",
            krbtgt_password_age_days=int(krbtgt_age)))

    # --- password policy ---------------------------------------------------------
    policy = password_policy if isinstance(password_policy, dict) else \
        kerb.get("password_policy")
    if isinstance(policy, dict) and policy:
        problems: List[Tuple[str, Severity]] = []
        min_len = _num(_first(policy, "min_length",
                              "minimum_password_length"))
        if min_len is not None and min_len < 8:
            problems.append((f"minimum length {int(min_len)}",
                             Severity.HIGH))
        elif min_len is not None and min_len < 12:
            problems.append((f"minimum length {int(min_len)}",
                             Severity.LOW))
        if _bool(_first(policy, "complexity_enabled",
                        "password_complexity")) is False:
            problems.append(("complexity disabled", Severity.MEDIUM))
        lockout = _num(_first(policy, "lockout_threshold",
                              "account_lockout_threshold"))
        if lockout is not None and lockout == 0:
            problems.append(("no account lockout threshold",
                             Severity.MEDIUM))
        max_age = _num(_first(policy, "max_password_age_days",
                              "maximum_password_age_days"))
        if max_age is not None and max_age == 0:
            problems.append(("passwords never expire by policy",
                             Severity.LOW))
        history = _num(_first(policy, "password_history",
                              "history_count"))
        if history is not None and history < 5:
            problems.append((f"password history {int(history)}",
                             Severity.LOW))
        if _bool(_first(policy, "reversible_encryption",
                        "store_passwords_reversible")) is True:
            problems.append(("reversible encryption stored",
                             Severity.HIGH))
        if problems:
            sev = max((s for _, s in problems),
                      key=lambda s: s.weight)
            out.append(_finding(
                sev, "kerberos",
                f"Weak domain password policy{where}: "
                + "; ".join(p for p, _ in problems),
                "Policy weaknesses in provided data lower the cost of "
                "password guessing/spraying against directory accounts.",
                evidence={"problems": [p for p, _ in problems]},
                remediation="Raise minimum length, enable complexity and "
                            "lockout/smart-lockout, keep history >= 24, "
                            "never store reversible passwords.",
                problems=[p for p, _ in problems]))
    return out


# ---------------------------------------------------------------------------
# AD attack-path analysis over a provided graph
# ---------------------------------------------------------------------------

_HIGH_VALUE_NAMES = {
    "domain admins", "enterprise admins", "schema admins",
    "administrators", "domain controllers", "enterprise domain controllers",
    "krbtgt", "group policy creator owners", "dnsadmins",
    "account operators", "backup operators", "server operators",
    "print operators", "cert publishers",
}
_EDGE_EXPLANATIONS = {
    "memberof": "is a member of, inheriting its privileges",
    "adminto": "has local admin on, yielding control of that host",
    "genericall": "has full control over",
    "genericwrite": "can write attributes of",
    "writedacl": "can rewrite the ACL of",
    "writeowner": "can take ownership of",
    "owns": "owns",
    "addmember": "can add members to",
    "addself": "can add itself to",
    "forcechangepassword": "can reset the password of",
    "readgmsapassword": "can read the managed password of",
    "readlapspassword": "can read the local admin password for",
    "allowedtodelegate": "may delegate as users to",
    "allowedtoact": "may act on behalf of users to",
    "hassession": "exposes a logon session of",
    "canrdp": "can RDP to",
    "canpsremote": "can PSRemote to",
    "executedcom": "can execute via DCOM on",
    "sqladmin": "is SQL admin on",
    "contains": "contains",
    "gplink": "is linked by GPO to",
    "trustedby": "is trusted by",
    "addkeycredentiallink": "can add a key credential to",
    "writespn": "can write SPNs on",
    "getchanges": "can replicate directory changes from",
    "getchangesall": "can replicate all directory secrets from",
    "dcsync": "can replicate directory secrets from",
    "enroll": "can enrol in certificate template",
    "certauthas": "issues certificates authenticating as / granting",
    "getchanges": "can replicate directory changes from",
}
# Edges whose abuse is direct object control (higher severity paths).
_CONTROL_EDGES = {
    "genericall", "writedacl", "writeowner", "owns", "addmember",
    "forcechangepassword", "readgmsapassword", "getchangesall", "dcsync",
    "addkeycredentiallink",
}


def _edge_key(raw: Any) -> str:
    return re.sub(r"[^a-z]", "", str(raw or "").lower())


def _node_tier(node: Dict[str, Any]) -> Optional[int]:
    tier = _num(_first(node, "tier", "admin_tier"))
    return int(tier) if tier is not None else None


def _is_high_value(node: Dict[str, Any]) -> bool:
    if _bool(_first(node, "high_value", "highvalue", "is_high_value")):
        return True
    if _node_tier(node) == 0:
        return True
    name = str(_first(node, "name", "id") or "").split("\\")[-1].lower()
    if name in _HIGH_VALUE_NAMES:
        return True
    return str(node.get("type") or "").lower() == "domain"


# ---------------------------------------------------------------------------
# ADCS (certificate services) posture over provided template/CA exports
# ---------------------------------------------------------------------------

_LOW_PRIV_PRINCIPALS = {
    "everyone", "authenticated users", "domain users", "domain computers",
    "users", "builtin\\users", "nt authority\\authenticated users",
    "anonymous", "guest",
}
_CLIENT_AUTH_EKU = ("1.3.6.1.5.5.7.3.2", "client authentication",
                    "1.3.6.1.4.1.311.20.2.2", "smart card logon",
                    "1.3.6.1.5.2.3.4", "pkinit")
_ANY_PURPOSE_EKU = ("2.5.29.37.0", "any purpose", "anypurpose")
_AGENT_EKU = ("1.3.6.1.4.1.311.20.2.1", "certificate request agent",
              "enrollment agent")
_WRITE_ACL_RIGHTS = {"genericall", "writedacl", "writeowner",
                     "genericwrite", "fullcontrol", "writeproperty",
                     "write"}
_PRIVILEGED_HOLDER = re.compile(
    r"(?i)(domain admins|enterprise admins|schema admins|"
    r"administrators|pki|cert(ificate)?[-_ ]?admin|ca[-_ ]?admin|"
    r"system|domain controllers)")


def _is_low_priv(principal: Any) -> bool:
    name = str(principal or "").strip().lower()
    short = name.split("\\")[-1]
    return name in _LOW_PRIV_PRINCIPALS or short in _LOW_PRIV_PRINCIPALS


def _eku_text(template: Dict[str, Any]) -> Tuple[List[str], str]:
    ekus = [str(e) for e in _str_list(_first(
        template, "ekus", "extended_key_usage", "extended_key_usages",
        "application_policies", "eku"))]
    return ekus, " ".join(ekus).lower()


def _template_guarded(template: Dict[str, Any]) -> bool:
    if _bool(_first(template, "manager_approval",
                    "requires_manager_approval",
                    "ca_certificate_manager_approval")) is True:
        return True
    signatures = _num(_first(template, "authorized_signatures",
                             "required_signatures",
                             "ra_signature_count"))
    return signatures is not None and signatures >= 1


def _supplies_subject(template: Dict[str, Any]) -> bool:
    if _bool(_first(template, "enrollee_supplies_subject",
                    "supply_in_request",
                    "subject_supplied_in_request")) is True:
        return True
    flags = _first(template, "subject_name_flags",
                   "certificate_name_flags", "msPKI-Certificate-Name-Flag")
    if isinstance(flags, (int, float)):
        return bool(int(flags) & 0x1)  # ENROLLEE_SUPPLIES_SUBJECT
    return "enrollee_supplies_subject" in str(flags or "").lower() \
        or "supply" in str(flags or "").lower()


def _low_priv_enrollers(template: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for entry in _as_list(_first(template, "enrollment_permissions",
                                 "enroll_permissions", "permissions")):
        if isinstance(entry, dict):
            principal = _first(entry, "principal", "name", "account")
            rights = _rights_text(_first(entry, "rights", "access",
                                         "permission"))
            if _is_low_priv(principal) and (
                    "enroll" in rights or not rights):
                out.append(str(principal))
        elif _is_low_priv(entry):
            out.append(str(entry))
    for principal in _str_list(_first(template, "enrollable_by",
                                      "can_enroll")):
        if _is_low_priv(principal):
            out.append(principal)
    return sorted(set(out))


def _acl_low_priv_writers(entries: Any) -> List[str]:
    out: List[str] = []
    for entry in _as_list(entries):
        if not isinstance(entry, dict):
            continue
        principal = _first(entry, "principal", "name", "account")
        rights = {_edge_key(r) for r in _str_list(
            _first(entry, "rights", "access", "permission"))}
        if not rights:
            rights = {_edge_key(_rights_text(entry.get("rights")))}
        if _is_low_priv(principal) and rights & _WRITE_ACL_RIGHTS:
            out.append(str(principal))
    return sorted(set(out))


def _adcs_finding(check: str, sev: Severity, title: str, desc: str,
                  *, subject: str, evidence: Any,
                  remediation: str,
                  confidence: str = "LIKELY") -> Finding:
    check_id = f"network_ad.adcs_{check}"
    return _finding(sev, "adcs", title, desc, evidence=evidence,
                    remediation=remediation, confidence=confidence,
                    check_id=check_id, kind=check_id, subject=subject)


def analyze_adcs(adcs: Any) -> Dict[str, Any]:
    """ADCS ESC-family checks over provided template/CA exports.

    Observed tier: every finding cites the template/CA object it was
    read from.  Guarded templates (manager approval or authorised
    signatures) do not fire the enrolment-abuse checks -- approval is
    the compensating control, not a detail to wave past.
    """
    empty = {"findings": [], "templates": 0, "cas": 0,
             "enrollable_templates": []}
    if not isinstance(adcs, dict) or not adcs:
        return empty
    templates = [t for t in _as_list(_first(
        adcs, "templates", "certificate_templates", "adcs_templates"))
        if isinstance(t, dict)][:_MAX_LIST]
    cas = [c for c in _as_list(_first(
        adcs, "cas", "certificate_authorities", "authorities"))
        if isinstance(c, dict)][:_MAX_LIST]
    findings: List[Finding] = []
    enrollable: List[Dict[str, Any]] = []

    for template in templates:
        name = str(_first(template, "name", "template_name", "id")
                   or "?")
        ekus, eku_text = _eku_text(template)
        client_auth = any(marker in eku_text
                          for marker in _CLIENT_AUTH_EKU)
        any_purpose = any(marker in eku_text
                          for marker in _ANY_PURPOSE_EKU) or (
                              "ekus" in template and not ekus)
        agent = any(marker in eku_text for marker in _AGENT_EKU)
        supplies = _supplies_subject(template)
        guarded = _template_guarded(template)
        enrollers = _low_priv_enrollers(template)
        schema_version = _num(_first(template, "schema_version",
                                     "msPKI-Template-Schema-Version"))
        auth_capable = client_auth or any_purpose
        if enrollers and auth_capable and supplies and not guarded:
            enrollable.append({"template": name,
                               "principals": enrollers,
                               "esc": "esc1"})
        evidence = {"template": name, "ekus": ekus[:10],
                    "enrollee_supplies_subject": supplies,
                    "low_priv_enrollers": enrollers,
                    "manager_approval": guarded,
                    "schema_version": schema_version}
        if supplies and client_auth and enrollers and not guarded:
            findings.append(_adcs_finding(
                "esc1", Severity.CRITICAL,
                f"ADCS ESC1: template {name} lets low-privileged "
                "enrollers supply the subject for client-auth certs",
                f"{', '.join(enrollers)} can enrol in {name} with a "
                "subject/SAN of their choosing and a client-"
                "authentication EKU, i.e. request a certificate as "
                "another principal (including privileged ones).",
                subject=name, evidence=evidence,
                remediation="Remove enrollee-supplies-subject, "
                            "restrict enrolment, or require manager "
                            "approval/authorised signatures."))
        if any_purpose and enrollers and not guarded:
            findings.append(_adcs_finding(
                "esc2", Severity.HIGH,
                f"ADCS ESC2: any-purpose template {name} enrolable "
                "by low-privileged principals",
                "An any-purpose (or EKU-less) certificate can be "
                "used for authentication and other purposes beyond "
                "the template's intent.",
                subject=name, evidence=evidence,
                remediation="Scope EKUs to the single intended "
                            "purpose; restrict enrolment."))
        if agent and enrollers and not guarded:
            findings.append(_adcs_finding(
                "esc3", Severity.HIGH,
                f"ADCS ESC3: enrollment-agent template {name} "
                "enrolable by low-privileged principals",
                "Enrollment-agent certificates can request "
                "certificates on behalf of other users.",
                subject=name, evidence=evidence,
                remediation="Restrict agent templates to dedicated "
                            "enrollment-agent accounts with approval."))
        writers = _acl_low_priv_writers(_first(
            template, "acl", "template_acl", "security_descriptor"))
        owner = _first(template, "owner", "template_owner")
        if _is_low_priv(owner):
            writers = sorted(set(writers + [str(owner)]))
        if writers:
            findings.append(_adcs_finding(
                "esc4", Severity.HIGH,
                f"ADCS ESC4: weak ACL on template {name}",
                f"{', '.join(writers)} can rewrite template {name} "
                "(write/DACL/owner rights), turning it into an "
                "ESC1-style template at will.",
                subject=name,
                evidence={**evidence, "acl_writers": writers},
                remediation="Remove write rights for low-privileged "
                            "principals on certificate templates."))
        no_sec_ext = _bool(_first(
            template, "no_security_extension",
            "ct_flag_no_security_extension")) is True or \
            "no_security_extension" in str(_first(
                template, "certificate_name_flags",
                "subject_name_flags") or "").lower()
        if no_sec_ext and supplies and auth_capable and enrollers \
                and not guarded:
            findings.append(_adcs_finding(
                "esc9", Severity.HIGH,
                f"ADCS ESC9: template {name} omits the security "
                "extension with supplied subject",
                "Certificates without the NTDS CA security extension "
                "rely on weak name mapping, so a supplied subject "
                "can impersonate another account.",
                subject=name, evidence=evidence,
                remediation="Clear the no-security-extension flag; "
                            "enforce strong certificate binding."))
        for policy in _as_list(_first(
                template, "issuance_policies", "application_policies_detail")):
            if not isinstance(policy, dict):
                continue
            linked = _first(policy, "oid_group_link",
                            "msds_oidtogrouplink", "linked_group",
                            "group_link")
            if linked and enrollers and not guarded:
                findings.append(_adcs_finding(
                    "esc13", Severity.HIGH,
                    f"ADCS ESC13: template {name} issuance policy "
                    f"linked to group {linked}",
                    "Enrolling in this template grants the linked "
                    "group's privileges via the issuance-policy OID.",
                    subject=name,
                    evidence={**evidence, "oid_group_link": str(linked)},
                    remediation="Remove the OID-to-group link or "
                                "restrict enrolment to the group's "
                                "intended members."))
                enrollable.append({"template": name,
                                   "principals": enrollers,
                                   "esc": "esc13",
                                   "group": str(linked)})
        if schema_version is not None and schema_version <= 1 \
                and supplies and auth_capable and enrollers \
                and not guarded:
            findings.append(_adcs_finding(
                "esc15", Severity.HIGH,
                f"ADCS ESC15: schema-v1 template {name} with "
                "supplied subject",
                "Schema v1 templates let the requester inject "
                "application policies/EKUs into the issued "
                "certificate (EKUwu-class), bypassing template "
                "EKU scoping.",
                subject=name, evidence=evidence,
                remediation="Upgrade to schema v2+ templates, "
                            "remove supplied subject, restrict "
                            "enrolment."))

    for ca in cas:
        name = str(_first(ca, "name", "ca_name", "id") or "?")
        writers = _acl_low_priv_writers(_first(
            ca, "acl", "ca_acl", "security_descriptor"))
        if writers:
            findings.append(_adcs_finding(
                "esc5", Severity.HIGH,
                f"ADCS ESC5: weak ACL on CA/PKI object {name}",
                f"{', '.join(writers)} hold write-class rights on "
                "the CA object, a direct path to template/CA "
                "takeover.",
                subject=name,
                evidence={"ca": name, "acl_writers": writers},
                remediation="Restrict CA/PKI container ACLs to PKI "
                            "administrators."))
        edit_flags = str(_first(ca, "edit_flags", "policy_flags")
                         or "")
        if "EDITF_ATTRIBUTESUBJECTALTNAME2" in edit_flags.upper() \
                or _bool(ca.get("san_edit_flag")) is True:
            findings.append(_adcs_finding(
                "esc6", Severity.CRITICAL,
                f"ADCS ESC6: CA {name} honours requester-supplied "
                "SAN (EDITF_ATTRIBUTESUBJECTALTNAME2)",
                "Any enrollee can put an arbitrary SAN in the "
                "request and receive a certificate as that "
                "principal.",
                subject=name,
                evidence={"ca": name, "edit_flags": edit_flags[:200]},
                remediation="Clear EDITF_ATTRIBUTESUBJECTALTNAME2 "
                            "on the CA policy module."))
        for field_name, label in (("manage_ca", "ManageCA"),
                                  ("manage_certificates",
                                   "ManageCertificates")):
            holders = [h for h in _str_list(_first(
                ca, field_name, field_name + "_holders"))
                if not _PRIVILEGED_HOLDER.search(h)]
            if holders:
                findings.append(_adcs_finding(
                    "esc7", Severity.HIGH,
                    f"ADCS ESC7: {label} on {name} held by "
                    + ", ".join(holders[:5]),
                    f"{label} rights let holders approve requests, "
                    "manage templates/CA configuration and issue "
                    "certificates outside normal enrolment policy.",
                    subject=f"{name}:{label}",
                    evidence={"ca": name, "right": label,
                              "holders": holders[:15]},
                    remediation="Restrict ManageCA/ManageCertificates "
                                "to PKI administrators."))
        endpoints: List[Dict[str, Any]] = []
        web = ca.get("web_enrollment")
        if isinstance(web, dict) and _bool(
                web.get("enabled")) is not False:
            endpoints.append(web)
        endpoints.extend(e for e in _as_list(_first(
            ca, "enrollment_endpoints", "web_enrollment_endpoints"))
            if isinstance(e, dict))
        for endpoint in endpoints:
            url = str(_first(endpoint, "url", "endpoint") or "")
            epa = _bool(_first(endpoint, "extended_protection",
                               "epa", "channel_binding"))
            if url.lower().startswith("http://"):
                findings.append(_adcs_finding(
                    "esc8", Severity.CRITICAL,
                    f"ADCS ESC8: HTTP web enrollment relay endpoint "
                    f"on {name}: {url}",
                    "NTLM relay to HTTP certificate enrollment "
                    "yields a certificate as the relayed principal "
                    "(classic DC/machine-account relay).",
                    subject=f"{name}:{url}",
                    evidence={"ca": name, "url": url,
                              "extended_protection": epa},
                    remediation="Disable HTTP web enrollment or "
                                "require HTTPS with Extended "
                                "Protection (EPA) and signing."))
            elif url.lower().startswith("https://") and epa is False:
                findings.append(_adcs_finding(
                    "esc8", Severity.MEDIUM,
                    f"ADCS ESC8 shape: HTTPS web enrollment without "
                    f"Extended Protection on {name}: {url}",
                    "Without EPA/channel binding, relayed NTLM "
                    "authentication to enrollment remains possible "
                    "in some configurations.",
                    subject=f"{name}:{url}",
                    evidence={"ca": name, "url": url,
                              "extended_protection": epa},
                    confidence="POSSIBLE",
                    remediation="Enable Extended Protection for "
                                "Authentication on enrollment "
                                "endpoints."))
        if _bool(_first(ca, "rpc_enrollment_encryption_required",
                        "enforce_encryption_rpc",
                        "if_enforceencrypticertrequest")) is False:
            findings.append(_adcs_finding(
                "esc11", Severity.HIGH,
                f"ADCS ESC11: RPC enrollment on {name} does not "
                "require encryption",
                "Unencrypted RPC certificate requests allow NTLM "
                "relay to the CA RPC interface.",
                subject=name,
                evidence={"ca": name,
                          "rpc_enrollment_encryption_required": False},
                remediation="Require encrypted RPC enrollment "
                            "(IF_ENFORCEENCRYPTICERTREQUEST)."))
    for container in _as_list(_first(adcs, "pki_containers",
                                     "pki_objects")):
        if not isinstance(container, dict):
            continue
        writers = _acl_low_priv_writers(container.get("acl"))
        cname = str(container.get("name") or "pki-container")
        if writers:
            findings.append(_adcs_finding(
                "esc5", Severity.HIGH,
                f"ADCS ESC5: weak ACL on PKI container {cname}",
                f"{', '.join(writers)} can write PKI container "
                "objects (templates/CA configuration).",
                subject=cname,
                evidence={"container": cname, "acl_writers": writers},
                remediation="Restrict PKI container ACLs to PKI "
                            "administrators."))

    mapping = adcs.get("certificate_mapping")
    if isinstance(mapping, dict):
        enforcement = _num(_first(
            mapping, "strong_certificate_binding_enforcement",
            "certificate_binding_enforcement"))
        if enforcement is not None and enforcement < 2:
            findings.append(_adcs_finding(
                "esc10", Severity.HIGH if enforcement == 0
                else Severity.MEDIUM,
                "ADCS ESC10: weak certificate mapping enforcement "
                f"(level {int(enforcement)})",
                "DCs accept weakly-mapped certificates, so a "
                "certificate with a spoofed subject can authenticate "
                "as another account.",
                subject="certificate_mapping",
                evidence={"strong_certificate_binding_enforcement":
                          int(enforcement)},
                remediation="Set StrongCertificateBindingEnforcement "
                            "to 2 (full enforcement) on DCs."))
        weak_maps = _str_list(_first(
            mapping, "weak_explicit_mappings",
            "alt_security_identities_weak"))
        if weak_maps:
            findings.append(_adcs_finding(
                "esc14", Severity.MEDIUM,
                "ADCS ESC14: weak explicit certificate mappings for "
                + ", ".join(weak_maps[:5]),
                "Explicit altSecurityIdentities mappings without "
                "strong issuer/serial binding can be abused with "
                "certificates from another CA.",
                subject="certificate_mapping",
                evidence={"weak_explicit_mappings": weak_maps[:15]},
                remediation="Use strong explicit mappings "
                            "(issuer + serial) only."))
    return {"findings": findings, "templates": len(templates),
            "cas": len(cas), "enrollable_templates": enrollable}


# ---------------------------------------------------------------------------
# AD attack-path analysis over a provided graph (graph_engine backed)
# ---------------------------------------------------------------------------

_ACL_EDGE_KINDS = {
    "genericall": "GenericAll", "fullcontrol": "GenericAll",
    "writedacl": "WriteDacl", "writeowner": "WriteOwner",
    "addmember": "AddMember", "addself": "AddSelf",
    "forcechangepassword": "ForceChangePassword",
    "genericwrite": "GenericWrite", "writeproperty": "GenericWrite",
    "addkeycredentiallink": "AddKeyCredentialLink",
    "dcsync": "DCSync", "getchangesall": "DCSync",
    "getchanges": "GetChanges", "readgmsapassword": "ReadGMSAPassword",
    "readlapspassword": "ReadLAPSPassword", "writespn": "WriteSPN",
    "owns": "Owns", "allowedtoact": "AllowedToAct",
    "allowedtodelegate": "AllowedToDelegate",
}


def analyze_ad_graph(graph: Dict[str, Any], *,
                     max_path_findings: int = 25,
                     adcs: Optional[Dict[str, Any]] = None,
                     ) -> Dict[str, Any]:
    """Shortest paths to high-value nodes, choke points, tiering issues.

    Built on :mod:`app.graph_engine` (typed nodes/edges, per-edge
    citation).  Explicit edges plus derived edges from provided ACL
    entries, sessions, local-admin lists, delegation/RBCD attributes,
    shadow-credential (msDS-KeyCredentialLink) writers, DCSync
    holders and enrolable ADCS templates.  Deterministic; paths and
    choke points are tier ``simulated``, direct-right observations
    (DCSync/shadow-credential writers) tier ``observed``.
    """
    from .graph_engine import Graph

    empty: Dict[str, Any] = {"paths": [], "choke_points": [],
                             "tiering_violations": [], "findings": [],
                             "nodes": 0, "edges": 0,
                             "paths_total": 0, "paths_truncated": False,
                             "high_value_targets": [],
                             "graph": {}, "truncated": False}
    graph = graph if isinstance(graph, dict) else {}
    if not graph and not adcs:
        return empty
    nodes: Dict[str, Dict[str, Any]] = {}
    raw_nodes = _first(graph, "nodes", "principals", "objects")
    if isinstance(raw_nodes, (list, tuple)):
        raw_nodes = list(raw_nodes)[:_MAX_GRAPH_NODES]
    object_entries: List[Dict[str, Any]] = []
    for raw in (raw_nodes if isinstance(raw_nodes, (list, tuple))
                else _as_list(raw_nodes)):
        if isinstance(raw, str):
            raw = {"id": raw}
        if not isinstance(raw, dict):
            continue
        nid = str(_first(raw, "id", "name", "object_id") or "")
        if nid:
            nodes[nid] = raw
            object_entries.append(raw)
    # Extra object records may carry ACL/session/delegation detail
    # without being declared as nodes first.
    for raw in _as_list(graph.get("objects")):
        if isinstance(raw, dict):
            nid = str(_first(raw, "id", "name", "object_id") or "")
            if nid and nid not in nodes:
                nodes[nid] = raw
            if nid:
                object_entries.append(raw)
    if not nodes and not adcs:
        return empty

    engine = Graph(max_nodes=_MAX_GRAPH_NODES, max_edges=_MAX_GRAPH_EDGES)
    for nid in sorted(nodes):
        node = nodes[nid]
        engine.add_node(nid, type=str(node.get("type") or "unknown"),
                        label=nid,
                        attrs={"tier": _node_tier(node),
                               "high_value": _is_high_value(node)})

    def resolve(name: Any) -> str:
        """Map a principal reference to a known node id when possible."""
        text = str(name or "").strip()
        if text in nodes:
            return text
        short = text.split("\\")[-1]
        if short in nodes:
            return short
        if short.endswith("$") and short[:-1] in nodes:
            return short[:-1]
        return text

    derived_findings: List[Finding] = []

    def add_edge(src: Any, dst: Any, kind: str, citation: str,
                 *, require_known: bool = False) -> None:
        s, d = resolve(src), resolve(dst)
        if not s or not d or s == d:
            return
        if require_known and (s not in nodes or d not in nodes):
            return
        if s not in nodes:
            nodes[s] = {"id": s}
            engine.add_node(s, type="principal", label=s)
        if d not in nodes:
            nodes[d] = {"id": d}
            engine.add_node(d, type="principal", label=d)
        engine.add_edge(s, d, kind, citation=citation)

    # Explicit edges: unknown endpoints are ignored (export noise),
    # matching the pre-engine behaviour.
    raw_edges = _first(graph, "edges", "relationships", "links")
    if isinstance(raw_edges, (list, tuple)):
        raw_edges = list(raw_edges)[:_MAX_GRAPH_EDGES]
    for raw in (raw_edges if isinstance(raw_edges, (list, tuple))
                else _as_list(raw_edges)):
        if not isinstance(raw, dict):
            continue
        src = str(_first(raw, "source", "from", "start", "principal")
                  or "")
        dst = str(_first(raw, "target", "to", "end", "object") or "")
        etype = str(_first(raw, "type", "relation", "relationship",
                           "edge") or "RelatedTo")
        if str(raw.get("direction") or "").lower() == "reverse":
            src, dst = dst, src
        citation = str(_first(raw, "citation", "source_record",
                              "evidence") or f"edge {src} -[{etype}]-> {dst}")
        add_edge(src, dst, etype, citation, require_known=True)

    # Derived edges from ACL entries (graph-level and per-object).
    def acl_edges(entries: Any, default_object: str = "") -> None:
        for entry in _as_list(entries):
            if not isinstance(entry, dict):
                continue
            principal = _first(entry, "principal", "name", "account",
                               "source")
            obj = _first(entry, "object", "target", "on") \
                or default_object
            for right in _str_list(_first(entry, "rights", "access",
                                          "permission")):
                kind = _ACL_EDGE_KINDS.get(_edge_key(right))
                if kind and principal and obj:
                    add_edge(principal, obj, kind,
                             f"ACL on {obj}: {principal} has {right}")

    acl_edges(graph.get("acl"))
    acl_edges(graph.get("acls"))
    for entry in object_entries:
        oid = str(_first(entry, "id", "name", "object_id") or "")
        if not oid:
            continue
        acl_edges(_first(entry, "acl", "acls", "permissions"), oid)
        for group in _str_list(_first(entry, "member_of", "groups",
                                      "memberOf")):
            add_edge(oid, group, "MemberOf", f"{oid} member_of {group}")
        for principal in _str_list(_first(
                entry, "local_admins", "admins", "admin_to_principals")):
            add_edge(principal, oid, "AdminTo",
                     f"{principal} is local admin on {oid}")
        for user in _str_list(_first(entry, "sessions", "session_users",
                                     "logged_on_users")):
            add_edge(oid, user, "HasSession",
                     f"session of {user} on {oid}")
        for writer in _str_list(_first(
                entry, "key_credential_link_writers",
                "msds_keycredentiallink_writers",
                "shadow_credential_writers")):
            add_edge(writer, oid, "AddKeyCredentialLink",
                     f"{writer} can write msDS-KeyCredentialLink "
                     f"on {oid}")
            if not _PRIVILEGED_HOLDER.search(str(writer)):
                check_id = "network_ad.shadow_credential_writer"
                derived_findings.append(_finding(
                    Severity.HIGH, "ad_graph",
                    f"Shadow-credential writer: {writer} can write "
                    f"msDS-KeyCredentialLink on {oid}",
                    "Writing a key credential enables certificate-"
                    "based authentication as the target (shadow "
                    "credentials). Observed in provided ACL data.",
                    evidence={"writer": str(writer), "target": oid},
                    remediation="Remove KeyCredentialLink write "
                                "rights from non-admin principals; "
                                "monitor the attribute.",
                    check_id=check_id, kind=check_id,
                    writer=str(writer), target=oid))
        for actor in _str_list(_first(
                entry, "allowed_to_act_on_behalf",
                "msds_allowed_to_act_on_behalf_of_other_identity",
                "rbcd_actors")):
            add_edge(actor, oid, "AllowedToAct",
                     f"RBCD on {oid} allows {actor}")
        for target in _str_list(_first(
                entry, "allowed_to_delegate_to",
                "msds_allowed_to_delegate_to",
                "constrained_delegation")):
            host = target.split("/", 1)[-1].split(":")[0] \
                if "/" in target else target
            add_edge(oid, host, "AllowedToDelegate",
                     f"{oid} may delegate to {target}")
        for holder in _str_list(_first(entry, "dcsync_holders",
                                       "replication_holders")):
            add_edge(holder, oid, "DCSync",
                     f"{holder} holds replication rights on {oid}")

    for session in _as_list(graph.get("sessions")):
        if isinstance(session, dict):
            host = _first(session, "host", "computer", "machine")
            user = _first(session, "user", "account", "principal")
            if host and user:
                add_edge(host, user, "HasSession",
                         f"session of {user} on {host}")
    for entry in _as_list(_first(graph, "local_admins", "admin_to")):
        if isinstance(entry, dict):
            principal = _first(entry, "principal", "user", "account")
            computer = _first(entry, "computer", "host", "target")
            if principal and computer:
                add_edge(principal, computer, "AdminTo",
                         f"{principal} is local admin on {computer}")

    targets = sorted(n for n, node in nodes.items()
                     if _is_high_value(node))
    # DCSync holders: edge to the domain/DC target + observed finding.
    dcsync_target = next(
        (t for t in targets
         if str(nodes[t].get("type") or "").lower() == "domain"),
        targets[0] if targets else "Domain Admins")
    for holder in _str_list(_first(graph, "dcsync_holders",
                                   "replication_holders",
                                   "get_changes_all_holders")):
        add_edge(holder, dcsync_target, "DCSync",
                 f"{holder} holds DCSync replication rights")
        if not _PRIVILEGED_HOLDER.search(holder):
            check_id = "network_ad.dcsync_holder"
            derived_findings.append(_finding(
                Severity.CRITICAL, "ad_graph",
                f"DCSync rights held by {holder}",
                "Replication rights (GetChanges+GetChangesAll) "
                "allow extracting every domain credential hash, "
                "including krbtgt. Observed in provided data.",
                evidence={"holder": holder, "target": dcsync_target},
                remediation="Remove replication rights from "
                            "non-DC principals; audit DS-Replication "
                            "ACLs on the domain root.",
                check_id=check_id, kind=check_id, holder=holder))

    # ADCS enrolment edges: low-priv enroller -> template -> DA/group.
    if adcs:
        adcs_result = analyze_adcs(adcs)
        for item in adcs_result["enrollable_templates"]:
            template_node = f"template:{item['template']}"
            destination = item.get("group") or "Domain Admins"
            if destination not in nodes:
                nodes[destination] = {"id": destination, "type": "group",
                                      "high_value": True}
                engine.add_node(destination, type="group",
                                label=destination,
                                attrs={"high_value": True})
            for principal in item["principals"]:
                add_edge(principal, template_node, "Enroll",
                         f"{principal} can enrol in ADCS template "
                         f"{item['template']} ({item['esc'].upper()})")
            add_edge(template_node, destination, "CertAuthAs",
                     f"certificate from {item['template']} "
                     f"authenticates as / grants {destination}")
        targets = sorted(n for n, node in nodes.items()
                         if _is_high_value(node)
                         or n == "Domain Admins")

    if not engine.nodes:
        return empty
    enabled_sources = [n for n in engine.nodes
                       if _bool(nodes.get(n, {}).get("enabled"))
                       is not False]
    engine_paths = engine.paths_to_targets(
        targets, sources=enabled_sources, max_steps=_MAX_PATH_STEPS)
    reachable: set = set()
    for target in targets:
        reachable |= engine.reachable_to(target)
    paths_total = len([s for s in reachable
                       if s in set(enabled_sources)
                       and s not in set(targets)])
    paths: List[Dict[str, Any]] = []
    for path in engine_paths:
        steps = [{
            "from": e.src, "edge": e.kind, "to": e.dst,
            "citation": e.citation,
            "explanation": f"{e.src} "
                           f"{_EDGE_EXPLANATIONS.get(_edge_key(e.kind), 'is related to')} "
                           f"{e.dst}",
        } for e in path.edges]
        paths.append({
            "source": path.source, "target": path.target,
            "length": path.length, "steps": steps,
            "path": path.to_text(),
            "control_edges": [s["edge"] for s in steps
                              if _edge_key(s["edge"]) in _CONTROL_EDGES],
        })
    paths_truncated = len(paths) < paths_total

    choke_points = engine.choke_points(
        targets, sources=enabled_sources, max_candidates=50)

    violations: List[Dict[str, Any]] = []
    for edge in sorted(engine.edges,
                       key=lambda e: (e.src, e.dst, e.kind)):
        src_tier = _node_tier(nodes.get(edge.src, {}))
        dst_tier = _node_tier(nodes.get(edge.dst, {}))
        key = _edge_key(edge.kind)
        reason = ""
        if dst_tier == 0 and src_tier is not None and src_tier > 0:
            reason = (f"tier-{src_tier} principal holds {edge.kind} "
                      f"over tier-0 {edge.dst}")
        elif key == "hassession" and dst_tier == 0 and \
                (src_tier is None or src_tier > 0):
            reason = f"tier-0 session exposed on lower-tier {edge.src}"
        if reason and len(violations) < _MAX_VIOLATIONS:
            violations.append({"source": edge.src, "edge": edge.kind,
                               "target": edge.dst,
                               "source_tier": src_tier,
                               "target_tier": dst_tier,
                               "reason": reason})

    findings: List[Finding] = list(derived_findings)
    for path in paths[:max_path_findings]:
        sev = (Severity.CRITICAL if path["length"] <= 2
               else Severity.HIGH if path["length"] <= 4
               else Severity.MEDIUM)
        check_id = "network_ad.attack_path"
        findings.append(_finding(
            sev, "ad_graph",
            f"AD attack path: {path['source']} -> {path['target']} "
            f"({path['length']} step(s))",
            "Modelled over the provided graph (simulated, not live): "
            + path["path"] + ". "
            + "; ".join(s["explanation"] for s in path["steps"]) + ".",
            tier="simulated", confidence="POSSIBLE",
            evidence={"path": path["path"], "steps": path["steps"]},
            remediation="Break the cheapest edge: remove excess ACLs/"
                        "membership, tier privileged accounts, and "
                        "rotate exposed credentials.",
            check_id=check_id, kind=check_id,
            source=path["source"], target=path["target"],
            length=path["length"], path=path["path"],
            steps=path["steps"]))
    for choke in choke_points[:10]:
        if choke["sources_disconnected_if_removed"] < 1:
            continue
        check_id = "network_ad.choke_point"
        findings.append(_finding(
            Severity.HIGH, "ad_graph",
            f"AD choke point: {choke['node']} on "
            f"{choke['paths_through']} shortest path(s)",
            f"Removing/hardening {choke['node']} disconnects "
            f"{choke['sources_disconnected_if_removed']} source(s) from "
            "high-value targets in the provided graph: "
            + ", ".join(choke["disconnected_sources"][:10]) + ".",
            tier="simulated", confidence="POSSIBLE",
            evidence=choke,
            remediation="Prioritise ACL/membership cleanup and "
                        "monitoring on this node; it is the highest-"
                        "leverage break point.",
            check_id=check_id, kind=check_id, **choke))
    for violation in violations:
        check_id = "network_ad.tiering_violation"
        findings.append(_finding(
            Severity.HIGH, "ad_graph",
            f"AD tiering violation: {violation['source']} "
            f"-[{violation['edge']}]-> {violation['target']}",
            violation["reason"].capitalize() + ". Lower tiers must not "
            "control or host sessions of higher tiers.",
            tier="observed", confidence="LIKELY",
            evidence=violation,
            remediation="Enforce tiering: separate admin accounts per "
                        "tier, deny tier-0 logon to lower-tier hosts.",
            check_id=check_id, kind=check_id, **violation))
    return {"paths": paths, "choke_points": choke_points,
            "tiering_violations": violations, "findings": findings,
            "nodes": len(engine.nodes), "edges": len(engine.edges),
            "paths_total": paths_total,
            "paths_truncated": paths_truncated,
            "high_value_targets": targets,
            "graph": engine.summary(),
            "truncated": engine.truncated}


# ---------------------------------------------------------------------------
# DNS posture
# ---------------------------------------------------------------------------

_TAKEOVER_FINGERPRINTS = (
    "s3.amazonaws.com", "s3-website", "azurewebsites.net",
    "cloudapp.azure.com", "trafficmanager.net", "github.io",
    "herokuapp.com", "herokudns.com", "shopify.com", "myshopify.com",
    "fastly.net", "surge.sh", "bitbucket.io", "ghost.io",
    "wordpress.com", "pantheonsite.io", "wpengine.com", "netlify.app",
    "vercel.app", "readthedocs.io", "zendesk.com", "helpscoutdocs.com",
    "unbouncepages.com", "cargocollective.com", "statuspage.io",
    "firebaseapp.com", "web.app", "appspot.com", "cloudfront.net",
)


def _dns_records(dns: Dict[str, Any]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    raw = _first(dns, "records", "zone_records", "rrsets")
    if isinstance(raw, dict):
        for rtype, values in raw.items():
            for value in _as_list(values):
                if isinstance(value, dict):
                    records.append({"type": str(rtype).upper(), **value})
                else:
                    records.append({"type": str(rtype).upper(),
                                    "name": dns.get("domain", ""),
                                    "value": str(value)})
    for item in _as_list(raw if isinstance(raw, list) else []):
        if isinstance(item, dict):
            records.append({
                "name": str(_first(item, "name", "host", "owner") or ""),
                "type": str(_first(item, "type", "record_type")
                            or "").upper(),
                "value": str(_first(item, "value", "target", "data",
                                    "rdata") or ""),
                **{k: v for k, v in item.items()
                   if k not in ("name", "type", "value")}})
    return records


def analyze_dns(dns: Dict[str, Any]) -> Dict[str, Any]:
    """DNS posture from provided records/observations.

    Absence-based checks (SPF/DMARC/CAA) fire only when a record
    inventory was actually provided, so partial data stays silent
    rather than inventing missing-record claims.
    """
    findings: List[Finding] = []
    inventory: Dict[str, Any] = {"total": 0, "counts": {}, "records": []}
    if not isinstance(dns, dict) or not dns:
        return {"findings": findings, "inventory": inventory}
    domain = str(dns.get("domain") or dns.get("zone") or "")
    records = _dns_records(dns)
    counts = Counter(r["type"] for r in records if r["type"])
    inventory = {
        "domain": domain, "total": len(records),
        "counts": dict(sorted(counts.items())),
        "records": [{"name": r["name"], "type": r["type"],
                     "value": r["value"][:200]} for r in records[:500]],
    }
    has_inventory = bool(records)
    txt = [r for r in records if r["type"] == "TXT"]

    def txt_values(prefix: str, name_hint: str = "") -> List[str]:
        values = []
        for record in txt:
            value = record["value"].strip().strip('"')
            if value.lower().startswith(prefix) and (
                    not name_hint or name_hint in record["name"].lower()):
                values.append(value)
        return values

    # Zone transfer
    zt = _first(dns, "zone_transfer", "axfr")
    zt_allowed = _bool(_first(dns, "zone_transfer_allowed",
                              "axfr_allowed"))
    zt_servers: List[str] = []
    zt_exposed = None
    if isinstance(zt, dict):
        zt_allowed = _bool(_first(zt, "allowed", "success",
                                  "permitted"))
        zt_servers = _str_list(_first(zt, "servers", "nameservers",
                                      "server"))
        zt_exposed = _num(_first(zt, "records_exposed", "record_count"))
    if zt_allowed is True:
        findings.append(_finding(
            Severity.HIGH, "dns",
            f"DNS zone transfer allowed for {domain or 'zone'}",
            "AXFR exposed the zone"
            + (f" ({int(zt_exposed)} records)" if zt_exposed else "")
            + (f" via {', '.join(zt_servers[:5])}" if zt_servers else "")
            + " in provided data.",
            evidence={"domain": domain, "servers": zt_servers,
                      "records_exposed": zt_exposed},
            remediation="Restrict AXFR/IXFR to authorised secondary "
                        "nameservers only (TSIG/IP allowlist).",
            domain=domain, servers=zt_servers))

    # Dangling CNAME / takeover candidates
    for record in records:
        if record["type"] not in ("CNAME", "MX", "NS", "SRV"):
            continue
        status = str(_first(record, "target_status", "status",
                            "resolution") or "").lower()
        resolves = _bool(_first(record, "target_resolves", "resolves"))
        dangling = (status in ("nxdomain", "not_found", "dangling",
                               "unclaimed", "no_such_host")
                    or resolves is False)
        if not dangling:
            continue
        target = record["value"].lower()
        fingerprint = next((f for f in _TAKEOVER_FINGERPRINTS
                            if f in target), "")
        findings.append(_finding(
            Severity.HIGH if fingerprint else Severity.MEDIUM, "dns",
            (f"Subdomain takeover candidate: {record['name']} -> "
             f"{record['value']}" if fingerprint else
             f"Dangling {record['type']} record: {record['name']} -> "
             f"{record['value']}"),
            "The target no longer resolves"
            + (f" and matches a claimable service ({fingerprint}), so "
               "an attacker may be able to claim it and serve content "
               "under this name." if fingerprint else
               ", leaving a dangling pointer that may be claimable or "
               "abusable."),
            confidence="LIKELY" if fingerprint else "POSSIBLE",
            evidence={"name": record["name"], "type": record["type"],
                      "value": record["value"], "target_status": status},
            remediation="Remove the dangling record or reclaim the "
                        "target resource; audit CNAMEs on decommission.",
            name=record["name"], target=record["value"],
            fingerprint=fingerprint))

    # SPF
    spf_values = txt_values("v=spf1")
    explicit_spf = _first(dns, "spf", "spf_record")
    if explicit_spf:
        spf_values = [str(explicit_spf)]
    has_mx = counts.get("MX", 0) > 0 or bool(dns.get("mx"))
    if has_inventory and not spf_values and (has_mx or dns.get("spf_checked")):
        findings.append(_finding(
            Severity.MEDIUM, "dns", f"No SPF record for {domain}",
            "Mail-sending domain publishes no SPF policy, easing "
            "sender spoofing.",
            evidence={"domain": domain, "mx_present": has_mx},
            remediation="Publish SPF ending in -all listing only real "
                        "senders.",
            domain=domain))
    if len(spf_values) > 1:
        findings.append(_finding(
            Severity.MEDIUM, "dns",
            f"Multiple SPF records for {domain}",
            "More than one SPF TXT record is a permanent error; "
            "receivers may ignore SPF entirely.",
            evidence={"domain": domain, "count": len(spf_values)},
            remediation="Merge into a single SPF record.",
            domain=domain, count=len(spf_values)))
    for spf in spf_values[:1]:
        low = spf.lower()
        lookups = len(re.findall(
            r"\b(include|a|mx|ptr|exists|redirect)[:=]", low))
        if "+all" in low or re.search(r"(?<!\S)all(?!\S)", low) and \
                not re.search(r"[-~?]all", low):
            findings.append(_finding(
                Severity.HIGH, "dns",
                f"SPF +all allows any sender for {domain}",
                "The SPF policy authorises the whole internet to send "
                "as this domain.",
                evidence={"domain": domain, "spf": spf[:300]},
                remediation="Replace +all with -all and explicit senders.",
                domain=domain))
        elif "?all" in low:
            findings.append(_finding(
                Severity.MEDIUM, "dns",
                f"SPF ?all is neutral for {domain}",
                "Neutral SPF gives receivers no spoofing signal.",
                evidence={"domain": domain, "spf": spf[:300]},
                remediation="Move to ~all then -all once senders are "
                            "inventoried.",
                domain=domain))
        elif "~all" in low:
            findings.append(_finding(
                Severity.LOW, "dns",
                f"SPF ~all (softfail) for {domain}",
                "Softfail is weaker than -all once senders are known.",
                confidence="POSSIBLE",
                evidence={"domain": domain, "spf": spf[:300]},
                remediation="Move to -all when sender inventory is "
                            "complete.",
                domain=domain))
        if lookups > 10:
            findings.append(_finding(
                Severity.MEDIUM, "dns",
                f"SPF exceeds 10 DNS lookups for {domain} ({lookups})",
                "Over the RFC 7208 lookup limit, SPF evaluation "
                "permerrors and protection is lost.",
                evidence={"domain": domain, "lookups": lookups},
                remediation="Flatten includes / remove unused mechanisms "
                            "to stay within 10 lookups.",
                domain=domain, lookups=lookups))
        if re.search(r"\bptr\b", low):
            findings.append(_finding(
                Severity.LOW, "dns", f"SPF ptr mechanism for {domain}",
                "The ptr mechanism is slow, unreliable and deprecated.",
                confidence="POSSIBLE",
                evidence={"domain": domain, "spf": spf[:300]},
                remediation="Replace ptr with a/mx/ip mechanisms.",
                domain=domain))

    # DMARC
    dmarc_values = txt_values("v=dmarc1", "_dmarc")
    explicit_dmarc = _first(dns, "dmarc", "dmarc_record")
    if explicit_dmarc:
        dmarc_values = [str(explicit_dmarc)]
    if has_inventory and not dmarc_values and \
            (has_mx or dns.get("dmarc_checked")):
        findings.append(_finding(
            Severity.MEDIUM, "dns", f"No DMARC record for {domain}",
            "No DMARC policy means spoofed mail faces no domain-level "
            "enforcement or reporting.",
            evidence={"domain": domain},
            remediation="Publish DMARC (start p=none with rua, move to "
                        "quarantine/reject).",
            domain=domain))
    for dmarc in dmarc_values[:1]:
        tags = dict(re.findall(r"(\w+)\s*=\s*([^;]+)", dmarc.lower()))
        policy = (tags.get("p") or "").strip()
        if policy == "none":
            findings.append(_finding(
                Severity.LOW, "dns",
                f"DMARC p=none (monitor only) for {domain}",
                "DMARC is published but not enforcing; spoofed mail is "
                "still delivered.",
                evidence={"domain": domain, "dmarc": dmarc[:300]},
                remediation="Progress to p=quarantine then p=reject.",
                domain=domain))
        pct = _num(tags.get("pct"))
        if pct is not None and pct < 100:
            findings.append(_finding(
                Severity.LOW, "dns",
                f"DMARC pct={int(pct)} partial enforcement for {domain}",
                "Only a fraction of failing mail gets the DMARC policy.",
                confidence="POSSIBLE",
                evidence={"domain": domain, "pct": int(pct)},
                remediation="Raise pct to 100 once reports are clean.",
                domain=domain, pct=int(pct)))
        sub = (tags.get("sp") or "").strip()
        if sub and policy in ("quarantine", "reject") and sub == "none":
            findings.append(_finding(
                Severity.LOW, "dns",
                f"DMARC sp=none weakens subdomains of {domain}",
                "Subdomain policy is weaker than the organisational "
                "policy.",
                confidence="POSSIBLE",
                evidence={"domain": domain, "dmarc": dmarc[:300]},
                remediation="Align sp with p unless a subdomain "
                            "exception is documented.",
                domain=domain))

    # DKIM
    dkim_entries = [d for d in _as_list(_first(dns, "dkim",
                                               "dkim_selectors"))
                    if isinstance(d, dict)]
    for record in txt:
        if "_domainkey" in record["name"].lower():
            dkim_entries.append({"selector": record["name"],
                                 "value": record["value"]})
    if _bool(dns.get("dkim_checked")) is True and not dkim_entries:
        findings.append(_finding(
            Severity.MEDIUM, "dns", f"No DKIM selector found for {domain}",
            "Checked selectors publish no DKIM key; mail cannot be "
            "DKIM-aligned.",
            evidence={"domain": domain},
            remediation="Enable DKIM signing with >=2048-bit keys.",
            domain=domain))
    for entry in dkim_entries:
        selector = str(entry.get("selector") or "?")
        value = str(entry.get("value") or "")
        bits = _num(_first(entry, "key_bits", "key_size", "bits"))
        if bits is None and value:
            match = re.search(r"p=([A-Za-z0-9+/=]+)", value)
            if match:
                # Rough RSA modulus size from base64 DER length.
                bits = max(0, (len(match.group(1)) * 6 // 8 - 40) * 8)
            if re.search(r"p=\s*(;|$)", value):
                findings.append(_finding(
                    Severity.HIGH, "dns",
                    f"DKIM key revoked/empty for selector {selector}",
                    "An empty p= tag revokes the selector; mail signed "
                    "with it fails verification.",
                    evidence={"domain": domain, "selector": selector},
                    remediation="Rotate to a fresh selector/key or remove "
                                "the revoked record.",
                    domain=domain, selector=selector))
                continue
        if bits is not None and 0 < bits < 2048:
            findings.append(_finding(
                Severity.HIGH if bits < 1024 else Severity.MEDIUM, "dns",
                f"Weak DKIM key ({int(bits)}-bit) for selector {selector}",
                "Short DKIM keys can be factored, enabling forged "
                "signatures.",
                evidence={"domain": domain, "selector": selector,
                          "key_bits": int(bits)},
                remediation="Rotate to 2048-bit (or Ed25519) DKIM keys.",
                domain=domain, selector=selector, key_bits=int(bits)))
        if re.search(r"(?i)\bt=y\b", value):
            findings.append(_finding(
                Severity.LOW, "dns",
                f"DKIM selector {selector} in testing mode (t=y)",
                "Testing mode tells verifiers to ignore failures.",
                confidence="POSSIBLE",
                evidence={"domain": domain, "selector": selector},
                remediation="Remove t=y once signing is verified.",
                domain=domain, selector=selector))

    # DNSSEC / wildcard / open resolver / CAA
    dnssec = dns.get("dnssec")
    dnssec_enabled = None
    if isinstance(dnssec, dict):
        dnssec_enabled = _bool(_first(dnssec, "enabled", "signed",
                                      "validates"))
        if dnssec_enabled and _bool(dnssec.get("ds_present")) is False:
            findings.append(_finding(
                Severity.MEDIUM, "dns",
                f"DNSSEC signed but no DS record for {domain}",
                "Without a parent DS record the chain of trust is "
                "broken and validation does not happen.",
                evidence={"domain": domain},
                remediation="Publish the DS record at the registrar.",
                domain=domain))
    elif dnssec is not None:
        dnssec_enabled = _bool(dnssec)
    if dnssec_enabled is False:
        findings.append(_finding(
            Severity.LOW, "dns", f"DNSSEC not enabled for {domain}",
            "Unsigned zone answers can be spoofed to resolvers that "
            "would otherwise validate.",
            confidence="POSSIBLE",
            evidence={"domain": domain},
            remediation="Sign the zone and publish DS at the parent.",
            domain=domain))

    wildcard = dns.get("wildcard")
    wildcard_on = (_bool(wildcard.get("present")) if isinstance(
        wildcard, dict) else _bool(wildcard))
    if wildcard_on is True or any(
            r["name"].startswith("*.") for r in records):
        findings.append(_finding(
            Severity.LOW, "dns", f"Wildcard DNS record for {domain}",
            "Wildcard answers mask dangling names, complicate takeover "
            "detection, and can make any subdomain appear to exist.",
            confidence="POSSIBLE",
            evidence={"domain": domain},
            remediation="Remove the wildcard or scope it narrowly and "
                        "monitor claimed names.",
            domain=domain))

    resolver = _first(dns, "open_resolver", "resolver")
    recursive = _bool(_first(dns, "recursion_allowed",
                              "open_resolver_allowed"))
    resolver_servers: List[str] = []
    if isinstance(resolver, dict):
        recursive = _bool(_first(resolver, "recursive", "recursion",
                                 "open", "allowed"))
        resolver_servers = _str_list(_first(resolver, "servers",
                                            "server"))
    if recursive is True:
        findings.append(_finding(
            Severity.MEDIUM, "dns",
            f"Open resolver recursion (DNS) for {domain or 'nameserver'}",
            "Recursive service to arbitrary clients enables DNS "
            "amplification abuse and cache poisoning surface"
            + (f" via {', '.join(resolver_servers[:5])}."
               if resolver_servers else "."),
            evidence={"domain": domain, "servers": resolver_servers},
            remediation="Restrict recursion to trusted client networks; "
                        "authoritative servers should not recurse.",
            domain=domain, servers=resolver_servers))

    if has_inventory and counts.get("CAA", 0) == 0 and \
            (counts.get("A", 0) or counts.get("AAAA", 0)):
        findings.append(_finding(
            Severity.LOW, "dns", f"No CAA record for {domain}",
            "Any CA may issue certificates for this domain.",
            confidence="POSSIBLE",
            evidence={"domain": domain},
            remediation="Publish CAA limiting issuance to your CAs.",
            domain=domain))

    if has_inventory:
        findings.append(_finding(
            Severity.INFO, "dns",
            f"DNS records inventory for {domain or 'zone'}: "
            f"{len(records)} record(s)",
            "Record types observed in provided data: "
            + ", ".join(f"{k}={v}" for k, v in
                        sorted(counts.items())) + ".",
            confidence="INFO",
            evidence={"domain": domain, "counts": dict(counts)},
            domain=domain, counts=dict(counts)))
    return {"findings": findings, "inventory": inventory}


# ---------------------------------------------------------------------------
# Wave 32 D4 bundle routing (app.network_ad_diff)
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("network_ad_corpus", "directory_corpus",
                "domain_snapshots", "directory_snapshots",
                "dc_snapshots", "corpus")
_AGGREGATE_KEYS = ("network_ad_activity_aggregates",
                   "auth_aggregates",
                   "directory_event_aggregates",
                   "activity_aggregates", "auth_event_aggregates",
                   "events")
_BASELINE_KEYS = ("network_ad_baseline_snapshot",
                  "baseline_snapshot", "snapshot_baseline",
                  "baseline")
_CURRENT_KEYS = ("network_ad_current_snapshot",
                 "current_snapshot", "snapshot_current",
                 "current")
_BUNDLE_KEYS = _CORPUS_KEYS + _AGGREGATE_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_network_ad_corpus(corpus, *, events=()):
    """Corpus discovery over domain snapshots + auth/directory
    aggregates (app.network_ad_diff, corpus-seeded offline,
    provided data only, no directory contacted, no bind or
    authentication attempted, no credential used)."""
    from .network_ad_diff import discover_network_ad_corpus as _d
    return _d(corpus, events=events)


def analyze_network_ad_differential(baseline, current):
    """Snapshot differential between two domain corpora
    (app.network_ad_diff)."""
    from .network_ad_diff import \
        analyze_network_ad_differential as _d
    return _d(baseline, current)


# Lane-name aliases.
discover_directory_corpus = discover_network_ad_corpus
analyze_directory_differential = analyze_network_ad_differential


def _split_bundle(data):
    """Split a corpus/differential bundle dict.

    Returns (discovery, differential, extra_findings).  The bundle
    keys are consumed here only; base analysis of the surrounding
    payload is untouched.
    """
    bundle = dict(data) if isinstance(data, dict) else {}
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    aggregates = []
    for key in _AGGREGATE_KEYS:
        if bundle.get(key):
            aggregates = bundle.pop(key)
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
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra: List[Finding] = []
    if corpus is not None or aggregates:
        found, discovery = discover_network_ad_corpus(
            corpus if corpus is not None else [],
            events=aggregates if isinstance(aggregates, list)
            else [aggregates])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_network_ad_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra


def _merge_bundle_findings(findings, extra):
    """Additive merge: bundle findings appended, deduplicated by
    (check_id, subject/title) against base findings and each
    other; base findings are never altered or dropped."""
    seen = set()
    for finding in findings:
        meta = finding.metadata if isinstance(
            finding.metadata, dict) else {}
        seen.add((str(meta.get("check_id", "")),
                  str(meta.get("subject", "") or finding.title)))
    for finding in extra:
        meta = finding.metadata if isinstance(
            finding.metadata, dict) else {}
        key = (str(meta.get("check_id", "")),
               str(meta.get("subject", "") or finding.title))
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)
    return findings


# ---------------------------------------------------------------------------
# Combined entry point
# ---------------------------------------------------------------------------

def analyze_network_ad_data(ctx: Any,
                            data: Dict[str, Any],
                            network_ad_corpus: Any = None,
                            network_ad_activity_aggregates: Any = None,
                            network_ad_baseline_snapshot: Any = None,
                            network_ad_current_snapshot: Any = None,
                            ) -> ScanResult:
    """Run every network/AD lane over one provided-data payload.

    Accepted shapes (all optional): ``hosts[]`` with per-host
    ``smb``/``ldap``/``kerberos`` blocks, top-level ``kerberos`` /
    ``accounts`` / ``password_policy``, ``ad_graph`` (aliases
    ``directory_graph``/``graph``), ``adcs`` (template/CA exports,
    ESC family), and ``dns``.

    Wave 32 provided-data inputs (all offline, corpus-seeded):
    ``network_ad_corpus``/``corpus`` (directory/domain/DC
    snapshot exports), ``network_ad_activity_aggregates``/
    ``events`` (auth/directory-event aggregates), and
    ``network_ad_baseline_snapshot``/``baseline`` +
    ``network_ad_current_snapshot``/``current`` for the snapshot
    differential (``app.network_ad_diff``), as payload keys or
    keyword inputs.  Bundle findings merge additively with
    dedup; base findings are untouched, aggregates are provided
    data and never VERIFIED, and no directory call, bind or
    authentication is made and no credential used.
    """
    started = time.time()
    if ctx is not None and getattr(ctx, "kill_switch", None) is not None:
        ctx.kill_switch.check("network_ad")
    data = data if isinstance(data, dict) else {}
    findings: List[Finding] = []

    hosts = data.get("hosts") or []
    if isinstance(hosts, dict):
        hosts = [dict(v, host=k) if isinstance(v, dict) else {"host": k}
                 for k, v in hosts.items()]
    host_count = 0
    if isinstance(hosts, (list, tuple)):
        hosts = list(hosts)[:_MAX_HOSTS]
    for host_entry in _as_list(hosts):
        if not isinstance(host_entry, dict):
            continue
        host_count += 1
        name = str(_first(host_entry, "host", "name", "ip", "hostname")
                   or "?")
        role = str(host_entry.get("role") or "")
        findings.extend(analyze_smb(name, host_entry.get("smb") or {},
                                    role=role))
        findings.extend(analyze_ldap(name, host_entry.get("ldap") or {}))
        if isinstance(host_entry.get("kerberos"), dict):
            findings.extend(analyze_kerberos(
                host_entry["kerberos"], host=name))
        if isinstance(host_entry.get("dns"), dict):
            findings.extend(analyze_dns(host_entry["dns"])["findings"])

    kerb = data.get("kerberos") if isinstance(
        data.get("kerberos"), dict) else {}
    accounts = data.get("accounts") or data.get("directory_accounts")
    policy = data.get("password_policy")
    if kerb or accounts or policy:
        findings.extend(analyze_kerberos(
            kerb,
            accounts=accounts if isinstance(accounts, list) else None,
            password_policy=policy if isinstance(policy, dict) else None))

    adcs = _first(data, "adcs", "certificate_services", "pki",
                  "adcs_export")
    if not isinstance(adcs, dict) and (
            data.get("certificate_templates") or data.get("cas")):
        adcs = data
    adcs_result = analyze_adcs(adcs if isinstance(adcs, dict) else {})
    findings.extend(adcs_result["findings"])

    graph = _first(data, "ad_graph", "directory_graph", "graph",
                   "ad_directory_graph")
    graph_result = analyze_ad_graph(
        graph if isinstance(graph, dict) else {},
        adcs=adcs if isinstance(adcs, dict) and adcs else None)
    findings.extend(graph_result["findings"])

    dns_result = analyze_dns(data.get("dns") if isinstance(
        data.get("dns"), dict) else {})
    findings.extend(dns_result["findings"])

    # Wave 32 bundle routing: corpus/baseline/current/events keys
    # (payload or keyword) route to discovery/differential;
    # findings merge additively after base dedup below.
    bundle = {key: data[key] for key in _BUNDLE_KEYS
              if key in data}
    if network_ad_corpus is not None:
        bundle["network_ad_corpus"] = network_ad_corpus
    if network_ad_activity_aggregates is not None:
        bundle["network_ad_activity_aggregates"] = \
            network_ad_activity_aggregates
    if network_ad_baseline_snapshot is not None:
        bundle["network_ad_baseline_snapshot"] = \
            network_ad_baseline_snapshot
    if network_ad_current_snapshot is not None:
        bundle["network_ad_current_snapshot"] = \
            network_ad_current_snapshot
    discovery, differential, bundle_findings = _split_bundle(
        bundle)

    # Deterministic de-duplication on (category, title).
    deduped: List[Finding] = []
    seen = set()
    for finding in findings:
        key = (finding.category, finding.title)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    _merge_bundle_findings(deduped, bundle_findings)

    if ctx is not None and getattr(ctx, "audit", None) is not None:
        ctx.audit.record("network_ad", mode=getattr(ctx, "mode", ""),
                         detail=f"{len(deduped)} finding(s)",
                         decider=getattr(ctx, "decider", "operator"))
    return ScanResult(
        scanner_name="network_ad",
        description="SMB/LDAP/Kerberos posture, AD attack paths, "
                    "ADCS ESC checks, DNS posture over provided data",
        scan_time=time.time() - started,
        findings=deduped,
        metadata={
            "tier": "observed",
            "hosts": host_count,
            "ad_graph": {
                "nodes": graph_result["nodes"],
                "edges": graph_result["edges"],
                "high_value_targets":
                    graph_result["high_value_targets"],
                "paths": [{k: p[k] for k in
                           ("source", "target", "length", "path")}
                          for p in graph_result["paths"][:100]],
                "choke_points": graph_result["choke_points"][:20],
                "tiering_violations":
                    graph_result["tiering_violations"][:50],
                "graph": graph_result.get("graph", {}),
                "truncated": graph_result.get("truncated", False),
                "paths_total": graph_result.get("paths_total", 0),
                "paths_truncated":
                    graph_result.get("paths_truncated", False),
            },
            "adcs": {"templates": adcs_result["templates"],
                     "cas": adcs_result["cas"],
                     "enrollable_templates":
                         adcs_result["enrollable_templates"][:50]},
            "dns": {"inventory": dns_result["inventory"]},
            "discovery": discovery,
            "differential": differential,
        })


class NetworkAdScanner:
    """Scanner wrapper: provided SMB/LDAP/Kerberos/AD/DNS exports (offline).

    Reads ``network_ad_paths`` from settings; each path is a JSON/YAML file
    (a top-level ``network_ad`` key is unwrapped, matching
    --universal-input) or a directory of such files.  Wave 32
    bundle keys (``network_ad_corpus``/``corpus``,
    ``network_ad_activity_aggregates``/``events``,
    ``network_ad_baseline_snapshot``/``baseline``,
    ``network_ad_current_snapshot``/``current``) inside those
    files route to corpus discovery/differential additively.
    """

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "network_ad"

    @property
    def description(self) -> str:
        return ("SMB/LDAP/Kerberos posture, AD attack paths and DNS "
                "posture over provided data (offline); "
                "Wave 32 D4 corpus discovery over directory/domain/"
                "DC snapshots + auth/directory-event aggregates and "
                "snapshot differential in app.network_ad_diff "
                "(corpus-seeded offline, aggregates provided data "
                "never VERIFIED, no directory calls, binds or "
                "credentials)")

    def scan(self) -> ScanResult:
        from pathlib import Path

        started = time.time()
        paths = [str(p) for p in
                 (getattr(self._settings, "network_ad_paths", []) or [])]
        if not paths:
            return ScanResult(scanner_name="network_ad",
                              description=self.description,
                              scan_time=time.time() - started,
                              metadata={"enabled": False})
        files: List[Path] = []
        errors: List[str] = []
        for path in paths:
            p = Path(path)
            if p.is_dir():
                files.extend(sorted(
                    f for f in p.rglob("*")
                    if f.is_file() and f.suffix.lower()
                    in (".json", ".yaml", ".yml")))
            elif p.is_file():
                files.append(p)
            else:
                errors.append(f"{path}: not found")
        findings: List[Finding] = []
        sources: List[str] = []
        hosts = 0
        discovery: Dict[str, Any] = {}
        differential: Dict[str, Any] = {}
        for f in files[:200]:
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
                if f.suffix.lower() in (".yaml", ".yml"):
                    from .templates.yaml_loader import load_yaml
                    data = load_yaml(text)
                else:
                    data = json.loads(text)
                if isinstance(data, dict) and isinstance(
                        data.get("network_ad"), dict):
                    data = data["network_ad"]
                if not isinstance(data, dict):
                    errors.append(f"{f}: expected a JSON/YAML object")
                    continue
                result = analyze_network_ad_data(None, data)
            except Exception as exc:  # one bad input must not kill the lane
                errors.append(f"{f}: {exc}")
                continue
            findings.extend(result.findings)
            hosts += int(result.metadata.get("hosts", 0) or 0)
            if result.metadata.get("discovery"):
                discovery = result.metadata["discovery"]
            if result.metadata.get("differential"):
                differential = result.metadata["differential"]
            sources.append(str(f))
        return ScanResult(
            scanner_name="network_ad",
            description=self.description,
            scan_time=time.time() - started,
            findings=findings,
            metadata={
                "enabled": True, "tier": "observed",
                "summary": {"files": len(sources), "hosts": hosts,
                            "findings": len(findings)},
                "hosts": hosts, "sources": sources, "errors": errors,
                "discovery": discovery,
                "differential": differential,
            })
