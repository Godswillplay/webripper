"""VoIP / unified-communications lane (offline, provided data only).

Analyses operator-provided SIP/RTP/SRTP, registrar/proxy, SBC, PBX
(Asterisk/FreeSWITCH/Kamailio-style), phone-provisioning and UC
(Teams/Zoom/Webex-style) configuration exports: JSON/YAML-ish dicts,
``key=value`` config text, dialplan snippets, or directories of them.

Strictly offline: never registers, invites, probes or connects to any
registrar, proxy, SBC, phone or UC tenant.  Every finding carries
``tier="observed"`` and confidence ``LIKELY`` (direct config fact) or
``POSSIBLE`` -- never ``VERIFIED`` from provided data.  Secrets, PINs
and digest material are always redacted in evidence.  Ingest is
bounded in files, bytes, lines, flatten nodes and findings.  Absence
is not flagged: a partial export only yields findings for settings it
actually states (commented lines and placeholder/env references are
ignored).

Wave 22 adds offline corpus discovery + snapshot differential over
voice-system snapshots and call/CDR event aggregates
(``app.voip_diff``); call aggregates are provided data, never
VERIFIED, and discovery is corpus-seeded offline.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import Finding, ScanResult, Severity

MAX_FILES = 200
MAX_FILE_BYTES = 2_000_000
MAX_LINES = 100_000
MAX_LINE_CHARS = 8192
MAX_FLATTEN_NODES = 50_000
MAX_DEPTH = 64
MAX_FINDINGS = 1000
MAX_PER_CHECK = 100
MAX_WALK_DIRS = 5000
EVIDENCE_CHARS = 400

CATEGORY = "voip_uc"
TIER = "observed"

# check name -> (severity, title, cwe, description, remediation)
_CATALOG: Dict[str, Tuple[Severity, str, str, str, str]] = {}


def _check(name: str, sev: Severity, title: str, cwe: str, desc: str,
           remediation: str) -> None:
    _CATALOG[name] = (sev, title, cwe, desc, remediation)


_check("sip_cleartext_transport", Severity.HIGH,
       "SIP signalling over cleartext transport (UDP/TCP without TLS)",
       "CWE-319",
       "SIP REGISTER/INVITE signalling is configured over UDP or plain "
       "TCP, exposing credentials (digest exchanges), call metadata and "
       "SDP to interception and tampering.",
       "Require SIP over TLS (SIPS, port 5061) for endpoints, trunks and "
       "federation; disable UDP/TCP listeners or restrict them to a "
       "trusted voice VLAN with SBC enforcement.")
_check("srtp_disabled", Severity.HIGH,
       "RTP media encryption (SRTP) disabled", "CWE-311",
       "Media encryption is disabled, so voice/video RTP streams travel "
       "in cleartext and can be intercepted and reconstructed.",
       "Require SRTP (SDES over TLS signalling or DTLS-SRTP) on every "
       "endpoint, trunk and conference bridge; reject plain RTP offers.")
_check("srtp_weak_crypto", Severity.MEDIUM,
       "SRTP configured with weak/null crypto suite", "CWE-327",
       "The configured SRTP crypto suite uses a NULL, DES or RC4 "
       "transform that provides no meaningful media confidentiality.",
       "Use AES_CM_256_HMAC_SHA1_80 or AEAD_AES_256_GCM SRTP suites and "
       "remove NULL/DES/RC4 suites from endpoint and SBC profiles.")
_check("tls_verification_disabled", Severity.HIGH,
       "SIP/UC TLS certificate verification disabled", "CWE-295",
       "TLS peer certificate verification is disabled, so signalling "
       "can be intercepted by any machine-in-the-middle presenting an "
       "arbitrary certificate.",
       "Enable certificate chain and hostname verification against the "
       "organisation CA / public roots for every SIP TLS and UC "
       "connection.")
_check("tls_weak_protocol", Severity.MEDIUM,
       "Weak TLS protocol version allowed for SIP/UC", "CWE-327",
       "The configuration permits SSLv3 or TLS 1.0/1.1, which have "
       "known weaknesses and fail modern compliance baselines.",
       "Set the minimum TLS version to 1.2 (prefer 1.3) on registrars, "
       "proxies, SBCs, phones and UC connectors.")
_check("digest_auth_weak", Severity.MEDIUM,
       "SIP digest authentication uses MD5 or no qop", "CWE-327",
       "Digest authentication is configured with MD5 (or without qop), "
       "making captured digest exchanges cheap to crack offline and "
       "replayable in some modes.",
       "Prefer TLS client certificates / OAuth for UC and SHA-256 "
       "digest (RFC 8760) with qop=auth where digest auth is required; "
       "enforce long random extension secrets.")
_check("auth_disabled", Severity.CRITICAL,
       "SIP authentication disabled (unauthenticated REGISTER/INVITE)",
       "CWE-306",
       "The registrar/proxy accepts registrations or calls without "
       "authentication, allowing anyone who can reach it to impersonate "
       "extensions and place calls.",
       "Require authentication for every REGISTER and INVITE, reject "
       "unauthenticated requests at the SBC, and alert on auth failures.")
_check("anonymous_calling_enabled", Severity.HIGH,
       "Anonymous/guest SIP calling allowed", "CWE-862",
       "Anonymous or guest callers may place calls through the system, "
       "a classic toll-fraud and impersonation entry point.",
       "Disable anonymous/guest calling (e.g. allowguest=no); route any "
       "required inbound anonymous traffic to a restricted context with "
       "no outbound PSTN access.")
_check("open_registrar_proxy", Severity.CRITICAL,
       "Open registrar/proxy accepts any domain or caller", "CWE-862",
       "The registrar/proxy is configured open (any domain/caller "
       "accepted), making it usable as a free relay for toll fraud and "
       "spam calls.",
       "Restrict accepted domains and source networks, require auth, "
       "and enforce ACLs at the SBC so only known trunks/endpoints can "
       "register or relay.")
_check("default_credentials", Severity.HIGH,
       "Default VoIP/UC credentials in use", "CWE-798",
       "Default extension, voicemail, phone-admin or PBX credentials "
       "are indicated in the provided configuration (values redacted).",
       "Change every default credential, disable default accounts, and "
       "provision per-device unique secrets from a vault.")
_check("hardcoded_sip_credentials", Severity.HIGH,
       "Hardcoded SIP/trunk/extension secret in configuration", "CWE-798",
       "A plaintext SIP, trunk or extension secret is present in the "
       "provided configuration (value redacted); anyone with the export "
       "can register as that identity.",
       "Move secrets to a managed vault / environment references, "
       "rotate exposed values, and restrict config-export access.")
_check("weak_extension_secret", Severity.MEDIUM,
       "Weak/short extension secret or PIN-style password", "CWE-521",
       "An extension secret is short or numeric-only, so online or "
       "offline guessing against digest auth is practical.",
       "Use long random extension secrets (>=16 chars) generated per "
       "device; never derive them from the extension number.")
_check("toll_fraud_dialplan", Severity.HIGH,
       "Dialplan permits unrestricted international/outbound dialling",
       "CWE-284",
       "International dialling is unrestricted or the dialplan sends "
       "arbitrary dialled numbers to an outbound trunk, enabling toll "
       "fraud from any compromised or anonymous endpoint.",
       "Restrict outbound/international routes by class of service, "
       "require account codes for premium/international calls, cap "
       "concurrent calls and spend, and alert on anomalous destinations.")
_check("premium_rate_unrestricted", Severity.HIGH,
       "Premium-rate dialling unrestricted", "CWE-284",
       "Premium-rate (e.g. 900/09) destinations are allowed without "
       "restriction, a direct toll-fraud monetisation path.",
       "Block premium-rate ranges by default and allow them only for "
       "named users with spend caps and alerting.")
_check("external_call_forward_unrestricted", Severity.MEDIUM,
       "Call forwarding to external numbers unrestricted", "CWE-284",
       "Users/endpoints may forward calls unconditionally to external "
       "PSTN numbers, which attackers abuse for toll fraud and "
       "voicemail-box takeover chains.",
       "Restrict external forwarding by class of service, require "
       "admin approval, and audit forwarding changes.")
_check("voicemail_pin_weak", Severity.MEDIUM,
       "Voicemail PIN default or too short", "CWE-521",
       "Voicemail PINs are default, short or numeric-trivial, allowing "
       "mailbox takeover and outbound-call abuse via voicemail features.",
       "Enforce voicemail PIN length >=6 (prefer 8), block trivial/"
       "repeated PINs, force change from default, and lock after "
       "failed attempts.")
_check("voicemail_email_unencrypted", Severity.MEDIUM,
       "Voicemail-to-email sent without transport encryption", "CWE-319",
       "Voicemail audio/transcripts are emailed over unencrypted SMTP, "
       "exposing message content in transit and in mailboxes.",
       "Require TLS for voicemail notification delivery, prefer "
       "link-to-portal over audio attachments, and apply retention/DLP "
       "to voicemail mail.")
_check("sbc_management_exposed", Severity.HIGH,
       "SBC/PBX management interface publicly exposed", "CWE-284",
       "The SBC or PBX management/admin interface is exposed to "
       "untrusted networks, giving attackers a direct path to full "
       "voice-platform control.",
       "Bind management to a dedicated admin network/VPN, enforce MFA "
       "and source ACLs, and never expose admin planes to the internet.")
_check("sbc_dos_protection_disabled", Severity.MEDIUM,
       "SBC rate limiting / DoS protection disabled", "CWE-770",
       "SBC request rate limiting or DoS protection is disabled (or "
       "session limits are unlimited), so INVITE/REGISTER floods can "
       "exhaust the voice platform.",
       "Enable SBC rate limiting, topology hiding, malformed-message "
       "dropping and per-source session caps; alert on flood patterns.")
_check("registrar_rate_limit_disabled", Severity.MEDIUM,
       "Registrar/proxy rate limiting or brute-force protection disabled",
       "CWE-770",
       "Registration/invite rate limiting or brute-force protection "
       "(e.g. fail2ban-style banning) is disabled, allowing credential "
       "guessing against extensions.",
       "Enable per-source auth rate limits and automatic banning, and "
       "alert on registration failure bursts.")
_check("emergency_calling_not_configured", Severity.HIGH,
       "Emergency calling (E911/112) not configured", "CWE-693",
       "Emergency calling is disabled or unconfigured in the provided "
       "export; calls to emergency numbers may fail or reach the wrong "
       "answering point without location.",
       "Configure and test emergency calling with dispatchable "
       "location (ELIN/MLTS) for every site and softphone population, "
       "per local regulation.")
_check("emergency_location_stale", Severity.MEDIUM,
       "Emergency location updates disabled or stale", "CWE-693",
       "Location update for nomadic/remote endpoints is disabled or "
       "stale, so emergency calls may report a wrong dispatchable "
       "location.",
       "Enable automatic location discovery/update for nomadic "
       "endpoints and audit location records on moves.")
_check("recording_unencrypted", Severity.HIGH,
       "Call recordings stored/transferred unencrypted", "CWE-311",
       "Call recording encryption is disabled, exposing sensitive "
       "conversations (often containing payment/health data) at rest.",
       "Encrypt recordings at rest with managed keys and in transit "
       "with TLS; restrict decryption to audited roles.")
_check("recording_retention_excessive", Severity.MEDIUM,
       "Call recording retention excessive or indefinite", "CWE-359",
       "Recordings are retained beyond a year or indefinitely, "
       "expanding privacy/PCI exposure and breach impact.",
       "Set recording retention to the minimum regulatory/business "
       "period with automated deletion and legal-hold exceptions.")
_check("recording_access_unrestricted", Severity.HIGH,
       "Call recording access unrestricted/public", "CWE-284",
       "Recordings are accessible to all users or publicly, allowing "
       "anyone with the link/account to listen to recorded calls.",
       "Restrict recording access to named, audited roles; disable "
       "public/anyone links and log every playback/download.")
_check("uc_guest_access_unrestricted", Severity.MEDIUM,
       "UC anonymous/guest join or open federation allowed", "CWE-284",
       "Anonymous users may join meetings or federation/external "
       "access is open to all domains, enabling meeting intrusion and "
       "social engineering.",
       "Disable anonymous join, restrict external/federated domains "
       "to an allowlist, and require authenticated guests.")
_check("uc_meeting_passcode_disabled", Severity.MEDIUM,
       "UC meeting passcode not required", "CWE-862",
       "Meetings do not require a passcode, so anyone with (or "
       "guessing) a meeting ID can join.",
       "Require passcodes (embedded in invite links) for all "
       "scheduled and instant meetings.")
_check("uc_waiting_room_disabled", Severity.LOW,
       "UC waiting room/lobby disabled", "CWE-862",
       "The waiting room/lobby is disabled, so joiners enter meetings "
       "without host admission.",
       "Enable waiting room/lobby by default, at least for external "
       "and anonymous participants.")
_check("uc_external_sharing_unrestricted", Severity.MEDIUM,
       "UC recording/chat external sharing unrestricted", "CWE-200",
       "Recordings or chat/files may be shared externally to anyone "
       "with a link, risking disclosure of meeting content.",
       "Restrict external sharing to named recipients/domains, expire "
       "links, and audit external shares.")
_check("topology_hiding_disabled", Severity.LOW,
       "SIP topology hiding disabled (internal addressing disclosed)",
       "CWE-200",
       "Topology hiding is disabled, so Via/Record-Route/Server "
       "headers disclose internal hostnames, IPs and software versions "
       "to external callers.",
       "Enable SBC topology hiding and header normalisation on all "
       "external SIP interfaces.")
_check("phone_provisioning_cleartext", Severity.HIGH,
       "Phone provisioning over cleartext HTTP/TFTP", "CWE-319",
       "Endpoints fetch provisioning/config (often containing SIP "
       "secrets) over HTTP or TFTP, allowing interception and rogue "
       "provisioning.",
       "Provision over HTTPS with per-device authentication (or "
       "802.1X + signed configs); disable TFTP/HTTP provisioning.")
_check("stir_shaken_disabled", Severity.MEDIUM,
       "STIR/SHAKEN attestation disabled or caller ID unrestricted",
       "CWE-347",
       "Outbound caller-ID attestation is disabled or caller ID may "
       "be set arbitrarily, enabling spoofed outbound calls from the "
       "organisation's trunks.",
       "Enable STIR/SHAKEN signing, restrict outbound caller ID to "
       "owned numbers, and monitor attestation failures.")
_check("cdr_sensitive_logging", Severity.MEDIUM,
       "CDR/debug logging captures credentials or sensitive data",
       "CWE-532",
       "CDR or debug logging is configured to capture credentials or "
       "unredacted sensitive call data, creating a secondary secret/"
       "privacy store.",
       "Redact credentials and minimise CDR fields, protect log "
       "access, and set short log retention.")
_check("device_admin_cleartext", Severity.HIGH,
       "Phone/device admin over cleartext protocol (HTTP/Telnet)",
       "CWE-319",
       "Device administration uses HTTP or Telnet, exposing admin "
       "credentials and device control on the voice network.",
       "Require HTTPS/SSH device admin with unique credentials, or "
       "disable local device admin entirely in favour of central "
       "provisioning.")

CHECK_IDS: Tuple[str, ...] = tuple(f"{CATEGORY}.{name}" for name in _CATALOG)

_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|redacted|\[redacted\]|\*+|"
    r"example|none|null|empty|configured|set|required|vault:.*|env:.*|"
    r"secret://.*)$",
    re.IGNORECASE,
)
_DEFAULT_SECRETS = {
    "admin", "admin123", "administrator", "password", "password1",
    "1234", "12345", "123456", "12345678", "0000", "1111", "default",
    "changeme", "change-me", "letmein", "root", "cisco", "polycom",
    "yealink", "grandstream", "snom", "mitel", "avaya", "asterisk",
    "freepbx", "voicemail", "extension", "sip", "123",
}
_SECRET_KEYS = {
    "secret", "sipsecret", "trunksecret", "extensionsecret",
    "sippassword", "trunkpassword", "extensionpassword", "password",
    "adminpassword", "pbxpassword", "voicemailpin", "vmpin",
    "defaultvmpin", "pin",
}
_LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")
_CLEARTEXT_URL_RE = re.compile(r"(?i)\b(http|tftp)://([a-z0-9._-]+(?::\d+)?)")


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key or "").lower())


def _is_placeholder(value: Any) -> bool:
    if value is None:
        return True
    try:
        return bool(_PLACEHOLDER_RE.match(str(value).strip()))
    except (ValueError, RecursionError):
        return False


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on", "required",
                 "allowed", "unrestricted", "public", "anyone", "open"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "notrequired", "restricted", "private", "closed"):
            return False
    return None


def _as_float(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        return None


def _redact(secret: Any) -> str:
    try:
        return f"<redacted len={len(str(secret or ''))}>"
    except (ValueError, RecursionError):
        return "<redacted>"


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._counts: Counter = Counter()
        self._seen: Set[Tuple[str, str, str]] = set()
        self.truncated = False

    def add(self, check_name: str, evidence: str, source: str = "",
            confidence: str = "LIKELY") -> None:
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        if self._counts[check_name] >= MAX_PER_CHECK:
            return
        cid = f"{CATEGORY}.{check_name}"
        ev = (evidence or "")[:EVIDENCE_CHARS]
        sig = (cid, source, ev)
        if sig in self._seen:
            return
        self._seen.add(sig)
        self._counts[check_name] += 1
        sev, title, cwe, desc, rem = _CATALOG[check_name]
        safe_conf = confidence if confidence in ("LIKELY", "POSSIBLE",
                                                 "INFO") else "LIKELY"
        self.findings.append(Finding(
            severity=sev, category=CATEGORY, title=title,
            description=desc, evidence=ev, file_path=source,
            confidence=safe_conf, remediation=rem, tier=TIER,
            metadata={"check_id": cid, "kind": cid, "cwe": cwe,
                      "tier": TIER, "source": source}))


# normalized key -> (check, bad bool value)
_BOOL_RULES: Dict[str, Tuple[str, bool]] = {}


def _bool_rule(check: str, bad: bool, *keys: str) -> None:
    for k in keys:
        _BOOL_RULES[_norm_key(k)] = (check, bad)


_bool_rule("sip_cleartext_transport", False,
           "tls_enabled", "sip_tls_enabled", "use_tls", "tlsenable",
           "sips_enabled")
_bool_rule("srtp_disabled", False,
           "srtp_enabled", "srtp", "media_encryption", "rtp_encryption",
           "rtp_secure_media", "encryption", "media_encryption_enabled")
_bool_rule("tls_verification_disabled", False,
           "tls_verify", "verify_certificate", "certificate_verification",
           "sip_tls_verify", "tls_verify_peer", "verify_peer")
_bool_rule("auth_disabled", False,
           "auth_enabled", "sip_auth_enabled", "authentication_enabled",
           "require_auth", "require_authentication")
_bool_rule("auth_disabled", True,
           "allow_unauthenticated_invite", "allow_unauthenticated_register",
           "unauthenticated_calling", "allow_unauthenticated")
_bool_rule("anonymous_calling_enabled", True,
           "allow_anonymous_calling", "anonymous_calling",
           "allow_guest_calling", "guest_calling", "allowguest",
           "allow_anonymous", "anonymous_calls_allowed")
_bool_rule("open_registrar_proxy", True,
           "open_registrar", "open_proxy", "accept_any_domain",
           "registrar_open", "open_relay", "allow_any_domain")
_bool_rule("default_credentials", True,
           "default_password_in_use", "using_default_credentials",
           "default_credentials", "default_password")
_bool_rule("premium_rate_unrestricted", True,
           "premium_rate_allowed", "allow_premium_rate",
           "premium_dialing_allowed", "allow_900_dialing")
_bool_rule("voicemail_email_unencrypted", False,
           "voicemail_email_tls", "vm_email_tls",
           "voicemail_to_email_encryption", "voicemail_email_encryption")
_bool_rule("sbc_management_exposed", True,
           "sbc_management_public", "management_interface_public",
           "admin_interface_exposed", "sbc_admin_public",
           "management_public", "pbx_admin_public")
_bool_rule("sbc_dos_protection_disabled", False,
           "sbc_rate_limiting", "sbc_dos_protection",
           "dos_protection_enabled", "sbc_rate_limit_enabled")
_bool_rule("registrar_rate_limit_disabled", False,
           "registrar_rate_limiting", "registration_rate_limiting",
           "invite_rate_limiting", "fail2ban_enabled", "sip_fail2ban",
           "brute_force_protection", "rate_limiting")
_bool_rule("emergency_calling_not_configured", False,
           "emergency_calling_enabled", "e911_enabled",
           "emergency_services_enabled", "emergency_calling",
           "emergency_location_configured")
_bool_rule("emergency_location_stale", False,
           "emergency_location_update", "location_update_enabled",
           "emergency_location_updates")
_bool_rule("emergency_location_stale", True,
           "emergency_location_stale", "location_stale")
_bool_rule("recording_unencrypted", False,
           "recording_encryption", "call_recording_encryption",
           "recordings_encrypted")
_bool_rule("uc_guest_access_unrestricted", True,
           "allow_anonymous_users_to_join_meeting", "anonymous_join",
           "allow_anonymous_join", "guest_access_unrestricted",
           "external_access_allow_all_domains",
           "allow_external_users_all_domains", "federation_open",
           "allow_guest_access")
_bool_rule("uc_meeting_passcode_disabled", False,
           "meeting_passcode_required", "require_passcode",
           "passcode_required", "require_meeting_password")
_bool_rule("uc_waiting_room_disabled", False,
           "waiting_room_enabled", "waiting_room", "lobby_enabled")
_bool_rule("topology_hiding_disabled", False,
           "topology_hiding", "topology_hiding_enabled")
_bool_rule("stir_shaken_disabled", False,
           "stir_shaken_enabled", "stir_shaken", "attestation_enabled",
           "caller_id_attestation")
_bool_rule("stir_shaken_disabled", True,
           "outbound_caller_id_unrestricted", "allow_caller_id_spoofing",
           "caller_id_unrestricted")
_bool_rule("cdr_sensitive_logging", True,
           "cdr_log_credentials", "log_credentials",
           "debug_logging_credentials", "cdr_logging_pii",
           "log_sensitive_data")


def _evidence(key: str, value: Any) -> str:
    if _norm_key(key) in _SECRET_KEYS or re.search(
            r"(?i)secret|password|passwd|pin", str(key)):
        return f"{key}={_redact(value)}"
    try:
        return f"{key}={value!r}"[:EVIDENCE_CHARS]
    except (ValueError, RecursionError):
        return f"{key}=<unprintable>"


def _check_leaf(key: str, value: Any, collector: _Collector,
                source: str) -> None:
    nk = _norm_key(key)
    if not nk or isinstance(value, (dict, list)):
        return
    ev = _evidence(key, value)
    try:
        sval = str(value).strip() if value is not None else ""
    except (ValueError, RecursionError):
        sval = ""
    low = sval.lower()
    bval = _as_bool(value)

    rule = _BOOL_RULES.get(nk)
    if rule and bval is not None and bval is rule[1]:
        # "encryption" alone only counts in a media/SRTP sense; the
        # value none/false in a VoIP export is that signal.
        collector.add(rule[0], ev, source)

    if nk in ("transport", "siptransport", "signalingtransport",
              "signallingtransport", "sipprotocol"):
        parts = {p.strip() for p in re.split(r"[,/ ]+", low) if p.strip()}
        if parts & {"udp", "tcp"} and "tls" not in parts:
            collector.add("sip_cleartext_transport", ev, source)
    if nk in ("srtpciphersuite", "cryptosuite", "mediacipher",
              "srtpcipher", "crypto") and re.search(
            r"(?i)\b(null|des|3des|rc4)\b", sval):
        collector.add("srtp_weak_crypto", ev, source)
    if nk in ("tlsversion", "minimumtlsversion", "sslversion",
              "mintlsversion", "tlsminversion") and re.search(
            r"(?i)ssl\s*v?3|tls\s*v?1\.[01]\b|\b1\.[01]\b", sval):
        collector.add("tls_weak_protocol", ev, source)
    if nk in ("digestalgorithm", "authalgorithm", "digestauthalgorithm"):
        if "md5" in low:
            collector.add("digest_auth_weak", ev, source)
    if nk in ("digestqop", "qop") and low in ("", "none", "disabled",
                                              "off"):
        collector.add("digest_auth_weak", ev, source)

    # Secrets: default / hardcoded / weak (all redacted).
    if nk in _SECRET_KEYS and isinstance(value, str) \
            and not _is_placeholder(value):
        if low in _DEFAULT_SECRETS:
            collector.add("default_credentials", ev, source)
        collector.add("hardcoded_sip_credentials", ev, source)
        if nk in ("secret", "extensionsecret", "extensionpassword",
                  "sipsecret", "sippassword") and (
                len(sval) < 12 or sval.isdigit()):
            collector.add("weak_extension_secret", ev, source)
        if nk in ("voicemailpin", "vmpin", "defaultvmpin", "pin") and (
                len(sval) < 6 or low in _DEFAULT_SECRETS
                or len(set(sval)) <= 2):
            collector.add("voicemail_pin_weak", ev, source)
    if nk in ("voicemailpinlength", "vmpinlength", "pinlength",
              "minimumvoicemailpinlength"):
        n = _as_float(value)
        if n is not None and n < 6:
            collector.add("voicemail_pin_weak", ev, source)

    if nk in ("internationaldialing", "allowinternational",
              "outboundinternational", "internationalcalling",
              "internationaldialling"):
        if low in ("unrestricted", "allowed", "enabled", "true", "yes",
                   "all"):
            collector.add("toll_fraud_dialplan", ev, source)
    if nk in ("externalcallforwarding", "callforwardtoexternal",
              "allowexternalforward", "externalforwarding",
              "forwardtoexternal"):
        if low in ("unrestricted", "allowed", "enabled", "true", "yes",
                   "all"):
            collector.add("external_call_forward_unrestricted", ev, source)
    if nk in ("recordingretentiondays", "callrecordingretentiondays"):
        n = _as_float(value)
        if n is not None and (n > 365 or n < 0):
            collector.add("recording_retention_excessive", ev, source)
    if nk in ("recordingretention", "callrecordingretention") and low in (
            "indefinite", "forever", "unlimited", "never"):
        collector.add("recording_retention_excessive", ev, source)
    if nk in ("recordingaccess", "recordingssharing",
              "callrecordingaccess"):
        if low in ("public", "allusers", "all", "anyone", "unrestricted",
                   "everyone"):
            collector.add("recording_access_unrestricted", ev, source)
    if nk in ("externalsharing", "recordingexternalsharing",
              "ucsharing", "sharing"):
        if low in ("anyone", "public", "unrestricted", "all", "everyone",
                   "anyonewithlink"):
            collector.add("uc_external_sharing_unrestricted", ev, source)
    if nk in ("provisioningurl", "provisioningserver", "configurl",
              "phoneprovisioningurl") and isinstance(value, str):
        m = _CLEARTEXT_URL_RE.search(value)
        if m and m.group(2).lower() not in _LOOPBACK:
            collector.add("phone_provisioning_cleartext",
                          f"{key}={m.group(1)}://{m.group(2)}", source)
    if nk in ("provisioningprotocol", "phoneprovisioningprotocol"):
        if low in ("http", "tftp"):
            collector.add("phone_provisioning_cleartext", ev, source)
    if nk in ("deviceadminprotocol", "phoneadminprotocol",
              "adminprotocol"):
        if low in ("http", "telnet"):
            collector.add("device_admin_cleartext", ev, source)
    if nk in ("telnetenabled", "deviceadmintelnet") and bval is True:
        collector.add("device_admin_cleartext", ev, source)
    if nk in ("maxconcurrentsessions", "sbcmaxsessions",
              "maxsessions") and low in ("unlimited", "none", "infinite"):
        collector.add("sbc_dos_protection_disabled", ev, source)
    if nk in ("sbcmanagementbind", "managementbind", "adminbind") \
            and sval in ("0.0.0.0", "::", "*"):
        collector.add("sbc_management_exposed", ev, source)


def _walk_dict(obj: Any, collector: _Collector, source: str,
               state: Dict[str, int], _depth: int = 0) -> None:
    state["nodes"] += 1
    if state["nodes"] > MAX_FLATTEN_NODES or _depth > MAX_DEPTH:
        collector.truncated = True
        return
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:2000]:
            if isinstance(v, (dict, list)):
                _walk_dict(v, collector, source, state, _depth + 1)
            else:
                _check_leaf(str(k), v, collector, source)
    elif isinstance(obj, list):
        for item in obj[:500]:
            _walk_dict(item, collector, source, state, _depth + 1)


_KV_RE = re.compile(r"^\s*([A-Za-z][\w.\- ]{0,80}?)\s*[:=]\s*(.+?)\s*$")
_XML_PARAM_RE = re.compile(
    r"(?i)<param\s+name=\"([^\"]+)\"\s+value=\"([^\"]*)\"")
_DIALPLAN_RE = re.compile(
    r"(?i)exten\s*=>\s*(_[0-9XxZzNn\.\[\]!+]+)\s*,.*\bDial\s*\(([^)]*)\)")


def _analyze_text(text: str, collector: _Collector, source: str) -> None:
    lines = (text or "").splitlines()
    if len(lines) > MAX_LINES:
        collector.truncated = True
        lines = lines[:MAX_LINES]
    for idx, raw in enumerate(lines, start=1):
        line = raw[:MAX_LINE_CHARS]
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "//")):
            continue
        loc = f"{source}:{idx}" if source else f"line:{idx}"
        for m in _XML_PARAM_RE.finditer(line):
            _check_leaf(m.group(1), m.group(2), collector, loc)
        m = _DIALPLAN_RE.search(line)
        if m:
            pattern, target = m.group(1), m.group(2).lower()
            if re.search(r"(?i)trunk|pstn|gateway|outbound|provider",
                         target) and (
                    pattern in ("_X.", "_.", "_+.", "_011.", "_00.")
                    or pattern.startswith(("_011", "_00"))):
                collector.add("toll_fraud_dialplan",
                              f"dialplan {pattern} -> Dial({m.group(2)[:80]})",
                              loc)
            continue
        kv = _KV_RE.match(line)
        if kv and not stripped.startswith("["):
            value = kv.group(2).strip().strip("\"'").rstrip(",;")
            _check_leaf(kv.group(1).strip(), value, collector, loc)
            continue
        # Bare cleartext provisioning URLs in prose/config.
        for um in _CLEARTEXT_URL_RE.finditer(line):
            if re.search(r"(?i)provision|phone|config", line) and \
                    um.group(2).lower() not in _LOOPBACK:
                collector.add("phone_provisioning_cleartext",
                              f"{um.group(1)}://{um.group(2)}", loc)


def _catalog_ids() -> List[str]:
    from .voip_diff import CHECK_IDS as _diff_ids
    return list(CHECK_IDS) + list(_diff_ids)


_CORPUS_KEYS = ("voice_corpus", "voice_systems", "system_snapshots",
                "voice_tenants", "pbx_corpus", "uc_corpus")
_EVENT_KEYS = ("call_events", "cdr_events", "call_aggregates",
               "cdr_aggregates", "voip_events")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_voip_corpus(corpus, *, events=()):
    """Corpus discovery over voice-system snapshots + call-event
    aggregates (app.voip_diff, corpus-seeded offline, nothing
    contacted, registered or called)."""
    from .voip_diff import discover_voip_corpus as _discover
    return _discover(corpus, events=events)


def analyze_voip_differential(baseline, current):
    """Snapshot differential between two voice-system corpora
    (app.voip_diff)."""
    from .voip_diff import analyze_voip_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from export data.

    Returns (discovery, differential, extra_findings, rest).
    """
    bundle = dict(data)
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    events = []
    for key in _EVENT_KEYS:
        if bundle.get(key):
            events = bundle.pop(key)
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
    if corpus is not None or events:
        found, discovery = discover_voip_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_voip_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle



def analyze_voip_uc(data: Any, *, source: str = "") -> ScanResult:
    """Run offline VoIP/UC analysis on a dict, list, or config text.

    A dict (or JSON string) may also carry ``voice_corpus``/
    ``voice_systems`` (voice-system snapshots) plus ``call_events``
    aggregates for Wave 22 corpus discovery, and
    ``baseline_snapshot`` + ``current_snapshot`` for the snapshot
    differential; those keys are analysed by app.voip_diff and
    excluded from the export analysis.
    """
    started = time.time()
    collector = _Collector()
    errors: List[str] = []
    state = {"nodes": 0}
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    if isinstance(data, str) and data.lstrip().startswith("{"):
        try:
            parsed_bundle = json.loads(data)
        except (ValueError, RecursionError):
            parsed_bundle = None
        if isinstance(parsed_bundle, dict) and any(
                k in parsed_bundle
                for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = parsed_bundle
    if isinstance(data, dict) and any(k in data for k in _BUNDLE_KEYS):
        discovery, differential, extra_findings, data = \
            _split_bundle(data)
        if not data:
            data = None
    if isinstance(data, dict):
        _walk_dict(data, collector, source, state)
    elif isinstance(data, list):
        _walk_dict(data, collector, source, state)
    elif isinstance(data, str):
        parsed = None
        if data.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(data)
            except (ValueError, RecursionError) as exc:
                # Config text may start with a section header ("[general]")
                # or a brace; only a .json source is a hard JSON error.
                if source.lower().endswith(".json"):
                    errors.append(
                        f"{source or 'input'}: invalid JSON ({exc})")
        if isinstance(parsed, (dict, list)):
            _walk_dict(parsed, collector, source, state)
        elif not errors:
            _analyze_text(data, collector, source)
    elif data is not None:
        errors.append(f"unsupported voip_uc input: {type(data).__name__}")

    findings = collector.findings + extra_findings
    summary = {
        "findings": len(findings),
        "checks_fired": len({f.metadata["check_id"]
                             for f in findings}),
        "checks_catalog": _catalog_ids(),
        "checks_total": len(_catalog_ids()),
        "truncated": collector.truncated,
        "tier": TIER,
    }
    return ScanResult(
        scanner_name=CATEGORY,
        description="VoIP/UC audit of provided SIP/RTP/SBC/PBX/UC "
                    "configuration (offline, observed tier)",
        scan_time=time.time() - started,
        findings=findings,
        metadata={"summary": summary, "errors": errors, "tier": TIER,
                  "discovery": discovery,
                  "differential": differential,
                  "sources": [source] if source else []})


def _walk_paths(paths: Sequence[str]) -> Tuple[List[str], List[str]]:
    files: List[str] = []
    errors: List[str] = []
    for raw in paths:
        p = str(raw or "").strip()
        if not p:
            continue
        if not os.path.exists(p):
            errors.append(f"path not found: {p}")
            continue
        if os.path.isfile(p):
            files.append(p)
            continue
        walked = 0
        for root, dirs, names in os.walk(p):
            walked += 1
            if walked > MAX_WALK_DIRS:
                errors.append(f"walk dir cap reached under {p}")
                break
            dirs.sort()
            for name in sorted(names):
                if len(files) >= MAX_FILES:
                    errors.append(f"file cap ({MAX_FILES}) reached under {p}")
                    return files, errors
                full = os.path.join(root, name)
                if os.path.isfile(full) and not os.path.islink(full):
                    files.append(full)
    return files, errors


class VoipUcScanner:
    """Specialist scanner wrapper consuming ``settings.voip_uc_paths``."""

    name = CATEGORY

    def __init__(self, report: Any = None, settings: Any = None,
                 progress_callback: Any = None) -> None:
        self._report = report
        self._settings = settings
        self._callback = progress_callback

    @property
    def description(self) -> str:
        return ("VoIP/UC audit of provided SIP/RTP/SBC/PBX/UC "
                "configuration (offline, observed tier)")

    def scan(self) -> ScanResult:
        started = time.time()
        paths = list(getattr(self._settings, "voip_uc_paths", None) or [])
        files, errors = _walk_paths(paths)
        findings: List[Finding] = []
        sources: List[str] = []
        discovery: Dict[str, Any] = {}
        differential: Dict[str, Any] = {}
        for fp in files:
            try:
                if os.path.getsize(fp) > MAX_FILE_BYTES:
                    errors.append(f"skipped oversized file: {fp}")
                    continue
                with open(fp, encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(MAX_FILE_BYTES)
            except OSError as exc:
                errors.append(f"unreadable file {fp}: {exc}")
                continue
            res = analyze_voip_uc(content, source=fp)
            findings.extend(res.findings)
            discovery = res.metadata.get("discovery") or discovery
            differential = res.metadata.get("differential") \
                or differential
            errors.extend(res.metadata.get("errors") or [])
            sources.append(fp)
            if len(findings) >= MAX_FINDINGS:
                findings = findings[:MAX_FINDINGS]
                break
        summary = {
            "files_scanned": len(sources),
            "findings": len(findings),
            "checks_fired": len({f.metadata["check_id"] for f in findings}),
            "checks_total": len(_catalog_ids()),
            "tier": TIER,
        }
        return ScanResult(
            scanner_name=CATEGORY, description=self.description,
            scan_time=time.time() - started, findings=findings,
            metadata={"summary": summary, "errors": errors, "tier": TIER,
                      "discovery": discovery,
                      "differential": differential,
                      "sources": sources})
