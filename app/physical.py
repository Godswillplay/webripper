"""Physical / hardware lane over operator-provided exports.

Everything here analyses configuration exports and inventories the
operator already has -- badge/access-control controller config, USB
device policy exports (GPO/registry text, udev, USBGuard), BIOS/UEFI
setup exports, disk-encryption status text (BitLocker/LUKS/FileVault),
endpoint physical-security policy, and (Wave 6) facility exports:
CCTV/NVR, alarm panels, visitor management, tailgating/door controls,
elevator/HVAC/BMS interfaces and physical key management, plus
(Wave 17) offline corpus discovery over facility snapshots +
badge-event aggregates and snapshot differential proof
(``app.physical_diff``, corpus-seeded, no site/controller crawl).
Nothing is probed: no device
is contacted, no reader/controller/endpoint is interacted with, and
no credential is tried.  Findings are tiered ``observed`` -- they are
observations from provided data and are never dressed up as VERIFIED
from provided data alone.  Evidence snippets are redacted (passwords,
recovery keys, credential keys, tokens) and length-bounded; inputs
are bounded in files, bytes, lines and findings.

Absence findings (e.g. no screen-lock setting in an endpoint-policy
export, no BIOS admin-password line in a BIOS export) are only raised
when the provided document is recognisably that kind of export, and
are confidence ``POSSIBLE`` with wording that says the setting was
not present in the provided export -- a partial export can explain
the absence.
"""

from __future__ import annotations

import contextvars
import functools
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import regex_prefilter as _rp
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
CATEGORY = "physical"

AREAS = ("access-control", "usb", "bios-uefi", "disk-encryption", "endpoint",
         "cctv", "alarm", "visitor", "tailgating", "bms", "key-management",
         "discovery", "differential")

_REMEDIATION = {
    "access-control": "Move readers to OSDP Secure Channel with modern "
                      "credentials (e.g. DESFire EV3 / SEOS with diversified "
                      "keys), enable anti-passback and door/tamper alarms, "
                      "and rotate any controller credentials found in config.",
    "usb": "Enforce a USB device allowlist (block mass storage and "
           "unapproved HID by default), disable autorun/autoplay, and "
           "enable Thunderbolt DMA protection.",
    "bios-uefi": "Set a BIOS/UEFI admin password, enable Secure Boot with "
                 "factory keys, disable external/PXE/legacy boot, enable "
                 "the TPM, and update firmware to at least the baseline.",
    "disk-encryption": "Enable full-volume encryption on every volume, "
                       "resume any suspended protection, escrow recovery "
                       "keys, and prefer XTS-AES 256 with TPM+PIN.",
    "endpoint": "Enforce a short screen-lock timeout with password on "
                "resume, disable auto-login and guest/blank-password "
                "logon, and lock down kiosk escape paths.",
    "cctv": "Change camera/NVR default credentials, require authenticated "
            "encrypted streams (RTSPS/HTTPS), keep CCTV off public "
            "networks, retain footage per policy, and enable recording, "
            "tamper detection and storage encryption.",
    "alarm": "Change alarm panel codes from defaults, keep central "
             "monitoring on dual communication paths, clear permanent "
             "zone bypasses, and enable alarm audit logging.",
    "visitor": "Verify visitor identity, expire visitor badges, require "
               "host approval and escorts in restricted areas.",
    "tailgating": "Install anti-tailgating controls (turnstiles/mantra"
                  "ps/detection), lock doors outside staffed hours, and "
                  "revoke badges immediately on termination.",
    "bms": "Change BMS/HVAC/elevator default credentials, use "
           "authenticated encrypted protocols (e.g. BACnet/SC), segment "
           "building systems off corporate/internet networks, and "
           "restrict elevator access to authorised floors.",
    "key-management": "Maintain a master-key inventory, restrict and "
                      "audit master-key copies, keep key cabinets locked "
                      "with access logging, and rekey after termination "
                      "or key loss.",
}


# re.search with compile cache + mandatory-literal prefilter: the area
# detectors run ~100 patterns per line, and most patterns carry a
# keyword the line must contain, so absent-keyword lines skip the regex
# entirely (see app.regex_prefilter for soundness rules).  Aliased
# directly to keep the per-line hot path one call deep.
_search = _rp.search


# Wave 6 facility check ids (catalog lane: physical).
FACILITY_CHECK_IDS = (
    "physical-cctv-default-credentials",
    "physical-cctv-cleartext-stream",
    "physical-cctv-no-auth",
    "physical-cctv-public-exposure",
    "physical-cctv-retention-too-short",
    "physical-cctv-recording-disabled",
    "physical-cctv-tamper-detection-disabled",
    "physical-cctv-encryption-disabled",
    "physical-alarm-panel-default-code",
    "physical-alarm-monitoring-disabled",
    "physical-alarm-single-communication-path",
    "physical-alarm-zone-bypassed",
    "physical-alarm-audit-log-disabled",
    "physical-visitor-no-id-verification",
    "physical-visitor-badge-no-expiry",
    "physical-visitor-escort-not-required",
    "physical-visitor-approval-disabled",
    "physical-tailgating-controls-absent",
    "physical-door-unlocked-schedule",
    "physical-stale-badge-access",
    "physical-bms-default-credentials",
    "physical-bms-cleartext-protocol",
    "physical-bms-network-exposure",
    "physical-elevator-access-unrestricted",
    "physical-key-inventory-missing",
    "physical-master-key-uncontrolled",
    "physical-key-cabinet-unlocked",
    "physical-lock-not-rekeyed",
)


# --------------------------------------------------------------------------
# Redaction (forensics redactor + physical-lane secrets)
# --------------------------------------------------------------------------

_RECOVERY_KEY_RE = re.compile(r"\b(?:\d{6}-){7}\d{6}\b")
_HEX_KEY_RE = re.compile(r"\b[0-9A-Fa-f]{12,64}\b")
# Separator covers ``key=value``, ``key: value`` and prose forms
# ``key value`` / ``key is value`` -- exports use all of them, and the
# prose form previously leaked the secret into evidence verbatim.
_SECRET_SEP = r"(\s*[:=]\s*|\s+(?:is\s+)?)"
_PASSWORD_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:password|passwd|pwd|passphrase|secret|"
    r"credentials?|token|api[_-]?key)[\"']?)" + _SECRET_SEP +
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_PIN_KV_RE = re.compile(
    r"(?i)([\"']?(?:pin|facility[_ -]?code|card[_ -]?(?:number|no|id)|"
    r"badge[_ -]?(?:number|no|id)|alarm[_ -]?(?:panel[_ -]?)?code|"
    r"panel[_ -]?code|master[_ -]?code|key[_ -]?cabinet[_ -]?code)[\"']?)"
    + _SECRET_SEP + r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
# Words that follow a secret key in policy prose, not secret values:
# only consulted for the space-separated form (``password policy``).
_NOT_SECRET_VALUES = frozenset({
    "policy", "required", "enabled", "disabled", "configured", "changed",
    "rotation", "expiry", "length", "complexity", "protection",
    "authentication", "management", "pad", "reader", "is", "are", "was",
    "not", "set", "unset", "none", "true", "false", "yes", "no", "on",
    "off", "strong", "custom", "check", "checks", "field", "fields",
    "prompt", "prompts", "login", "entry", "reset", "recovery",
    "manager", "vault", "store", "storage", "based", "less",
})


def _redact_kv(m: "re.Match[str]") -> str:
    sep, val = m.group(2), m.group(3)
    if ":" not in sep and "=" not in sep:
        if val.strip("\"'").lower().rstrip(".") in _NOT_SECRET_VALUES:
            return m.group(0)
    return f"{m.group(1)}{sep}[redacted]"


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secrets from a snippet and bound its length.

    Covers controller/auto-login passwords (via the forensics
    redactor), BitLocker-style recovery keys, long hex credential
    keys, and PIN / badge-number values.
    """
    try:
        text = str(value or "")[:65536]
    except (ValueError, RecursionError):
        return "[redacted]"
    text = _RECOVERY_KEY_RE.sub("[redacted-recovery-key]", text)
    text = _PASSWORD_KV_RE.sub(_redact_kv, text)
    text = _PIN_KV_RE.sub(_redact_kv, text)
    text = _HEX_KEY_RE.sub("[redacted-key]", text)
    return _forensics_redact(text, max_chars)


# --------------------------------------------------------------------------
# Input normalisation: text / dict / list -> (source, line_no, text) lines
# --------------------------------------------------------------------------

Line = Tuple[str, int, str]


def _flatten(data: Any, prefix: str, out: List[str],
             budget: List[int], _depth: int = 0) -> None:
    if budget[0] <= 0 or _depth > 64 or len(out) > MAX_LINES:
        return
    budget[0] -= 1
    if isinstance(data, dict):
        for key, val in list(data.items())[:2000]:
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(val, name[:512], out, budget, _depth + 1)
    elif isinstance(data, (list, tuple)):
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
    else:
        try:
            out.append(f"{prefix} = {data}")
        except (ValueError, RecursionError):
            out.append(f"{prefix} = <unprintable>")


def _to_lines(data: Any, source: str) -> Tuple[List[Line], List[str]]:
    """Normalise provided data to bounded lines; errors instead of raising."""
    _reset_kind_counts()
    errors: List[str] = []
    raw: List[str] = []
    if isinstance(data, str):
        text = data[:MAX_FILE_BYTES].strip()
        if text[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)):
                _flatten(doc, "", raw, [MAX_FLATTEN_NODES])
            else:
                raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
        else:
            raw = data[:MAX_FILE_BYTES].splitlines()[:MAX_LINES]
    elif isinstance(data, (dict, list, tuple)):
        _flatten(data, "", raw, [MAX_FLATTEN_NODES])
    else:
        errors.append(f"unsupported physical input: {type(data).__name__}")
        return [], errors
    lines: List[Line] = []
    for idx, line in enumerate(raw[:MAX_LINES], start=1):
        text = str(line)[:MAX_LINE_CHARS].rstrip()
        if text.strip():
            lines.append((source, idx, text))
    return lines, errors


MAX_PER_KIND = 100
_KIND_COUNTS: "contextvars.ContextVar[dict | None]" = contextvars.ContextVar(
    "physical_kind_counts", default=None)


def _reset_kind_counts() -> None:
    _KIND_COUNTS.set({})


def _finding(sev: Severity, area: str, kind: str, title: str,
             description: str, *, evidence: str = "",
             confidence: str = "LIKELY", source: str = "",
             line_no: int = 0, **meta: Any) -> Optional[Finding]:
    # Bound finding creation per kind (evidence redaction + Finding
    # construction per matching line dominated large-export scans;
    # other lanes cap per check at 100 the same way).  Callers append
    # the result; _dedupe drops the None placeholders.
    counts = _KIND_COUNTS.get()
    if counts is not None:
        if counts.get(kind, 0) >= MAX_PER_KIND:
            return None
        counts[kind] = counts.get(kind, 0) + 1
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "check_id": kind, "area": area,
                                "source": source, "line": line_no}
    metadata.update(meta)
    return Finding(severity=sev, category=CATEGORY, title=title,
                   description=description,
                   evidence=redact_text(evidence),
                   file_path=source, line_number=line_no,
                   confidence=confidence, metadata=metadata, tier=TIER,
                   remediation=_REMEDIATION.get(area, ""))


# --------------------------------------------------------------------------
# Shared line helpers
# --------------------------------------------------------------------------

_NEGATED_RE = re.compile(
    r"(?i)\b(disabled|not used|not in use|prohibited|blocked|denied|"
    r"not allowed|not permitted|removed|decommissioned|not present|absent)\b")
_OFF_WORDS = r"(?:disabled|off|false|no|none|not set|unset|not configured|never)"
_ON_WORDS = r"(?:enabled|on|true|yes|allowed|required)"


def _negated(line: str) -> bool:
    """True when the line says the mentioned feature is off/not used."""
    return bool(_rp.search(_NEGATED_RE.pattern, line))


@functools.lru_cache(maxsize=512)
def _key_off_re(key_pattern: str) -> "re.Pattern[str]":
    return re.compile(
        rf"(?i){key_pattern}\s*(?:[:=]|is|was)?\s*{_OFF_WORDS}\b")


@functools.lru_cache(maxsize=512)
def _key_on_re(key_pattern: str) -> "re.Pattern[str]":
    return re.compile(
        rf"(?i){key_pattern}\s*(?:[:=]|is|was)?\s*{_ON_WORDS}\b")


def _key_off(line: str, key_pattern: str) -> bool:
    # key_pattern is a mandatory fragment of the compiled regex.
    return _rp.may_match_fragment(key_pattern, line) and \
        bool(_key_off_re(key_pattern).search(line))


def _key_on(line: str, key_pattern: str) -> bool:
    return _rp.may_match_fragment(key_pattern, line) and \
        bool(_key_on_re(key_pattern).search(line))


def _value_after(line: str) -> str:
    m = _search(r"[:=]\s*(.+)$", line)
    return m.group(1).strip().strip("\"'") if m else ""


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out: List[Finding] = []
    for f in findings:
        if f is None:
            continue
        key = (f.metadata.get("kind"), f.file_path, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Badge / RFID / access-control config
# --------------------------------------------------------------------------

_DEFAULT_PASSWORDS = {
    "admin", "admin123", "administrator", "password", "password1",
    "1234", "12345", "123456", "12345678", "0000", "1111", "default",
    "changeme", "change-me", "letmein", "root", "supervisor",
    "installer", "pass123", "panel", "controller", "access",
    "mercury", "hid", "lenel", "genetec", "honeywell",
}
_PASSWORD_PLACEHOLDERS = {
    "set", "enabled", "configured", "redacted", "[redacted]", "***",
    "none", "not set", "unset", "required", "policy", "true", "false",
    "yes", "no", "on", "off", "changed", "custom", "strong",
}


def analyze_access_control(data: Any, *, source: str = "provided"
                           ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _access_control_lines(lines)


def _access_control_lines(lines: List[Line]) -> List[Finding]:
    area = "access-control"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines).lower()
    osdp_lines = [(s, n, t) for s, n, t in lines
                  if _search(r"(?i)\bosdp(?=[\s_:=.,-]|$)", t) and not _search(
                      r"(?i)osdp\s*(?:[:=]|is)?\s*"
                      r"(?:disabled|off|not used|prohibited)", t)]
    secure_channel_off = _search(
        r"(?i)secure[_ -]?channel\s*(?:[:=]|is)?\s*"
        r"(?:disabled|off|false|no|none|not configured|not enabled)\b", doc)
    secure_channel_on = _search(
        r"(?i)secure[_ -]?channel\s*(?:[:=]|is)?\s*"
        r"(?:enabled|on|true|yes|aes)", doc)
    osdp_insecure_mode = _search(
        r"(?i)osdp[^.\n]*(?:plaintext|plain text|install(?:ation)? mode|"
        r"unencrypted|no secure channel|without secure channel)", doc)
    if osdp_lines and (secure_channel_off or osdp_insecure_mode):
        s, n, t = osdp_lines[0]
        findings.append(_finding(
            Severity.HIGH, area, "physical-osdp-no-secure-channel",
            "OSDP reader link without Secure Channel",
            "The provided access-control config shows OSDP with the "
            "Secure Channel disabled/not configured (or plaintext/install "
            "mode), so reader traffic is not authenticated/encrypted.",
            evidence=t, source=s, line_no=n))
    elif osdp_lines and not secure_channel_on:
        s, n, t = osdp_lines[0]
        findings.append(_finding(
            Severity.MEDIUM, area, "physical-osdp-no-secure-channel",
            "OSDP in config with no Secure Channel setting",
            "The provided config mentions OSDP but contains no Secure "
            "Channel setting; a partial export may explain the absence.",
            evidence=t, confidence="POSSIBLE", source=s, line_no=n))

    for src, no, line in lines:
        low = line.lower()

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _search(r"(?i)wiegand[^.\n]*26|26[- ]?bit[^.\n]*"
                     r"(?:wiegand|credential|format|card)", line) \
                and not _negated(line):
            add(Severity.HIGH, "physical-wiegand-26bit",
                "Wiegand 26-bit reader format",
                "Wiegand 26-bit is unencrypted and unauthenticated with a "
                "small credential space; badges are trivially clonable "
                "and the reader link can be tapped/replayed.")
        elif _search(r"(?i)\bwiegand\b", line) and not _negated(line) \
                and _search(r"(?i)reader|protocol|interface|format", line):
            add(Severity.MEDIUM, "physical-wiegand-unencrypted",
                "Wiegand reader interface",
                "Wiegand is an unencrypted, unauthenticated reader "
                "interface; the reader-to-panel link can be tapped or "
                "replayed.")
        if _search(r"(?i)125\s?khz|hid\s+prox|proxcard|em4100|em4200|"
                     r"indala|awid", line) and not _negated(line):
            add(Severity.HIGH, "physical-prox-125khz",
                "Unencrypted 125 kHz prox credential",
                "125 kHz prox credentials carry a static, unencrypted ID "
                "that can be read and cloned at distance.")
        if _search(r"(?i)mifare[\s_-]+classic", line) \
                and not _negated(line) \
                and not _search(
                    r"(?i)mifare[\s_-]+classic\s*[:=]\s*(?:false|no|off)\b",
                    line):
            add(Severity.HIGH, "physical-mifare-classic",
                "MIFARE Classic credential",
                "MIFARE Classic's Crypto1 is broken and cards are "
                "clonable; the config still accepts Classic credentials.")
        if _search(r"(?i)(?:mifare|desfire|iclass|credential|card|reader)"
                     r"[^.\n]*default\s+(?:keys?|aes)|default\s+keys?\b"
                     r"[^.\n]*(?:mifare|desfire|iclass|credential|card)",
                     line) and not _negated(line):
            add(Severity.HIGH, "physical-default-credential-keys",
                "Default credential keys indicated",
                "The config indicates default (non-diversified) credential "
                "keys, so anyone with the well-known keys can read/clone "
                "badges.")
        if _search(r"(?i)\b(?:uid|csn)[-_ ]only(?=[\s_:=.,-]|$)|auth\w*\s*(?:[:=]|is)\s*"
                     r"(?:uid|csn)\b|serial[- ]number[- ]only", line) \
                and not _negated(line) \
                and not _search(
                    r"(?i)(?:uid|csn)[-_ ]only\w*\s*[:=]\s*"
                    r"(?:false|no|off)\b", line):
            add(Severity.HIGH, "physical-uid-only-auth",
                "UID/CSN-only badge authentication",
                "Accepting the card UID/CSN alone means any card or "
                "emulator presenting that number is accepted; the UID is "
                "not a secret.")
        if _key_off(line, r"anti[-_ ]?passback"):
            add(Severity.MEDIUM, "physical-anti-passback-disabled",
                "Anti-passback disabled",
                "Anti-passback is disabled, so one badge can be passed "
                "back and reused for repeated entry.")
        if _key_off(line, r"(?:door[-_ ]?forced|forced[-_ ]?door)"
                          r"(?:[-_ ]?alarm)?"):
            add(Severity.MEDIUM, "physical-door-forced-alarm-disabled",
                "Door-forced alarm disabled",
                "Forced-door alarms are disabled, so a door opened "
                "without a valid credential raises no alarm.")
        if _key_off(line, r"(?:door[-_ ]?(?:held|propped)|held[-_ ]?door|"
                          r"propped[-_ ]?door)(?:[-_ ]?alarm)?"):
            add(Severity.MEDIUM, "physical-door-held-alarm-disabled",
                "Door-held/propped alarm disabled",
                "Door-held alarms are disabled, so a propped-open door "
                "raises no alarm.")
        if _key_off(line, r"tamper(?:[-_ ]?alarm)?"):
            add(Severity.MEDIUM, "physical-tamper-alarm-disabled",
                "Reader/panel tamper alarm disabled",
                "Tamper alarms are disabled, so opening a reader or "
                "panel enclosure raises no alarm.")
        if _search(r"(?i)offline[^.\n]*(?:grant|allow|unlock|fail[- ]open)"
                     r"|fail[- ]open[^.\n]*offline", line) \
                and not _search(r"(?i)\bdeny\b|\bblock\b", line):
            add(Severity.HIGH, "physical-offline-grant-access",
                "Access granted while controller offline",
                "The config grants access when the controller/reader is "
                "offline, so disconnecting it can open doors.")
        if _search(r"(?i)card[-_ ]only|badge[-_ ]only|no\s+pin\s+required|"
                     r"pin\s*(?:[:=]|is)\s*(?:disabled|off|not required)",
                     line) and _search(
                         r"(?i)auth|card|badge|pin|reader|door", line) \
                and not _negated(line) and not _search(
                    r"(?i)[:=]\s*(?:false|no|off|disabled)\b", line):
            add(Severity.LOW, "physical-card-only-auth",
                "Card-only authentication (no PIN)",
                "Doors accept a badge alone with no PIN/second factor, "
                "so a cloned or stolen badge is sufficient.")
        # Controller/panel passwords present in config (never echoed).
        if _search(r"(?i)controller|panel|reader|access", line) and \
                _search(r"(?i)password|passwd|pwd", line):
            value = _value_after(line).strip(",;").strip()
            # value may be "x, other=..." in flattened text; take first token
            token = value.split()[0].strip(",;\"'") if value.split() else ""
            if _search(r"(?i)default\s+password", line) or \
                    token.lower() in _DEFAULT_PASSWORDS:
                add(Severity.HIGH, "physical-controller-default-password",
                    "Default controller password in config",
                    "The provided config contains a default/well-known "
                    "controller password (redacted in evidence).")
            elif token and token.lower() not in _PASSWORD_PLACEHOLDERS \
                    and len(token) >= 4:
                add(Severity.MEDIUM,
                    "physical-controller-plaintext-password",
                    "Controller password stored in plaintext config",
                    "The provided config contains a plaintext controller "
                    "password (redacted in evidence); anyone with the "
                    "export has the credential.")
    return _dedupe(findings)


# --------------------------------------------------------------------------
# USB device policy
# --------------------------------------------------------------------------

def analyze_usb_policy(data: Any, *, source: str = "provided"
                       ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _usb_lines(lines)


def _usb_lines(lines: List[Line]) -> List[Finding]:
    area = "usb"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines).lower()
    has_allowlist = bool(_search(
        r"(?i)allowlist|whitelist|approved\s+(?:usb\s+)?devices?|"
        r"device\s+allow|vid:pid\s+list|usbguard", doc))
    is_policy_export = bool(_search(
        r"(?i)\[\s*usb|usb[_ -]?policy|usb\s+device\s+policy|"
        r"removable\s+storage\s+access|group\s+policy", doc))
    allow_all = False

    for src, no, line in lines:
        low = line.lower()

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        mass_allowed = bool(_search(
            r"(?i)(?:usb\s+)?(?:mass[- ]storage|removable\s+storage|"
            r"usb\s+storage|removable\s+drives?)[^.\n]*"
            r"(?:allowed|enabled|permitted|unrestricted|read[/ ]write)", line)) \
            or bool(_search(
                r"(?i)removable\s+storage[^.\n]*deny[^.\n]*"
                r"(?:disabled|not configured|off)", line)) \
            or _key_on(line, r"(?:usb\s+)?mass[-_ ]?storage")
        if mass_allowed and not _search(
                r"(?i)blocked|denied|read[- ]only", line):
            add(Severity.MEDIUM, "physical-usb-mass-storage-allowed",
                "USB mass storage allowed",
                "The provided USB policy allows mass-storage devices, "
                "enabling data exfiltration and malware introduction "
                "via removable media.")
        if _search(r"(?i)(?:usb\s+)?hid[^.\n]*"
                     r"(?:allowed|unrestricted|permitted|enabled)", line) \
                and not _search(r"(?i)allowlist|approved|blocked|denied",
                                  line):
            add(Severity.MEDIUM, "physical-usb-hid-allowed",
                "USB HID devices allowed without restriction",
                "Unrestricted USB HID lets a plugged-in device pose as a "
                "keyboard/mouse and inject keystrokes.")
        if _key_on(line, r"auto[-_ ]?run") or _key_on(line, r"auto[-_ ]?play"):
            add(Severity.MEDIUM, "physical-autorun-enabled",
                "Autorun/autoplay enabled",
                "Autorun/autoplay is enabled, so removable media can "
                "launch content on insertion.")
        if _search(r"(?i)thunderbolt[^.\n]*(?:security|level)[^.\n]*"
                     r"(?:none|off|disabled|0)\b", line) or \
                _key_off(line, r"(?:kernel\s+)?dma\s+protection") or \
                _search(r"(?i)dma\s+protection\s*(?:[:=]|is)\s*"
                          r"(?:off|disabled|none)", line):
            add(Severity.HIGH, "physical-thunderbolt-dma-none",
                "Thunderbolt/DMA protection disabled",
                "Thunderbolt security level is none and/or kernel DMA "
                "protection is off, allowing DMA attacks from a "
                "plugged-in device.")
        if _search(r"(?i)device\s+installation\s*(?:[:=]|is)\s*"
                     r"(?:unrestricted|allowed|enabled)", line) or \
                _search(r"(?i)allow\s+all\s+usb\s+devices", line):
            allow_all = True
            add(Severity.MEDIUM, "physical-usb-allow-all",
                "USB device installation unrestricted",
                "Any USB device can be installed/used; there is no "
                "device-class or allowlist restriction in the policy.")
        if _search(r"(?i)^\s*allow\s*$", line) or \
                _search(r"(?i)usbguard[^.\n]*\ballow\s*$", line):
            allow_all = True
            add(Severity.HIGH, "physical-usbguard-allow-all",
                "USBGuard allow-all rule",
                "A bare USBGuard 'allow' rule permits every USB device.")
        if _search(r"(?i)subsystem==\"usb\"|kernel==\"sd", line) and \
                _search(r"(?i)mode\s*=\s*\"?0?666", line):
            add(Severity.MEDIUM, "physical-udev-world-writable",
                "World-writable USB/block device node (udev)",
                "A udev rule makes USB/block device nodes world-writable "
                "(0666), so any local user can access raw devices.")
        if _search(r"(?i)(?:mtp|ptp|media\s+transfer)[^.\n]*"
                     r"(?:allowed|enabled|permitted)", line) \
                and not _negated(line):
            add(Severity.LOW, "physical-usb-mtp-allowed",
                "USB media-transfer (MTP/PTP) allowed",
                "MTP/PTP is allowed, which can bypass mass-storage "
                "controls for file transfer.")
    if is_policy_export and not has_allowlist:
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(
            Severity.LOW, area, "physical-usb-no-allowlist",
            "No USB device allowlist in provided policy",
            "The provided USB policy export contains no device "
            "allowlist/approved-device restriction; a partial export "
            "may explain the absence.",
            evidence=line, confidence="POSSIBLE", source=src, line_no=no))
    return _dedupe(findings)


# --------------------------------------------------------------------------
# BIOS / UEFI posture
# --------------------------------------------------------------------------

def _version_tuple(text: str) -> Tuple[int, ...]:
    parts = []
    for chunk in re.split(r"[.\-_]", str(text).strip()):
        m = re.match(r"(\d+)", chunk)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts) or (0,)


def analyze_bios_uefi(data: Any, *, source: str = "provided"
                      ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _bios_lines(lines)


def _bios_lines(lines: List[Line]) -> List[Finding]:
    area = "bios-uefi"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines)
    low_doc = doc.lower()
    is_bios_export = bool(_search(
        r"(?i)\[\s*(?:bios|uefi|firmware)|bios[_ -]|uefi[_ -]|secure[_ -]?boot|"
        r"boot[_ -]?order|firmware[_ -]?version|setup[_ -]?export", low_doc))
    has_admin_pw = bool(_search(
        r"(?i)(?:bios|uefi|admin|supervisor|setup)[-_ ]?password", low_doc))
    has_secure_boot = "secure" in low_doc and "boot" in low_doc
    firmware = baseline = ""
    firmware_line: Optional[Line] = None

    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _search(r"(?i)(?:bios|uefi|admin|supervisor|setup)[-_ ]?"
                     r"password\s*(?:[:=]|is)?\s*"
                     r"(?:not set|unset|none|disabled|off|empty|blank|no)\b",
                     line):
            add(Severity.HIGH, "physical-bios-admin-password-unset",
                "BIOS/UEFI admin password not set",
                "No BIOS/UEFI admin/supervisor password is set, so "
                "anyone with physical access can change boot and "
                "security settings.")
        if _key_off(line, r"secure[-_ ]?boot"):
            add(Severity.HIGH, "physical-secure-boot-disabled",
                "Secure Boot disabled",
                "Secure Boot is disabled, so unsigned bootloaders/rootkits "
                "can persist below the OS.")
        if _search(r"(?i)secure[-_ ]?boot[^.\n]*(?:setup mode|audit mode|"
                     r"custom keys|custom db|test keys|pk\s*(?:[:=])?\s*none)",
                     line) and not _negated(line):
            add(Severity.MEDIUM, "physical-secure-boot-custom-keys",
                "Secure Boot in setup/audit mode or custom keys",
                "Secure Boot is in setup/audit mode or uses custom keys, "
                "weakening the chain of trust (enrolled keys should be "
                "reviewed).")
        if _search(r"(?i)boot[-_ ]?order", line):
            value = _value_after(line)
            first = re.split(r"[,;>]", value)[0].strip().lower() if value else ""
            if _search(r"\b(?:usb|network|pxe|cd|dvd|external|removable)\b",
                         first):
                add(Severity.MEDIUM, "physical-boot-external-first",
                    "External/network device first in boot order",
                    "The boot order tries USB/network/optical media "
                    "before the internal disk, enabling boot from "
                    "attacker media.")
        if _key_on(line, r"boot\s+from\s+usb") or \
                _key_on(line, r"usb\s+boot") or \
                _key_on(line, r"pxe\s+boot") or \
                _key_on(line, r"network\s+boot") or \
                _search(r"(?i)external\s+boot\s*(?:[:=]|is)\s*"
                          r"(?:enabled|allowed|on)", line):
            add(Severity.MEDIUM, "physical-boot-external-first",
                "External/network boot enabled",
                "Booting from USB/PXE/network media is enabled in the "
                "provided firmware config.")
        if _search(r"(?i)\btpm\b[^.\n]*(?:disabled|off|deactivated)\b|"
                     r"tpm\s*(?:[:=]|is)\s*(?:disabled|off|false)", line):
            add(Severity.MEDIUM, "physical-tpm-disabled",
                "TPM disabled",
                "The TPM is disabled, removing measured-boot and "
                "disk-encryption key protection.")
        elif _search(r"(?i)\btpm\b[^.\n]*(?:absent|not present|none|"
                       r"not found|missing)", line):
            add(Severity.MEDIUM, "physical-tpm-absent",
                "TPM absent",
                "No TPM is present according to the provided export.")
        if _key_on(line, r"csm") or _key_on(line, r"legacy[-_ ]?boot") or \
                _search(r"(?i)boot\s+mode\s*(?:[:=]|is)\s*legacy", line):
            add(Severity.MEDIUM, "physical-legacy-boot-csm",
                "Legacy boot / CSM enabled",
                "Legacy/CSM boot bypasses UEFI Secure Boot protections.")
        if _key_off(line, r"chassis\s+intrusion(?:\s+detection)?"):
            add(Severity.LOW, "physical-chassis-intrusion-disabled",
                "Chassis intrusion detection disabled",
                "Chassis intrusion detection is disabled, so opening "
                "the case raises no event.")
        if _search(r"(?i)password\s+on\s+boot\s*(?:[:=]|is)\s*"
                     r"(?:disabled|off|not required|no)", line):
            add(Severity.LOW, "physical-bios-boot-password-not-required",
                "No password required at boot",
                "The firmware does not require a password at boot "
                "(distinct from the admin/setup password).")
        m = _search(r"(?i)(?:^|[.\s])(?:bios|uefi|firmware)[-_ ]?version"
                      r"\s*[:=]\s*([0-9][\w.\-]*)", line)
        if m and not _search(r"(?i)baseline|minimum|required|target", line):
            firmware, firmware_line = m.group(1), (src, no, line)
        m = _search(r"(?i)(?:baseline|minimum|required|target)[-_ ]?"
                      r"(?:bios|uefi|firmware)?[-_ ]?version\s*[:=]\s*"
                      r"([0-9][\w.\-]*)", line)
        if m:
            baseline = m.group(1)

    if firmware and baseline and \
            _version_tuple(firmware) < _version_tuple(baseline):
        src, no, line = firmware_line or ("provided", 0, "")
        findings.append(_finding(
            Severity.MEDIUM, area, "physical-firmware-below-baseline",
            "Firmware version below provided baseline",
            f"Firmware {firmware} is older than the provided baseline "
            f"{baseline}; firmware updates often fix physical-access "
            "and DMA vulnerabilities.",
            evidence=line, source=src, line_no=no,
            firmware_version=firmware,
            baseline_firmware_version=baseline))
    if is_bios_export and not has_admin_pw:
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(
            Severity.MEDIUM, area, "physical-bios-admin-password-absent",
            "No BIOS admin-password setting in provided export",
            "The provided BIOS/UEFI export contains no admin/supervisor "
            "password setting; a partial export may explain the absence.",
            evidence=line, confidence="POSSIBLE", source=src, line_no=no))
    if is_bios_export and not has_secure_boot:
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(
            Severity.MEDIUM, area, "physical-secure-boot-absent",
            "No Secure Boot setting in provided export",
            "The provided BIOS/UEFI export contains no Secure Boot "
            "setting; a partial export may explain the absence.",
            evidence=line, confidence="POSSIBLE", source=src, line_no=no))
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Disk encryption status
# --------------------------------------------------------------------------

def analyze_disk_encryption(data: Any, *, source: str = "provided"
                            ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _disk_lines(lines)


def _disk_lines(lines: List[Line]) -> List[Finding]:
    area = "disk-encryption"
    findings: List[Finding] = []
    volume = ""
    for src, no, line in lines:
        m = _search(r"(?i)^\s*volume\s+([A-Za-z]:|/[\w./-]+)\s*:?\s*$", line) \
            or _search(r"(?i)volume\s+([A-Za-z]:)\b", line)
        if m:
            volume = m.group(1)

        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            if volume:
                meta.setdefault("volume", volume)
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _search(r"(?i)protection\s+status\s*:\s*protection\s+off", line) \
                or _search(r"(?i)(?:bitlocker|filevault|disk[-_ ]encryption|"
                             r"full[-_ ]disk[-_ ]encryption)"
                             r"\s*(?:[:=]|is)\s*(?:off|disabled|not enabled|false|no)\b",
                             line) \
                or _search(r"(?i)encryption\s+method\s*:\s*none", line):
            add(Severity.HIGH, "physical-disk-protection-off",
                "Disk encryption protection off"
                + (f" (volume {volume})" if volume else ""),
                "The provided status shows encryption protection off / "
                "no encryption method, so the volume is readable if "
                "the disk is removed.")
        if _search(r"(?i)protection\s+(?:on\s*)?\(?suspended|"
                     r"bitlocker[^.\n]*suspended|protection\s+suspended",
                     line):
            add(Severity.HIGH, "physical-disk-protection-suspended",
                "Disk encryption protection suspended"
                + (f" (volume {volume})" if volume else ""),
                "Protection is suspended: the clear key is exposed and "
                "the volume can be unlocked without the protector.")
        if _search(r"(?i)xts-aes\s*128|aes-xts[^.\n]*\b256-bit|"
                     r"encryption\s+method\s*:\s*aes\s*128", line):
            add(Severity.INFO, "physical-disk-weak-cipher",
                "XTS-AES 128 disk encryption (info)",
                "The volume uses XTS-AES 128 rather than 256; noted "
                "as info -- many baselines require 256.")
        m = _search(r"(?i)percentage\s+encrypted\s*:\s*([\d.]+)\s*%", line)
        if m:
            try:
                pct = float(m.group(1))
            except ValueError:
                pct = 100.0
            if pct < 100.0:
                add(Severity.MEDIUM, "physical-disk-encryption-incomplete",
                    "Disk encryption incomplete"
                    + (f" (volume {volume})" if volume else ""),
                    f"Encryption is only {pct:g}% complete in the "
                    "provided status; the rest of the volume is "
                    "plaintext.")
        if _search(r"(?i)recovery\s+key\s+escrow\s*(?:[:=]|is)\s*"
                     r"(?:not escrowed|none|disabled|off|no|missing)", line) \
                or _search(r"(?i)(?:escrow|backup\s+to\s+(?:ad|directory|"
                             r"azure|entra))[^.\n]*"
                             r"(?:disabled|not configured|off|none)", line) \
                or _search(r"(?i)recovery\s+key\s+not\s+escrowed", line):
            add(Severity.MEDIUM, "physical-recovery-key-not-escrowed",
                "Recovery key not escrowed",
                "Recovery keys are not escrowed to a directory/service, "
                "risking permanent data loss (and ad-hoc key handling).")
        if _RECOVERY_KEY_RE.search(line) or _search(
                r"(?i)recovery\s+(?:password|key)\s*[:=]\s*\S+", line):
            if not _search(r"(?i)escrow", line):
                add(Severity.HIGH, "physical-recovery-key-plaintext",
                    "Recovery key present in plaintext export",
                    "A recovery key/password appears in the provided "
                    "export (redacted in evidence); anyone with the "
                    "export can unlock the volume.")
        if _search(r"(?i)(?:bitlocker\s+)?protector\s*(?:[:=]|is)\s*"
                     r"tpm\s+only|tpm\s+only\s*,\s*no\s+pin|"
                     r"protector[^.\n]*\btpm\b[^.\n]*no\s+pin", line):
            add(Severity.LOW, "physical-bitlocker-tpm-only",
                "BitLocker TPM-only protector (no PIN)",
                "TPM-only unlock means a stolen powered-off device "
                "boots to the OS logon without a pre-boot PIN.")
        if _key_on(line, r"auto[-_ ]?unlock"):
            add(Severity.LOW, "physical-disk-auto-unlock",
                "Disk auto-unlock enabled",
                "Auto-unlock is enabled for a data volume, so it "
                "unlocks automatically with the OS volume.")
        if _search(r"(?i)unencrypted\s+volumes?\s*[:=]", line) or \
                _search(r"(?i)(?:luks|filevault)[^.\n]*"
                          r"(?:not encrypted|no luks header|inactive|off\b)",
                          line) or \
                _search(r"(?i)/dev/[\w/]+\s+not\s+encrypted", line):
            add(Severity.HIGH, "physical-unencrypted-volume",
                "Unencrypted volume in provided inventory",
                "The provided inventory lists volume(s) without "
                "encryption (BitLocker/LUKS/FileVault off or absent).")
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Endpoint physical security
# --------------------------------------------------------------------------

def analyze_endpoint_physical(data: Any, *, source: str = "provided"
                              ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _endpoint_lines(lines)


def _endpoint_lines(lines: List[Line]) -> List[Finding]:
    area = "endpoint"
    findings: List[Finding] = []
    doc = "\n".join(t for _, _, t in lines).lower()
    is_endpoint_export = bool(_search(
        r"(?i)\[\s*endpoint|endpoint[_ -]?policy|endpoint[_ -]?physical|"
        r"gpo\s+export|group\s+policy\s+export", doc))
    has_screen_lock = bool(_search(
        r"(?i)screen[-_ ]?lock|lock\s+screen|inactivity\s+limit|"
        r"machine\s+inactivity", doc))
    kiosk = bool(_search(r"(?i)kiosk\s+mode\s*(?:[:=]|is)\s*"
                           r"(?:enabled|on|true|yes)", doc))

    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _search(r"(?i)screen[-_ ]?lock|inactivity", line):
            if _search(r"(?i)(?:timeout|limit)?\s*(?:[:=]|is)\s*"
                         r"(?:never|disabled|off|none|0)\b", line) or \
                    _key_off(line, r"screen[-_ ]?lock"):
                add(Severity.HIGH, "physical-screen-lock-disabled",
                    "Screen lock disabled / never locks",
                    "The screen never locks automatically, leaving an "
                    "unattended session exposed.")
            else:
                m = _search(r"(?i)(?:timeout|limit|after)[^0-9]*"
                              r"(\d+(?:\.\d+)?)\s*(seconds?|secs?|s|"
                              r"minutes?|mins?|m|hours?|h)?\b", line) \
                    or _search(r"[:=]\s*(\d+(?:\.\d+)?)\s*"
                                 r"(seconds?|minutes?|hours?)?\b", line)
                if m and _search(r"(?i)timeout|limit|after|seconds|"
                                   r"minutes|hours", line):
                    value = float(m.group(1))
                    unit = (m.group(2) or "").lower()
                    if not unit:
                        unit = "seconds" if "second" in line.lower() else \
                            "minutes" if "minute" in line.lower() else \
                            "seconds"
                    minutes = value / 60.0 if unit.startswith("s") else \
                        value * 60.0 if unit.startswith("h") else value
                    if minutes > 15:
                        add(Severity.HIGH if minutes >= 60
                            else Severity.MEDIUM,
                            "physical-screen-lock-timeout-long",
                            "Long screen-lock timeout",
                            f"Screen lock timeout is {minutes:g} minutes "
                            "in the provided policy (over the common "
                            "15-minute baseline).",
                            timeout_minutes=minutes)
            if _search(r"(?i)requires?\s+password\s*(?:[:=]|is)\s*"
                         r"(?:no|false|disabled|off)", line) or \
                    _search(r"(?i)password\s+on\s+resume\s*(?:[:=]|is)\s*"
                              r"(?:no|false|disabled|off)", line):
                add(Severity.MEDIUM, "physical-screen-lock-no-password",
                    "Screen lock does not require password on resume",
                    "Unlocking/resuming does not require a password, so "
                    "the lock screen is only cosmetic.")
        if _key_on(line, r"auto[-_ ]?log(?:in|on)") or \
                _search(r"(?i)autologon\s*(?:[:=]|is)\s*"
                          r"(?:enabled|on|true|yes|1)", line):
            add(Severity.HIGH, "physical-auto-login-enabled",
                "Auto-login enabled",
                "Auto-login is enabled, so powering on the device "
                "reaches a logged-in session with no credential.")
        if _key_on(line, r"guest\s+account"):
            add(Severity.MEDIUM, "physical-guest-account-enabled",
                "Guest account enabled",
                "The guest account is enabled, allowing unauthenticated "
                "local logon.")
        if _search(r"(?i)blank\s+passwords?(?:\s+allowed)?\s*[:=]\s*"
                     r"(?:yes|true|enabled|allowed)\b", line) \
                or _search(r"(?i)blank\s+passwords?\s+allowed\s*$", line):
            add(Severity.MEDIUM, "physical-blank-password-allowed",
                "Blank passwords allowed",
                "Local accounts may have blank passwords.")
        if _search(r"(?i)ctrl\+alt\+del[^.\n]*"
                     r"(?:not required|disabled|off)", line):
            add(Severity.LOW, "physical-ctrl-alt-del-not-required",
                "Ctrl+Alt+Del not required at logon",
                "Secure attention sequence is not required, easing "
                "fake-logon credential capture at the console.")
        m = _search(r"(?i)(?:minimum\s+)?password\s+length\s*(?:[:=]|is)\s*"
                      r"(\d+)", line)
        if m and int(m.group(1)) < 8:
            add(Severity.LOW, "physical-weak-password-length",
                "Minimum password length below 8",
                "The provided policy allows very short local passwords.")
        if kiosk:
            escape = None
            if _search(r"(?i)kiosk\s+shell\s*(?:[:=]|is)\s*explorer\.exe",
                         line):
                escape = "kiosk runs the full Explorer shell"
            elif _search(r"(?i)kiosk[^.\n]*task\s+manager[^.\n]*"
                           r"(?:yes|enabled|allowed|true)", line):
                escape = "Task Manager is available in kiosk mode"
            elif _search(r"(?i)kiosk[^.\n]*(?:address\s+bar|file://|"
                           r"alt[- ]tab|windows\s+key|run\s+dialog)"
                           r"[^.\n]*(?:visible|allowed|enabled|yes)", line):
                escape = "browser/OS escape surface is exposed in kiosk mode"
            elif _search(r"(?i)sticky\s+keys\s*(?:[:=]|is)\s*"
                           r"(?:enabled|on|true|yes)", line):
                escape = "Sticky Keys is enabled on a kiosk device"
            if escape:
                add(Severity.MEDIUM, "physical-kiosk-escape",
                    "Kiosk escape indicator",
                    f"The provided kiosk config shows an escape path: "
                    f"{escape}.")
    if is_endpoint_export and not has_screen_lock:
        src, no, line = lines[0] if lines else ("provided", 0, "")
        findings.append(_finding(
            Severity.MEDIUM, area, "physical-screen-lock-absent",
            "No screen-lock policy in provided export",
            "The provided endpoint-policy export contains no screen-lock "
            "setting; a partial export may explain the absence.",
            evidence=line, confidence="POSSIBLE", source=src, line_no=no))
    return _dedupe(findings)


# --------------------------------------------------------------------------
# Facility deepening (Wave 6): CCTV/NVR, alarm, visitor, tailgating/door
# controls, elevator/HVAC/BMS, key management.  Explicit-value detectors
# only: a partial facility export invents no absence findings, and
# negated values (disabled/false/none/restricted) never fire.
# --------------------------------------------------------------------------

_ON_WORDS_F = r"(?:enabled|on|true|yes|allowed|exposed|unrestricted)"
_OFF_WORDS_F = (r"(?:disabled|off|false|no|none|absent|missing|never|"
                r"not required|not configured)")


@functools.lru_cache(maxsize=512)
def _fac_res(pattern: str, on: bool) -> "tuple[re.Pattern[str], re.Pattern[str]]":
    words = _ON_WORDS_F if on else _OFF_WORDS_F
    return (
        re.compile(rf"(?i){pattern}[\w-]*\s*(?:[:=]|is)\s*{words}\b"),
        re.compile(rf"(?i){pattern}\s+{words}\b"),
    )


def _fac_on(line: str, pattern: str) -> bool:
    # The on/off word must be the value (after = / : / is, or a bare
    # trailing word), never part of the key name itself -- otherwise
    # "bms_internet_exposed = false" would match "exposed" as the value.
    if not _rp.may_match_fragment(pattern, line):
        return False
    kv_re, bare_re = _fac_res(pattern, True)
    return bool(kv_re.search(line) or bare_re.search(line))


def _fac_off(line: str, pattern: str) -> bool:
    if not _rp.may_match_fragment(pattern, line):
        return False
    kv_re, bare_re = _fac_res(pattern, False)
    return bool(kv_re.search(line) or bare_re.search(line))


def _fac_value(line: str) -> str:
    return _value_after(line).strip(",;").strip().lower()


def _fac_token(line: str) -> str:
    value = _value_after(line).strip(",;").strip()
    return value.split()[0].strip(",;\"'").lower() if value.split() else ""


def _default_secret_line(line: str, context: str) -> bool:
    if not _search(rf"(?i){context}", line):
        return False
    if _search(r"(?i)default\s+(?:password|credential|code|pin)", line) \
            and not _negated(line):
        return True
    if not _search(r"(?i)password|passwd|credential|code|pin", line):
        return False
    return _fac_token(line) in _DEFAULT_PASSWORDS


def analyze_cctv(data: Any, *, source: str = "provided") -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _cctv_lines(lines)


def _cctv_lines(lines: List[Line]) -> List[Finding]:
    area = "cctv"
    findings: List[Finding] = []
    ctx = r"(?:cctv|camera|nvr|dvr|video[_ -]?surveillance)"
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _default_secret_line(line, ctx):
            add(Severity.HIGH, "physical-cctv-default-credentials",
                "CCTV/NVR default credentials",
                "The provided CCTV/NVR config indicates default camera/"
                "recorder credentials (redacted in evidence), a common "
                "route to full surveillance access.")
        if _search(r"(?i)\brtsp://", line) or (
                _search(rf"(?i){ctx}", line)
                and _search(r"(?i)(?:stream|protocol)\s*[:=]\s*"
                              r"(?:rtsp|http)\b(?!s)", line)):
            add(Severity.MEDIUM, "physical-cctv-cleartext-stream",
                "CCTV stream over cleartext RTSP/HTTP",
                "Camera streams use cleartext RTSP/HTTP, so footage and "
                "any stream credentials can be intercepted on the path.")
        if _fac_on(line, rf"{ctx}[\w.\[\]-]*?(?:anonymous|unauthenticated|"
                         r"no[-_ ]?auth)") or _fac_off(
                line, rf"{ctx}[\w.\[\]-]*?(?:auth|authentication|login)"):
            add(Severity.HIGH, "physical-cctv-no-auth",
                "CCTV/NVR viewing without authentication",
                "Anonymous/unauthenticated viewing is enabled (or camera "
                "authentication is disabled) in the provided config.")
        if _fac_on(line, rf"{ctx}[\w.\[\]-]*?(?:public|internet)") or (
                _search(rf"(?i){ctx}", line)
                and _search(r"(?i)exposed\s+to\s+(?:the\s+)?internet|"
                              r"port[-_ ]?forward", line)
                and not _negated(line)):
            add(Severity.CRITICAL, "physical-cctv-public-exposure",
                "CCTV/NVR exposed to public network/internet",
                "Cameras or the recorder are publicly/internet exposed "
                "in the provided config, inviting unauthenticated "
                "surveillance access and device takeover.")
        if _search(rf"(?i){ctx}", line) and _search(
                r"(?i)retention", line):
            m = _search(r"[:=]\s*(\d+(?:\.\d+)?)", line)
            if m and float(m.group(1)) < 14:
                add(Severity.MEDIUM, "physical-cctv-retention-too-short",
                    "CCTV footage retention under 14 days",
                    "Footage retention is under 14 days in the provided "
                    "config, likely too short for incident investigation.",
                    retention_days=float(m.group(1)))
        if _fac_off(line, rf"{ctx}[\w.\[\]-]*?recording"):
            add(Severity.HIGH, "physical-cctv-recording-disabled",
                "CCTV recording disabled",
                "Recording is disabled in the provided CCTV config, so "
                "incidents will have no footage.")
        if _fac_off(line, rf"{ctx}[\w.\[\]-]*?tamper"):
            add(Severity.MEDIUM, "physical-cctv-tamper-detection-disabled",
                "CCTV tamper detection disabled",
                "Camera tamper detection is disabled, so covering or "
                "moving a camera raises no alarm.")
        if _fac_off(line, rf"{ctx}[\w.\[\]-]*?encryption") or _fac_off(
                line, r"footage[\w.\[\]-]*?encryption"):
            add(Severity.MEDIUM, "physical-cctv-encryption-disabled",
                "CCTV footage/storage encryption disabled",
                "Footage or recorder storage encryption is disabled, "
                "exposing recordings if media is removed.")
    return _dedupe(findings)


def analyze_alarm(data: Any, *, source: str = "provided") -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _alarm_lines(lines)


def _alarm_lines(lines: List[Line]) -> List[Finding]:
    area = "alarm"
    findings: List[Finding] = []
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _default_secret_line(line, r"(?:alarm|intrusion)[\w.\[\]-]*?"
                                      r"(?:panel)?") and _search(
                r"(?i)alarm|intrusion", line):
            add(Severity.HIGH, "physical-alarm-panel-default-code",
                "Alarm panel default code",
                "The provided alarm config indicates a default/trivial "
                "panel code (redacted in evidence).")
        if _fac_off(line, r"(?:alarm|intrusion)[\w.\[\]-]*?monitoring") \
                or _fac_off(line, r"central[\w.\[\]-]*?monitoring"):
            add(Severity.HIGH, "physical-alarm-monitoring-disabled",
                "Alarm central monitoring disabled",
                "Central-station monitoring is disabled, so alarm "
                "events reach no responder.")
        if _search(r"(?i)alarm", line) and _search(
                r"(?i)communicator|communication|signalling|signaling|"
                r"paths?\b", line) and _search(
                r"(?i)single|pstn[_ -]?only|one[_ -]?path|no[_ -]?backup",
                _fac_value(line)):
            add(Severity.MEDIUM,
                "physical-alarm-single-communication-path",
                "Alarm signalling on a single communication path",
                "Alarm signalling relies on one path (e.g. PSTN only) "
                "with no backup, so cutting it silences the alarm.")
        if _search(r"(?i)alarm", line) and _search(
                r"(?i)zones?[_ -]?bypass|bypassed[_ -]?zones?", line):
            value = _fac_value(line)
            if value and value not in ("none", "0", "false", "no",
                                       "disabled", "empty"):
                add(Severity.MEDIUM, "physical-alarm-zone-bypassed",
                    "Alarm zone(s) bypassed",
                    "Alarm zone(s) are bypassed in the provided config, "
                    "leaving that area unprotected.")
        if _fac_off(line, r"(?:alarm|intrusion)[\w.\[\]-]*?"
                          r"(?:audit|event[_ -]?log|logging)"):
            add(Severity.LOW, "physical-alarm-audit-log-disabled",
                "Alarm audit/event logging disabled",
                "Alarm audit/event logging is disabled, removing the "
                "record of arm/disarm and alarm events.")
    return _dedupe(findings)


def analyze_visitor_management(data: Any, *, source: str = "provided"
                               ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _visitor_lines(lines)


def _visitor_lines(lines: List[Line]) -> List[Finding]:
    area = "visitor"
    findings: List[Finding] = []
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _fac_off(line, r"visitor[\w.\[\]-]*?"
                          r"(?:id|identity)[\w.\[\]-]*?verification") \
                or _fac_off(line, r"visitor[\w.\[\]-]*?id[_ -]?required"):
            add(Severity.MEDIUM, "physical-visitor-no-id-verification",
                "Visitor ID verification not required",
                "Visitors are admitted without identity verification "
                "in the provided visitor-management config.")
        if _search(r"(?i)visitor", line) and _search(
                r"(?i)badge|pass", line) and _search(
                r"(?i)expir", line):
            value = _fac_value(line)
            if value in ("never", "none", "indefinite", "no expiry",
                         "no_expiry", "false", "disabled"):
                add(Severity.MEDIUM, "physical-visitor-badge-no-expiry",
                    "Visitor badges do not expire",
                    "Visitor badges/passes have no expiry in the "
                    "provided config, so they remain usable indefinitely.")
        if _fac_off(line, r"visitor[\w.\[\]-]*?escort"):
            add(Severity.MEDIUM, "physical-visitor-escort-not-required",
                "Visitor escort not required",
                "Visitors may move unescorted in the provided config, "
                "including potentially restricted areas.")
        if _fac_off(line, r"visitor[\w.\[\]-]*?approval") or _fac_off(
                line, r"visitor[\w.\[\]-]*?pre[-_ ]?registration"):
            add(Severity.MEDIUM, "physical-visitor-approval-disabled",
                "Visitor approval/pre-registration disabled",
                "Visitor host approval or pre-registration is disabled, "
                "so unannounced visitors can be admitted without a "
                "sponsor check.")
    return _dedupe(findings)


def analyze_tailgating_controls(data: Any, *, source: str = "provided"
                                ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _tailgating_lines(lines)


def _tailgating_lines(lines: List[Line]) -> List[Finding]:
    area = "tailgating"
    findings: List[Finding] = []
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _search(r"(?i)tailgating", line) and (
                _search(r"[:=]\s*(?:absent|none|disabled|false|off|"
                          r"not installed|not present)\b", line.lower())
                or _search(r"(?i)\bno\s+(?:anti[-_ ]?)?tailgating\s+"
                             r"controls?\b", line)):
            add(Severity.MEDIUM, "physical-tailgating-controls-absent",
                "Anti-tailgating controls absent",
                "The provided facility config states anti-tailgating "
                "controls are absent/disabled, so following an "
                "authorised person through a door is undetected.")
        if _search(r"(?i)doors?|lobby|entrance", line) and _search(
                r"(?i)unlocked", line):
            value = _fac_value(line)
            if value in ("24/7", "24x7", "always", "true", "yes",
                         "unlocked", "permanently") or _search(
                    r"(?i)unlocked\s*(?:[:=]|is)\s*(?:true|yes|always)",
                    line):
                add(Severity.HIGH, "physical-door-unlocked-schedule",
                    "Doors unlocked on an unrestricted schedule",
                    "Doors are unlocked 24/7/always in the provided "
                    "config, removing access control at those entries.")
        if _search(r"(?i)terminated|stale|former[_ -]?employee|"
                     r"leavers?", line) and _search(
                r"(?i)badge|access|credential", line):
            value = _fac_value(line)
            num = re.match(r"(\d+(?:\.\d+)?)", value)
            if (num and float(num.group(1)) > 0) or value in (
                    "true", "yes", "active", "enabled"):
                add(Severity.HIGH, "physical-stale-badge-access",
                    "Stale/terminated-user badges still active",
                    "Badges/access for terminated or stale users remain "
                    "active in the provided export.")
        if _fac_on(line, r"(?:badges?|access)[\w.\[\]-]*?not[_ -]?revoked"):
            add(Severity.HIGH, "physical-stale-badge-access",
                "Badges/access not revoked",
                "The provided export states badges/access were not "
                "revoked (e.g. on termination).")
    return _dedupe(findings)


def analyze_bms_elevator(data: Any, *, source: str = "provided"
                         ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _bms_lines(lines)


def _bms_lines(lines: List[Line]) -> List[Finding]:
    area = "bms"
    findings: List[Finding] = []
    ctx = r"(?:bms|hvac|building[_ -]?automation|building[_ -]?management)"
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _default_secret_line(line, ctx):
            add(Severity.HIGH, "physical-bms-default-credentials",
                "BMS/HVAC default credentials",
                "The provided BMS/HVAC config indicates default "
                "credentials (redacted in evidence).")
        if _search(rf"(?i){ctx}|bacnet|modbus", line) and _search(
                r"(?i)unauthenticated|cleartext|no[_ -]?auth|"
                r"unencrypted[_ -]?protocol", line) \
                and not _negated(line):
            add(Severity.MEDIUM, "physical-bms-cleartext-protocol",
                "BMS/HVAC protocol unauthenticated/cleartext",
                "Building-system protocol traffic is unauthenticated/"
                "cleartext (e.g. BACnet/IP or Modbus without security), "
                "allowing spoofed control commands on its network.")
        if _fac_on(line, rf"{ctx}[\w.\[\]-]*?(?:internet|public)") or (
                _search(rf"(?i){ctx}", line) and (
                    _search(r"(?i)flat[_ -]?network|corporate[_ -]?lan|"
                              r"unsegmented", _fac_value(line))
                    or _fac_off(line, rf"{ctx}[\w.\[\]-]*?segmentation"))):
            add(Severity.HIGH, "physical-bms-network-exposure",
                "BMS/HVAC exposed or unsegmented on network",
                "Building systems are internet/public exposed or sit "
                "unsegmented on the corporate network in the provided "
                "config, bridging IT compromise to physical plant.")
        if _search(r"(?i)elevator|lift", line) and (
                _fac_value(line) in ("unrestricted", "all_floors",
                                     "all floors", "no_badge", "open")
                or _fac_off(line, r"(?:elevator|lift)[\w.\[\]-]*?"
                                  r"access[_ -]?control")):
            add(Severity.MEDIUM, "physical-elevator-access-unrestricted",
                "Elevator floor access unrestricted",
                "Elevator access to floors (including restricted ones) "
                "is unrestricted in the provided config.")
    return _dedupe(findings)


def analyze_key_management(data: Any, *, source: str = "provided"
                           ) -> List[Finding]:
    lines, _ = _to_lines(data, source)
    return _key_lines(lines)


def _key_lines(lines: List[Line]) -> List[Finding]:
    area = "key-management"
    findings: List[Finding] = []
    for src, no, line in lines:
        def add(sev, kind, title, desc, conf="LIKELY", **meta):
            findings.append(_finding(sev, area, kind, title, desc,
                                     evidence=line, confidence=conf,
                                     source=src, line_no=no, **meta))

        if _search(r"(?i)key", line) and _search(
                r"(?i)inventory|register|tracking", line):
            value = _fac_value(line)
            if value in ("missing", "none", "absent", "false", "no",
                         "disabled", "not maintained", "untracked"):
                add(Severity.MEDIUM, "physical-key-inventory-missing",
                    "Physical key inventory missing/untracked",
                    "Master/physical keys are not inventoried or tracked "
                    "in the provided config, so lost copies are unknown.")
        if _search(r"(?i)master[_ -]?keys?", line) and _search(
                r"(?i)copies|copying|issuance|issued|distribution", line):
            value = _fac_value(line)
            if value in ("unrestricted", "unlimited", "uncontrolled",
                         "true", "yes", "allowed"):
                add(Severity.HIGH, "physical-master-key-uncontrolled",
                    "Master-key copies/issuance uncontrolled",
                    "Master-key copying or issuance is unrestricted in "
                    "the provided config.")
        if _fac_off(line, r"key[-_ ]?cabinet[\w.\[\]-]*?(?<![a-z])locked") \
                or _fac_on(line, r"key[-_ ]?cabinet[\w.\[\]-]*?unlocked"):
            add(Severity.HIGH, "physical-key-cabinet-unlocked",
                "Key cabinet unlocked",
                "The key cabinet is unlocked in the provided config, "
                "giving access to stored master keys.")
        if _fac_off(line, r"(?:locks?[\w.\[\]-]*?)?rekey") or _fac_on(
                line, r"locks?[\w.\[\]-]*?not[_ -]?rekeyed"):
            add(Severity.MEDIUM, "physical-lock-not-rekeyed",
                "Locks not rekeyed after termination/loss",
                "Locks are not rekeyed after termination or key loss "
                "in the provided config, so retained keys still work.")
    return _dedupe(findings)


def _facility_lines(lines: List[Line]) -> List[Finding]:
    return (_cctv_lines(lines) + _alarm_lines(lines) +
            _visitor_lines(lines) + _tailgating_lines(lines) +
            _bms_lines(lines) + _key_lines(lines))


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class PhysicalResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "discovery": self.discovery,
            "differential": self.differential,
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="physical",
            description="Physical/hardware/facility analysis of provided "
                        "access-control, USB, BIOS/UEFI, disk-encryption, "
                        "endpoint, CCTV/NVR, alarm, visitor, tailgating, "
                        "BMS/elevator and key-management exports "
                        "(observed tier, offline)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}

_AREA_MARKERS = {
    "access-control": r"access[_ -]?control|reader|controller|wiegand|osdp|badge",
    "usb": r"usb|autorun|thunderbolt|usbguard|udev",
    "bios-uefi": r"bios|uefi|secure[_ -]?boot|firmware|tpm",
    "disk-encryption": r"bitlocker|luks|filevault|disk[_ -]?encryption|"
                       r"protection status",
    "endpoint": r"endpoint|screen[-_ ]?lock|auto[-_ ]?log|kiosk",
    "cctv": r"cctv|camera|nvr|dvr",
    "alarm": r"alarm|intrusion",
    "visitor": r"visitor",
    "tailgating": r"tailgating",
    "bms": r"bms|hvac|bacnet|elevator",
    "key-management": r"master[_ -]?key|key[_ -]?cabinet|rekey",
}


def _finalize(findings: List[Finding], lines: List[Line],
              sources: List[str], errors: List[str],
              extra_areas: Any = (),
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None
              ) -> PhysicalResult:
    unique = _dedupe(findings)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("area")),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    doc = "\n".join(t for _, _, t in lines).lower()
    summary = {
        "lines": len(lines),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "by_area": dict(Counter(str(f.metadata.get("area"))
                                for f in unique)),
        "areas_present": [a for a in AREAS
                          if a in extra_areas or
                          (a in _AREA_MARKERS and
                           _search(_AREA_MARKERS[a], doc))],
        "sources": list(sources),
        "tier": TIER,
    }
    return PhysicalResult(findings=unique, summary=summary,
                          errors=errors, sources=sources,
                          discovery=discovery or {},
                          differential=differential or {})


def _analyze_lines(lines: List[Line], sources: List[str],
                   errors: List[str]) -> PhysicalResult:
    _reset_kind_counts()
    findings = (_access_control_lines(lines) + _usb_lines(lines) +
                _bios_lines(lines) + _disk_lines(lines) +
                _endpoint_lines(lines) + _facility_lines(lines))
    return _finalize(findings, lines, sources, errors)


_CORPUS_KEYS = ("facility_corpus", "facility_snapshots", "sites",
                "site_corpus", "corpus")
_EVENT_KEYS = ("badge_events", "access_events",
               "badge_event_aggregates", "access_logs")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")


def discover_physical_corpus(corpus, *, events=()):
    """Corpus discovery over facility snapshots + badge events
    (app.physical_diff, corpus-seeded offline, nothing probed)."""
    from .physical_diff import discover_physical_corpus as _discover
    return _discover(corpus, events=events)


def analyze_physical_differential(baseline, current):
    """Snapshot differential between two facility corpora
    (app.physical_diff)."""
    from .physical_diff import analyze_physical_differential as _diff
    return _diff(baseline, current)


def analyze_physical(data: Any) -> PhysicalResult:
    """Analyse a provided bundle.

    Accepted shapes: raw export text (one or several sections), a JSON
    string, or a dict/list config (nested keys are flattened to
    ``path.key = value`` lines; multiline string values are treated
    as export text).  Section keys such as ``access_control``,
    ``usb``, ``bios``, ``disk_encryption`` and ``endpoint`` are
    recognised but not required -- detectors key off content.  A dict
    may also carry ``facility_corpus``/``sites`` (facility snapshots)
    plus ``badge_events`` aggregates for Wave 17 corpus discovery,
    and ``baseline_snapshot`` + ``current_snapshot`` for the snapshot
    differential; those keys are analysed by app.physical_diff and
    excluded from the line-level export analysis.
    """
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    extra_areas = set()
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except (ValueError, TypeError, RecursionError):
            parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = parsed
    if isinstance(data, dict) and any(
            k in data for k in _CORPUS_KEYS + _EVENT_KEYS
            + _BASELINE_KEYS + _CURRENT_KEYS):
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
        if corpus is not None or events:
            extra_areas.add("discovery")
            found, discovery = discover_physical_corpus(
                corpus if corpus is not None else [],
                events=events if isinstance(events, list)
                else [events])
            extra_findings.extend(found)
        if baseline is not None and current is not None:
            extra_areas.add("differential")
            found, differential = analyze_physical_differential(
                baseline, current)
            extra_findings.extend(found)
        data = bundle
    lines, errors = _to_lines(data, "provided")
    _reset_kind_counts()
    findings = (_access_control_lines(lines) + _usb_lines(lines) +
                _bios_lines(lines) + _disk_lines(lines) +
                _endpoint_lines(lines) + _facility_lines(lines) +
                extra_findings)
    return _finalize(findings, lines, ["provided"], errors,
                     extra_areas=extra_areas, discovery=discovery,
                     differential=differential)


def analyze_physical_paths(paths: Sequence[str]) -> PhysicalResult:
    """Analyse provided files/directories of physical/hardware exports.

    Bounded: at most MAX_FILES files, MAX_FILE_BYTES each.  Unreadable
    paths are recorded in ``errors`` rather than raising.  ``.json``
    files are parsed and flattened; everything else is read as text.
    """
    files: List[str] = []
    errors: List[str] = []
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
    lines: List[Line] = []
    sources: List[str] = []
    extra_findings: List[Finding] = []
    extra_areas = set()
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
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
        parsed = None
        if text.lstrip()[:1] == "{":
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
        if isinstance(parsed, dict) and any(
                k in parsed for k in _CORPUS_KEYS + _EVENT_KEYS
                + _BASELINE_KEYS + _CURRENT_KEYS):
            bundle_result = analyze_physical(parsed)
            extra_findings.extend(bundle_result.findings)
            extra_areas.update(
                bundle_result.summary.get("areas_present", []))
            discovery = bundle_result.discovery or discovery
            differential = bundle_result.differential or differential
            continue
        file_lines, _ = _to_lines(text, name)
        lines.extend(file_lines)
        if len(lines) > MAX_LINES:
            lines = lines[:MAX_LINES]
            break
    if extra_findings or extra_areas:
        _reset_kind_counts()
        findings = (_access_control_lines(lines) + _usb_lines(lines) +
                    _bios_lines(lines) + _disk_lines(lines) +
                    _endpoint_lines(lines) + _facility_lines(lines) +
                    extra_findings)
        result = _finalize(findings, lines, sources, errors,
                           extra_areas=extra_areas,
                           discovery=discovery,
                           differential=differential)
    else:
        result = _analyze_lines(lines, sources, errors)
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class PhysicalScanner:
    """Scanner wrapper (same shape as the forensics/container lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "physical"

    @property
    def description(self) -> str:
        return ("Physical/hardware/facility analysis of provided "
                "access-control, USB, BIOS/UEFI, disk-encryption, "
                "endpoint, CCTV/NVR, alarm, visitor, tailgating, "
                "BMS/elevator and key-management exports "
                "(observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "physical_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="physical",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_physical_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
