"""Wireless / RF depth lane over operator-provided data only.

Everything here analyses captures, survey exports and configs the operator
already has -- airodump-style CSV, JSON AP / Bluetooth device lists,
hostapd / wpa_supplicant config text, Bluetooth/BLE service listings, and
Zigbee/Z-Wave config indicators.  Nothing is scanned, probed, transmitted
or deauthenticated; no radio is touched and no network is contacted.

Findings are tiered ``observed`` (proof is a feature, not a limiter:
provided-data observations are reported as what they are, never dressed up
as VERIFIED).  PSKs, PINs, link/network keys and other secrets are masked
to a length + SHA-256 fingerprint before they can reach evidence,
metadata, summaries or error strings.  Inputs are bounded (files, bytes,
records, findings, evidence length).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity

MAX_FILES = 200
MAX_FILE_BYTES = 5_000_000
MAX_RECORDS = 5000
MAX_LINES = 200_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 1000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "wireless"

# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w-]{0,32}?(?:wpa_passphrase|wpa_psk|sae_password|psk|"
    r"passphrase|password|passwd|pwd|pin|passkey|pairing_pin|default_pin|"
    r"link_key|network_key|trust_center_link_key|tc_link_key|"
    r"shared_secret|auth_server_shared_secret|radius_secret|secret|token|"
    r"api[_-]?key|access[_-]?key|private_key|wep_key\d*|key\d*|"
    r"install_code|identity)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"\]}]+)")
_HEX_KEY_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")


def _fingerprint(value: Any) -> str:
    text = str(value or "")
    digest = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(text)}]"


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Mask secrets/PII in a snippet and bound its length."""
    text = str(value or "")[:65536]
    text = _SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _HEX_KEY_RE.sub("[redacted-key]", text)
    text = _EMAIL_RE.sub(lambda m: f"{m.group(1)[:1]}***@{m.group(2)}", text)
    text = " ".join(text.split())
    if len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + "…"
    return text


def _finding(sev: Severity, kind: str, title: str, description: str, *,
             evidence: str = "", confidence: str = "LIKELY",
             file_path: str = "", remediation: str = "",
             **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind, "check_id": kind}
    metadata.update(meta)
    return Finding(
        severity=sev, category=CATEGORY, title=redact_text(title, 200),
        description=redact_text(description, 600),
        evidence=redact_text(evidence), file_path=file_path,
        confidence=confidence, metadata=metadata, tier=TIER,
        remediation=remediation or (
            "Confirm against the live RF environment and the asset owner; "
            "this is an observation from provided data, not proof of "
            "exploitation."))


def _truthy(value: Any) -> Optional[bool]:
    """True/False for explicit values, None when unknown/absent."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "on", "enabled", "enable", "y"):
        return True
    if text in ("false", "0", "no", "off", "disabled", "disable", "n",
                "none", "locked"):
        return False
    return None


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


def _as_float(value: Any) -> Optional[float]:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")


def _norm_mac(value: Any) -> str:
    text = str(value or "").strip().upper().replace("-", ":")
    return text if _MAC_RE.fullmatch(text) else text[:32]


def _oui(bssid: str) -> str:
    parts = _norm_mac(bssid).split(":")
    return ":".join(parts[:3]) if len(parts) >= 3 else ""


# --------------------------------------------------------------------------
# Wi-Fi access points
# --------------------------------------------------------------------------

@dataclass
class AccessPoint:
    ssid: str = ""
    bssid: str = ""
    channel: Optional[int] = None
    encryption: str = ""          # normalised label, e.g. WPA2-PSK
    cipher: str = ""
    auth: str = ""
    hidden: bool = False
    wps: Optional[bool] = None
    pmf: str = ""                 # required / optional / disabled / ""
    signal_dbm: Optional[float] = None
    tx_power_dbm: Optional[float] = None
    eap_method: str = ""
    ca_validation: Optional[bool] = None
    source: str = ""
    psk_fingerprint: str = ""     # never the PSK itself
    psk_length: int = 0
    weak_psk_reasons: List[str] = field(default_factory=list)

    @property
    def strength(self) -> int:
        return _encryption_strength(self.encryption, self.cipher)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ssid": self.ssid, "bssid": self.bssid, "oui": _oui(self.bssid),
            "channel": self.channel, "encryption": self.encryption,
            "cipher": self.cipher, "auth": self.auth, "hidden": self.hidden,
            "wps": self.wps, "pmf": self.pmf, "signal_dbm": self.signal_dbm,
            "tx_power_dbm": self.tx_power_dbm, "eap_method": self.eap_method,
            "ca_validation": self.ca_validation, "source": self.source,
            "psk": self.psk_fingerprint or None,
        }


def _encryption_strength(encryption: str, cipher: str = "") -> int:
    """0 open, 1 WEP, 2 WPA/TKIP-era, 3 WPA2, 4 WPA2/WPA3 transition,
    5 WPA3.  Unknown returns 3 (do not invent a downgrade)."""
    enc = str(encryption or "").upper()
    cip = str(cipher or "").upper()
    if not enc or enc in ("OPEN", "OPN", "NONE", "OWE-OPEN"):
        return 0 if enc else 3
    if "WEP" in enc:
        return 1
    if "WPA3" in enc and ("WPA2" in enc or "TRANSITION" in enc):
        return 4
    if "WPA3" in enc or "SAE" in enc:
        return 5
    if "WPA2" in enc or "RSN" in enc:
        return 2 if "TKIP" in cip and "CCMP" not in cip and "GCMP" not in cip else 3
    if "WPA" in enc:
        return 2
    if "TKIP" in cip:
        return 2
    return 3


def _norm_encryption(raw: Any, auth: Any = "", cipher: Any = "") -> str:
    text = str(raw or "").strip().upper().replace("_", "-").replace(" ", "-")
    auth_text = str(auth or "").strip().upper()
    if text in ("", "OPN", "OPEN", "NONE", "NO-ENCRYPTION", "UNENCRYPTED"):
        return "OPEN" if text else ""
    if "WEP" in text:
        return "WEP"
    label = text
    if label == "WPA2" and auth_text:
        label = f"WPA2-{auth_text}"
    elif label == "WPA" and auth_text:
        label = f"WPA-{auth_text}"
    elif label == "WPA3" and auth_text:
        label = f"WPA3-{auth_text}"
    elif label in ("RSN", "802.11I"):
        label = "WPA2" + (f"-{auth_text}" if auth_text else "")
    return label[:40]


_COMMON_PSKS = {
    "password", "password1", "password123", "12345678", "123456789",
    "1234567890", "qwerty123", "letmein123", "letmein", "admin123",
    "changeme", "welcome1", "welcome123", "default", "secret123",
    "iloveyou", "football", "baseball", "sunshine", "princess",
    "computer", "internet", "wireless", "wifi1234", "home1234",
    "abcd1234", "87654321", "11111111", "00000000", "12341234",
}


def _weak_psk_reasons(psk: str, ssid: str = "") -> List[str]:
    """Reasons a provided passphrase is weak (value never returned)."""
    text = str(psk or "")
    if not text:
        return []
    # 64-hex is a derived raw PSK, not a human passphrase.
    if re.fullmatch(r"[0-9A-Fa-f]{64}", text):
        return []
    reasons: List[str] = []
    if len(text) < 8:
        reasons.append("shorter than the 8-character WPA minimum")
    elif len(text) < 12:
        reasons.append("short passphrase (under 12 characters)")
    low = text.lower()
    if low in _COMMON_PSKS:
        reasons.append("common/guessable passphrase")
    if text.isdigit():
        reasons.append("all-numeric passphrase")
    if len(set(text)) <= 3 and len(text) >= 8:
        reasons.append("very low character variety")
    if ssid and low == ssid.strip().lower():
        reasons.append("passphrase equals the SSID")
    if re.fullmatch(r"(.)\1{7,}", text):
        reasons.append("repeated single character")
    return reasons


_DEFAULT_SSID_RE = re.compile(
    r"(?i)^(?:netgear(?:-\d+)?|linksys(?:[-_].*)?|dlink(?:[-_].*)?|"
    r"tp-?link(?:[-_].*)?|asus(?:[-_].*)?|default|wireless|home|"
    r"belkin(?:[-_].*)?|cisco(?:[-_].*)?|ubiquiti|unifi|"
    r"arris(?:[-_].*)?|technicolor|huawei(?:[-_].*)?|zte(?:[-_].*)?|"
    r"vodafone(?:[-_].*)?|sky[0-9a-f]{5}|virginmedia\d*|"
    r"att[0-9a-z]{6,}|xfinitywifi|setup|mywifi|wifi|internet)$")


def _ap_from_dict(data: Dict[str, Any], source: str) -> AccessPoint:
    def pick(*keys: str) -> Any:
        for key in keys:
            if data.get(key) not in (None, ""):
                return data[key]
        return None

    ssid = str(pick("ssid", "essid", "name", "network_name") or "")
    hidden = _truthy(pick("hidden", "hidden_ssid", "broadcast_disabled"))
    ssid_present = any(k in data for k in
                       ("ssid", "essid", "name", "network_name"))
    if ssid_present and ssid.strip() in ("", "<hidden>", "(hidden)",
                                         "hidden"):
        hidden = True if hidden is None else hidden
        ssid = "" if ssid.strip().lower() in ("<hidden>", "(hidden)",
                                              "hidden") else ssid
    auth = str(pick("auth", "authentication", "akm", "key_mgmt") or "")
    cipher = str(pick("cipher", "pairwise", "encryption_cipher") or "")
    encryption = _norm_encryption(
        pick("encryption", "privacy", "security", "security_type", "proto"),
        auth, cipher)
    pmf_raw = pick("pmf", "ieee80211w", "mfp", "protected_management_frames")
    pmf = _norm_pmf(pmf_raw)
    wps = _truthy(pick("wps", "wps_enabled"))
    if wps is None and data.get("wps_state") is not None:
        wps = _as_int(data.get("wps_state")) == 2
    psk = str(pick("psk", "wpa_passphrase", "passphrase", "sae_password",
                   "wifi_password") or "")
    ap = AccessPoint(
        ssid=ssid[:64], bssid=_norm_mac(pick("bssid", "mac", "address")),
        channel=_as_int(pick("channel", "chan")),
        encryption=encryption, cipher=cipher.upper()[:24],
        auth=auth.upper()[:24], hidden=bool(hidden), wps=wps, pmf=pmf,
        signal_dbm=_as_float(pick("signal_dbm", "signal", "power", "rssi")),
        tx_power_dbm=_as_float(pick("tx_power_dbm", "tx_power", "txpower")),
        eap_method=str(pick("eap_method", "eap") or "").upper()[:24],
        ca_validation=_truthy(pick("ca_validation", "validate_ca",
                                   "ca_cert_validation")),
        source=source,
        psk_fingerprint=_fingerprint(psk) if psk else "",
        psk_length=len(psk),
        weak_psk_reasons=_weak_psk_reasons(psk, ssid),
    )
    # A WPS PIN present in provided data is itself an exposure.
    if pick("wps_pin", "wps pin") not in (None, ""):
        ap.wps = True
        ap.weak_psk_reasons = ap.weak_psk_reasons  # PIN handled via flag below
        ap.auth = (ap.auth + " WPS-PIN").strip()
    return ap


def _norm_pmf(value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return "required" if value else "disabled"
    text = str(value).strip().lower()
    if text in ("2", "required", "require", "mandatory", "on", "true"):
        return "required"
    if text in ("1", "optional", "capable", "enabled"):
        return "optional"
    if text in ("0", "disabled", "disable", "off", "false", "none"):
        return "disabled"
    return ""


def parse_ap_list(data: Any, source: str = "ap-list") -> List[AccessPoint]:
    """Parse a JSON-style AP list (list of dicts or wrapping dict)."""
    items: List[Any] = []
    if isinstance(data, dict):
        for key in ("access_points", "aps", "wifi", "networks", "results",
                    "accessPoints"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
        else:
            items = [data]
    elif isinstance(data, (list, tuple)):
        items = list(data)
    aps: List[AccessPoint] = []
    for item in items[:MAX_RECORDS]:
        if isinstance(item, dict):
            aps.append(_ap_from_dict(item, source))
    return aps


def parse_airodump_csv(text: str, source: str = "airodump.csv"
                       ) -> List[AccessPoint]:
    """Parse the AP section of an airodump-ng CSV export.

    The station section (after the blank line / ``Station MAC`` header) is
    ignored: client MACs are not access points.
    """
    aps: List[AccessPoint] = []
    lines = str(text or "").splitlines()[:MAX_LINES]
    header: Optional[List[str]] = None
    for line in lines:
        stripped = line.strip()
        if not stripped:
            header = None
            continue
        if stripped.lower().startswith("station mac"):
            break
        if stripped.lower().startswith("bssid"):
            header = [h.strip().lower() for h in next(csv.reader([line]))]
            continue
        if header is None:
            # Headerless rows: BSSID first field is the tell.
            first = stripped.split(",", 1)[0].strip()
            if not _MAC_RE.fullmatch(first):
                continue
            header = ["bssid", "first time seen", "last time seen", "channel",
                      "speed", "privacy", "cipher", "authentication", "power",
                      "# beacons", "# iv", "lan ip", "id-length", "essid",
                      "key"]
        try:
            row = next(csv.reader(io.StringIO(line)))
        except (csv.Error, StopIteration):
            continue
        record = {header[i]: (row[i].strip() if i < len(row) else "")
                  for i in range(len(header))}
        essid = record.get("essid", "")
        id_len = _as_int(record.get("id-length"))
        # airodump pads/truncates ESSID; a zero ID-length means hidden.
        hidden = id_len == 0 or not essid
        if essid and id_len and len(essid) > id_len:
            essid = essid[:id_len]
        aps.append(AccessPoint(
            ssid="" if hidden else essid[:64],
            bssid=_norm_mac(record.get("bssid")),
            channel=_as_int(record.get("channel")),
            encryption=_norm_encryption(record.get("privacy"),
                                        record.get("authentication"),
                                        record.get("cipher")),
            cipher=str(record.get("cipher") or "").upper()[:24],
            auth=str(record.get("authentication") or "").upper()[:24],
            hidden=hidden,
            signal_dbm=_as_float(record.get("power")),
            source=source,
        ))
        if len(aps) >= MAX_RECORDS:
            break
    return aps


def _ap_label(ap: AccessPoint) -> str:
    return (f"{ap.ssid or '(hidden)'}"
            + (f" [{ap.bssid}]" if ap.bssid else ""))


def _ap_evidence(ap: AccessPoint) -> str:
    bits = [f"ssid={ap.ssid or '(hidden)'}", f"bssid={ap.bssid or '?'}",
            f"encryption={ap.encryption or 'unknown'}"]
    if ap.cipher:
        bits.append(f"cipher={ap.cipher}")
    if ap.channel is not None:
        bits.append(f"channel={ap.channel}")
    if ap.pmf:
        bits.append(f"pmf={ap.pmf}")
    if ap.wps is not None:
        bits.append(f"wps={str(ap.wps).lower()}")
    if ap.signal_dbm is not None:
        bits.append(f"signal={ap.signal_dbm:g}dBm")
    return " ".join(bits)


def analyze_access_points(aps: Sequence[AccessPoint]) -> List[Finding]:
    """Per-AP detectors plus rogue / evil-twin correlation over the set."""
    findings: List[Finding] = []
    aps = list(aps)[:MAX_RECORDS]
    for ap in aps:
        ev, fp, label = _ap_evidence(ap), ap.source, _ap_label(ap)
        enc = ap.encryption.upper()
        if enc == "OPEN":
            findings.append(_finding(
                Severity.HIGH, "wifi-open-network",
                f"Open Wi-Fi network: {label}",
                "The provided survey/config shows an unencrypted (open) "
                "network; traffic is readable by anyone in range and "
                "clients can be lured onto a same-name rogue AP.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Require WPA3-SAE (or WPA2-PSK/CCMP minimum, "
                            "WPA2/WPA3-Enterprise for corporate SSIDs)."))
        if "WEP" in enc:
            findings.append(_finding(
                Severity.CRITICAL, "wifi-wep",
                f"WEP encryption: {label}",
                "WEP is broken (key recovery in minutes from captured "
                "traffic); treat the network as open.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Replace WEP with WPA3-SAE or WPA2/CCMP."))
        if enc.startswith("WPA-") or enc == "WPA":
            findings.append(_finding(
                Severity.MEDIUM, "wifi-legacy-wpa",
                f"Legacy WPA (v1) network: {label}",
                "Original WPA/TKIP-era security is deprecated and "
                "vulnerable to downgrade and TKIP attacks.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Move to WPA3-SAE, or WPA2/CCMP as a floor."))
        if "TKIP" in ap.cipher.upper():
            findings.append(_finding(
                Severity.MEDIUM, "wifi-tkip",
                f"TKIP cipher in use: {label}",
                "TKIP is deprecated (Michael MIC attacks, no modern "
                "hardware acceleration); mixed TKIP/CCMP also enables "
                "downgrade.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Disable TKIP; allow CCMP/GCMP only."))
        if ap.wps:
            pin = "WPS-PIN" in ap.auth.upper()
            findings.append(_finding(
                Severity.HIGH if pin else Severity.MEDIUM,
                "wifi-wps-enabled",
                f"WPS enabled: {label}",
                "Wi-Fi Protected Setup is enabled"
                + (" and a WPS PIN is present in the provided data "
                   "(redacted)" if pin else "")
                + "; the WPS PIN exchange is brute-forceable and "
                  "effectively bypasses a strong passphrase.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Disable WPS (especially PIN mode) on the AP."))
        if ap.pmf == "disabled" and ap.strength >= 3:
            findings.append(_finding(
                Severity.MEDIUM, "wifi-pmf-disabled",
                f"Protected management frames disabled: {label}",
                "802.11w PMF is disabled, so deauthentication/disassociation "
                "frames are unauthenticated and clients can be kicked "
                "off or steered to a rogue AP.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Set ieee80211w/PMF to required (WPA3 does "
                            "this by default)."))
        elif ap.pmf == "optional" and ap.strength >= 4:
            findings.append(_finding(
                Severity.LOW, "wifi-pmf-optional",
                f"Protected management frames only optional: {label}",
                "PMF is optional in a WPA3/transition deployment, so "
                "management-frame protection can be negotiated away.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                confidence="POSSIBLE",
                remediation="Require PMF once legacy clients are gone."))
        if ap.hidden:
            findings.append(_finding(
                Severity.INFO, "wifi-hidden-ssid",
                f"Hidden SSID: {label}",
                "The SSID is not broadcast. Hiding is not a security "
                "control (clients probe for it by name) and can leak "
                "the network name wherever clients roam.",
                evidence=ev, file_path=fp, bssid=ap.bssid,
                confidence="INFO",
                remediation="Broadcast the SSID and rely on WPA3/PMF; "
                            "keep hidden only for a documented reason."))
        if ap.ssid and _DEFAULT_SSID_RE.match(ap.ssid.strip()):
            findings.append(_finding(
                Severity.LOW, "wifi-default-ssid",
                f"Default/vendor SSID: {label}",
                "A factory-default SSID advertises the vendor/model and "
                "often correlates with default credentials or a known "
                "default-PSK derivation scheme.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Rename to a neutral SSID that does not "
                            "identify the organisation or hardware."))
        if ap.weak_psk_reasons:
            findings.append(_finding(
                Severity.HIGH if ap.psk_length < 12 else Severity.MEDIUM,
                "wifi-weak-psk",
                f"Weak Wi-Fi passphrase in provided data: {label}",
                "The passphrase in the provided config/export is weak: "
                + "; ".join(ap.weak_psk_reasons)
                + f" ({ap.psk_fingerprint}). WPA-PSK handshakes are "
                  "offline-crackable, so a weak passphrase is the "
                  "effective security boundary.",
                evidence=ev + f" psk={ap.psk_fingerprint}",
                file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Use a long random passphrase (16+ chars) "
                            "or WPA3-SAE / Enterprise."))
        if ap.ca_validation is False and (
                "EAP" in enc or ap.eap_method in ("PEAP", "TTLS", "TLS", "")):
            findings.append(_finding(
                Severity.HIGH, "wifi-eap-no-ca-validation",
                f"Enterprise EAP without CA validation: {label}",
                "The provided data indicates PEAP/TTLS-style enterprise "
                "authentication without RADIUS server-certificate "
                "validation; a rogue AP/RADIUS can harvest inner "
                "credentials (evil-twin credential theft).",
                evidence=ev + f" eap={ap.eap_method or 'EAP'} "
                              "ca_validation=false",
                file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                remediation="Pin the RADIUS CA (ca_cert) and server "
                            "name (domain_suffix_match) on every client."))
        # Channel / power anomalies (informational).
        if ap.channel is not None and ap.channel > 0 and not (
                1 <= ap.channel <= 14 or 32 <= ap.channel <= 233):
            findings.append(_finding(
                Severity.INFO, "wifi-channel-anomaly",
                f"Unusual channel: {label}",
                f"Channel {ap.channel} is outside the normal 2.4/5/6 GHz "
                "channel ranges in the provided data (export error or "
                "non-standard radio).",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                confidence="POSSIBLE"))
        if ap.signal_dbm is not None and -30 < ap.signal_dbm < -1:
            findings.append(_finding(
                Severity.INFO, "wifi-signal-anomaly",
                f"Unusually strong signal: {label}",
                f"Signal {ap.signal_dbm:g} dBm is implausibly strong for "
                "a normal survey position; a very close transmitter "
                "(possible rogue AP near the survey point) or an "
                "export scaling error should be ruled out.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                confidence="POSSIBLE"))
        if ap.tx_power_dbm is not None and ap.tx_power_dbm > 30:
            findings.append(_finding(
                Severity.INFO, "wifi-power-anomaly",
                f"High transmit power: {label}",
                f"Configured TX power {ap.tx_power_dbm:g} dBm exceeds "
                "typical regulatory/client-friendly levels and widens "
                "the interception footprint.",
                evidence=ev, file_path=fp, ssid=ap.ssid, bssid=ap.bssid,
                confidence="POSSIBLE"))
    findings.extend(_rogue_ap_findings(aps))
    return findings[:MAX_FINDINGS]


def _rogue_ap_findings(aps: List[AccessPoint]) -> List[Finding]:
    """Evil-twin / rogue indicators from same-SSID groups in provided data.

    These are indicators, not proof: legitimate multi-AP deployments share
    SSIDs.  Encryption inconsistency and vendor-OUI outliers are what
    separate a rogue from a fleet.
    """
    findings: List[Finding] = []
    by_ssid: Dict[str, List[AccessPoint]] = defaultdict(list)
    for ap in aps:
        if ap.ssid and not ap.hidden:
            by_ssid[ap.ssid].append(ap)
    for ssid, group in sorted(by_ssid.items()):
        bssids = {ap.bssid for ap in group if ap.bssid}
        if len(group) < 2 or len(bssids) < 2:
            continue
        strengths = {ap.strength for ap in group}
        labels = ", ".join(
            f"{ap.bssid or '?'}={ap.encryption or 'unknown'}"
            for ap in group[:8])
        if 0 in strengths and max(strengths) >= 2:
            findings.append(_finding(
                Severity.HIGH, "wifi-evil-twin-open-encrypted",
                f"Same SSID open and encrypted (evil-twin indicator): {ssid}",
                f"SSID {ssid!r} appears both open and encrypted across "
                f"{len(bssids)} BSSIDs ({labels}). Clients that know "
                "the encrypted network can be lured onto the open twin.",
                evidence=labels, ssid=ssid, bssids=sorted(bssids)[:16],
                remediation="Locate the open BSSID; if it is not an "
                            "authorised guest SSID, treat as rogue."))
        if max(strengths) - min(strengths) >= 2:
            findings.append(_finding(
                Severity.HIGH, "wifi-encryption-downgrade",
                f"Same SSID with downgraded encryption: {ssid}",
                f"SSID {ssid!r} is advertised with materially different "
                f"encryption strength across BSSIDs ({labels}); the "
                "weaker instance enables downgrade / evil-twin attacks "
                "against clients of the stronger one.",
                evidence=labels, ssid=ssid, bssids=sorted(bssids)[:16],
                remediation="Standardise encryption across every BSSID "
                            "for this SSID and investigate the outlier."))
        ouis = Counter(_oui(ap.bssid) for ap in group if _oui(ap.bssid))
        if len(group) >= 3 and len(ouis) >= 2:
            majority, count = ouis.most_common(1)[0]
            outliers = [ap for ap in group
                        if _oui(ap.bssid) and _oui(ap.bssid) != majority]
            if count >= 2 and outliers:
                findings.append(_finding(
                    Severity.MEDIUM, "wifi-oui-mismatch-cluster",
                    f"Vendor-OUI outlier in SSID cluster: {ssid}",
                    f"Most BSSIDs for {ssid!r} share vendor OUI "
                    f"{majority} ({count} APs) but "
                    + ", ".join(ap.bssid for ap in outliers[:6])
                    + " use a different vendor OUI -- consistent with a "
                      "rogue AP spoofing the SSID (or an undocumented "
                      "hardware mix).",
                    evidence=labels, ssid=ssid, confidence="POSSIBLE",
                    bssids=sorted(bssids)[:16],
                    remediation="Reconcile every BSSID against the AP "
                                "inventory; investigate unknown OUIs."))
    # Same BSSID advertising different SSIDs/encryption (spoofing indicator).
    by_bssid: Dict[str, List[AccessPoint]] = defaultdict(list)
    for ap in aps:
        if ap.bssid:
            by_bssid[ap.bssid].append(ap)
    for bssid, group in sorted(by_bssid.items()):
        ssids = {ap.ssid for ap in group if ap.ssid}
        encs = {ap.encryption for ap in group if ap.encryption}
        if len(ssids) >= 2 and len(encs) >= 2:
            findings.append(_finding(
                Severity.MEDIUM, "wifi-bssid-inconsistency",
                f"BSSID with inconsistent SSID/encryption: {bssid}",
                f"BSSID {bssid} appears with multiple SSIDs "
                f"({', '.join(sorted(ssids)[:6])}) and encryption types "
                f"({', '.join(sorted(encs)[:6])}) in the provided data; "
                "multi-SSID APs explain some of this, MAC spoofing the "
                "rest.",
                evidence=f"bssid={bssid} ssids={','.join(sorted(ssids)[:6])}",
                bssid=bssid, confidence="POSSIBLE"))
    return findings


# --------------------------------------------------------------------------
# hostapd / wpa_supplicant config text
# --------------------------------------------------------------------------

def _parse_kv_config(text: str) -> List[Tuple[str, str, int]]:
    pairs: List[Tuple[str, str, int]] = []
    for idx, raw in enumerate(str(text or "").splitlines()[:MAX_LINES], 1):
        line = raw.strip()[:MAX_LINE_CHARS]
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        pairs.append((key.strip().lower(), value.strip(), idx))
    return pairs


def _unquote(value: str) -> str:
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _is_hostapd(text: str) -> bool:
    return bool(re.search(
        r"(?im)^\s*(interface|driver|hw_mode|wpa_key_mgmt|rsn_pairwise|"
        r"wpa_passphrase|auth_server_addr|ignore_broadcast_ssid|"
        r"ieee80211[acn]|wps_state|sae_password)\s*=", text))


def _is_supplicant(text: str) -> bool:
    return bool(re.search(r"(?im)^\s*network\s*=\s*\{", text)) or bool(
        re.search(r"(?im)^\s*(ctrl_interface|update_config)\s*=", text))


def analyze_wifi_config(text: str, source: str = "wifi.conf"
                        ) -> List[Finding]:
    """Analyse hostapd or wpa_supplicant config text (auto-detected)."""
    body = str(text or "")[:MAX_FILE_BYTES]
    if _is_supplicant(body):
        return _analyze_supplicant(body, source)
    if _is_hostapd(body) or re.search(r"(?im)^\s*ssid\s*=", body):
        return _analyze_hostapd(body, source)
    return []


def _config_ap_findings(ap: AccessPoint, extra: List[Finding]
                        ) -> List[Finding]:
    return analyze_access_points([ap]) + extra


def _analyze_hostapd(text: str, source: str) -> List[Finding]:
    cfg: Dict[str, str] = {}
    for key, value, _line in _parse_kv_config(text):
        cfg[key] = value
    ssid = _unquote(cfg.get("ssid", ""))
    wpa = _as_int(cfg.get("wpa")) or 0
    key_mgmt = cfg.get("wpa_key_mgmt", "").upper()
    pairwise = (cfg.get("rsn_pairwise") or cfg.get("wpa_pairwise")
                or "").upper()
    wep = any(k.startswith("wep_key") for k in cfg) or \
        cfg.get("auth_algs", "") == "2"
    passphrase = _unquote(cfg.get("wpa_passphrase")
                          or cfg.get("sae_password") or "")
    raw_psk = cfg.get("wpa_psk", "")
    extra: List[Finding] = []

    if wep and wpa == 0:
        encryption = "WEP"
    elif wpa == 0 and not key_mgmt:
        encryption = "OPEN"
    elif "SAE" in key_mgmt and "WPA-PSK" in key_mgmt:
        encryption = "WPA2/WPA3-TRANSITION"
        extra.append(_finding(
            Severity.MEDIUM, "wifi-wpa3-transition-downgrade",
            f"WPA3 transition mode allows WPA2 downgrade: {ssid or source}",
            "wpa_key_mgmt enables both SAE and WPA-PSK; an attacker can "
            "force clients onto the WPA2-PSK leg and crack the "
            "passphrase offline, negating SAE.",
            evidence=f"ssid={ssid} wpa_key_mgmt={key_mgmt}",
            file_path=source, ssid=ssid,
            remediation="SAE-only (plus PMF required) once legacy "
                        "clients are retired."))
    elif "SAE" in key_mgmt:
        encryption = "WPA3-SAE"
    elif "WPA-EAP" in key_mgmt or "IEEE8021X" in key_mgmt:
        encryption = "WPA2-EAP" if wpa >= 2 else "WPA-EAP"
    elif wpa == 1:
        encryption = "WPA-PSK"
    elif wpa >= 2:
        encryption = "WPA2-PSK"
    else:
        encryption = "OPEN"

    wps_state = _as_int(cfg.get("wps_state"))
    # hostapd: 0=disabled, 1=not configured, 2=configured/enabled.
    wps = (wps_state == 2) if wps_state is not None else None
    if cfg.get("ap_setup_locked") == "0" and wps:
        extra.append(_finding(
            Severity.MEDIUM, "wifi-wps-unlocked",
            f"WPS AP setup unlocked: {ssid or source}",
            "ap_setup_locked=0 with WPS enabled leaves PIN enrolment "
            "open to brute force.",
            evidence=f"ssid={ssid} wps_state={wps_state} ap_setup_locked=0",
            file_path=source, ssid=ssid,
            remediation="Disable WPS or set ap_setup_locked=1."))
    secret = _unquote(cfg.get("auth_server_shared_secret", ""))
    if secret and (len(secret) < 16 or secret.lower() in (
            "testing123", "secret", "radius", "changeme", "password")):
        extra.append(_finding(
            Severity.HIGH, "wifi-weak-radius-secret",
            f"Weak RADIUS shared secret: {ssid or source}",
            "The auth_server_shared_secret in the provided hostapd "
            f"config is weak/default ({_fingerprint(secret)}); it "
            "protects the AP-to-RADIUS channel for enterprise auth.",
            evidence=f"ssid={ssid} auth_server_shared_secret=[redacted]",
            file_path=source, ssid=ssid,
            remediation="Use a long random RADIUS secret per NAS."))
    if "WPA-EAP" in key_mgmt and not cfg.get("auth_server_addr") \
            and cfg.get("eap_server") != "1":
        extra.append(_finding(
            Severity.MEDIUM, "wifi-eap-no-radius",
            f"Enterprise EAP without a RADIUS server: {ssid or source}",
            "wpa_key_mgmt includes WPA-EAP but no auth_server_addr (and "
            "no integrated eap_server) is configured in the provided "
            "config; enterprise auth is likely broken or falling back.",
            evidence=f"ssid={ssid} wpa_key_mgmt={key_mgmt}",
            file_path=source, ssid=ssid, confidence="POSSIBLE"))
    if cfg.get("macaddr_acl") == "0" and cfg.get("accept_mac_file"):
        extra.append(_finding(
            Severity.INFO, "wifi-mac-acl-disabled",
            f"MAC ACL present but disabled: {ssid or source}",
            "macaddr_acl=0 ignores the configured accept list (MAC "
            "filtering is weak, but the config intent is not enforced).",
            evidence=f"ssid={ssid} macaddr_acl=0", file_path=source,
            confidence="POSSIBLE"))

    ap = AccessPoint(
        ssid=ssid, channel=_as_int(cfg.get("channel")),
        encryption=encryption, cipher=pairwise,
        auth=key_mgmt, hidden=cfg.get("ignore_broadcast_ssid") in ("1", "2"),
        wps=wps, pmf=_norm_pmf(cfg.get("ieee80211w")),
        tx_power_dbm=_as_float(cfg.get("txpower") or cfg.get("tx_power")),
        source=source,
        psk_fingerprint=_fingerprint(passphrase) if passphrase else "",
        psk_length=len(passphrase),
        weak_psk_reasons=_weak_psk_reasons(passphrase, ssid))
    if raw_psk and not passphrase:
        ap.psk_fingerprint = _fingerprint(raw_psk)
        ap.psk_length = len(raw_psk)
    return _config_ap_findings(ap, extra)


def _supplicant_blocks(text: str) -> List[Dict[str, str]]:
    blocks: List[Dict[str, str]] = []
    for match in re.finditer(r"network\s*=\s*\{(.*?)\n\}", text, re.S):
        block: Dict[str, str] = {}
        for key, value, _line in _parse_kv_config(match.group(1)):
            block[key] = value
        blocks.append(block)
        if len(blocks) >= MAX_RECORDS:
            break
    if not blocks and _parse_kv_config(text):
        blocks.append({k: v for k, v, _ in _parse_kv_config(text)})
    return blocks


_WEAK_EAP = {"MD5", "LEAP", "GTC", "OTP", "SIM"}


def _analyze_supplicant(text: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    aps: List[AccessPoint] = []
    for block in _supplicant_blocks(text):
        ssid = _unquote(block.get("ssid", ""))
        key_mgmt = block.get("key_mgmt", "").upper()
        proto = block.get("proto", "").upper()
        pairwise = (block.get("pairwise") or block.get("group") or "").upper()
        eap = block.get("eap", "").upper()
        psk_raw = block.get("psk", "")
        passphrase = _unquote(psk_raw) if psk_raw.startswith(("\"", "'")) \
            else ""
        extra: List[Finding] = []

        if key_mgmt in ("NONE", "") and not eap:
            encryption = "OPEN"
        elif any(k.startswith("wep_key") for k in block):
            encryption = "WEP"
        elif "SAE" in key_mgmt:
            encryption = "WPA3-SAE"
        elif "WPA-EAP" in key_mgmt or eap:
            encryption = "WPA2-EAP"
        elif proto == "WPA" and "RSN" not in proto:
            encryption = "WPA-PSK"
        else:
            encryption = "WPA2-PSK"

        # Enterprise EAP server validation (the classic evil-twin hole).
        ca_cert = _unquote(block.get("ca_cert", ""))
        server_names = any(block.get(k) for k in (
            "domain_suffix_match", "altsubject_match", "subject_match",
            "domain_match"))
        ca_validation: Optional[bool] = None
        if eap:
            ca_validation = bool(ca_cert) or server_names
            if eap in ("PEAP", "TTLS") and not ca_cert and not server_names:
                extra.append(_finding(
                    Severity.HIGH, "wifi-eap-no-ca-validation",
                    f"PEAP/TTLS without CA validation: {ssid or source}",
                    f"eap={eap} is configured with no ca_cert and no "
                    "server-name match; the client will accept any "
                    "RADIUS certificate, so a rogue AP can harvest the "
                    "inner MSCHAPv2/PAP credentials.",
                    evidence=f"ssid={ssid} eap={eap} ca_cert=(absent)",
                    file_path=source, ssid=ssid,
                    remediation="Set ca_cert to the RADIUS CA and "
                                "domain_suffix_match to the RADIUS name."))
            if eap in _WEAK_EAP:
                extra.append(_finding(
                    Severity.HIGH, "wifi-weak-eap-method",
                    f"Weak EAP method {eap}: {ssid or source}",
                    f"EAP-{eap} provides no mutual authentication / weak "
                    "credential protection and is harvestable by a "
                    "rogue AP.",
                    evidence=f"ssid={ssid} eap={eap}", file_path=source,
                    ssid=ssid,
                    remediation="Use EAP-TLS, or PEAP/TTLS with strict "
                                "CA + server-name validation."))
            phase2 = block.get("phase2", "").upper()
            if "AUTH=PAP" in phase2.replace(" ", "") and not ca_cert:
                extra.append(_finding(
                    Severity.HIGH, "wifi-eap-pap-no-ca",
                    f"Inner PAP without CA validation: {ssid or source}",
                    "phase2 PAP sends the cleartext password inside the "
                    "tunnel; without CA validation a rogue RADIUS "
                    "receives it directly.",
                    evidence=f"ssid={ssid} eap={eap} phase2=PAP "
                             "ca_cert=(absent)",
                    file_path=source, ssid=ssid))
            if block.get("identity") and not block.get("anonymous_identity") \
                    and eap in ("PEAP", "TTLS"):
                extra.append(_finding(
                    Severity.LOW, "wifi-eap-identity-leak",
                    f"No anonymous identity for {eap}: {ssid or source}",
                    "The real identity is sent in the clear outer "
                    "identity; set anonymous_identity to avoid leaking "
                    "usernames to passive listeners / rogue APs.",
                    evidence=f"ssid={ssid} eap={eap} "
                             "anonymous_identity=(absent)",
                    file_path=source, ssid=ssid, confidence="POSSIBLE"))
        password = _unquote(block.get("password", ""))
        if password and _weak_psk_reasons(password, ssid):
            extra.append(_finding(
                Severity.MEDIUM, "wifi-weak-eap-password",
                f"Weak enterprise password in config: {ssid or source}",
                "The EAP password in the provided supplicant config is "
                "weak (" + "; ".join(_weak_psk_reasons(password, ssid))
                + f", {_fingerprint(password)}).",
                evidence=f"ssid={ssid} password=[redacted]",
                file_path=source, ssid=ssid))
        aps.append(AccessPoint(
            ssid=ssid, bssid=_norm_mac(block.get("bssid")),
            encryption=encryption, cipher=pairwise, auth=key_mgmt,
            pmf=_norm_pmf(
                block.get("ieee80211w")), eap_method=eap,
            ca_validation=ca_validation, source=source,
            psk_fingerprint=_fingerprint(passphrase) if passphrase else "",
            psk_length=len(passphrase),
            weak_psk_reasons=_weak_psk_reasons(passphrase, ssid)))
        findings.extend(extra)
    # Per-AP detectors, but suppress the generic CA finding when the
    # specific supplicant one already fired for that SSID.
    specific_ca = {f.metadata.get("ssid") for f in findings
                   if f.metadata.get("kind") == "wifi-eap-no-ca-validation"}
    for finding in analyze_access_points(aps):
        if finding.metadata.get("kind") == "wifi-eap-no-ca-validation" \
                and finding.metadata.get("ssid") in specific_ca:
            continue
        findings.append(finding)
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Bluetooth / BLE (provided listings only)
# --------------------------------------------------------------------------

@dataclass
class BluetoothDevice:
    name: str = ""
    address: str = ""
    device_type: str = ""
    discoverable: Optional[bool] = None
    connectable: Optional[bool] = None
    pairing: str = ""
    source: str = ""
    services: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "address": self.address,
                "type": self.device_type, "discoverable": self.discoverable,
                "connectable": self.connectable, "pairing": self.pairing,
                "source": self.source,
                "services": [str(s.get("uuid") or s.get("name") or "")
                             for s in self.services[:32]]}


# Known service UUID fragments (16-bit short forms + vendor bases).
_DFU_UUIDS = ("fe59", "00001530", "00001531", "00001532", "dfu")
_UART_UUIDS = ("6e400001", "6e400002", "6e400003", "ffe0", "ffe1",
               "49535343", "0000fff0", "0000fff1", "uart")
_SENSITIVE_BT_SERVICES = {
    "1101": "Serial Port Profile (SPP)",
    "1105": "OBEX Object Push",
    "1106": "OBEX File Transfer",
    "1124": "Human Interface Device (HID)",
    "111f": "Handsfree",
    "1108": "Headset",
    "180a": "Device Information",
}
_DEFAULT_BT_NAME_RE = re.compile(
    r"(?i)^(?:hc-0[56]|hm-10|ble|bluetooth(?: device)?|unknown|device|"
    r"esp32|esp8266|nrf5\d|nrf52|uart|serial|bt05|jd-y|cc254[01]|"
    r"mi band|smart ?watch|headphones|speaker|keyboard|mouse|"
    r"airpods|galaxy buds|.*\(ble\))$")
_DEFAULT_PINS = {"0000", "1234", "123456", "000000", "1111", "8888",
                 "9999", "4321", "123123", "654321"}


def _uuid_text(service: Any) -> str:
    if isinstance(service, dict):
        return (str(service.get("uuid") or "") + " "
                + str(service.get("name") or "")).lower()
    return str(service or "").lower()


def _bt_device_findings(dev: BluetoothDevice, raw: Dict[str, Any]
                        ) -> List[Finding]:
    findings: List[Finding] = []
    label = dev.name or dev.address or "Bluetooth device"
    ev = (f"name={dev.name or '?'} address={dev.address or '?'} "
          f"type={dev.device_type or '?'}")
    pairing = (dev.pairing + " " + str(raw.get("io_capability") or "")
               + " " + str(raw.get("pairing_method") or "")).lower()
    if "just" in pairing and "works" in pairing or \
            "noinputnooutput" in pairing.replace(" ", "").replace("_", "") \
            and _truthy(raw.get("bonding")) is not False:
        # NoInputNoOutput alone implies Just Works when pairing is offered;
        # require a pairing hint to avoid flagging pure beacons.
        if "just" in pairing or raw.get("pairing") or raw.get("bonding") \
                is not None or raw.get("io_capability"):
            findings.append(_finding(
                Severity.MEDIUM, "bt-just-works-pairing",
                f"Bluetooth Just Works pairing: {label}",
                "Just Works pairing provides no MITM protection; an "
                "active attacker in range can pair/bond with the device.",
                evidence=ev + f" pairing={dev.pairing or 'just_works'}",
                file_path=dev.source, address=dev.address,
                remediation="Require Numeric Comparison / Passkey Entry "
                            "(LE Secure Connections) where the device "
                            "has any IO capability."))
    secure = _truthy(raw.get("secure_connections"))
    if "legacy" in pairing or secure is False or \
            _truthy(raw.get("ssp")) is False:
        findings.append(_finding(
            Severity.MEDIUM, "bt-legacy-pairing",
            f"Bluetooth legacy pairing / no Secure Connections: {label}",
            "Legacy pairing (or disabled Secure Connections / SSP) "
            "uses weak key agreement that is passively crackable "
            "from a captured pairing exchange.",
            evidence=ev + f" pairing={dev.pairing or 'legacy'}",
            file_path=dev.source, address=dev.address,
            remediation="Require LE Secure Connections / SSP and "
                        "disable legacy pairing."))
    if dev.discoverable and dev.connectable:
        findings.append(_finding(
            Severity.LOW, "bt-discoverable-connectable",
            f"Bluetooth discoverable and connectable: {label}",
            "The device is both discoverable and connectable in the "
            "provided listing, maximising its pairing/attack surface "
            "and trackability.",
            evidence=ev + " discoverable=true connectable=true",
            file_path=dev.source, address=dev.address,
            remediation="Advertise non-discoverable (or directed) "
                        "outside an explicit pairing window."))
    if dev.name and _DEFAULT_BT_NAME_RE.match(dev.name.strip()):
        findings.append(_finding(
            Severity.LOW, "bt-default-device-name",
            f"Default Bluetooth device name: {label}",
            "A factory-default advertised name identifies the module/"
            "chipset and often correlates with default pairing PINs "
            "and known firmware issues.",
            evidence=ev, file_path=dev.source, address=dev.address,
            remediation="Advertise a neutral, non-identifying name."))
    pin = str(raw.get("pin") or raw.get("passkey")
              or raw.get("pairing_pin") or raw.get("default_pin") or "")
    if pin:
        findings.append(_finding(
            Severity.HIGH if pin in _DEFAULT_PINS else Severity.MEDIUM,
            "bt-hardcoded-pairing-pin",
            f"Hardcoded/default Bluetooth pairing PIN: {label}",
            "A pairing PIN is present in the provided data "
            f"({_fingerprint(pin)}"
            + (", a well-known default" if pin in _DEFAULT_PINS else "")
            + "); anyone who knows it can pair.",
            evidence=ev + " pin=[redacted]", file_path=dev.source,
            address=dev.address,
            remediation="Remove fixed PINs; use LE Secure Connections "
                        "with per-device confirmation."))
    if _truthy(raw.get("encryption")) is False or \
            str(raw.get("link_encryption") or "").lower() in (
                "disabled", "none", "off"):
        findings.append(_finding(
            Severity.MEDIUM, "bt-link-encryption-disabled",
            f"Bluetooth link encryption disabled: {label}",
            "The provided listing shows link encryption disabled; "
            "traffic and GATT access are exposed to passive listeners.",
            evidence=ev + " encryption=false", file_path=dev.source,
            address=dev.address))
    for service in dev.services[:64]:
        uuid = _uuid_text(service)
        if any(u in uuid for u in _DFU_UUIDS):
            findings.append(_finding(
                Severity.HIGH, "bt-dfu-service",
                f"Bluetooth DFU/bootloader service exposed: {label}",
                "A Device Firmware Update (DFU/bootloader) service is "
                "advertised in the provided listing; unauthenticated "
                "DFU allows persistent firmware replacement.",
                evidence=ev + f" service={uuid.strip()[:80]}",
                file_path=dev.source, address=dev.address,
                remediation="Require bonding + signed images for DFU, "
                            "or disable DFU outside maintenance mode."))
        if any(u in uuid for u in _UART_UUIDS):
            findings.append(_finding(
                Severity.MEDIUM, "bt-uart-service",
                f"Bluetooth UART/serial service exposed: {label}",
                "A BLE UART/serial-bridge service is advertised; it "
                "frequently bridges straight to a device console or "
                "AT-command interface.",
                evidence=ev + f" service={uuid.strip()[:80]}",
                file_path=dev.source, address=dev.address,
                remediation="Gate the UART service behind bonding/"
                            "encryption or remove it in production."))
        for short, name in _SENSITIVE_BT_SERVICES.items():
            if re.search(rf"(?<![0-9a-f]){short}(?![0-9a-f])", uuid) \
                    and short != "180a":
                findings.append(_finding(
                    Severity.LOW, "bt-sensitive-service",
                    f"Sensitive Bluetooth service ({name}): {label}",
                    f"The {name} service is advertised in the provided "
                    "listing; confirm it is intended and requires "
                    "bonding/encryption.",
                    evidence=ev + f" service={uuid.strip()[:80]}",
                    file_path=dev.source, address=dev.address,
                    confidence="POSSIBLE"))
                break
        chars = []
        if isinstance(service, dict):
            chars = service.get("characteristics") or []
        for char in chars[:64]:
            if not isinstance(char, dict):
                continue
            props = " ".join(str(p) for p in (
                char.get("properties") or [])).lower() + " " + str(
                char.get("property") or "").lower()
            if "write" not in props:
                continue
            auth = _truthy(char.get("auth_required"))
            enc_req = _truthy(char.get("encryption_required"))
            perms = " ".join(str(p) for p in (
                char.get("permissions") or [])).lower() + " " + str(
                char.get("permission") or "").lower()
            explicit_open = auth is False or enc_req is False or \
                any(w in perms for w in ("none", "open", "unauthenticated",
                                         "no-auth", "no_auth"))
            if explicit_open:
                findings.append(_finding(
                    Severity.HIGH, "bt-gatt-write-no-auth",
                    f"GATT characteristic writable without auth: {label}",
                    "A writable GATT characteristic explicitly requires "
                    "no authentication/encryption in the provided "
                    "listing; any nearby central can write it.",
                    evidence=ev + " characteristic="
                    + str(char.get("uuid") or "?")[:64]
                    + f" properties={props.strip()[:60]} auth=none",
                    file_path=dev.source, address=dev.address,
                    remediation="Require bonding + encryption (and "
                                "authorization) for writable "
                                "characteristics."))
            elif auth is None and enc_req is None and "auth" not in perms \
                    and "encrypt" not in perms and perms.strip():
                findings.append(_finding(
                    Severity.MEDIUM, "bt-gatt-write-no-auth",
                    f"GATT characteristic writable, auth not indicated: "
                    f"{label}",
                    "A writable GATT characteristic lists write "
                    "permission with no authentication/encryption "
                    "requirement in the provided listing.",
                    evidence=ev + " characteristic="
                    + str(char.get("uuid") or "?")[:64]
                    + f" properties={props.strip()[:60]}",
                    file_path=dev.source, address=dev.address,
                    confidence="POSSIBLE"))
    return findings


def _bt_from_dict(data: Dict[str, Any], source: str) -> BluetoothDevice:
    services = data.get("services") or data.get("gatt_services") or []
    if isinstance(services, (str, dict)):
        services = [services]
    return BluetoothDevice(
        name=str(data.get("name") or data.get("device_name")
                 or data.get("advertised_name") or "")[:64],
        address=_norm_mac(data.get("address") or data.get("mac")
                          or data.get("bdaddr")),
        device_type=str(data.get("type") or data.get("device_type")
                        or "")[:24],
        discoverable=_truthy(data.get("discoverable")),
        connectable=_truthy(data.get("connectable")),
        pairing=str(data.get("pairing") or data.get("pairing_method")
                    or "")[:40],
        source=source,
        services=[s if isinstance(s, dict) else {"uuid": str(s)}
                  for s in list(services)[:64]])


def parse_bluetooth_list(data: Any, source: str = "bluetooth"
                         ) -> List[Tuple[BluetoothDevice, Dict[str, Any]]]:
    items: List[Any] = []
    if isinstance(data, dict):
        for key in ("bluetooth_devices", "bluetooth", "ble_devices",
                    "devices", "ble", "results"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
        else:
            items = [data]
    elif isinstance(data, (list, tuple)):
        items = list(data)
    out = []
    for item in items[:MAX_RECORDS]:
        if isinstance(item, dict):
            out.append((_bt_from_dict(item, source), item))
    return out


def analyze_bluetooth(data: Any, source: str = "bluetooth") -> List[Finding]:
    """Analyse provided Bluetooth/BLE listings (JSON-style or text)."""
    findings: List[Finding] = []
    if isinstance(data, str):
        findings.extend(_analyze_bluetooth_text(data, source))
        return findings[:MAX_FINDINGS]
    for dev, raw in parse_bluetooth_list(data, source):
        findings.extend(_bt_device_findings(dev, raw))
    return findings[:MAX_FINDINGS]


def _analyze_bluetooth_text(text: str, source: str) -> List[Finding]:
    """Keyword/UUID scan of a provided text listing (bluetoothctl-style)."""
    findings: List[Finding] = []
    body = str(text or "")[:MAX_FILE_BYTES]
    # Split into per-device chunks when Device/MAC headers exist.
    chunks = re.split(r"(?im)(?=^\s*(?:device\s+)?(?:[0-9A-Fa-f]{2}:){5}"
                      r"[0-9A-Fa-f]{2}\b)", body)
    chunks = [c for c in chunks if c.strip()] or [body]
    for chunk in chunks[:MAX_RECORDS]:
        mac_match = _MAC_RE.search(chunk)
        address = _norm_mac(mac_match.group(0)) if mac_match else ""
        name = ""
        name_match = re.search(
            r"(?im)^\s*(?:device\s+)?(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"
            r"\s+(\S[^\n]{0,63})$", chunk)
        if name_match:
            name = name_match.group(1).strip()
        else:
            named = re.search(r"(?im)^\s*(?:name|alias)\s*[:=]\s*(.+)$", chunk)
            name = named.group(1).strip()[:64] if named else ""
        low = chunk.lower()
        services = [{"uuid": u} for u in re.findall(
            r"\b[0-9a-f]{4,8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[0-9a-f]{4}\b",
            low)][:64]
        # Only keep UUID-ish tokens that match known services to avoid
        # treating every hex word as a service.
        services = [s for s in services
                    if any(u in s["uuid"] for u in
                           _DFU_UUIDS + _UART_UUIDS)
                    or s["uuid"] in _SENSITIVE_BT_SERVICES]
        if "uart" in low and not any("uart" in s["uuid"] for s in services):
            services.append({"uuid": "uart", "name": "UART"})
        if "dfu" in low and not any("dfu" in s["uuid"] for s in services):
            services.append({"uuid": "dfu", "name": "DFU"})
        pin_match = re.search(
            r"(?im)\b(?:default_?pin|pairing_?pin|pin|passkey)\s*[:=]\s*"
            r"(\d{4,8})\b", chunk)
        raw: Dict[str, Any] = {}
        if pin_match:
            raw["pin"] = pin_match.group(1)
        if re.search(r"(?i)write[^\n]{0,40}(without|no)\s+"
                     r"(auth|authentication|encryption)", chunk):
            services.append({"uuid": "custom", "characteristics": [
                {"uuid": "custom", "properties": ["write"],
                 "auth_required": False}]})
        dev = BluetoothDevice(
            name=name, address=address,
            device_type="BLE" if "ble" in low or "gatt" in low else "",
            discoverable=True if re.search(
                r"(?i)discoverable\s*[:=]?\s*(yes|true|on)\b", chunk)
            else None,
            connectable=True if re.search(
                r"(?i)connectable\s*[:=]?\s*(yes|true|on)\b", chunk)
            else None,
            pairing=("just_works" if "just works" in low
                     else "legacy" if "legacy" in low else ""),
            source=source, services=services)
        if "legacy" in low and "just works" in low:
            dev.pairing = "just_works legacy"
        findings.extend(_bt_device_findings(dev, raw))
    return findings


# --------------------------------------------------------------------------
# Zigbee / Z-Wave config indicators
# --------------------------------------------------------------------------

# "ZigBeeAlliance09" -- the well-known default Trust Center link key.
_ZIGBEE_DEFAULT_TC_KEY = "5a6967426565416c6c69616e63653039"
_KNOWN_DEFAULT_KEYS = {
    _ZIGBEE_DEFAULT_TC_KEY,
    "00000000000000000000000000000000",
    "01030507090b0d0f00020406080a0c0d",   # published example network key
    "ffffffffffffffffffffffffffffffff",
}


def _flatten_config(data: Any, prefix: str = ""
                    ) -> List[Tuple[str, Any]]:
    """Flatten nested config to (dotted.path, scalar) pairs.

    Iterative with a node budget: recursion raised RecursionError on
    deeply nested input and list-extension at each level was quadratic.
    """
    out: List[Tuple[str, Any]] = []
    stack: List[Tuple[Any, str, int, bool]] = [(data, prefix, 0, False)]
    budget = MAX_RECORDS * 4
    while stack and budget > 0:
        node, path, depth, from_dict = stack.pop()
        budget -= 1
        if depth > 64:
            continue
        if isinstance(node, dict):
            items = list(node.items())[:512]
            for key, value in reversed(items):
                child = f"{path}.{key}" if path else str(key)
                if isinstance(value, (dict, list)):
                    stack.append((value, child[:512], depth + 1, True))
                else:
                    stack.append((value, child[:512], depth + 1, True))
        elif isinstance(node, list):
            for idx, value in reversed(list(enumerate(node[:512]))):
                stack.append((value, f"{path}[{idx}]"[:512], depth + 1, False))
        elif path and from_dict:
            out.append((path.lower(), node))
    return out


def _config_pairs_from_text(text: str) -> List[Tuple[str, Any]]:
    pairs: List[Tuple[str, Any]] = []
    section = ""
    for raw in str(text or "").splitlines()[:MAX_LINES]:
        line = raw.strip()[:MAX_LINE_CHARS]
        if not line or line.startswith("#"):
            continue
        sec = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*$", line)
        if sec:
            section = sec.group(1).lower()
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]\s*(.+)$", line)
        if m:
            key = m.group(1).lower()
            if section and "." not in key:
                key = f"{section}.{key}"
            pairs.append((key, _unquote(m.group(2).strip().rstrip(","))))
    return pairs


def analyze_zigbee_zwave(data: Any, source: str = "iot-config"
                         ) -> List[Finding]:
    """Zigbee/Z-Wave indicators from provided config text or JSON."""
    if isinstance(data, str):
        pairs = _config_pairs_from_text(data)
        blob = data.lower()
    else:
        pairs = _flatten_config(data)
        try:
            blob = json.dumps(data, default=str).lower()[:MAX_FILE_BYTES]
        except (ValueError, RecursionError):
            blob = " ".join(f"{k}={v}" for k, v in pairs)[:MAX_FILE_BYTES].lower()
    findings: List[Finding] = []
    seen_kinds = set()

    def add(finding: Finding) -> None:
        kind = finding.metadata.get("kind")
        if kind not in seen_kinds:
            seen_kinds.add(kind)
            findings.append(finding)

    for key, value in pairs[:MAX_RECORDS]:
        leaf = key.rsplit(".", 1)[-1]
        text = str(value or "").strip()
        hexval = re.sub(r"[^0-9a-f]", "", text.lower())
        is_zigbee = "zigbee" in key or "trust_center" in leaf or \
            "tc_link" in leaf or "permit_join" in leaf or \
            "insecure_rejoin" in leaf
        is_zwave = "zwave" in key or "z-wave" in key
        if leaf in ("trust_center_link_key", "tc_link_key",
                    "trustcenterlinkkey") or (is_zigbee and "link_key" in leaf):
            if hexval == _ZIGBEE_DEFAULT_TC_KEY:
                add(_finding(
                    Severity.HIGH, "zigbee-default-trust-center-link-key",
                    "Default Zigbee Trust Center link key",
                    "The config uses the well-known default Trust Center "
                    "link key (\"ZigBeeAlliance09\", redacted here); any "
                    "device in range can decrypt/join with it.",
                    evidence=f"{key}=[redacted]", file_path=source,
                    remediation="Use a unique TC link key / install codes "
                                "per device."))
            elif hexval in _KNOWN_DEFAULT_KEYS and hexval:
                add(_finding(
                    Severity.HIGH, "zigbee-default-key",
                    "Default/zero Zigbee key in config",
                    f"{key} is a known default/zero key "
                    f"({_fingerprint(text)}).",
                    evidence=f"{key}=[redacted]", file_path=source))
        if leaf in ("network_key", "networkkey") and hexval in \
                _KNOWN_DEFAULT_KEYS and hexval:
            if is_zwave or "zwave" in blob:
                add(_finding(
                    Severity.HIGH, "zwave-default-network-key",
                    "Default/zero Z-Wave network key",
                    "The Z-Wave network key in the provided config is a "
                    f"known default/zero value ({_fingerprint(text)}).",
                    evidence=f"{key}=[redacted]", file_path=source,
                    remediation="Generate a unique random network key "
                                "and re-include devices."))
            else:
                add(_finding(
                    Severity.HIGH, "zigbee-default-key",
                    "Default/zero Zigbee network key",
                    "The Zigbee network key in the provided config is a "
                    f"known default/zero value ({_fingerprint(text)}).",
                    evidence=f"{key}=[redacted]", file_path=source))
        if leaf in ("insecure_rejoin", "allow_insecure_rejoin",
                    "tc_insecure_rejoin") and _truthy(value):
            add(_finding(
                Severity.MEDIUM, "zigbee-insecure-rejoin",
                "Zigbee insecure rejoin enabled",
                "Insecure rejoin lets a device rejoin without the "
                "Trust Center link-key exchange, easing impersonation "
                "of a known device.",
                evidence=f"{key}=true", file_path=source,
                remediation="Disable insecure rejoin; require secured "
                            "rejoin with install codes."))
        if leaf in ("permit_join", "permit_joining", "permitjoin") \
                and _truthy(value):
            add(_finding(
                Severity.MEDIUM, "zigbee-permit-join-enabled",
                "Zigbee permit-join left enabled",
                "Permit-join is enabled in the provided config; if it "
                "is not time-boxed, any device in range can join the "
                "network.",
                evidence=f"{key}=true", file_path=source,
                confidence="POSSIBLE",
                remediation="Enable permit-join only briefly during "
                            "commissioning."))
        if is_zwave and leaf in ("security", "security_level",
                                 "s2", "secure_inclusion"):
            if text.strip().upper() in ("S0", "LEGACY", "NONE", "0") or \
                    _truthy(value) is False:
                add(_finding(
                    Severity.MEDIUM, "zwave-legacy-s0",
                    "Z-Wave S0/legacy security only",
                    "The config indicates S0-only (or no) Z-Wave "
                    "security; S0 key exchange is decryptable by a "
                    "passive listener present at inclusion.",
                    evidence=f"{key}={text[:24]}", file_path=source,
                    remediation="Require S2 (authenticated) inclusion."))
    # Text-level fallbacks when keys are nested/oddly named.
    if _ZIGBEE_DEFAULT_TC_KEY in re.sub(r"[^0-9a-f]", "", blob):
        add(_finding(
            Severity.HIGH, "zigbee-default-trust-center-link-key",
            "Default Zigbee Trust Center link key",
            "The well-known default Trust Center link key appears in "
            "the provided config (redacted here).",
            evidence="trust_center_link_key=[redacted]", file_path=source))
    if re.search(r"(?i)insecure[_ ]?rejoin\s*[:=]\s*(true|1|yes|on)", blob):
        add(_finding(
            Severity.MEDIUM, "zigbee-insecure-rejoin",
            "Zigbee insecure rejoin enabled",
            "Insecure rejoin is enabled in the provided config.",
            evidence="insecure_rejoin=true", file_path=source))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class WirelessResult:
    findings: List[Finding] = field(default_factory=list)
    access_points: List[AccessPoint] = field(default_factory=list)
    bluetooth_devices: List[BluetoothDevice] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "access_points": [ap.to_dict() for ap in self.access_points],
            "bluetooth_devices": [d.to_dict()
                                  for d in self.bluetooth_devices],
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
            scanner_name="wireless",
            description="Wireless/RF analysis of provided Wi-Fi surveys, "
                        "hostapd/wpa_supplicant configs, Bluetooth/BLE "
                        "listings and Zigbee/Z-Wave configs (observed "
                        "tier, offline)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "access_points": [ap.to_dict()
                                        for ap in self.access_points],
                      "bluetooth_devices": [d.to_dict() for d in
                                            self.bluetooth_devices],
                      "sources": list(self.sources),
                      "errors": list(self.errors)})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
              Severity.LOW: 3, Severity.INFO: 4}


def _finalize(findings: List[Finding], aps: List[AccessPoint],
              devices: List[BluetoothDevice], sources: List[str],
              errors: List[str]) -> WirelessResult:
    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        kind = str(finding.metadata.get("kind") or "")
        if kind in ("wifi-evil-twin-open-encrypted",
                    "wifi-encryption-downgrade",
                    "wifi-oui-mismatch-cluster",
                    "wifi-bssid-inconsistency"):
            key = (kind, finding.title, "")
        else:
            key = (kind, finding.title, finding.file_path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("kind"))))
    unique = unique[:MAX_FINDINGS]
    summary = {
        "access_points": len(aps),
        "bluetooth_devices": len(devices),
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "encryption": dict(Counter(ap.encryption or "unknown"
                                   for ap in aps)),
        "ssids": len({ap.ssid for ap in aps if ap.ssid}),
        "sources": list(sources),
        "tier": TIER,
    }
    return WirelessResult(findings=unique, access_points=aps[:MAX_RECORDS],
                          bluetooth_devices=devices[:MAX_RECORDS],
                          summary=summary, errors=errors, sources=sources)


def _sniff_text(text: str, source: str, aps: List[AccessPoint],
                devices: List[BluetoothDevice],
                findings: List[Finding]) -> None:
    """Route one provided text blob to the right sub-analyser."""
    body = str(text or "")[:MAX_FILE_BYTES]
    low = body.lower()
    if "bssid" in low and "essid" in low or re.search(
            r"(?m)^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\s*,.*"
            r"\b(OPN|WEP|WPA2?|WPA3)\b", body):
        parsed = parse_airodump_csv(body, source)
        aps.extend(parsed)
        findings.extend(analyze_access_points(parsed))
        return
    if _is_supplicant(body) or _is_hostapd(body) or re.search(
            r"(?im)^\s*ssid\s*=", body):
        findings.extend(analyze_wifi_config(body, source))
        # Surface the configured SSID in the inventory when parseable.
        ssid_match = re.search(r"(?im)^\s*ssid\s*=\s*\"?([^\"\n]+)\"?", body)
        if ssid_match:
            aps.append(AccessPoint(ssid=ssid_match.group(1).strip()[:64],
                                   source=source))
        return
    if any(word in low for word in ("zigbee", "zwave", "z-wave",
                                    "trust_center", "permit_join",
                                    "insecure_rejoin")):
        findings.extend(analyze_zigbee_zwave(body, source))
        return
    if any(word in low for word in ("bluetooth", "ble", "gatt",
                                    "discoverable", "just works",
                                    "hc-05", "hc-06")) or _MAC_RE.search(body):
        findings.extend(_analyze_bluetooth_text(body, source))
        return
    # Unknown text: still run the cheap indicator scans.
    findings.extend(analyze_zigbee_zwave(body, source))


def _looks_like_ap(item: Dict[str, Any]) -> bool:
    return any(k in item for k in ("ssid", "essid", "bssid", "encryption",
                                   "privacy", "wps", "pmf"))


def _looks_like_bt(item: Dict[str, Any]) -> bool:
    return any(k in item for k in ("services", "gatt_services", "pairing",
                                   "discoverable", "connectable", "bdaddr"))


def analyze_wireless(data: Any) -> WirelessResult:
    """Analyse a provided wireless bundle.

    Accepted shapes: raw text (airodump CSV / hostapd / wpa_supplicant /
    Bluetooth listing / Zigbee-Z-Wave config); a list of AP or Bluetooth
    dicts; or a dict with ``access_points``/``aps``, ``bluetooth_devices``/
    ``devices``, ``configs`` ({name: text}), ``hostapd``/``wpa_supplicant``
    text, ``zigbee``/``zwave`` sections and ``text``.
    """
    aps: List[AccessPoint] = []
    devices: List[BluetoothDevice] = []
    findings: List[Finding] = []
    sources: List[str] = []
    errors: List[str] = []

    def add_aps(payload: Any, source: str) -> None:
        parsed = parse_ap_list(payload, source)
        aps.extend(parsed)
        findings.extend(analyze_access_points(parsed))

    def add_bt(payload: Any, source: str) -> None:
        for dev, raw in parse_bluetooth_list(payload, source):
            devices.append(dev)
            findings.extend(_bt_device_findings(dev, raw))

    if isinstance(data, str):
        sources.append("text")
        _sniff_text(data, "text", aps, devices, findings)
    elif isinstance(data, (list, tuple)):
        dicts = [d for d in data if isinstance(d, dict)]
        if dicts and all(_looks_like_bt(d) and not _looks_like_ap(d)
                         for d in dicts):
            sources.append("bluetooth")
            add_bt(list(data), "bluetooth")
        else:
            sources.append("access_points")
            add_aps(list(data), "access_points")
    elif isinstance(data, dict):
        handled = False
        for key in ("access_points", "aps", "wifi", "networks"):
            if data.get(key) is not None:
                sources.append(key)
                add_aps(data[key], key)
                handled = True
        for key in ("bluetooth_devices", "bluetooth", "ble_devices",
                    "devices", "ble"):
            if data.get(key) is not None:
                sources.append(key)
                add_bt(data[key], key)
                handled = True
        configs = data.get("configs") or {}
        if isinstance(configs, dict):
            for name, text in list(configs.items())[:MAX_FILES]:
                sources.append(str(name))
                _sniff_text(str(text), str(name), aps, devices, findings)
                handled = True
        for key in ("hostapd", "wpa_supplicant", "supplicant"):
            if data.get(key):
                sources.append(key)
                findings.extend(analyze_wifi_config(str(data[key]), key))
                handled = True
        if data.get("zigbee") is not None or data.get("zwave") is not None \
                or data.get("z_wave") is not None:
            sources.append("zigbee_zwave")
            findings.extend(analyze_zigbee_zwave(data, "zigbee_zwave"))
            handled = True
        if data.get("text"):
            sources.append("text")
            _sniff_text(str(data["text"]), "text", aps, devices, findings)
            handled = True
        if not handled:
            if _looks_like_ap(data):
                sources.append("access_point")
                add_aps([data], "access_point")
            elif _looks_like_bt(data):
                sources.append("bluetooth")
                add_bt([data], "bluetooth")
            else:
                # Generic nested config: try Zigbee/Z-Wave indicators.
                sources.append("config")
                findings.extend(analyze_zigbee_zwave(data, "config"))
    else:
        errors.append(f"unsupported wireless input: {type(data).__name__}")
    return _finalize(findings, aps, devices, sources, errors)


def analyze_wireless_paths(paths: Sequence[str]) -> WirelessResult:
    """Analyse provided files/directories (bounded, errors recorded)."""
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

    aps: List[AccessPoint] = []
    devices: List[BluetoothDevice] = []
    findings: List[Finding] = []
    sources: List[str] = []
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
        if name.lower().endswith(".json"):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                _sniff_text(text, name, aps, devices, findings)
                continue
            sub = analyze_wireless(doc)
            aps.extend(sub.access_points)
            devices.extend(sub.bluetooth_devices)
            for finding in sub.findings:
                if not finding.file_path:
                    finding.file_path = name
                findings.append(finding)
            errors.extend(sub.errors)
        else:
            _sniff_text(text, name, aps, devices, findings)
    # Cross-file rogue correlation over the whole AP inventory.
    if len(aps) >= 2:
        findings.extend(_rogue_ap_findings(aps))
    result = _finalize(findings, aps, devices, sources, errors)
    result.summary["files"] = len(files[:MAX_FILES])
    return result


class WirelessScanner:
    """Scanner wrapper (same shape as the forensics lane)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "wireless"

    @property
    def description(self) -> str:
        return ("Wireless/RF analysis of provided Wi-Fi surveys/configs, "
                "Bluetooth/BLE listings and Zigbee/Z-Wave configs "
                "(observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "wireless_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="wireless",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_wireless_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
