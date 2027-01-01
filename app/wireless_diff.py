"""Wireless corpus discovery + snapshot differential (Wave 26 D4).

Single-system analysis (``app.wireless``) scores one AP survey,
config, Bluetooth listing or mesh config in isolation.  Dedicated
wireless-intrusion / WLAN posture platforms also answer two
cross-system questions, offline, from data the operator already
holds (wireless system/AP snapshot exports -- system, SSID/BSSID,
environment, owner, encryption/cipher/auth/PMF/WPS posture, EAP
validation, client isolation, management exposure, rogue-detection,
firmware support, credential fingerprints and the survey/config
export itself -- plus client/association-event aggregates):

* **Discovery** -- given a corpus of system snapshots plus
  client-event aggregates, discover the system/SSID/credential
  graph inside it.  Each system's export is run through the real
  base analyzer (``app.wireless.analyze_wireless``), then
  correlated across the corpus: open/WEP/legacy-WPA-TKIP networks,
  WPS, disabled PMF, WPA3-transition downgrade, weak PSK, EAP
  without CA/server-name validation or with weak methods,
  default SSIDs, 802.11r PMKID exposure, OWE transition open leg,
  client isolation off, exposed controller management, rogue-AP
  detection off and end-of-life firmware in prod/critical
  systems, credential fingerprints shared across systems (and
  between prod and non-prod), policy drift outliers, evil-twin
  SSID candidates, ownerless/terminated-owner/decommissioned-
  but-enabled systems, duplicate identities, stale reviews, and
  client events for unknown systems or associating weakly.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: open/WEP/legacy/default-SSID/transition/OWE
  posture introduced, WPS enabled, PMF/client-isolation/CA
  validation lost, weak PSK/EAP introduced, management newly
  exposed, rogue detection disabled, firmware support ended,
  credentials newly shared, owners lost, decommissioned systems
  newly enabled, review staleness crossing threshold, evil twins
  appearing and new shadow client events.  Identical snapshots
  and improvements produce no findings (twin controls).

Passive only: nothing is captured, transmitted, probed or changed;
credential values are never read (only operator-supplied
fingerprints match).  Findings are static observations at POSSIBLE
confidence (``tier="observed"``), never VERIFIED -- client-event
aggregates are provided data, not a live capture by this lane.
Absence findings require explicit fields: a partial export that
omits encryption, PMF, EAP or owner settings invents nothing.
Discovery is corpus-seeded offline by design: it finds
relationships inside supplied snapshots/events, it does not scan
the RF environment, and a system absent from the supplied corpus
is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

WIRELESS_INTEL_VERSION = "2027-01-01.1"
MAX_SYSTEMS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365

CHECK_IDS: Tuple[str, ...] = (
    "wireless.discovery.open_network_prod_system",
    "wireless.discovery.wep_prod_system",
    "wireless.discovery.legacy_wpa_tkip_prod_system",
    "wireless.discovery.wps_enabled_prod_system",
    "wireless.discovery.pmf_disabled_prod_system",
    "wireless.discovery.wpa3_transition_downgrade_prod_system",
    "wireless.discovery.weak_psk_prod_system",
    "wireless.discovery.eap_no_ca_validation_prod_system",
    "wireless.discovery.weak_eap_method_prod_system",
    "wireless.discovery.eap_no_server_name_prod_system",
    "wireless.discovery.default_ssid_prod_system",
    "wireless.discovery.ft_pmkid_exposure_prod_system",
    "wireless.discovery.owe_transition_open_leg_prod_system",
    "wireless.discovery.client_isolation_disabled_prod_system",
    "wireless.discovery.management_exposed_prod_system",
    "wireless.discovery.rogue_detection_disabled_prod_system",
    "wireless.discovery.eol_firmware_critical_system",
    "wireless.discovery.credential_fingerprint_shared_across_systems",
    "wireless.discovery.credential_fingerprint_shared_prod_nonprod",
    "wireless.discovery.policy_drift_outlier",
    "wireless.discovery.evil_twin_ssid_candidate",
    "wireless.discovery.ownerless_prod_system",
    "wireless.discovery.terminated_owner_active_system",
    "wireless.discovery.decommissioned_system_still_enabled",
    "wireless.discovery.duplicate_system_identity",
    "wireless.discovery.stale_review_critical_system",
    "wireless.discovery.client_event_unknown_system",
    "wireless.discovery.client_event_weak_association",
    "wireless.diff.open_network_introduced_prod",
    "wireless.diff.wep_introduced",
    "wireless.diff.legacy_wpa_tkip_introduced",
    "wireless.diff.wps_enabled",
    "wireless.diff.pmf_lost",
    "wireless.diff.transition_downgrade_introduced",
    "wireless.diff.weak_psk_introduced",
    "wireless.diff.eap_ca_validation_lost",
    "wireless.diff.weak_eap_introduced",
    "wireless.diff.default_ssid_introduced",
    "wireless.diff.client_isolation_lost",
    "wireless.diff.management_exposed_introduced",
    "wireless.diff.rogue_detection_disabled",
    "wireless.diff.firmware_support_ended",
    "wireless.diff.credential_fingerprint_newly_shared",
    "wireless.diff.system_became_ownerless_or_terminated",
    "wireless.diff.decommissioned_system_newly_enabled",
    "wireless.diff.review_staleness_crossed_threshold",
    "wireless.diff.evil_twin_appeared",
    "wireless.diff.new_shadow_client_event",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful association statuses, weak
# EAP methods, default/vendor SSID shapes, end-of-life firmware
# states, and first-party system prefixes whose client events are
# expected even when a system registry export omits them (survey
# sensors / monitoring radios).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo", "guest"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "pci", "cde"}
_DECOMMISSIONED = {"decommissioned", "archived", "deprecated",
                   "retired", "sunset", "eol", "closed", "deleted"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "established", "associated",
            "connected", "authenticated", "permitted"}
WEAK_EAP_METHODS = {"MD5", "LEAP", "GTC", "OTP", "SIM", "EAP-MD5",
                    "EAP-LEAP"}
_FIRMWARE_EOL = {"eol", "endoflife", "unsupported", "endofsale",
                 "endofsupport", "discontinued"}
DEFAULT_SSID_RE = re.compile(
    r"(?i)^(?:netgear(?:-\d+)?|linksys(?:[-_].*)?|dlink(?:[-_].*)?|"
    r"tp-?link(?:[-_].*)?|asus(?:[-_].*)?|default|wireless|home|"
    r"belkin(?:[-_].*)?|cisco(?:[-_].*)?|ubiquiti|unifi|"
    r"arris(?:[-_].*)?|technicolor|huawei(?:[-_].*)?|zte(?:[-_].*)?|"
    r"vodafone(?:[-_].*)?|sky[0-9a-f]{5}|virginmedia\d*|"
    r"att[0-9a-z]{6,}|xfinitywifi|setup|mywifi|wifi|internet)$")
KNOWN_SYSTEM_PREFIXES = (
    "system-", "system_", "monitoring-", "survey-", "sensor-",
    "wids-", "rogue-sensor-", "scanner-", "canary-", "probe-",
)


def _known_system(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="wireless", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "wireless_kind": check_id,
                  "lane": "wireless",
                  "mode_lane": "wireless",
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
        check_id = f"wireless.{check}"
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
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on", "required",
                 "allowed", "present", "complete"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "incomplete"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(str(value).strip())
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


def _flag(src: Dict[str, Any], *keys: str) -> Optional[bool]:
    for key in keys:
        if key in src and src[key] is not None:
            parsed = _bool(src[key])
            if parsed is not None:
                return parsed
    return None


def _any_flag(src: Dict[str, Any], value: bool, *keys: str) -> bool:
    return any(_bool(src[k]) is value for k in keys
               if k in src and src[k] is not None)


def _export_of(raw: Dict[str, Any]) -> Optional[Any]:
    for key in ("export", "survey_export", "wireless_export",
                "artifact", "bundle"):
        value = raw.get(key)
        if isinstance(value, (dict, list)) and value:
            return value
    return None


_BUNDLE_KEYS = ("wireless_corpus", "system_snapshots", "ap_snapshots",
                "client_events", "baseline_snapshot",
                "current_snapshot")


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested survey/config
    export (AP list, hostapd/supplicant text, BT/mesh sections)."""
    export = _export_of(raw)
    if not export:
        return set()
    if isinstance(export, dict):
        # Never recurse into corpus/differential bundles.
        export = {k: v for k, v in export.items()
                  if k not in _BUNDLE_KEYS}
        if not export:
            return set()
    from .wireless import analyze_wireless
    kinds: Set[str] = set()
    try:
        for finding in analyze_wireless(export).findings:
            kinds.add(str(finding.metadata.get("kind", "")))
            kinds.add(str(finding.metadata.get("check_id", "")))
    except Exception:
        return kinds
    return kinds


def _fingerprints(raw: Dict[str, Any]) -> Set[str]:
    fps: Set[str] = set()
    for key in ("credential_fingerprints", "psk_fingerprints",
                "key_fingerprints", "fingerprints",
                "radius_secret_fingerprints"):
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    for rec in _dicts(raw.get("credentials")) + \
            _dicts(raw.get("keys")):
        for key in ("fingerprint", "credential_fingerprint",
                    "psk_fingerprint"):
            value = rec.get(key)
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _str_list(value: Any) -> List[str]:
    if isinstance(value, str):
        return [v.strip() for v in re.split(r"[,;\s]+", value)
                if v.strip()]
    return [str(v) for v in _as_list(value)
            if isinstance(v, (str, int, float)) and str(v).strip()]


def _enc_strength(enc: str, cipher: str = "") -> Optional[int]:
    """0 open, 1 WEP, 2 WPA/TKIP, 3 WPA2, 4 transition, 5 WPA3.
    None when encryption is unstated (invent nothing)."""
    e = str(enc or "").upper()
    c = str(cipher or "").upper()
    if not e:
        return None
    if e in ("OPEN", "OPN", "NONE", "NO-ENCRYPTION", "UNENCRYPTED"):
        return 0
    if "WEP" in e:
        return 1
    if "WPA3" in e and ("WPA2" in e or "TRANSITION" in e):
        return 4
    if "WPA3" in e or "SAE" in e or "OWE" in e:
        return 5
    if "WPA2" in e or "RSN" in e:
        return 2 if "TKIP" in c and "CCMP" not in c \
            and "GCMP" not in c else 3
    if "WPA" in e or "TKIP" in c:
        return 2
    return 3


def _normalise_system(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "wifi", "wlan", "policy",
                  "access_point", "ap")
    name = str(_first(src, "system", "name", "ssid", "essid",
                      "hostname", "id") or "unnamed-system")
    ssid = str(_first(src, "ssid", "essid") or "")
    bssid = str(_first(src, "bssid", "mac", "radio_mac") or "") \
        .strip().upper()
    base = _base_kinds(raw)
    system_id = str(_first(src, "system_id", "asset_id", "ap_id",
                           "controller_id") or "")
    env = _norm_token(_first(src, "environment", "env", "tier",
                             "segment"))
    criticality = _norm_token(_first(src, "criticality",
                                     "importance"))
    status = _norm_token(_first(src, "status", "lifecycle",
                                "lifecycle_status"))
    enabled = _flag(src, "enabled", "active", "in_service", "online",
                    "radio_enabled")
    owner_present = _present(src, "owner", "owning_team",
                             "admin_owner")
    owner = str(_first(src, "owner", "owning_team", "admin_owner")
                or "")
    owner_status = _norm_token(_first(src, "owner_status",
                                      "owner_state"))

    def flag_or_base(keys: Tuple[str, ...], base_kinds: Set[str],
                     invert: bool = False) -> Optional[bool]:
        if base & base_kinds:
            return True
        seen = False
        for key in keys:
            if key in src and src[key] is not None:
                parsed = _bool(src[key])
                if parsed is None:
                    continue
                seen = True
                if parsed is (not invert):
                    return True
        return False if seen else None

    encryption = str(_first(src, "encryption", "security",
                            "security_mode", "privacy") or "")
    cipher = str(_first(src, "cipher", "group_cipher",
                        "pairwise_cipher") or "")
    strength = _enc_strength(encryption, cipher)
    enc_up = encryption.upper()
    open_net = flag_or_base(("open_network", "open_ssid"),
                            {"wifi-open-network"})
    if strength is not None:
        open_net = strength == 0 or open_net is True
    wep = flag_or_base(("wep_enabled",), {"wifi-wep"})
    if strength is not None:
        wep = strength == 1 or wep is True
    legacy = flag_or_base(
        ("legacy_wpa_enabled", "tkip_enabled"),
        {"wifi-legacy-wpa", "wifi-tkip"})
    if strength is not None:
        legacy = strength == 2 or legacy is True
    elif "TKIP" in cipher.upper():
        legacy = True
    wps = flag_or_base(("wps", "wps_enabled"),
                       {"wifi-wps-enabled", "wifi-wps-unlocked"})
    pmf_raw = _norm_token(_first(src, "pmf", "ieee80211w",
                                 "protected_management_frames"))
    pmf_disabled = flag_or_base(
        ("pmf_disabled",),
        {"wifi-pmf-disabled", "wifi-sae-without-pmf",
         "wifi-roaming-without-pmf",
         "wifi-bss-transition-without-pmf"})
    if pmf_raw in ("disabled", "off", "none", "0"):
        pmf_disabled = True
    elif pmf_raw in ("required", "optional", "capable", "1", "2"):
        pmf_disabled = pmf_disabled is True
    if _any_flag(src, False, "pmf_required", "pmf_enabled"):
        # Explicitly not required is only a loss when PMF is stated
        # disabled elsewhere; optional PMF alone is not flagged.
        if pmf_raw in ("disabled", "off", "none", "0"):
            pmf_disabled = True
    transition = flag_or_base(
        ("wpa3_transition_mode", "transition_mode"),
        {"wifi-wpa3-transition-downgrade"})
    if "TRANSITION" in enc_up or (strength == 4):
        transition = True
    elif encryption and transition is None:
        transition = False
    weak_psk = flag_or_base(("weak_psk", "weak_passphrase"),
                            {"wifi-weak-psk"})
    psk_len = _num(_first(src, "psk_length", "passphrase_length"))
    if psk_len is not None:
        weak_psk = psk_len < 12 or weak_psk is True
    eap_methods = [m.upper() for m in _str_list(
        _first(src, "eap_methods", "eap_method", "eap"))]
    weak_eap = flag_or_base(
        ("weak_eap", "weak_eap_method"),
        {"wifi-weak-eap-method", "wifi-weak-eap-fallback"})
    if eap_methods:
        weak_eap = any(m in WEAK_EAP_METHODS for m in eap_methods) \
            or weak_eap is True
    ca_missing = flag_or_base(
        ("eap_no_ca_validation",),
        {"wifi-eap-no-ca-validation", "wifi-eap-pap-no-ca"})
    if _any_flag(src, False, "ca_validation", "ca_validation_enabled",
                 "validate_server_certificate"):
        ca_missing = True
    elif _any_flag(src, True, "ca_validation",
                   "ca_validation_enabled",
                   "validate_server_certificate") \
            and ca_missing is None:
        ca_missing = False
    server_name_missing = flag_or_base(
        ("eap_no_server_name",), {"wifi-eap-no-server-name"})
    if _any_flag(src, False, "server_name_validation",
                 "server_name_validation_enabled"):
        server_name_missing = True
    elif _any_flag(src, True, "server_name_validation",
                   "server_name_validation_enabled") \
            and server_name_missing is None:
        server_name_missing = False
    default_ssid = flag_or_base(("default_ssid",),
                                {"wifi-default-ssid"})
    if ssid:
        default_ssid = bool(DEFAULT_SSID_RE.match(ssid.strip())) \
            or default_ssid is True
    ft_pmkid = flag_or_base(
        ("ft_pmkid_exposed", "pmkid_exposed"),
        {"wifi-ft-psk-pmkid-exposure"})
    if _flag(src, "ft_enabled", "80211r_enabled") is True and \
            _flag(src, "ft_psk", "ft_psk_enabled") is True:
        ft_pmkid = True
    owe_open = flag_or_base(
        ("owe_transition_open_leg", "owe_transition"),
        {"wifi-owe-transition-open-leg"})
    isolation_off = flag_or_base(("client_isolation_disabled",),
                                 set())
    if _any_flag(src, False, "client_isolation",
                 "client_isolation_enabled", "ap_isolation"):
        isolation_off = True
    elif _any_flag(src, True, "client_isolation",
                   "client_isolation_enabled", "ap_isolation") \
            and isolation_off is None:
        isolation_off = False
    mgmt_exposed = flag_or_base(
        ("management_exposed", "controller_management_exposed",
         "management_internet_exposed", "mgmt_exposed"), set())
    rogue_off = flag_or_base(("rogue_detection_disabled",), set())
    if _any_flag(src, False, "rogue_detection",
                 "rogue_detection_enabled", "wids_enabled",
                 "wireless_ids_enabled"):
        rogue_off = True
    elif _any_flag(src, True, "rogue_detection",
                   "rogue_detection_enabled", "wids_enabled",
                   "wireless_ids_enabled") and rogue_off is None:
        rogue_off = False
    fw_status = _norm_token(_first(src, "firmware_status",
                                   "firmware_support",
                                   "support_status"))
    fw_eol = flag_or_base(("firmware_eol", "eol_firmware"), set())
    if fw_status in _FIRMWARE_EOL:
        fw_eol = True
    elif fw_status in ("supported", "active", "current") \
            and fw_eol is None:
        fw_eol = False
    fw_days = _num(_first(src, "firmware_support_days_remaining",
                          "support_days_remaining"))
    if fw_days is not None:
        fw_eol = fw_days < 0 or fw_eol is True

    def _max_num(*keys: str) -> Optional[float]:
        vals = [v for v in (_num(src.get(k)) for k in keys)
                if v is not None]
        return max(vals) if vals else None

    review_days = _max_num("last_review_days_ago",
                           "review_days_ago",
                           "days_since_review",
                           "last_access_review_days_ago",
                           "last_wireless_review_days_ago")
    decommissioned = status in _DECOMMISSIONED
    return {
        "name": name, "key": name.strip().lower(),
        "ssid": ssid, "bssid": bssid, "system_id": system_id,
        "env": env, "is_prod": env in _PROD,
        "is_nonprod": env in _NONPROD,
        "is_critical": criticality in _CRITICALITY or env in _PROD,
        "status": status, "decommissioned": decommissioned,
        "enabled": enabled,
        "active": not decommissioned and enabled is not False,
        "owner": owner, "owner_present": owner_present,
        "owner_status": owner_status,
        "encryption": encryption, "strength": strength,
        "open_net": open_net, "wep": wep, "legacy": legacy,
        "wps": wps, "pmf_disabled": pmf_disabled,
        "transition": transition, "weak_psk": weak_psk,
        "ca_missing": ca_missing, "weak_eap": weak_eap,
        "server_name_missing": server_name_missing,
        "default_ssid": default_ssid, "ft_pmkid": ft_pmkid,
        "owe_open": owe_open, "isolation_off": isolation_off,
        "mgmt_exposed": mgmt_exposed, "rogue_off": rogue_off,
        "fw_eol": fw_eol,
        "policy_group": str(_first(src, "policy_group",
                                   "wlan_policy_group") or ""),
        "review_days": review_days,
        "fingerprints": _fingerprints(src),
        "base_kinds": base,
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    system = str(_first(entry, "system", "system_name", "ssid",
                        "essid", "bssid", "ap", "ap_name") or "")
    ssid = str(_first(entry, "ssid", "essid") or "")
    bssid = str(_first(entry, "bssid") or "").strip().upper()
    encryption = str(_first(entry, "negotiated_encryption",
                            "encryption", "security") or "")
    cipher = str(_first(entry, "cipher") or "")
    strength = _enc_strength(encryption, cipher)
    return {
        "system": system, "key": system.strip().lower(),
        "ssid": ssid, "bssid": bssid,
        "encryption": encryption, "strength": strength,
        "status": _norm_token(_first(entry, "status", "result",
                                     "outcome", "disposition")),
        "weak": strength is not None and strength <= 2,
    }


_SYSTEM_KEYS = ("systems", "wireless_corpus", "system_snapshots",
                "ap_snapshots", "access_points", "aps", "networks")
_EVENT_KEYS = ("client_events", "association_events",
               "wireless_events", "event_aggregates",
               "client_aggregates", "events")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    systems_raw: List[Dict[str, Any]] = []
    events_raw: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        for key in _SYSTEM_KEYS:
            if isinstance(data.get(key), list):
                systems_raw = _dicts(data[key])
                break
        if not systems_raw and _present(data, "system", "ssid",
                                        "bssid"):
            systems_raw = [data]
        for key in _EVENT_KEYS:
            if isinstance(data.get(key), list):
                events_raw = _dicts(data[key])
                break
    elif isinstance(data, (list, tuple)):
        systems_raw = _dicts(list(data))
    return {
        "systems": [_normalise_system(s)
                    for s in systems_raw[:MAX_SYSTEMS]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]],
        "events_present": bool(events_raw),
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    systems = snap["systems"]
    return {
        "systems": len(systems),
        "prod_systems": sum(1 for s in systems if s["is_prod"]),
        "critical_systems": sum(1 for s in systems
                                if s["is_critical"]),
        "ssids": len({s["ssid"] for s in systems if s["ssid"]}),
        "events": len(snap["events"]),
        "intel_version": WIRELESS_INTEL_VERSION,
        "corpus_seeded_offline": True,
        "passive_only": True,
    }


def _kind(system: Dict[str, Any]) -> str:
    if system["is_prod"]:
        return "prod"
    if system["is_nonprod"]:
        return "nonprod"
    return "standard"


def _fingerprint_holders(snap: Dict[str, Any]
                         ) -> Dict[str, List[Tuple[str, str]]]:
    holders: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for system in snap["systems"]:
        for fp in system["fingerprints"]:
            holders[fp].append((system["name"], _kind(system)))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _fingerprint_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _known_keys(snap: Dict[str, Any]) -> Set[str]:
    known: Set[str] = set()
    for system in snap["systems"]:
        known.add(system["key"])
        if system["ssid"]:
            known.add(system["ssid"].strip().lower())
        if system["bssid"]:
            known.add(system["bssid"].lower())
        if system["system_id"]:
            known.add(system["system_id"].lower())
    return known


def _event_known(event: Dict[str, Any], known: Set[str]) -> bool:
    return (event["key"] in known
            or event["ssid"].strip().lower() in known
            or event["bssid"].lower() in known)


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = _known_keys(snap)
    return [e for e in snap["events"]
            if e["key"] and not _event_known(e, known)
            and not _known_system(e["system"])
            and e["status"] in _SUCCESS]


def _evil_twins(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Active systems broadcasting a prod SSID materially weaker
    than the prod system of that SSID (different record)."""
    by_ssid: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for system in snap["systems"]:
        if system["active"] and system["ssid"] \
                and system["strength"] is not None:
            by_ssid[system["ssid"].strip().lower()].append(system)
    twins = []
    for members in by_ssid.values():
        prod = [s for s in members if s["is_prod"]
                and s["strength"] >= 3]
        if not prod:
            continue
        best = max(s["strength"] for s in prod)
        for system in members:
            if system["is_prod"]:
                continue
            if system["strength"] < best:
                twins.append(system)
    return twins


# (field, check, severity, title, remediation, cwe, attack, scope)
_PROD_CHECKS = (
    ("open_net", "discovery.open_network_prod_system",
     Severity.HIGH, "Open network in prod system",
     "Require WPA3-SAE or WPA2/WPA3-Enterprise; OWE only for "
     "genuinely public SSIDs.", "CWE-319", "T1040", "prod"),
    ("wep", "discovery.wep_prod_system",
     Severity.CRITICAL, "WEP in prod system",
     "Retire WEP; WPA3-SAE/Enterprise only.",
     "CWE-327", "T1040", "prod"),
    ("legacy", "discovery.legacy_wpa_tkip_prod_system",
     Severity.MEDIUM, "Legacy WPA/TKIP in prod system",
     "Disable WPA/TKIP; CCMP/GCMP only.",
     "CWE-327", "T1040", "prod"),
    ("wps", "discovery.wps_enabled_prod_system",
     Severity.HIGH, "WPS enabled in prod system",
     "Disable WPS, especially PIN mode.",
     "CWE-307", "T1110", "prod"),
    ("pmf_disabled", "discovery.pmf_disabled_prod_system",
     Severity.MEDIUM, "PMF disabled in prod system",
     "Set 802.11w PMF to required.",
     "CWE-295", "T1557", "prod"),
    ("transition",
     "discovery.wpa3_transition_downgrade_prod_system",
     Severity.MEDIUM, "WPA3 transition downgrade in prod system",
     "Move to WPA3-only once legacy clients are gone.",
     "CWE-757", "T1557", "prod"),
    ("weak_psk", "discovery.weak_psk_prod_system",
     Severity.HIGH, "Weak PSK in prod system",
     "Long random passphrase (16+) or WPA3-SAE/Enterprise.",
     "CWE-521", "T1110.002", "prod"),
    ("ca_missing", "discovery.eap_no_ca_validation_prod_system",
     Severity.HIGH, "EAP without CA validation in prod system",
     "Validate the RADIUS server certificate against a pinned CA.",
     "CWE-295", "T1557", "prod"),
    ("weak_eap", "discovery.weak_eap_method_prod_system",
     Severity.HIGH, "Weak EAP method in prod system",
     "EAP-TLS or PEAP/TTLS with strong inner method only.",
     "CWE-327", "T1557", "prod"),
    ("server_name_missing",
     "discovery.eap_no_server_name_prod_system",
     Severity.MEDIUM, "EAP without server-name validation in "
     "prod system",
     "Pin the expected RADIUS server name in supplicant profiles.",
     "CWE-295", "T1557", "prod"),
    ("default_ssid", "discovery.default_ssid_prod_system",
     Severity.LOW, "Default SSID in prod system",
     "Rename to a neutral SSID.",
     "CWE-200", "", "prod"),
    ("ft_pmkid", "discovery.ft_pmkid_exposure_prod_system",
     Severity.MEDIUM, "802.11r PMKID exposure in prod system",
     "Disable FT-PSK/PMKID exposure or move to SAE/Enterprise.",
     "CWE-359", "T1040", "prod"),
    ("owe_open", "discovery.owe_transition_open_leg_prod_system",
     Severity.LOW, "OWE transition open leg in prod system",
     "Drop the open transition leg once clients support OWE.",
     "CWE-319", "T1040", "prod"),
    ("isolation_off",
     "discovery.client_isolation_disabled_prod_system",
     Severity.MEDIUM, "Client isolation disabled in prod system",
     "Enable client/AP isolation on prod and guest SSIDs.",
     "CWE-862", "T1021", "prod"),
    ("mgmt_exposed", "discovery.management_exposed_prod_system",
     Severity.HIGH, "Controller management exposed in prod system",
     "Keep AP/controller management on an isolated VLAN, never "
     "internet-facing.", "CWE-862", "T1133", "prod"),
    ("rogue_off", "discovery.rogue_detection_disabled_prod_system",
     Severity.MEDIUM, "Rogue-AP detection disabled in prod system",
     "Enable WIDS/rogue-AP detection and alerting.",
     "CWE-778", "", "prod"),
    ("fw_eol", "discovery.eol_firmware_critical_system",
     Severity.HIGH, "End-of-life firmware in critical system",
     "Replace or upgrade APs/controllers past vendor support.",
     "CWE-1104", "T1190", "critical"),
)


def discover_wireless_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over wireless system/AP snapshots +
    client-event aggregates.

    ``corpus`` is a list of system snapshots (or a snapshot dict
    with ``systems``/``wireless_corpus``); ``events`` is client/
    association-event aggregates.  Returns (findings, inventory).
    Passive only: nothing is captured, transmitted or probed.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    systems = snap["systems"]

    for fp, holders in sorted(_fingerprint_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_across_systems",
              "Credential fingerprint shared across systems",
              "The same PSK/RADIUS credential fingerprint appears "
              "on more than one wireless system, so one leaked "
              "credential joins every system holding it. "
              "Fingerprint match only; values are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One credential per system/SSID; rotate "
                          "the shared credential everywhere.",
              cwe="CWE-798", attack="T1552")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_prod_nonprod",
                  "Prod credential fingerprint also in non-prod system",
                  "A production wireless credential is also present "
                  "on a non-production system, where weaker "
                  "controls expose the prod network.",
                  subject=f"fingerprint:{fp[:32]}",
                  evidence="; ".join(sorted(names))[:250],
                  remediation="Separate prod/non-prod credentials; "
                              "rotate the shared credential.",
                  cwe="CWE-798", attack="T1552")

    # Policy drift outliers within a policy group (weak encryption
    # strength outlier while peers are strong).
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for system in systems:
        if system["active"] and system["policy_group"] \
                and system["strength"] is not None:
            groups[system["policy_group"]].append(system)
    for group, members in sorted(groups.items()):
        bad = [s for s in members if s["strength"] <= 2]
        good = [s for s in members if s["strength"] >= 3]
        if len(members) >= 4 and len(bad) == 1 and len(good) >= 3:
            system = bad[0]
            c.add(Severity.MEDIUM,
                  "discovery.policy_drift_outlier",
                  f"Encryption drift outlier in {system['name']}",
                  "One system in the WLAN policy group still offers "
                  "open/WEP/legacy encryption while its peers do "
                  "not, suggesting local drift from the baseline.",
                  subject=f"system:{system['key']}",
                  evidence=f"group={group} "
                           f"system={system['name']} "
                           f"peers_strong={len(good)}",
                  remediation="Re-apply the group WLAN baseline or "
                              "record an approved exception.",
                  cwe="CWE-327", attack="T1040")

    for system in _evil_twins(snap):
        c.add(Severity.HIGH,
              "discovery.evil_twin_ssid_candidate",
              f"Evil-twin SSID candidate {system['name']}",
              "A non-prod system broadcasts a production SSID with "
              "materially weaker encryption than the prod system "
              "of that SSID: an evil-twin candidate or an "
              "unregistered downgrade leg. Provided data only; "
              "nothing was captured or probed.",
              subject=f"system:{system['key']}",
              evidence=f"system={system['name']} "
                       f"ssid={system['ssid']} "
                       f"encryption={system['encryption']}",
              remediation="Confirm the BSSID/owner; remove or "
                          "register and harden the weaker leg.",
              cwe="CWE-295", attack="T1557")

    by_id: Dict[str, Set[str]] = defaultdict(set)
    for system in systems:
        if system["system_id"]:
            by_id[system["system_id"].lower()].add(system["name"])
    for system_id, names in sorted(by_id.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM,
              "discovery.duplicate_system_identity",
              "Duplicate system identity in corpus",
              "Two corpus records carry the same system id under "
              "different names, so posture for that system may be "
              "split or double-counted.",
              subject=f"system-id:{system_id}",
              evidence="; ".join(sorted(names))[:250],
              remediation="Reconcile duplicate registry records.",
              cwe="CWE-1059")

    for system in systems:
        name = system["name"]
        subject = f"system:{system['key']}"
        if system["decommissioned"] and system["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_system_still_enabled",
                  f"Decommissioned system {name} still enabled",
                  "A decommissioned/archived wireless system remains "
                  "enabled, so its SSIDs stay reachable outside "
                  "the managed estate.",
                  subject=subject,
                  evidence=f"system={name} "
                           f"status={system['status']}",
                  remediation="Disable the radios, or un-archive "
                              "with an owner and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if not system["active"]:
            continue
        prod, critical = system["is_prod"], system["is_critical"]
        for field, check, sev, title, rem, cwe, attack, scope in \
                _PROD_CHECKS:
            if system[field] is not True:
                continue
            if scope == "prod" and not prod:
                continue
            if scope == "critical" and not critical:
                continue
            c.add(sev, check, f"{title} {name}",
                  "Posture stated in the supplied system snapshot "
                  "or its nested survey/config export.",
                  subject=subject, evidence=f"system={name}",
                  remediation=rem, cwe=cwe, attack=attack)
        if prod and system["owner_present"] and not system["owner"]:
            c.add(Severity.MEDIUM,
                  "discovery.ownerless_prod_system",
                  f"Prod system {name} has no owner",
                  "A production wireless system records no owning "
                  "team, so credential rotation and WLAN changes "
                  "have no accountable holder.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Assign an owning team or disable "
                              "the system.",
                  cwe="CWE-862")
        if system["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_system",
                  f"Active system {name} owned by terminated holder",
                  "The recorded owner has left, so PSKs and "
                  "exceptions may be unreviewed.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Reassign ownership and rotate "
                              "credentials.",
                  cwe="CWE-613", attack="T1078")
        if critical and system["review_days"] is not None and \
                system["review_days"] > REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_review_critical_system",
                  f"Stale wireless review in critical system {name}",
                  "Wireless review on a critical system has not "
                  "happened within a year.",
                  subject=subject,
                  evidence=f"system={name} "
                           f"days={int(system['review_days'])}",
                  remediation="Review WLAN posture and credentials.",
                  cwe="CWE-778")

    # Client-event aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH,
              "discovery.client_event_unknown_system",
              f"Client event for unknown system {event['system']}",
              "Successful client/association-event aggregates "
              "reference a system absent from the supplied corpus: "
              "a shadow AP or an unregistered SSID. Aggregates "
              "are provided data, not a live capture.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['system']} "
                       f"encryption={event['encryption']}",
              remediation="Register the system in the inventory "
                          "or remove it.",
              cwe="CWE-862", attack="T1078")
    known = _known_keys(snap)
    for event in snap["events"]:
        if event["status"] not in _SUCCESS:
            continue
        if not _event_known(event, known):
            continue
        if event["weak"]:
            c.add(Severity.HIGH,
                  "discovery.client_event_weak_association",
                  f"Weak association via {event['system']}",
                  "Client-event aggregates show a successful "
                  "association on open/WEP/legacy encryption. "
                  "Aggregates are provided data, not a live "
                  "capture.",
                  subject=f"system:{event['key']}",
                  evidence=f"system={event['system']} "
                           f"encryption={event['encryption']}",
                  remediation="Disable open/WEP/legacy legs and "
                              "review the associating clients.",
                  cwe="CWE-327", attack="T1040")

    return c.findings, _inventory(snap)


def analyze_wireless_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two wireless system corpora.

    Only regressions fire: identical snapshots and improvements are
    twin controls producing no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_by_key = {s["key"]: s for s in base["systems"]}
    cur_by_key = {s["key"]: s for s in cur["systems"]}

    newly_shared = _shared_fingerprints(cur) - \
        _shared_fingerprints(base)
    for fp in sorted(newly_shared):
        holders = sorted({name for name, _ in
                          _fingerprint_holders(cur).get(fp, [])})
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across systems",
              "A wireless credential fingerprint that was unique "
              "in the baseline is now shared across systems.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(holders)[:250],
              remediation="One credential per system; rotate.",
              cwe="CWE-798", attack="T1552")

    bool_regressions = (
        ("wep", "diff.wep_introduced",
         Severity.CRITICAL, "WEP introduced",
         "Retire WEP; WPA3-SAE/Enterprise only.",
         "CWE-327", "T1040"),
        ("legacy", "diff.legacy_wpa_tkip_introduced",
         Severity.MEDIUM, "Legacy WPA/TKIP introduced",
         "Disable WPA/TKIP; CCMP/GCMP only.",
         "CWE-327", "T1040"),
        ("wps", "diff.wps_enabled",
         Severity.HIGH, "WPS enabled",
         "Disable WPS, especially PIN mode.",
         "CWE-307", "T1110"),
        ("pmf_disabled", "diff.pmf_lost",
         Severity.MEDIUM, "PMF lost",
         "Set 802.11w PMF to required.",
         "CWE-295", "T1557"),
        ("transition", "diff.transition_downgrade_introduced",
         Severity.MEDIUM, "WPA3 transition downgrade introduced",
         "Move to WPA3-only.",
         "CWE-757", "T1557"),
        ("weak_psk", "diff.weak_psk_introduced",
         Severity.HIGH, "Weak PSK introduced",
         "Long random passphrase or SAE/Enterprise.",
         "CWE-521", "T1110.002"),
        ("ca_missing", "diff.eap_ca_validation_lost",
         Severity.HIGH, "EAP CA validation lost",
         "Validate the RADIUS server certificate.",
         "CWE-295", "T1557"),
        ("weak_eap", "diff.weak_eap_introduced",
         Severity.HIGH, "Weak EAP method introduced",
         "EAP-TLS or strong PEAP/TTLS only.",
         "CWE-327", "T1557"),
        ("default_ssid", "diff.default_ssid_introduced",
         Severity.LOW, "Default SSID introduced",
         "Rename to a neutral SSID.", "CWE-200", ""),
        ("isolation_off", "diff.client_isolation_lost",
         Severity.MEDIUM, "Client isolation lost",
         "Re-enable client/AP isolation.",
         "CWE-862", "T1021"),
        ("mgmt_exposed", "diff.management_exposed_introduced",
         Severity.HIGH, "Controller management newly exposed",
         "Isolate management on its own VLAN.",
         "CWE-862", "T1133"),
        ("rogue_off", "diff.rogue_detection_disabled",
         Severity.MEDIUM, "Rogue-AP detection disabled",
         "Re-enable WIDS/rogue detection.",
         "CWE-778", ""),
        ("fw_eol", "diff.firmware_support_ended",
         Severity.HIGH, "Firmware support ended",
         "Replace or upgrade past-support hardware.",
         "CWE-1104", "T1190"),
    )

    for key, system in sorted(cur_by_key.items()):
        prior = base_by_key.get(key)
        if prior is None:
            continue
        name, subject = system["name"], f"system:{key}"
        if system["is_prod"] and prior["open_net"] is False \
                and system["open_net"] is True:
            c.add(Severity.HIGH,
                  "diff.open_network_introduced_prod",
                  f"Open network introduced in prod system {name}",
                  "A production system that required encryption in "
                  "the baseline is now open.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Require WPA3-SAE/Enterprise.",
                  cwe="CWE-319", attack="T1040")
        for field, check, sev, title, rem, cwe, attack in \
                bool_regressions:
            if prior[field] is False and system[field] is True:
                c.add(sev, check, f"{title} in {name}",
                      "Posture regressed against the baseline "
                      "snapshot for this system.",
                      subject=subject, evidence=f"system={name}",
                      remediation=rem, cwe=cwe, attack=attack)
        was_owned = bool(prior["owner"]) and \
            prior["owner_status"] not in _TERMINATED
        now_unowned = (system["owner_present"]
                       and not system["owner"]) or \
            system["owner_status"] in _TERMINATED
        if was_owned and now_unowned:
            c.add(Severity.MEDIUM,
                  "diff.system_became_ownerless_or_terminated",
                  f"System {name} became ownerless or "
                  f"terminated-owned",
                  "Ownership was lost between snapshots, leaving "
                  "credentials unaccountable.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862")
        if prior["decommissioned"] and prior["enabled"] is False \
                and system["decommissioned"] \
                and system["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_system_newly_enabled",
                  f"Decommissioned system {name} newly enabled",
                  "A decommissioned system that was disabled in "
                  "the baseline is enabled again.",
                  subject=subject, evidence=f"system={name}",
                  remediation="Disable it or un-archive with owner "
                              "and baseline policy.",
                  cwe="CWE-862", attack="T1078")
        if prior["review_days"] is not None and \
                system["review_days"] is not None and \
                prior["review_days"] <= REVIEW_STALE_DAYS < \
                system["review_days"]:
            c.add(Severity.MEDIUM,
                  "diff.review_staleness_crossed_threshold",
                  f"Review staleness crossed threshold in {name}",
                  "Wireless review aged past one year between "
                  "snapshots.",
                  subject=subject,
                  evidence=f"system={name} "
                           f"days={int(system['review_days'])}",
                  remediation="Run the wireless review.",
                  cwe="CWE-778")

    base_twins = {s["key"] for s in _evil_twins(base)}
    for system in _evil_twins(cur):
        if system["key"] in base_twins:
            continue
        c.add(Severity.HIGH, "diff.evil_twin_appeared",
              f"Evil-twin SSID candidate appeared {system['name']}",
              "A weaker non-prod broadcaster of a production SSID "
              "appeared since the baseline. Provided data only; "
              "nothing was captured or probed.",
              subject=f"system:{system['key']}",
              evidence=f"system={system['name']} "
                       f"ssid={system['ssid']}",
              remediation="Confirm BSSID/owner; remove or harden.",
              cwe="CWE-295", attack="T1557")

    base_shadow = {e["key"] for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_client_event",
              f"New shadow client event for {event['system']}",
              "Successful client-event aggregates for a system "
              "absent from the corpus appeared since the "
              "baseline: a shadow AP or unregistered SSID. "
              "Aggregates are provided data, not a live capture.",
              subject=f"system:{event['key']}",
              evidence=f"system={event['system']} "
                       f"encryption={event['encryption']}",
              remediation="Register the system or remove it.",
              cwe="CWE-862", attack="T1078")

    inventory = _inventory(cur)
    inventory["baseline_systems"] = len(base["systems"])
    return c.findings, inventory
