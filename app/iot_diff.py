"""IoT/OT corpus discovery + snapshot differential (Wave 23 D4).

Single-export analysis (``app.iot_ot``) scores one firmware/config/
MQTT/OT artifact bundle in isolation.  Dedicated IoT/OT asset
platforms also answer two cross-device questions, offline, from data
the operator already holds (device snapshot exports -- site, type,
environment, owner, exposure/management/auth/update/debug posture,
MQTT and OT-protocol authentication, segmentation, UPnP, firmware
support/freshness, weak crypto, SNMP, vendor remote access,
credential fingerprints and the config export itself -- plus
device-event aggregates):

* **Discovery** -- given a corpus of device snapshots plus
  device-event aggregates, discover the device/credential graph
  inside it.  Each device's export is run through the real base
  analyzer, then correlated across the corpus: internet-exposed,
  cleartext-management, default-credential, authentication-disabled,
  unsigned-update, cleartext-update, debug-interface, anonymous-
  MQTT, unauthenticated OT-protocol, unsegmented, UPnP port-mapping,
  weak-crypto, default-SNMP-community and unrestricted remote-access
  prod devices, writable safety registers / end-of-life or stale
  firmware on critical devices, credential fingerprints shared
  across devices (and between prod and non-prod), management-policy
  drift outliers, ownerless/terminated-owner/decommissioned-but-
  enabled devices, duplicate identities, stale access reviews, and
  device events for unknown devices or unauthenticated control.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: internet exposure / cleartext management / default
  credentials / unsigned updates / anonymous MQTT / unauthenticated
  OT protocol / UPnP port mapping / weak crypto / default SNMP
  introduced, authentication / segmentation / debug posture lost,
  remote access broadened, firmware support ended, credentials newly
  shared, owners lost, decommissioned devices newly enabled,
  access-review staleness crossing threshold, and new shadow device
  events.  Identical snapshots and improvements produce no findings
  (twin controls).

Nothing is contacted or changed; credential values are never read
(only operator-supplied fingerprints match); the lane never probes a
device, broker or controller and never sends a control command.
Findings are static observations at POSSIBLE confidence
(``tier="observed"``), never VERIFIED -- device-event aggregates are
provided data, not a live probe by this lane.  Absence findings
require explicit fields: a partial export that omits exposure,
management, update or owner settings invents nothing.  Discovery is
corpus-seeded offline by design: it finds relationships inside
supplied snapshots/events, it does not crawl a network, broker or
controller, and a device absent from the supplied corpus is
invisible to it.  That limit is published in ``app/lane_depth.py``
alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

IOT_INTEL_VERSION = "2027-01-01.1"
MAX_DEVICES = 500
MAX_EVENTS = 20000
ACCESS_REVIEW_STALE_DAYS = 365
FIRMWARE_STALE_DAYS = 365

CHECK_IDS: Tuple[str, ...] = (
    "iot.discovery.internet_exposed_prod_device",
    "iot.discovery.cleartext_management_prod_device",
    "iot.discovery.default_credentials_prod_device",
    "iot.discovery.authentication_disabled_prod_device",
    "iot.discovery.unsigned_firmware_update_prod_device",
    "iot.discovery.cleartext_update_channel_prod_device",
    "iot.discovery.debug_interface_enabled_prod_device",
    "iot.discovery.mqtt_anonymous_prod_device",
    "iot.discovery.ot_protocol_unauthenticated_prod_device",
    "iot.discovery.writable_safety_register_critical_device",
    "iot.discovery.unsegmented_prod_device",
    "iot.discovery.upnp_port_mapping_prod_device",
    "iot.discovery.credential_fingerprint_shared_across_devices",
    "iot.discovery.credential_fingerprint_shared_prod_nonprod",
    "iot.discovery.firmware_eol_critical_device",
    "iot.discovery.stale_firmware_critical_device",
    "iot.discovery.management_policy_drift_outlier",
    "iot.discovery.weak_crypto_prod_device",
    "iot.discovery.snmp_default_community_prod_device",
    "iot.discovery.remote_access_unrestricted_prod_device",
    "iot.discovery.ownerless_prod_device",
    "iot.discovery.terminated_owner_active_device",
    "iot.discovery.decommissioned_device_still_enabled",
    "iot.discovery.duplicate_device_identity",
    "iot.discovery.stale_access_review_critical_device",
    "iot.discovery.device_event_unknown_device",
    "iot.discovery.device_event_unauthenticated_control",
    "iot.diff.internet_exposure_introduced_prod",
    "iot.diff.cleartext_management_introduced",
    "iot.diff.default_credentials_introduced",
    "iot.diff.authentication_disabled_since_baseline",
    "iot.diff.unsigned_update_introduced",
    "iot.diff.debug_interface_enabled_since_baseline",
    "iot.diff.mqtt_anonymous_introduced",
    "iot.diff.ot_protocol_unauthenticated_introduced",
    "iot.diff.segmentation_removed",
    "iot.diff.upnp_port_mapping_introduced",
    "iot.diff.credential_fingerprint_newly_shared",
    "iot.diff.remote_access_broadened",
    "iot.diff.firmware_support_ended_since_baseline",
    "iot.diff.weak_crypto_introduced",
    "iot.diff.snmp_default_community_introduced",
    "iot.diff.device_became_ownerless_or_terminated",
    "iot.diff.decommissioned_device_newly_enabled",
    "iot.diff.access_review_staleness_crossed_threshold",
    "iot.diff.new_shadow_device_event",
)

# Own intel: environment/criticality tokens, decommissioned and
# terminated-owner states, successful event statuses, anonymous
# actor classes, control-action tokens, end-of-life support tokens,
# default SNMP communities, cleartext protocols, and first-party
# device prefixes whose events are expected even when a device
# registry export omits them (health-check / monitoring collectors).
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox",
            "trial", "demo"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod",
                "safety", "safetycritical"}
_DECOMMISSIONED = {"decommissioned", "archived", "deprecated",
                   "retired", "sunset", "eol", "closed", "deleted"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "successful", "allowed",
            "completed", "accepted", "applied", "executed"}
_ANON_ACTORS = {"anonymous", "guest", "unauthenticated", "unknown",
                "external", "anonymousclient", "defaultuser"}
_CONTROL_TOKENS = ("write", "control", "command", "setpoint",
                   "program", "download", "start", "stop", "reset",
                   "firmwareupdate", "configchange")
_EOL_TOKENS = {"eol", "endoflife", "endofsale", "unsupported",
               "outofsupport", "discontinued"}
DEFAULT_SNMP_COMMUNITIES = {"public", "private", "community", "snmp",
                            "manager", "admin", "default", "cisco"}
CLEARTEXT_PROTOCOLS = {"http", "telnet", "ftp", "tftp", "snmpv1",
                       "snmpv2c"}
KNOWN_DEVICE_PREFIXES = (
    "system-", "system_", "platform-", "infra-", "scanner-",
    "monitoring-", "healthcheck-", "asset-discovery-", "noc-",
    "collector-",
)


def _known_device(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p) for p in KNOWN_DEVICE_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", attack: str = "",
             subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="iot_ot", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id,
                  "lane": "iot_ot",
                  "mode_lane": "iot_ot",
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
        check_id = f"iot.{check}"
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
                 "allowed", "unrestricted", "public", "anyone", "open"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none",
                 "notrequired", "restricted", "private", "closed"):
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
    """Top-level fields overlaid by nested section dicts (nested wins
    only for keys the top level leaves unset)."""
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


def _export_of(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for key in ("export", "config_export", "device_export",
                "artifact", "bundle"):
        value = raw.get(key)
        if isinstance(value, dict) and value:
            return value
    return None


_BUNDLE_KEYS = ("device_corpus", "devices", "device_snapshots",
                "fleet_snapshots", "device_events", "baseline_snapshot",
                "current_snapshot")


def _base_kinds(raw: Dict[str, Any]) -> Set[str]:
    """Run the real base analyzer over the nested config export."""
    export = _export_of(raw)
    if not export:
        return set()
    # Never recurse into corpus/differential bundles from an export.
    export = {k: v for k, v in export.items() if k not in _BUNDLE_KEYS}
    if not export:
        return set()
    from .iot_ot import analyze_iot_ot
    try:
        result = analyze_iot_ot(export)
    except Exception:
        return set()
    return {str(f.metadata.get("kind", "")) for f in result.findings}


_RANK = {
    "disabled": 0, "blocked": 0, "none": 0, "off": 0, "denied": 0,
    "restricted": 1, "allowlist": 1, "allowlisted": 1,
    "adminapproval": 1, "approvedonly": 1, "vpnonly": 1,
    "unrestricted": 2, "allowed": 2, "enabled": 2, "all": 2,
    "any": 2, "open": 2, "public": 2, "anyone": 2,
    "alwayson": 2,
}


def _rank(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return 2 if value else 0
    if value is None:
        return None
    return _RANK.get(_norm_token(value))


def _fingerprints(raw: Dict[str, Any]) -> Set[str]:
    fps: Set[str] = set()
    for key in ("credential_fingerprints", "device_fingerprints",
                "fingerprints", "password_fingerprints"):
        for value in _as_list(raw.get(key)):
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    for cred in _dicts(raw.get("credentials")) + \
            _dicts(raw.get("accounts")):
        for key in ("fingerprint", "credential_fingerprint",
                    "secret_fingerprint"):
            value = cred.get(key)
            if isinstance(value, str) and value.strip():
                fps.add(value.strip())
    return fps


def _normalise_device(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "posture", "policy", "device_posture", "ot",
                  "network")
    base = _base_kinds(raw)
    name = str(_first(src, "device", "name", "hostname", "asset",
                      "controller", "id") or "unnamed-device")
    device_id = str(_first(src, "device_id", "asset_id", "serial",
                           "serial_number") or "")
    env = _norm_token(_first(src, "environment", "env", "tier",
                             "zone_class"))
    criticality = _norm_token(_first(src, "criticality", "importance",
                                     "safety_class"))
    status = _norm_token(_first(src, "status", "lifecycle",
                                "lifecycle_status"))
    enabled = _flag(src, "enabled", "active", "in_service", "online")
    owner_present = _present(src, "owner", "owning_team", "admin_owner")
    owner = str(_first(src, "owner", "owning_team", "admin_owner")
                or "")
    owner_status = _norm_token(_first(src, "owner_status",
                                      "owner_state"))

    def flag_or_base(keys: Tuple[str, ...], base_kinds: Set[str],
                     invert: bool = False) -> Optional[bool]:
        # A bad fact in the nested config export, or in any
        # synonymous snapshot field, wins over a contradictory
        # summary field.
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

    internet = flag_or_base(
        ("internet_exposed", "wan_facing", "publicly_reachable",
         "internet_facing", "exposed_to_internet"),
        {"ot-internet-exposed"})
    # Synonymous management-protocol fields: a cleartext fact in any
    # of them wins over an HTTPS summary in another.
    cleartext_mgmt = flag_or_base(
        ("cleartext_management", "http_admin_enabled",
         "telnet_enabled", "management_cleartext"),
        {"cleartext-management-http", "cleartext-service-enabled",
         "firmware-cleartext-service"})
    for pkey in ("management_protocol", "admin_protocol",
                 "management_interface_protocol"):
        proto = _norm_token(src.get(pkey))
        if not proto:
            continue
        if proto in CLEARTEXT_PROTOCOLS:
            cleartext_mgmt = True
        elif cleartext_mgmt is None:
            cleartext_mgmt = False
    default_creds = flag_or_base(
        ("default_credentials", "default_password_in_use",
         "uses_default_credentials", "factory_credentials"),
        {"default-credentials"})
    auth_off = flag_or_base(
        ("authentication_enabled", "auth_enabled",
         "login_required"),
        {"authentication-disabled"}, invert=True)
    if _flag(src, "authentication_disabled", "auth_disabled",
             "no_authentication") is True:
        auth_off = True
    unsigned = flag_or_base(
        ("update_signature_verification", "firmware_signed",
         "signed_updates_required", "signature_verification_enabled"),
        {"unsigned-update", "firmware-unsigned-update-image"},
        invert=True)
    if _flag(src, "unsigned_updates_allowed", "allow_unsigned_update",
             "unsigned_firmware_allowed") is True:
        unsigned = True
    cleartext_update = flag_or_base(
        ("cleartext_update_channel", "update_cleartext"),
        {"cleartext-update-channel"})
    upd_proto = _norm_token(_first(src, "update_protocol",
                                   "firmware_update_protocol"))
    if upd_proto:
        cleartext_update = upd_proto in CLEARTEXT_PROTOCOLS or \
            cleartext_update is True
    upd_url = str(_first(src, "update_url", "firmware_update_url",
                         "ota_url") or "")
    if re.match(r"(?i)(http|ftp|tftp)://", upd_url) and \
            "127.0.0.1" not in upd_url and "localhost" not in upd_url:
        cleartext_update = True
    debug = flag_or_base(
        ("debug_interface_enabled", "jtag_enabled",
         "uart_console_enabled", "factory_debug_enabled",
         "debug_enabled"),
        {"debug-interface-enabled", "firmware-debug-tool"})
    mqtt_anon = flag_or_base(
        ("mqtt_allow_anonymous", "mqtt_anonymous",
         "broker_allow_anonymous", "allow_anonymous_mqtt"),
        {"mqtt-anonymous-auth"})
    ot_unauth = flag_or_base(
        ("protocol_authentication_enabled", "ot_auth_enabled",
         "control_authentication_enabled"),
        {"modbus-unauthenticated", "s7-unauthenticated-control",
         "dnp3-no-secure-auth", "bacnet-unauthenticated-write",
         "ethernet-ip-unauthenticated-control",
         "iec104-unauthenticated-control"}, invert=True)
    if _flag(src, "unauthenticated_control", "unauthenticated_write",
             "control_without_authentication") is True:
        ot_unauth = True
    safety_writable = flag_or_base(
        ("safety_register_writable", "writable_safety_registers",
         "safety_coil_writable"),
        {"modbus-safety-register-writable"})
    unsegmented = flag_or_base(
        ("segmented", "network_segmentation_enabled",
         "in_ot_zone"),
        {"ot-no-segmentation"}, invert=True)
    if _norm_token(_first(src, "segmentation", "network_segmentation")) \
            in ("none", "flat", "disabled", "off"):
        unsegmented = True
    if _flag(src, "flat_network", "unsegmented") is True:
        unsegmented = True
    upnp = flag_or_base(
        ("upnp_port_mapping", "upnp_igd_enabled",
         "upnp_wanipconnection", "port_mapping_enabled"),
        {"upnp-wanipconnection", "upnp-port-mapping-action"})
    support = _norm_token(_first(src, "support_status",
                                 "vendor_support", "firmware_support"))
    eol = None
    if support:
        eol = support in _EOL_TOKENS
    if _flag(src, "firmware_eol", "vendor_support_ended",
             "end_of_life") is True:
        eol = True
    elif eol is None and _present(src, "firmware_eol",
                                  "vendor_support_ended"):
        eol = False
    weak_crypto = flag_or_base(
        ("weak_crypto", "weak_cryptography", "uses_weak_crypto"),
        {"weak-crypto-config"})
    tls = _norm_token(_first(src, "tls_version", "min_tls_version"))
    if tls in ("sslv3", "tls10", "tls11", "ssl3"):
        weak_crypto = True
    wifi = _norm_token(_first(src, "wifi_security", "wpa_mode",
                              "wireless_security"))
    if wifi in ("wep", "wpa", "open", "none"):
        weak_crypto = True
    snmp_default = flag_or_base(
        ("snmp_default_community", "default_snmp_community"),
        {"default-snmp-community"})
    community = str(_first(src, "snmp_community", "community_string")
                    or "").strip().lower()
    if community:
        # Community value itself is never echoed into evidence.
        snmp_default = community in DEFAULT_SNMP_COMMUNITIES or \
            snmp_default is True

    remote_rank = None
    for key in ("remote_access", "vendor_remote_access",
                "remote_maintenance", "vendor_access"):
        rank = _rank(src.get(key))
        if rank is not None:
            remote_rank = rank if remote_rank is None else \
                max(remote_rank, rank)
    if _flag(src, "remote_access_unrestricted",
             "always_on_vendor_access") is True:
        remote_rank = 2

    def _max_num(*keys: str) -> Optional[float]:
        # Synonymous age fields: the stalest stated value wins over
        # a fresher summary field.
        vals = [v for v in (_num(src.get(k)) for k in keys)
                if v is not None]
        return max(vals) if vals else None

    review_days = _max_num("last_access_review_days_ago",
                           "access_review_days_ago",
                           "days_since_access_review")
    firmware_days = _max_num("days_since_firmware_update",
                             "firmware_age_days",
                             "days_since_patch")
    decommissioned = status in _DECOMMISSIONED
    return {
        "name": name, "key": name.strip().lower(),
        "device_id": device_id,
        "device_type": str(_first(src, "device_type", "type",
                                  "vendor") or ""),
        "env": env, "is_prod": env in _PROD,
        "is_nonprod": env in _NONPROD,
        "is_critical": criticality in _CRITICALITY or env in _PROD,
        "status": status, "decommissioned": decommissioned,
        "enabled": enabled,
        "active": not decommissioned and enabled is not False,
        "owner": owner, "owner_present": owner_present,
        "owner_status": owner_status,
        "internet_exposed": internet,
        "cleartext_management": cleartext_mgmt,
        "default_credentials": default_creds,
        "auth_off": auth_off, "unsigned_update": unsigned,
        "cleartext_update": cleartext_update, "debug": debug,
        "mqtt_anonymous": mqtt_anon, "ot_unauthenticated": ot_unauth,
        "safety_writable": safety_writable,
        "unsegmented": unsegmented, "upnp": upnp, "eol": eol,
        "weak_crypto": weak_crypto, "snmp_default": snmp_default,
        "remote_rank": remote_rank,
        "policy_group": str(_first(src, "policy_group",
                                   "management_policy_group") or ""),
        "review_days": review_days, "firmware_days": firmware_days,
        "fingerprints": _fingerprints(src),
        "base_kinds": base,
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    device = str(_first(entry, "device", "hostname", "asset",
                        "controller", "device_name") or "")
    action = _norm_token(_first(entry, "action", "event", "type",
                                "operation"))
    return {
        "device": device, "key": device.strip().lower(),
        "action": action,
        "status": _norm_token(_first(entry, "status", "result",
                                     "outcome", "disposition")),
        "actor_type": _norm_token(_first(entry, "actor_type",
                                         "caller_type", "actor_class",
                                         "actor")),
        "control": any(tok in action for tok in _CONTROL_TOKENS),
    }


_DEVICE_KEYS = ("devices", "device_corpus", "device_snapshots",
                "fleet_snapshots", "assets", "controllers",
                "iot_devices")
_EVENT_KEYS = ("device_events", "event_aggregates", "iot_events",
               "ot_events", "events", "telemetry_events")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    devices_raw: List[Dict[str, Any]] = []
    events_raw: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        for key in _DEVICE_KEYS:
            if isinstance(data.get(key), list):
                devices_raw = _dicts(data[key])
                break
        if not devices_raw and _present(data, "device", "name",
                                        "hostname"):
            devices_raw = [data]
        for key in _EVENT_KEYS:
            if isinstance(data.get(key), list):
                events_raw = _dicts(data[key])
                break
    elif isinstance(data, (list, tuple)):
        devices_raw = _dicts(list(data))
    return {
        "devices": [_normalise_device(d)
                    for d in devices_raw[:MAX_DEVICES]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]],
        "events_present": bool(events_raw),
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    devices = snap["devices"]
    return {
        "devices": len(devices),
        "prod_devices": sum(1 for d in devices if d["is_prod"]),
        "critical_devices": sum(1 for d in devices
                                if d["is_critical"]),
        "events": len(snap["events"]),
        "intel_version": IOT_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _kind(device: Dict[str, Any]) -> str:
    if device["is_prod"]:
        return "prod"
    if device["is_nonprod"]:
        return "nonprod"
    return "standard"


def _fingerprint_holders(snap: Dict[str, Any]
                         ) -> Dict[str, List[Tuple[str, str]]]:
    holders: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for device in snap["devices"]:
        for fp in device["fingerprints"]:
            holders[fp].append((device["name"], _kind(device)))
    return holders


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _fingerprint_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = {d["key"] for d in snap["devices"]}
    known |= {d["device_id"].lower() for d in snap["devices"]
              if d["device_id"]}
    return [e for e in snap["events"]
            if e["key"] and e["key"] not in known
            and not _known_device(e["device"])
            and e["status"] in _SUCCESS]


# (field, check, severity, title, remediation, cwe, attack, scope)
# scope: "prod" or "critical".
_PROD_CHECKS = (
    ("internet_exposed", "discovery.internet_exposed_prod_device",
     Severity.CRITICAL, "Internet-exposed prod device",
     "Remove direct exposure; place behind a firewall/jump host "
     "with allowlisting.", "CWE-284", "T0883", "prod"),
    ("cleartext_management",
     "discovery.cleartext_management_prod_device",
     Severity.HIGH, "Cleartext management in prod device",
     "Serve administration over HTTPS/SSH only; disable HTTP/Telnet.",
     "CWE-319", "T1040", "prod"),
    ("default_credentials",
     "discovery.default_credentials_prod_device",
     Severity.CRITICAL, "Default credentials in prod device",
     "Force a unique per-device credential; remove defaults.",
     "CWE-798", "T0812", "prod"),
    ("auth_off", "discovery.authentication_disabled_prod_device",
     Severity.CRITICAL, "Authentication disabled in prod device",
     "Require authentication on every management/control surface.",
     "CWE-306", "T0859", "prod"),
    ("unsigned_update",
     "discovery.unsigned_firmware_update_prod_device",
     Severity.CRITICAL, "Unsigned firmware updates in prod device",
     "Require signed firmware with a pinned vendor key and "
     "anti-rollback.", "CWE-347", "T0857", "prod"),
    ("cleartext_update",
     "discovery.cleartext_update_channel_prod_device",
     Severity.HIGH, "Cleartext update channel in prod device",
     "Fetch updates over HTTPS with certificate validation.",
     "CWE-319", "T1040", "prod"),
    ("debug", "discovery.debug_interface_enabled_prod_device",
     Severity.HIGH, "Debug interface enabled in prod device",
     "Ship production images with debug/factory interfaces "
     "disabled or authenticated.", "CWE-489", "T0859", "prod"),
    ("mqtt_anonymous", "discovery.mqtt_anonymous_prod_device",
     Severity.HIGH, "Anonymous MQTT in prod device",
     "Set allow_anonymous false with per-client credentials and "
     "topic ACLs.", "CWE-306", "T0859", "prod"),
    ("ot_unauthenticated",
     "discovery.ot_protocol_unauthenticated_prod_device",
     Severity.CRITICAL, "Unauthenticated OT protocol in prod device",
     "Enable protocol secure authentication/TLS; allowlist "
     "engineering stations.", "CWE-306", "T0855", "prod"),
    ("safety_writable",
     "discovery.writable_safety_register_critical_device",
     Severity.CRITICAL, "Writable safety register in critical device",
     "Make safety registers read-only at the gateway; allowlist "
     "writers.", "CWE-306", "T0855", "critical"),
    ("unsegmented", "discovery.unsegmented_prod_device",
     Severity.HIGH, "Unsegmented prod device",
     "Segment OT into its own zone/VLAN with a firewall allowlist "
     "(Purdue-style levels).", "CWE-284", "T0883", "prod"),
    ("upnp", "discovery.upnp_port_mapping_prod_device",
     Severity.HIGH, "UPnP port mapping in prod device",
     "Disable UPnP IGD port mapping or require authenticated "
     "control.", "CWE-284", "T0883", "prod"),
    ("eol", "discovery.firmware_eol_critical_device",
     Severity.HIGH, "End-of-life firmware on critical device",
     "Replace or isolate the device; no vendor patches will come.",
     "CWE-1104", "", "critical"),
    ("weak_crypto", "discovery.weak_crypto_prod_device",
     Severity.MEDIUM, "Weak crypto in prod device",
     "Use WPA2/WPA3, TLS 1.2+ and modern ciphers.",
     "CWE-327", "T1040", "prod"),
    ("snmp_default", "discovery.snmp_default_community_prod_device",
     Severity.HIGH, "Default SNMP community in prod device",
     "Use SNMPv3 authPriv or a unique community with ACLs.",
     "CWE-798", "T0812", "prod"),
)


def discover_iot_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over device snapshots + events.

    ``corpus`` is a list of device snapshots (or a snapshot dict with
    ``devices``/``device_corpus``); ``events`` is device-event
    aggregates.  Returns (findings, inventory).  Nothing is contacted
    or changed; no device, broker or controller is probed.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    devices = snap["devices"]

    # Credential fingerprints shared across devices.
    for fp, holders in sorted(_fingerprint_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.credential_fingerprint_shared_across_devices",
              "Credential fingerprint shared across devices",
              "The same device credential fingerprint appears in "
              "more than one device, so one leaked secret unlocks "
              "every device holding it. Fingerprint match only; "
              "values are never read.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(sorted(names))[:250],
              remediation="One scoped credential per device; rotate "
                          "the shared value everywhere.",
              cwe="CWE-798", attack="T1552")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.credential_fingerprint_shared_prod_"
                  "nonprod",
                  "Prod credential fingerprint also in non-prod "
                  "device",
                  "A production device credential is also present "
                  "in a non-production device, where weaker controls "
                  "expose prod control surface.",
                  subject=f"fingerprint:{fp[:32]}",
                  evidence="; ".join(sorted(names))[:250],
                  remediation="Separate prod/non-prod credentials; "
                              "rotate the shared value.",
                  cwe="CWE-798", attack="T1552")

    # Management-policy drift outliers within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for device in devices:
        if device["active"] and device["policy_group"] \
                and device["cleartext_management"] is not None:
            groups[device["policy_group"]].append(device)
    for group, members in sorted(groups.items()):
        bad = [d for d in members
               if d["cleartext_management"] is True]
        good = [d for d in members
                if d["cleartext_management"] is False]
        if len(members) >= 4 and len(bad) == 1 and len(good) >= 3:
            device = bad[0]
            c.add(Severity.MEDIUM,
                  "discovery.management_policy_drift_outlier",
                  f"Cleartext management drift outlier in "
                  f"{device['name']}",
                  "One device in the management policy group allows "
                  "cleartext management while its peers require "
                  "HTTPS/SSH, suggesting local drift from the group "
                  "baseline.",
                  subject=f"device:{device['key']}",
                  evidence=f"group={group} device={device['name']} "
                           f"peers_secure={len(good)}",
                  remediation="Re-apply the group management baseline "
                              "or record an approved exception.",
                  cwe="CWE-319", attack="T1040")

    # Duplicate device identities.
    by_id: Dict[str, Set[str]] = defaultdict(set)
    for device in devices:
        if device["device_id"]:
            by_id[device["device_id"].lower()].add(device["name"])
    for device_id, names in sorted(by_id.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM, "discovery.duplicate_device_identity",
              "Duplicate device identity in corpus",
              "Two corpus records carry the same device id under "
              "different names, so posture for that device may be "
              "split or double-counted.",
              subject=f"device-id:{device_id}",
              evidence="; ".join(sorted(names))[:250],
              remediation="Reconcile duplicate registry records.",
              cwe="CWE-1059")

    for device in devices:
        name, subject = device["name"], f"device:{device['key']}"
        if device["decommissioned"] and device["enabled"] is True:
            c.add(Severity.HIGH,
                  "discovery.decommissioned_device_still_enabled",
                  f"Decommissioned device {name} still enabled",
                  "A decommissioned/archived device remains enabled, "
                  "so its control surface stays reachable outside "
                  "the managed estate.",
                  subject=subject,
                  evidence=f"device={name} "
                           f"status={device['status']}",
                  remediation="Disable the device, or un-archive it "
                              "with an owner and baseline policy.",
                  cwe="CWE-862", attack="T0859")
        if not device["active"]:
            continue
        prod, critical = device["is_prod"], device["is_critical"]
        for field, check, sev, title, rem, cwe, attack, scope in \
                _PROD_CHECKS:
            if device[field] is not True:
                continue
            if scope == "prod" and not prod:
                continue
            if scope == "critical" and not critical:
                continue
            c.add(sev, check, f"{title} {name}",
                  "Posture stated in the supplied device snapshot "
                  "or its nested config export.",
                  subject=subject, evidence=f"device={name}",
                  remediation=rem, cwe=cwe, attack=attack)
        if critical and device["firmware_days"] is not None and \
                device["firmware_days"] > FIRMWARE_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_firmware_critical_device",
                  f"Stale firmware on critical device {name}",
                  "Firmware on a critical device has not been "
                  "updated within a year.",
                  subject=subject,
                  evidence=f"device={name} "
                           f"days={int(device['firmware_days'])}",
                  remediation="Apply vendor firmware updates on a "
                              "maintained cadence.",
                  cwe="CWE-1104")
        if prod and device["remote_rank"] == 2:
            c.add(Severity.HIGH,
                  "discovery.remote_access_unrestricted_prod_device",
                  f"Remote access unrestricted in prod device {name}",
                  "Vendor/remote maintenance access is unrestricted "
                  "or always-on in production, a standing path into "
                  "the OT zone.",
                  subject=subject, evidence=f"device={name}",
                  remediation="Broker remote access through an "
                              "approved jump host, time-boxed and "
                              "audited.",
                  cwe="CWE-284", attack="T0883")
        if prod and device["owner_present"] and not device["owner"]:
            c.add(Severity.MEDIUM, "discovery.ownerless_prod_device",
                  f"Prod device {name} has no owner",
                  "A production device records no owning team, so "
                  "firmware, credential and exposure changes have no "
                  "accountable holder.",
                  subject=subject, evidence=f"device={name}",
                  remediation="Assign an owning team or disable the "
                              "device.",
                  cwe="CWE-862")
        if device["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_device",
                  f"Active device {name} owned by terminated holder",
                  "The recorded owner has left, so credentials and "
                  "exceptions may be unreviewed.",
                  subject=subject, evidence=f"device={name}",
                  remediation="Reassign ownership and re-review "
                              "credentials/exceptions.",
                  cwe="CWE-613", attack="T0859")
        if critical and device["review_days"] is not None and \
                device["review_days"] > ACCESS_REVIEW_STALE_DAYS:
            c.add(Severity.MEDIUM,
                  "discovery.stale_access_review_critical_device",
                  f"Stale access review in critical device {name}",
                  "Account/remote-access review on a critical "
                  "device has not happened within a year.",
                  subject=subject,
                  evidence=f"device={name} "
                           f"days={int(device['review_days'])}",
                  remediation="Review accounts and remote access.",
                  cwe="CWE-778")

    # Device-event aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH, "discovery.device_event_unknown_device",
              f"Device event for unknown device {event['device']}",
              "Successful device-event aggregates reference a "
              "device absent from the supplied corpus: a shadow "
              "device or an unregistered controller. Aggregates "
              "are provided data, not a live probe.",
              subject=f"device:{event['key']}",
              evidence=f"device={event['device']} "
                       f"action={event['action']}",
              remediation="Register the device in the inventory or "
                          "remove it from the network.",
              cwe="CWE-862", attack="T0859")
    known = {d["key"] for d in devices}
    for event in snap["events"]:
        if event["status"] not in _SUCCESS:
            continue
        if event["key"] not in known:
            continue
        if event["actor_type"] in _ANON_ACTORS and event["control"]:
            c.add(Severity.HIGH,
                  "discovery.device_event_unauthenticated_control",
                  f"Unauthenticated control event via "
                  f"{event['device']}",
                  "Device-event aggregates show a successful "
                  "control/write action by an anonymous/guest "
                  "actor. Aggregates are provided data, not a live "
                  "probe.",
                  subject=f"device:{event['key']}",
                  evidence=f"device={event['device']} "
                           f"actor={event['actor_type']} "
                           f"action={event['action']}",
                  remediation="Require authentication for control "
                              "actions and review the event source.",
                  cwe="CWE-306", attack="T0855")

    return c.findings, _inventory(snap)


def analyze_iot_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two device corpora.

    Only regressions fire: identical snapshots and improvements are
    twin controls producing no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_by_key = {d["key"]: d for d in base["devices"]}
    cur_by_key = {d["key"]: d for d in cur["devices"]}

    newly_shared = _shared_fingerprints(cur) - \
        _shared_fingerprints(base)
    for fp in sorted(newly_shared):
        holders = sorted({name for name, _ in
                          _fingerprint_holders(cur).get(fp, [])})
        c.add(Severity.HIGH,
              "diff.credential_fingerprint_newly_shared",
              "Credential fingerprint newly shared across devices",
              "A device credential fingerprint that was unique in "
              "the baseline is now shared across devices.",
              subject=f"fingerprint:{fp[:32]}",
              evidence="; ".join(holders)[:250],
              remediation="One credential per device; rotate.",
              cwe="CWE-798", attack="T1552")

    # (field, check, severity, title, remediation, cwe, attack,
    #  prod_only) for boolean False->True regressions.
    bool_regressions = (
        ("cleartext_management", "diff.cleartext_management_introduced",
         Severity.HIGH, "Cleartext management introduced",
         "Restore HTTPS/SSH-only management.",
         "CWE-319", "T1040", False),
        ("default_credentials", "diff.default_credentials_introduced",
         Severity.CRITICAL, "Default credentials introduced",
         "Force a unique per-device credential.",
         "CWE-798", "T0812", False),
        ("auth_off", "diff.authentication_disabled_since_baseline",
         Severity.CRITICAL, "Authentication disabled since baseline",
         "Re-require authentication on management/control surfaces.",
         "CWE-306", "T0859", False),
        ("unsigned_update", "diff.unsigned_update_introduced",
         Severity.CRITICAL, "Unsigned updates introduced",
         "Require signed firmware with anti-rollback.",
         "CWE-347", "T0857", False),
        ("debug", "diff.debug_interface_enabled_since_baseline",
         Severity.HIGH, "Debug interface enabled since baseline",
         "Disable debug/factory interfaces in production.",
         "CWE-489", "T0859", False),
        ("mqtt_anonymous", "diff.mqtt_anonymous_introduced",
         Severity.HIGH, "Anonymous MQTT introduced",
         "Disable anonymous broker access; per-client ACLs.",
         "CWE-306", "T0859", False),
        ("ot_unauthenticated",
         "diff.ot_protocol_unauthenticated_introduced",
         Severity.CRITICAL, "Unauthenticated OT protocol introduced",
         "Enable protocol secure authentication/TLS.",
         "CWE-306", "T0855", False),
        ("unsegmented", "diff.segmentation_removed",
         Severity.HIGH, "Segmentation removed",
         "Restore OT zone segmentation and firewall allowlist.",
         "CWE-284", "T0883", False),
        ("upnp", "diff.upnp_port_mapping_introduced",
         Severity.HIGH, "UPnP port mapping introduced",
         "Disable UPnP IGD port mapping.",
         "CWE-284", "T0883", False),
        ("eol", "diff.firmware_support_ended_since_baseline",
         Severity.HIGH, "Firmware support ended since baseline",
         "Plan replacement or isolation; no patches will come.",
         "CWE-1104", "", False),
        ("weak_crypto", "diff.weak_crypto_introduced",
         Severity.MEDIUM, "Weak crypto introduced",
         "Restore WPA2/WPA3 and TLS 1.2+.",
         "CWE-327", "T1040", False),
        ("snmp_default", "diff.snmp_default_community_introduced",
         Severity.HIGH, "Default SNMP community introduced",
         "Use SNMPv3 authPriv or a unique community.",
         "CWE-798", "T0812", False),
    )

    for key, device in sorted(cur_by_key.items()):
        prior = base_by_key.get(key)
        if prior is None:
            continue
        name, subject = device["name"], f"device:{key}"
        if device["is_prod"] and prior["internet_exposed"] is False \
                and device["internet_exposed"] is True:
            c.add(Severity.CRITICAL,
                  "diff.internet_exposure_introduced_prod",
                  f"Internet exposure introduced in prod device "
                  f"{name}",
                  "A production device that was not internet-facing "
                  "in the baseline now is.",
                  subject=subject, evidence=f"device={name}",
                  remediation="Remove direct exposure; jump host "
                              "with allowlisting.",
                  cwe="CWE-284", attack="T0883")
        for field, check, sev, title, rem, cwe, attack, _ in \
                bool_regressions:
            if prior[field] is False and device[field] is True:
                c.add(sev, check, f"{title} in {name}",
                      "Posture regressed against the baseline "
                      "snapshot for this device.",
                      subject=subject, evidence=f"device={name}",
                      remediation=rem, cwe=cwe, attack=attack)
        if prior["remote_rank"] is not None and \
                device["remote_rank"] is not None and \
                device["remote_rank"] > prior["remote_rank"]:
            c.add(Severity.HIGH, "diff.remote_access_broadened",
                  f"Remote access broadened in {name}",
                  "Remote-access rank broadened against the "
                  "baseline snapshot for this device.",
                  subject=subject,
                  evidence=f"device={name} "
                           f"{prior['remote_rank']}->"
                           f"{device['remote_rank']}",
                  remediation="Restore baseline remote-access "
                              "restrictions.",
                  cwe="CWE-284", attack="T0883")
        was_owned = bool(prior["owner"]) and \
            prior["owner_status"] not in _TERMINATED
        now_unowned = (device["owner_present"]
                       and not device["owner"]) or \
            device["owner_status"] in _TERMINATED
        if was_owned and now_unowned:
            c.add(Severity.MEDIUM,
                  "diff.device_became_ownerless_or_terminated",
                  f"Device {name} became ownerless or "
                  f"terminated-owned",
                  "Ownership was lost between snapshots, leaving "
                  "firmware/credentials unaccountable.",
                  subject=subject, evidence=f"device={name}",
                  remediation="Assign an active owning team.",
                  cwe="CWE-862")
        if prior["decommissioned"] and prior["enabled"] is False \
                and device["decommissioned"] \
                and device["enabled"] is True:
            c.add(Severity.HIGH,
                  "diff.decommissioned_device_newly_enabled",
                  f"Decommissioned device {name} newly enabled",
                  "A decommissioned device that was disabled in the "
                  "baseline is enabled again.",
                  subject=subject, evidence=f"device={name}",
                  remediation="Disable it or un-archive with owner "
                              "and baseline policy.",
                  cwe="CWE-862", attack="T0859")
        if prior["review_days"] is not None and \
                device["review_days"] is not None and \
                prior["review_days"] <= ACCESS_REVIEW_STALE_DAYS < \
                device["review_days"]:
            c.add(Severity.MEDIUM,
                  "diff.access_review_staleness_crossed_threshold",
                  f"Access-review staleness crossed threshold in "
                  f"{name}",
                  "Account/remote-access review aged past one year "
                  "between snapshots.",
                  subject=subject,
                  evidence=f"device={name} "
                           f"days={int(device['review_days'])}",
                  remediation="Run the access review.",
                  cwe="CWE-778")

    base_shadow = {e["key"] for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if event["key"] in base_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_device_event",
              f"New shadow device event for {event['device']}",
              "Successful device-event aggregates for a device "
              "absent from the corpus appeared since the baseline: "
              "a shadow device or unregistered controller. "
              "Aggregates are provided data, not a live probe.",
              subject=f"device:{event['key']}",
              evidence=f"device={event['device']} "
                       f"action={event['action']}",
              remediation="Register the device or remove it from "
                          "the network.",
              cwe="CWE-862", attack="T0859")

    inventory = {
        "baseline": _inventory(base), "current": _inventory(cur),
        "intel_version": IOT_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }
    return c.findings, inventory
