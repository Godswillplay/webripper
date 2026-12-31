"""Physical corpus discovery + snapshot differential (Wave 17 D4 organ).

Single-export analysis (``app.physical``) scores one facility export
in isolation.  Dedicated physical-security posture tools also answer
two cross-site questions, offline, from data the operator already
holds (facility/access-control snapshot exports, badge registries,
controller inventories, badge-event aggregates):

* **Discovery** -- given a corpus of facility snapshots plus
  badge-event aggregates, discover the site/zone/door/controller
  graph inside it: restricted doors accepting clonable credentials
  or a badge alone, an uncontrolled (unlocked/no-auth) path from a
  public zone into a restricted zone, controllers sitting in public
  zones while controlling restricted doors, controller credential
  fingerprints shared across sites or between critical and
  non-critical sites, dormant/terminated/visitor badges holding
  restricted access, clearance mismatches, ownerless restricted
  controllers, doors referencing controllers absent from inventory,
  one controller carrying every restricted door at a site,
  restricted doors without camera coverage or with alarms disabled,
  fail-open/offline-grant restricted doors, uncontrolled master
  keys, wildcard access levels assigned to active badges, and
  badge events granted to unknown badges or at two sites too close
  together in time.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: new restricted access grants, visitors gaining
  restricted access, terminated badges re-enabled, door auth /
  credential / anti-passback / alarm / schedule / fail-mode /
  camera posture weakening, new shared controller credentials,
  master-key, visitor, alarm, CCTV and elevator posture weakening,
  and new shadow badge events.  Identical snapshots and
  improvements produce no findings (twin controls).

Nothing is contacted, probed or tried; credential values are never
read (only operator-supplied fingerprints, shown truncated, and
badge identifiers, shown masked).  Findings are static observations
(``tier="observed"``), never VERIFIED -- badge-event aggregates are
provided data, not a live probe by this lane.  Discovery is
corpus-seeded offline by design: it finds relationships inside
supplied snapshots/events, it does not scan a site or a controller
network, and a door/badge/controller absent from the supplied
corpus is invisible to it.  That limit is published in
``app/lane_depth.py`` alongside the D4 rating.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

PHYSICAL_INTEL_VERSION = "2026-12-31.1"
MAX_SITES = 200
MAX_ENTITIES = 20000
MAX_EVENTS = 20000

CHECK_IDS: Tuple[str, ...] = (
    "physical.discovery.weak_credential_restricted_door",
    "physical.discovery.card_only_restricted_door",
    "physical.discovery.unrestricted_path_to_restricted_zone",
    "physical.discovery.controller_in_public_zone_controls_restricted",
    "physical.discovery.controller_credential_shared_across_sites",
    "physical.discovery.controller_credential_shared_critical_noncritical",
    "physical.discovery.dormant_badge_restricted_access",
    "physical.discovery.terminated_holder_active_badge",
    "physical.discovery.visitor_badge_restricted_access",
    "physical.discovery.clearance_mismatch_restricted_access",
    "physical.discovery.orphaned_restricted_controller",
    "physical.discovery.door_unknown_controller",
    "physical.discovery.single_controller_restricted_blast_radius",
    "physical.discovery.restricted_door_no_camera_coverage",
    "physical.discovery.restricted_door_alarms_disabled",
    "physical.discovery.fail_open_restricted_door",
    "physical.discovery.master_key_uncontrolled",
    "physical.discovery.badge_event_unknown_badge_granted",
    "physical.discovery.badge_event_impossible_site_travel",
    "physical.discovery.access_level_wildcard_assigned",
    "physical.diff.new_restricted_access_grant",
    "physical.diff.new_visitor_restricted_access",
    "physical.diff.terminated_badge_reenabled",
    "physical.diff.door_auth_weakened",
    "physical.diff.weak_credential_enabled_restricted",
    "physical.diff.anti_passback_or_tailgating_disabled",
    "physical.diff.door_alarm_disabled",
    "physical.diff.door_unlocked_schedule_widened",
    "physical.diff.fail_mode_weakened",
    "physical.diff.camera_coverage_removed_restricted",
    "physical.diff.new_shared_controller_credential",
    "physical.diff.master_key_control_weakened",
    "physical.diff.visitor_policy_weakened",
    "physical.diff.alarm_monitoring_weakened",
    "physical.diff.cctv_posture_weakened",
    "physical.diff.elevator_access_widened",
    "physical.diff.new_shadow_badge_event",
)

# Own intel: credential technologies that are clonable / carry no
# secret (static UID, unencrypted prox, broken Crypto1, magstripe,
# printed barcode) vs modern diversified credentials; zone
# classification ranking; second factors that make a restricted door
# more than badge-only; badge holders who are not staff; first-party
# service/guard-tour badges whose events are expected even when a
# badge registry export omits them.
WEAK_CREDENTIALS = {
    "prox125", "125khz", "125khzprox", "prox125khz",
    "hidprox", "proxcard", "hidproxcard",
    "em4100", "em4200", "indala", "awid", "mifareclassic",
    "classic", "wiegand26", "26bit", "uidonly", "csnonly",
    "uid", "csn", "magstripe", "magneticstripe", "barcode",
    "qrcode", "printedcode",
}
STRONG_CREDENTIALS = {
    "desfireev2", "desfireev3", "desfire", "seos", "iclassse",
    "iclassseos", "mobilecredential", "blecredential",
    "nfccredential", "smartcard", "piv", "cac",
}
SECOND_FACTORS = {
    "pin", "biometric", "fingerprint", "iris", "face",
    "facialrecognition", "password", "otp", "totp",
}
ZONE_RANKS = {
    "public": 0, "lobby": 0, "unrestricted": 0, "visitor": 0,
    "internal": 1, "office": 1, "staff": 1, "general": 1,
    "controlled": 2, "secure": 2, "sensitive": 2,
    "restricted": 3, "highsecurity": 3, "datacentre": 3,
    "datacenter": 3, "serverroom": 3, "vault": 3, "lab": 3,
    "critical": 4, "crownjewel": 4, "maximum": 4,
}
RESTRICTED_RANK = 3
_VISITOR_TYPES = {"visitor", "guest", "daypass", "temporary"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_CRITICAL_SITE = {"critical", "high", "production", "prod",
                  "datacenter", "datacentre", "primary"}
_NONCRITICAL_SITE = {"low", "standard", "branch", "lab", "test",
                     "nonprod", "nonproduction", "office", "secondary"}
KNOWN_SYSTEM_BADGE_PREFIXES = (
    "system-", "system_", "guard-tour", "guardtour", "service-",
    "maintenance-system", "fire-panel", "alarm-panel",
)


def _known_system_badge(badge_id: str) -> bool:
    low = badge_id.strip().lower()
    return any(low.startswith(p) for p in KNOWN_SYSTEM_BADGE_PREFIXES)


def _mask(value: str) -> str:
    """Mask a badge/fingerprint identifier for evidence."""
    text = str(value or "")
    return text[:4] + "…" if len(text) > 4 else text


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="physical", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="LIKELY" if sev != Severity.INFO else "INFO",
        tier="observed",
        metadata={"check_id": check_id, "kind": check_id,
                  "lane": "physical", "mode_lane": "physical",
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
        check_id = f"physical.{check}"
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


def _zone_rank(value: Any) -> Optional[int]:
    token = _norm_token(value)
    if token in ZONE_RANKS:
        return ZONE_RANKS[token]
    # Compound names ("restricted-data-hall") carry their class word
    # as a separate component; substring matching would misread
    # e.g. "collaboration" as a lab.
    parts = [p for p in re.split(r"[^a-z0-9]+",
                                 str(value or "").lower()) if p]
    ranks = [ZONE_RANKS[p] for p in parts if p in ZONE_RANKS]
    return max(ranks) if ranks else None


def _credential_types(raw: Dict[str, Any]) -> Set[str]:
    out: Set[str] = set()
    for entry in _as_list(_first(
            raw, "credential_types", "credentials_accepted",
            "card_types", "credential_formats", "formats")):
        if isinstance(entry, dict):
            if _bool(_first(entry, "enabled", "active")) is False:
                continue  # listed but disabled: not accepted
            entry = _first(entry, "type", "name", "format")
        token = _norm_token(entry)
        if token:
            out.add(token)
    protocol = _norm_token(_first(raw, "reader_protocol", "protocol"))
    fmt = _norm_token(_first(raw, "reader_format", "format_bits",
                             "bit_format"))
    if protocol == "wiegand" and fmt in ("26", "26bit", "h10301"):
        out.add("wiegand26")
    if _bool(_first(raw, "uid_only", "uid_only_auth")) is True:
        out.add("uidonly")
    return out


def _auth_factors(raw: Dict[str, Any]) -> Optional[Set[str]]:
    """Explicit auth factors, or None when the export is silent."""
    factors = {_norm_token(f) for f in _str_set(_first(
        raw, "auth_factors", "factors", "authentication",
        "auth_methods"))}
    pin = _bool(_first(raw, "pin_required", "requires_pin"))
    bio = _bool(_first(raw, "biometric_required",
                       "requires_biometric"))
    if pin is True:
        factors.add("pin")
    if bio is True:
        factors.add("biometric")
    if factors:
        return factors
    if pin is False and bio is False:
        return {"card"}
    return None


def _unlocked_always(raw: Dict[str, Any]) -> bool:
    schedule = str(_first(raw, "unlocked_schedule", "schedule",
                          "door_schedule") or "").strip().lower()
    if schedule in ("24/7", "24x7", "always", "permanently",
                    "unlocked", "24h", "all_hours"):
        return True
    return _bool(_first(raw, "unlocked", "always_unlocked",
                        "free_access")) is True


def _normalise_zone(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "name", "id", "zone") or "zone").strip()
    rank = _zone_rank(_first(raw, "classification", "level",
                             "security_level", "class"))
    if rank is None:
        rank = _zone_rank(name)
    return {"name": name, "key": name.lower(), "rank": rank,
            "anti_passback": _bool(_first(
                raw, "anti_passback_required", "anti_passback"))}


def _normalise_door(raw: Dict[str, Any],
                    zones: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    door_id = str(_first(raw, "id", "door_id", "name")
                  or "door").strip()
    to_zone = str(_first(raw, "to_zone", "destination_zone", "zone",
                         "area") or "").strip()
    from_zone = str(_first(raw, "from_zone", "source_zone",
                           "entry_zone") or "").strip()
    rank = _zone_rank(_first(raw, "zone_classification",
                             "classification", "security_level"))
    if rank is None and to_zone.lower() in zones:
        rank = zones[to_zone.lower()]["rank"]
    if rank is None:
        rank = _zone_rank(to_zone)
    alarms = raw.get("alarms") if isinstance(raw.get("alarms"),
                                             dict) else {}

    def alarm(*keys: str) -> Optional[bool]:
        value = _bool(_first(raw, *keys))
        if value is None:
            value = _bool(_first(alarms, *keys))
        return value

    cameras = _first(raw, "camera_coverage", "cameras",
                     "cctv_coverage")
    if isinstance(cameras, (list, tuple)):
        camera_coverage: Optional[bool] = bool(cameras)
    else:
        camera_coverage = _bool(cameras)
    fail_mode = _norm_token(_first(raw, "fail_mode", "locking_mode"))
    offline = _norm_token(_first(raw, "offline_behavior",
                                 "offline_behaviour",
                                 "offline_mode"))
    return {
        "id": door_id, "key": door_id.lower(),
        "to_zone": to_zone, "from_zone": from_zone, "rank": rank,
        "controller_id": str(_first(
            raw, "controller_id", "controller", "panel_id")
            or "").strip(),
        "credential_types": _credential_types(raw),
        "auth_factors": _auth_factors(raw),
        "anti_passback": _bool(_first(raw, "anti_passback")),
        "forced_alarm": alarm("door_forced_alarm", "forced_alarm",
                              "forced_door_alarm"),
        "held_alarm": alarm("door_held_alarm", "held_alarm",
                            "propped_alarm"),
        "tamper_alarm": alarm("tamper_alarm", "tamper"),
        "unlocked_always": _unlocked_always(raw),
        "schedule": str(_first(raw, "unlocked_schedule", "schedule")
                        or ""),
        "fail_open": fail_mode in ("failopen", "failunlocked")
        or offline in ("grant", "grantaccess", "allow", "unlock",
                       "failopen"),
        "camera_coverage": camera_coverage,
        "egress_only": _bool(_first(raw, "egress_only",
                                    "exit_only")) is True,
    }


def _normalise_controller(raw: Dict[str, Any]) -> Dict[str, Any]:
    cid = str(_first(raw, "id", "controller_id", "name")
              or "controller").strip()
    owners_present = any(k in raw for k in ("owner", "owners",
                                            "admin_owner"))
    owners = {o.lower() for o in _str_set(
        _first(raw, "owners", "owner", "admin_owner"))}
    return {
        "id": cid, "key": cid.lower(),
        "zone": str(_first(raw, "zone", "location_zone",
                           "location") or "").strip(),
        "zone_rank": _zone_rank(_first(
            raw, "zone_classification", "classification"))
        if _first(raw, "zone_classification",
                  "classification") else None,
        "owners": owners, "owners_present": owners_present,
        "doors": {d.lower() for d in _str_set(
            _first(raw, "doors", "door_ids", "controlled_doors"))},
        "fingerprint": str(_first(
            raw, "credential_fingerprint", "fingerprint",
            "key_fingerprint", "credential_hash") or "").lower(),
        "active": _bool(_first(raw, "active", "enabled"))
        is not False,
    }


def _normalise_badge(raw: Dict[str, Any]) -> Dict[str, Any]:
    badge_id = str(_first(raw, "id", "badge_id", "credential_id",
                          "card_id") or "").strip()
    status = str(_first(raw, "status", "badge_status")
                 or "active").strip().lower()
    active = status in ("active", "enabled", "valid") and \
        _bool(_first(raw, "active", "enabled")) is not False and \
        _bool(raw.get("revoked")) is not True and \
        _bool(raw.get("expired")) is not True
    holder_status = _norm_token(_first(
        raw, "holder_status", "employment_status", "holder_state"))
    last_used = _num(_first(raw, "last_used_days_ago",
                            "days_since_use", "idle_days"))
    return {
        "id": badge_id, "key": badge_id.lower(),
        "holder": str(_first(raw, "holder", "holder_name", "name",
                             "employee") or "").strip(),
        "holder_type": _norm_token(_first(
            raw, "holder_type", "type", "badge_type")),
        "holder_status": holder_status,
        "terminated": holder_status in _TERMINATED,
        "active": active, "status": status,
        "zones": {z.lower() for z in _str_set(
            _first(raw, "zones", "zone_access", "areas"))},
        "access_levels": {a.lower() for a in _str_set(
            _first(raw, "access_levels", "access_level", "groups"))},
        "clearance_rank": _zone_rank(_first(
            raw, "clearance", "clearance_level", "holder_clearance")),
        "last_used_days": last_used,
        "never_used": _bool(_first(raw, "never_used",
                                   "never_presented")) is True,
        "emergency": _bool(_first(raw, "emergency", "break_glass",
                                  "is_emergency")) is True,
    }


def _normalise_settings(raw: Dict[str, Any]) -> Dict[str, Any]:
    src: Dict[str, Any] = {}
    for section in ("settings", "policies", "facility_settings"):
        if isinstance(raw.get(section), dict):
            src.update(raw[section])
    for key, value in raw.items():
        if isinstance(value, dict):
            for sub_key, sub_value in value.items():
                src.setdefault(f"{key}_{sub_key}", sub_value)
        src.setdefault(key, value)

    def flag(*keys: str) -> Optional[bool]:
        return _bool(_first(src, *keys))

    def section_flag(section: str, *keys: str) -> Optional[bool]:
        value = flag(*keys)
        if value is None and isinstance(raw.get(section), dict):
            value = _bool(_first(raw[section], *keys))
        return value

    alarm_paths = str(_first(src, "alarm_communication_paths",
                             "alarm_signalling",
                             "alarm_communication") or "").lower()
    cctv_retention = _num(_first(src, "cctv_retention_days",
                                 "retention_days"))
    if cctv_retention is None and isinstance(raw.get("cctv"), dict):
        cctv_retention = _num(_first(raw["cctv"], "retention_days",
                                     "retention"))
    return {
        "visitor_id_verification": section_flag(
            "visitor", "visitor_id_verification",
            "id_verification", "id_required"),
        "visitor_escort": section_flag(
            "visitor", "visitor_escort_required", "escort_required",
            "escort"),
        "visitor_approval": section_flag(
            "visitor", "visitor_approval_required",
            "approval_required", "pre_registration"),
        "visitor_badge_expiry_hours": _num(_first(
            src, "visitor_badge_expiry_hours",
            "visitor_badge_valid_hours")),
        "alarm_monitoring": section_flag(
            "alarm", "alarm_monitoring", "central_monitoring",
            "monitoring"),
        "alarm_single_path": bool(alarm_paths) and any(
            word in alarm_paths for word in
            ("single", "pstn_only", "one_path", "no_backup")),
        "alarm_paths_present": bool(alarm_paths),
        "alarm_zone_bypassed": section_flag(
            "alarm", "alarm_zone_bypassed", "zone_bypassed",
            "zones_bypassed"),
        "cctv_recording": section_flag(
            "cctv", "cctv_recording", "recording"),
        "cctv_tamper": section_flag(
            "cctv", "cctv_tamper_detection", "tamper_detection"),
        "cctv_encryption": section_flag(
            "cctv", "cctv_encryption", "footage_encryption",
            "encryption"),
        "cctv_anonymous": section_flag(
            "cctv", "cctv_anonymous_viewing", "anonymous_viewing",
            "anonymous"),
        "cctv_public": section_flag(
            "cctv", "cctv_public_exposure", "public_exposure",
            "internet_exposed"),
        "cctv_retention_days": cctv_retention,
        "tailgating_controls": flag(
            "tailgating_controls", "anti_tailgating",
            "anti_tailgating_controls"),
        "key_cabinet_locked": section_flag(
            "key_management", "key_cabinet_locked", "cabinet_locked"),
        "key_inventory": section_flag(
            "key_management", "key_inventory_maintained",
            "inventory_maintained", "key_inventory"),
        "elevator_badge_required": section_flag(
            "elevator", "elevator_badge_required", "badge_required",
            "access_control"),
        "elevator_restricted_floors": bool(_str_set(_first(
            src, "elevator_restricted_floors", "restricted_floors"))),
    }


def _normalise_site(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = str(_first(raw, "site", "site_id", "id", "name")
               or "site").strip()
    criticality = _norm_token(_first(raw, "criticality",
                                     "environment", "env",
                                     "site_type"))
    zones = {}
    for entry in _dicts(_first(raw, "zones", "areas")):
        zone = _normalise_zone(entry)
        zones[zone["key"]] = zone
    doors = {}
    for entry in _dicts(_first(raw, "doors", "entries",
                               "access_points"))[:MAX_ENTITIES]:
        door = _normalise_door(entry, zones)
        doors[door["key"]] = door
        # A door may be the only place its destination zone appears.
        if door["to_zone"] and door["to_zone"].lower() not in zones:
            zones[door["to_zone"].lower()] = {
                "name": door["to_zone"],
                "key": door["to_zone"].lower(),
                "rank": door["rank"], "anti_passback": None}
        if door["from_zone"] and \
                door["from_zone"].lower() not in zones:
            zones[door["from_zone"].lower()] = {
                "name": door["from_zone"],
                "key": door["from_zone"].lower(),
                "rank": _zone_rank(door["from_zone"]),
                "anti_passback": None}
    controllers = {}
    for entry in _dicts(_first(raw, "controllers", "panels",
                               "access_controllers")):
        controller = _normalise_controller(entry)
        if controller["zone_rank"] is None and controller["zone"]:
            zone = zones.get(controller["zone"].lower())
            controller["zone_rank"] = zone["rank"] if zone else \
                _zone_rank(controller["zone"])
        controllers[controller["key"]] = controller
    # Door -> controller edges, from either side of the export.
    for door in doors.values():
        controller = controllers.get(door["controller_id"].lower())
        if controller is not None:
            controller["doors"].add(door["key"])
    for controller in controllers.values():
        for door_key in list(controller["doors"]):
            if door_key in doors and \
                    not doors[door_key]["controller_id"]:
                doors[door_key]["controller_id"] = controller["id"]
    access_levels = {}
    for entry in _dicts(_first(raw, "access_levels",
                               "access_groups")):
        level_name = str(_first(entry, "name", "id")
                         or "level").strip()
        access_levels[level_name.lower()] = {
            "name": level_name,
            "zones": {z.lower() for z in _str_set(
                _first(entry, "zones", "areas", "zone_access"))},
        }
    badges = {}
    for entry in _dicts(_first(raw, "badges", "credentials",
                               "cards"))[:MAX_ENTITIES]:
        badge = _normalise_badge(entry)
        if badge["key"]:
            badges[badge["key"]] = badge
    master_keys = []
    for entry in _dicts(_first(raw, "master_keys", "keys",
                               "physical_keys")):
        master_keys.append({
            "id": str(_first(entry, "id", "key_id", "name")
                      or "key").strip(),
            "holder": str(_first(entry, "holder", "holder_name")
                          or "").strip(),
            "terminated": _norm_token(_first(
                entry, "holder_status", "employment_status"))
            in _TERMINATED,
            "active": _bool(_first(entry, "active", "issued"))
            is not False and _bool(entry.get("returned")) is not True,
            "copies_issued": _num(_first(entry, "copies_issued",
                                         "copies")),
            "copies_accounted": _num(_first(
                entry, "copies_accounted", "accounted_copies",
                "copies_tracked")),
            "copying_unrestricted": _bool(_first(
                entry, "copying_unrestricted",
                "unrestricted_copying")) is True,
            "zones": {z.lower() for z in _str_set(
                _first(entry, "zones", "areas"))},
        })
    return {
        "name": name, "key": name.lower(),
        "critical": criticality in _CRITICAL_SITE,
        "noncritical": criticality in _NONCRITICAL_SITE,
        "zones": zones, "doors": doors, "controllers": controllers,
        "access_levels": access_levels, "badges": badges,
        "master_keys": master_keys,
        "settings": _normalise_settings(raw),
    }


def _badge_zone_keys(site: Dict[str, Any],
                     badge: Dict[str, Any]) -> Set[str]:
    zones = set(badge["zones"])
    for level_key in badge["access_levels"]:
        level = site["access_levels"].get(level_key)
        if level:
            zones.update(level["zones"])
    return zones


def _badge_restricted_zones(site: Dict[str, Any],
                            badge: Dict[str, Any]) -> Set[str]:
    out = set()
    for zone_key in _badge_zone_keys(site, badge):
        if zone_key in ("*", "all", "all_zones", "allzones"):
            if any((z["rank"] or 0) >= RESTRICTED_RANK
                   for z in site["zones"].values()):
                out.add(zone_key)
            continue
        zone = site["zones"].get(zone_key)
        rank = zone["rank"] if zone else _zone_rank(zone_key)
        if rank is not None and rank >= RESTRICTED_RANK:
            out.add(zone_key)
    return out


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    result = str(_first(entry, "result", "outcome", "decision")
                 or "granted").strip().lower()
    granted = result in ("granted", "grant", "allowed", "allow",
                         "success", "accepted", "opened")
    if _bool(entry.get("granted")) is True:
        granted = True
    if _bool(entry.get("granted")) is False:
        granted = False
    minutes = _num(_first(entry, "minutes_ago", "time_minutes_ago",
                          "timestamp_minutes", "minutes",
                          "epoch_minutes"))
    return {
        "badge_id": str(_first(entry, "badge_id", "badge",
                               "credential_id", "card_id")
                        or "").strip(),
        "holder": str(_first(entry, "holder", "holder_name")
                      or "").strip(),
        "holder_status": _norm_token(_first(entry, "holder_status",
                                            "employment_status")),
        "site": str(entry.get("site") or "").strip(),
        "door": str(_first(entry, "door", "door_id") or "").strip(),
        "zone": str(entry.get("zone") or "").strip(),
        "granted": granted, "minutes": minutes,
        "count": _num(entry.get("count")) or 1,
    }


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    """Snapshot -> {sites, events, events_present}."""
    sites_raw: List[Dict[str, Any]] = []
    events_raw: List[Any] = []
    events_present = False
    if isinstance(data, (list, tuple)):
        sites_raw = _dicts(list(data))
    elif isinstance(data, dict):
        sites = _first(data, "sites", "facility_corpus",
                       "facility_snapshots", "site_corpus", "corpus")
        if isinstance(sites, list):
            sites_raw = _dicts(sites)
        elif any(k in data for k in ("doors", "zones", "badges",
                                     "controllers", "site",
                                     "site_id")):
            sites_raw = [data]
        for key in ("badge_events", "access_events",
                    "badge_event_aggregates", "access_logs"):
            if key in data:
                events_present = True
                events_raw = _as_list(data.get(key))
                break
        if sites_raw and not events_present:
            for site in sites_raw:
                for key in ("badge_events", "access_events"):
                    if key in site:
                        events_present = True
                        events_raw.extend(_as_list(site.get(key)))
    return {
        "sites": [_normalise_site(s) for s in sites_raw[:MAX_SITES]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]
                   if isinstance(e, dict)],
        "events_present": events_present,
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    sites = snap["sites"]
    return {
        "sites": len(sites),
        "zones": sum(len(s["zones"]) for s in sites),
        "doors": sum(len(s["doors"]) for s in sites),
        "restricted_doors": sum(
            1 for s in sites for d in s["doors"].values()
            if (d["rank"] or 0) >= RESTRICTED_RANK),
        "controllers": sum(len(s["controllers"]) for s in sites),
        "badges": sum(len(s["badges"]) for s in sites),
        "badge_events": len(snap["events"]),
        "intel_version": PHYSICAL_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _restricted_doors(site: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [d for d in site["doors"].values()
            if (d["rank"] or 0) >= RESTRICTED_RANK
            and not d["egress_only"]]


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_physical_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over facility snapshots + events.

    ``corpus`` is a list of site snapshots (or a snapshot dict with
    ``sites``); ``events`` is badge-event aggregates.  Returns
    (findings, inventory).  Nothing is contacted or probed.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    sites = snap["sites"]
    c = _Collector()

    # Controller credential fingerprint -> {(site, criticality, id)}
    cred_map: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
    for site in sites:
        kind = ("critical" if site["critical"] else
                "noncritical" if site["noncritical"] else "unknown")
        for controller in site["controllers"].values():
            if controller["fingerprint"] and controller["active"]:
                cred_map[controller["fingerprint"]].add(
                    (site["name"], kind, controller["id"]))
    for fingerprint, holders in sorted(cred_map.items()):
        site_names = {h[0] for h in holders}
        kinds = {h[1] for h in holders}
        subject = f"cred:{fingerprint[:8]}"
        evidence = "; ".join(sorted(
            f"{s}/{k}/{i}" for s, k, i in holders))[:300]
        if len(site_names) >= 2:
            c.add(Severity.HIGH,
                  "discovery.controller_credential_shared_across_sites",
                  "Controller credential fingerprint present at "
                  f"multiple sites ({', '.join(sorted(site_names))})",
                  "The same access-controller credential fingerprint "
                  "is active at more than one site, so one leak "
                  "compromises every site holding it.",
                  subject=subject, evidence=evidence,
                  remediation="Issue per-site controller credentials "
                              "and rotate the shared one everywhere.",
                  cwe="CWE-321")
        if "critical" in kinds and "noncritical" in kinds:
            c.add(Severity.HIGH,
                  "discovery.controller_credential_shared_"
                  "critical_noncritical",
                  "Critical-site controller credential also present "
                  "at a non-critical site",
                  "The same controller credential fingerprint is "
                  "active at a critical site and a non-critical "
                  "site, where physical and monitoring controls "
                  "are weaker.",
                  subject=subject, evidence=evidence,
                  remediation="Separate credentials per site "
                              "criticality; rotate the critical "
                              "site's credential.",
                  cwe="CWE-321")

    all_badges: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]] = {}
    for site in sites:
        sname = site["name"]
        restricted = _restricted_doors(site)
        restricted_keys = {d["key"] for d in restricted}

        for door in restricted:
            subject = f"{sname}:{door['key']}"
            weak = door["credential_types"] & WEAK_CREDENTIALS
            if weak:
                c.add(Severity.HIGH,
                      "discovery.weak_credential_restricted_door",
                      f"Restricted door accepts clonable credential: "
                      f"{door['id']} ({sname})",
                      "A door into a restricted/critical zone "
                      "accepts a credential technology with no "
                      "secret (static UID / unencrypted prox / "
                      "broken cipher), so a cloned badge opens it.",
                      subject=subject,
                      evidence=f"door={door['id']} "
                               f"zone={door['to_zone']} "
                               f"credentials={','.join(sorted(weak))}",
                      remediation="Require diversified modern "
                                  "credentials (DESFire EV3/SEOS) "
                                  "on restricted doors; disable "
                                  "legacy formats.",
                      cwe="CWE-798")
            factors = door["auth_factors"]
            if factors is not None and \
                    not (factors & SECOND_FACTORS):
                c.add(Severity.HIGH,
                      "discovery.card_only_restricted_door",
                      f"Restricted door is badge-only: {door['id']} "
                      f"({sname})",
                      "A door into a restricted/critical zone "
                      "requires a badge alone with no PIN or "
                      "biometric second factor, so a stolen or "
                      "cloned badge is sufficient.",
                      subject=subject,
                      evidence=f"door={door['id']} "
                               f"zone={door['to_zone']} "
                               f"factors={','.join(sorted(factors))}",
                      remediation="Require card+PIN or biometric "
                                  "at restricted doors.",
                      cwe="CWE-862")
            if door["camera_coverage"] is False:
                c.add(Severity.MEDIUM,
                      "discovery.restricted_door_no_camera_coverage",
                      f"Restricted door without camera coverage: "
                      f"{door['id']} ({sname})",
                      "A door into a restricted/critical zone has "
                      "no camera coverage in the supplied "
                      "inventory, so entry there is unrecorded.",
                      subject=subject,
                      evidence=f"door={door['id']} "
                               f"zone={door['to_zone']}",
                      remediation="Cover restricted doors with "
                                  "recorded CCTV and alert on "
                                  "camera failure.",
                      cwe="CWE-693")
            disabled_alarms = [name for name, value in (
                ("forced", door["forced_alarm"]),
                ("held", door["held_alarm"]),
                ("tamper", door["tamper_alarm"])) if value is False]
            if disabled_alarms:
                c.add(Severity.MEDIUM,
                      "discovery.restricted_door_alarms_disabled",
                      f"Restricted door alarms disabled: "
                      f"{door['id']} ({sname})",
                      "Door-forced/held/tamper alarms are disabled "
                      "on a restricted door, so forced or propped "
                      "entry raises no alarm.",
                      subject=subject,
                      evidence=f"door={door['id']} "
                               f"disabled={','.join(disabled_alarms)}",
                      remediation="Enable forced/held/tamper alarms "
                                  "on restricted doors.",
                      cwe="CWE-693")
            if door["fail_open"]:
                c.add(Severity.HIGH,
                      "discovery.fail_open_restricted_door",
                      f"Restricted door fails open / grants offline: "
                      f"{door['id']} ({sname})",
                      "A restricted door unlocks on failure or "
                      "grants access while its controller is "
                      "offline, so disconnecting it can open the "
                      "zone.",
                      subject=subject,
                      evidence=f"door={door['id']} "
                               f"zone={door['to_zone']}",
                      remediation="Fail secure (with code-compliant "
                                  "egress) and deny offline at "
                                  "restricted doors.",
                      cwe="CWE-862")
            if door["controller_id"] and site["controllers"] and \
                    door["controller_id"].lower() not in \
                    site["controllers"]:
                c.add(Severity.MEDIUM,
                      "discovery.door_unknown_controller",
                      f"Door references unknown controller: "
                      f"{door['id']} ({sname})",
                      "A restricted door is configured on a "
                      "controller absent from the site inventory, "
                      "so that controller is unmanaged/unknown.",
                      subject=subject,
                      evidence=f"door={door['id']} controller="
                               f"{door['controller_id']}",
                      remediation="Inventory and harden the "
                                  "controller or move the door to "
                                  "a managed one.",
                      cwe="CWE-1059")

        # Uncontrolled path: public zone -> ... -> restricted zone
        # through doors that need no credential at all.
        edges: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        for door in site["doors"].values():
            if door["egress_only"] or not door["from_zone"] or \
                    not door["to_zone"]:
                continue
            factors = door["auth_factors"]
            uncontrolled = door["unlocked_always"] or \
                (factors is not None and factors <= {"none", ""})
            if uncontrolled:
                edges[door["from_zone"].lower()].append(
                    (door["to_zone"].lower(), door["id"]))
        starts = [z for z in site["zones"].values()
                  if z["rank"] == 0]
        for start in starts:
            queue = deque([(start["key"], [start["name"]], [])])
            seen = {start["key"]}
            while queue:
                node, path, door_path = queue.popleft()
                zone = site["zones"].get(node)
                if zone and (zone["rank"] or 0) >= RESTRICTED_RANK \
                        and door_path:
                    c.add(Severity.CRITICAL,
                          "discovery.unrestricted_path_to_"
                          "restricted_zone",
                          f"Uncontrolled path from public zone to "
                          f"restricted zone at {sname}: "
                          f"{' -> '.join(path)}",
                          "Unlocked/no-auth doors form a path from "
                          "a public zone into a restricted/critical "
                          "zone, so no credential is needed to "
                          "reach it.",
                          subject=f"{sname}:{start['key']}->{node}",
                          evidence="doors=" + ",".join(door_path),
                          remediation="Lock/badge every door on the "
                                      "path; add a controlled "
                                      "checkpoint before the "
                                      "restricted zone.",
                          cwe="CWE-862")
                    continue
                for nxt, door_id in edges.get(node, []):
                    if nxt not in seen:
                        seen.add(nxt)
                        nxt_zone = site["zones"].get(nxt)
                        queue.append((
                            nxt,
                            path + [nxt_zone["name"] if nxt_zone
                                    else nxt],
                            door_path + [door_id]))

        for controller in site["controllers"].values():
            controlled_restricted = controller["doors"] & \
                restricted_keys
            if not controlled_restricted:
                continue
            subject = f"{sname}:{controller['key']}"
            if controller["zone_rank"] == 0:
                c.add(Severity.HIGH,
                      "discovery.controller_in_public_zone_"
                      "controls_restricted",
                      f"Controller in public zone controls "
                      f"restricted doors: {controller['id']} "
                      f"({sname})",
                      "An access controller physically located in "
                      "a public zone controls restricted doors, so "
                      "anyone can reach and tamper with it.",
                      subject=subject,
                      evidence=f"controller={controller['id']} "
                               f"zone={controller['zone']} "
                               f"restricted_doors="
                               f"{len(controlled_restricted)}",
                      remediation="Move controllers into controlled/"
                                  "restricted rooms with tamper "
                                  "alarms.",
                      cwe="CWE-862")
            if controller["owners_present"] and \
                    not controller["owners"]:
                c.add(Severity.MEDIUM,
                      "discovery.orphaned_restricted_controller",
                      f"Restricted-door controller has no owner: "
                      f"{controller['id']} ({sname})",
                      "A controller managing restricted doors has "
                      "no recorded owner, so patching, credential "
                      "rotation and review have no accountable "
                      "holder.",
                      subject=subject,
                      evidence=f"controller={controller['id']} "
                               f"restricted_doors="
                               f"{len(controlled_restricted)}",
                      remediation="Assign an owner or retire the "
                                  "controller.",
                      cwe="CWE-862")
            if len(restricted) >= 3 and \
                    controlled_restricted == restricted_keys:
                c.add(Severity.MEDIUM,
                      "discovery.single_controller_restricted_"
                      "blast_radius",
                      f"One controller carries every restricted "
                      f"door at {sname}: {controller['id']}",
                      "A single controller manages all restricted "
                      "doors at the site, so its compromise or "
                      "failure exposes the whole restricted area.",
                      subject=subject,
                      evidence=f"controller={controller['id']} "
                               f"restricted_doors={len(restricted)}",
                      remediation="Split restricted doors across "
                                  "controllers; harden and monitor "
                                  "the choke point.",
                      cwe="CWE-693")

        for badge in site["badges"].values():
            all_badges.setdefault(badge["key"], (site, badge))
            if not badge["active"]:
                continue
            restricted_zones = _badge_restricted_zones(site, badge)
            subject = f"{sname}:{badge['key']}"
            holder = badge["holder"] or _mask(badge["id"])
            if badge["terminated"]:
                c.add(Severity.HIGH,
                      "discovery.terminated_holder_active_badge",
                      f"Active badge for terminated holder: "
                      f"{holder} ({sname})",
                      "A badge belonging to a terminated/leaver "
                      "holder is still active in the supplied "
                      "registry.",
                      subject=subject,
                      evidence=f"badge={_mask(badge['id'])} "
                               f"holder={holder}",
                      remediation="Revoke the badge immediately and "
                                  "audit its recent use.",
                      cwe="CWE-613")
            if not restricted_zones:
                continue
            dormant = badge["never_used"] or (
                badge["last_used_days"] is not None
                and badge["last_used_days"] > 90)
            if dormant and not badge["emergency"]:
                c.add(Severity.MEDIUM,
                      "discovery.dormant_badge_restricted_access",
                      f"Dormant badge holds restricted access: "
                      f"{holder} ({sname})",
                      "An active badge unused for over 90 days "
                      "(or never used) still opens restricted "
                      "zones.",
                      subject=subject,
                      evidence=f"badge={_mask(badge['id'])} "
                               f"zones={','.join(sorted(restricted_zones))}",
                      remediation="Disable dormant badges; "
                                  "re-issue on demonstrated need.",
                      cwe="CWE-613")
            if badge["holder_type"] in _VISITOR_TYPES:
                c.add(Severity.HIGH,
                      "discovery.visitor_badge_restricted_access",
                      f"Visitor badge holds restricted access: "
                      f"{holder} ({sname})",
                      "A visitor/guest badge can open restricted/"
                      "critical zones in the supplied registry.",
                      subject=subject,
                      evidence=f"badge={_mask(badge['id'])} "
                               f"zones={','.join(sorted(restricted_zones))}",
                      remediation="Visitors get public/internal "
                                  "zones only, escorted, expiring "
                                  "same-day.",
                      cwe="CWE-862")
            if badge["clearance_rank"] is not None:
                zone_ranks = []
                for zone_key in restricted_zones:
                    zone = site["zones"].get(zone_key)
                    rank = zone["rank"] if zone else \
                        _zone_rank(zone_key)
                    if rank is not None:
                        zone_ranks.append(rank)
                if zone_ranks and badge["clearance_rank"] < \
                        max(zone_ranks):
                    c.add(Severity.HIGH,
                          "discovery.clearance_mismatch_"
                          "restricted_access",
                          f"Badge clearance below zone "
                          f"classification: {holder} ({sname})",
                          "A badge holder's clearance is lower "
                          "than the classification of a restricted "
                          "zone the badge opens.",
                          subject=subject,
                          evidence=f"badge={_mask(badge['id'])} "
                                   f"zones={','.join(sorted(restricted_zones))}",
                          remediation="Remove the access or raise "
                                      "clearance through vetting.",
                          cwe="CWE-732")
            for level_key in badge["access_levels"]:
                level = site["access_levels"].get(level_key)
                if level and level["zones"] & \
                        {"*", "all", "all_zones", "allzones"}:
                    c.add(Severity.HIGH,
                          "discovery.access_level_wildcard_assigned",
                          f"Wildcard access level assigned to "
                          f"active badge: {holder} ({sname})",
                          "An all-zones/wildcard access level is "
                          "assigned to an active badge at a site "
                          "with restricted zones.",
                          subject=f"{subject}:{level_key}",
                          evidence=f"badge={_mask(badge['id'])} "
                                   f"level={level['name']}",
                          remediation="Replace wildcard levels with "
                                      "least-privilege zone sets.",
                          cwe="CWE-732")

        for key in site["master_keys"]:
            if not key["active"]:
                continue
            unaccounted = key["copies_issued"] is not None and \
                key["copies_accounted"] is not None and \
                key["copies_issued"] > key["copies_accounted"]
            restricted_key = any(
                (site["zones"].get(z, {}).get("rank") or
                 _zone_rank(z) or 0) >= RESTRICTED_RANK
                for z in key["zones"]) or \
                bool(key["zones"] & {"*", "all", "all_zones"})
            if key["terminated"] or unaccounted or (
                    key["copying_unrestricted"] and restricted_key):
                reason = ("holder terminated" if key["terminated"]
                          else "copies unaccounted" if unaccounted
                          else "copying unrestricted")
                c.add(Severity.HIGH,
                      "discovery.master_key_uncontrolled",
                      f"Master key uncontrolled ({reason}): "
                      f"{key['id']} ({sname})",
                      "A master key is held by a terminated "
                      "holder, has unaccounted copies, or can be "
                      "copied without restriction for restricted "
                      "zones.",
                      subject=f"{sname}:{key['id'].lower()}",
                      evidence=f"key={key['id']} reason={reason}",
                      remediation="Recover/rekey, account for every "
                                  "copy, restrict copying to "
                                  "logged requests.",
                      cwe="CWE-862")

    # Badge-event aggregates (provided data, never VERIFIED).
    granted_by_badge: Dict[str, List[Dict[str, Any]]] = \
        defaultdict(list)
    for event in snap["events"]:
        if not event["granted"] or not event["badge_id"]:
            continue
        granted_by_badge[event["badge_id"].lower()].append(event)
        known = all_badges.get(event["badge_id"].lower())
        if known is None and not _known_system_badge(event["badge_id"]):
            c.add(Severity.MEDIUM,
                  "discovery.badge_event_unknown_badge_granted",
                  f"Badge event granted to unknown badge: "
                  f"{_mask(event['badge_id'])}",
                  "Badge-event aggregates show access granted to "
                  "a badge absent from the supplied registry.",
                  subject=event["badge_id"].lower(),
                  evidence=f"site={event['site'] or '-'} "
                           f"door={event['door'] or '-'} "
                           f"count={int(event['count'])}",
                  remediation="Identify/revoke the badge or "
                              "complete the registry export.",
                  cwe="CWE-862")
        terminated_event = event["holder_status"] in _TERMINATED or \
            (known is not None and known[1]["terminated"])
        if terminated_event:
            c.add(Severity.HIGH,
                  "discovery.terminated_holder_active_badge",
                  f"Badge event granted to terminated holder: "
                  f"{event['holder'] or _mask(event['badge_id'])}",
                  "Badge-event aggregates show access granted to "
                  "a terminated/leaver holder.",
                  subject=f"event:{event['badge_id'].lower()}",
                  evidence=f"site={event['site'] or '-'} "
                           f"door={event['door'] or '-'} "
                           f"count={int(event['count'])}",
                  remediation="Revoke the badge immediately and "
                              "audit its recent use.",
                  cwe="CWE-613")
    for badge_key, events in granted_by_badge.items():
        timed = [e for e in events if e["minutes"] is not None
                 and e["site"]]
        for i, first in enumerate(timed):
            for second in timed[i + 1:]:
                if first["site"].lower() == second["site"].lower():
                    continue
                if abs(first["minutes"] - second["minutes"]) < 60:
                    c.add(Severity.HIGH,
                          "discovery.badge_event_impossible_"
                          "site_travel",
                          f"Badge granted at two sites within an "
                          f"hour: {_mask(first['badge_id'])} "
                          f"({first['site']} / {second['site']})",
                          "The same badge was granted at two "
                          "different sites too close together in "
                          "time, indicating a cloned/shared badge "
                          "or a faulty aggregate.",
                          subject=badge_key,
                          evidence=f"sites={first['site']},"
                                   f"{second['site']} "
                                   f"delta_minutes="
                                   f"{abs(first['minutes'] - second['minutes']):g}",
                          remediation="Investigate for badge "
                                      "cloning/sharing; re-issue "
                                      "with a modern credential.",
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

def _site_map(snap: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {s["key"]: s for s in snap["sites"]}


def _shared_fingerprints(snap: Dict[str, Any]) -> Set[str]:
    holders: Dict[str, Set[str]] = defaultdict(set)
    for site in snap["sites"]:
        for controller in site["controllers"].values():
            if controller["fingerprint"] and controller["active"]:
                holders[controller["fingerprint"]].add(site["key"])
    return {fp for fp, site_keys in holders.items()
            if len(site_keys) >= 2}


def analyze_physical_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two facility corpora.

    Only regressions fire: identical snapshots, improvements and
    benign growth (a new site, a new internal door/badge) produce
    no findings.  Returns (findings, summary).
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_sites = _site_map(base)
    cur_sites = _site_map(cur)

    for site_key in sorted(base_sites.keys() & cur_sites.keys()):
        old, new = base_sites[site_key], cur_sites[site_key]
        sname = new["name"]

        # -- badges -------------------------------------------------
        for badge_key, badge in sorted(new["badges"].items()):
            if not badge["active"]:
                continue
            subject = f"{sname}:{badge_key}"
            holder = badge["holder"] or _mask(badge["id"])
            previous = old["badges"].get(badge_key)
            new_restricted = _badge_restricted_zones(new, badge)
            old_restricted = _badge_restricted_zones(
                old, previous) if previous else set()
            gained = new_restricted - old_restricted
            if previous is not None and not previous["active"] \
                    and badge["terminated"]:
                c.add(Severity.HIGH,
                      "diff.terminated_badge_reenabled",
                      f"Terminated holder's badge re-enabled: "
                      f"{holder} ({sname})",
                      "A disabled badge belonging to a terminated "
                      "holder is active again since the baseline.",
                      subject=subject,
                      evidence=f"badge={_mask(badge['id'])}",
                      remediation="Revoke it and audit who "
                                  "re-enabled it.",
                      cwe="CWE-613")
                continue
            if not gained:
                continue
            if badge["holder_type"] in _VISITOR_TYPES:
                c.add(Severity.HIGH,
                      "diff.new_visitor_restricted_access",
                      f"Visitor badge gained restricted access: "
                      f"{holder} ({sname})",
                      "A visitor/guest badge gained access to a "
                      "restricted/critical zone since the baseline.",
                      subject=subject,
                      evidence=f"badge={_mask(badge['id'])} "
                               f"zones={','.join(sorted(gained))}",
                      remediation="Remove restricted zones from "
                                  "visitor badges.",
                      cwe="CWE-862")
            else:
                c.add(Severity.HIGH,
                      "diff.new_restricted_access_grant",
                      f"New restricted access grant: {holder} "
                      f"({sname})",
                      "A badge gained access to a restricted/"
                      "critical zone since the baseline snapshot.",
                      subject=subject,
                      evidence=f"badge={_mask(badge['id'])} "
                               f"zones={','.join(sorted(gained))}",
                      remediation="Confirm approval and expiry for "
                                  "the new grant.",
                      cwe="CWE-732")

        # -- doors --------------------------------------------------
        for door_key, door in sorted(new["doors"].items()):
            if (door["rank"] or 0) < RESTRICTED_RANK or \
                    door["egress_only"]:
                continue
            previous = old["doors"].get(door_key)
            subject = f"{sname}:{door_key}"
            evidence = f"door={door['id']} zone={door['to_zone']}"
            weak_now = door["credential_types"] & WEAK_CREDENTIALS
            weak_before = previous["credential_types"] & \
                WEAK_CREDENTIALS if previous else set()
            if weak_now - weak_before:
                c.add(Severity.HIGH,
                      "diff.weak_credential_enabled_restricted",
                      f"Weak credential enabled on restricted "
                      f"door: {door['id']} ({sname})",
                      "A clonable credential format was enabled "
                      "on a restricted door since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Disable legacy formats on "
                                  "restricted doors.",
                      cwe="CWE-798")
            if previous is None:
                if door["unlocked_always"]:
                    c.add(Severity.HIGH,
                          "diff.door_unlocked_schedule_widened",
                          f"New restricted door unlocked 24/7: "
                          f"{door['id']} ({sname})",
                          "A new restricted door is unlocked on "
                          "an unrestricted schedule.",
                          subject=subject, evidence=evidence,
                          remediation="Badge access only outside "
                                      "staffed hours.",
                          cwe="CWE-862")
                continue
            factors_now, factors_before = door["auth_factors"], \
                previous["auth_factors"]
            if factors_now is not None and \
                    factors_before is not None and \
                    (factors_before & SECOND_FACTORS) and \
                    not (factors_now & SECOND_FACTORS):
                c.add(Severity.HIGH, "diff.door_auth_weakened",
                      f"Restricted door second factor removed: "
                      f"{door['id']} ({sname})",
                      "PIN/biometric second factor was removed "
                      "from a restricted door since the baseline, "
                      "leaving badge-only entry.",
                      subject=subject, evidence=evidence,
                      remediation="Restore card+PIN/biometric.",
                      cwe="CWE-862")
            if previous["anti_passback"] is True and \
                    door["anti_passback"] is False:
                c.add(Severity.MEDIUM,
                      "diff.anti_passback_or_tailgating_disabled",
                      f"Anti-passback disabled on restricted "
                      f"door: {door['id']} ({sname})",
                      "Anti-passback was disabled since the "
                      "baseline, so one badge can be passed back "
                      "and reused.",
                      subject=subject, evidence=evidence,
                      remediation="Re-enable anti-passback.",
                      cwe="CWE-862")
            alarm_regressions = [
                name for name, before, now in (
                    ("forced", previous["forced_alarm"],
                     door["forced_alarm"]),
                    ("held", previous["held_alarm"],
                     door["held_alarm"]),
                    ("tamper", previous["tamper_alarm"],
                     door["tamper_alarm"]))
                if before is True and now is False]
            if alarm_regressions:
                c.add(Severity.MEDIUM, "diff.door_alarm_disabled",
                      f"Restricted door alarm disabled: "
                      f"{door['id']} ({sname})",
                      "Door-forced/held/tamper alarm(s) were "
                      "disabled since the baseline.",
                      subject=subject,
                      evidence=evidence + " disabled=" +
                      ",".join(alarm_regressions),
                      remediation="Re-enable door alarms.",
                      cwe="CWE-693")
            if door["unlocked_always"] and \
                    not previous["unlocked_always"]:
                c.add(Severity.HIGH,
                      "diff.door_unlocked_schedule_widened",
                      f"Restricted door unlocked schedule widened: "
                      f"{door['id']} ({sname})",
                      "A restricted door moved to an always-"
                      "unlocked schedule since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Lock outside staffed hours; "
                                  "badge access only.",
                      cwe="CWE-862")
            if door["fail_open"] and not previous["fail_open"]:
                c.add(Severity.HIGH, "diff.fail_mode_weakened",
                      f"Restricted door fail mode weakened: "
                      f"{door['id']} ({sname})",
                      "A restricted door moved to fail-open / "
                      "offline-grant since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Fail secure and deny offline.",
                      cwe="CWE-862")
            if previous["camera_coverage"] is True and \
                    door["camera_coverage"] is False:
                c.add(Severity.MEDIUM,
                      "diff.camera_coverage_removed_restricted",
                      f"Camera coverage removed from restricted "
                      f"door: {door['id']} ({sname})",
                      "Camera coverage of a restricted door was "
                      "removed since the baseline.",
                      subject=subject, evidence=evidence,
                      remediation="Restore recorded CCTV coverage.",
                      cwe="CWE-693")

        # -- site settings ------------------------------------------
        old_s, new_s = old["settings"], new["settings"]
        subject = sname
        if old_s["tailgating_controls"] is True and \
                new_s["tailgating_controls"] is False:
            c.add(Severity.MEDIUM,
                  "diff.anti_passback_or_tailgating_disabled",
                  f"Anti-tailgating controls disabled at {sname}",
                  "Anti-tailgating controls were disabled since "
                  "the baseline snapshot.",
                  subject=f"{subject}:tailgating",
                  evidence=f"site={sname}",
                  remediation="Restore turnstiles/mantraps/"
                              "detection.",
                  cwe="CWE-862")
        master_regressions = []
        if old_s["key_cabinet_locked"] is True and \
                new_s["key_cabinet_locked"] is False:
            master_regressions.append("key cabinet unlocked")
        if old_s["key_inventory"] is True and \
                new_s["key_inventory"] is False:
            master_regressions.append("key inventory dropped")
        old_unaccounted = {
            k["id"].lower() for k in old["master_keys"]
            if k["copies_issued"] is not None
            and k["copies_accounted"] is not None
            and k["copies_issued"] > k["copies_accounted"]}
        for key in new["master_keys"]:
            if key["active"] and key["copies_issued"] is not None \
                    and key["copies_accounted"] is not None \
                    and key["copies_issued"] > \
                    key["copies_accounted"] and \
                    key["id"].lower() not in old_unaccounted:
                master_regressions.append(
                    f"unaccounted copies of {key['id']}")
        if master_regressions:
            c.add(Severity.HIGH, "diff.master_key_control_weakened",
                  f"Master-key control weakened at {sname}",
                  "Master-key cabinet/inventory/copy control "
                  "weakened since the baseline: " +
                  "; ".join(master_regressions) + ".",
                  subject=f"{subject}:master-key",
                  evidence="; ".join(master_regressions),
                  remediation="Lock and audit the cabinet; "
                              "account for every copy; rekey if "
                              "needed.",
                  cwe="CWE-862")
        visitor_regressions = [
            label for label, before, now in (
                ("ID verification", old_s["visitor_id_verification"],
                 new_s["visitor_id_verification"]),
                ("escort", old_s["visitor_escort"],
                 new_s["visitor_escort"]),
                ("approval", old_s["visitor_approval"],
                 new_s["visitor_approval"]))
            if before is True and now is False]
        old_expiry, new_expiry = \
            old_s["visitor_badge_expiry_hours"], \
            new_s["visitor_badge_expiry_hours"]
        if old_expiry is not None and new_expiry is not None and \
                new_expiry > old_expiry and new_expiry > 24:
            visitor_regressions.append(
                f"badge expiry {old_expiry:g}h->{new_expiry:g}h")
        if visitor_regressions:
            c.add(Severity.MEDIUM, "diff.visitor_policy_weakened",
                  f"Visitor policy weakened at {sname}",
                  "Visitor ID/escort/approval/expiry posture "
                  "weakened since the baseline: " +
                  "; ".join(visitor_regressions) + ".",
                  subject=f"{subject}:visitor",
                  evidence="; ".join(visitor_regressions),
                  remediation="Restore ID verification, escorts, "
                              "approval and same-day expiry.",
                  cwe="CWE-862")
        alarm_regressions = []
        if old_s["alarm_monitoring"] is True and \
                new_s["alarm_monitoring"] is False:
            alarm_regressions.append("central monitoring disabled")
        if old_s["alarm_paths_present"] and \
                not old_s["alarm_single_path"] and \
                new_s["alarm_single_path"]:
            alarm_regressions.append("signalling reduced to one path")
        if old_s["alarm_zone_bypassed"] is False and \
                new_s["alarm_zone_bypassed"] is True:
            alarm_regressions.append("zone bypassed")
        if alarm_regressions:
            c.add(Severity.HIGH, "diff.alarm_monitoring_weakened",
                  f"Alarm monitoring weakened at {sname}",
                  "Alarm monitoring/signalling weakened since "
                  "the baseline: " +
                  "; ".join(alarm_regressions) + ".",
                  subject=f"{subject}:alarm",
                  evidence="; ".join(alarm_regressions),
                  remediation="Restore dual-path central "
                              "monitoring; clear bypasses.",
                  cwe="CWE-693")
        cctv_regressions = [
            label for label, before, now in (
                ("recording", old_s["cctv_recording"],
                 new_s["cctv_recording"]),
                ("tamper detection", old_s["cctv_tamper"],
                 new_s["cctv_tamper"]),
                ("encryption", old_s["cctv_encryption"],
                 new_s["cctv_encryption"]))
            if before is True and now is False]
        if old_s["cctv_anonymous"] is False and \
                new_s["cctv_anonymous"] is True:
            cctv_regressions.append("anonymous viewing enabled")
        if old_s["cctv_public"] is False and \
                new_s["cctv_public"] is True:
            cctv_regressions.append("public exposure enabled")
        old_ret, new_ret = old_s["cctv_retention_days"], \
            new_s["cctv_retention_days"]
        if old_ret is not None and new_ret is not None and \
                new_ret < old_ret and new_ret < 14:
            cctv_regressions.append(
                f"retention {old_ret:g}d->{new_ret:g}d")
        if cctv_regressions:
            c.add(Severity.MEDIUM, "diff.cctv_posture_weakened",
                  f"CCTV posture weakened at {sname}",
                  "CCTV recording/tamper/encryption/access/"
                  "retention posture weakened since the "
                  "baseline: " + "; ".join(cctv_regressions) + ".",
                  subject=f"{subject}:cctv",
                  evidence="; ".join(cctv_regressions),
                  remediation="Restore recording, authenticated "
                              "encrypted streams and retention.",
                  cwe="CWE-693")
        if old_s["elevator_badge_required"] is True and \
                new_s["elevator_badge_required"] is False and \
                (new_s["elevator_restricted_floors"] or
                 old_s["elevator_restricted_floors"]):
            c.add(Severity.MEDIUM, "diff.elevator_access_widened",
                  f"Elevator access to restricted floors widened "
                  f"at {sname}",
                  "Elevator badge control for restricted floors "
                  "was removed since the baseline.",
                  subject=f"{subject}:elevator",
                  evidence=f"site={sname}",
                  remediation="Restrict elevator access to "
                              "authorised floors by badge.",
                  cwe="CWE-862")

    # -- shared controller credentials (cross-site) ------------------
    for fingerprint in sorted(_shared_fingerprints(cur) -
                              _shared_fingerprints(base)):
        c.add(Severity.HIGH, "diff.new_shared_controller_credential",
              "Controller credential now shared across sites",
              "A controller credential fingerprint became active "
              "at more than one site since the baseline.",
              subject=f"cred:{fingerprint[:8]}",
              evidence=f"fingerprint={fingerprint[:8]}…",
              remediation="Issue per-site credentials; rotate the "
                          "shared one.",
              cwe="CWE-321")

    # -- shadow badge events -----------------------------------------
    if base["events_present"] and cur["events_present"]:
        known = {badge_key for site in cur["sites"]
                 for badge_key in site["badges"]}
        base_unknown = {
            e["badge_id"].lower() for e in base["events"]
            if e["granted"] and e["badge_id"]}
        for event in cur["events"]:
            badge_key = event["badge_id"].lower()
            if not event["granted"] or not badge_key:
                continue
            if badge_key in known or badge_key in base_unknown:
                continue
            if _known_system_badge(event["badge_id"]):
                continue
            c.add(Severity.MEDIUM, "diff.new_shadow_badge_event",
                  f"New shadow badge event: "
                  f"{_mask(event['badge_id'])}",
                  "Access granted to a badge absent from the "
                  "registry appeared since the baseline "
                  "aggregates.",
                  subject=badge_key,
                  evidence=f"site={event['site'] or '-'} "
                           f"door={event['door'] or '-'} "
                           f"count={int(event['count'])}",
                  remediation="Identify/revoke the badge or "
                              "complete the registry export.",
                  cwe="CWE-862")

    findings = sorted(c.findings, key=lambda f: (
        {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
         "INFO": 4}.get(f.severity.value, 9),
        f.metadata.get("check_id", ""), f.title))
    summary = {
        "baseline": _inventory(base), "current": _inventory(cur),
        "findings": len(findings),
        "intel_version": PHYSICAL_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }
    return findings, summary
