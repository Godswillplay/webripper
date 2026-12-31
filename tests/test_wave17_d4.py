"""Wave 17: physical D4 (corpus discovery + snapshot differential).

Offline, synthetic facility snapshots / badge-event aggregates only.
Discovery is corpus-seeded: it finds relationships inside supplied
site/zone/door/controller snapshots and badge events, never scans a
site or controller network.  Provided data never earns VERIFIED.
"""
from __future__ import annotations

import copy
import json


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _door(door_id="d-vault", **over):
    door = {
        "id": door_id, "from_zone": "office", "to_zone": "vault",
        "controller_id": "c1", "credential_types": ["desfire_ev3"],
        "auth_factors": ["card", "pin"], "anti_passback": True,
        "door_forced_alarm": True, "door_held_alarm": True,
        "tamper_alarm": True, "camera_coverage": True,
        "fail_mode": "fail_secure", "offline_behavior": "deny",
        "unlocked_schedule": "badge_only",
    }
    door.update(over)
    return door


def _site(name="alpha", **over):
    site = {
        "site": name, "criticality": "critical",
        "zones": [
            {"name": "lobby", "classification": "public"},
            {"name": "office", "classification": "internal"},
            {"name": "vault", "classification": "restricted"},
            {"name": "datacentre", "classification": "critical"},
        ],
        "doors": [
            _door("d-office", from_zone="lobby", to_zone="office",
                  auth_factors=["card"]),
            _door("d-vault"),
            _door("d-dc", to_zone="datacentre", controller_id="c2",
                  auth_factors=["card", "biometric"]),
        ],
        "controllers": [
            {"id": "c1", "zone": "office", "owner": "facilities",
             "credential_fingerprint": "aa" * 32, "active": True},
            {"id": "c2", "zone": "office", "owner": "facilities",
             "credential_fingerprint": "bb" * 32, "active": True},
        ],
        "access_levels": [
            {"name": "staff", "zones": ["office"]},
        ],
        "badges": [
            {"id": "badge-admin-1", "holder": "Ada Admin",
             "holder_type": "employee", "holder_status": "active",
             "status": "active", "clearance": "critical",
             "zones": ["office", "vault", "datacentre"],
             "last_used_days_ago": 1},
            {"id": "badge-alice-1", "holder": "Alice",
             "holder_type": "employee", "holder_status": "active",
             "status": "active", "clearance": "internal",
             "zones": ["office"], "last_used_days_ago": 1},
            {"id": "badge-visitor-1", "holder": "Vic Visitor",
             "holder_type": "visitor", "holder_status": "active",
             "status": "active", "clearance": "public",
             "zones": ["lobby"], "last_used_days_ago": 0},
        ],
        "master_keys": [
            {"id": "mk-1", "holder": "Ada Admin",
             "holder_status": "active", "copies_issued": 2,
             "copies_accounted": 2, "zones": ["vault"]},
        ],
        "settings": {
            "visitor_id_verification": True,
            "visitor_escort_required": True,
            "visitor_approval_required": True,
            "visitor_badge_expiry_hours": 12,
            "alarm_monitoring": True,
            "alarm_communication_paths": "dual",
            "alarm_zone_bypassed": False,
            "cctv_recording": True,
            "cctv_tamper_detection": True,
            "cctv_encryption": True,
            "cctv_anonymous_viewing": False,
            "cctv_public_exposure": False,
            "cctv_retention_days": 30,
            "tailgating_controls": True,
            "key_cabinet_locked": True,
            "key_inventory_maintained": True,
            "elevator_badge_required": True,
            "elevator_restricted_floors": ["9"],
        },
    }
    site.update(over)
    return site


def _beta(**over):
    site = _site("beta", criticality="branch")
    site["controllers"] = [
        {"id": "c-beta", "zone": "office", "owner": "facilities",
         "credential_fingerprint": "cc" * 32, "active": True}]
    site["doors"] = [
        _door("d-office", from_zone="lobby", to_zone="office",
              controller_id="c-beta", auth_factors=["card"]),
        _door("d-vault", controller_id="c-beta"),
        _door("d-dc", to_zone="datacentre", controller_id="c-beta",
              auth_factors=["card", "biometric"]),
        _door("d-vault-2", controller_id="c-beta"),
    ]
    site.update(over)
    return site


def _bad_corpus():
    alpha = _site()
    alpha["zones"].append({"name": "corridor",
                           "classification": "internal"})
    alpha["doors"] = [
        _door("d-weak", from_zone="corridor",
              credential_types=["prox_125khz"]),
        _door("d-cardonly", from_zone="corridor",
              controller_id="c2", auth_factors=["card"]),
        _door("d-open-1", from_zone="lobby", to_zone="corridor",
              auth_factors=["none"], unlocked_schedule="24/7"),
        _door("d-open-2", from_zone="corridor",
              auth_factors=["none"], unlocked_schedule="always"),
        _door("d-nocam", from_zone="corridor", camera_coverage=False),
        _door("d-alarms", from_zone="corridor",
              door_forced_alarm=False),
        _door("d-failopen", from_zone="corridor",
              fail_mode="fail_open"),
        _door("d-unknown", from_zone="corridor",
              controller_id="ghost-controller"),
    ]
    alpha["controllers"] = [
        {"id": "c1", "zone": "lobby", "owner": "facilities",
         "credential_fingerprint": "dd" * 32, "active": True},
        {"id": "c2", "zone": "office", "owner": "",
         "credential_fingerprint": "ee" * 32, "active": True},
    ]
    alpha["access_levels"] = [{"name": "all-access", "zones": ["*"]}]
    alpha["badges"] = alpha["badges"] + [
        {"id": "badge-dormant-1", "holder": "Dan Dormant",
         "holder_type": "employee", "holder_status": "active",
         "status": "active", "clearance": "restricted",
         "zones": ["vault"], "last_used_days_ago": 200},
        {"id": "badge-leaver-1", "holder": "Lou Leaver",
         "holder_type": "employee", "holder_status": "terminated",
         "status": "active", "clearance": "internal",
         "zones": ["office"], "last_used_days_ago": 2},
        {"id": "badge-guest-9", "holder": "Gia Guest",
         "holder_type": "visitor", "holder_status": "active",
         "status": "active", "clearance": "restricted",
         "zones": ["vault"], "last_used_days_ago": 1},
        {"id": "badge-mismatch-1", "holder": "Mia Mismatch",
         "holder_type": "employee", "holder_status": "active",
         "status": "active", "clearance": "internal",
         "zones": ["vault"], "last_used_days_ago": 1},
        {"id": "badge-wild-1", "holder": "Walt Wild",
         "holder_type": "employee", "holder_status": "active",
         "status": "active", "clearance": "critical",
         "zones": [], "access_levels": ["all-access"],
         "last_used_days_ago": 1},
    ]
    alpha["master_keys"] = [
        {"id": "mk-9", "holder": "Ada Admin",
         "holder_status": "active", "copies_issued": 5,
         "copies_accounted": 2, "zones": ["vault"]}]
    beta = _beta()
    beta["controllers"][0]["credential_fingerprint"] = "dd" * 32
    events = [
        {"badge_id": "badge-unknown-7", "site": "alpha",
         "door": "d-vault", "result": "granted", "count": 3,
         "minutes_ago": 50},
        {"badge_id": "badge-admin-1", "site": "alpha",
         "door": "d-vault", "result": "granted", "count": 1,
         "minutes_ago": 30},
        {"badge_id": "badge-admin-1", "site": "beta",
         "door": "d-vault", "result": "granted", "count": 1,
         "minutes_ago": 10},
    ]
    return [alpha, beta], events


DISCOVERY_IDS = {
    "physical.discovery." + name for name in (
        "weak_credential_restricted_door",
        "card_only_restricted_door",
        "unrestricted_path_to_restricted_zone",
        "controller_in_public_zone_controls_restricted",
        "controller_credential_shared_across_sites",
        "controller_credential_shared_critical_noncritical",
        "dormant_badge_restricted_access",
        "terminated_holder_active_badge",
        "visitor_badge_restricted_access",
        "clearance_mismatch_restricted_access",
        "orphaned_restricted_controller",
        "door_unknown_controller",
        "single_controller_restricted_blast_radius",
        "restricted_door_no_camera_coverage",
        "restricted_door_alarms_disabled",
        "fail_open_restricted_door",
        "master_key_uncontrolled",
        "badge_event_unknown_badge_granted",
        "badge_event_impossible_site_travel",
        "access_level_wildcard_assigned",
    )}


def test_discovery_bad_corpus_all_checks():
    from app.physical import discover_physical_corpus
    corpus, events = _bad_corpus()
    findings, inventory = discover_physical_corpus(corpus,
                                                   events=events)
    assert DISCOVERY_IDS <= _ids(findings), \
        DISCOVERY_IDS - _ids(findings)
    assert inventory["sites"] == 2
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.tier == "observed" for f in findings)
    assert all(f.tier != "VERIFIED" for f in findings)


def test_discovery_clean_corpus_no_findings():
    from app.physical import discover_physical_corpus
    events = [{"badge_id": "badge-admin-1", "site": "alpha",
               "door": "d-vault", "result": "granted",
               "minutes_ago": 10}]
    findings, _ = discover_physical_corpus([_site()],
                                           events=events)
    assert findings == []


def test_discovery_variant_shapes():
    from app.physical import discover_physical_corpus
    site = {
        "site_id": "gamma", "environment": "prod",
        "zones": [{"name": "lobby", "classification": "public"},
                  {"name": "vault", "classification": "restricted"}],
        "doors": [
            {"door_id": "g-weak", "from_zone": "lobby",
             "zone": "vault", "reader_protocol": "wiegand",
             "reader_format": "26", "pin_required": True,
             "biometric_required": False, "controller": "gc1",
             "camera_coverage": True},
            {"door_id": "g-card", "from_zone": "lobby",
             "zone": "vault", "card_types": ["seos"],
             "pin_required": False, "biometric_required": False,
             "controller": "gc1", "camera_coverage": True},
            {"door_id": "g-open", "from_zone": "lobby",
             "zone": "vault", "schedule": "24x7",
             "controller": "gc1", "camera_coverage": True},
        ],
        "controllers": [{"controller_id": "gc1", "zone": "vault",
                         "owner": "ops",
                         "fingerprint": "ff" * 32}],
        "badges": [
            {"badge_id": "g-dormant", "holder": "Dee",
             "badge_type": "employee", "status": "active",
             "clearance": "restricted", "zones": ["vault"],
             "never_used": True},
            {"badge_id": "g-guest", "holder": "Gus",
             "badge_type": "guest", "status": "active",
             "clearance": "restricted", "zones": ["vault"],
             "last_used_days_ago": 0},
        ],
        "master_keys": [
            {"key_id": "g-mk", "holder": "Ex Employee",
             "holder_status": "leaver", "zones": ["vault"]}],
    }
    events = [{"badge": "g-shadow", "site": "gamma",
               "result": "granted", "count": 2}]
    findings, _ = discover_physical_corpus([site], events=events)
    expected = {"physical.discovery." + name for name in (
        "weak_credential_restricted_door",
        "card_only_restricted_door",
        "unrestricted_path_to_restricted_zone",
        "dormant_badge_restricted_access",
        "visitor_badge_restricted_access",
        "master_key_uncontrolled",
        "badge_event_unknown_badge_granted",
    )}
    assert expected <= _ids(findings), expected - _ids(findings)


def test_discovery_traps_no_false_positives():
    from app.physical import discover_physical_corpus
    site = _site()
    # Emergency dormant badge, escorted contractor, weak format on an
    # internal door only, disabled weak format on a restricted door,
    # egress-only fail-safe door out of the vault.
    site["badges"] = site["badges"] + [
        {"id": "badge-emergency-1", "holder": "Emergency",
         "holder_type": "employee", "holder_status": "active",
         "status": "active", "clearance": "critical",
         "zones": ["vault"], "never_used": True,
         "emergency": True},
        {"id": "badge-contractor-1", "holder": "Con Tractor",
         "holder_type": "contractor", "holder_status": "active",
         "status": "active", "clearance": "restricted",
         "zones": ["vault"], "last_used_days_ago": 1},
        {"id": "badge-old-visitor", "holder": "Old Visitor",
         "holder_type": "visitor", "holder_status": "active",
         "status": "expired", "clearance": "public",
         "zones": ["vault"], "last_used_days_ago": 300},
        {"id": "badge-old-leaver", "holder": "Old Leaver",
         "holder_type": "employee", "holder_status": "terminated",
         "status": "revoked", "clearance": "internal",
         "zones": ["vault"], "last_used_days_ago": 300},
    ]
    site["access_levels"] = [{"name": "all-access", "zones": ["*"]},
                             {"name": "staff", "zones": ["office"]}]
    site["doors"] = site["doors"] + [
        _door("d-office-weak", from_zone="lobby", to_zone="office",
              credential_types=["prox_125khz"],
              auth_factors=["card"]),
        _door("d-vault-legacy-off",
              credential_types=[{"type": "mifare_classic",
                                 "enabled": False}, "desfire_ev3"]),
        _door("d-egress", from_zone="vault", to_zone="lobby",
              egress_only=True, fail_mode="fail_open",
              auth_factors=["none"], unlocked_schedule="always"),
    ]
    # Same-site credential rotation overlap is not cross-site sharing.
    site["controllers"].append(
        {"id": "c1-next", "zone": "office", "owner": "facilities",
         "credential_fingerprint": "aa" * 32, "active": True})
    events = [
        {"badge_id": "badge-unknown-7", "site": "alpha",
         "result": "denied", "minutes_ago": 5},
        {"badge_id": "system-guard-tour", "site": "alpha",
         "result": "granted", "minutes_ago": 5},
        {"badge_id": "badge-admin-1", "site": "alpha",
         "result": "granted", "minutes_ago": 5000},
        {"badge_id": "badge-admin-1", "site": "beta",
         "result": "granted", "minutes_ago": 10},
    ]
    findings, _ = discover_physical_corpus([site], events=events)
    assert findings == [], [(f.metadata["check_id"], f.title)
                            for f in findings]


def test_discovery_partial_export_no_absence_claims():
    from app.physical import discover_physical_corpus
    # No auth-factor, camera, alarm or owner fields at all: a partial
    # export must not invent card-only / blind / orphaned findings.
    site = {
        "site": "partial",
        "zones": [{"name": "vault", "classification": "restricted"}],
        "doors": [{"id": "p1", "to_zone": "vault",
                   "controller_id": "pc1",
                   "credential_types": ["desfire_ev3"]}],
        "controllers": [{"id": "pc1", "zone": "vault"}],
        "badges": [],
    }
    findings, _ = discover_physical_corpus([site])
    assert findings == []


def _diff_pair():
    baseline = {"sites": [_site(), _beta()],
                "badge_events": [
                    {"badge_id": "badge-admin-1", "site": "alpha",
                     "result": "granted", "minutes_ago": 10}]}
    # Baseline carries a disabled terminated badge + visitor badge.
    baseline["sites"][0]["badges"].append(
        {"id": "badge-leaver-2", "holder": "Lou Leaver",
         "holder_type": "employee", "holder_status": "terminated",
         "status": "disabled", "clearance": "internal",
         "zones": ["office"], "last_used_days_ago": 90})
    current = copy.deepcopy(baseline)
    alpha, beta = current["sites"]
    for badge in alpha["badges"]:
        if badge["id"] == "badge-alice-1":
            badge["zones"] = ["office", "vault"]
        if badge["id"] == "badge-visitor-1":
            badge["zones"] = ["lobby", "vault"]
        if badge["id"] == "badge-leaver-2":
            badge["status"] = "active"
    for door in alpha["doors"]:
        if door["id"] == "d-vault":
            door["auth_factors"] = ["card"]
            door["anti_passback"] = False
            door["unlocked_schedule"] = "24/7"
            door["camera_coverage"] = False
        if door["id"] == "d-dc":
            door["credential_types"] = ["mifare_classic"]
            door["door_forced_alarm"] = False
            door["fail_mode"] = "fail_open"
    alpha["settings"].update({
        "key_cabinet_locked": False,
        "visitor_escort_required": False,
        "alarm_monitoring": False,
        "cctv_recording": False,
        "elevator_badge_required": False,
    })
    beta["controllers"][0]["credential_fingerprint"] = "aa" * 32
    current["badge_events"].append(
        {"badge_id": "badge-shadow-3", "site": "alpha",
         "result": "granted", "count": 2, "minutes_ago": 5})
    return baseline, current


DIFF_IDS = {
    "physical.diff." + name for name in (
        "new_restricted_access_grant",
        "new_visitor_restricted_access",
        "terminated_badge_reenabled",
        "door_auth_weakened",
        "weak_credential_enabled_restricted",
        "anti_passback_or_tailgating_disabled",
        "door_alarm_disabled",
        "door_unlocked_schedule_widened",
        "fail_mode_weakened",
        "camera_coverage_removed_restricted",
        "new_shared_controller_credential",
        "master_key_control_weakened",
        "visitor_policy_weakened",
        "alarm_monitoring_weakened",
        "cctv_posture_weakened",
        "elevator_access_widened",
        "new_shadow_badge_event",
    )}


def test_differential_regressions_all_checks():
    from app.physical import analyze_physical_differential
    baseline, current = _diff_pair()
    findings, summary = analyze_physical_differential(baseline,
                                                      current)
    assert DIFF_IDS <= _ids(findings), DIFF_IDS - _ids(findings)
    assert summary["corpus_seeded_offline"] is True
    assert all(f.tier == "observed" for f in findings)


def test_differential_variant_regressions():
    from app.physical import analyze_physical_differential
    baseline = {"sites": [_site()]}
    current = copy.deepcopy(baseline)
    site = current["sites"][0]
    site["settings"].update({
        "visitor_badge_expiry_hours": 72,
        "alarm_communication_paths": "single_pstn",
        "cctv_retention_days": 7,
        "tailgating_controls": False,
    })
    site["master_keys"][0]["copies_accounted"] = 1
    site["doors"].append(_door("d-vault-new",
                               unlocked_schedule="always"))
    findings, _ = analyze_physical_differential(baseline, current)
    expected = {"physical.diff." + name for name in (
        "visitor_policy_weakened",
        "alarm_monitoring_weakened",
        "cctv_posture_weakened",
        "master_key_control_weakened",
        "anti_passback_or_tailgating_disabled",
        "door_unlocked_schedule_widened",
    )}
    assert expected <= _ids(findings), expected - _ids(findings)


def test_differential_identical_and_improvement_no_findings():
    from app.physical import analyze_physical_differential
    baseline, current = _diff_pair()
    findings, _ = analyze_physical_differential(baseline,
                                                copy.deepcopy(baseline))
    assert findings == []
    findings, _ = analyze_physical_differential(current, baseline)
    assert findings == [], [(f.metadata["check_id"], f.title)
                            for f in findings]


def test_differential_benign_growth_no_findings():
    from app.physical import analyze_physical_differential
    baseline = {"sites": [_site()],
                "badge_events": [
                    {"badge_id": "badge-admin-1", "site": "alpha",
                     "result": "granted"}]}
    current = copy.deepcopy(baseline)
    current["sites"].append(_beta())
    current["sites"][0]["badges"].append(
        {"id": "badge-newhire-1", "holder": "New Hire",
         "holder_type": "employee", "holder_status": "active",
         "status": "active", "clearance": "internal",
         "zones": ["office"], "last_used_days_ago": 0})
    current["sites"][0]["doors"].append(
        _door("d-office-2", from_zone="lobby", to_zone="office",
              auth_factors=["card"]))
    findings, _ = analyze_physical_differential(baseline, current)
    assert findings == [], [(f.metadata["check_id"], f.title)
                            for f in findings]


def test_bundle_integration_and_redaction():
    from app.physical import analyze_physical
    corpus, events = _bad_corpus()
    # Secrets planted in the corpus must never reach evidence.
    corpus[0]["controllers"][0]["password"] = "hunter2-secret"
    corpus[0]["badges"][0]["pin"] = "97531"
    result = analyze_physical({"facility_corpus": corpus,
                               "badge_events": events})
    assert DISCOVERY_IDS <= _ids(result.findings)
    assert "discovery" in result.summary["areas_present"]
    assert result.discovery["sites"] == 2
    blob = json.dumps(result.to_dict())
    assert "hunter2-secret" not in blob
    assert "97531" not in blob
    assert "dd" * 32 not in blob  # fingerprint truncated
    assert all(f.tier == "observed" for f in result.findings)

    baseline, current = _diff_pair()
    result = analyze_physical({"baseline_snapshot": baseline,
                               "current_snapshot": current})
    assert DIFF_IDS <= _ids(result.findings)
    assert "differential" in result.summary["areas_present"]
    assert result.differential["findings"] >= len(DIFF_IDS)


def test_catalog_and_lane_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.physical_diff import CHECK_IDS
    catalog = {c.id for c in list_checks() if c.lane == "physical"}
    assert set(CHECK_IDS) <= catalog
    assert len(catalog) == 120
    entry = LANE_DEPTH["physical"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 13
    assert {"discovery", "differential", "intel"} <= \
        set(entry.features)
