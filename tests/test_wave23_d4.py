"""Wave 23 D4: iot_ot corpus discovery + differential.

Local fixtures only (provided device snapshots + device-event
aggregates).  Discovery is corpus-seeded offline; event aggregates
are provided data, never VERIFIED; nothing probes a device, broker
or controller.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.iot_ot import (
    IoTOtScanner, analyze_iot_differential, analyze_iot_ot,
    discover_iot_corpus)

_FP = "fp-device-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _device(name, **over):
    device = {
        "device": name, "device_id": f"id-{name}",
        "device_type": "plc", "environment": "standard",
        "criticality": "standard", "status": "active",
        "owner": "ot-team", "owner_status": "active",
        "internet_exposed": False,
        "management_protocol": "https",
        "default_credentials": False,
        "authentication_enabled": True,
        "update_signature_verification": True,
        "update_protocol": "https",
        "debug_interface_enabled": False,
        "mqtt_allow_anonymous": False,
        "protocol_authentication_enabled": True,
        "safety_register_writable": False,
        "segmented": True,
        "upnp_port_mapping": False,
        "support_status": "supported",
        "days_since_firmware_update": 30,
        "weak_crypto": False,
        "snmp_default_community": False,
        "remote_access": "restricted",
        "last_access_review_days_ago": 30,
        "credential_fingerprints": [f"fp-{name}-" + "34" * 8],
    }
    device.update(over)
    return device


def _bad_corpus():
    devices = [
        _device("acme-wan", environment="production",
                internet_exposed=True),
        _device("acme-clear", environment="production",
                management_protocol="http"),
        _device("acme-default", environment="production",
                default_credentials=True),
        _device("acme-noauth", environment="production",
                authentication_enabled=False),
        _device("acme-unsigned", environment="production",
                update_signature_verification=False),
        _device("acme-updhttp", environment="production",
                update_protocol="http"),
        _device("acme-debug", environment="production",
                debug_interface_enabled=True),
        _device("acme-mqtt", environment="production",
                mqtt_allow_anonymous=True),
        _device("acme-otproto", environment="production",
                protocol_authentication_enabled=False),
        _device("acme-safety", criticality="critical",
                safety_register_writable=True),
        _device("acme-flat", environment="production",
                segmented=False),
        _device("acme-upnp", environment="production",
                upnp_port_mapping=True),
        _device("acme-cred-prod", environment="production",
                credential_fingerprints=[_FP]),
        _device("acme-cred-lab", environment="lab",
                credential_fingerprints=[_FP]),
        _device("acme-eol", criticality="critical",
                support_status="end-of-life"),
        _device("acme-stalefw", criticality="critical",
                days_since_firmware_update=800),
        _device("acme-weakcrypto", environment="production",
                weak_crypto=True),
        _device("acme-snmp", environment="production",
                snmp_default_community=True),
        _device("acme-remote", environment="production",
                remote_access="unrestricted"),
        _device("acme-ownerless", environment="production",
                owner=""),
        _device("acme-legacy", owner_status="terminated"),
        _device("acme-retired", status="decommissioned",
                enabled=True),
        _device("acme-twin-a", device_id="id-duplicate"),
        _device("acme-twin-b", device_id="id-duplicate"),
        _device("acme-stale", criticality="critical",
                last_access_review_days_ago=500),
    ]
    for i in range(4):
        devices.append(_device(
            f"acme-drift-{i}", policy_group="acme-mgmt-policy",
            management_protocol="telnet" if i == 0 else "https"))
    events = [
        {"device": "acme-ghost", "action": "control_write",
         "status": "succeeded", "actor_type": "operator"},
        {"device": "acme-clear", "action": "setpoint_write",
         "actor_type": "anonymous", "status": "completed"},
    ]
    return devices, events


_DISCOVERY_EXPECTED = {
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
}


def test_discovery_bad_corpus_fires_all():
    devices, events = _bad_corpus()
    findings, inventory = discover_iot_corpus(devices, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), \
        _DISCOVERY_EXPECTED - _ids(findings)
    assert inventory["devices"] == len(devices)
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.confidence == "POSSIBLE" and f.tier == "observed"
               for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)


def test_discovery_clean_corpus_no_findings():
    devices = [_device(f"clean-{i}",
                       environment="production" if i == 0
                       else "standard",
                       criticality="critical" if i == 1
                       else "standard") for i in range(4)]
    events = [{"device": "clean-0", "action": "telemetry_read",
               "actor_type": "operator", "status": "completed"}]
    findings, _ = discover_iot_corpus(devices, events=events)
    assert findings == []


def test_discovery_nested_export_base_analyzer():
    device = _device("nested-prod", environment="production")
    device["export"] = {
        "config": "telnet_enabled=true\n"
                  "update_signature_verify=false\n",
        "mqtt_config": {"allow_anonymous": True},
        "ot": {"internet_exposed": True, "segmented": False},
    }
    findings, _ = discover_iot_corpus([device])
    ids = _ids(findings)
    assert "iot.discovery.cleartext_management_prod_device" in ids
    assert "iot.discovery.unsigned_firmware_update_prod_device" in ids
    assert "iot.discovery.mqtt_anonymous_prod_device" in ids
    assert "iot.discovery.internet_exposed_prod_device" in ids
    assert "iot.discovery.unsegmented_prod_device" in ids


def _diff_pair():
    baseline_devices = [
        _device("d-wan", environment="production"),
        _device("d-controls", environment="production"),
        _device("d-cred-a",
                credential_fingerprints=["fp-a-" + "55" * 8]),
        _device("d-cred-b",
                credential_fingerprints=["fp-b-" + "66" * 8]),
        _device("d-owner"),
        _device("d-retired", status="decommissioned", enabled=False),
        _device("d-review", last_access_review_days_ago=300),
    ]
    baseline = {"devices": baseline_devices,
                "device_events": [{"device": "d-wan",
                                   "action": "telemetry_read",
                                   "status": "completed"}]}
    current = copy.deepcopy(baseline)
    by_name = {d["device"]: d for d in current["devices"]}
    by_name["d-wan"]["internet_exposed"] = True
    by_name["d-controls"].update(
        management_protocol="http", default_credentials=True,
        authentication_enabled=False,
        update_signature_verification=False,
        debug_interface_enabled=True, mqtt_allow_anonymous=True,
        protocol_authentication_enabled=False, segmented=False,
        upnp_port_mapping=True, remote_access="unrestricted",
        support_status="eol", weak_crypto=True,
        snmp_default_community=True)
    by_name["d-cred-a"]["credential_fingerprints"] = [_FP]
    by_name["d-cred-b"]["credential_fingerprints"] = [_FP]
    by_name["d-owner"]["owner"] = ""
    by_name["d-retired"]["enabled"] = True
    by_name["d-review"]["last_access_review_days_ago"] = 640
    current["device_events"].append(
        {"device": "d-shadow", "action": "control_write",
         "status": "succeeded"})
    return baseline, current


_DIFF_EXPECTED = {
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
}


def test_differential_regressions_fire_all():
    baseline, current = _diff_pair()
    findings, inventory = analyze_iot_differential(baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), \
        _DIFF_EXPECTED - _ids(findings)
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.confidence != "VERIFIED" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_iot_differential(baseline, baseline)[0] == []
    assert analyze_iot_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_system_events():
    devices = [
        _device("trap-dev", environment="dev",
                internet_exposed=True, management_protocol="http",
                default_credentials=True,
                authentication_enabled=False, owner=""),
        _device("trap-retired", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"device": "trap-partial-prod",
         "environment": "production"},
    ]
    events = [
        {"device": "trap-ghost", "action": "control_write",
         "status": "failed"},
        {"device": "monitoring-plc-1", "action": "health_check",
         "status": "completed"},
        {"device": "trap-dev", "action": "telemetry_read",
         "actor_type": "anonymous", "status": "completed"},
    ]
    findings, _ = discover_iot_corpus(devices, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    devices, events = _bad_corpus()
    bundle = {"device_corpus": devices, "device_events": events}
    result = analyze_iot_ot(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.discovery["devices"] == len(devices)
    assert result.summary["checks_total"] == 127
    result2 = analyze_iot_ot(json.dumps(bundle))
    assert _DISCOVERY_EXPECTED <= _ids(result2.findings)
    path = tmp_path / "iot-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = IoTOtScanner(settings=SimpleNamespace(
        iot_ot_paths=[str(path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["devices"] == len(devices)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.iot_diff import CHECK_IDS as DIFF_IDS
    from app.lane_depth import LANE_DEPTH
    catalog = {c.id for c in list_checks("iot_ot")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 127
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["iot_ot"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 11
