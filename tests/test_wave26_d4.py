"""Wave 26 D4: wireless corpus discovery + differential.

Local fixtures only (provided wireless system/AP snapshots +
client-event aggregates).  Discovery is corpus-seeded offline;
client aggregates are provided data, never VERIFIED; passive only,
no live capture or probing.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.wireless import (
    WirelessScanner, analyze_wireless,
    analyze_wireless_differential, discover_wireless_corpus)

_FP = "fp-psk-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _system(name, **over):
    system = {
        "system": name, "system_id": f"id-{name}",
        "ssid": f"Corp-{name}", "bssid": "AA:BB:CC:00:00:01",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "wlan-team",
        "owner_status": "active", "encryption": "WPA3-SAE",
        "cipher": "CCMP", "pmf": "required", "wps": False,
        "psk_length": 24, "eap_methods": ["EAP-TLS"],
        "ca_validation": True, "server_name_validation": True,
        "client_isolation": True, "management_exposed": False,
        "rogue_detection": True, "firmware_status": "supported",
        "last_review_days_ago": 30,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    system.update(over)
    return system


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        # Base-analyzer driven: nested survey export is open.
        _system("open-ap", export={"access_points": [{
            "ssid": "Corp-open", "bssid": "AA:BB:CC:00:00:02",
            "encryption": "OPEN"}]}, **prod),
        _system("wep-ap", encryption="WEP", **prod),
        _system("legacy-ap", encryption="WPA", cipher="TKIP", **prod),
        _system("wps-ap", wps=True, **prod),
        _system("pmf-ap", pmf="disabled", **prod),
        _system("transition-ap", encryption="WPA2/WPA3-TRANSITION",
                **prod),
        _system("psk-ap", psk_length=8, **prod),
        _system("ca-ap", ca_validation=False, **prod),
        _system("eap-ap", eap_methods=["LEAP"], **prod),
        _system("servername-ap", server_name_validation=False, **prod),
        _system("default-ap", ssid="NETGEAR-42", **prod),
        _system("pmkid-ap", ft_pmkid_exposed=True, **prod),
        _system("owe-ap", owe_transition=True, **prod),
        _system("isolation-ap", client_isolation=False, **prod),
        _system("mgmt-ap", management_exposed=True, **prod),
        _system("rogue-ap", rogue_detection=False, **prod),
        _system("eol-ap", criticality="critical",
                firmware_status="eol"),
        _system("cred-prod", credential_fingerprints=[_FP], **prod),
        _system("cred-lab", environment="lab",
                credential_fingerprints=[_FP]),
        # Evil twin: weaker non-prod broadcaster of a prod SSID.
        _system("corp-main", ssid="CorpNet", **prod),
        _system("twin-ap", ssid="CorpNet", encryption="OPEN",
                environment="standard"),
        _system("ownerless-ap", owner="", **prod),
        _system("legacy-owner-ap", owner_status="terminated"),
        _system("retired-ap", status="decommissioned", enabled=True),
        _system("dup-a", system_id="id-duplicate"),
        _system("dup-b", system_id="id-duplicate"),
        _system("stale-ap", criticality="critical",
                last_review_days_ago=500),
    ]
    for i in range(4):
        systems.append(_system(
            f"drift-{i}", policy_group="acme-wlan-policy",
            encryption="WPA" if i == 0 else "WPA3-SAE",
            cipher="TKIP" if i == 0 else "CCMP"))
    events = [
        {"system": "ghost-ap", "status": "associated",
         "encryption": "WPA3-SAE"},
        {"system": "wep-ap", "status": "associated",
         "encryption": "WEP"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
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
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    systems, events = _bad_corpus()
    findings, inventory = discover_wireless_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["systems"] == len(systems)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["passive_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    systems = [_system(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"system": "clean-0", "status": "associated",
               "encryption": "WPA3-SAE"}]
    findings, _ = discover_wireless_corpus(systems, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_systems = [
        _system("wan-ap", environment="production", ssid="CorpWAN"),
        _system("controls-ap", environment="production"),
        _system("cred-a", credential_fingerprints=["fp-a-" + "34" * 8]),
        _system("cred-b", credential_fingerprints=["fp-b-" + "56" * 8]),
        _system("owner-ap"),
        _system("retired-ap", status="decommissioned", enabled=False),
        _system("review-ap", last_review_days_ago=200),
        _system("corp-main", environment="production", ssid="CorpMain"),
    ]
    baseline = {"systems": baseline_systems,
                "client_events": [{
                    "system": "wan-ap", "status": "associated",
                    "encryption": "WPA3-SAE"}]}
    current = copy.deepcopy(baseline)
    by_name = {s["system"]: s for s in current["systems"]}
    by_name["wan-ap"]["encryption"] = "OPEN"
    by_name["controls-ap"].update(
        encryption="WEP", wps=True, pmf="disabled",
        transition_mode=True, psk_length=8, ca_validation=False,
        eap_methods=["MD5"], ssid="linksys", client_isolation=False,
        management_exposed=True, rogue_detection=False,
        firmware_status="unsupported")
    # Legacy is a separate strength state from WEP; use the
    # explicit flag so both regressions are planted.
    by_name["controls-ap"]["legacy_wpa_enabled"] = True
    by_name["cred-a"]["credential_fingerprints"] = [_FP]
    by_name["cred-b"]["credential_fingerprints"] = [_FP]
    by_name["owner-ap"]["owner"] = ""
    by_name["retired-ap"]["enabled"] = True
    by_name["review-ap"]["last_review_days_ago"] = 700
    current["systems"].append(_system(
        "twin-ap", ssid="CorpMain", encryption="OPEN"))
    current["client_events"].append(
        {"system": "shadow-ap", "status": "associated",
         "encryption": "WPA2-PSK"})
    return baseline, current


_DIFF_EXPECTED = {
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
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_wireless_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_systems"] == 8
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_wireless_differential(baseline, baseline)[0] == []
    assert analyze_wireless_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_sensor_events():
    systems = [
        _system("trap-dev", environment="dev", encryption="OPEN",
                wps=True, owner="", client_isolation=False,
                ca_validation=False),
        _system("trap-retired", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"system": "trap-partial", "environment": "production"},
        # Roaming peer: same prod SSID, same strength.
        _system("trap-main", ssid="TrapNet",
                environment="production"),
        _system("trap-roam", ssid="TrapNet"),
    ]
    events = [
        {"system": "trap-ghost", "status": "failed",
         "encryption": "OPEN"},
        {"system": "sensor-1", "status": "associated",
         "encryption": "WPA3-SAE"},
        {"system": "trap-dev", "status": "failed",
         "encryption": "OPEN"},
    ]
    findings, _ = discover_wireless_corpus(systems, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    systems, events = _bad_corpus()
    bundle = {"wireless_corpus": systems, "client_events": events}
    result = analyze_wireless(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.discovery["systems"] == len(systems)
    baseline, current = _diff_pair()
    result2 = analyze_wireless(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    path = tmp_path / "wireless-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = WirelessScanner(settings=SimpleNamespace(
        wireless_paths=[str(path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["systems"] == len(systems)
    assert scan.metadata["summary"]["checks_total"] == 143


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.wireless_diff import CHECK_IDS as DIFF_IDS
    catalog = {c.id for c in list_checks("wireless")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 143
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["wireless"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
