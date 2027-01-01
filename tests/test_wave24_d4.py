"""Wave 24 D4: network_infra corpus discovery + differential.

Local fixtures only (provided network snapshots + flow-event
aggregates).  Discovery is corpus-seeded offline; flow aggregates are
provided data, never VERIFIED; nothing scans, probes or connects.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.network_infra import (
    NetworkInfraScanner, analyze_network_differential,
    analyze_network_infra, discover_network_corpus)

_FP = "fp-network-" + "ab" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _network(name, **over):
    network = {
        "network": name, "network_id": f"id-{name}",
        "network_type": "site", "environment": "standard",
        "criticality": "standard", "status": "active",
        "owner": "net-team", "owner_status": "active",
        "internet_admin_exposed": False,
        "internet_data_exposed": False,
        "any_any_allow": False,
        "egress_policy": "restricted",
        "cleartext_protocols_enabled": False,
        "unauthenticated_service": False,
        "segmentation_breach": False,
        "prod_nonprod_bridge": False,
        "flat_network": False,
        "mgmt_plane_exposed": False,
        "snmp_weak": False,
        "vpn_weak": False,
        "peering_trust": "restricted",
        "nat_sensitive_forward": False,
        "firewall_enabled": True,
        "default_deny": True,
        "support_status": "supported",
        "days_since_firmware_update": 30,
        "last_access_review_days_ago": 30,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    network.update(over)
    return network


def _bad_corpus():
    networks = [
        _network("acme-admin", environment="production",
                 export={"hosts": [{
                     "id": "edge", "ip": "203.0.113.5",
                     "internet_facing": True,
                     "ports": [{"port": 22, "state": "open",
                                "service": "ssh"}]}]}),
        _network("acme-data", environment="production",
                 internet_data_exposed=True),
        _network("acme-any", environment="production",
                 export={"firewall_rules": [{
                     "id": "r1", "action": "allow", "src": "any",
                     "dst": "any", "proto": "any", "port": "any"}],
                     "firewall_policy": {"default_action": "deny"}}),
        _network("acme-egress", environment="production",
                 egress_policy="unrestricted"),
        _network("acme-clear", environment="production",
                 cleartext_protocols_enabled=True),
        _network("acme-unauth", environment="production",
                 unauthenticated_service=True),
        _network("acme-seg", environment="production",
                 segmentation_breach=True),
        _network("acme-bridge", environment="production",
                 prod_nonprod_bridge=True),
        _network("acme-flat", environment="production",
                 flat_network=True),
        _network("acme-mgmt", environment="production",
                 mgmt_plane_exposed=True),
        _network("acme-snmp", environment="production",
                 snmp_community="public"),
        _network("acme-vpn", environment="production",
                 vpn_protocol="pptp"),
        _network("acme-peer", environment="production",
                 peering_trust="unfiltered"),
        _network("acme-nat", environment="production",
                 nat_sensitive_forward=True),
        _network("acme-fw", environment="production",
                 firewall_enabled=False),
        _network("acme-deny", environment="production",
                 default_deny=False),
        _network("acme-eol", criticality="critical",
                 support_status="end-of-life"),
        _network("acme-stalefw", criticality="critical",
                 days_since_firmware_update=800),
        _network("acme-cred-prod", environment="production",
                 credential_fingerprints=[_FP]),
        _network("acme-cred-lab", environment="lab",
                 credential_fingerprints=[_FP]),
        _network("acme-ownerless", environment="production",
                 owner=""),
        _network("acme-legacy", owner_status="terminated"),
        _network("acme-retired", status="decommissioned",
                 enabled=True),
        _network("acme-twin-a", network_id="id-duplicate"),
        _network("acme-twin-b", network_id="id-duplicate"),
        _network("acme-stale", criticality="critical",
                 last_access_review_days_ago=500),
    ]
    for i in range(4):
        networks.append(_network(
            f"acme-drift-{i}", policy_group="acme-egress-policy",
            egress_policy="unrestricted" if i == 0 else "restricted"))
    events = [
        {"network": "acme-ghost", "action": "https_flow",
         "status": "allowed", "actor_type": "operator"},
        {"network": "acme-clear", "action": "ssh_login",
         "actor_type": "anonymous", "status": "allowed"},
    ]
    return networks, events


_DISCOVERY_EXPECTED = {
    "network.discovery.internet_admin_exposed_prod_network",
    "network.discovery.internet_data_exposed_prod_network",
    "network.discovery.any_any_allow_prod_network",
    "network.discovery.unrestricted_egress_prod_network",
    "network.discovery.cleartext_protocol_prod_network",
    "network.discovery.unauthenticated_service_prod_network",
    "network.discovery.segmentation_breach_prod_network",
    "network.discovery.prod_nonprod_bridge_prod_network",
    "network.discovery.flat_network_prod_network",
    "network.discovery.mgmt_plane_exposed_prod_network",
    "network.discovery.snmp_weak_prod_network",
    "network.discovery.vpn_weak_prod_network",
    "network.discovery.peering_broad_trust_prod_network",
    "network.discovery.nat_sensitive_forward_prod_network",
    "network.discovery.firewall_disabled_prod_network",
    "network.discovery.default_deny_missing_prod_network",
    "network.discovery.firmware_eol_critical_network",
    "network.discovery.stale_firmware_critical_network",
    "network.discovery.credential_fingerprint_shared_across_networks",
    "network.discovery.credential_fingerprint_shared_prod_nonprod",
    "network.discovery.egress_policy_drift_outlier",
    "network.discovery.ownerless_prod_network",
    "network.discovery.terminated_owner_active_network",
    "network.discovery.decommissioned_network_still_enabled",
    "network.discovery.duplicate_network_identity",
    "network.discovery.stale_access_review_critical_network",
    "network.discovery.flow_event_unknown_network",
    "network.discovery.flow_event_anonymous_admin_access",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    networks, events = _bad_corpus()
    findings, inventory = discover_network_corpus(
        networks, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["networks"] == len(networks)
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    # SNMP community value never echoed.
    assert "public" not in " ".join(
        f.evidence + f.description for f in findings
        if "snmp" in f.metadata["check_id"])


def test_discovery_clean_corpus_quiet():
    networks = [_network(f"clean-{i}",
                         environment="production" if i == 0
                         else "standard",
                         criticality="critical" if i == 1
                         else "standard")
                for i in range(4)]
    events = [{"network": "clean-0", "action": "https_flow",
               "actor_type": "operator", "status": "allowed"}]
    findings, _ = discover_network_corpus(networks, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_networks = [
        _network("acme-wan", environment="production"),
        _network("acme-controls", environment="production"),
        _network("acme-cred-a",
                 credential_fingerprints=["fp-a-" + "34" * 8]),
        _network("acme-cred-b",
                 credential_fingerprints=["fp-b-" + "56" * 8]),
        _network("acme-owner"),
        _network("acme-retired", status="decommissioned",
                 enabled=False),
        _network("acme-review", last_access_review_days_ago=200),
    ]
    baseline = {"networks": baseline_networks,
                "flow_events": [{"network": "acme-wan",
                                 "action": "https_flow",
                                 "status": "allowed"}]}
    current = copy.deepcopy(baseline)
    by_name = {n["network"]: n for n in current["networks"]}
    by_name["acme-wan"]["internet_admin_exposed"] = True
    by_name["acme-controls"].update(
        internet_data_exposed=True, any_any_allow=True,
        egress_policy="unrestricted",
        cleartext_protocols_enabled=True, segmentation_breach=True,
        mgmt_plane_exposed=True, snmp_weak=True, vpn_weak=True,
        peering_trust="unrestricted", nat_sensitive_forward=True,
        firewall_enabled=False, default_deny=False,
        support_status="eol")
    by_name["acme-cred-a"]["credential_fingerprints"] = [_FP]
    by_name["acme-cred-b"]["credential_fingerprints"] = [_FP]
    by_name["acme-owner"]["owner"] = ""
    by_name["acme-retired"]["enabled"] = True
    by_name["acme-review"]["last_access_review_days_ago"] = 700
    current["flow_events"].append(
        {"network": "acme-shadow", "action": "https_flow",
         "status": "allowed"})
    return baseline, current


_DIFF_EXPECTED = {
    "network.diff.internet_admin_exposure_introduced_prod",
    "network.diff.internet_data_exposure_introduced",
    "network.diff.any_any_allow_introduced",
    "network.diff.unrestricted_egress_introduced",
    "network.diff.cleartext_protocol_introduced",
    "network.diff.segmentation_breach_introduced",
    "network.diff.mgmt_plane_exposed_since_baseline",
    "network.diff.snmp_weak_introduced",
    "network.diff.vpn_weak_introduced",
    "network.diff.peering_trust_broadened",
    "network.diff.nat_sensitive_forward_introduced",
    "network.diff.firewall_disabled_since_baseline",
    "network.diff.default_deny_removed",
    "network.diff.firmware_support_ended_since_baseline",
    "network.diff.credential_fingerprint_newly_shared",
    "network.diff.network_became_ownerless_or_terminated",
    "network.diff.decommissioned_network_newly_enabled",
    "network.diff.access_review_staleness_crossed_threshold",
    "network.diff.new_shadow_flow_event",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_network_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_networks"] == 7
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_network_differential(baseline, baseline)[0] == []
    assert analyze_network_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_system_events():
    networks = [
        _network("trap-dev", environment="dev",
                 internet_admin_exposed=True, any_any_allow=True,
                 egress_policy="unrestricted", owner="",
                 firewall_enabled=False, default_deny=False,
                 segmentation_breach=True),
        _network("trap-retired", status="decommissioned",
                 enabled=False, owner_status="terminated"),
        {"network": "trap-partial-prod",
         "environment": "production"},
    ]
    events = [
        {"network": "trap-ghost", "action": "ssh_login",
         "status": "denied"},
        {"network": "netflow-collector-1", "action": "flow_export",
         "status": "allowed"},
        {"network": "trap-dev", "action": "https_flow",
         "actor_type": "anonymous", "status": "allowed"},
    ]
    findings, _ = discover_network_corpus(networks, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    networks, events = _bad_corpus()
    bundle = {"network_corpus": networks, "flow_events": events}
    result = analyze_network_infra(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.discovery["networks"] == len(networks)
    assert result.summary["checks_total"] == 79
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    result2 = analyze_network_infra(json.dumps(bundle))
    assert _DISCOVERY_EXPECTED <= _ids(result2.findings)
    baseline, current = _diff_pair()
    result3 = analyze_network_infra(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _DIFF_EXPECTED <= _ids(result3.findings)
    assert result3.differential["networks"] == 7
    path = tmp_path / "network-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = NetworkInfraScanner(settings=SimpleNamespace(
        network_infra_paths=[str(path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["networks"] == len(networks)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.network_diff import CHECK_IDS as DIFF_IDS
    catalog = {c.id for c in list_checks("network_infra")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 79
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["network_infra"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 11
