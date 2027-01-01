"""Wave 22 D4: voip_uc corpus discovery + differential.

Local fixtures only (provided voice-system snapshots + call-event
aggregates).  Discovery is corpus-seeded offline; call aggregates
are provided data, never VERIFIED; nothing registers or calls.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.voip_uc import (
    VoipUcScanner, analyze_voip_differential, analyze_voip_uc,
    discover_voip_corpus)

_FP = "fp-trunk-" + "ab" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _system(name, **over):
    system = {
        "system": name, "system_id": f"id-{name}",
        "platform": "pbx", "environment": "standard",
        "criticality": "standard", "status": "active",
        "owner": "voice-team", "owner_status": "active",
        "transport": "tls", "srtp_enabled": True,
        "allow_anonymous_calling": False, "open_registrar": False,
        "international_dialing": "restricted",
        "premium_rate_allowed": False,
        "external_call_forwarding": "restricted",
        "emergency_calling_enabled": True,
        "emergency_location_update": True,
        "recording_encryption": True,
        "recording_access": "restricted",
        "guest_access": "allowlist",
        "meeting_passcode_required": True,
        "management_interface_public": False,
        "sbc_rate_limiting": True, "registrar_rate_limiting": True,
        "stir_shaken_enabled": True,
        "provisioning_protocol": "https",
        "last_access_review_days_ago": 30,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    system.update(over)
    return system


def _bad_corpus():
    systems = [
        _system("acme-clear", environment="production",
                transport="udp"),
        _system("acme-media", environment="production",
                srtp_enabled=False),
        _system("acme-anon", environment="production",
                allow_anonymous_calling=True),
        _system("acme-open", environment="production",
                open_registrar=True),
        _system("acme-intl", environment="production",
                international_dialing="unrestricted"),
        _system("acme-premium", environment="production",
                premium_rate_allowed=True),
        _system("acme-fwd", environment="production",
                external_call_forwarding="unrestricted"),
        _system("acme-cred-prod", environment="production",
                credential_fingerprints=[_FP]),
        _system("acme-cred-lab", environment="dev",
                credential_fingerprints=[_FP]),
        _system("acme-e911", environment="production",
                emergency_calling_enabled=False),
        _system("acme-loc", criticality="critical",
                emergency_location_update=False),
        _system("acme-rec", criticality="critical",
                recording_encryption=False),
        _system("acme-recacc", environment="production",
                recording_access="public"),
        _system("acme-guest", environment="production",
                guest_access="unrestricted"),
        _system("acme-pass", environment="production",
                meeting_passcode_required=False),
        _system("acme-mgmt", environment="production",
                management_interface_public=True),
        _system("acme-rate", environment="production",
                sbc_rate_limiting=False),
        _system("acme-stir", environment="production",
                stir_shaken_enabled=False),
        _system("acme-prov", environment="production",
                provisioning_protocol="tftp"),
        _system("acme-ownerless", environment="production",
                owner=""),
        _system("acme-legacy", owner_status="terminated"),
        _system("acme-retired", status="decommissioned",
                enabled=True),
        _system("acme-twin-a", system_id="id-duplicate"),
        _system("acme-twin-b", system_id="id-duplicate"),
        _system("acme-stale", criticality="critical",
                last_access_review_days_ago=500),
    ]
    for i in range(4):
        systems.append(_system(
            f"acme-drift-{i}", policy_group="acme-transport-policy",
            transport="udp" if i == 0 else "tls"))
    events = [
        {"system": "acme-ghost", "action": "outbound_call",
         "status": "answered", "destination": "+442071234567"},
        {"system": "acme-clear", "action": "outbound_call",
         "caller_type": "anonymous", "external": True,
         "destination": "+19005550100", "status": "completed"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "voip.discovery.cleartext_sip_prod_system",
    "voip.discovery.srtp_disabled_prod_system",
    "voip.discovery.anonymous_calling_prod_system",
    "voip.discovery.open_registrar_prod_system",
    "voip.discovery.toll_fraud_dialplan_prod_system",
    "voip.discovery.premium_rate_unrestricted_prod_system",
    "voip.discovery.external_forwarding_unrestricted_prod_system",
    "voip.discovery.trunk_credential_fingerprint_shared_across_systems",
    "voip.discovery.trunk_credential_fingerprint_shared_prod_nonprod",
    "voip.discovery.emergency_calling_missing_prod_system",
    "voip.discovery.emergency_location_stale_critical_system",
    "voip.discovery.recording_unencrypted_critical_system",
    "voip.discovery.recording_access_unrestricted_prod_system",
    "voip.discovery.uc_guest_access_unrestricted_prod_system",
    "voip.discovery.meeting_passcode_disabled_prod_system",
    "voip.discovery.sbc_management_exposed_prod_system",
    "voip.discovery.rate_limiting_disabled_prod_system",
    "voip.discovery.stir_shaken_disabled_prod_system",
    "voip.discovery.provisioning_cleartext_prod_system",
    "voip.discovery.transport_policy_drift_outlier",
    "voip.discovery.ownerless_prod_system",
    "voip.discovery.terminated_owner_active_system",
    "voip.discovery.decommissioned_system_still_enabled",
    "voip.discovery.duplicate_system_identity",
    "voip.discovery.stale_access_review_critical_system",
    "voip.discovery.call_event_unknown_system",
    "voip.discovery.call_event_anonymous_external_call",
}


def test_discovery_bad_corpus_fires_all():
    systems, events = _bad_corpus()
    findings, inventory = discover_voip_corpus(systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), \
        _DISCOVERY_EXPECTED - _ids(findings)
    assert inventory["systems"] == len(systems)
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.confidence == "POSSIBLE" and f.tier == "observed"
               for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)


def test_discovery_clean_corpus_no_findings():
    systems = [_system(f"clean-{i}",
                       environment="production" if i == 0
                       else "standard",
                       criticality="critical" if i == 1
                       else "standard") for i in range(4)]
    events = [{"system": "clean-0", "action": "outbound_call",
               "caller_type": "member", "external": True,
               "status": "completed"}]
    findings, _ = discover_voip_corpus(systems, events=events)
    assert findings == []


def test_discovery_nested_export_base_analyzer():
    system = _system("nested-prod", environment="production",
                     transport="tls")
    system["export"] = {"transport": "udp", "allowguest": "yes",
                        "srtp_enabled": False}
    findings, _ = discover_voip_corpus([system])
    ids = _ids(findings)
    assert "voip.discovery.cleartext_sip_prod_system" in ids
    assert "voip.discovery.anonymous_calling_prod_system" in ids
    assert "voip.discovery.srtp_disabled_prod_system" in ids


def _diff_pair():
    baseline_systems = [
        _system("d-clear", environment="production"),
        _system("d-controls", environment="production"),
        _system("d-cred-a",
                credential_fingerprints=["fp-a-" + "55" * 8]),
        _system("d-cred-b",
                credential_fingerprints=["fp-b-" + "66" * 8]),
        _system("d-owner"),
        _system("d-retired", status="decommissioned", enabled=False),
        _system("d-review", last_access_review_days_ago=300),
    ]
    baseline = {"voice_systems": baseline_systems,
                "call_events": [{"system": "d-clear",
                                 "action": "outbound_call",
                                 "status": "completed"}]}
    current = copy.deepcopy(baseline)
    by_name = {s["system"]: s for s in current["voice_systems"]}
    by_name["d-clear"]["transport"] = "udp"
    by_name["d-controls"].update(
        srtp_enabled=False, allow_anonymous_calling=True,
        open_registrar=True, international_dialing="unrestricted",
        premium_rate_allowed=True,
        external_call_forwarding="unrestricted",
        emergency_calling_enabled=False, recording_encryption=False,
        guest_access="unrestricted", meeting_passcode_required=False,
        management_interface_public=True, sbc_rate_limiting=False,
        stir_shaken_enabled=False)
    by_name["d-cred-a"]["credential_fingerprints"] = [_FP]
    by_name["d-cred-b"]["credential_fingerprints"] = [_FP]
    by_name["d-owner"]["owner"] = ""
    by_name["d-retired"]["enabled"] = True
    by_name["d-review"]["last_access_review_days_ago"] = 640
    current["call_events"].append(
        {"system": "d-shadow", "action": "outbound_call",
         "status": "answered"})
    return baseline, current


_DIFF_EXPECTED = {
    "voip.diff.cleartext_sip_introduced_prod",
    "voip.diff.srtp_disabled_since_baseline",
    "voip.diff.anonymous_calling_introduced",
    "voip.diff.open_registrar_introduced",
    "voip.diff.international_dialing_broadened",
    "voip.diff.premium_rate_unrestricted_introduced",
    "voip.diff.external_forwarding_broadened",
    "voip.diff.trunk_credential_fingerprint_newly_shared",
    "voip.diff.emergency_calling_removed",
    "voip.diff.recording_encryption_removed",
    "voip.diff.guest_access_broadened",
    "voip.diff.meeting_passcode_requirement_removed",
    "voip.diff.sbc_management_newly_exposed",
    "voip.diff.rate_limiting_removed",
    "voip.diff.stir_shaken_disabled_since_baseline",
    "voip.diff.system_became_ownerless_or_terminated",
    "voip.diff.decommissioned_system_newly_enabled",
    "voip.diff.access_review_staleness_crossed_threshold",
    "voip.diff.new_shadow_call_event",
}


def test_differential_regressions_fire_all():
    baseline, current = _diff_pair()
    findings, inventory = analyze_voip_differential(baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), \
        _DIFF_EXPECTED - _ids(findings)
    assert inventory["corpus_seeded_offline"] is True
    assert all(f.confidence != "VERIFIED" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_voip_differential(baseline, baseline)[0] == []
    assert analyze_voip_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_system_events():
    systems = [
        _system("trap-dev", environment="dev", transport="udp",
                srtp_enabled=False, allow_anonymous_calling=True,
                open_registrar=True,
                international_dialing="unrestricted",
                premium_rate_allowed=True, owner="",
                emergency_calling_enabled=False),
        _system("trap-retired", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"system": "trap-partial-prod",
         "environment": "production"},
    ]
    events = [
        {"system": "trap-ghost", "action": "outbound_call",
         "status": "failed"},
        {"system": "monitoring-sbc-1", "action": "health_call",
         "status": "completed"},
        {"system": "trap-dev", "action": "internal_call",
         "caller_type": "anonymous", "external": False,
         "status": "completed"},
    ]
    findings, _ = discover_voip_corpus(systems, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    systems, events = _bad_corpus()
    bundle = {"voice_corpus": systems, "call_events": events}
    result = analyze_voip_uc(bundle, source="bundle.json")
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.metadata["discovery"]["systems"] == len(systems)
    assert result.metadata["summary"]["checks_total"] == 80
    # JSON string bundle routes the same way.
    result2 = analyze_voip_uc(json.dumps(bundle), source="b.json")
    assert _DISCOVERY_EXPECTED <= _ids(result2.findings)
    path = tmp_path / "voip-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = VoipUcScanner(settings=SimpleNamespace(
        voip_uc_paths=[str(path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["systems"] == len(systems)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.lane_depth import LANE_DEPTH
    from app.voip_diff import CHECK_IDS as DIFF_IDS
    from app.voip_uc import CHECK_IDS as BASE_IDS
    catalog = {c.id for c in list_checks("voip_uc")}
    assert catalog == set(BASE_IDS) | set(DIFF_IDS)
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["voip_uc"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 10
