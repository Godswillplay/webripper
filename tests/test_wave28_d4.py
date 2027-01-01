"""Wave 28 D4: detection_soc corpus discovery + differential.

Local fixtures only (provided detection rule/sensor snapshots +
alert aggregates).  Discovery is corpus-seeded offline;
aggregates are provided data, never VERIFIED; nothing is
connected to or probed.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.detection_soc import (
    DetectionSocScanner, analyze_detection_differential,
    analyze_detection_soc, discover_detection_corpus)

_FP = "fp-sensor-" + "ab" * 16
_RULE = "rule-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _system(name, **over):
    system = {
        "system": name, "system_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "detection-team",
        "owner_status": "active", "enabled": True,
        "detection_engine_enabled": True,
        "alert_routing_enabled": True, "heartbeat_enabled": True,
        "tamper_protection": True,
        "telemetry_ingestion_enabled": True,
        "correlation_enabled": True, "rule_testing_enabled": True,
        "retention_days": 365, "ingest_lag_minutes": 5,
        "drop_rate_percent": 0.5, "sensor_status": "supported",
        "last_review_days_ago": 30, "last_alert_days_ago": 0,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    system.update(over)
    return system


def _bad_corpus():
    prod = {"environment": "production"}
    broad_export = {"rules": [{
        "id": "soc-broad", "title": "Wildcard Everything",
        "query": "index=* | search *", "level": "high",
        "enabled": True}]}
    systems = [
        _system("engine-off", detection_engine_enabled=False, **prod),
        _system("routing-off", alert_routing_enabled=False, **prod),
        _system("heartbeat-off", heartbeat_enabled=False, **prod),
        _system("tamper-off", tamper_protection=False, **prod),
        _system("telemetry-off", telemetry_ingestion_enabled=False,
                **prod),
        _system("correlation-off", correlation_enabled=False, **prod),
        _system("testing-off", rule_testing_enabled=False, **prod),
        _system("retention-short", retention_days=14, **prod),
        _system("laggy", ingest_lag_minutes=240, **prod),
        _system("droppy", drop_rate_percent=12.0, **prod),
        # Base-analyzer driven: nested export has a broad rule.
        _system("broad", export=broad_export, **prod),
        _system("disabled-critical",
                disabled_critical_coverage_indicator=True, **prod),
        _system("noisy", high_fp_indicator=True, **prod),
        _system("autoclose", auto_close_indicator=True, **prod),
        _system("suppressed", overbroad_suppression_indicator=True,
                **prod),
        _system("eol-sensor", criticality="critical",
                sensor_status="eol"),
        _system("cred-prod", credential_fingerprints=[_FP], **prod),
        _system("cred-lab", environment="lab",
                credential_fingerprints=[_FP]),
        _system("rule-a", rule_fingerprints=[_RULE], **prod),
        _system("rule-b", rule_fingerprints=[_RULE]),
        _system("ownerless", owner="", **prod),
        _system("legacy-owner", owner_status="terminated"),
        _system("retired", status="decommissioned", enabled=True),
        _system("dup-a", system_id="id-duplicate"),
        _system("dup-b", system_id="id-duplicate"),
        _system("stale", criticality="critical",
                last_review_days_ago=500),
        _system("silent", criticality="critical",
                last_alert_days_ago=45),
    ]
    for i in range(4):
        systems.append(_system(
            f"drift-{i}", policy_group="acme-detection",
            detection_engine_enabled=(i != 0)))
    events = [
        {"system": "ghost-sensor", "status": "observed",
         "kind": "alert_fired"},
        {"system": "engine-off", "status": "observed",
         "kind": "critical_alert"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "detection_soc.discovery.detection_engine_disabled_prod_system",
    "detection_soc.discovery.alert_routing_disabled_prod_system",
    "detection_soc.discovery.heartbeat_disabled_prod_system",
    "detection_soc.discovery.tamper_protection_disabled_prod_system",
    "detection_soc.discovery.telemetry_ingestion_disabled_prod_system",
    "detection_soc.discovery.correlation_disabled_prod_system",
    "detection_soc.discovery.rule_testing_disabled_prod_system",
    "detection_soc.discovery.short_retention_prod_system",
    "detection_soc.discovery.ingest_lag_prod_system",
    "detection_soc.discovery.high_drop_rate_prod_system",
    "detection_soc.discovery.broad_rule_indicator_prod_system",
    "detection_soc.discovery.disabled_critical_coverage_indicator_prod_system",
    "detection_soc.discovery.high_fp_indicator_prod_system",
    "detection_soc.discovery.auto_close_indicator_prod_system",
    "detection_soc.discovery.overbroad_suppression_indicator_prod_system",
    "detection_soc.discovery.sensor_eol_critical_system",
    "detection_soc.discovery.credential_fingerprint_shared_across_systems",
    "detection_soc.discovery.credential_fingerprint_shared_prod_nonprod",
    "detection_soc.discovery.rule_fingerprint_shared_across_systems",
    "detection_soc.discovery.policy_drift_outlier",
    "detection_soc.discovery.ownerless_prod_system",
    "detection_soc.discovery.terminated_owner_active_system",
    "detection_soc.discovery.decommissioned_system_still_enabled",
    "detection_soc.discovery.duplicate_system_identity",
    "detection_soc.discovery.stale_review_critical_system",
    "detection_soc.discovery.silent_critical_system",
    "detection_soc.discovery.alert_unknown_system",
    "detection_soc.discovery.alert_critical_unactioned_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    systems, events = _bad_corpus()
    findings, inventory = discover_detection_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["systems"] == len(systems)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)
    assert _RULE not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    systems = [_system(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"system": "clean-0", "status": "observed",
               "kind": "alert_fired"}]
    findings, _ = discover_detection_corpus(systems, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_systems = [
        _system("controls", environment="production"),
        _system("cred-a", credential_fingerprints=["fp-a-" + "34" * 8]),
        _system("cred-b", credential_fingerprints=["fp-b-" + "56" * 8]),
        _system("owner-src"),
        _system("retired", status="decommissioned", enabled=False),
        _system("review-src", last_review_days_ago=200),
    ]
    baseline = {"systems": baseline_systems,
                "alert_aggregates": [{
                    "system": "controls", "status": "observed",
                    "kind": "alert_fired"}]}
    current = copy.deepcopy(baseline)
    by_name = {s["system"]: s for s in current["systems"]}
    by_name["controls"].update(
        detection_engine_enabled=False,
        alert_routing_enabled=False, heartbeat_enabled=False,
        tamper_protection=False, telemetry_ingestion_enabled=False,
        correlation_enabled=False, rule_testing_enabled=False,
        retention_days=7, ingest_lag_minutes=300,
        drop_rate_percent=20.0, broad_rule_indicator=True,
        disabled_critical_coverage_indicator=True,
        high_fp_indicator=True, auto_close_indicator=True,
        sensor_status="unsupported")
    by_name["cred-a"]["credential_fingerprints"] = [_FP]
    by_name["cred-b"]["credential_fingerprints"] = [_FP]
    by_name["owner-src"]["owner"] = ""
    by_name["retired"]["enabled"] = True
    by_name["review-src"]["last_review_days_ago"] = 700
    current["alert_aggregates"].append(
        {"system": "shadow-sensor", "status": "observed",
         "kind": "alert_fired"})
    return baseline, current


_DIFF_EXPECTED = {
    "detection_soc.diff.detection_engine_disabled",
    "detection_soc.diff.alert_routing_lost",
    "detection_soc.diff.heartbeat_disabled",
    "detection_soc.diff.tamper_protection_disabled",
    "detection_soc.diff.telemetry_ingestion_disabled",
    "detection_soc.diff.correlation_disabled",
    "detection_soc.diff.rule_testing_disabled",
    "detection_soc.diff.retention_crossed_threshold",
    "detection_soc.diff.ingest_lag_crossed_threshold",
    "detection_soc.diff.drop_rate_crossed_threshold",
    "detection_soc.diff.broad_rule_indicator_appeared",
    "detection_soc.diff.disabled_critical_coverage_appeared",
    "detection_soc.diff.high_fp_indicator_appeared",
    "detection_soc.diff.auto_close_indicator_appeared",
    "detection_soc.diff.sensor_support_ended",
    "detection_soc.diff.credential_fingerprint_newly_shared",
    "detection_soc.diff.system_became_ownerless_or_terminated",
    "detection_soc.diff.decommissioned_system_newly_enabled",
    "detection_soc.diff.review_staleness_crossed_threshold",
    "detection_soc.diff.new_shadow_alert_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_detection_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_systems"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_detection_differential(baseline, baseline)[0] == []
    assert analyze_detection_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_known_system_events():
    systems = [
        _system("trap-dev", environment="dev",
                detection_engine_enabled=False,
                alert_routing_enabled=False, owner="",
                tamper_protection=False, retention_days=1),
        _system("trap-retired", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"system": "trap-partial", "environment": "production"},
    ]
    events = [
        {"system": "trap-ghost", "status": "failed",
         "kind": "critical_alert"},
        {"system": "siem-main", "status": "observed",
         "kind": "alert_fired"},
        {"system": "trap-dev", "status": "closed",
         "kind": "critical_alert"},
    ]
    findings, _ = discover_detection_corpus(systems, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    systems, events = _bad_corpus()
    bundle = {"detection_corpus": systems, "alert_aggregates": events}
    result = analyze_detection_soc(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.discovery["systems"] == len(systems)
    baseline, current = _diff_pair()
    result2 = analyze_detection_soc(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    path = tmp_path / "detection-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = DetectionSocScanner(settings=SimpleNamespace(
        detection_soc_paths=[str(path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["systems"] == len(systems)
    assert scan.metadata["summary"]["checks_total"] == 76


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.detection_diff import CHECK_IDS as DIFF_IDS
    from app.lane_depth import LANE_DEPTH
    catalog = {c.id for c in list_checks("detection_soc")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 76
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["detection_soc"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
