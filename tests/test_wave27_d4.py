"""Wave 27 D4: forensics corpus discovery + differential.

Local fixtures only (provided evidence-source snapshots + event
aggregates).  Discovery is corpus-seeded offline; aggregates are
provided data, never VERIFIED; nothing is collected or probed.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.forensics import (
    ForensicsScanner, analyze_forensics,
    analyze_forensics_differential, discover_forensics_corpus)

_FP = "fp-collector-" + "ab" * 16
_IOC = "ioc-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _source(name, **over):
    source = {
        "source": name, "source_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "dfir-team",
        "owner_status": "active", "enabled": True,
        "audit_logging": True, "log_forwarding": True,
        "retention_days": 365, "clock_skew_seconds": 5,
        "integrity_chain": True, "encryption_at_rest": True,
        "tamper_protection": True, "process_logging": True,
        "command_line_logging": True, "scriptblock_logging": True,
        "collector_status": "supported",
        "last_review_days_ago": 30, "last_event_days_ago": 0,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    source.update(over)
    return source


def _bad_corpus():
    prod = {"environment": "production"}
    auth_export = {"logs": {"auth.log": "\n".join(
        [f"2026-12-01T10:{i:02d}:00Z sshd Failed password for admin "
         f"from 203.0.113.9 port 22" for i in range(15)]
        + ["2026-12-01T10:20:00Z sshd Accepted password for admin "
           "from 203.0.113.9 port 22"])}}
    sources = [
        _source("audit-off", audit_logging=False, **prod),
        _source("forward-off", log_forwarding=False, **prod),
        _source("retention-short", retention_days=14, **prod),
        _source("skewed", clock_skew_seconds=3600, **prod),
        _source("integrity-off", integrity_chain=False, **prod),
        _source("encryption-off", encryption_at_rest=False, **prod),
        _source("tamper-off", tamper_protection=False, **prod),
        _source("process-off", process_logging=False, **prod),
        _source("cmdline-off", command_line_logging=False, **prod),
        _source("scriptblock-off", scriptblock_logging=False,
                **prod),
        _source("cleared", log_cleared=True, **prod),
        # Base-analyzer driven: nested auth export shows
        # success-after-failures.
        _source("compromised", export=auth_export, **prod),
        _source("persistent", persistence_indicator=True, **prod),
        _source("lsass", credential_access_indicator=True, **prod),
        _source("timestomped", artifact_tampering_indicator=True,
                **prod),
        _source("eol-collector", criticality="critical",
                collector_status="eol"),
        _source("cred-prod", credential_fingerprints=[_FP], **prod),
        _source("cred-lab", environment="lab",
                credential_fingerprints=[_FP]),
        _source("ioc-a", indicator_fingerprints=[_IOC], **prod),
        _source("ioc-b", indicator_fingerprints=[_IOC]),
        _source("ownerless", owner="", **prod),
        _source("legacy-owner", owner_status="terminated"),
        _source("retired", status="decommissioned", enabled=True),
        _source("dup-a", source_id="id-duplicate"),
        _source("dup-b", source_id="id-duplicate"),
        _source("stale", criticality="critical",
                last_review_days_ago=500),
        _source("silent", criticality="critical",
                last_event_days_ago=45),
    ]
    for i in range(4):
        sources.append(_source(
            f"drift-{i}", policy_group="acme-collection",
            audit_logging=(i != 0)))
    events = [
        {"source": "ghost-host", "status": "observed",
         "kind": "auth_success"},
        {"source": "audit-off", "status": "observed",
         "kind": "log_cleared"},
    ]
    return sources, events


_DISCOVERY_EXPECTED = {
    "forensics.discovery.audit_logging_disabled_prod_source",
    "forensics.discovery.log_forwarding_disabled_prod_source",
    "forensics.discovery.short_retention_prod_source",
    "forensics.discovery.clock_skew_prod_source",
    "forensics.discovery.integrity_chain_disabled_prod_source",
    "forensics.discovery.evidence_encryption_disabled_prod_source",
    "forensics.discovery.tamper_protection_disabled_prod_source",
    "forensics.discovery.process_logging_disabled_prod_source",
    "forensics.discovery.commandline_logging_disabled_prod_source",
    "forensics.discovery.scriptblock_logging_disabled_prod_source",
    "forensics.discovery.log_cleared_prod_source",
    "forensics.discovery.auth_compromise_indicator_prod_source",
    "forensics.discovery.persistence_indicator_prod_source",
    "forensics.discovery.credential_access_indicator_prod_source",
    "forensics.discovery.artifact_tampering_indicator_prod_source",
    "forensics.discovery.collector_eol_critical_source",
    "forensics.discovery.credential_fingerprint_shared_across_sources",
    "forensics.discovery.credential_fingerprint_shared_prod_nonprod",
    "forensics.discovery.indicator_fingerprint_shared_across_sources",
    "forensics.discovery.policy_drift_outlier",
    "forensics.discovery.ownerless_prod_source",
    "forensics.discovery.terminated_owner_active_source",
    "forensics.discovery.decommissioned_source_still_enabled",
    "forensics.discovery.duplicate_source_identity",
    "forensics.discovery.stale_review_critical_source",
    "forensics.discovery.silent_critical_source",
    "forensics.discovery.event_unknown_source",
    "forensics.discovery.event_log_cleared_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    sources, events = _bad_corpus()
    findings, inventory = discover_forensics_corpus(
        sources, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["sources"] == len(sources)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)
    assert _IOC not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    sources = [_source(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"source": "clean-0", "status": "observed",
               "kind": "auth_success"}]
    findings, _ = discover_forensics_corpus(sources, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_sources = [
        _source("controls", environment="production"),
        _source("cred-a", credential_fingerprints=["fp-a-" + "34" * 8]),
        _source("cred-b", credential_fingerprints=["fp-b-" + "56" * 8]),
        _source("owner-src"),
        _source("retired", status="decommissioned", enabled=False),
        _source("review-src", last_review_days_ago=200),
    ]
    baseline = {"sources": baseline_sources,
                "event_aggregates": [{
                    "source": "controls", "status": "observed",
                    "kind": "auth_success"}]}
    current = copy.deepcopy(baseline)
    by_name = {s["source"]: s for s in current["sources"]}
    by_name["controls"].update(
        audit_logging=False, log_forwarding=False,
        retention_days=7, clock_skew_seconds=7200,
        integrity_chain=False, encryption_at_rest=False,
        tamper_protection=False, process_logging=False,
        command_line_logging=False, scriptblock_logging=False,
        log_cleared=True, auth_compromise_indicator=True,
        persistence_indicator=True,
        credential_access_indicator=True,
        collector_status="unsupported")
    by_name["cred-a"]["credential_fingerprints"] = [_FP]
    by_name["cred-b"]["credential_fingerprints"] = [_FP]
    by_name["owner-src"]["owner"] = ""
    by_name["retired"]["enabled"] = True
    by_name["review-src"]["last_review_days_ago"] = 700
    current["event_aggregates"].append(
        {"source": "shadow-host", "status": "observed",
         "kind": "auth_success"})
    return baseline, current


_DIFF_EXPECTED = {
    "forensics.diff.audit_logging_disabled",
    "forensics.diff.log_forwarding_lost",
    "forensics.diff.retention_crossed_threshold",
    "forensics.diff.clock_skew_introduced",
    "forensics.diff.integrity_chain_disabled",
    "forensics.diff.evidence_encryption_disabled",
    "forensics.diff.tamper_protection_disabled",
    "forensics.diff.process_logging_disabled",
    "forensics.diff.commandline_logging_disabled",
    "forensics.diff.scriptblock_logging_disabled",
    "forensics.diff.log_cleared_appeared_prod",
    "forensics.diff.auth_compromise_indicator_appeared",
    "forensics.diff.persistence_indicator_appeared",
    "forensics.diff.credential_access_indicator_appeared",
    "forensics.diff.collector_support_ended",
    "forensics.diff.credential_fingerprint_newly_shared",
    "forensics.diff.source_became_ownerless_or_terminated",
    "forensics.diff.decommissioned_source_newly_enabled",
    "forensics.diff.review_staleness_crossed_threshold",
    "forensics.diff.new_shadow_event_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_forensics_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_sources"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_forensics_differential(baseline, baseline)[0] == []
    assert analyze_forensics_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_collector_events():
    sources = [
        _source("trap-dev", environment="dev", audit_logging=False,
                log_forwarding=False, owner="",
                tamper_protection=False, retention_days=1),
        _source("trap-retired", status="decommissioned",
                enabled=False, owner_status="terminated"),
        {"source": "trap-partial", "environment": "production"},
    ]
    events = [
        {"source": "trap-ghost", "status": "failed",
         "kind": "log_cleared"},
        {"source": "collector-1", "status": "observed",
         "kind": "auth_success"},
        {"source": "trap-dev", "status": "failed",
         "kind": "log_cleared"},
    ]
    findings, _ = discover_forensics_corpus(sources, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    sources, events = _bad_corpus()
    bundle = {"forensics_corpus": sources, "event_aggregates": events}
    result = analyze_forensics(bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.discovery["sources"] == len(sources)
    baseline, current = _diff_pair()
    result2 = analyze_forensics(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    path = tmp_path / "forensics-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = ForensicsScanner(settings=SimpleNamespace(
        forensics_paths=[str(path)]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["sources"] == len(sources)
    assert scan.metadata["summary"]["checks_total"] == 103


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.forensics_diff import CHECK_IDS as DIFF_IDS
    from app.lane_depth import LANE_DEPTH
    catalog = {c.id for c in list_checks("forensics")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 103
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["forensics"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
