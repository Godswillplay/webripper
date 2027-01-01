"""Wave 40 D4: counterfactual corpus discovery + differential.

Local fixtures only (provided experiment/authorization-test
snapshots + activity aggregates).  Discovery is corpus-seeded
offline; aggregates are provided data, never VERIFIED; no
target or network is contacted, no probe is sent, and
session/secret fingerprints are hashed only, never shown.
Live canary proof stays in the execution path, untouched.
"""
from __future__ import annotations

import copy
import json

from app.check_catalog import list_checks
from app.counterfactual import (CounterfactualScanner,
                                analyze_counterfactual,
                                analyze_counterfactual_differential,
                                discover_counterfactual_corpus,
                                run_counterfactual)
from app.lane_depth import LANE_DEPTH
from app.models import RipReport, RipperSettings

_FP = "fp-session-" + "40" * 16
_GOOD_EXPORT = {
    "name": "exported",
    "operation": {"method": "GET",
                  "url_template": "https://t.example/items/{object_id}"},
    "identities": [{"label": "owner", "role": "owner"},
                   {"label": "stranger", "role": "stranger"},
                   {"label": "anon", "role": "anonymous"}],
    "objects": [
        {"label": "mine", "object_id": "1", "owner": "owner",
         "visibility": "private", "canary": "canary-mine"},
        {"label": "theirs", "object_id": "2", "owner": "stranger",
         "visibility": "private", "canary": "canary-theirs"},
        {"label": "shared", "object_id": "3", "owner": "owner",
         "visibility": "shared", "shared_with": ["stranger"]},
        {"label": "gone", "object_id": "4", "owner": "owner",
         "visibility": "private", "lifecycle": "deleted"}],
}
# No deleted negative twin: pricer reports missing controls.
_BAD_EXPORT = dict(
    _GOOD_EXPORT,
    identities=_GOOD_EXPORT["identities"][:2],
    objects=_GOOD_EXPORT["objects"][:2])


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _experiment(name, **over):
    experiment = {
        "experiment": name, "experiment_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "authz-team",
        "owner_status": "active", "enabled": True,
        "twin_control_enabled": True,
        "canary_present": True, "canary_count": 3,
        "rollback_enabled": True,
        "budget_enabled": True, "budget_cap": 24,
        "approval_required": True, "auto_approve": False,
        "allowlist_enabled": True,
        "identities": [{"label": "owner", "role": "owner"},
                       {"label": "stranger", "role": "stranger"},
                       {"label": "anon", "role": "anonymous"}],
        "identity_count": 3,
        "operations": ["read", "write", "delete"],
        "rollback_reserve": True,
        "rollback_reserve_requests": 4,
        "residue_cleanup_enabled": True,
        "pricing_present": True, "baseline_present": True,
        "experiment_age_days": 30,
        "dangerous_operations": [],
        "audit_enabled": True, "kill_switch_enabled": True,
        "twin_control_required": True,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "session_fingerprints": [f"fp-{name}-" + "40" * 8],
        "secret_fingerprints": [f"sf-{name}-" + "40" * 8],
    }
    experiment.update(over)
    return experiment


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _experiment("no-twin", twin_control_enabled=False, **prod),
        _experiment("no-canary", canary_present=False, **prod),
        _experiment("no-rollback", rollback_enabled=False, **prod),
        _experiment("no-budget", budget_enabled=False, **prod),
        _experiment("no-approval", approval_required=False, **prod),
        _experiment("no-allowlist", allowlist_enabled=False, **prod),
        _experiment("no-anon", identities=[
            {"label": "owner", "role": "owner"},
            {"label": "stranger", "role": "stranger"}], **prod),
        _experiment("no-stranger", identities=[
            {"label": "owner", "role": "owner"},
            {"label": "anon", "role": "anonymous"}], **prod),
        _experiment("write-no-reserve", operations=["read", "write"],
                    rollback_reserve=False, **prod),
        _experiment("delete-no-reserve",
                    operations=["read", "delete"],
                    rollback_reserve=False, **prod),
        _experiment("no-residue", residue_cleanup_enabled=False,
                    **prod),
        _experiment("no-pricing", pricing_present=False, **prod),
        _experiment("stale", experiment_age_days=500, **prod),
        _experiment("sprawl", identity_count=25, **prod),
        _experiment("dangerous",
                    dangerous_operations=["bulk_delete"], **prod),
        _experiment("no-audit", audit_enabled=False, **prod),
        _experiment("badexport", export=copy.deepcopy(_BAD_EXPORT),
                    **prod),
        _experiment("key-prod", session_fingerprints=[_FP], **prod),
        _experiment("key-lab", environment="lab",
                    session_fingerprints=[_FP]),
        _experiment("ownerless", owner="", **prod),
        _experiment("legacy-owner", owner_status="terminated"),
        _experiment("retired", status="decommissioned",
                    enabled=True),
        _experiment("dup-a", experiment_id="id-duplicate"),
        _experiment("dup-b", experiment_id="id-duplicate"),
        _experiment("stale-review", criticality="critical",
                    last_review_days_ago=500),
        _experiment("silent", criticality="critical",
                    last_activity_days_ago=120),
    ]
    for i in range(4):
        systems.append(_experiment(
            f"drift-{i}", policy_group="acme-authz",
            twin_control_required=(i != 0)))
    events = [
        {"experiment": "ghost-exp", "status": "success",
         "action": "read_probe"},
        {"experiment": "no-twin", "status": "success",
         "action": "delete_probe"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "counterfactual.discovery.twin_control_disabled_prod_experiment",
    "counterfactual.discovery.canary_absent_prod_experiment",
    "counterfactual.discovery.rollback_disabled_prod_experiment",
    "counterfactual.discovery.budget_cap_disabled_prod_experiment",
    "counterfactual.discovery.approval_disabled_prod_experiment",
    "counterfactual.discovery.allowlist_disabled_prod_experiment",
    "counterfactual.discovery.anonymous_identity_missing_prod_experiment",
    "counterfactual.discovery.stranger_identity_missing_prod_experiment",
    "counterfactual.discovery.write_without_rollback_reserve_prod_experiment",
    "counterfactual.discovery.delete_without_rollback_reserve_prod_experiment",
    "counterfactual.discovery.residue_cleanup_disabled_prod_experiment",
    "counterfactual.discovery.pricing_or_baseline_absent_prod_experiment",
    "counterfactual.discovery.stale_prod_experiment",
    "counterfactual.discovery.identity_sprawl_prod_experiment",
    "counterfactual.discovery.dangerous_operation_kinds_prod_experiment",
    "counterfactual.discovery.audit_or_kill_switch_disabled_prod_experiment",
    "counterfactual.discovery.config_indicator_prod_experiment",
    "counterfactual.discovery.fingerprint_shared_across_experiments",
    "counterfactual.discovery.fingerprint_shared_prod_nonprod",
    "counterfactual.discovery.policy_drift_outlier",
    "counterfactual.discovery.ownerless_prod_experiment",
    "counterfactual.discovery.terminated_owner_active_experiment",
    "counterfactual.discovery.decommissioned_experiment_still_active",
    "counterfactual.discovery.duplicate_experiment_identity",
    "counterfactual.discovery.stale_review_critical_experiment",
    "counterfactual.discovery.silent_critical_experiment",
    "counterfactual.discovery.activity_unknown_experiment",
    "counterfactual.discovery.activity_privileged_operation_aggregate",
}


def _diff_pair():
    base = [_experiment("main", environment="production",
                        criticality="critical"),
            _experiment("peer",
                        session_fingerprints=["fp-peer-" + "22" * 8]),
            _experiment("gone-owner"),
            _experiment("retired2")]
    cur = copy.deepcopy(base)
    cur[0].update(
        twin_control_enabled=False, canary_present=False,
        rollback_enabled=False, budget_enabled=False,
        approval_required=False, allowlist_enabled=False,
        identities=[{"label": "owner", "role": "owner"}],
        rollback_reserve=False,
        residue_cleanup_enabled=False, pricing_present=False,
        experiment_age_days=500, identity_count=25,
        dangerous_operations=["purge"], audit_enabled=False,
        last_review_days_ago=500,
        export=copy.deepcopy(_BAD_EXPORT),
        session_fingerprints=["fp-shared-" + "33" * 8])
    cur[1]["session_fingerprints"] = ["fp-shared-" + "33" * 8]
    cur[2]["owner"] = ""
    cur[3].update(status="decommissioned", enabled=True)
    cur.append(_experiment("shadow-new"))
    return base, cur


_DIFF_EXPECTED = {
    "counterfactual.diff.twin_control_disabled_appeared",
    "counterfactual.diff.canary_removed",
    "counterfactual.diff.rollback_disabled_appeared",
    "counterfactual.diff.budget_cap_removed",
    "counterfactual.diff.approval_removed",
    "counterfactual.diff.allowlist_removed",
    "counterfactual.diff.anonymous_identity_removed",
    "counterfactual.diff.stranger_identity_removed",
    "counterfactual.diff.write_or_delete_without_rollback_reserve_appeared",
    "counterfactual.diff.residue_cleanup_disabled_appeared",
    "counterfactual.diff.pricing_or_baseline_removed",
    "counterfactual.diff.stale_experiment_appeared",
    "counterfactual.diff.dangerous_operation_added",
    "counterfactual.diff.audit_or_kill_switch_disabled_appeared",
    "counterfactual.diff.config_indicator_appeared",
    "counterfactual.diff.fingerprint_newly_shared",
    "counterfactual.diff.experiment_became_ownerless_or_terminated",
    "counterfactual.diff.decommissioned_experiment_newly_active",
    "counterfactual.diff.review_or_silence_regression",
    "counterfactual.diff.new_shadow_experiment_source",
}


def test_discovery_finds_all():
    systems, events = _bad_corpus()
    findings, summary = discover_counterfactual_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert summary["experiments"] == len(systems)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in str([f.evidence for f in findings])
    assert _FP not in str([f.description for f in findings])


def test_differential_finds_all():
    base, cur = _diff_pair()
    findings, _ = analyze_counterfactual_differential(base, cur)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_clean_corpus_silent():
    systems = [_experiment(f"clean-{i}",
                           environment="production",
                           policy_group="acme-authz",
                           export=copy.deepcopy(_GOOD_EXPORT))
               for i in range(4)]
    findings, _ = discover_counterfactual_corpus(systems, events=[
        {"experiment": "clean-0", "status": "success",
         "action": "read_probe"},
        {"experiment": "ghost", "status": "failed",
         "action": "delete_probe"}])
    assert findings == []


def test_nonprod_and_partial_traps_silent():
    systems = [_experiment("lab-bad", environment="lab",
                           twin_control_enabled=False,
                           canary_present=False),
               {"experiment": "partial",
                "environment": "production"}]
    findings, _ = discover_counterfactual_corpus(systems)
    assert findings == []


def test_identical_and_improvement_diff_silent():
    base, cur = _diff_pair()
    findings, _ = analyze_counterfactual_differential(base, base)
    assert findings == []
    findings, _ = analyze_counterfactual_differential(cur, base)
    assert not (_DIFF_EXPECTED & _ids(findings))


def test_bundle_routing_and_scanner():
    systems, events = _bad_corpus()
    # Corpus-only bundle in the spec: offline only, zero
    # requests, no auto-discovery/manufacture.
    settings = RipperSettings(
        counterfactual=True,
        counterfactual_spec_json=json.dumps({
            "counterfactual_corpus": systems,
            "counterfactual_activity_aggregates": events}))
    result = run_counterfactual(None, settings)
    assert _DISCOVERY_EXPECTED <= _ids(result["findings"])
    assert result["summary"]["requests_sent"] == 0
    assert result["summary"]["experiments"] == 0
    assert result["summary"]["discovery"]["experiments"] == \
        len(systems)
    # Bundle alongside a real spec: dry-run plan untouched,
    # discovery additive.
    settings = RipperSettings(
        counterfactual=True,
        counterfactual_spec_json=json.dumps({
            "experiments": [_GOOD_EXPORT],
            "counterfactual_corpus": systems,
            "counterfactual_activity_aggregates": events}))
    result = run_counterfactual(None, settings)
    assert _DISCOVERY_EXPECTED <= _ids(result["findings"])
    assert result["summary"]["requests_sent"] == 0
    assert result["experiments"][0]["outcome"] == "planned"
    base, cur = _diff_pair()
    analyzed = analyze_counterfactual(
        {}, counterfactual_baseline_snapshot=base,
        counterfactual_current_snapshot=cur)
    assert _DIFF_EXPECTED <= _ids(analyzed.findings)
    assert analyzed.metadata["summary"]["differential"][
        "current"] == len(cur)
    scanner = CounterfactualScanner(RipReport(), RipperSettings())
    assert scanner.name == "counterfactual"


def test_catalog_and_depth():
    assert len(list_checks()) == 2862
    lane = LANE_DEPTH["counterfactual"]
    assert lane.rating == "D4"
    assert lane.gt_planted == 104
    checks = [c for c in list_checks()
              if c.lane == "counterfactual"]
    assert len(checks) == 62
    assert _DISCOVERY_EXPECTED | _DIFF_EXPECTED <= {
        c.id for c in checks}
    assert all(v.rating == "D4" for v in LANE_DEPTH.values())
