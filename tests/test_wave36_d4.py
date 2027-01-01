"""Wave 36 D4: iac corpus discovery + differential.

Local fixtures only (provided stack snapshots + activity
aggregates).  Discovery is corpus-seeded offline; aggregates
are provided data, never VERIFIED; no backend, registry or
cloud is contacted and secret fingerprints are hashed only,
never shown.
"""
from __future__ import annotations

import copy

from app.check_catalog import list_checks
from app.iac import (IacScanner, analyze_iac,
                     analyze_iac_differential,
                     discover_iac_corpus)
from app.lane_depth import LANE_DEPTH
from app.models import RipReport, RipperSettings

_FP = "fp-backend-" + "cd" * 16
_BAD_EXPORT = ('provider "aws" {\n'
               '  access_key = "AKIA' + "X" * 16 + '"\n'
               '  secret_key = "' + "s" * 20 + '"\n}\n')


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _stack(name, **over):
    stack = {
        "stack": name, "stack_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "platform-team",
        "owner_status": "active", "enabled": True,
        "state_public": False, "state_encrypted": True,
        "state_locking": True, "hardcoded_secrets": False,
        "modules_pinned": True, "providers_pinned": True,
        "apply_approval_required": True,
        "plan_review_required": True,
        "policy_checks_enabled": True,
        "drift_detection_enabled": True, "auto_apply": False,
        "destroy_protection": True,
        "sensitive_outputs_marked": True,
        "insecure_variable_defaults": False,
        "long_lived_backend_credentials": False,
        "state_retention_days": 30,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "secret_fingerprints": [f"fp-{name}-" + "36" * 8],
    }
    stack.update(over)
    return stack


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _stack("public-state", state_public=True, **prod),
        _stack("plain-state", state_encrypted=False, **prod),
        _stack("unlocked", state_locking=False, **prod),
        _stack("hardcoded", hardcoded_secrets=True, **prod),
        _stack("unpinned-module", modules_pinned=False, **prod),
        _stack("unpinned-provider", providers_pinned=False, **prod),
        _stack("no-approval", apply_approval_required=False, **prod),
        _stack("no-plan-review", plan_review_required=False, **prod),
        _stack("no-policy", policy_checks_enabled=False, **prod),
        _stack("no-drift", drift_detection_enabled=False, **prod),
        _stack("autoapply", auto_apply=True, **prod),
        _stack("no-destroy-guard", destroy_protection=False, **prod),
        _stack("plain-outputs", sensitive_outputs_marked=False,
               **prod),
        _stack("bad-defaults", insecure_variable_defaults=True,
               **prod),
        _stack("static-creds",
               long_lived_backend_credentials=True, **prod),
        _stack("badconfig", export=_BAD_EXPORT, **prod),
        _stack("retention", state_retention_days=2, **prod),
        _stack("key-prod", secret_fingerprints=[_FP], **prod),
        _stack("key-lab", environment="lab",
               secret_fingerprints=[_FP]),
        _stack("ownerless", owner="", **prod),
        _stack("legacy-owner", owner_status="terminated"),
        _stack("retired", status="decommissioned", enabled=True),
        _stack("dup-a", stack_id="id-duplicate"),
        _stack("dup-b", stack_id="id-duplicate"),
        _stack("stale-review", criticality="critical",
               last_review_days_ago=500),
        _stack("silent", criticality="critical",
               last_activity_days_ago=120),
    ]
    for i in range(4):
        systems.append(_stack(
            f"drift-{i}", policy_group="acme-iac",
            policy_checks_enabled=(i != 0)))
    events = [
        {"stack": "ghost-stack", "status": "success",
         "action": "plan"},
        {"stack": "public-state", "status": "success",
         "action": "destroy"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "iac.discovery.state_public_prod_stack",
    "iac.discovery.state_unencrypted_prod_stack",
    "iac.discovery.state_locking_disabled_prod_stack",
    "iac.discovery.hardcoded_secret_prod_stack",
    "iac.discovery.module_unpinned_prod_stack",
    "iac.discovery.provider_unpinned_prod_stack",
    "iac.discovery.apply_without_approval_prod_stack",
    "iac.discovery.plan_review_absent_prod_stack",
    "iac.discovery.policy_checks_disabled_prod_stack",
    "iac.discovery.drift_detection_disabled_prod_stack",
    "iac.discovery.auto_apply_prod_stack",
    "iac.discovery.destroy_protection_absent_prod_stack",
    "iac.discovery.sensitive_outputs_unmarked_prod_stack",
    "iac.discovery.insecure_variable_defaults_prod_stack",
    "iac.discovery.long_lived_backend_credentials_prod_stack",
    "iac.discovery.config_vulnerability_indicator_prod_stack",
    "iac.discovery.secret_fingerprint_shared_across_stacks",
    "iac.discovery.secret_fingerprint_shared_prod_nonprod",
    "iac.discovery.policy_drift_outlier",
    "iac.discovery.ownerless_prod_stack",
    "iac.discovery.terminated_owner_active_stack",
    "iac.discovery.decommissioned_stack_still_active",
    "iac.discovery.duplicate_stack_identity",
    "iac.discovery.stale_review_critical_stack",
    "iac.discovery.silent_critical_stack",
    "iac.discovery.activity_unknown_stack",
    "iac.discovery.activity_privileged_aggregate",
    "iac.discovery.state_retention_weak_prod_stack",
}


def _diff_pair():
    base = [_stack("main", environment="production",
                   secret_fingerprints=["fp-main-" + "11" * 8]),
            _stack("peer",
                   secret_fingerprints=["fp-peer-" + "22" * 8]),
            _stack("gone-owner"), _stack("retired2")]
    cur = copy.deepcopy(base)
    cur[0].update(
        state_public=True, state_encrypted=False,
        state_locking=False, hardcoded_secrets=True,
        modules_pinned=False, providers_pinned=False,
        apply_approval_required=False, plan_review_required=False,
        policy_checks_enabled=False, drift_detection_enabled=False,
        auto_apply=True, destroy_protection=False,
        sensitive_outputs_marked=False,
        insecure_variable_defaults=True,
        long_lived_backend_credentials=True,
        export=_BAD_EXPORT,
        secret_fingerprints=["fp-shared-" + "33" * 8])
    cur[1]["secret_fingerprints"] = ["fp-shared-" + "33" * 8]
    cur[2]["owner"] = ""
    cur[3].update(status="decommissioned", enabled=True)
    cur.append(_stack("shadow-new"))
    return base, cur


_DIFF_EXPECTED = {
    "iac.diff.state_became_public",
    "iac.diff.state_encryption_lost",
    "iac.diff.state_locking_lost",
    "iac.diff.hardcoded_secret_appeared",
    "iac.diff.module_pinning_lost",
    "iac.diff.provider_pinning_lost",
    "iac.diff.apply_approval_lost",
    "iac.diff.plan_review_lost",
    "iac.diff.policy_checks_disabled_appeared",
    "iac.diff.drift_detection_lost",
    "iac.diff.auto_apply_appeared",
    "iac.diff.destroy_protection_lost",
    "iac.diff.sensitive_outputs_unmarked_appeared",
    "iac.diff.insecure_variable_defaults_appeared",
    "iac.diff.long_lived_backend_credentials_appeared",
    "iac.diff.config_vulnerability_appeared",
    "iac.diff.secret_fingerprint_newly_shared",
    "iac.diff.stack_became_ownerless_or_terminated",
    "iac.diff.decommissioned_stack_newly_active",
    "iac.diff.new_shadow_activity_source",
}


def test_discovery_finds_all():
    systems, events = _bad_corpus()
    findings, summary = discover_iac_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings)
    assert summary["stacks"] == len(systems)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in str([f.evidence for f in findings])


def test_differential_finds_all():
    base, cur = _diff_pair()
    findings, _ = analyze_iac_differential(base, cur)
    assert _DIFF_EXPECTED <= _ids(findings)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_clean_corpus_silent():
    systems = [_stack(f"clean-{i}", environment="production",
                      policy_group="acme-iac") for i in range(4)]
    findings, _ = discover_iac_corpus(systems, events=[
        {"stack": "clean-0", "status": "success",
         "action": "plan"},
        {"stack": "ghost", "status": "failed",
         "action": "destroy"}])
    assert findings == []


def test_nonprod_and_partial_traps_silent():
    systems = [_stack("lab-bad", environment="lab",
                      state_public=True, hardcoded_secrets=True),
               {"stack": "partial", "environment": "production"}]
    findings, _ = discover_iac_corpus(systems)
    assert findings == []


def test_identical_and_improvement_diff_silent():
    base, cur = _diff_pair()
    findings, _ = analyze_iac_differential(base, base)
    assert findings == []
    findings, _ = analyze_iac_differential(cur, base)
    assert not (_DIFF_EXPECTED & _ids(findings))


def test_bundle_routing_and_scanner():
    systems, events = _bad_corpus()
    result = analyze_iac({
        "iac_corpus": systems,
        "iac_activity_aggregates": events})
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.summary["discovery"]["stacks"] == len(systems)
    base, cur = _diff_pair()
    result = analyze_iac(
        {}, iac_baseline_snapshot=base,
        iac_current_snapshot=cur)
    assert _DIFF_EXPECTED <= _ids(result.findings)
    scanner = IacScanner(RipReport(), RipperSettings())
    assert scanner.name == "iac"


def test_catalog_and_depth():
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    lane = LANE_DEPTH["iac"]
    assert lane.rating == "D4"
    assert lane.gt_planted == 104
    iac_checks = [c for c in list_checks() if c.lane == "iac"]
    assert _DISCOVERY_EXPECTED | _DIFF_EXPECTED <= {
        c.id for c in iac_checks}
