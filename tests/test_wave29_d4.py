"""Wave 29 D4: cloud corpus discovery + differential.

Local fixtures only (provided cloud account/tenant snapshots +
activity/audit aggregates).  Discovery is corpus-seeded offline;
aggregates are provided data, never VERIFIED; no cloud API is
called and no credential is used.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from app.cloud import (
    CloudScanner, analyze_cloud_data, analyze_cloud_differential,
    discover_cloud_corpus)

_FP = "fp-cloud-" + "ab" * 16
_POLICY = "policy-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _account(name, **over):
    account = {
        "account": name, "account_id": f"id-{name}",
        "provider": "aws",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "cloud-team",
        "owner_status": "active", "enabled": True,
        "audit_logging_enabled": True,
        "threat_detection_enabled": True,
        "public_access_block_enabled": True,
        "encryption_by_default": True, "mfa_enforced": True,
        "key_rotation_enabled": True,
        "config_recording_enabled": True,
        "log_retention_days": 365, "credential_age_days": 30,
        "admin_count": 2, "runtime": "python3.12",
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "credential_fingerprints": [f"fp-{name}-" + "12" * 8],
    }
    account.update(over)
    return account


def _bad_corpus():
    prod = {"environment": "production"}
    public_export = {"aws": {"s3_buckets": [{
        "name": "wave29-public", "public": True,
        "acl": "public-read", "encryption": "AES256",
        "versioning": True,
        "public_access_block": {"BlockPublicAcls": True,
                                "BlockPublicPolicy": True}}]}}
    accounts = [
        _account("audit-off", audit_logging_enabled=False, **prod),
        _account("threat-off", threat_detection_enabled=False,
                 **prod),
        _account("pab-off", public_access_block_enabled=False,
                 **prod),
        _account("enc-off", encryption_by_default=False, **prod),
        _account("mfa-off", mfa_enforced=False, **prod),
        _account("rotation-off", key_rotation_enabled=False,
                 **prod),
        _account("config-off", config_recording_enabled=False,
                 **prod),
        _account("retention-short", log_retention_days=14, **prod),
        _account("stale-key", credential_age_days=400, **prod),
        _account("admin-sprawl", admin_count=25, **prod),
        # Base-analyzer driven: nested export has a public bucket.
        _account("public", export=public_export, **prod),
        _account("wildcard", wildcard_admin_indicator=True, **prod),
        _account("external", external_access_indicator=True,
                 **prod),
        _account("weak-enc", weak_encryption_indicator=True,
                 **prod),
        _account("metadata", metadata_indicator=True, **prod),
        _account("eol-runtime", criticality="critical",
                 runtime="python2.7"),
        _account("cred-prod", credential_fingerprints=[_FP],
                 **prod),
        _account("cred-lab", environment="lab",
                 credential_fingerprints=[_FP]),
        _account("policy-a", policy_fingerprints=[_POLICY], **prod),
        _account("policy-b", policy_fingerprints=[_POLICY]),
        _account("ownerless", owner="", **prod),
        _account("legacy-owner", owner_status="terminated"),
        _account("retired", status="decommissioned", enabled=True),
        _account("dup-a", account_id="id-duplicate"),
        _account("dup-b", account_id="id-duplicate"),
        _account("stale", criticality="critical",
                 last_review_days_ago=500),
        _account("silent", criticality="critical",
                 last_activity_days_ago=45),
    ]
    for i in range(4):
        accounts.append(_account(
            f"drift-{i}", policy_group="acme-cloud",
            audit_logging_enabled=(i != 0)))
    events = [
        {"account": "ghost-account", "status": "success",
         "kind": "activity"},
        {"account": "audit-off", "status": "success",
         "kind": "privileged_action"},
    ]
    return accounts, events


_DISCOVERY_EXPECTED = {
    "cloud.discovery.audit_logging_disabled_prod_account",
    "cloud.discovery.threat_detection_disabled_prod_account",
    "cloud.discovery.public_access_block_disabled_prod_account",
    "cloud.discovery.encryption_by_default_disabled_prod_account",
    "cloud.discovery.mfa_enforcement_disabled_prod_account",
    "cloud.discovery.key_rotation_disabled_prod_account",
    "cloud.discovery.config_recording_disabled_prod_account",
    "cloud.discovery.short_log_retention_prod_account",
    "cloud.discovery.stale_credential_prod_account",
    "cloud.discovery.admin_sprawl_prod_account",
    "cloud.discovery.public_exposure_indicator_prod_account",
    "cloud.discovery.wildcard_admin_indicator_prod_account",
    "cloud.discovery.external_access_indicator_prod_account",
    "cloud.discovery.weak_encryption_indicator_prod_account",
    "cloud.discovery.metadata_service_indicator_prod_account",
    "cloud.discovery.runtime_eol_critical_account",
    "cloud.discovery.credential_fingerprint_shared_across_accounts",
    "cloud.discovery.credential_fingerprint_shared_prod_nonprod",
    "cloud.discovery.policy_fingerprint_shared_across_accounts",
    "cloud.discovery.policy_drift_outlier",
    "cloud.discovery.ownerless_prod_account",
    "cloud.discovery.terminated_owner_active_account",
    "cloud.discovery.decommissioned_account_still_enabled",
    "cloud.discovery.duplicate_account_identity",
    "cloud.discovery.stale_review_critical_account",
    "cloud.discovery.silent_critical_account",
    "cloud.discovery.activity_unknown_account",
    "cloud.discovery.activity_privileged_action_aggregate",
}


def test_discovery_bad_corpus_all_checks_possible_ceiling():
    accounts, events = _bad_corpus()
    findings, inventory = discover_cloud_corpus(
        accounts, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert inventory["accounts"] == len(accounts)
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["provided_data_only"] is True
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in " ".join(
        f.title + f.evidence + f.description for f in findings)
    assert _POLICY not in " ".join(
        f.title + f.evidence + f.description for f in findings)


def test_discovery_clean_corpus_quiet():
    accounts = [_account(
        f"clean-{i}",
        environment="production" if i == 0 else "standard",
        criticality="critical" if i == 1 else "standard")
        for i in range(4)]
    events = [{"account": "clean-0", "status": "success",
               "kind": "activity"}]
    findings, _ = discover_cloud_corpus(accounts, events=events)
    assert findings == [], _ids(findings)


def _diff_pair():
    baseline_accounts = [
        _account("controls", environment="production"),
        _account("cred-a",
                 credential_fingerprints=["fp-a-" + "34" * 8]),
        _account("cred-b",
                 credential_fingerprints=["fp-b-" + "56" * 8]),
        _account("owner-src"),
        _account("retired", status="decommissioned",
                 enabled=False),
        _account("review-src", last_review_days_ago=200),
    ]
    baseline = {"accounts": baseline_accounts,
                "activity_aggregates": [{
                    "account": "controls", "status": "success",
                    "kind": "activity"}]}
    current = copy.deepcopy(baseline)
    by_name = {a["account"]: a for a in current["accounts"]}
    by_name["controls"].update(
        audit_logging_enabled=False,
        threat_detection_enabled=False,
        public_access_block_enabled=False,
        encryption_by_default=False, mfa_enforced=False,
        key_rotation_enabled=False, config_recording_enabled=False,
        log_retention_days=7, credential_age_days=300,
        admin_count=30, public_exposure_indicator=True,
        wildcard_admin_indicator=True,
        external_access_indicator=True,
        weak_encryption_indicator=True, runtime="nodejs14.x")
    by_name["cred-a"]["credential_fingerprints"] = [_FP]
    by_name["cred-b"]["credential_fingerprints"] = [_FP]
    by_name["owner-src"]["owner"] = ""
    by_name["retired"]["enabled"] = True
    by_name["review-src"]["last_review_days_ago"] = 700
    current["activity_aggregates"].append(
        {"account": "shadow-account", "status": "success",
         "kind": "activity"})
    return baseline, current


_DIFF_EXPECTED = {
    "cloud.diff.audit_logging_disabled",
    "cloud.diff.threat_detection_disabled",
    "cloud.diff.public_access_block_disabled",
    "cloud.diff.encryption_by_default_disabled",
    "cloud.diff.mfa_enforcement_disabled",
    "cloud.diff.key_rotation_disabled",
    "cloud.diff.config_recording_disabled",
    "cloud.diff.retention_crossed_threshold",
    "cloud.diff.credential_age_crossed_threshold",
    "cloud.diff.admin_count_crossed_threshold",
    "cloud.diff.public_exposure_indicator_appeared",
    "cloud.diff.wildcard_admin_indicator_appeared",
    "cloud.diff.external_access_indicator_appeared",
    "cloud.diff.weak_encryption_indicator_appeared",
    "cloud.diff.runtime_support_ended",
    "cloud.diff.credential_fingerprint_newly_shared",
    "cloud.diff.account_became_ownerless_or_terminated",
    "cloud.diff.decommissioned_account_newly_enabled",
    "cloud.diff.review_staleness_crossed_threshold",
    "cloud.diff.new_shadow_activity_source",
}


def test_differential_regressions():
    baseline, current = _diff_pair()
    findings, inventory = analyze_cloud_differential(
        baseline, current)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert inventory["baseline_accounts"] == 6
    assert all(f.confidence == "POSSIBLE" for f in findings)


def test_differential_identical_and_improvement_quiet():
    baseline, current = _diff_pair()
    assert analyze_cloud_differential(baseline, baseline)[0] == []
    assert analyze_cloud_differential(current, baseline)[0] == []


def test_traps_nonprod_partial_failed_known_account_events():
    accounts = [
        _account("trap-dev", environment="dev",
                 audit_logging_enabled=False,
                 threat_detection_enabled=False, owner="",
                 mfa_enforced=False, log_retention_days=1),
        _account("trap-retired", status="decommissioned",
                 enabled=False, owner_status="terminated"),
        {"account": "trap-partial", "environment": "production"},
    ]
    events = [
        {"account": "trap-ghost", "status": "failed",
         "kind": "privileged_action"},
        {"account": "security-main", "status": "success",
         "kind": "activity"},
        {"account": "trap-dev", "status": "denied",
         "kind": "privileged_action"},
    ]
    findings, _ = discover_cloud_corpus(accounts, events=events)
    assert findings == [], _ids(findings)


def test_bundle_routing_through_analyze_and_scanner(tmp_path):
    accounts, events = _bad_corpus()
    bundle = {"cloud_corpus": accounts,
              "activity_aggregates": events}
    result = analyze_cloud_data(None, bundle)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.metadata["discovery"]["accounts"] == len(accounts)
    baseline, current = _diff_pair()
    result2 = analyze_cloud_data(
        None, {"baseline_snapshot": baseline,
               "current_snapshot": current})
    assert _DIFF_EXPECTED <= _ids(result2.findings)
    path = tmp_path / "cloud-bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    scanner = CloudScanner(settings=SimpleNamespace(
        cloud_paths=[str(path)], live_cloud_targets=[]))
    scan = scanner.scan()
    assert _DISCOVERY_EXPECTED <= _ids(scan.findings)
    assert scan.metadata["discovery"]["accounts"] == len(accounts)
    assert scan.metadata["summary"]["checks_total"] == 180


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.cloud_diff import CHECK_IDS as DIFF_IDS
    from app.lane_depth import LANE_DEPTH
    catalog = {c.id for c in list_checks("cloud")}
    assert set(DIFF_IDS) <= catalog
    assert len(catalog) == 180
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    entry = LANE_DEPTH["cloud"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 12
