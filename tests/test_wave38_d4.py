"""Wave 38 D4: backup_resilience corpus discovery + differential.

Local fixtures only (provided backup/vault/repository/job
snapshots + backup/restore/delete activity aggregates).
Discovery is corpus-seeded offline; aggregates are provided
data, never VERIFIED; nothing is backed up, restored or
deleted and credential fingerprints are hashed only, never
shown.
"""
from __future__ import annotations

import copy

from app.backup_resilience import (BackupResilienceScanner,
                                   analyze_backup_differential,
                                   analyze_backup_resilience,
                                   discover_backup_corpus)
from app.check_catalog import list_checks
from app.lane_depth import LANE_DEPTH
from app.models import RipReport, RipperSettings

_FP = "fp-credential-" + "38" * 16
_BAD_EXPORT = {"encrypted": False, "public_access": True}


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _backup(name, **over):
    backup = {
        "backup": name, "backup_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "platform-team",
        "owner_status": "active", "enabled": True,
        "encrypted": True, "cipher": "AES-256-GCM",
        "key_colocated": False,
        "object_lock": True, "lock_mode": "COMPLIANCE",
        "immutable": True,
        "public_access": False, "acl": "private",
        "shared_with": ["123456789012"],
        "cross_region": True, "offsite": True,
        "air_gapped": True,
        "primary_region": "us-east-1",
        "backup_region": "us-west-2",
        "replication_enabled": True,
        "copies": 3, "media_types": 2, "offsite_copies": 1,
        "retention_days": 90,
        "delete_on_termination": False,
        "skip_final_snapshot": False,
        "versioning": "Enabled", "mfa_delete": True,
        "restore_test_enabled": True,
        "last_restore_test_days": 7,
        "last_restore_status": "passed",
        "last_backup_status": "succeeded",
        "last_backup_age_hours": 4,
        "target_rto_hours": 4, "actual_rto_hours": 2,
        "target_rpo_hours": 1, "actual_rpo_hours": 0.5,
        "backup_target": "https://vault.example.com/backups",
        "ssl": True,
        "allow_delete_backups": False,
        "backup_admin_same_as_prod_admin": False,
        "verify_checksum": True, "alert_on_failure": True,
        "immutability_required": True,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "credential_fingerprints": [f"fp-{name}-" + "38" * 8],
    }
    backup.update(over)
    return backup


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _backup("unencrypted", encrypted=False, **prod),
        _backup("weak-cipher", cipher="AES-128-ECB", **prod),
        _backup("key-colocated", key_colocated=True, **prod),
        _backup("mutable", object_lock=False, **prod),
        _backup("public", public_access=True, **prod),
        _backup("shared-star", shared_with=["*"], **prod),
        _backup("single-region", cross_region=False, **prod),
        _backup("no-replication", replication_enabled=False,
                **prod),
        _backup("short-retention", retention_days=3, **prod),
        _backup("no-versioning", versioning="suspended", **prod),
        _backup("no-mfa-delete", mfa_delete=False, **prod),
        _backup("untested-restore", restore_test_enabled=False,
                **prod),
        _backup("stale", last_backup_age_hours=72, **prod),
        _backup("cleartext",
                backup_target="http://backup.corp.example/up",
                **prod),
        _backup("deletable", allow_delete_backups=True, **prod),
        _backup("unverified", verify_checksum=False, **prod),
        _backup("badexport", export=dict(_BAD_EXPORT), **prod),
        _backup("key-prod", credential_fingerprints=[_FP], **prod),
        _backup("key-lab", environment="lab",
                credential_fingerprints=[_FP]),
        _backup("ownerless", owner="", **prod),
        _backup("legacy-owner", owner_status="terminated"),
        _backup("retired", status="decommissioned", enabled=True),
        _backup("dup-a", backup_id="id-duplicate"),
        _backup("dup-b", backup_id="id-duplicate"),
        _backup("stale-review", criticality="critical",
                last_review_days_ago=500),
        _backup("silent", criticality="critical",
                last_activity_days_ago=120),
    ]
    for i in range(4):
        systems.append(_backup(
            f"drift-{i}", policy_group="acme-backup",
            immutability_required=(i != 0)))
    events = [
        {"backup": "ghost-backup", "status": "success",
         "action": "backup"},
        {"backup": "unencrypted", "status": "success",
         "action": "delete_backup"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "backup_resilience.discovery.encryption_disabled_prod_backup",
    "backup_resilience.discovery.weak_encryption_prod_backup",
    "backup_resilience.discovery.key_colocated_prod_backup",
    "backup_resilience.discovery.immutability_disabled_prod_backup",
    "backup_resilience.discovery.public_exposure_prod_backup",
    "backup_resilience.discovery.unrestricted_share_prod_backup",
    "backup_resilience.discovery.isolation_missing_prod_backup",
    "backup_resilience.discovery.replication_disabled_prod_backup",
    "backup_resilience.discovery.retention_weak_prod_backup",
    "backup_resilience.discovery.versioning_disabled_prod_backup",
    "backup_resilience.discovery.mfa_delete_disabled_prod_backup",
    "backup_resilience.discovery.restore_testing_unverified_prod_backup",
    "backup_resilience.discovery.stale_or_failed_prod_backup",
    "backup_resilience.discovery.cleartext_transport_prod_backup",
    "backup_resilience.discovery.overprivileged_delete_prod_backup",
    "backup_resilience.discovery.integrity_or_alerting_disabled_prod_backup",
    "backup_resilience.discovery.config_indicator_prod_backup",
    "backup_resilience.discovery.credential_fingerprint_shared_across_backups",
    "backup_resilience.discovery.credential_fingerprint_shared_prod_nonprod",
    "backup_resilience.discovery.policy_drift_outlier",
    "backup_resilience.discovery.ownerless_prod_backup",
    "backup_resilience.discovery.terminated_owner_active_backup",
    "backup_resilience.discovery.decommissioned_backup_still_active",
    "backup_resilience.discovery.duplicate_backup_identity",
    "backup_resilience.discovery.stale_review_critical_backup",
    "backup_resilience.discovery.silent_critical_backup",
    "backup_resilience.discovery.activity_unknown_backup",
    "backup_resilience.discovery.activity_privileged_aggregate",
}


def _diff_pair():
    base = [_backup("main", environment="production"),
            _backup("peer",
                    credential_fingerprints=["fp-peer-" + "22" * 8]),
            _backup("gone-owner"), _backup("retired2")]
    cur = copy.deepcopy(base)
    cur[0].update(
        encrypted=False, cipher="AES-128-ECB",
        key_colocated=True, object_lock=False,
        public_access=True, shared_with=["*"],
        cross_region=False, replication_enabled=False,
        retention_days=3, versioning="suspended",
        mfa_delete=False, restore_test_enabled=False,
        last_backup_age_hours=72, last_backup_status="failed",
        backup_target="http://backup.corp.example/up",
        allow_delete_backups=True, verify_checksum=False,
        export=dict(_BAD_EXPORT),
        credential_fingerprints=["fp-shared-" + "33" * 8])
    cur[1]["credential_fingerprints"] = ["fp-shared-" + "33" * 8]
    cur[2]["owner"] = ""
    cur[3].update(status="decommissioned", enabled=True)
    cur.append(_backup("shadow-new"))
    return base, cur


_DIFF_EXPECTED = {
    "backup_resilience.diff.encryption_lost",
    "backup_resilience.diff.weak_encryption_appeared",
    "backup_resilience.diff.key_colocated_appeared",
    "backup_resilience.diff.immutability_lost",
    "backup_resilience.diff.public_exposure_appeared",
    "backup_resilience.diff.unrestricted_share_appeared",
    "backup_resilience.diff.isolation_lost",
    "backup_resilience.diff.retention_weakened",
    "backup_resilience.diff.versioning_disabled_appeared",
    "backup_resilience.diff.mfa_delete_disabled_appeared",
    "backup_resilience.diff.restore_testing_lost",
    "backup_resilience.diff.stale_or_failed_appeared",
    "backup_resilience.diff.cleartext_transport_appeared",
    "backup_resilience.diff.overprivileged_delete_appeared",
    "backup_resilience.diff.integrity_or_alerting_disabled_appeared",
    "backup_resilience.diff.config_indicator_appeared",
    "backup_resilience.diff.credential_fingerprint_newly_shared",
    "backup_resilience.diff.backup_became_ownerless_or_terminated",
    "backup_resilience.diff.decommissioned_backup_newly_active",
    "backup_resilience.diff.new_shadow_activity_source",
}


def test_discovery_finds_all():
    systems, events = _bad_corpus()
    findings, summary = discover_backup_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings)
    assert summary["backups"] == len(systems)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in str([f.evidence for f in findings])
    assert _FP not in str([f.description for f in findings])


def test_differential_finds_all():
    base, cur = _diff_pair()
    findings, _ = analyze_backup_differential(base, cur)
    assert _DIFF_EXPECTED <= _ids(findings)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_clean_corpus_silent():
    systems = [_backup(f"clean-{i}", environment="production",
                       policy_group="acme-backup")
               for i in range(4)]
    findings, _ = discover_backup_corpus(systems, events=[
        {"backup": "clean-0", "status": "success",
         "action": "backup"},
        {"backup": "ghost", "status": "failed",
         "action": "delete_backup"}])
    assert findings == []


def test_nonprod_and_partial_traps_silent():
    systems = [_backup("lab-bad", environment="lab",
                       encrypted=False, public_access=True),
               {"backup": "partial", "environment": "production"}]
    findings, _ = discover_backup_corpus(systems)
    assert findings == []


def test_identical_and_improvement_diff_silent():
    base, cur = _diff_pair()
    findings, _ = analyze_backup_differential(base, base)
    assert findings == []
    findings, _ = analyze_backup_differential(cur, base)
    assert not (_DIFF_EXPECTED & _ids(findings))


def test_bundle_routing_and_scanner():
    systems, events = _bad_corpus()
    result = analyze_backup_resilience({
        "encrypted": False,
        "backup_corpus": systems,
        "backup_activity_aggregates": events})
    # Base finding untouched, discovery additive.
    assert "backup_resilience.encryption_disabled" in \
        _ids(result.findings)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.metadata["summary"]["discovery"]["backups"] \
        == len(systems)
    base, cur = _diff_pair()
    result = analyze_backup_resilience(
        {}, backup_baseline_snapshot=base,
        backup_current_snapshot=cur)
    assert _DIFF_EXPECTED <= _ids(result.findings)
    assert result.metadata["summary"]["differential"][
        "current"] == len(cur)
    scanner = BackupResilienceScanner(RipReport(), RipperSettings())
    assert scanner.name == "backup_resilience"


def test_catalog_and_depth():
    assert len(list_checks()) == 2862  # Wave40 counterfactual D4 (+48)
    lane = LANE_DEPTH["backup_resilience"]
    assert lane.rating == "D4"
    assert lane.gt_planted == 104
    checks = [c for c in list_checks()
              if c.lane == "backup_resilience"]
    assert _DISCOVERY_EXPECTED | _DIFF_EXPECTED <= {
        c.id for c in checks}
