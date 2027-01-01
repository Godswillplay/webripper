"""Wave 35 D4: database corpus discovery + differential.

Local fixtures only (provided database snapshots + activity
aggregates).  Discovery is corpus-seeded offline; aggregates
are provided data, never VERIFIED; no database is contacted
and credential fingerprints are hashed only, never shown.
"""
from __future__ import annotations

import copy

from app.check_catalog import list_checks
from app.database import (DatabaseScanner, analyze_database,
                          analyze_database_differential,
                          discover_database_corpus)
from app.lane_depth import LANE_DEPTH
from app.models import RipReport, RipperSettings

_FP = "fp-admin-" + "cd" * 16


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _db(name, **over):
    db = {
        "database": name, "database_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "data-team",
        "owner_status": "active", "enabled": True,
        "public_access": False, "auth_enabled": True,
        "default_credentials": False, "tls_required": True,
        "encryption_at_rest": True, "audit_logging": True,
        "backup_enabled": True, "last_backup_days_ago": 1,
        "backup_encrypted": True, "restore_tested": True,
        "sensitive_data": True, "rls_enabled": True,
        "masking_enabled": True, "app_superuser": False,
        "public_grant_option": False, "dangerous_features": [],
        "version_eol": False, "patch_age_days": 10,
        "admin_ui_exposed": False, "backup_retention_days": 30,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "credential_fingerprints": [f"fp-{name}-" + "35" * 8],
    }
    db.update(over)
    return db


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _db("public", public_access=True, **prod),
        _db("noauth", auth_enabled=False, **prod),
        _db("default", default_credentials=True, **prod),
        _db("notls", tls_required=False, **prod),
        _db("noenc", encryption_at_rest=False, **prod),
        _db("noaudit", audit_logging=False, **prod),
        _db("nobackup", backup_enabled=False, **prod),
        _db("plainbackup", backup_encrypted=False, **prod),
        _db("norestore", restore_tested=False, **prod),
        _db("norls", rls_enabled=False, **prod),
        _db("superuser", app_superuser=True, **prod),
        _db("grantopt", public_grant_option=True, **prod),
        _db("dangerous", dangerous_features=["xp_cmdshell"], **prod),
        _db("eol", version_eol=True, **prod),
        _db("adminui", admin_ui_exposed=True, **prod),
        _db("badconfig", export=(
            "[mysqld]\nbind-address = 0.0.0.0\n"
            "skip-grant-tables\n"), **prod),
        _db("retention", backup_retention_days=2, **prod),
        _db("key-prod", credential_fingerprints=[_FP], **prod),
        _db("key-lab", environment="lab",
            credential_fingerprints=[_FP]),
        _db("ownerless", owner="", **prod),
        _db("legacy-owner", owner_status="terminated"),
        _db("retired", status="decommissioned", enabled=True),
        _db("dup-a", database_id="id-duplicate"),
        _db("dup-b", database_id="id-duplicate"),
        _db("stale-review", criticality="critical",
            last_review_days_ago=500),
        _db("silent", criticality="critical",
            last_activity_days_ago=45),
    ]
    for i in range(4):
        systems.append(_db(
            f"drift-{i}", policy_group="acme-db",
            tls_required=(i != 0)))
    events = [
        {"database": "ghost-db", "status": "success",
         "action": "query"},
        {"database": "public", "status": "success",
         "action": "grant_superuser"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
    "database.discovery.public_prod_database",
    "database.discovery.auth_disabled_prod_database",
    "database.discovery.default_credentials_prod_database",
    "database.discovery.tls_not_required_prod_database",
    "database.discovery.encryption_at_rest_disabled_prod_database",
    "database.discovery.audit_logging_disabled_prod_database",
    "database.discovery.backup_absent_or_stale_prod_database",
    "database.discovery.backup_unencrypted_prod_database",
    "database.discovery.restore_untested_prod_database",
    "database.discovery.rls_or_masking_absent_prod_database",
    "database.discovery.app_superuser_prod_database",
    "database.discovery.public_grant_option_prod_database",
    "database.discovery.dangerous_feature_prod_database",
    "database.discovery.eol_or_unpatched_prod_database",
    "database.discovery.admin_ui_exposed_prod_database",
    "database.discovery.config_vulnerability_indicator_prod_database",
    "database.discovery.credential_fingerprint_shared_across_databases",
    "database.discovery.credential_fingerprint_shared_prod_nonprod",
    "database.discovery.policy_drift_outlier",
    "database.discovery.ownerless_prod_database",
    "database.discovery.terminated_owner_active_database",
    "database.discovery.decommissioned_database_still_active",
    "database.discovery.duplicate_database_identity",
    "database.discovery.stale_review_critical_database",
    "database.discovery.silent_critical_database",
    "database.discovery.activity_unknown_database",
    "database.discovery.activity_privileged_aggregate",
    "database.discovery.backup_retention_weak_prod_database",
}


def _diff_pair():
    base = [_db("main", environment="production",
                credential_fingerprints=["fp-main-" + "11" * 8]),
            _db("peer", credential_fingerprints=["fp-peer-" + "22" * 8]),
            _db("gone-owner"), _db("retired2")]
    cur = copy.deepcopy(base)
    cur[0].update(
        public_access=True, auth_enabled=False,
        default_credentials=True, tls_required=False,
        encryption_at_rest=False, audit_logging=False,
        backup_enabled=False, backup_encrypted=False,
        restore_tested=False, rls_enabled=False,
        app_superuser=True, public_grant_option=True,
        dangerous_features=["xp_cmdshell"], version_eol=True,
        admin_ui_exposed=True,
        export="[mysqld]\nbind-address = 0.0.0.0\n"
               "skip-grant-tables\n",
        credential_fingerprints=["fp-shared-" + "33" * 8])
    cur[1]["credential_fingerprints"] = ["fp-shared-" + "33" * 8]
    cur[2]["owner"] = ""
    cur[3].update(status="decommissioned", enabled=True)
    cur.append(_db("shadow-new"))
    return base, cur


_DIFF_EXPECTED = {
    "database.diff.public_access_appeared",
    "database.diff.auth_disabled_appeared",
    "database.diff.default_credentials_appeared",
    "database.diff.tls_requirement_lost",
    "database.diff.encryption_at_rest_lost",
    "database.diff.audit_logging_lost",
    "database.diff.backup_protection_lost",
    "database.diff.backup_encryption_lost",
    "database.diff.restore_testing_lost",
    "database.diff.rls_masking_lost",
    "database.diff.app_superuser_appeared",
    "database.diff.public_grant_appeared",
    "database.diff.dangerous_feature_appeared",
    "database.diff.eol_unpatched_appeared",
    "database.diff.admin_ui_exposed_appeared",
    "database.diff.config_vulnerability_appeared",
    "database.diff.credential_fingerprint_newly_shared",
    "database.diff.database_became_ownerless_or_terminated",
    "database.diff.decommissioned_database_newly_active",
    "database.diff.new_shadow_activity_source",
}


def test_discovery_finds_all():
    systems, events = _bad_corpus()
    findings, summary = discover_database_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings)
    assert summary["instances"] == len(systems)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in str([f.evidence for f in findings])


def test_differential_finds_all():
    base, cur = _diff_pair()
    findings, _ = analyze_database_differential(base, cur)
    assert _DIFF_EXPECTED <= _ids(findings)


def test_clean_corpus_silent():
    systems = [_db(f"clean-{i}", environment="production",
                   policy_group="acme-db") for i in range(4)]
    findings, _ = discover_database_corpus(systems, events=[
        {"database": "clean-0", "status": "success",
         "action": "query"},
        {"database": "ghost", "status": "failed",
         "action": "grant_superuser"}])
    assert findings == []


def test_nonprod_and_partial_traps_silent():
    systems = [_db("lab-bad", environment="lab",
                   public_access=True, auth_enabled=False),
               {"database": "partial", "environment": "production"}]
    findings, _ = discover_database_corpus(systems)
    assert findings == []


def test_identical_and_improvement_diff_silent():
    base, cur = _diff_pair()
    findings, _ = analyze_database_differential(base, base)
    assert findings == []
    findings, _ = analyze_database_differential(cur, base)
    # Only the shadow instance disappearing is not a regression;
    # ownerless/decommissioned reversals are improvements.
    assert not (_DIFF_EXPECTED & _ids(findings))


def test_bundle_routing_and_scanner():
    systems, events = _bad_corpus()
    result = analyze_database({
        "database_corpus": systems,
        "database_activity_aggregates": events})
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.summary["discovery"]["instances"] == len(systems)
    base, cur = _diff_pair()
    result = analyze_database(
        {}, database_baseline_snapshot=base,
        database_current_snapshot=cur)
    assert _DIFF_EXPECTED <= _ids(result.findings)
    scanner = DatabaseScanner(RipReport(), RipperSettings())
    assert scanner.name == "database"


def test_catalog_and_depth():
    assert len(list_checks()) == 2766  # Wave38 backup_resilience D4 (+48)
    lane = LANE_DEPTH["database"]
    assert lane.rating == "D4"
    assert lane.gt_planted == 104
    db_checks = [c for c in list_checks()
                 if c.lane == "database"]
    assert _DISCOVERY_EXPECTED | _DIFF_EXPECTED <= {
        c.id for c in db_checks}
