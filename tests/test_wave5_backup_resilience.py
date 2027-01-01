"""Wave 5 tests for the backup_resilience specialist lane (offline only)."""
from __future__ import annotations

import json

import pytest

from app.backup_resilience import (
    CHECK_IDS,
    BackupResilienceScanner,
    analyze_backup_resilience,
)
from app.models import RipReport, RipperSettings, Severity


def _ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def _by_id(result, cid):
    return [f for f in result.findings if f.metadata.get("check_id") == cid]


def test_check_ids_well_formed_and_unique():
    assert len(CHECK_IDS) >= 24
    assert len(CHECK_IDS) == len(set(CHECK_IDS))
    assert all(c.startswith("backup_resilience.") for c in CHECK_IDS)


def test_encryption_immutability_and_public_exposure_detected():
    data = {
        "vault": "prod-db-backups",
        "encrypted": False,
        "cipher": "AES-128-ECB",
        "key_colocated": True,
        "object_lock": False,
        "public_access": True,
        "shared_with": ["*"],
    }
    res = analyze_backup_resilience(data)
    ids = _ids(res)
    assert "backup_resilience.encryption_disabled" in ids
    assert "backup_resilience.weak_encryption_cipher" in ids
    assert "backup_resilience.encryption_key_colocated" in ids
    assert "backup_resilience.immutability_disabled" in ids
    assert "backup_resilience.public_backup_exposure" in ids
    assert "backup_resilience.cross_account_unrestricted_share" in ids
    assert _by_id(res, "backup_resilience.public_backup_exposure")[0].severity == Severity.CRITICAL
    for f in res.findings:
        assert f.confidence != "VERIFIED"
        assert f.tier == "observed"
        assert f.metadata.get("tier") == "observed"


def test_governance_lock_mode_flagged():
    res = analyze_backup_resilience({
        "vault": "finance-backups",
        "encrypted": True,
        "object_lock": True,
        "lock_mode": "GOVERNANCE",
    })
    assert "backup_resilience.object_lock_governance_only" in _ids(res)
    assert "backup_resilience.immutability_disabled" not in _ids(res)


def test_offsite_replication_321_and_airgap_checks():
    res = analyze_backup_resilience({
        "primary_region": "us-east-1",
        "backup_region": "us-east-1",
        "cross_region": False,
        "replication_enabled": False,
        "air_gapped": False,
        "copies": 2,
        "media_types": 1,
        "offsite_copies": 0,
    })
    ids = _ids(res)
    assert "backup_resilience.single_region_no_offsite" in ids
    assert "backup_resilience.replication_disabled" in ids
    assert "backup_resilience.airgap_or_offline_copy_missing" in ids
    assert "backup_resilience.backup_321_violation" in ids


def test_retention_versioning_and_mfa_delete():
    short = analyze_backup_resilience({
        "retention_days": 3,
        "versioning": "suspended",
        "mfa_delete": False,
        "skip_final_snapshot": True,
    })
    ids = _ids(short)
    assert "backup_resilience.retention_too_short" in ids
    assert "backup_resilience.retention_zero_or_delete_on_terminate" in ids
    assert "backup_resilience.versioning_disabled" in ids
    assert "backup_resilience.mfa_delete_disabled" in ids


def test_restore_testing_stale_and_rto_rpo():
    res = analyze_backup_resilience({
        "dr_plan": True,
        "restore_test_enabled": False,
        "last_restore_status": "failed",
        "last_backup_age_hours": 72,
        "rto_hours": None,
        "rpo_hours": None,
    })
    ids = _ids(res)
    assert "backup_resilience.restore_testing_unverified" in ids
    assert "backup_resilience.restore_test_failed" in ids
    assert "backup_resilience.stale_backup" in ids
    assert "backup_resilience.rto_rpo_missing" in ids

    exceed = analyze_backup_resilience({
        "target_rto_hours": 2,
        "actual_rto_hours": 8,
        "target_rpo_hours": 1,
        "actual_rpo_hours": 6,
    })
    assert "backup_resilience.rto_rpo_exceeds_target" in _ids(exceed)


def test_hardcoded_secret_redacted_and_cleartext_transport():
    raw_secret = "SuperFakeBackupPass12345!"
    raw_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY123"
    text = (
        f"RESTIC_PASSWORD={raw_secret}\n"
        f"AWS_SECRET_ACCESS_KEY={raw_aws}\n"
        "BACKUP_TARGET=http://backup.corp.example/uploads\n"
        "rsync://backup.corp.example/db /var/backups\n"
        "verify_checksum = false\n"
        "alert_on_failure = false\n"
        "chmod 777 /var/backups/prod.sql\n"
    )
    res = analyze_backup_resilience(text, source="backup.sh")
    ids = _ids(res)
    assert "backup_resilience.hardcoded_backup_credentials" in ids
    assert "backup_resilience.unencrypted_backup_transport" in ids
    assert "backup_resilience.integrity_verification_disabled" in ids
    assert "backup_resilience.alerting_monitoring_disabled" in ids
    assert "backup_resilience.world_readable_backup_artifact" in ids
    # Secret values must never appear verbatim in evidence or description
    for f in res.findings:
        blob = f"{f.title} {f.description} {f.evidence}"
        assert raw_secret not in blob
        assert raw_aws not in blob
        assert f.confidence != "VERIFIED"


def test_overprivileged_backup_role():
    res = analyze_backup_resilience({
        "backup_role": {
            "allow_delete_backups": True,
            "backup_admin_same_as_prod_admin": True,
            "policies": [{"Effect": "Allow", "Action": ["backup:*", "s3:DeleteObjectVersion"], "Resource": "*"}],
        }
    })
    assert "backup_resilience.overprivileged_backup_role" in _ids(res)


def test_clean_hardened_backup_config_zero_findings():
    hardened = {
        "vault": "prod-backups-hardened",
        "primary_region": "us-east-1",
        "backup_region": "us-west-2",
        "encrypted": True,
        "cipher": "AES-256-GCM",
        "kms_key_id": "arn:aws:kms:us-west-2:111122223333:key/backup-cmk",
        "key_colocated": False,
        "key_in_same_account": False,
        "object_lock": True,
        "lock_mode": "COMPLIANCE",
        "immutable": True,
        "public_access": False,
        "acl": "private",
        "cross_region": True,
        "cross_account_copy": True,
        "replication_enabled": True,
        "air_gapped": True,
        "copies": 3,
        "media_types": 2,
        "offsite_copies": 1,
        "retention_days": 90,
        "delete_on_termination": False,
        "skip_final_snapshot": False,
        "versioning": "Enabled",
        "mfa_delete": True,
        "restore_test_enabled": True,
        "last_restore_test_days": 7,
        "last_restore_status": "passed",
        "last_backup_status": "succeeded",
        "last_backup_age_hours": 4,
        "target_rto_hours": 4,
        "actual_rto_hours": 2,
        "target_rpo_hours": 1,
        "actual_rpo_hours": 0.5,
        "verify_checksum": True,
        "alert_on_failure": True,
        "monitoring_enabled": True,
        "backup_target": "https://vault.example.com/backups",
        "backup_role": {
            "allow_delete_backups": False,
            "backup_admin_same_as_prod_admin": False,
        },
    }
    res = analyze_backup_resilience(hardened)
    non_info = [f for f in res.findings if f.severity != Severity.INFO]
    assert non_info == [], [(f.metadata.get("check_id"), f.title) for f in non_info]


def test_traps_do_not_false_positive():
    # Comments, env-var references, loopback HTTP, encrypted .gpg 0600, partial snippet
    text = (
        "# encrypted: false\n"
        "# RESTIC_PASSWORD=should_be_ignored\n"
        "RESTIC_PASSWORD=${RESTIC_PASSWORD}\n"
        "BACKUP_URL=http://127.0.0.1:8080/local-test\n"
        "chmod 600 /var/backups/prod.sql.gpg\n"
        "https://backups.example.com/archive\n"
        "sftp://backup.example.com/daily\n"
        "delete_on_termination = false\n"
    )
    res = analyze_backup_resilience(text, source="clean.sh")
    med_plus = [f for f in res.findings if f.severity.weight >= Severity.MEDIUM.weight]
    assert med_plus == [], [(f.metadata.get("check_id"), f.title, f.evidence) for f in med_plus]

    # Partial dict without dr_plan should not invent rto_rpo_missing
    partial = analyze_backup_resilience({"retention_days": 30, "encrypted": True})
    assert partial.findings == []


def test_scanner_reads_directory_and_handles_missing_path(tmp_path):
    cfg = tmp_path / "dr.json"
    cfg.write_text(json.dumps({"encrypted": False, "object_lock": False}), encoding="utf-8")
    bad = tmp_path / "broken.json"
    bad.write_text("{not json", encoding="utf-8")
    settings = RipperSettings(backup_resilience_paths=[str(tmp_path), str(tmp_path / "missing.json")])
    scanner = BackupResilienceScanner(RipReport(url=""), settings)
    result = scanner.scan()
    assert result.scanner_name == "backup_resilience"
    assert "backup_resilience.encryption_disabled" in _ids(result)
    assert "backup_resilience.immutability_disabled" in _ids(result)
    assert result.metadata.get("errors")
    assert all(f.confidence != "VERIFIED" for f in result.findings)


def test_cli_backup_resilience_specialist_only(tmp_path):
    from app.cli import run_cli

    src = tmp_path / "backup.json"
    src.write_text(json.dumps({"encrypted": False, "public_access": True}), encoding="utf-8")
    out = tmp_path / "report.json"
    rc = run_cli(["--backup-resilience", str(src), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["backup_resilience"]
    cov = {r["id"]: r for r in data["specialist_coverage"]["modules"]}
    assert cov["backup_resilience"]["status"] == "ran"
    from app.backup_diff import CHECK_IDS as DIFF_IDS
    assert cov["backup_resilience"]["checks_total"] == \
        len(CHECK_IDS) + len(DIFF_IDS)  # Wave38 D4 diff checks
    assert cov["backup_resilience"]["checks_fired"] >= 2
    assert all(f["confidence"] != "VERIFIED" for f in data["scans"][0]["findings"])


def test_universal_backup_resilience_keys(tmp_path):
    from app.universal import run_universal_lanes

    for key in ("backup_resilience", "backup", "dr"):
        src = tmp_path / f"u-{key}.json"
        src.write_text(json.dumps({key: {"encrypted": False}}), encoding="utf-8")
        settings = RipperSettings(url="", authorized=True, universal_input_file=str(src))
        out = run_universal_lanes(settings)
        names = {r.scanner_name for r in out.get("scan_results", [])}
        assert "backup_resilience" in names, key
