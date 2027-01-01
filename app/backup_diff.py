"""Backup-resilience corpus discovery + snapshot differential
(Wave 38 D4).

Offline, provided-data only: backup/vault/repository/job
snapshots plus backup/restore/delete activity aggregates.
Discovery correlates backups (encryption disabled/weak, key
colocation, immutability/WORM/Object-Lock weakness, public
exposure, unrestricted sharing, isolation/3-2-1/air-gap and
replication gaps, weak retention, versioning/MFA-delete off,
restore testing unverified, stale/failed backups, cleartext
transport, overprivileged delete authority,
integrity/alerting off and config indicators in prod, shared
credential fingerprints, policy drift, owner/decommissioned/
duplicate/stale/silent backups, unknown/privileged activity)
and runs each nested export through the real base analyzer.
Differential proves regressions between baseline and current
snapshots; identical snapshots and improvements produce no
findings.  Nothing is backed up, restored, deleted or
contacted over the network; secret/credential material matches
only as operator-supplied fingerprints (hashed, never echoed).
Absence findings fire only on explicit fields.  Findings are
POSSIBLE / tier=observed, never VERIFIED.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Finding, Severity

BACKUP_INTEL_VERSION = "2027-01-01.1"
MAX_BACKUPS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
SILENT_MAX_DAYS = 90
RETENTION_MIN_DAYS = 7
RESTORE_TEST_MAX_DAYS = 180
STALE_MAX_HOURS = 48

CHECK_IDS: Tuple[str, ...] = (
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
)

_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "staging", "qa", "sandbox", "trial", "demo"}
_DECOMMISSIONED = {"decommissioned", "archived", "retired",
                   "sunset", "closed", "deleted", "suspended",
                   "quarantined"}
_TERMINATED = {"terminated", "leaver", "formeremployee",
               "departed", "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "allowed", "completed",
            "accepted", "observed", "recorded", "active",
            "granted", "executed", "confirmed", "applied"}
_FAILED = {"failed", "failure", "denied", "rejected", "blocked"}
_WEAK_CIPHERS = ("aes128ecb", "des", "3des", "tripledes", "rc4",
                 "blowfish", "md5", "sha1")
_CLEARTEXT_RE = re.compile(
    r"(?i)\b(http|ftp|rsync)://([a-z0-9._-]+(?::\d+)?)")
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"}
PRIVILEGED_ACTIONS = frozenset({
    "delete_backup", "delete_backups", "delete_snapshot",
    "delete_snapshots", "purge_backup", "purge_backups",
    "destroy_backup", "destroy_vault", "delete_vault",
    "delete_repository", "disable_immutability",
    "disable_object_lock", "disable_encryption",
    "shorten_retention", "retention_shorten",
    "disable_mfa_delete", "bypass_mfa_delete",
    "bypass_governance_retention", "make_public",
    "share_backup", "export_backup", "restore_to_prod",
    "restore_overwrite", "disable_alerting",
    "disable_versioning", "disable_replication",
    "schedule_key_deletion", "delete_encryption_key",
})
KNOWN_SOURCE_PREFIXES = ("system-", "platform-", "automation-",
                         "backup-", "scheduler-", "ci-",
                         "vault-")


def _clip(text: Any, limit: int = 400) -> str:
    return str(text or "")[:limit]


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev, check, title, subject="", evidence="",
            remediation="", cwe="CWE-693"):
        check_id = f"backup_resilience.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            severity=sev, category="backup_resilience",
            title=_clip(title, 200),
            description=_clip(
                f"{title}. Provided snapshot/aggregate data only; "
                "nothing was backed up, restored, deleted or "
                "contacted.", 600),
            evidence=_clip(evidence, 400),
            file_path="backup-corpus",
            remediation=remediation,
            confidence="POSSIBLE",
            metadata={"check_id": check_id, "kind": check_id,
                      "backup_resilience_kind": check_id,
                      "lane": "backup_resilience",
                      "mode_lane": "backup_resilience",
                      "area": ("discovery" if ".discovery." in check_id
                               else "differential"),
                      "tier": "observed", "static_only": True,
                      "subject": _clip(subject, 200),
                      "resource": _clip(subject, 200),
                      "asset_id": _clip(subject, 200),
                      "dedup_key": _clip(subject, 200),
                      "source": "wave38:provided-data",
                      "cwe": cwe},
            tier="observed"))


def _as_list(v):
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple, set)) else [v]


def _dicts(v):
    return [x for x in _as_list(v) if isinstance(x, dict)]


def _first(e, *keys):
    for k in keys:
        if k in e and e[k] not in (None, ""):
            return e[k]
    return None


def _bool(v) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "yes", "1", "enabled", "on", "required",
                 "active", "enforced", "present"):
            return True
        if s in ("false", "no", "0", "disabled", "off", "none",
                 "absent", "missing", "inactive", "optional",
                 "suspended"):
            return False
    return None


def _num(v) -> Optional[float]:
    if isinstance(v, bool):
        return None
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _norm(v) -> str:
    return "".join(ch for ch in str(v or "").lower()
                   if ch.isalnum() or ch == "_")


def _backups(corpus) -> List[Dict[str, Any]]:
    if isinstance(corpus, dict):
        for k in ("backups", "vaults", "repositories", "jobs",
                  "backup_corpus", "backup_snapshots",
                  "vault_snapshots", "repository_snapshots",
                  "job_snapshots", "corpus", "snapshots"):
            if corpus.get(k):
                return _dicts(corpus[k])[:MAX_BACKUPS]
        if _first(corpus, "backup", "name", "vault",
                  "repository", "job", "backup_id",
                  "vault_id", "repository_id", "job_id"):
            return [corpus]
        return []
    return _dicts(corpus)[:MAX_BACKUPS]


def _name(e) -> str:
    return str(_first(e, "backup", "name", "vault",
                      "repository", "job", "backup_name",
                      "vault_name", "repository_name",
                      "job_name") or "")


def _id(e) -> str:
    return str(_first(e, "backup_id", "vault_id",
                      "repository_id", "job_id", "id")
               or _name(e))


def _env(e) -> str:
    return _norm(_first(e, "environment", "env", "tier"))


def _is_prod(e) -> bool:
    return (_env(e) in _PROD
            or _norm(e.get("criticality")) in _PROD)


def _is_nonprod(e) -> bool:
    return _env(e) in _NONPROD


def _active(e) -> bool:
    if _bool(e.get("enabled")) is False:
        return False
    return _norm(e.get("status")) not in _DECOMMISSIONED


def _fingerprints(e) -> List[str]:
    vals: List[Any] = []
    for k in ("credential_fingerprints", "secret_fingerprints",
              "passphrase_fingerprints", "key_fingerprints",
              "encryption_key_fingerprints",
              "repository_credential_fingerprints",
              "credential_fingerprint", "secret_fingerprint",
              "passphrase_fingerprint", "key_fingerprint"):
        vals.extend(_as_list(e.get(k)))
    return [hashlib.sha256(str(v).encode()).hexdigest()[:16]
            for v in vals if str(v).strip()]


def _any_false(e, *keys) -> bool:
    return any(k in e and _bool(e.get(k)) is False for k in keys)


def _any_true(e, *keys) -> bool:
    return any(k in e and _bool(e.get(k)) is True for k in keys)


def _encryption_disabled(e) -> bool:
    if _any_false(e, "encrypted", "backup_encrypted",
                  "kms_encrypted", "encrypt", "encryption",
                  "encryption_enabled"):
        return True
    sse = str(e.get("server_side_encryption") or "").strip().lower()
    return sse in ("none", "false", "disabled", "off")


def _weak_encryption(e) -> bool:
    if _bool(e.get("weak_encryption")) is True:
        return True
    for k in ("cipher", "encryption_algorithm", "algorithm",
              "hash_algorithm"):
        val = _norm(e.get(k))
        if val and any(w in val for w in _WEAK_CIPHERS):
            # 'des' substring would hit e.g. 'aes256gcmdes' only
            # in contrived names; exact-ish tokens dominate here.
            if val in _WEAK_CIPHERS or any(
                    w in val for w in _WEAK_CIPHERS if len(w) > 3):
                return True
    return False


def _key_colocated(e) -> bool:
    if _any_true(e, "key_colocated", "key_in_same_account",
                 "key_same_bucket", "key_same_repository"):
        return True
    kl, bl = e.get("key_location"), e.get("backup_location")
    return bool(kl and bl and str(kl).strip().rstrip("/")
                == str(bl).strip().rstrip("/"))


def _immutability_disabled(e) -> bool:
    if _any_false(e, "immutable", "object_lock", "worm",
                  "vault_lock", "immutability_enabled"):
        return True
    return _norm(e.get("lock_mode")) in (
        "none", "disabled", "off", "false", "governance")


def _public_exposure(e) -> bool:
    if _any_true(e, "public_access", "anonymous_access", "public"):
        return True
    if _any_false(e, "block_public_access",
                  "public_access_block_enabled"):
        return True
    return str(e.get("acl") or "").strip().lower() in (
        "public-read", "public-read-write", "authenticated-read",
        "allusers", "allauthenticatedusers")


def _unrestricted_share(e) -> bool:
    if _any_true(e, "allow_all_accounts",
                 "cross_account_unrestricted",
                 "unrestricted_share"):
        return True
    if str(e.get("principal") or "").strip() == "*":
        return True
    shared = e.get("shared_with")
    return isinstance(shared, list) and any(
        str(x).strip() in ("*", "all", "allUsers", "public")
        for x in shared)


def _isolation_missing(e) -> bool:
    if _any_false(e, "cross_region", "offsite",
                  "cross_account_copy", "geo_redundant",
                  "air_gapped", "isolated_recovery",
                  "offline_copy"):
        return True
    pr, br = e.get("primary_region"), e.get("backup_region")
    if pr and br and str(pr).strip().lower() \
            == str(br).strip().lower():
        return True
    copies = _num(e.get("copies"))
    media = _num(e.get("media_types"))
    offsite = _num(e.get("offsite_copies"))
    return bool((copies is not None and copies < 3)
                or (media is not None and media < 2)
                or (offsite is not None and offsite < 1))


def _replication_disabled(e) -> bool:
    return _any_false(e, "replication_enabled", "dr_replication",
                      "async_replication",
                      "cross_region_replication")


def _retention_weak(e) -> bool:
    for k in ("retention_days", "keep_daily"):
        val = _num(e.get(k)) if k in e else None
        if val is not None and val < RETENTION_MIN_DAYS:
            return True
    return _any_true(e, "delete_on_termination",
                     "skip_final_snapshot", "auto_delete_backups")


def _versioning_disabled(e) -> bool:
    if _any_false(e, "versioning", "versioning_enabled"):
        return True
    return str(e.get("versioning") or "").strip().lower() in (
        "disabled", "suspended", "off")


def _mfa_delete_disabled(e) -> bool:
    return _any_false(e, "mfa_delete", "multi_party_approval",
                      "require_approval_for_delete")


def _restore_unverified(e) -> bool:
    if _any_false(e, "restore_test_enabled",
                  "restore_testing_enabled"):
        return True
    days = _num(e.get("last_restore_test_days"))
    if days is not None and days > RESTORE_TEST_MAX_DAYS:
        return True
    return ("last_restore_test" in e
            and str(e.get("last_restore_test") or "")
            .strip().lower() in ("never", "none"))


def _stale_or_failed(e) -> bool:
    for k in ("last_backup_status", "last_restore_status"):
        if str(e.get(k) or "").strip().lower() in (
                "failed", "error", "corrupt", "corrupted"):
            return True
    if _bool(e.get("checksum_mismatch")) is True:
        return True
    if _bool(e.get("rpo_breached")) is True:
        return True
    age_h = _num(e.get("last_backup_age_hours"))
    if age_h is not None and age_h > STALE_MAX_HOURS:
        return True
    age_d = _num(e.get("last_backup_age_days"))
    if age_d is not None and age_d > 7:
        return True
    for target_k, actual_k in (
            ("target_rto_hours", "actual_rto_hours"),
            ("target_rpo_hours", "actual_rpo_hours")):
        target, actual = _num(e.get(target_k)), _num(e.get(actual_k))
        if target is not None and actual is not None \
                and actual > target:
            return True
    return False


def _cleartext_transport(e) -> bool:
    if _any_false(e, "ssl", "tls", "use_ssl", "use_tls",
                  "transport_encrypted"):
        return True
    for k in ("backup_target", "backup_url", "repository_url",
              "repo_url", "target_url", "destination"):
        val = e.get(k)
        if isinstance(val, str):
            m = _CLEARTEXT_RE.search(val)
            if m and m.group(2).split(":")[0].lower() \
                    not in _LOOPBACK:
                return True
    return False


def _overprivileged_delete(e) -> bool:
    if _any_true(e, "allow_delete_backups",
                 "backup_admin_same_as_prod_admin",
                 "workload_can_delete_backups",
                 "delete_protection_disabled"):
        return True
    policies = e.get("policies")
    if isinstance(policies, list):
        for pol in policies[:100]:
            if not isinstance(pol, dict):
                continue
            stmts = pol.get("Statement") if "Statement" in pol \
                else [pol]
            if isinstance(stmts, dict):
                stmts = [stmts]
            if not isinstance(stmts, list):
                continue
            for stmt in stmts[:100]:
                if not isinstance(stmt, dict):
                    continue
                if str(stmt.get("Effect") or "").lower() != "allow":
                    continue
                actions = stmt.get("Action") or []
                if isinstance(actions, str):
                    actions = [actions]
                if {str(a).strip().lower() for a in actions} & {
                        "*", "backup:*", "s3:*",
                        "s3:deleteobjectversion",
                        "s3:bypassgovernanceretention",
                        "kms:schedulekeydeletion",
                        "rds:deletedbsnapshot"}:
                    return True
    return False


def _integrity_or_alerting_disabled(e) -> bool:
    if _any_false(e, "verify_checksum", "verify_signature",
                  "checksum", "verify_integrity",
                  "alert_on_failure", "notifications_enabled",
                  "monitoring_enabled", "log_backup_access"):
        return True
    return _bool(e.get("skip_verify")) is True


_BUNDLE_KEYS = {
    "backup_corpus", "backup_activity_aggregates",
    "backup_baseline_snapshot", "backup_current_snapshot",
    "activity_aggregates", "baseline_snapshot",
    "current_snapshot",
}


def _config_bad(e) -> bool:
    export = _first(e, "export", "backup_export",
                    "nested_export", "config_export",
                    "vault_export", "job_export")
    if export is None or (isinstance(export, str)
                          and not export.strip()):
        return False
    if isinstance(export, dict):
        # Never let a nested export re-enter corpus routing.
        export = {k: v for k, v in export.items()
                  if k not in _BUNDLE_KEYS}
    from .backup_resilience import analyze_backup_resilience
    result = analyze_backup_resilience(
        export, source=_name(e) or "backup-export")
    return any(f.severity in (Severity.CRITICAL, Severity.HIGH)
               for f in result.findings)


# (predicate, discovery check, severity, title, remediation, cwe)
_RULES = [
    (_encryption_disabled, "encryption_disabled_prod_backup",
     Severity.HIGH, "Encryption disabled in prod backup",
     "Enable strong encryption at rest for all repositories, "
     "vaults and snapshots.", "CWE-311"),
    (_weak_encryption, "weak_encryption_prod_backup",
     Severity.MEDIUM, "Weak encryption in prod backup",
     "Migrate to AES-256-GCM/ChaCha20-Poly1305 or KMS AES-256.",
     "CWE-327"),
    (_key_colocated, "key_colocated_prod_backup",
     Severity.HIGH, "Encryption key colocated in prod backup",
     "Separate keys into a dedicated KMS account/vault with "
     "independent access and deletion protection.", "CWE-522"),
    (_immutability_disabled, "immutability_disabled_prod_backup",
     Severity.HIGH, "Immutability disabled in prod backup",
     "Enable WORM/Object Lock COMPLIANCE or immutable vault "
     "locks with non-overridable retention.", "CWE-732"),
    (_public_exposure, "public_exposure_prod_backup",
     Severity.CRITICAL, "Public exposure in prod backup",
     "Block public access; remove public ACLs/grants.",
     "CWE-200"),
    (_unrestricted_share, "unrestricted_share_prod_backup",
     Severity.HIGH, "Unrestricted share in prod backup",
     "Scope sharing to explicit allowlisted account IDs.",
     "CWE-284"),
    (_isolation_missing, "isolation_missing_prod_backup",
     Severity.HIGH, "Isolation missing in prod backup",
     "Maintain 3-2-1-1-0: offsite, cross-account and "
     "air-gapped/immutable copies.", "CWE-693"),
    (_replication_disabled, "replication_disabled_prod_backup",
     Severity.MEDIUM, "Replication disabled in prod backup",
     "Enable DR replication aligned with RPO objectives.",
     "CWE-693"),
    (_retention_weak, "retention_weak_prod_backup",
     Severity.HIGH, "Weak retention in prod backup",
     "Raise retention to 30+ days; disable delete-on-"
     "termination and zero retention.", "CWE-404"),
    (_versioning_disabled, "versioning_disabled_prod_backup",
     Severity.MEDIUM, "Versioning disabled in prod backup",
     "Enable storage versioning on backup repositories.",
     "CWE-693"),
    (_mfa_delete_disabled, "mfa_delete_disabled_prod_backup",
     Severity.MEDIUM, "MFA delete disabled in prod backup",
     "Enable MFA Delete or multi-party approval for "
     "destructive backup operations.", "CWE-308"),
    (_restore_unverified, "restore_testing_unverified_prod_backup",
     Severity.HIGH, "Restore testing unverified in prod backup",
     "Schedule periodic restore drills; record RTO/RPO.",
     "CWE-693"),
    (_stale_or_failed, "stale_or_failed_prod_backup",
     Severity.HIGH, "Stale or failed prod backup",
     "Fix scheduler/job failures; alert on missed windows.",
     "CWE-693"),
    (_cleartext_transport, "cleartext_transport_prod_backup",
     Severity.HIGH, "Cleartext transport in prod backup",
     "Use TLS-protected transport with certificate "
     "verification.", "CWE-319"),
    (_overprivileged_delete, "overprivileged_delete_prod_backup",
     Severity.HIGH, "Overprivileged delete in prod backup",
     "Separate workload, prod-admin and backup-admin "
     "identities; deny backup deletion to workloads.",
     "CWE-250"),
    (_integrity_or_alerting_disabled,
     "integrity_or_alerting_disabled_prod_backup",
     Severity.MEDIUM,
     "Integrity or alerting disabled in prod backup",
     "Enable checksum/signature verification, failure "
     "alerting and audit logging.", "CWE-354"),
    (_config_bad, "config_indicator_prod_backup",
     Severity.HIGH, "Config indicator in prod backup",
     "Remediate the flagged backup/DR configuration.",
     "CWE-693"),
]


def discover_backup_corpus(corpus, *, events=()):
    """Corpus discovery over backup/vault/repository/job
    snapshots + backup/restore/delete activity aggregates
    (corpus-seeded offline, provided data only)."""
    backups = _backups(corpus)
    col = _Collector()
    for e in backups:
        name, prod, active = _name(e), _is_prod(e), _active(e)
        if prod and active:
            for pred, check, sev, title, remed, cwe in _RULES:
                try:
                    hit = pred(e)
                except Exception:
                    hit = False
                if hit:
                    col.add(sev, f"discovery.{check}", title,
                            subject=name, evidence=f"backup={name}",
                            remediation=remed, cwe=cwe)
            if "owner" in e and not str(e.get("owner") or "").strip():
                col.add(Severity.MEDIUM,
                        "discovery.ownerless_prod_backup",
                        "Prod backup has no owner", subject=name,
                        evidence=f"backup={name}",
                        remediation="Assign owning team.",
                        cwe="CWE-862")
        if active and _norm(e.get("owner_status")) in _TERMINATED:
            col.add(Severity.MEDIUM,
                    "discovery.terminated_owner_active_backup",
                    "Active backup owned by terminated holder",
                    subject=name, evidence=f"backup={name}",
                    remediation="Reassign; rotate credentials.",
                    cwe="CWE-613")
        if (_norm(e.get("status")) in _DECOMMISSIONED
                and _bool(e.get("enabled")) is True):
            col.add(Severity.HIGH,
                    "discovery.decommissioned_backup_still_active",
                    "Decommissioned backup still active",
                    subject=name, evidence=f"backup={name}",
                    remediation="Disable, or un-archive.",
                    cwe="CWE-862")
        if _norm(e.get("criticality")) in _PROD:
            if (_num(e.get("last_review_days_ago")) or 0) \
                    > REVIEW_STALE_DAYS:
                col.add(Severity.MEDIUM,
                        "discovery.stale_review_critical_backup",
                        "Stale review in critical backup",
                        subject=name, evidence=f"backup={name}",
                        remediation="Refresh backup/DR review.",
                        cwe="CWE-778")
            silent = _num(_first(
                e, "last_activity_days_ago",
                "last_backup_activity_days_ago"))
            if silent is not None and silent > SILENT_MAX_DAYS:
                col.add(Severity.HIGH,
                        "discovery.silent_critical_backup",
                        "Silent critical backup", subject=name,
                        evidence=f"backup={name}",
                        remediation="Restore job monitoring; "
                                    "account for backup.",
                        cwe="CWE-778")
    ids = Counter(_id(e) for e in backups if _id(e))
    for ident, count in ids.items():
        if count > 1:
            col.add(Severity.MEDIUM,
                    "discovery.duplicate_backup_identity",
                    "Duplicate backup identity", subject=ident,
                    evidence=f"identity={ident} count={count}",
                    remediation="Reconcile duplicate records.",
                    cwe="CWE-1059")
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in backups:
        for fp in _fingerprints(e):
            by_fp[fp].append(e)
    for fp, holders in by_fp.items():
        names = sorted({_name(e) for e in holders if _name(e)})
        if len(names) > 1:
            col.add(Severity.HIGH,
                    "discovery.credential_fingerprint_shared_"
                    "across_backups",
                    "Credential fingerprint shared across backups",
                    subject=",".join(names),
                    evidence=f"backups={','.join(names)}",
                    remediation="Per-backup credential separation; "
                                "rotate shared material.",
                    cwe="CWE-798")
            if (any(_is_prod(e) for e in holders)
                    and any(_is_nonprod(e) for e in holders)):
                col.add(Severity.HIGH,
                        "discovery.credential_fingerprint_shared_"
                        "prod_nonprod",
                        "Prod credential fingerprint also in "
                        "non-prod",
                        subject=",".join(names),
                        evidence=f"backups={','.join(names)}",
                        remediation="Separate prod/non-prod "
                                    "credentials.",
                        cwe="CWE-798")
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in backups:
        if e.get("policy_group"):
            groups[str(e["policy_group"])].append(e)
    for group, members in groups.items():
        def _policy(m):
            return _bool(_first(m, "immutability_required",
                                "encryption_required",
                                "object_lock_required"))
        vals = [v for v in (_policy(m) for m in members)
                if v is not None]
        if len(members) >= 3 and vals:
            majority, count = Counter(vals).most_common(1)[0]
            if count > len(vals) / 2:
                for m in members:
                    v = _policy(m)
                    if v is not None and v != majority:
                        col.add(Severity.MEDIUM,
                                "discovery.policy_drift_outlier",
                                "Backup policy drift outlier",
                                subject=_name(m),
                                evidence=f"backup={_name(m)} "
                                         f"group={group}",
                                remediation="Re-apply group "
                                            "baseline.",
                                cwe="CWE-778")
    known = {_name(e) for e in backups if _name(e)}
    for ev in _dicts(events)[:MAX_EVENTS]:
        target = str(_first(ev, "backup", "vault",
                            "repository", "job", "target",
                            "backup_name") or "")
        status = _norm(ev.get("status"))
        if status in _FAILED:
            continue
        if target and target not in known and not any(
                target.lower().startswith(p)
                for p in KNOWN_SOURCE_PREFIXES):
            col.add(Severity.HIGH,
                    "discovery.activity_unknown_backup",
                    "Activity aggregate for unknown backup",
                    subject=target, evidence=f"backup={target}",
                    remediation="Register backup or revoke "
                                "access.", cwe="CWE-862")
        action = _norm(_first(ev, "action", "kind"))
        if action in PRIVILEGED_ACTIONS and status in _SUCCESS:
            col.add(Severity.HIGH,
                    "discovery.activity_privileged_aggregate",
                    "Privileged backup activity aggregate",
                    subject=target or action,
                    evidence=f"backup={target} action={action}",
                    remediation="Verify approval; scope "
                                "authority.", cwe="CWE-862")
    summary = {"backups": len(backups),
               "entities": len(backups),
               "findings": len(col.findings),
               "intel_version": BACKUP_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


# Differential: (predicate, diff check, severity, title,
# remediation, cwe).  Isolation also covers replication loss.
_DIFF_RULES = [
    (_encryption_disabled, "encryption_lost", Severity.HIGH,
     "Encryption lost", "Re-enable strong encryption.",
     "CWE-311"),
    (_weak_encryption, "weak_encryption_appeared",
     Severity.MEDIUM, "Weak encryption appeared",
     "Migrate to a strong cipher.", "CWE-327"),
    (_key_colocated, "key_colocated_appeared", Severity.HIGH,
     "Key colocation appeared",
     "Separate keys from backup data.", "CWE-522"),
    (_immutability_disabled, "immutability_lost", Severity.HIGH,
     "Immutability lost",
     "Re-enable WORM/Object Lock COMPLIANCE.", "CWE-732"),
    (_public_exposure, "public_exposure_appeared",
     Severity.CRITICAL, "Public exposure appeared",
     "Block public access.", "CWE-200"),
    (_unrestricted_share, "unrestricted_share_appeared",
     Severity.HIGH, "Unrestricted share appeared",
     "Scope sharing to allowlisted accounts.", "CWE-284"),
    (lambda e: _isolation_missing(e)
     or _replication_disabled(e),
     "isolation_lost", Severity.HIGH, "Isolation lost",
     "Restore offsite/air-gapped copies and replication.",
     "CWE-693"),
    (_retention_weak, "retention_weakened", Severity.HIGH,
     "Retention weakened", "Restore retention baseline.",
     "CWE-404"),
    (_versioning_disabled, "versioning_disabled_appeared",
     Severity.MEDIUM, "Versioning disabled",
     "Re-enable versioning.", "CWE-693"),
    (_mfa_delete_disabled, "mfa_delete_disabled_appeared",
     Severity.MEDIUM, "MFA delete disabled",
     "Re-enable MFA Delete/multi-party approval.", "CWE-308"),
    (_restore_unverified, "restore_testing_lost", Severity.HIGH,
     "Restore testing lost",
     "Resume periodic restore drills.", "CWE-693"),
    (_stale_or_failed, "stale_or_failed_appeared",
     Severity.HIGH, "Backup became stale or failed",
     "Fix job failures; restore freshness.", "CWE-693"),
    (_cleartext_transport, "cleartext_transport_appeared",
     Severity.HIGH, "Cleartext transport appeared",
     "Restore TLS-protected transport.", "CWE-319"),
    (_overprivileged_delete, "overprivileged_delete_appeared",
     Severity.HIGH, "Overprivileged delete appeared",
     "Remove workload delete authority.", "CWE-250"),
    (_integrity_or_alerting_disabled,
     "integrity_or_alerting_disabled_appeared", Severity.MEDIUM,
     "Integrity or alerting disabled",
     "Re-enable verification, alerting and logging.",
     "CWE-354"),
    (_config_bad, "config_indicator_appeared", Severity.HIGH,
     "Config indicator appeared",
     "Remediate the flagged configuration.", "CWE-693"),
]


def analyze_backup_differential(baseline, current):
    """Snapshot differential; regressions only."""
    base = {_id(e): e for e in _backups(baseline) if _id(e)}
    cur_list = _backups(current)
    cur = {_id(e): e for e in cur_list if _id(e)}
    col = _Collector()
    for ident, now in cur.items():
        before = base.get(ident)
        name = _name(now) or ident
        if before is None:
            col.add(Severity.HIGH,
                    "diff.new_shadow_activity_source",
                    "New shadow backup source", subject=name,
                    evidence=f"backup={name}",
                    remediation="Register backup or remove it.",
                    cwe="CWE-862")
            continue
        for pred, check, sev, title, remed, cwe in _DIFF_RULES:
            try:
                was, is_now = pred(before), pred(now)
            except Exception:
                was = is_now = False
            if is_now and not was:
                col.add(sev, f"diff.{check}",
                        f"{title} since baseline", subject=name,
                        evidence=f"backup={name}",
                        remediation=remed, cwe=cwe)
        if (str(before.get("owner") or "").strip()
                and "owner" in now
                and not str(now.get("owner") or "").strip()) or (
                _norm(before.get("owner_status")) not in _TERMINATED
                and _norm(now.get("owner_status")) in _TERMINATED):
            col.add(Severity.MEDIUM,
                    "diff.backup_became_ownerless_or_terminated",
                    "Backup became ownerless", subject=name,
                    evidence=f"backup={name}",
                    remediation="Assign active owning team.",
                    cwe="CWE-862")
        if (_norm(now.get("status")) in _DECOMMISSIONED
                and _bool(now.get("enabled")) is True
                and not (_norm(before.get("status"))
                         in _DECOMMISSIONED
                         and _bool(before.get("enabled")) is True)):
            col.add(Severity.HIGH,
                    "diff.decommissioned_backup_newly_active",
                    "Decommissioned backup newly active",
                    subject=name, evidence=f"backup={name}",
                    remediation="Disable, or un-archive.",
                    cwe="CWE-862")
    def shared(items):
        by_fp: Dict[str, Set[str]] = defaultdict(set)
        for e in items:
            for fp in _fingerprints(e):
                if _name(e):
                    by_fp[fp].add(_name(e))
        return {fp: names for fp, names in by_fp.items()
                if len(names) > 1}
    base_shared, cur_shared = shared(base.values()), shared(cur_list)
    for fp, names in cur_shared.items():
        if fp not in base_shared:
            joined = ",".join(sorted(names))
            col.add(Severity.HIGH,
                    "diff.credential_fingerprint_newly_shared",
                    "Credential fingerprint newly shared",
                    subject=joined, evidence=f"backups={joined}",
                    remediation="Per-backup credential "
                                "separation; rotate.",
                    cwe="CWE-798")
    summary = {"baseline": len(base), "current": len(cur),
               "findings": len(col.findings),
               "intel_version": BACKUP_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


discover_backup_resilience_corpus = discover_backup_corpus
analyze_backup_resilience_differential = analyze_backup_differential
