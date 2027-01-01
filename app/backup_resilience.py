"""Backup & disaster-recovery resilience lane (offline, provided data).

Analyses operator-provided backup, snapshot, replication, immutability/WORM,
encryption, retention, restore-drill, and BCP/RTO/RPO configuration exports
(JSON, YAML, TOML/INI, shell/cron scripts, ACL/policy manifests, or text
directories).

Strictly offline: never connects to backup targets, cloud APIs, or storage
endpoints.

Tiering: every finding from provided data carries ``tier="observed"`` and
caps confidence at ``LIKELY`` (direct configuration facts) or ``POSSIBLE``
(absence/heuristic indicators) -- never ``VERIFIED``.  Secrets/passphrases
are always redacted in evidence and descriptions.  Ingest is bounded in
files, bytes, lines, flatten nodes, and findings.

Wave 38 D4: ``backup_corpus`` / ``backup_activity_aggregates`` /
``backup_baseline_snapshot`` / ``backup_current_snapshot`` bundle keys
(or matching kwargs) route additively to corpus discovery and snapshot
differential in ``app.backup_diff`` (corpus-seeded offline over
backup/vault/repository/job snapshots + backup/restore/delete activity
aggregates, POSSIBLE ceiling, credential fingerprints hashed only);
base findings are untouched and bundle keys are consumed, never
analysed as backup configuration.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import Finding, ScanResult, Severity

MAX_FILES = 200
MAX_FILE_BYTES = 2_000_000
MAX_LINES = 100_000
MAX_LINE_CHARS = 8192
MAX_FLATTEN_NODES = 50_000
MAX_DEPTH = 64
MAX_FINDINGS = 1000
MAX_PER_CHECK = 100
MAX_WALK_DIRS = 5000
EVIDENCE_CHARS = 400

CATEGORY = "backup_resilience"
TIER = "observed"

# check name -> (severity, title, cwe, description, remediation)
_CATALOG: Dict[str, Tuple[Severity, str, str, str, str]] = {}


def _check(name: str, sev: Severity, title: str, cwe: str, desc: str,
           remediation: str) -> None:
    _CATALOG[name] = (sev, title, cwe, desc, remediation)


_check(
    "encryption_disabled", Severity.HIGH,
    "Backup or snapshot encryption explicitly disabled", "CWE-311",
    "Backup storage, snapshot, or vault configuration disables encryption at "
    "rest, exposing sensitive recovery data if storage media or credentials "
    "are compromised.",
    "Enable strong encryption at rest (e.g., AES-256-GCM / KMS CMK) for all "
    "backup repositories, vaults, and snapshots.",
)
_check(
    "weak_encryption_cipher", Severity.MEDIUM,
    "Backup uses weak or deprecated encryption cipher/hash", "CWE-327",
    "Backup configuration specifies a deprecated cipher or digest algorithm "
    "that does not meet modern cryptographic standards.",
    "Migrate backup encryption to AES-256-GCM, ChaCha20-Poly1305, or "
    "provider-managed KMS AES-256 with SHA-256+ integrity checks.",
)
_check(
    "encryption_key_colocated", Severity.HIGH,
    "Backup encryption key colocated with backup data", "CWE-522",
    "The encryption key or KMS key for backups is stored in the same bucket, "
    "host, account, or repository as the backups themselves, allowing a "
    "single compromise to expose or destroy both data and keys.",
    "Separate backup encryption keys into a dedicated KMS account/vault with "
    "independent access control and deletion protection.",
)
_check(
    "immutability_disabled", Severity.HIGH,
    "Backup immutability / WORM / Object Lock disabled", "CWE-732",
    "Backup immutability controls (WORM, Object Lock, vault lock) are "
    "explicitly disabled, leaving recovery points vulnerable to tampering "
    "or deletion during ransomware or insider incidents.",
    "Enable WORM/Object Lock in COMPLIANCE mode or immutable vault locks "
    "with non-overridable retention periods.",
)
_check(
    "object_lock_governance_only", Severity.MEDIUM,
    "Backup Object Lock uses GOVERNANCE mode instead of COMPLIANCE", "CWE-732",
    "GOVERNANCE mode lets privileged principals bypass retention locks and "
    "delete or overwrite backups before expiration.",
    "Use COMPLIANCE mode for critical/tier-0 backups so even administrators "
    "cannot shorten retention or delete protected versions.",
)
_check(
    "public_backup_exposure", Severity.CRITICAL,
    "Backup storage or snapshot publicly accessible", "CWE-200",
    "A backup repository, bucket, or snapshot permits public or anonymous "
    "access, risking full database and configuration disclosure.",
    "Block public access at the account and bucket levels, remove public "
    "ACLs/grants, and enforce private authenticated access only.",
)
_check(
    "cross_account_unrestricted_share", Severity.HIGH,
    "Backup or snapshot shared with unrestricted accounts", "CWE-284",
    "Backup/snapshot sharing grants access to a wildcard principal ('*') or "
    "allows unrestricted cross-account restoration.",
    "Scope cross-account snapshot/vault sharing to explicit allowlisted "
    "account IDs required for disaster recovery.",
)
_check(
    "single_region_no_offsite", Severity.HIGH,
    "Backups confined to a single region/site with no offsite copy", "CWE-693",
    "Backups reside only in the primary region, account, or site without a "
    "cross-region, cross-account, or offsite recovery copy.",
    "Replicate critical backups to a geographically separate region and "
    "isolated recovery account.",
)
_check(
    "replication_disabled", Severity.MEDIUM,
    "Disaster-recovery replication explicitly disabled", "CWE-693",
    "Cross-site or disaster-recovery replication is explicitly disabled in "
    "the provided configuration.",
    "Enable automated DR replication aligned with target RPO objectives.",
)
_check(
    "retention_too_short", Severity.MEDIUM,
    "Backup retention window shorter than minimum baseline (7 days)", "CWE-404",
    "A retention window under 7 days risks losing clean recovery points "
    "before slow intrusions or data corruption are detected.",
    "Increase retention periods to meet business and incident-detection "
    "windows (typically 30+ days, with longer immutable archives).",
)
_check(
    "retention_zero_or_delete_on_terminate", Severity.HIGH,
    "Zero retention or automatic deletion of final backups/snapshots", "CWE-404",
    "Configuration allows immediate deletion of backups on resource "
    "termination, skips final snapshots, or sets zero retention.",
    "Disable delete-on-termination for backup volumes, enforce final "
    "snapshots, and disallow zero-day retention on production resources.",
)
_check(
    "versioning_disabled", Severity.MEDIUM,
    "Backup storage versioning disabled or suspended", "CWE-693",
    "Without object versioning, accidental or malicious overwrites "
    "permanently destroy prior backup artifacts.",
    "Enable storage versioning across all backup buckets and repositories.",
)
_check(
    "mfa_delete_disabled", Severity.MEDIUM,
    "MFA delete or multi-party approval disabled for backups", "CWE-308",
    "Single-actor deletion of backups is permitted without MFA Delete or "
    "multi-party (four-eyes) approval.",
    "Enable MFA Delete or require multi-party approval for vault/retention "
    "modifications and destructive backup operations.",
)
_check(
    "restore_testing_unverified", Severity.HIGH,
    "Backup restore drills disabled or overdue", "CWE-693",
    "Restore testing is explicitly disabled, recorded as never performed, "
    "or overdue (>180 days), leaving recoverability unverified.",
    "Schedule automated, periodic restore drills against isolated recovery "
    "environments and record measured RTO/RPO outcomes.",
)
_check(
    "restore_test_failed", Severity.HIGH,
    "Recent backup job or restore drill failed", "CWE-693",
    "The provided export indicates a failed backup, failed restore drill, or "
    "integrity checksum mismatch.",
    "Investigate and remediate the failure immediately, then re-run backup "
    "verification and restore testing.",
)
_check(
    "stale_backup", Severity.HIGH,
    "Latest successful backup is stale or breaches RPO", "CWE-693",
    "The most recent successful backup exceeds 48 hours (or the configured "
    "RPO target), risking unacceptable data loss during recovery.",
    "Verify backup scheduler health, resolve failed jobs, and alert on "
    "missed backup windows.",
)
_check(
    "rto_rpo_missing", Severity.MEDIUM,
    "RTO or RPO targets missing from DR plan", "CWE-1059",
    "The disaster-recovery plan explicitly leaves Recovery Time Objective "
    "(RTO) or Recovery Point Objective (RPO) undefined.",
    "Define, approve, and test concrete RTO and RPO targets for every "
    "critical service tier.",
)
_check(
    "rto_rpo_exceeds_target", Severity.MEDIUM,
    "Measured RTO or RPO exceeds defined recovery target", "CWE-693",
    "Measured restore duration or backup freshness exceeds the declared "
    "target RTO/RPO.",
    "Optimize backup frequency, replication throughput, or recovery "
    "automation to meet declared targets (or formally update SLOs).",
)
_check(
    "hardcoded_backup_credentials", Severity.HIGH,
    "Hardcoded credentials or passphrase in backup configuration", "CWE-798",
    "Plaintext backup credentials, passphrases, or storage access keys were "
    "found in configuration/scripts (values redacted).",
    "Move backup credentials and repository passphrases into a managed "
    "secrets store or short-lived workload identity roles, and rotate "
    "exposed values.",
)
_check(
    "unencrypted_backup_transport", Severity.HIGH,
    "Backup transfer configured over cleartext protocol", "CWE-319",
    "Backups are transmitted over unencrypted HTTP, FTP, rsync, SMBv1, or "
    "with TLS/SSL disabled, risking interception or tampering in transit.",
    "Use TLS-protected transport (HTTPS, FTPS, SFTP/SSH, rsync over SSH, "
    "or encrypted provider APIs) with certificate verification enabled.",
)
_check(
    "overprivileged_backup_role", Severity.HIGH,
    "Backup role overprivileged or allows workload backup deletion", "CWE-250",
    "Configuration grants wildcard/delete permissions on backups to shared "
    "workload or production-admin principals, enabling synchronized "
    "destruction of both primary data and backups.",
    "Enforce least-privilege separation between workload, production-admin, "
    "and backup-administrator identities; deny backup deletion to workloads.",
)
_check(
    "integrity_verification_disabled", Severity.MEDIUM,
    "Backup checksum/signature verification disabled", "CWE-354",
    "Integrity or signature checks on backup archives are disabled, risking "
    "silent corruption or tampered recovery data going undetected.",
    "Enable cryptographic checksums and signature verification during both "
    "backup creation and restore.",
)
_check(
    "alerting_monitoring_disabled", Severity.LOW,
    "Backup failure alerting or access logging disabled", "CWE-778",
    "Backup monitoring, failure notifications, or repository access logging "
    "is explicitly disabled.",
    "Enable automated failure alerting and immutable audit logging for all "
    "backup job and vault access events.",
)
_check(
    "airgap_or_offline_copy_missing", Severity.MEDIUM,
    "Air-gapped or logically isolated recovery copy missing", "CWE-693",
    "Configuration explicitly indicates no air-gapped, offline, or "
    "logically isolated recovery copy is maintained.",
    "Maintain at least one logically air-gapped or offline recovery copy "
    "outside primary identity and control planes.",
)
_check(
    "world_readable_backup_artifact", Severity.HIGH,
    "World-readable or world-writable backup artifact permissions", "CWE-732",
    "A backup dump or archive file uses overly permissive permissions "
    "(0644/0666/0777), exposing sensitive recovery data to local users.",
    "Restrict backup archive permissions to 0600 (owner read/write only) "
    "and store archives encrypted inside restricted directories.",
)
_check(
    "backup_321_violation", Severity.MEDIUM,
    "Backup strategy violates 3-2-1 resilience rule", "CWE-693",
    "Backup policy reports fewer than 3 copies, fewer than 2 distinct media "
    "or storage tiers, or zero offsite copies.",
    "Adopt the 3-2-1-1-0 rule: 3 copies, 2 media/tiers, 1 offsite, "
    "1 immutable/air-gapped, 0 unverified restore errors.",
)

CHECK_IDS: Tuple[str, ...] = tuple(f"{CATEGORY}.{name}" for name in _CATALOG)

_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|redacted|\*+|changeme_placeholder|example|none|null|empty|)$",
    re.IGNORECASE,
)

_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(RESTIC_PASSWORD|BORG_PASSPHRASE|AWS_SECRET_ACCESS_KEY|PGPASSWORD|"
    r"MYSQL_PWD|AZURE_STORAGE_KEY|BACKUP_PASSWORD|BACKUP_SECRET|REPO_PASSWORD|"
    r"ENCRYPTION_KEY|PASSPHRASE)\s*[:=]\s*['\"]?([^\s'\",;]+)['\"]?"
)

_CLEARTEXT_URL_RE = re.compile(
    r"(?i)\b(http|ftp|rsync)://([a-z0-9._-]+(?::\d+)?(?:/[^\s'\",;]*)?)"
)

_WEAK_CIPHER_RE = re.compile(
    r"(?i)\b(aes[-_]?128[-_]?ecb|des|3des|triple[-_]?des|rc4|blowfish|md5|sha[-_]?1)\b"
)

_CHMOD_WORLD_RE = re.compile(
    r"(?i)\bchmod\s+(?:-[a-z]+\s+)*(0?(?:644|646|664|666|755|775|777)|o\+[rw]+|a\+[rw]+)\s+"
    r"([^\s;&|]+)"
)

_BACKUP_EXT_RE = re.compile(
    r"(?i)(?:\.(?:sql|dump|bak|backup|sqlite|sqlite3|db|tar|tar\.gz|tgz|zip|rdb|bson)(?:$|[/?]))"
)
_ENCRYPTED_EXT_RE = re.compile(r"(?i)\.(?:gpg|pgp|age|enc|aes)$")

_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0")

_TEXT_FLAG_RULES: List[Tuple[str, re.Pattern, str]] = [
    ("encryption_disabled", re.compile(
        r"(?i)\b(?:encrypted|kms_encrypted|encryption)\s*[:=]\s*(?:false|none|off|disabled|0)\b|--no-encryption\b"
    ), "LIKELY"),
    ("immutability_disabled", re.compile(
        r"(?i)\b(?:immutable|object_lock|worm|vault_lock)\s*[:=]\s*(?:false|none|off|disabled|0)\b"
    ), "LIKELY"),
    ("object_lock_governance_only", re.compile(
        r"(?i)\block_mode\s*[:=]\s*['\"]?governance['\"]?\b"
    ), "LIKELY"),
    ("public_backup_exposure", re.compile(
        r"(?i)\b(?:public_access|anonymous_access)\s*[:=]\s*(?:true|yes|1)\b|"
        r"\bacl\s*[:=]\s*['\"]?(?:public-read|public-read-write)['\"]?"
    ), "LIKELY"),
    ("versioning_disabled", re.compile(
        r"(?i)\bversioning\s*[:=]\s*['\"]?(?:false|disabled|suspended|off)['\"]?\b"
    ), "LIKELY"),
    ("mfa_delete_disabled", re.compile(
        r"(?i)\b(?:mfa_delete|multi_party_approval|require_approval_for_delete)\s*[:=]\s*(?:false|disabled|off)\b"
    ), "LIKELY"),
    ("retention_zero_or_delete_on_terminate", re.compile(
        r"(?i)\b(?:delete_on_termination|skip_final_snapshot|auto_delete_backups)\s*[:=]\s*(?:true|yes|1)\b"
    ), "LIKELY"),
    ("integrity_verification_disabled", re.compile(
        r"(?i)\b(?:verify_checksum|verify_signature|checksum|verify_integrity)\s*[:=]\s*(?:false|off|disabled|0)\b|"
        r"\bskip_verify\s*[:=]\s*(?:true|yes|1)\b|--no-verify\b"
    ), "LIKELY"),
    ("alerting_monitoring_disabled", re.compile(
        r"(?i)\b(?:alert_on_failure|notifications_enabled|monitoring_enabled|log_backup_access)\s*[:=]\s*(?:false|off|disabled|0)\b"
    ), "LIKELY"),
    ("unencrypted_backup_transport", re.compile(
        r"(?i)\b(?:ssl|tls|use_tls|use_ssl)\s*[:=]\s*(?:false|off|disabled|0)\b"
    ), "LIKELY"),
]


def _redact(secret: str) -> str:
    try:
        s = str(secret or "")
    except (ValueError, RecursionError):
        return "<redacted>"
    if len(s) <= 4:
        return "<redacted>"
    return f"<redacted len={len(s)}>"


def _is_placeholder(value: Any) -> bool:
    if value is None:
        return True
    try:
        s = str(value).strip()
    except (ValueError, RecursionError):
        return False
    return bool(_PLACEHOLDER_RE.match(s))


def _is_loopback_host(hostport: str) -> bool:
    host = (hostport or "").strip().lower()
    if host.startswith("["):
        host = host.split("]", 1)[0] + "]"
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    return host in _LOOPBACK_HOSTS


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none", "suspended"):
            return False
    return None


def _as_float(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _clip(text: str) -> str:
    return (text or "")[:EVIDENCE_CHARS]


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._counts: Counter = Counter()
        self._seen: Set[Tuple[str, str, str]] = set()
        self.truncated = False

    def add(self, check_name: str, evidence: str, source: str = "",
            confidence: str = "LIKELY", detail: str = "") -> None:
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        if self._counts[check_name] >= MAX_PER_CHECK:
            return
        cid = f"{CATEGORY}.{check_name}"
        ev = _clip(evidence)
        sig = (cid, source, ev)
        if sig in self._seen:
            return
        self._seen.add(sig)
        self._counts[check_name] += 1

        sev, title, cwe, desc, rem = _CATALOG[check_name]
        # Never emit VERIFIED from provided data
        safe_conf = confidence if confidence in ("LIKELY", "POSSIBLE", "INFO") else "LIKELY"
        if detail:
            desc = f"{desc} ({detail})"
        self.findings.append(Finding(
            severity=sev,
            category=CATEGORY,
            title=title,
            description=desc,
            evidence=ev,
            file_path=source,
            confidence=safe_conf,
            remediation=rem,
            tier=TIER,
            metadata={
                "check_id": cid,
                "kind": cid,
                "cwe": cwe,
                "tier": TIER,
                "source": source,
            },
        ))


def _check_iam_policy_list(policies: Any, collector: _Collector, source: str) -> None:
    if not isinstance(policies, list):
        return
    for pol in policies[:100]:
        if not isinstance(pol, dict):
            continue
        stmts = pol.get("Statement") if "Statement" in pol else [pol]
        if isinstance(stmts, dict):
            stmts = [stmts]
        if not isinstance(stmts, list):
            continue
        for stmt in stmts[:100]:
            if not isinstance(stmt, dict):
                continue
            eff = str(stmt.get("Effect") or "").strip().lower()
            if eff != "allow":
                continue
            actions = stmt.get("Action") or []
            if isinstance(actions, str):
                actions = [actions]
            acts_lower = {str(a).strip().lower() for a in actions}
            risky = sorted(a for a in acts_lower if a in (
                "*", "backup:*", "s3:*", "s3:deleteobjectversion",
                "s3:bypassgovernanceretention", "kms:schedulekeydeletion",
                "rds:deletedbsnapshot",
            ))
            if risky:
                collector.add(
                    "overprivileged_backup_role",
                    f"Allow actions={risky} Resource={stmt.get('Resource')}",
                    source=source,
                )


def _analyze_dict(obj: Dict[str, Any], collector: _Collector, source: str,
                  state: Dict[str, int], _depth: int = 0) -> None:
    state["nodes"] += 1
    if state["nodes"] > MAX_FLATTEN_NODES or _depth > MAX_DEPTH:
        collector.truncated = True
        return

    # Encryption disabled / weak cipher / key colocated
    for key in ("encrypted", "kms_encrypted", "backup_encrypted", "encrypt"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("encryption_disabled", f"{key}={obj.get(key)!r}", source)
    if "server_side_encryption" in obj:
        sse = str(obj.get("server_side_encryption") or "").strip().lower()
        if sse in ("none", "false", "disabled", "off", ""):
            collector.add("encryption_disabled", f"server_side_encryption={sse!r}", source)
    if "encryption" in obj and isinstance(obj.get("encryption"), (bool, str)):
        if _as_bool(obj.get("encryption")) is False:
            collector.add("encryption_disabled", f"encryption={obj.get('encryption')!r}", source)

    for key in ("cipher", "encryption_algorithm", "algorithm", "hash_algorithm"):
        val = obj.get(key)
        if isinstance(val, str) and _WEAK_CIPHER_RE.search(val):
            collector.add("weak_encryption_cipher", f"{key}={val}", source)

    if _as_bool(obj.get("key_colocated")) is True or _as_bool(obj.get("key_in_same_account")) is True:
        collector.add("encryption_key_colocated", "key colocated with backup storage/account", source)
    if obj.get("key_location") and obj.get("backup_location"):
        if str(obj["key_location"]).strip().rstrip("/") == str(obj["backup_location"]).strip().rstrip("/"):
            collector.add("encryption_key_colocated", f"key_location matches backup_location ({obj['key_location']})", source)

    # Immutability / Object Lock
    for key in ("immutable", "object_lock", "worm", "vault_lock"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("immutability_disabled", f"{key}={obj.get(key)!r}", source)
    if "lock_mode" in obj:
        lm = str(obj.get("lock_mode") or "").strip().lower()
        if lm in ("none", "disabled", "off", "false"):
            collector.add("immutability_disabled", f"lock_mode={lm}", source)
        elif lm == "governance":
            collector.add("object_lock_governance_only", f"lock_mode={obj.get('lock_mode')}", source)

    # Public exposure & unrestricted sharing
    for key in ("public_access", "anonymous_access", "public"):
        if key in obj and _as_bool(obj.get(key)) is True:
            collector.add("public_backup_exposure", f"{key}=true", source)
    acl = str(obj.get("acl") or "").strip().lower()
    if acl in ("public-read", "public-read-write", "authenticated-read", "allusers", "allauthenticatedusers"):
        collector.add("public_backup_exposure", f"acl={acl}", source)
    if str(obj.get("principal") or "").strip() == "*" or _as_bool(obj.get("allow_all_accounts")) is True:
        collector.add("cross_account_unrestricted_share", "unrestricted principal/accounts '*'", source)
    shared = obj.get("shared_with")
    if isinstance(shared, list) and any(str(x).strip() in ("*", "all", "allUsers", "public") for x in shared):
        collector.add("cross_account_unrestricted_share", f"shared_with={shared[:5]}", source)

    # Offsite / replication / air-gap / 3-2-1
    for key in ("cross_region", "offsite", "cross_account_copy", "geo_redundant"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("single_region_no_offsite", f"{key}=false", source)
    if obj.get("primary_region") and obj.get("backup_region"):
        if str(obj["primary_region"]).strip().lower() == str(obj["backup_region"]).strip().lower():
            collector.add(
                "single_region_no_offsite",
                f"primary_region == backup_region ({obj['primary_region']})",
                source,
            )
    for key in ("replication_enabled", "dr_replication", "async_replication"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("replication_disabled", f"{key}=false", source)
    for key in ("air_gapped", "isolated_recovery", "offline_copy"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("airgap_or_offline_copy_missing", f"{key}=false", source)

    copies = _as_float(obj.get("copies"))
    media = _as_float(obj.get("media_types"))
    offsite_copies = _as_float(obj.get("offsite_copies"))
    violations = []
    if copies is not None and copies < 3:
        violations.append(f"copies={copies:g}<3")
    if media is not None and media < 2:
        violations.append(f"media_types={media:g}<2")
    if offsite_copies is not None and offsite_copies < 1:
        violations.append(f"offsite_copies={offsite_copies:g}<1")
    if violations:
        collector.add("backup_321_violation", ", ".join(violations), source)

    # Retention / versioning / MFA delete
    for key in ("retention_days", "keep_daily"):
        if key in obj:
            val = _as_float(obj.get(key))
            if val is not None:
                if val <= 0:
                    collector.add("retention_zero_or_delete_on_terminate", f"{key}={val:g}", source)
                elif val < 7:
                    collector.add("retention_too_short", f"{key}={val:g} (<7 days)", source)
    for key in ("delete_on_termination", "skip_final_snapshot", "auto_delete_backups"):
        if key in obj and _as_bool(obj.get(key)) is True:
            collector.add("retention_zero_or_delete_on_terminate", f"{key}=true", source)
    if "versioning" in obj:
        ver_val = str(obj.get("versioning") or "").strip().lower()
        if ver_val in ("false", "disabled", "suspended", "off") or _as_bool(obj.get("versioning")) is False:
            collector.add("versioning_disabled", f"versioning={obj.get('versioning')!r}", source)
    for key in ("mfa_delete", "multi_party_approval", "require_approval_for_delete"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("mfa_delete_disabled", f"{key}=false", source)

    # Restore drills / freshness / RTO & RPO
    if "restore_test_enabled" in obj and _as_bool(obj.get("restore_test_enabled")) is False:
        collector.add("restore_testing_unverified", "restore_test_enabled=false", source)
    if "last_restore_test_days" in obj:
        days = _as_float(obj.get("last_restore_test_days"))
        if days is not None and days > 180:
            collector.add("restore_testing_unverified", f"last_restore_test_days={days:g} (>180)", source)
    if "last_restore_test" in obj and str(obj.get("last_restore_test") or "").strip().lower() in ("never", "none", "null", ""):
        collector.add("restore_testing_unverified", f"last_restore_test={obj.get('last_restore_test')!r}", source)
    for key in ("last_restore_status", "last_backup_status"):
        st = str(obj.get(key) or "").strip().lower()
        if st in ("failed", "error", "corrupt", "corrupted"):
            collector.add("restore_test_failed", f"{key}={st}", source)
    if _as_bool(obj.get("checksum_mismatch")) is True:
        collector.add("restore_test_failed", "checksum_mismatch=true", source)

    age_h = _as_float(obj.get("last_backup_age_hours"))
    if age_h is not None and age_h > 48:
        collector.add("stale_backup", f"last_backup_age_hours={age_h:g} (>48)", source)
    age_d = _as_float(obj.get("last_backup_age_days"))
    if age_d is not None and age_d > 7:
        collector.add("stale_backup", f"last_backup_age_days={age_d:g} (>7)", source)
    if _as_bool(obj.get("rpo_breached")) is True:
        collector.add("stale_backup", "rpo_breached=true", source)

    is_dr_plan = _as_bool(obj.get("dr_plan")) is True
    if is_dr_plan:
        if ("rto_hours" in obj and obj.get("rto_hours") is None) or _as_bool(obj.get("rto_defined")) is False:
            collector.add("rto_rpo_missing", "RTO undefined in DR plan", source, confidence="POSSIBLE")
        if ("rpo_hours" in obj and obj.get("rpo_hours") is None) or _as_bool(obj.get("rpo_defined")) is False:
            collector.add("rto_rpo_missing", "RPO undefined in DR plan", source, confidence="POSSIBLE")

    t_rto = _as_float(obj.get("target_rto_hours"))
    a_rto = _as_float(obj.get("actual_rto_hours"))
    if t_rto is not None and a_rto is not None and a_rto > t_rto:
        collector.add("rto_rpo_exceeds_target", f"actual_rto_hours={a_rto:g} > target_rto_hours={t_rto:g}", source)
    t_rpo = _as_float(obj.get("target_rpo_hours"))
    a_rpo = _as_float(obj.get("actual_rpo_hours"))
    if t_rpo is not None and a_rpo is not None and a_rpo > t_rpo:
        collector.add("rto_rpo_exceeds_target", f"actual_rpo_hours={a_rpo:g} > target_rpo_hours={t_rpo:g}", source)

    # Hardcoded credentials (always redacted!)
    for key in ("backup_password", "repo_password", "restic_password", "borg_passphrase",
                "aws_secret_access_key", "pgpassword", "encryption_passphrase"):
        for k, v in obj.items():
            if str(k).lower() == key and isinstance(v, str) and not _is_placeholder(v):
                collector.add(
                    "hardcoded_backup_credentials",
                    f"{k}={_redact(v)}",
                    source,
                )

    # Cleartext transport
    for key in ("backup_target", "backup_url", "repository", "repo_url", "target_url", "destination"):
        val = obj.get(key)
        if isinstance(val, str):
            m = _CLEARTEXT_URL_RE.search(val)
            if m and not _is_loopback_host(m.group(2)):
                collector.add("unencrypted_backup_transport", f"{key}={m.group(1)}://{m.group(2)[:120]}", source)
    for key in ("ssl", "tls", "use_ssl", "use_tls"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("unencrypted_backup_transport", f"{key}=false", source)

    # Overprivileged backup role
    if _as_bool(obj.get("allow_delete_backups")) is True:
        collector.add("overprivileged_backup_role", "allow_delete_backups=true", source)
    if _as_bool(obj.get("backup_admin_same_as_prod_admin")) is True:
        collector.add("overprivileged_backup_role", "backup_admin_same_as_prod_admin=true", source)
    if "policies" in obj:
        _check_iam_policy_list(obj.get("policies"), collector, source)

    # Integrity verification & alerting
    for key in ("verify_checksum", "verify_signature", "checksum", "verify_integrity"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("integrity_verification_disabled", f"{key}=false", source)
    if _as_bool(obj.get("skip_verify")) is True:
        collector.add("integrity_verification_disabled", "skip_verify=true", source)
    for key in ("alert_on_failure", "notifications_enabled", "monitoring_enabled", "log_backup_access"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("alerting_monitoring_disabled", f"{key}=false", source)

    # Recurse into nested dicts/lists
    for _, v in obj.items():
        if isinstance(v, dict):
            _analyze_dict(v, collector, source, state, _depth + 1)
        elif isinstance(v, list):
            for item in v[:200]:
                if isinstance(item, dict):
                    _analyze_dict(item, collector, source, state, _depth + 1)


def _analyze_text(text: str, collector: _Collector, source: str) -> None:
    lines = (text or "").splitlines()
    if len(lines) > MAX_LINES:
        collector.truncated = True
        lines = lines[:MAX_LINES]
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line[:MAX_LINE_CHARS]
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue
        loc = f"{source}:{idx}" if source else f"line:{idx}"

        for m in _SECRET_ASSIGN_RE.finditer(line):
            val = m.group(2)
            if not _is_placeholder(val):
                collector.add(
                    "hardcoded_backup_credentials",
                    f"{m.group(1)}={_redact(val)}",
                    loc,
                )

        for m in _CLEARTEXT_URL_RE.finditer(line):
            if not _is_loopback_host(m.group(2)):
                collector.add(
                    "unencrypted_backup_transport",
                    f"{m.group(1)}://{m.group(2)[:120]}",
                    loc,
                )

        for m in _CHMOD_WORLD_RE.finditer(line):
            mode, target = m.group(1), m.group(2)
            if _BACKUP_EXT_RE.search(target) and not _ENCRYPTED_EXT_RE.search(target):
                collector.add(
                    "world_readable_backup_artifact",
                    f"chmod {mode} {target}",
                    loc,
                )

        for check_name, rx, conf in _TEXT_FLAG_RULES:
            m = rx.search(line)
            if m:
                collector.add(check_name, m.group(0), loc, confidence=conf)


def _try_parse_json(text: str) -> Optional[Any]:
    s = (text or "").strip()
    if not s or s[0] not in "{[":
        return None
    return json.loads(s)


def _walk_paths(paths: Sequence[str]) -> Tuple[List[str], List[str]]:
    files: List[str] = []
    errors: List[str] = []
    for raw in paths:
        p = str(raw or "").strip()
        if not p:
            continue
        if not os.path.exists(p):
            errors.append(f"path not found: {p}")
            continue
        if os.path.isfile(p):
            files.append(p)
            continue
        walked_dirs = 0
        for root, dirs, names in os.walk(p):
            walked_dirs += 1
            if walked_dirs > MAX_WALK_DIRS:
                errors.append(f"walk dir cap reached under {p}")
                break
            dirs.sort()
            for name in sorted(names):
                if len(files) >= MAX_FILES:
                    errors.append(f"file cap ({MAX_FILES}) reached under {p}")
                    return files, errors
                full = os.path.join(root, name)
                if os.path.isfile(full) and not os.path.islink(full):
                    files.append(full)
    return files, errors


def discover_backup_corpus(corpus, *, events=()):
    """Corpus discovery over backup/vault/repository/job
    snapshots + backup/restore/delete activity aggregates
    (app.backup_diff, corpus-seeded offline, provided data
    only, no backup/restore/delete/network)."""
    from .backup_diff import discover_backup_corpus as _d
    return _d(corpus, events=events)


def analyze_backup_differential(baseline, current):
    """Snapshot differential between two backup corpora
    (app.backup_diff)."""
    from .backup_diff import analyze_backup_differential as _d
    return _d(baseline, current)


discover_backup_resilience_corpus = discover_backup_corpus
analyze_backup_resilience_differential = analyze_backup_differential

_CORPUS_KEYS = ("backup_corpus", "backup_resilience_corpus",
                "backup_snapshots", "vault_snapshots")
_AGGREGATE_KEYS = ("backup_activity_aggregates",
                   "backup_resilience_activity_aggregates",
                   "activity_aggregates")
_BASELINE_KEYS = ("backup_baseline_snapshot",
                  "backup_resilience_baseline_snapshot",
                  "baseline_snapshot")
_CURRENT_KEYS = ("backup_current_snapshot",
                 "backup_resilience_current_snapshot",
                 "current_snapshot")


def _checks_total() -> int:
    from .backup_diff import CHECK_IDS as _DIFF_IDS
    return len(CHECK_IDS) + len(_DIFF_IDS)


def analyze_backup_resilience(
    data: Any, *, source: str = "",
    backup_corpus: Any = None,
    backup_activity_aggregates: Any = None,
    backup_baseline_snapshot: Any = None,
    backup_current_snapshot: Any = None,
) -> ScanResult:
    """Run offline backup & DR resilience analysis on a dict, list, or text.

    Wave 38 bundle keys (``backup_corpus``,
    ``backup_activity_aggregates``,
    ``backup_baseline_snapshot``/``backup_current_snapshot``,
    or matching kwargs) route to corpus discovery/differential
    additively; bundle keys are consumed, never analysed as
    backup configuration, and base findings are untouched.
    """
    started = time.time()
    collector = _Collector()
    errors: List[str] = []
    state = {"nodes": 0}
    corpus = backup_corpus
    aggregates = backup_activity_aggregates
    baseline = backup_baseline_snapshot
    current = backup_current_snapshot
    # A JSON text export may carry the bundle keys too (scanner
    # file path); parse it once here so routing still applies.
    if isinstance(data, str) and (
            source.lower().endswith(".json")
            or data.lstrip().startswith(("{", "["))):
        try:
            parsed_bundle = _try_parse_json(data)
        except (json.JSONDecodeError, RecursionError):
            parsed_bundle = None
        if isinstance(parsed_bundle, dict) and any(
                k in parsed_bundle for k in
                _CORPUS_KEYS + _AGGREGATE_KEYS
                + _BASELINE_KEYS + _CURRENT_KEYS):
            data = parsed_bundle
    bundle = dict(data) if isinstance(data, dict) else {}
    for key in _CORPUS_KEYS:
        if corpus is None and bundle.get(key):
            corpus = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _AGGREGATE_KEYS:
        if aggregates is None and bundle.get(key):
            aggregates = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _BASELINE_KEYS:
        if baseline is None and bundle.get(key) is not None:
            baseline = bundle.pop(key)
        else:
            bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if current is None and bundle.get(key) is not None:
            current = bundle.pop(key)
        else:
            bundle.pop(key, None)
    if isinstance(data, dict):
        data = bundle

    if isinstance(data, dict):
        _analyze_dict(data, collector, source, state)
    elif isinstance(data, list):
        for item in data[:200]:
            if isinstance(item, dict):
                _analyze_dict(item, collector, source, state)
            elif isinstance(item, str):
                _analyze_text(item, collector, source)
    elif isinstance(data, str):
        parsed = None
        if source.lower().endswith(".json") or data.lstrip().startswith(("{", "[")):
            try:
                parsed = _try_parse_json(data)
            except (json.JSONDecodeError, RecursionError) as exc:
                errors.append(f"{source or 'input'}: invalid JSON ({exc})")
                parsed = None
        if isinstance(parsed, dict):
            _analyze_dict(parsed, collector, source, state)
        elif isinstance(parsed, list):
            for item in parsed[:200]:
                if isinstance(item, dict):
                    _analyze_dict(item, collector, source, state)
        elif not errors:
            _analyze_text(data, collector, source)

    extra: List[Finding] = []
    discovery = differential = None
    if corpus:
        findings, discovery = discover_backup_corpus(
            corpus, events=aggregates or ())
        extra.extend(findings)
    if baseline is not None and current is not None:
        findings, differential = analyze_backup_differential(
            baseline, current)
        extra.extend(findings)
    if extra:
        seen = {(str(f.metadata.get("check_id")),
                 str(f.metadata.get("subject")
                     or f.file_path or f.title))
                for f in collector.findings}
        for finding in extra:
            key = (str(finding.metadata.get("check_id")),
                   str(finding.metadata.get("subject")
                       or finding.file_path or finding.title))
            if key not in seen:
                seen.add(key)
                collector.findings.append(finding)

    summary = {
        "findings": len(collector.findings),
        "checks_fired": len({f.metadata["check_id"] for f in collector.findings}),
        "checks_total": _checks_total(),
        "truncated": collector.truncated,
        "tier": TIER,
    }
    if discovery is not None:
        summary["discovery"] = discovery
    if differential is not None:
        summary["differential"] = differential
    return ScanResult(
        scanner_name=CATEGORY,
        description="Backup & disaster-recovery resilience audit (offline, provided data)",
        scan_time=time.time() - started,
        findings=collector.findings,
        metadata={
            "summary": summary,
            "errors": errors,
            "tier": TIER,
        },
    )


class BackupResilienceScanner:
    """Specialist scanner wrapper consuming ``settings.backup_resilience_paths``."""

    name = CATEGORY

    def __init__(self, report: Any = None, settings: Any = None) -> None:
        self._report = report
        self._settings = settings

    def scan(self) -> ScanResult:
        started = time.time()
        paths = list(getattr(self._settings, "backup_resilience_paths", None) or [])
        files, errors = _walk_paths(paths)
        all_findings: List[Finding] = []
        files_scanned = 0
        for fp in files:
            try:
                if os.path.getsize(fp) > MAX_FILE_BYTES:
                    errors.append(f"skipped oversized file: {fp}")
                    continue
                with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(MAX_FILE_BYTES)
            except OSError as exc:
                errors.append(f"unreadable file {fp}: {exc}")
                continue
            res = analyze_backup_resilience(content, source=fp)
            all_findings.extend(res.findings)
            errors.extend(res.metadata.get("errors") or [])
            files_scanned += 1
            if len(all_findings) >= MAX_FINDINGS:
                all_findings = all_findings[:MAX_FINDINGS]
                break

        summary = {
            "files_scanned": files_scanned,
            "findings": len(all_findings),
            "checks_fired": len({f.metadata["check_id"] for f in all_findings}),
            "checks_total": _checks_total(),
            "tier": TIER,
        }
        return ScanResult(
            scanner_name=CATEGORY,
            description="Backup & disaster-recovery resilience audit (offline, provided data)",
            scan_time=time.time() - started,
            findings=all_findings,
            metadata={
                "summary": summary,
                "errors": errors,
                "tier": TIER,
            },
        )
