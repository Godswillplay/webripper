"""Database corpus discovery + snapshot differential (Wave 35 D4).

Offline, provided-data only: database instance snapshots plus
database-activity aggregates.  Discovery correlates instances
(public/auth/TLS/encryption/audit/backup/RLS/privilege/dangerous
feature/EOL/admin-UI posture in prod, shared credential
fingerprints, policy drift, owner/decommissioned/duplicate/stale/
silent instances, unknown/privileged activity) and runs each
nested export through the real base analyzer.  Differential
proves regressions between baseline and current snapshots;
identical snapshots and improvements produce no findings.
Nothing connects to a database; credential material matches
only as operator-supplied fingerprints (hashed, never echoed).
Findings are POSSIBLE / tier=observed, never VERIFIED.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Finding, Severity

DATABASE_INTEL_VERSION = "2027-01-01.1"
MAX_INSTANCES = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
BACKUP_STALE_DAYS = 7
PATCH_STALE_DAYS = 180
SILENT_MAX_DAYS = 14

CHECK_IDS: Tuple[str, ...] = (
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
)

_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "staging", "qa", "sandbox", "trial", "demo"}
_DECOMMISSIONED = {"decommissioned", "archived", "retired",
                   "sunset", "closed", "deleted", "suspended"}
_TERMINATED = {"terminated", "leaver", "formeremployee",
               "departed", "dismissed", "resigned"}
_SUCCESS = {"success", "succeeded", "allowed", "completed",
            "accepted", "observed", "recorded", "active",
            "granted", "executed", "confirmed"}
_FAILED = {"failed", "failure", "denied", "rejected", "blocked"}
_DANGEROUS = {"xp_cmdshell", "load_file", "into_outfile",
              "copy_program", "pg_execute_server_program",
              "javascript_enabled", "eval", "ssjs",
              "remote_code_execution", "file_write",
              "superuser_file", "dblink_unrestricted"}
PRIVILEGED_ACTIONS = frozenset({
    "grant_superuser", "create_superuser", "alter_role_superuser",
    "grant_all", "drop_database", "drop_table", "truncate",
    "disable_audit", "disable_rls", "export_all", "dump_all",
    "backup_export", "restore_overwrite", "change_password",
    "create_user", "grant_option", "revoke_audit",
})
KNOWN_SOURCE_PREFIXES = ("system-", "platform-", "monitoring-",
                         "backup-", "replication-", "dba-")


def _redact(text: Any, limit: int = 400) -> str:
    from .database import redact_text
    return redact_text(str(text or ""), limit)


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev, check, title, subject="", evidence="",
            remediation="", cwe="CWE-862"):
        check_id = f"database.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            severity=sev, category="database",
            title=_redact(title, 200),
            description=_redact(
                f"{title}. Provided snapshot/aggregate data only; "
                "no database was contacted.", 600),
            evidence=_redact(evidence, 400),
            file_path="database-corpus", remediation=remediation,
            confidence="POSSIBLE",
            metadata={"check_id": check_id, "kind": check_id,
                      "database_kind": check_id, "lane": "database",
                      "mode_lane": "database",
                      "area": ("discovery" if ".discovery." in check_id
                               else "differential"),
                      "tier": "observed", "static_only": True,
                      "subject": _redact(subject, 200),
                      "resource": _redact(subject, 200),
                      "source": "wave35:provided-data",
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
                 "absent", "missing", "inactive", "optional"):
            return False
    return None


def _num(v) -> Optional[float]:
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _norm(v) -> str:
    return "".join(ch for ch in str(v or "").lower()
                   if ch.isalnum() or ch == "_")


def _instances(corpus) -> List[Dict[str, Any]]:
    if isinstance(corpus, dict):
        for k in ("databases", "instances", "database_corpus",
                  "corpus", "snapshots", "database_snapshots"):
            if corpus.get(k):
                return _dicts(corpus[k])[:MAX_INSTANCES]
        if _first(corpus, "database", "instance", "name",
                   "database_id", "instance_id"):
            return [corpus]
        return []
    return _dicts(corpus)[:MAX_INSTANCES]


def _name(e) -> str:
    return str(_first(e, "database", "instance", "name",
                      "database_name", "instance_name") or "")


def _id(e) -> str:
    return str(_first(e, "database_id", "instance_id", "id")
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
    vals = _as_list(_first(e, "credential_fingerprints",
                           "admin_credential_fingerprints",
                           "credential_fingerprint"))
    return [hashlib.sha256(str(v).encode()).hexdigest()[:16]
            for v in vals if str(v).strip()]


def _dangerous(e) -> bool:
    feats = {_norm(x) for x in _as_list(
        _first(e, "dangerous_features", "features"))}
    return bool(feats & _DANGEROUS) or _bool(
        e.get("dangerous_feature_enabled")) is True


def _config_bad(e) -> bool:
    export = _first(e, "export", "config_export", "config")
    if not isinstance(export, str) or not export.strip():
        return False
    from .database import analyze_database
    result = analyze_database(export)
    return any(f.severity in (Severity.CRITICAL, Severity.HIGH)
               for f in result.findings)


# (field predicate, discovery check, severity, title, remediation)
_RULES = [
    (lambda e: _bool(_first(e, "public_access", "publicly_accessible",
                            "internet_accessible")) is True,
     "public_prod_database", Severity.CRITICAL,
     "Publicly accessible prod database",
     "Remove public access; private networking only.", "CWE-284"),
    (lambda e: _bool(_first(e, "auth_enabled",
                            "authentication_enabled")) is False,
     "auth_disabled_prod_database", Severity.CRITICAL,
     "Authentication disabled in prod database",
     "Enable authentication; rotate exposed credentials.", "CWE-306"),
    (lambda e: _bool(_first(e, "default_credentials",
                            "known_test_credentials")) is True,
     "default_credentials_prod_database", Severity.CRITICAL,
     "Default/test credentials in prod database",
     "Rotate to unique managed credentials.", "CWE-798"),
    (lambda e: _bool(_first(e, "tls_required", "ssl_required",
                            "require_tls")) is False,
     "tls_not_required_prod_database", Severity.HIGH,
     "TLS not required in prod database",
     "Require TLS with verified certificates.", "CWE-319"),
    (lambda e: _bool(_first(e, "encryption_at_rest",
                            "tde_enabled", "storage_encrypted")) is False,
     "encryption_at_rest_disabled_prod_database", Severity.HIGH,
     "Encryption at rest disabled in prod database",
     "Enable TDE/storage encryption with managed keys.", "CWE-311"),
    (lambda e: _bool(_first(e, "audit_logging", "audit_enabled",
                            "audit_logging_enabled")) is False,
     "audit_logging_disabled_prod_database", Severity.HIGH,
     "Audit logging disabled in prod database",
     "Enable audit logging to a protected sink.", "CWE-778"),
    (lambda e: (_bool(_first(e, "backup_enabled",
                             "backups_enabled")) is False
                or ((_num(_first(e, "last_backup_days_ago",
                                 "backup_age_days")) or 0)
                    > BACKUP_STALE_DAYS)),
     "backup_absent_or_stale_prod_database", Severity.HIGH,
     "Backup absent or stale in prod database",
     "Automated backups with freshness alerting.", "CWE-754"),
    (lambda e: _bool(_first(e, "backup_encrypted",
                            "backups_encrypted")) is False,
     "backup_unencrypted_prod_database", Severity.HIGH,
     "Unencrypted backups in prod database",
     "Encrypt backups; separate key custody.", "CWE-311"),
    (lambda e: _bool(_first(e, "restore_tested",
                            "restore_test_enabled")) is False,
     "restore_untested_prod_database", Severity.MEDIUM,
     "Restore untested in prod database",
     "Schedule restore drills with evidence.", "CWE-754"),
    (lambda e: (_bool(e.get("sensitive_data")) is True and
                (_bool(_first(e, "rls_enabled",
                              "row_level_security")) is False
                 or _bool(_first(e, "masking_enabled",
                                 "dynamic_masking")) is False)),
     "rls_or_masking_absent_prod_database", Severity.HIGH,
     "RLS/masking absent for sensitive prod database",
     "Enable RLS and masking for sensitive columns.", "CWE-862"),
    (lambda e: _bool(_first(e, "app_superuser",
                            "application_superuser")) is True,
     "app_superuser_prod_database", Severity.CRITICAL,
     "Application connects as superuser in prod database",
     "Least-privilege application role.", "CWE-269"),
    (lambda e: _bool(_first(e, "public_grant_option",
                            "grant_option_public")) is True,
     "public_grant_option_prod_database", Severity.HIGH,
     "GRANT OPTION held by PUBLIC in prod database",
     "Revoke public grant option.", "CWE-269"),
    (_dangerous, "dangerous_feature_prod_database", Severity.HIGH,
     "Dangerous feature enabled in prod database",
     "Disable OS-command/file features.", "CWE-78"),
    (lambda e: (_bool(_first(e, "version_eol", "eol")) is True
                or ((_num(_first(e, "patch_age_days",
                                 "days_since_patch")) or 0)
                    > PATCH_STALE_DAYS)),
     "eol_or_unpatched_prod_database", Severity.HIGH,
     "EOL or unpatched prod database",
     "Upgrade/patch to a supported version.", "CWE-1104"),
    (lambda e: _bool(_first(e, "admin_ui_exposed",
                            "admin_console_exposed")) is True,
     "admin_ui_exposed_prod_database", Severity.HIGH,
     "Admin UI exposed for prod database",
     "Restrict admin UI to management network.", "CWE-284"),
    (_config_bad, "config_vulnerability_indicator_prod_database",
     Severity.HIGH, "Config vulnerability indicator in prod database",
     "Fix flagged config; re-export and re-check.", "CWE-16"),
    (lambda e: ((_num(_first(e, "backup_retention_days",
                             "retention_days")) is not None)
                and (_num(_first(e, "backup_retention_days",
                                 "retention_days")) < 7)),
     "backup_retention_weak_prod_database", Severity.MEDIUM,
     "Weak backup retention in prod database",
     "Retain backups at least 7 days, immutable copies.",
     "CWE-754"),
]


def discover_database_corpus(corpus, *, events=()):
    """Corpus discovery over database snapshots + activity
    aggregates (corpus-seeded offline, provided data only)."""
    instances = _instances(corpus)
    col = _Collector()
    for e in instances:
        name, prod, active = _name(e), _is_prod(e), _active(e)
        if prod and active:
            for pred, check, sev, title, remed, cwe in _RULES:
                try:
                    hit = pred(e)
                except Exception:
                    hit = False
                if hit:
                    col.add(sev, f"discovery.{check}", title,
                            subject=name, evidence=f"database={name}",
                            remediation=remed, cwe=cwe)
            if "owner" in e and not str(e.get("owner") or "").strip():
                col.add(Severity.MEDIUM,
                        "discovery.ownerless_prod_database",
                        "Prod database has no owner", subject=name,
                        evidence=f"database={name}",
                        remediation="Assign owning team.")
        if active and _norm(e.get("owner_status")) in _TERMINATED:
            col.add(Severity.MEDIUM,
                    "discovery.terminated_owner_active_database",
                    "Active database owned by terminated holder",
                    subject=name, evidence=f"database={name}",
                    remediation="Reassign; rotate credentials.",
                    cwe="CWE-613")
        if (_norm(e.get("status")) in _DECOMMISSIONED
                and _bool(e.get("enabled")) is True):
            col.add(Severity.HIGH,
                    "discovery.decommissioned_database_still_active",
                    "Decommissioned database still active",
                    subject=name, evidence=f"database={name}",
                    remediation="Disable and revoke, or un-archive.")
        if _norm(e.get("criticality")) in _PROD:
            if (_num(e.get("last_review_days_ago")) or 0) \
                    > REVIEW_STALE_DAYS:
                col.add(Severity.MEDIUM,
                        "discovery.stale_review_critical_database",
                        "Stale review in critical database",
                        subject=name, evidence=f"database={name}",
                        remediation="Refresh access/config review.",
                        cwe="CWE-778")
            if (_num(e.get("last_activity_days_ago")) or 0) \
                    > SILENT_MAX_DAYS:
                col.add(Severity.HIGH,
                        "discovery.silent_critical_database",
                        "Silent critical database", subject=name,
                        evidence=f"database={name}",
                        remediation="Restore monitoring; account for data.",
                        cwe="CWE-778")
    # Duplicate identities
    ids = Counter(_id(e) for e in instances if _id(e))
    for ident, count in ids.items():
        if count > 1:
            col.add(Severity.MEDIUM,
                    "discovery.duplicate_database_identity",
                    "Duplicate database identity", subject=ident,
                    evidence=f"identity={ident} count={count}",
                    remediation="Reconcile duplicate records.",
                    cwe="CWE-1059")
    # Shared credential fingerprints
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in instances:
        for fp in _fingerprints(e):
            by_fp[fp].append(e)
    for fp, holders in by_fp.items():
        names = sorted({_name(e) for e in holders if _name(e)})
        if len(names) > 1:
            col.add(Severity.HIGH,
                    "discovery.credential_fingerprint_shared_"
                    "across_databases",
                    "Credential fingerprint shared across databases",
                    subject=",".join(names),
                    evidence=f"databases={','.join(names)}",
                    remediation="Per-database credentials; rotate shared.",
                    cwe="CWE-798")
            if (any(_is_prod(e) for e in holders)
                    and any(_is_nonprod(e) for e in holders)):
                col.add(Severity.HIGH,
                        "discovery.credential_fingerprint_shared_"
                        "prod_nonprod",
                        "Prod credential fingerprint also in non-prod",
                        subject=",".join(names),
                        evidence=f"databases={','.join(names)}",
                        remediation="Separate prod/non-prod credentials.",
                        cwe="CWE-798")
    # Policy drift: minority tls_required value in a policy group
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in instances:
        if e.get("policy_group"):
            groups[str(e["policy_group"])].append(e)
    for group, members in groups.items():
        vals = [_bool(_first(m, "tls_required", "ssl_required"))
                for m in members]
        vals = [v for v in vals if v is not None]
        if len(members) >= 3 and vals:
            majority, count = Counter(vals).most_common(1)[0]
            if count > len(vals) / 2:
                for m in members:
                    v = _bool(_first(m, "tls_required",
                                     "ssl_required"))
                    if v is not None and v != majority:
                        col.add(Severity.MEDIUM,
                                "discovery.policy_drift_outlier",
                                "Posture policy drift outlier database",
                                subject=_name(m),
                                evidence=f"database={_name(m)} "
                                         f"group={group}",
                                remediation="Re-apply group baseline.",
                                cwe="CWE-778")
    # Activity aggregates
    known = {_name(e) for e in instances if _name(e)}
    for ev in _dicts(events)[:MAX_EVENTS]:
        target = str(_first(ev, "database", "instance", "target")
                     or "")
        status = _norm(ev.get("status"))
        if status in _FAILED:
            continue
        if target and target not in known and not any(
                target.lower().startswith(p)
                for p in KNOWN_SOURCE_PREFIXES):
            col.add(Severity.HIGH,
                    "discovery.activity_unknown_database",
                    "Activity aggregate for unknown database",
                    subject=target, evidence=f"database={target}",
                    remediation="Register instance or revoke access.")
        action = _norm(_first(ev, "action", "kind"))
        if action in PRIVILEGED_ACTIONS and status in _SUCCESS:
            col.add(Severity.HIGH,
                    "discovery.activity_privileged_aggregate",
                    "Privileged database activity aggregate",
                    subject=target or action,
                    evidence=f"database={target} action={action}",
                    remediation="Verify approval; scope authority.")
    summary = {"instances": len(instances),
               "findings": len(col.findings),
               "intel_version": DATABASE_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


# Differential: (rule index into _RULES or None, diff check, title)
_DIFF_MAP = [
    (0, "public_access_appeared", "Public access appeared"),
    (1, "auth_disabled_appeared", "Authentication disabled appeared"),
    (2, "default_credentials_appeared",
     "Default credentials appeared"),
    (3, "tls_requirement_lost", "TLS requirement lost"),
    (4, "encryption_at_rest_lost", "Encryption at rest lost"),
    (5, "audit_logging_lost", "Audit logging lost"),
    (6, "backup_protection_lost", "Backup protection lost"),
    (7, "backup_encryption_lost", "Backup encryption lost"),
    (8, "restore_testing_lost", "Restore testing lost"),
    (9, "rls_masking_lost", "RLS/masking lost"),
    (10, "app_superuser_appeared", "App superuser appeared"),
    (11, "public_grant_appeared", "Public grant option appeared"),
    (12, "dangerous_feature_appeared",
     "Dangerous feature appeared"),
    (13, "eol_unpatched_appeared", "EOL/unpatched appeared"),
    (14, "admin_ui_exposed_appeared", "Admin UI exposure appeared"),
    (15, "config_vulnerability_appeared",
     "Config vulnerability appeared"),
]


def analyze_database_differential(baseline, current):
    """Snapshot differential; regressions only."""
    base = {_id(e): e for e in _instances(baseline) if _id(e)}
    cur_list = _instances(current)
    cur = {_id(e): e for e in cur_list if _id(e)}
    col = _Collector()
    for ident, now in cur.items():
        before = base.get(ident)
        name = _name(now) or ident
        if before is None:
            col.add(Severity.HIGH,
                    "diff.new_shadow_activity_source",
                    "New shadow database source", subject=name,
                    evidence=f"database={name}",
                    remediation="Register instance or remove it.")
            continue
        for idx, check, title in _DIFF_MAP:
            pred, _c, sev, _t, remed, cwe = _RULES[idx]
            try:
                was, is_now = pred(before), pred(now)
            except Exception:
                was = is_now = False
            if is_now and not was:
                col.add(sev, f"diff.{check}",
                        f"{title} since baseline", subject=name,
                        evidence=f"database={name}",
                        remediation=remed, cwe=cwe)
        if (str(before.get("owner") or "").strip()
                and not str(now.get("owner") or "").strip()) or (
                _norm(before.get("owner_status")) not in _TERMINATED
                and _norm(now.get("owner_status")) in _TERMINATED):
            col.add(Severity.MEDIUM,
                    "diff.database_became_ownerless_or_terminated",
                    "Database became ownerless", subject=name,
                    evidence=f"database={name}",
                    remediation="Assign active owning team.")
        if (_norm(now.get("status")) in _DECOMMISSIONED
                and _bool(now.get("enabled")) is True
                and not (_norm(before.get("status"))
                         in _DECOMMISSIONED
                         and _bool(before.get("enabled")) is True)):
            col.add(Severity.HIGH,
                    "diff.decommissioned_database_newly_active",
                    "Decommissioned database newly active",
                    subject=name, evidence=f"database={name}",
                    remediation="Disable and revoke, or un-archive.")
    # Newly shared fingerprints
    def shared(instances):
        by_fp: Dict[str, Set[str]] = defaultdict(set)
        for e in instances:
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
                    subject=joined, evidence=f"databases={joined}",
                    remediation="Per-database credentials; rotate.",
                    cwe="CWE-798")
    summary = {"baseline": len(base), "current": len(cur),
               "findings": len(col.findings),
               "intel_version": DATABASE_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


discover_instance_corpus = discover_database_corpus
analyze_instance_differential = analyze_database_differential
