"""Counterfactual corpus discovery + snapshot differential
(Wave 40 D4, final D4 lane).

Offline, provided-data only: experiment / authorization-test
snapshots plus experiment-activity aggregates.  Discovery
correlates experiments (twin/negative control disabled or
missing in prod, canary absent, rollback disabled, budget
caps off, approval off, allowlist off, anonymous/stranger
identities missing, write/delete without rollback reserve,
residue cleanup off, pricing/baseline absent, stale
experiment, identity sprawl, dangerous operation kinds,
audit/kill-switch off and config indicators in prod, shared
session/secret fingerprints, policy drift, owner/
decommissioned/duplicate/stale/silent experiments,
unknown-experiment/privileged-operation activity) and runs
each nested spec export through the real spec parser +
experiment pricer.  Differential proves regressions between
baseline and current snapshots; identical snapshots and
improvements produce no findings.  No target or network is
contacted and no probe is sent; session/secret material
matches only as operator-supplied fingerprints (hashed,
never echoed).  Absence findings fire only on explicit
fields.  Findings are POSSIBLE / tier=observed, never
VERIFIED -- live canary proof stays in app.counterfactual.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Finding, Severity

COUNTERFACTUAL_INTEL_VERSION = "2027-01-01.1"
MAX_EXPERIMENTS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
SILENT_MAX_DAYS = 90
EXPERIMENT_STALE_DAYS = 365
IDENTITY_MAX = 10

CHECK_IDS: Tuple[str, ...] = (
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
_WRITE_OPS = {"write", "update", "create", "patch", "put", "post",
              "mutate", "mutation"}
_DELETE_OPS = {"delete", "destroy", "remove", "purge"}
_DANGEROUS_OPS = {"bulk_delete", "purge", "drop_database",
                  "drop_table", "transfer_funds", "grant_admin",
                  "credential_rotation", "disable_audit", "wipe",
                  "mass_delete", "truncate"}
PRIVILEGED_ACTIONS = frozenset({
    "privileged_operation", "execute_experiment", "run_write",
    "run_delete", "write_probe", "delete_probe", "grant_admin",
    "disable_approval", "disable_allowlist",
    "disable_twin_control", "rotate_secret", "export_data",
    "purge", "bulk_delete", "disable_audit", "modify_policy",
    "approve_experiment", "delete_experiment",
})
KNOWN_SOURCE_PREFIXES = ("system-", "platform-", "automation-",
                         "scheduler-", "ci-", "counterfactual-")


def _clip(text: Any, limit: int = 400) -> str:
    return str(text or "")[:limit]


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev, check, title, subject="", evidence="",
            remediation="", cwe="CWE-862"):
        check_id = f"counterfactual.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            severity=sev, category="counterfactual",
            title=_clip(title, 200),
            description=_clip(
                f"{title}. Provided snapshot/aggregate data only; "
                "no target or network was contacted and no probe "
                "was sent.", 600),
            evidence=_clip(evidence, 400),
            file_path="counterfactual-corpus",
            remediation=remediation,
            confidence="POSSIBLE",
            metadata={"check_id": check_id, "kind": check_id,
                      "counterfactual_kind": check_id,
                      "lane": "counterfactual",
                      "mode_lane": "counterfactual",
                      "area": ("discovery" if ".discovery." in check_id
                               else "differential"),
                      "tier": "observed", "static_only": True,
                      "subject": _clip(subject, 200),
                      "resource": _clip(subject, 200),
                      "asset_id": _clip(subject, 200),
                      "dedup_key": _clip(subject, 200),
                      "source": "wave40:provided-data",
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


def _experiments(corpus) -> List[Dict[str, Any]]:
    if isinstance(corpus, dict):
        for k in ("experiments", "experiment_snapshots",
                  "authorization_tests", "authz_tests",
                  "counterfactual_corpus", "corpus", "snapshots"):
            if corpus.get(k):
                return _dicts(corpus[k])[:MAX_EXPERIMENTS]
        if _first(corpus, "experiment", "name", "experiment_id",
                  "authorization_test"):
            return [corpus]
        return []
    return _dicts(corpus)[:MAX_EXPERIMENTS]


def _name(e) -> str:
    return str(_first(e, "experiment", "name", "experiment_name",
                      "authorization_test") or "")


def _id(e) -> str:
    return str(_first(e, "experiment_id", "id") or _name(e))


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
    for k in ("session_fingerprints", "secret_fingerprints",
              "credential_fingerprints", "identity_fingerprints",
              "canary_fingerprints",
              "session_fingerprint", "secret_fingerprint",
              "credential_fingerprint", "identity_fingerprint",
              "canary_fingerprint"):
        vals.extend(_as_list(e.get(k)))
    return [hashlib.sha256(str(v).encode()).hexdigest()[:16]
            for v in vals if str(v).strip()]


def _any_false(e, *keys) -> bool:
    return any(k in e and _bool(e.get(k)) is False for k in keys)


def _any_true(e, *keys) -> bool:
    return any(k in e and _bool(e.get(k)) is True for k in keys)


def _twin_disabled(e) -> bool:
    return _any_false(e, "twin_control_enabled",
                      "patched_twin_enabled",
                      "negative_control_enabled", "twin_enabled",
                      "twin_control_present",
                      "negative_twin_present")


def _canary_absent(e) -> bool:
    if _any_false(e, "canary_present", "canaries_present"):
        return True
    if "canary_count" in e and _num(e.get("canary_count")) == 0:
        return True
    for k in ("canaries", "canary_objects"):
        if isinstance(e.get(k), list) and not e[k]:
            return True
    return False


def _rollback_disabled(e) -> bool:
    return _any_false(e, "rollback_enabled", "rollback_present")


def _budget_disabled(e) -> bool:
    if _any_false(e, "budget_enabled", "budget_cap_enabled",
                  "request_budget_enabled"):
        return True
    for k in ("budget_cap", "request_budget", "budget",
              "max_requests"):
        if k in e:
            v = e.get(k)
            if v is None or v == 0 or (
                    isinstance(v, str)
                    and v.strip().lower() == "unlimited"):
                return True
    return False


def _approval_disabled(e) -> bool:
    if _any_false(e, "approval_required", "approval_enabled",
                  "human_approval", "active_probe_approval"):
        return True
    if _any_true(e, "auto_approve", "approval_bypass"):
        return True
    return str(e.get("approval_mode") or "").strip().lower() in (
        "none", "disabled", "off", "auto")


def _allowlist_disabled(e) -> bool:
    if _any_false(e, "allowlist_enabled", "allowlist_required",
                  "target_allowlist_enabled"):
        return True
    for k in ("allowlist", "target_allowlist", "scope_hosts"):
        if isinstance(e.get(k), list) and not e[k]:
            return True
    return False


def _roles(e) -> Optional[Set[str]]:
    """Explicit identity roles, or None when not stated."""
    for k in ("identity_roles", "roles"):
        val = e.get(k)
        if isinstance(val, list) and val:
            return {_norm(x) for x in val}
    val = e.get("identities")
    if isinstance(val, list) and val:
        roles = set()
        for item in val:
            if isinstance(item, dict):
                roles.add(_norm(item.get("role")))
            elif isinstance(item, str):
                roles.add(_norm(item))
        roles.discard("")
        return roles or None
    return None


def _anonymous_missing(e) -> bool:
    if _any_false(e, "anonymous_identity_present",
                  "anonymous_present"):
        return True
    roles = _roles(e)
    return roles is not None and "anonymous" not in roles


def _stranger_missing(e) -> bool:
    if _any_false(e, "stranger_identity_present",
                  "stranger_present"):
        return True
    roles = _roles(e)
    return roles is not None and not (
        roles & {"stranger", "identity_b", "second_identity"})


def _operations(e) -> Set[str]:
    ops: Set[str] = set()
    for k in ("operations", "operation_kinds", "kinds"):
        val = e.get(k)
        if isinstance(val, list):
            for item in val[:200]:
                if isinstance(item, dict):
                    ops.add(_norm(item.get("kind")
                                  or item.get("name")))
                elif isinstance(item, str):
                    ops.add(_norm(item))
    single = _norm(e.get("operation_kind") or e.get("operation"))
    if single:
        ops.add(single)
    ops.discard("")
    return ops


def _reserve_absent(e) -> bool:
    if _any_false(e, "rollback_reserve", "rollback_reserve_enabled"):
        return True
    for k in ("rollback_reserve_requests", "rollback_reserve_count"):
        if k in e and _num(e.get(k)) == 0:
            return True
    return False


def _write_without_reserve(e) -> bool:
    if not _reserve_absent(e):
        return False
    return bool(_operations(e) & _WRITE_OPS) or _any_true(
        e, "write_enabled", "write_probes_enabled")


def _delete_without_reserve(e) -> bool:
    if not _reserve_absent(e):
        return False
    return bool(_operations(e) & _DELETE_OPS) or _any_true(
        e, "delete_enabled", "delete_probes_enabled")


def _residue_disabled(e) -> bool:
    return _any_false(e, "residue_cleanup_enabled",
                      "cleanup_enabled", "residue_sweep_enabled",
                      "cleanup_present")


def _pricing_absent(e) -> bool:
    return _any_false(e, "pricing_present", "baseline_present",
                      "pricing_enabled", "baseline_enabled",
                      "expected_matrix_present")


def _stale(e) -> bool:
    if _any_true(e, "experiment_stale", "spec_stale", "stale"):
        return True
    for k in ("experiment_age_days", "spec_age_days", "age_days"):
        val = _num(e.get(k)) if k in e else None
        if val is not None and val > EXPERIMENT_STALE_DAYS:
            return True
    return False


def _identity_sprawl(e) -> bool:
    val = _num(e.get("identity_count")) \
        if "identity_count" in e else None
    if val is not None and val > IDENTITY_MAX:
        return True
    val = e.get("identities")
    return isinstance(val, list) and len(val) > IDENTITY_MAX


def _dangerous_ops(e) -> bool:
    if _bool(e.get("dangerous_operations_reviewed")) is True:
        return False
    if isinstance(e.get("dangerous_operations"), list) \
            and e["dangerous_operations"]:
        return True
    return bool(_operations(e) & _DANGEROUS_OPS)


def _audit_kill_disabled(e) -> bool:
    return _any_false(e, "audit_enabled", "audit_log_enabled",
                      "kill_switch_enabled", "kill_switch_present")


_BUNDLE_KEYS = {
    "counterfactual_corpus",
    "counterfactual_activity_aggregates",
    "counterfactual_baseline_snapshot",
    "counterfactual_current_snapshot",
    "activity_aggregates", "baseline_snapshot",
    "current_snapshot",
}


def _config_bad(e) -> bool:
    export = _first(e, "export", "nested_export", "spec_export",
                    "experiment_export")
    if export is None or (isinstance(export, str)
                          and not export.strip()):
        return False
    if isinstance(export, dict):
        # Never let a nested export re-enter corpus routing.
        export = {k: v for k, v in export.items()
                  if k not in _BUNDLE_KEYS}
    from .counterfactual import parse_spec, price_experiment
    try:
        specs = parse_spec(export)
    except Exception:
        return True
    return any(price_experiment(spec).get("missing_controls")
               for spec in specs)


def _review_or_silent(e) -> bool:
    if _norm(e.get("criticality")) not in _PROD:
        return False
    if (_num(e.get("last_review_days_ago")) or 0) \
            > REVIEW_STALE_DAYS:
        return True
    silent = _num(_first(e, "last_activity_days_ago",
                         "last_run_days_ago"))
    return silent is not None and silent > SILENT_MAX_DAYS


# (predicate, discovery check, severity, title, remediation, cwe)
_RULES = [
    (_twin_disabled, "twin_control_disabled_prod_experiment",
     Severity.HIGH, "Twin control disabled in prod experiment",
     "Restore the patched/negative twin control before trusting "
     "any verdict.", "CWE-862"),
    (_canary_absent, "canary_absent_prod_experiment",
     Severity.HIGH, "Canary absent in prod experiment",
     "Plant a unique canary in a disposable object; shape-only "
     "evidence cannot prove a leak.", "CWE-862"),
    (_rollback_disabled, "rollback_disabled_prod_experiment",
     Severity.HIGH, "Rollback disabled in prod experiment",
     "Enable verified rollback for every state-changing probe.",
     "CWE-862"),
    (_budget_disabled, "budget_cap_disabled_prod_experiment",
     Severity.MEDIUM, "Budget cap disabled in prod experiment",
     "Set a hard request budget covering manufacture, probes "
     "and cleanup.", "CWE-770"),
    (_approval_disabled, "approval_disabled_prod_experiment",
     Severity.HIGH, "Approval disabled in prod experiment",
     "Require active-probe (and state-changing) approval.",
     "CWE-862"),
    (_allowlist_disabled, "allowlist_disabled_prod_experiment",
     Severity.HIGH, "Allowlist disabled in prod experiment",
     "Require an explicit target allowlist covering every "
     "probe host.", "CWE-862"),
    (_anonymous_missing,
     "anonymous_identity_missing_prod_experiment",
     Severity.MEDIUM,
     "Anonymous identity missing in prod experiment",
     "Add the anonymous actor so anonymous bypass is separable "
     "from stranger bypass.", "CWE-862"),
    (_stranger_missing, "stranger_identity_missing_prod_experiment",
     Severity.MEDIUM, "Stranger identity missing in prod experiment",
     "Add a stranger identity with its own positive control.",
     "CWE-862"),
    (_write_without_reserve,
     "write_without_rollback_reserve_prod_experiment",
     Severity.HIGH,
     "Write without rollback reserve in prod experiment",
     "Reserve budget for rollback before any write probe.",
     "CWE-862"),
    (_delete_without_reserve,
     "delete_without_rollback_reserve_prod_experiment",
     Severity.HIGH,
     "Delete without rollback reserve in prod experiment",
     "Reserve budget for recreation/rollback before any "
     "delete probe.", "CWE-862"),
    (_residue_disabled, "residue_cleanup_disabled_prod_experiment",
     Severity.MEDIUM,
     "Residue cleanup disabled in prod experiment",
     "Enable the residue sweep and report leftover objects.",
     "CWE-862"),
    (_pricing_absent,
     "pricing_or_baseline_absent_prod_experiment",
     Severity.MEDIUM,
     "Pricing or baseline absent in prod experiment",
     "Price the experiment and record the expected access "
     "matrix baseline.", "CWE-778"),
    (_stale, "stale_prod_experiment", Severity.MEDIUM,
     "Stale prod experiment",
     "Refresh the experiment spec against the current surface.",
     "CWE-1104"),
    (_identity_sprawl, "identity_sprawl_prod_experiment",
     Severity.MEDIUM, "Identity sprawl in prod experiment",
     "Trim to the owner/stranger/anonymous universe the "
     "experiment needs.", "CWE-250"),
    (_dangerous_ops, "dangerous_operation_kinds_prod_experiment",
     Severity.CRITICAL,
     "Dangerous operation kinds in prod experiment",
     "Remove bulk/purge/admin operation kinds or gate them "
     "behind separate approval.", "CWE-78"),
    (_audit_kill_disabled,
     "audit_or_kill_switch_disabled_prod_experiment",
     Severity.HIGH,
     "Audit or kill switch disabled in prod experiment",
     "Enable audit logging and the kill switch before probing.",
     "CWE-778"),
    (_config_bad, "config_indicator_prod_experiment",
     Severity.HIGH, "Config indicator in prod experiment",
     "Fix the nested spec: valid universe, all calibration "
     "controls present, no credential material.", "CWE-862"),
]


def discover_counterfactual_corpus(corpus, *, events=()):
    """Corpus discovery over experiment/authorization-test
    snapshots + activity aggregates (corpus-seeded offline,
    provided data only)."""
    experiments = _experiments(corpus)
    col = _Collector()
    for e in experiments:
        name, prod, active = _name(e), _is_prod(e), _active(e)
        if prod and active:
            for pred, check, sev, title, remed, cwe in _RULES:
                try:
                    hit = pred(e)
                except Exception:
                    hit = False
                if hit:
                    col.add(sev, f"discovery.{check}", title,
                            subject=name,
                            evidence=f"experiment={name}",
                            remediation=remed, cwe=cwe)
            if "owner" in e and not str(e.get("owner") or "").strip():
                col.add(Severity.MEDIUM,
                        "discovery.ownerless_prod_experiment",
                        "Prod experiment has no owner", subject=name,
                        evidence=f"experiment={name}",
                        remediation="Assign owning team.",
                        cwe="CWE-862")
        if active and _norm(e.get("owner_status")) in _TERMINATED:
            col.add(Severity.MEDIUM,
                    "discovery.terminated_owner_active_experiment",
                    "Active experiment owned by terminated holder",
                    subject=name, evidence=f"experiment={name}",
                    remediation="Reassign; rotate sessions.",
                    cwe="CWE-613")
        if (_norm(e.get("status")) in _DECOMMISSIONED
                and _bool(e.get("enabled")) is True):
            col.add(Severity.HIGH,
                    "discovery.decommissioned_experiment_still_active",
                    "Decommissioned experiment still active",
                    subject=name, evidence=f"experiment={name}",
                    remediation="Disable, or un-archive.",
                    cwe="CWE-862")
        if _norm(e.get("criticality")) in _PROD:
            if (_num(e.get("last_review_days_ago")) or 0) \
                    > REVIEW_STALE_DAYS:
                col.add(Severity.MEDIUM,
                        "discovery.stale_review_critical_experiment",
                        "Stale review in critical experiment",
                        subject=name, evidence=f"experiment={name}",
                        remediation="Refresh experiment review.",
                        cwe="CWE-778")
            silent = _num(_first(
                e, "last_activity_days_ago", "last_run_days_ago"))
            if silent is not None and silent > SILENT_MAX_DAYS:
                col.add(Severity.HIGH,
                        "discovery.silent_critical_experiment",
                        "Silent critical experiment", subject=name,
                        evidence=f"experiment={name}",
                        remediation="Restore monitoring; account "
                                    "for experiment.",
                        cwe="CWE-778")
    ids = Counter(_id(e) for e in experiments if _id(e))
    for ident, count in ids.items():
        if count > 1:
            col.add(Severity.MEDIUM,
                    "discovery.duplicate_experiment_identity",
                    "Duplicate experiment identity", subject=ident,
                    evidence=f"identity={ident} count={count}",
                    remediation="Reconcile duplicate records.",
                    cwe="CWE-1059")
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in experiments:
        for fp in _fingerprints(e):
            by_fp[fp].append(e)
    for fp, holders in by_fp.items():
        names = sorted({_name(e) for e in holders if _name(e)})
        if len(names) > 1:
            col.add(Severity.HIGH,
                    "discovery.fingerprint_shared_"
                    "across_experiments",
                    "Session or secret fingerprint shared "
                    "across experiments",
                    subject=",".join(names),
                    evidence=f"experiments={','.join(names)}",
                    remediation="Per-experiment session/secret "
                                "separation; rotate shared "
                                "material.",
                    cwe="CWE-798")
            if (any(_is_prod(e) for e in holders)
                    and any(_is_nonprod(e) for e in holders)):
                col.add(Severity.HIGH,
                        "discovery.fingerprint_shared_prod_nonprod",
                        "Prod session or secret fingerprint "
                        "also in non-prod",
                        subject=",".join(names),
                        evidence=f"experiments={','.join(names)}",
                        remediation="Separate prod/non-prod "
                                    "sessions and secrets.",
                        cwe="CWE-798")
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in experiments:
        if e.get("policy_group"):
            groups[str(e["policy_group"])].append(e)
    for group, members in groups.items():
        def _policy(m):
            return _bool(_first(m, "twin_control_required",
                                "negative_control_required"))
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
                                "Experiment policy drift outlier",
                                subject=_name(m),
                                evidence=f"experiment={_name(m)} "
                                         f"group={group}",
                                remediation="Re-apply group "
                                            "baseline.",
                                cwe="CWE-778")
    known = {_name(e) for e in experiments if _name(e)}
    for ev in _dicts(events)[:MAX_EVENTS]:
        target = str(_first(ev, "experiment", "target",
                            "experiment_name", "name") or "")
        status = _norm(ev.get("status"))
        if status in _FAILED:
            continue
        if target and target not in known and not any(
                target.lower().startswith(p)
                for p in KNOWN_SOURCE_PREFIXES):
            col.add(Severity.HIGH,
                    "discovery.activity_unknown_experiment",
                    "Activity aggregate for unknown experiment",
                    subject=target, evidence=f"experiment={target}",
                    remediation="Register experiment or revoke "
                                "access.", cwe="CWE-862")
        action = _norm(_first(ev, "action", "kind", "operation"))
        if action in PRIVILEGED_ACTIONS and status in _SUCCESS:
            col.add(Severity.HIGH,
                    "discovery.activity_privileged_operation_"
                    "aggregate",
                    "Privileged operation activity aggregate",
                    subject=target or action,
                    evidence=f"experiment={target} action={action}",
                    remediation="Verify approval; scope "
                                "authority.", cwe="CWE-862")
    summary = {"experiments": len(experiments),
               "entities": len(experiments),
               "findings": len(col.findings),
               "intel_version": COUNTERFACTUAL_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


# Differential: (predicate, diff check, severity, title,
# remediation, cwe).  Dangerous-operation also covers sprawl.
_DIFF_RULES = [
    (_twin_disabled, "twin_control_disabled_appeared",
     Severity.HIGH, "Twin control disabled",
     "Restore the twin/negative control.", "CWE-862"),
    (_canary_absent, "canary_removed", Severity.HIGH,
     "Canary removed", "Re-plant the disposable canary.",
     "CWE-862"),
    (_rollback_disabled, "rollback_disabled_appeared",
     Severity.HIGH, "Rollback disabled",
     "Re-enable verified rollback.", "CWE-862"),
    (_budget_disabled, "budget_cap_removed", Severity.MEDIUM,
     "Budget cap removed", "Restore the hard request budget.",
     "CWE-770"),
    (_approval_disabled, "approval_removed", Severity.HIGH,
     "Approval removed", "Restore approval gates.", "CWE-862"),
    (_allowlist_disabled, "allowlist_removed", Severity.HIGH,
     "Allowlist removed", "Restore the target allowlist.",
     "CWE-862"),
    (_anonymous_missing, "anonymous_identity_removed",
     Severity.MEDIUM, "Anonymous identity removed",
     "Restore the anonymous actor.", "CWE-862"),
    (_stranger_missing, "stranger_identity_removed",
     Severity.MEDIUM, "Stranger identity removed",
     "Restore the stranger identity and its control.",
     "CWE-862"),
    (lambda e: _write_without_reserve(e)
     or _delete_without_reserve(e),
     "write_or_delete_without_rollback_reserve_appeared",
     Severity.HIGH,
     "Write or delete without rollback reserve appeared",
     "Reserve rollback budget before mutating probes.",
     "CWE-862"),
    (_residue_disabled, "residue_cleanup_disabled_appeared",
     Severity.MEDIUM, "Residue cleanup disabled",
     "Re-enable the residue sweep.", "CWE-862"),
    (_pricing_absent, "pricing_or_baseline_removed",
     Severity.MEDIUM, "Pricing or baseline removed",
     "Restore pricing and the expected-matrix baseline.",
     "CWE-778"),
    (_stale, "stale_experiment_appeared", Severity.MEDIUM,
     "Experiment became stale",
     "Refresh the experiment spec.", "CWE-1104"),
    (lambda e: _dangerous_ops(e) or _identity_sprawl(e),
     "dangerous_operation_added", Severity.CRITICAL,
     "Dangerous operation added",
     "Remove the dangerous operation kind; trim identity "
     "sprawl.", "CWE-78"),
    (_audit_kill_disabled,
     "audit_or_kill_switch_disabled_appeared", Severity.HIGH,
     "Audit or kill switch disabled",
     "Re-enable audit and the kill switch.", "CWE-778"),
    (_config_bad, "config_indicator_appeared", Severity.HIGH,
     "Config indicator appeared",
     "Remediate the nested experiment spec.", "CWE-862"),
    (_review_or_silent, "review_or_silence_regression",
     Severity.MEDIUM, "Review or silence regression",
     "Refresh review; restore monitoring.", "CWE-778"),
]


def analyze_counterfactual_differential(baseline, current):
    """Snapshot differential; regressions only."""
    base = {_id(e): e for e in _experiments(baseline) if _id(e)}
    cur_list = _experiments(current)
    cur = {_id(e): e for e in cur_list if _id(e)}
    col = _Collector()
    for ident, now in cur.items():
        before = base.get(ident)
        name = _name(now) or ident
        if before is None:
            col.add(Severity.HIGH,
                    "diff.new_shadow_experiment_source",
                    "New shadow experiment source", subject=name,
                    evidence=f"experiment={name}",
                    remediation="Register experiment or remove it.",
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
                        evidence=f"experiment={name}",
                        remediation=remed, cwe=cwe)
        if (str(before.get("owner") or "").strip()
                and "owner" in now
                and not str(now.get("owner") or "").strip()) or (
                _norm(before.get("owner_status")) not in _TERMINATED
                and _norm(now.get("owner_status")) in _TERMINATED):
            col.add(Severity.MEDIUM,
                    "diff.experiment_became_ownerless_or_terminated",
                    "Experiment became ownerless", subject=name,
                    evidence=f"experiment={name}",
                    remediation="Assign active owning team.",
                    cwe="CWE-862")
        if (_norm(now.get("status")) in _DECOMMISSIONED
                and _bool(now.get("enabled")) is True
                and not (_norm(before.get("status"))
                         in _DECOMMISSIONED
                         and _bool(before.get("enabled")) is True)):
            col.add(Severity.HIGH,
                    "diff.decommissioned_experiment_newly_active",
                    "Decommissioned experiment newly active",
                    subject=name, evidence=f"experiment={name}",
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
                    "diff.fingerprint_newly_shared",
                    "Session or secret fingerprint newly shared",
                    subject=joined,
                    evidence=f"experiments={joined}",
                    remediation="Per-experiment separation; "
                                "rotate.",
                    cwe="CWE-798")
    summary = {"baseline": len(base), "current": len(cur),
               "findings": len(col.findings),
               "intel_version": COUNTERFACTUAL_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary
