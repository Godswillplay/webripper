"""IaC corpus discovery + snapshot differential (Wave 36 D4).

Offline, provided-data only: infrastructure stack/workspace
snapshots plus apply/activity aggregates.  Discovery correlates
stacks (public/unencrypted/unlocked state, hardcoded secrets,
unpinned modules/providers, approval/plan-review/policy/drift
controls, auto-apply, destroy protection, sensitive outputs,
insecure defaults, long-lived backend credentials and config
indicators in prod, shared secret fingerprints, policy drift,
owner/decommissioned/duplicate/stale/silent stacks, unknown/
privileged activity) and runs each nested export through the
real base analyzer.  Differential proves regressions between
baseline and current snapshots; identical snapshots and
improvements produce no findings.  Nothing is fetched, no
plan/apply/playbook is run and no backend or registry is
contacted; secret material matches only as operator-supplied
fingerprints (hashed, never echoed).  Findings are POSSIBLE /
tier=observed, never VERIFIED.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Finding, Severity

IAC_INTEL_VERSION = "2027-01-01.1"
MAX_STACKS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
STATE_RETENTION_MIN_DAYS = 7
SILENT_MAX_DAYS = 90

CHECK_IDS: Tuple[str, ...] = (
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
            "granted", "executed", "confirmed", "applied"}
_FAILED = {"failed", "failure", "denied", "rejected", "blocked"}
# Branch/floating refs are not pins (unpinned-source intel).
_UNPINNED_REFS = {"main", "master", "develop", "development",
                  "trunk", "head", "default", "latest", "stable",
                  "release"}
PRIVILEGED_ACTIONS = frozenset({
    "apply", "apply_prod", "destroy", "destroy_prod",
    "force_unlock", "state_rm", "state_pull", "state_push",
    "import", "taint", "untaint", "bypass_policy",
    "disable_policy_checks", "skip_plan_review",
    "auto_apply_enable", "backend_migrate", "workspace_delete",
})
KNOWN_SOURCE_PREFIXES = ("system-", "platform-", "automation-",
                         "ci-", "terraform-cloud-", "spacelift-",
                         "atlantis-")


def _redact(text: Any, limit: int = 400) -> str:
    from .iac import redact_text
    return redact_text(str(text or ""), limit)


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev, check, title, subject="", evidence="",
            remediation="", cwe="CWE-862"):
        check_id = f"iac.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            severity=sev, category="iac",
            title=_redact(title, 200),
            description=_redact(
                f"{title}. Provided snapshot/aggregate data only; "
                "no backend, registry or cloud was contacted.", 600),
            evidence=_redact(evidence, 400),
            file_path="iac-corpus", remediation=remediation,
            confidence="POSSIBLE",
            metadata={"check_id": check_id, "kind": check_id,
                      "iac_kind": check_id, "lane": "iac",
                      "mode_lane": "iac",
                      "area": ("discovery" if ".discovery." in check_id
                               else "differential"),
                      "tier": "observed", "static_only": True,
                      "subject": _redact(subject, 200),
                      "resource": _redact(subject, 200),
                      "asset_id": _redact(subject, 200),
                      "dedup_key": _redact(subject, 200),
                      "source": "wave36:provided-data",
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


def _stacks(corpus) -> List[Dict[str, Any]]:
    if isinstance(corpus, dict):
        for k in ("stacks", "workspaces", "iac_corpus", "corpus",
                  "snapshots", "iac_snapshots", "stack_snapshots"):
            if corpus.get(k):
                return _dicts(corpus[k])[:MAX_STACKS]
        if _first(corpus, "stack", "workspace", "name",
                  "stack_id", "workspace_id"):
            return [corpus]
        return []
    return _dicts(corpus)[:MAX_STACKS]


def _name(e) -> str:
    return str(_first(e, "stack", "workspace", "name",
                      "stack_name", "workspace_name") or "")


def _id(e) -> str:
    return str(_first(e, "stack_id", "workspace_id", "id")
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
    vals = _as_list(_first(e, "secret_fingerprints",
                           "credential_fingerprints",
                           "secret_fingerprint"))
    return [hashlib.sha256(str(v).encode()).hexdigest()[:16]
            for v in vals if str(v).strip()]


def _module_unpinned(e) -> bool:
    if _bool(_first(e, "modules_pinned", "module_pinning")) is False:
        return True
    if _as_list(_first(e, "unpinned_modules",
                       "unpinned_module_sources")):
        return True
    refs = {_norm(x) for x in _as_list(
        _first(e, "module_source_refs", "module_refs"))}
    return bool(refs & _UNPINNED_REFS)


def _config_bad(e) -> bool:
    export = _first(e, "export", "config_export", "definition")
    if not isinstance(export, str) or not export.strip():
        return False
    from .iac import analyze_iac
    result = analyze_iac(export)
    return any(f.severity in (Severity.CRITICAL, Severity.HIGH)
               for f in result.findings)


# (field predicate, discovery check, severity, title, remediation, cwe)
_RULES = [
    (lambda e: _bool(_first(e, "state_public",
                            "state_publicly_accessible",
                            "public_state")) is True,
     "state_public_prod_stack", Severity.CRITICAL,
     "Publicly accessible state in prod stack",
     "Move state to a private encrypted backend; rotate secrets "
     "state may hold.", "CWE-200"),
    (lambda e: _bool(_first(e, "state_encrypted",
                            "backend_encryption",
                            "backend_encrypted")) is False,
     "state_unencrypted_prod_stack", Severity.HIGH,
     "State encryption absent in prod stack",
     "Enable backend encryption with managed keys.", "CWE-311"),
    (lambda e: _bool(_first(e, "state_locking", "backend_locking",
                            "locking_enabled")) is False,
     "state_locking_disabled_prod_stack", Severity.HIGH,
     "State locking disabled in prod stack",
     "Enable state locking to prevent concurrent-apply corruption.",
     "CWE-362"),
    (lambda e: _bool(_first(e, "hardcoded_secrets",
                            "plaintext_secrets",
                            "hardcoded_credentials")) is True,
     "hardcoded_secret_prod_stack", Severity.CRITICAL,
     "Hardcoded/plaintext secrets in prod stack",
     "Move secrets to a secret manager; rotate exposed values.",
     "CWE-798"),
    (_module_unpinned,
     "module_unpinned_prod_stack", Severity.HIGH,
     "Unpinned module source in prod stack",
     "Pin modules to an exact version or commit SHA.", "CWE-494"),
    (lambda e: _bool(_first(e, "providers_pinned",
                            "provider_pinning")) is False
     or bool(_as_list(_first(e, "unpinned_providers"))),
     "provider_unpinned_prod_stack", Severity.MEDIUM,
     "Unpinned provider version in prod stack",
     "Pin providers with an exact or upper-bounded constraint "
     "and commit the lock file.", "CWE-494"),
    (lambda e: _bool(_first(e, "apply_approval_required",
                            "approval_required")) is False,
     "apply_without_approval_prod_stack", Severity.HIGH,
     "Apply without approval in prod stack",
     "Require reviewed approval before prod apply.", "CWE-862"),
    (lambda e: _bool(_first(e, "plan_review_required",
                            "plan_review")) is False,
     "plan_review_absent_prod_stack", Severity.HIGH,
     "Plan review absent in prod stack",
     "Require plan review (incl. destructive changes) pre-apply.",
     "CWE-862"),
    (lambda e: _bool(_first(e, "policy_checks_enabled",
                            "policy_as_code_enabled")) is False,
     "policy_checks_disabled_prod_stack", Severity.HIGH,
     "Policy-as-code checks disabled in prod stack",
     "Enable blocking policy checks in the apply path.",
     "CWE-778"),
    (lambda e: _bool(_first(e, "drift_detection_enabled",
                            "drift_detection")) is False,
     "drift_detection_disabled_prod_stack", Severity.MEDIUM,
     "Drift detection disabled in prod stack",
     "Schedule drift detection with alerting.", "CWE-778"),
    (lambda e: _bool(_first(e, "auto_apply",
                            "auto_apply_enabled")) is True,
     "auto_apply_prod_stack", Severity.HIGH,
     "Auto-apply enabled in prod stack",
     "Disable auto-apply for prod; gate on approval.", "CWE-862"),
    (lambda e: _bool(_first(e, "destroy_protection",
                            "prevent_destroy")) is False,
     "destroy_protection_absent_prod_stack", Severity.MEDIUM,
     "Destroy protection absent in prod stack",
     "Add prevent_destroy / deletion protection to data resources.",
     "CWE-754"),
    (lambda e: _bool(_first(e, "sensitive_outputs_marked",
                            "outputs_sensitive_marked")) is False,
     "sensitive_outputs_unmarked_prod_stack", Severity.HIGH,
     "Sensitive outputs unmarked in prod stack",
     "Mark secret-bearing outputs sensitive.", "CWE-200"),
    (lambda e: _bool(_first(e, "insecure_variable_defaults",
                            "secret_variable_defaults")) is True,
     "insecure_variable_defaults_prod_stack", Severity.HIGH,
     "Insecure variable defaults in prod stack",
     "Remove secret/open defaults; require explicit values.",
     "CWE-798"),
    (lambda e: _bool(_first(e, "long_lived_backend_credentials",
                            "static_backend_credentials")) is True,
     "long_lived_backend_credentials_prod_stack", Severity.HIGH,
     "Long-lived backend credentials in prod stack",
     "Use short-lived OIDC/workload-identity backend auth.",
     "CWE-798"),
    (_config_bad, "config_vulnerability_indicator_prod_stack",
     Severity.HIGH, "Config vulnerability indicator in prod stack",
     "Fix flagged definition; re-export and re-check.", "CWE-16"),
    (lambda e: ((_num(_first(e, "state_retention_days",
                             "state_version_retention_days"))
                 is not None)
                and (_num(_first(e, "state_retention_days",
                                 "state_version_retention_days"))
                     < STATE_RETENTION_MIN_DAYS)),
     "state_retention_weak_prod_stack", Severity.MEDIUM,
     "Weak state retention in prod stack",
     "Retain state versions at least 7 days for recovery.",
     "CWE-754"),
]


def discover_iac_corpus(corpus, *, events=()):
    """Corpus discovery over stack snapshots + activity
    aggregates (corpus-seeded offline, provided data only)."""
    stacks = _stacks(corpus)
    col = _Collector()
    for e in stacks:
        name, prod, active = _name(e), _is_prod(e), _active(e)
        if prod and active:
            for pred, check, sev, title, remed, cwe in _RULES:
                try:
                    hit = pred(e)
                except Exception:
                    hit = False
                if hit:
                    col.add(sev, f"discovery.{check}", title,
                            subject=name, evidence=f"stack={name}",
                            remediation=remed, cwe=cwe)
            if "owner" in e and not str(e.get("owner") or "").strip():
                col.add(Severity.MEDIUM,
                        "discovery.ownerless_prod_stack",
                        "Prod stack has no owner", subject=name,
                        evidence=f"stack={name}",
                        remediation="Assign owning team.")
        if active and _norm(e.get("owner_status")) in _TERMINATED:
            col.add(Severity.MEDIUM,
                    "discovery.terminated_owner_active_stack",
                    "Active stack owned by terminated holder",
                    subject=name, evidence=f"stack={name}",
                    remediation="Reassign; rotate backend credentials.",
                    cwe="CWE-613")
        if (_norm(e.get("status")) in _DECOMMISSIONED
                and _bool(e.get("enabled")) is True):
            col.add(Severity.HIGH,
                    "discovery.decommissioned_stack_still_active",
                    "Decommissioned stack still active",
                    subject=name, evidence=f"stack={name}",
                    remediation="Disable apply and revoke, or un-archive.")
        if _norm(e.get("criticality")) in _PROD:
            if (_num(e.get("last_review_days_ago")) or 0) \
                    > REVIEW_STALE_DAYS:
                col.add(Severity.MEDIUM,
                        "discovery.stale_review_critical_stack",
                        "Stale review in critical stack",
                        subject=name, evidence=f"stack={name}",
                        remediation="Refresh stack/access review.",
                        cwe="CWE-778")
            if (_num(e.get("last_activity_days_ago")) or 0) \
                    > SILENT_MAX_DAYS:
                col.add(Severity.HIGH,
                        "discovery.silent_critical_stack",
                        "Silent critical stack", subject=name,
                        evidence=f"stack={name}",
                        remediation="Restore run monitoring; account "
                                    "for state.",
                        cwe="CWE-778")
    # Duplicate identities
    ids = Counter(_id(e) for e in stacks if _id(e))
    for ident, count in ids.items():
        if count > 1:
            col.add(Severity.MEDIUM,
                    "discovery.duplicate_stack_identity",
                    "Duplicate stack identity", subject=ident,
                    evidence=f"identity={ident} count={count}",
                    remediation="Reconcile duplicate records.",
                    cwe="CWE-1059")
    # Shared secret fingerprints (hashed only, never echoed)
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in stacks:
        for fp in _fingerprints(e):
            by_fp[fp].append(e)
    for fp, holders in by_fp.items():
        names = sorted({_name(e) for e in holders if _name(e)})
        if len(names) > 1:
            col.add(Severity.HIGH,
                    "discovery.secret_fingerprint_shared_"
                    "across_stacks",
                    "Secret fingerprint shared across stacks",
                    subject=",".join(names),
                    evidence=f"stacks={','.join(names)}",
                    remediation="Per-stack secrets; rotate shared.",
                    cwe="CWE-798")
            if (any(_is_prod(e) for e in holders)
                    and any(_is_nonprod(e) for e in holders)):
                col.add(Severity.HIGH,
                        "discovery.secret_fingerprint_shared_"
                        "prod_nonprod",
                        "Prod secret fingerprint also in non-prod",
                        subject=",".join(names),
                        evidence=f"stacks={','.join(names)}",
                        remediation="Separate prod/non-prod secrets.",
                        cwe="CWE-798")
    # Policy drift: minority policy_checks_enabled in a group
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in stacks:
        if e.get("policy_group"):
            groups[str(e["policy_group"])].append(e)
    for group, members in groups.items():
        vals = [_bool(_first(m, "policy_checks_enabled",
                             "policy_as_code_enabled"))
                for m in members]
        vals = [v for v in vals if v is not None]
        if len(members) >= 3 and vals:
            majority, count = Counter(vals).most_common(1)[0]
            if count > len(vals) / 2:
                for m in members:
                    v = _bool(_first(m, "policy_checks_enabled",
                                     "policy_as_code_enabled"))
                    if v is not None and v != majority:
                        col.add(Severity.MEDIUM,
                                "discovery.policy_drift_outlier",
                                "Posture policy drift outlier stack",
                                subject=_name(m),
                                evidence=f"stack={_name(m)} "
                                         f"group={group}",
                                remediation="Re-apply group baseline.",
                                cwe="CWE-778")
    # Activity aggregates
    known = {_name(e) for e in stacks if _name(e)}
    for ev in _dicts(events)[:MAX_EVENTS]:
        target = str(_first(ev, "stack", "workspace", "target")
                     or "")
        status = _norm(ev.get("status"))
        if status in _FAILED:
            continue
        if target and target not in known and not any(
                target.lower().startswith(p)
                for p in KNOWN_SOURCE_PREFIXES):
            col.add(Severity.HIGH,
                    "discovery.activity_unknown_stack",
                    "Activity aggregate for unknown stack",
                    subject=target, evidence=f"stack={target}",
                    remediation="Register stack or revoke access.")
        action = _norm(_first(ev, "action", "kind"))
        if action in PRIVILEGED_ACTIONS and status in _SUCCESS:
            col.add(Severity.HIGH,
                    "discovery.activity_privileged_aggregate",
                    "Privileged IaC activity aggregate",
                    subject=target or action,
                    evidence=f"stack={target} action={action}",
                    remediation="Verify approval; scope authority.")
    summary = {"stacks": len(stacks),
               "findings": len(col.findings),
               "intel_version": IAC_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


# Differential: (rule index into _RULES, diff check, title)
_DIFF_MAP = [
    (0, "state_became_public", "State became public"),
    (1, "state_encryption_lost", "State encryption lost"),
    (2, "state_locking_lost", "State locking lost"),
    (3, "hardcoded_secret_appeared", "Hardcoded secret appeared"),
    (4, "module_pinning_lost", "Module pinning lost"),
    (5, "provider_pinning_lost", "Provider pinning lost"),
    (6, "apply_approval_lost", "Apply approval lost"),
    (7, "plan_review_lost", "Plan review lost"),
    (8, "policy_checks_disabled_appeared",
     "Policy checks disabled appeared"),
    (9, "drift_detection_lost", "Drift detection lost"),
    (10, "auto_apply_appeared", "Auto-apply appeared"),
    (11, "destroy_protection_lost", "Destroy protection lost"),
    (12, "sensitive_outputs_unmarked_appeared",
     "Sensitive outputs unmarked appeared"),
    (13, "insecure_variable_defaults_appeared",
     "Insecure variable defaults appeared"),
    (14, "long_lived_backend_credentials_appeared",
     "Long-lived backend credentials appeared"),
    (15, "config_vulnerability_appeared",
     "Config vulnerability appeared"),
]


def analyze_iac_differential(baseline, current):
    """Snapshot differential; regressions only."""
    base = {_id(e): e for e in _stacks(baseline) if _id(e)}
    cur_list = _stacks(current)
    cur = {_id(e): e for e in cur_list if _id(e)}
    col = _Collector()
    for ident, now in cur.items():
        before = base.get(ident)
        name = _name(now) or ident
        if before is None:
            col.add(Severity.HIGH,
                    "diff.new_shadow_activity_source",
                    "New shadow stack source", subject=name,
                    evidence=f"stack={name}",
                    remediation="Register stack or remove it.")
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
                        evidence=f"stack={name}",
                        remediation=remed, cwe=cwe)
        if (str(before.get("owner") or "").strip()
                and not str(now.get("owner") or "").strip()) or (
                _norm(before.get("owner_status")) not in _TERMINATED
                and _norm(now.get("owner_status")) in _TERMINATED):
            col.add(Severity.MEDIUM,
                    "diff.stack_became_ownerless_or_terminated",
                    "Stack became ownerless", subject=name,
                    evidence=f"stack={name}",
                    remediation="Assign active owning team.")
        if (_norm(now.get("status")) in _DECOMMISSIONED
                and _bool(now.get("enabled")) is True
                and not (_norm(before.get("status"))
                         in _DECOMMISSIONED
                         and _bool(before.get("enabled")) is True)):
            col.add(Severity.HIGH,
                    "diff.decommissioned_stack_newly_active",
                    "Decommissioned stack newly active",
                    subject=name, evidence=f"stack={name}",
                    remediation="Disable apply and revoke, or "
                                "un-archive.")
    # Newly shared fingerprints
    def shared(stacks):
        by_fp: Dict[str, Set[str]] = defaultdict(set)
        for e in stacks:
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
                    "diff.secret_fingerprint_newly_shared",
                    "Secret fingerprint newly shared",
                    subject=joined, evidence=f"stacks={joined}",
                    remediation="Per-stack secrets; rotate.",
                    cwe="CWE-798")
    summary = {"baseline": len(base), "current": len(cur),
               "findings": len(col.findings),
               "intel_version": IAC_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


discover_stack_corpus = discover_iac_corpus
analyze_stack_differential = analyze_iac_differential
