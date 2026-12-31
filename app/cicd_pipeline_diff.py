"""CI/CD corpus discovery + snapshot differential (Wave 20 D4).

Single-definition analysis (``app.cicd_pipeline``) scores one
workflow/pipeline export in isolation.  Dedicated CI/CD posture
platforms also answer two cross-pipeline questions, offline, from
data the operator already holds (pipeline/repository snapshot
exports -- environment, visibility, owner, protection/gate/signing
settings, runner pools, OIDC trust subjects, secret fingerprints
and the pipeline definitions themselves -- plus run-event
aggregates):

* **Discovery** -- given a corpus of pipeline snapshots plus
  run-event aggregates, discover the pipeline/runner/secret graph
  inside it.  Each definition is run through the real base
  analyzer, then correlated across the corpus: dangerous triggers
  and script injection in prod/release pipelines, unpinned actions
  shared across pipelines, untrusted actions handed secrets in
  prod, secret fingerprints shared across pipelines (and between
  prod and non-prod), self-hosted runner pools shared prod/non-
  prod, wildcard/shared OIDC trust subjects, branch-protection /
  review / security-gate / signing gaps on prod/critical/release
  pipelines, token-permission drift outliers, ownerless public and
  terminated-owner pipelines, archived-but-enabled pipelines,
  duplicate identities, stale successful runs, PR-controlled cache
  keys and untrusted installs in prod/release pipelines, and run
  events for unknown pipelines or fork PRs succeeding with secrets.
* **Differential** -- given baseline and current snapshots, prove
  what regressed: dangerous triggers / script injection / cache
  poisoning / untrusted installs introduced, action pins weakened
  (SHA -> tag/branch), untrusted actions newly handed secrets,
  secrets or runner pools newly shared, OIDC subjects broadened,
  branch protection / reviews / security gate / signing removed or
  weakened, token permissions broadened, owners lost, archived
  pipelines newly enabled, run staleness crossing threshold, and
  new shadow run events.  Identical snapshots and improvements
  produce no findings (twin controls).

Nothing is executed, fetched or contacted; secret values are never
read (only operator-supplied fingerprints match).  Findings are
static observations at the lane's POSSIBLE ceiling
(``tier="observed"``), never VERIFIED -- run-event aggregates are
provided data, not a live probe by this lane.  Absence findings
require explicit fields: a partial export that omits owner,
protection, gate or signing settings invents nothing.  Discovery
is corpus-seeded offline by design: it finds relationships inside
supplied snapshots/events, it does not crawl a forge or a network,
and a pipeline absent from the supplied corpus is invisible to it.
That limit is published in ``app/lane_depth.py`` alongside the D4
rating.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .forensics import redact_text as _redact
from .models import Finding, Severity

CICD_INTEL_VERSION = "2027-01-01.1"
MAX_PIPELINES = 200
MAX_DEFINITIONS_PER_PIPELINE = 20
MAX_EVENTS = 20000
STALE_RUN_DAYS = 90

CHECK_IDS: Tuple[str, ...] = (
    "cicd.discovery.dangerous_trigger_untrusted_code_prod",
    "cicd.discovery.script_injection_release_pipeline",
    "cicd.discovery.unpinned_action_shared_across_pipelines",
    "cicd.discovery.untrusted_action_with_secrets_prod",
    "cicd.discovery.secret_fingerprint_shared_across_pipelines",
    "cicd.discovery.secret_fingerprint_shared_prod_nonprod",
    "cicd.discovery.self_hosted_runner_pool_shared_prod_nonprod",
    "cicd.discovery.oidc_wildcard_subject_prod_pipeline",
    "cicd.discovery.oidc_subject_shared_across_pipelines",
    "cicd.discovery.branch_protection_absent_prod_pipeline",
    "cicd.discovery.required_reviews_absent_critical_pipeline",
    "cicd.discovery.security_gate_not_blocking_critical_pipeline",
    "cicd.discovery.artifact_signing_absent_release_pipeline",
    "cicd.discovery.token_permissions_drift_outlier",
    "cicd.discovery.ownerless_public_pipeline",
    "cicd.discovery.terminated_owner_active_pipeline",
    "cicd.discovery.archived_pipeline_still_enabled",
    "cicd.discovery.duplicate_pipeline_identity",
    "cicd.discovery.stale_successful_run_critical_pipeline",
    "cicd.discovery.cache_poisoning_key_prod_pipeline",
    "cicd.discovery.curl_pipe_shell_release_pipeline",
    "cicd.discovery.untrusted_package_index_prod_pipeline",
    "cicd.discovery.run_event_unknown_pipeline_success",
    "cicd.discovery.run_event_fork_pr_privileged_success",
    "cicd.diff.dangerous_trigger_introduced_prod",
    "cicd.diff.script_injection_introduced_release",
    "cicd.diff.action_pin_weakened",
    "cicd.diff.untrusted_action_with_secrets_introduced",
    "cicd.diff.secret_fingerprint_newly_shared",
    "cicd.diff.runner_pool_newly_shared_prod_nonprod",
    "cicd.diff.oidc_subject_broadened",
    "cicd.diff.branch_protection_removed",
    "cicd.diff.required_reviews_weakened",
    "cicd.diff.security_gate_weakened",
    "cicd.diff.artifact_signing_removed",
    "cicd.diff.token_permissions_broadened",
    "cicd.diff.pipeline_became_ownerless_or_terminated",
    "cicd.diff.archived_pipeline_newly_enabled",
    "cicd.diff.run_staleness_crossed_threshold",
    "cicd.diff.new_shadow_run_event",
    "cicd.diff.cache_poisoning_introduced_prod",
    "cicd.diff.untrusted_install_introduced_release",
)

# Own intel: exposure/environment/criticality tokens, archived and
# terminated-owner states, release-pipeline markers, hosted-runner
# labels (shared hosted labels are not a shared self-hosted pool),
# successful run statuses, and first-party system pipeline prefixes
# whose run events are expected even when a pipeline registry export
# omits them.  Trusted action owners come from the base lane.
_PUBLIC = {"public", "internet", "external", "world", "anywhere",
           "internetfacing", "publicfacing", "opensource"}
_PROD = {"prod", "production", "critical", "tier0"}
_NONPROD = {"lab", "test", "testing", "dev", "development",
            "nonprod", "nonproduction", "staging", "qa", "sandbox"}
_CRITICALITY = {"critical", "high", "tier0", "production", "prod"}
_ARCHIVED = {"archived", "deprecated", "retired", "decommissioned",
             "sunset", "eol", "disabledrepo"}
_TERMINATED = {"terminated", "leaver", "formeremployee", "departed",
               "dismissed", "resigned"}
_RELEASE_TOKENS = {"release", "deploy", "deployment", "publish",
                   "publishing", "proddeploy", "productiondeploy"}
_HOSTED_LABEL = re.compile(
    r"^(?:ubuntu|windows|macos|linux|win|osx)(?:[-_].*)?$", re.I)
_SUCCESS = {"success", "succeeded", "successful", "passed", "pass",
            "green", "completedsuccess", "successcompleted"}
KNOWN_SYSTEM_PIPELINE_PREFIXES = (
    "system-", "system_", "platform-", "infra-", "scanner-",
    "monitoring-", "dependabot", "codeql",
)
_USES_RE = re.compile(r"uses\s*:\s*['\"]?([^\s'\"#]+)")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _known_system_pipeline(name: str) -> bool:
    low = name.strip().lower()
    return any(low.startswith(p)
               for p in KNOWN_SYSTEM_PIPELINE_PREFIXES)


def _finding(sev: Severity, check_id: str, title: str, desc: str,
             evidence: str = "", remediation: str = "",
             cwe: str = "", subject: str = "") -> Finding:
    return Finding(
        severity=sev, category="cicd_pipeline", title=title[:200],
        description=desc[:600],
        evidence=_redact(evidence, 400),
        remediation=remediation,
        confidence="POSSIBLE",
        tier="observed",
        metadata={"check_id": check_id,
                  "kind": check_id.split(".", 2)[-1],
                  "lane": "cicd_pipeline",
                  "mode_lane": "cicd_pipeline",
                  "area": ("discovery" if ".discovery." in check_id
                           else "differential"),
                  "tier": "observed", "static_only": True,
                  "subject": subject,
                  **({"cwe": cwe} if cwe else {})})


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev: Severity, check: str, title: str, desc: str,
            subject: str = "", evidence: str = "",
            remediation: str = "", cwe: str = "") -> None:
        check_id = f"cicd.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(_finding(
            sev, check_id, title, desc, evidence=evidence,
            remediation=remediation, cwe=cwe, subject=subject))


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in _as_list(value) if isinstance(v, dict)]


def _first(entry: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _present(entry: Dict[str, Any], *keys: str) -> bool:
    return any(k in entry and entry[k] is not None for k in keys)


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "on", "enabled", "1", "present",
                   "active", "blocking", "protected", "required"):
            return True
        if low in ("false", "no", "off", "disabled", "0", "absent",
                   "none", "never", "inactive", "unprotected"):
            return False
    return None


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+(?:\.\d+)?", value)
        if match:
            return float(match.group(0))
    return None


def _norm_token(value: Any) -> str:
    return re.sub(r"[^a-z0-9#+]", "", str(value or "").lower())


def _str_set(value: Any) -> Set[str]:
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value.strip())
    return {str(v).strip()[:200] for v in _as_list(value)
            if str(v).strip()}


def _merged(raw: Dict[str, Any], *sections: str) -> Dict[str, Any]:
    """Flat view: section dicts under flat keys (flat wins)."""
    out: Dict[str, Any] = {}
    for section in sections:
        if isinstance(raw.get(section), dict):
            out.update(raw[section])
    for key, value in raw.items():
        if not isinstance(value, (dict, list)):
            out[key] = value
    return out


def _flag(src: Dict[str, Any], *keys: str) -> Optional[bool]:
    return _bool(_first(src, *keys))


def _definitions(raw: Dict[str, Any]) -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    for key in ("definition", "pipeline_definition", "workflow",
                "workflow_yaml", "yaml", "content"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            out.append((key, value))
        elif isinstance(value, dict) and value:
            out.append((key, value))
    for key in ("definitions", "workflows", "files",
                "pipeline_files", "workflow_files"):
        value = raw.get(key)
        if isinstance(value, dict):
            for path, content in list(value.items())[
                    :MAX_DEFINITIONS_PER_PIPELINE]:
                if isinstance(content, (str, dict)):
                    out.append((str(path)[:200], content))
        elif isinstance(value, list):
            for entry in value[:MAX_DEFINITIONS_PER_PIPELINE]:
                if isinstance(entry, dict):
                    path = _first(entry, "path", "name", "file")
                    content = _first(entry, "content", "text",
                                     "definition", "yaml")
                    if content is None and isinstance(
                            entry.get("definition"), dict):
                        content = entry["definition"]
                    if isinstance(content, (str, dict)):
                        out.append((str(path or key)[:200], content))
                elif isinstance(entry, str) and entry.strip():
                    out.append((key, entry))
    return out[:MAX_DEFINITIONS_PER_PIPELINE]


def _actions(raw: Dict[str, Any],
             definitions: List[Tuple[str, Any]]
             ) -> List[Dict[str, Any]]:
    """Action specs from definitions (uses:) + explicit action lists."""
    specs: List[str] = []
    for _path, content in definitions:
        if isinstance(content, str):
            specs.extend(m.group(1).strip("'\"")
                         for m in _USES_RE.finditer(content[:200_000]))
    for entry in _as_list(_first(raw, "actions", "action_refs",
                                 "uses")):
        if isinstance(entry, str):
            specs.append(entry.strip())
        elif isinstance(entry, dict):
            spec = _first(entry, "uses", "spec", "name", "action")
            ref = _first(entry, "ref", "version", "sha", "pin")
            if spec:
                text = str(spec)
                if ref and "@" not in text:
                    text = f"{text}@{ref}"
                specs.append(text)
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for spec in specs[:500]:
        if not spec or spec.startswith(("./", "../", "docker://")):
            continue
        if spec in seen:
            continue
        seen.add(spec)
        if "@" in spec:
            path, ref = spec.rsplit("@", 1)
        else:
            path, ref = spec, ""
        out.append({
            "spec": spec, "path": path.lower(), "ref": ref,
            "owner": path.split("/")[0].lower()
            if "/" in path else "",
            "pinned_sha": bool(_SHA_RE.match(ref)),
        })
    return out


def _base_checks(definitions: List[Tuple[str, Any]]) -> Set[str]:
    """Run the real base analyzer over each definition."""
    if not definitions:
        return set()
    from .cicd_pipeline import analyze_cicd_pipeline
    checks: Set[str] = set()
    for path, content in definitions:
        if isinstance(content, dict) and any(
                k in content for k in _CORPUS_KEYS + _EVENT_KEYS
                + _BASELINE_KEYS):
            continue  # a bundle, not a definition; never recurse
        try:
            result = analyze_cicd_pipeline(content, source=path)
        except Exception:  # base lane is bounded; never crash here
            continue
        for finding in result.findings:
            check_id = str(finding.metadata.get("check_id") or "")
            if check_id.startswith("cicd_pipeline."):
                checks.add(check_id)
    return checks


def _permissions(src: Dict[str, Any]) -> Tuple[bool, Optional[int]]:
    """(present, rank): none 0 < read 1 < scoped write 2 < write-all 3."""
    for key in ("token_permissions", "permissions",
                "default_permissions", "workflow_permissions",
                "permission_level"):
        if key not in src or src[key] is None:
            continue
        value = src[key]
        if isinstance(value, dict):
            vals = [str(v).strip().lower()
                    for v in value.values()
                    if isinstance(v, (str, int, bool))]
            if any(v in ("write-all", "write_all") for v in vals):
                return True, 3
            if any(v == "write" for v in vals):
                return True, 2
            if vals:
                return True, 1
            return True, 0
        text = str(value).strip().lower()
        if text in ("write-all", "write_all", "all-write"):
            return True, 3
        if text in ("read-all", "read_all", "read", "readonly",
                    "read-only", "contents-read"):
            return True, 1
        if text in ("none", "no-access", "disabled"):
            return True, 0
        if "write" in text:
            return True, 2
        if text:
            return True, 1
    return False, None


def _secret_fingerprints(raw: Dict[str, Any],
                         src: Dict[str, Any]) -> Set[str]:
    """Operator-supplied fingerprints only; values are never read."""
    out: Set[str] = set()
    for entry in _as_list(_first(raw, "secrets", "secret_refs",
                                 "credentials")):
        if isinstance(entry, dict):
            fp = _first(entry, "fingerprint", "hash", "sha256",
                        "digest", "value_fingerprint")
            if fp:
                out.add(str(fp).strip().lower()[:128])
    for key in ("secret_fingerprints", "credential_fingerprints"):
        for fp in _str_set(_first(raw, key) or _first(src, key)):
            out.add(fp.lower()[:128])
    out.discard("")
    return out


def _oidc_subjects(src: Dict[str, Any]) -> Tuple[bool, Set[str]]:
    present = _present(src, "oidc_subjects", "oidc_subject",
                       "trust_subjects", "trust_subject", "subjects",
                       "oidc_trust")
    subjects: Set[str] = set()
    for key in ("oidc_subjects", "trust_subjects", "subjects"):
        subjects |= {s.lower() for s in _str_set(src.get(key))}
    for key in ("oidc_subject", "trust_subject"):
        if src.get(key):
            subjects.add(str(src[key]).strip().lower()[:300])
    trust = src.get("oidc_trust")
    if isinstance(trust, dict):
        subjects |= {s.lower() for s in _str_set(
            _first(trust, "subjects", "subject", "sub"))}
    elif isinstance(trust, str) and trust.strip():
        subjects.add(trust.strip().lower()[:300])
    subjects.discard("")
    return present, subjects


def _runner_pool(raw: Dict[str, Any],
                 src: Dict[str, Any]) -> Tuple[Optional[str], bool]:
    """(pool identity, self-hosted).  Hosted labels are not a pool."""
    pool = _first(src, "runner_pool", "runner_group", "pool",
                  "runner_name")
    labels = {label.lower() for label in _str_set(
        _first(src, "runner_labels", "runs_on", "runner_label"))}
    self_hosted = _flag(src, "self_hosted", "self_hosted_runner",
                        "is_self_hosted")
    if "self-hosted" in labels or "self_hosted" in labels:
        self_hosted = True
    if pool:
        return str(pool).strip().lower()[:200], True
    if labels and self_hosted:
        return "labels:" + ",".join(sorted(labels)), True
    if labels and not all(_HOSTED_LABEL.match(label)
                          for label in labels):
        # Custom labels with no hosted match imply a self-hosted pool.
        return "labels:" + ",".join(sorted(labels)), True
    return None, bool(self_hosted)


def _normalise_pipeline(raw: Dict[str, Any]) -> Dict[str, Any]:
    src = _merged(raw, "settings", "ci", "pipeline_settings",
                  "security", "gates", "runner", "oidc", "posture",
                  "protection_settings")
    if isinstance(raw.get("policy"), dict):
        for key, value in raw["policy"].items():
            src.setdefault(key, value)
    # _merged drops list/dict flat values; restore the structured
    # fields the normalisers below read from the flat view.
    for key in ("oidc_subjects", "trust_subjects", "subjects",
                "oidc_trust", "runner_labels", "runs_on",
                "permissions", "token_permissions",
                "default_permissions", "branch_protection"):
        if key in raw and key not in src:
            src[key] = raw[key]
    name = str(_first(raw, "pipeline", "name", "repo", "repository",
                      "project", "service", "workflow", "id")
               or "pipeline").strip()[:200]
    pipeline_id = str(_first(raw, "pipeline_id", "repo_id",
                             "project_id", "repository_id", "url",
                             "repo_url") or "").strip()[:300]
    env = _norm_token(_first(raw, "environment", "env"))
    criticality = _norm_token(_first(raw, "criticality", "tier"))
    exposure = _norm_token(_first(raw, "exposure", "visibility",
                                  "access", "reachability"))
    status = _norm_token(_first(raw, "status", "lifecycle", "state")
                         or "active")
    archived = status in _ARCHIVED
    enabled = _flag(src, "pipeline_enabled", "enabled", "active",
                    "ci_enabled", "workflows_enabled")
    triggered = _flag(src, "triggered", "runs_enabled",
                      "schedule_enabled", "deployed", "is_deployed")
    owner_present = any(k in raw for k in
                        ("owner", "owners", "team", "owning_team"))
    owners = {o.lower() for o in _str_set(
        _first(raw, "owners", "owner", "team", "owning_team"))}
    definitions = _definitions(raw)
    base = _base_checks(definitions)
    actions = _actions(raw, definitions)
    # Branch protection: bool, dict, or flat fields; explicit only.
    bp_raw = None
    for key in ("branch_protection", "protection_enabled",
                "branch_protected", "protected_branch"):
        if key in src and src[key] is not None:
            bp_raw = src[key]
            break
        if key in raw and raw[key] is not None:
            bp_raw = raw[key]
            break
    bp_dict = bp_raw if isinstance(bp_raw, dict) else {}
    if isinstance(bp_raw, dict):
        branch_protection = _bool(_first(
            bp_dict, "enabled", "protected", "active"))
        if branch_protection is None and bp_dict:
            branch_protection = True
    else:
        branch_protection = _bool(bp_raw)
    reviews_raw = _first(bp_dict, "required_reviews",
                         "required_approving_review_count",
                         "approvals_required")
    if reviews_raw is None:
        reviews_raw = _first(src, "required_reviews",
                             "required_approving_review_count",
                             "approvals_required",
                             "required_review_count")
    if isinstance(reviews_raw, bool):
        required_reviews = 1.0 if reviews_raw else 0.0
    else:
        required_reviews = _num(reviews_raw)
    gate_blocking = _flag(src, "security_gate_blocking",
                          "gate_blocking", "blocking",
                          "security_blocking", "fail_on_security")
    allow_failure = _flag(src, "allow_failure_security",
                          "security_job_allow_failure",
                          "allow_failure")
    if gate_blocking is None and allow_failure is not None:
        gate_blocking = not allow_failure
    signing_present = _present(
        src, "artifact_signing", "signing_enabled", "signing",
        "provenance", "attestations", "artifact_attestation")
    signing_raw = _first(src, "artifact_signing", "signing_enabled",
                         "signing", "provenance", "attestations",
                         "artifact_attestation")
    if isinstance(signing_raw, (list, tuple, set)):
        signing = bool(signing_raw)
    else:
        signing = _bool(signing_raw)
    perm_present, perm_rank = _permissions(src)
    if "cicd_pipeline.permissions_write_all" in base:
        perm_present, perm_rank = True, 3
    oidc_present, oidc_subjects = _oidc_subjects(src)
    pool, self_hosted = _runner_pool(raw, src)
    if "cicd_pipeline.self_hosted_runner_public" in base:
        self_hosted = True
    purpose = _norm_token(_first(raw, "purpose", "kind", "type",
                                 "pipeline_type"))
    release_flag = _flag(src, "release_pipeline", "is_release",
                         "deploys_to_production",
                         "publishes_artifacts", "release")
    name_tokens = {_norm_token(t) for t in
                   re.split(r"[^A-Za-z0-9]+", name)}
    release = bool(release_flag) or purpose in _RELEASE_TOKENS \
        or bool(name_tokens & _RELEASE_TOKENS)
    prod = env in _PROD or criticality in _PROD
    return {
        "name": name, "key": name.lower(),
        "pipeline_id": pipeline_id,
        "env": env, "criticality": criticality,
        "exposure": exposure, "public": exposure in _PUBLIC,
        "status": status, "archived": archived,
        "enabled": enabled, "triggered": triggered,
        "active": not archived and enabled is not False,
        "prod": prod and env not in _NONPROD,
        "nonprod": env in _NONPROD,
        "critical": criticality in _CRITICALITY or prod,
        "release": release,
        "owner_present": owner_present, "owners": owners,
        "owner_status": _norm_token(_first(
            raw, "owner_status", "team_status")),
        "policy_group": str(_first(
            raw, "policy_group", "pipeline_policy", "group")
            or (raw.get("policy") if isinstance(
                raw.get("policy"), str) else "")).strip()[:200],
        "definitions": definitions, "base_checks": base,
        "actions": actions,
        "secret_fingerprints": _secret_fingerprints(raw, src),
        "branch_protection": branch_protection,
        "required_reviews": required_reviews,
        "gate_blocking": gate_blocking,
        "allow_failure_security": allow_failure,
        "signing_present": signing_present, "signing": signing,
        "perm_present": perm_present, "perm_rank": perm_rank,
        "oidc_present": oidc_present,
        "oidc_subjects": oidc_subjects,
        "runner_pool": pool, "self_hosted": self_hosted,
        "last_success_days": _num(_first(
            src, "last_successful_run_days_ago",
            "days_since_successful_run", "last_run_days_ago",
            "days_since_last_run", "run_age_days",
            "last_success_days_ago")),
    }


def _normalise_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    status = _norm_token(_first(entry, "status", "conclusion",
                                "result", "state") or "")
    conclusion = _norm_token(_first(entry, "conclusion") or "")
    success = status in _SUCCESS or conclusion in _SUCCESS
    trigger = _norm_token(_first(entry, "trigger", "event",
                                 "event_name", "source"))
    fork = _flag(entry, "fork", "from_fork", "is_fork",
                 "fork_pr", "untrusted", "pr_head")
    if fork is None:
        fork = trigger in ("pullrequesttarget", "forkpr",
                           "forkpullrequest")
    privileged = _flag(entry, "secrets_accessed", "secrets",
                       "privileged", "write_token",
                       "secrets_available", "used_secrets")
    return {
        "pipeline": str(_first(entry, "pipeline", "repo",
                               "repository", "project", "name",
                               "service") or "").strip()[:200],
        "workflow": str(_first(entry, "workflow", "job",
                               "workflow_name") or "").strip()[:200],
        "actor": str(_first(entry, "actor", "user", "triggered_by")
                     or "").strip()[:200],
        "trigger": trigger, "status": status, "success": success,
        "fork": bool(fork), "privileged": bool(privileged),
        "age_days": _num(_first(entry, "age_days", "days_ago",
                                "first_seen_days_ago")),
        "count": _num(entry.get("count")) or 1,
    }


_EVENT_KEYS = ("run_events", "pipeline_run_events", "run_aggregates",
               "events", "workflow_runs", "run_event_aggregates")
_CORPUS_KEYS = ("pipeline_corpus", "pipelines", "pipeline_snapshots",
                "repos", "repositories", "projects", "corpus",
                "repo_corpus")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")


def _normalise_snapshot(data: Any) -> Dict[str, Any]:
    pipelines_raw: List[Dict[str, Any]] = []
    events_raw: List[Any] = []
    events_present = False
    if isinstance(data, (list, tuple)):
        items = _dicts(list(data))
        if items and all(any(k in i for k in _CORPUS_KEYS)
                         for i in items):
            for item in items:
                pipelines_raw.extend(_dicts(_first(item,
                                                   *_CORPUS_KEYS)))
                for key in _EVENT_KEYS:
                    if key in item:
                        events_present = True
                        events_raw.extend(_as_list(item.get(key)))
        else:
            pipelines_raw = items
    elif isinstance(data, dict):
        corpus = _first(data, *_CORPUS_KEYS)
        if isinstance(corpus, list):
            pipelines_raw = _dicts(corpus)
        elif any(k in data for k in ("pipeline", "name", "repo",
                                     "repository", "project",
                                     "definition", "definitions")):
            pipelines_raw = [data]
        for key in _EVENT_KEYS:
            if key in data:
                events_present = True
                events_raw = _as_list(data.get(key))
                break
    return {
        "pipelines": [_normalise_pipeline(p)
                      for p in pipelines_raw[:MAX_PIPELINES]],
        "events": [_normalise_event(e)
                   for e in events_raw[:MAX_EVENTS]
                   if isinstance(e, dict)],
        "events_present": events_present,
    }


def _inventory(snap: Dict[str, Any]) -> Dict[str, Any]:
    pipelines = snap["pipelines"]
    return {
        "pipelines": len(pipelines),
        "active_pipelines": sum(1 for p in pipelines if p["active"]),
        "public_pipelines": sum(
            1 for p in pipelines if p["public"] and p["active"]),
        "prod_pipelines": sum(
            1 for p in pipelines if p["prod"] and p["active"]),
        "release_pipelines": sum(
            1 for p in pipelines if p["release"] and p["active"]),
        "definitions": sum(len(p["definitions"]) for p in pipelines),
        "actions": sum(len(p["actions"]) for p in pipelines),
        "secret_fingerprints": len({
            fp for p in pipelines
            for fp in p["secret_fingerprints"]}),
        "runner_pools": len({
            p["runner_pool"] for p in pipelines if p["runner_pool"]}),
        "run_events": len(snap["events"]),
        "intel_version": CICD_INTEL_VERSION,
        "corpus_seeded_offline": True,
    }


def _kind(pipeline: Dict[str, Any]) -> str:
    if pipeline["prod"] and not pipeline["nonprod"]:
        return "prod"
    if pipeline["nonprod"]:
        return "nonprod"
    return "unknown"


def _secret_holders(snap: Dict[str, Any]
                    ) -> Dict[str, Set[Tuple[str, str]]]:
    holders: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    for pipeline in snap["pipelines"]:
        if not pipeline["active"]:
            continue
        for fp in pipeline["secret_fingerprints"]:
            holders[fp].add((pipeline["name"], _kind(pipeline)))
    return holders


def _shared_secrets(snap: Dict[str, Any]) -> Set[str]:
    return {fp for fp, holders in _secret_holders(snap).items()
            if len({name for name, _ in holders}) >= 2}


def _runner_holders(snap: Dict[str, Any]
                    ) -> Dict[str, Set[Tuple[str, str]]]:
    holders: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    for pipeline in snap["pipelines"]:
        if not pipeline["active"] or not pipeline["runner_pool"]:
            continue
        holders[pipeline["runner_pool"]].add(
            (pipeline["name"], _kind(pipeline)))
    return holders


def _shared_runner_pools(snap: Dict[str, Any]) -> Set[str]:
    """Pools serving both prod and non-prod pipelines."""
    out = set()
    for pool, holders in _runner_holders(snap).items():
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            out.add(pool)
    return out


def _shadow_events(snap: Dict[str, Any]) -> List[Dict[str, Any]]:
    known = {p["key"] for p in snap["pipelines"]}
    known |= {p["pipeline_id"].lower() for p in snap["pipelines"]
              if p["pipeline_id"]}
    return [e for e in snap["events"]
            if e["success"] and e["pipeline"]
            and e["pipeline"].lower() not in known
            and not _known_system_pipeline(e["pipeline"])]


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_cicd_corpus(
        corpus: Any, *, events: Sequence[Any] = (),
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Offline corpus discovery over pipeline snapshots + run events.

    ``corpus`` is a list of pipeline snapshots (or a snapshot dict
    with ``pipelines``); ``events`` is run-event aggregates.  Returns
    (findings, inventory).  Nothing is executed or contacted.
    """
    snap = _normalise_snapshot(corpus)
    if events:
        snap["events"] = [_normalise_event(e)
                          for e in list(events)[:MAX_EVENTS]
                          if isinstance(e, dict)]
        snap["events_present"] = True
    c = _Collector()
    pipelines = snap["pipelines"]

    # Unpinned actions shared across pipelines.
    action_holders: Dict[str, Set[str]] = defaultdict(set)
    for pipeline in pipelines:
        if not pipeline["active"]:
            continue
        for action in pipeline["actions"]:
            if not action["pinned_sha"]:
                action_holders[action["spec"]].add(pipeline["name"])
    for spec, names in sorted(action_holders.items()):
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.unpinned_action_shared_across_pipelines",
              f"Unpinned action {spec} shared across "
              f"{len(names)} pipelines",
              "The same mutable-tag/branch action reference runs in "
              "more than one pipeline, so one retagged or compromised "
              "action executes with every one of those pipelines' "
              "tokens and secrets.",
              subject=f"action:{spec.lower()}",
              evidence=f"{spec} in " + "; ".join(sorted(names))[:250],
              remediation="Pin the action to a full commit SHA in "
                          "every pipeline and review updates centrally.",
              cwe="CWE-829")

    # Secret fingerprints shared across pipelines / prod-nonprod.
    for fp, holders in sorted(_secret_holders(snap).items()):
        names = {name for name, _ in holders}
        if len(names) < 2:
            continue
        evidence = "; ".join(sorted(
            f"{name}/{kind}" for name, kind in holders))[:300]
        subject = f"secret:{fp[:16]}"
        c.add(Severity.HIGH,
              "discovery.secret_fingerprint_shared_across_pipelines",
              "Secret fingerprint shared across "
              f"{len(names)} pipelines",
              "The same credential fingerprint is configured in more "
              "than one pipeline, so rotating it in one place leaves "
              "the others valid and one pipeline compromise yields "
              "the shared secret.  Values are never read; only "
              "operator-supplied fingerprints match.",
              subject=subject, evidence=evidence,
              remediation="Issue one scoped credential per pipeline, "
                          "rotate the shared value everywhere.",
              cwe="CWE-798")
        kinds = {kind for _, kind in holders}
        if "prod" in kinds and "nonprod" in kinds:
            c.add(Severity.HIGH,
                  "discovery.secret_fingerprint_shared_prod_nonprod",
                  "Prod secret fingerprint also present in non-prod "
                  "pipeline",
                  "The same credential fingerprint is active in a "
                  "production pipeline and a lab/test/dev pipeline, "
                  "where review and runner controls are weaker.",
                  subject=subject, evidence=evidence,
                  remediation="Rotate the credential, issue separate "
                              "prod/non-prod values, and remove the "
                              "non-prod copy.",
                  cwe="CWE-798")

    # Self-hosted runner pools shared prod/non-prod.
    for pool in sorted(_shared_runner_pools(snap)):
        holders = _runner_holders(snap)[pool]
        c.add(Severity.HIGH,
              "discovery.self_hosted_runner_pool_shared_prod_nonprod",
              f"Self-hosted runner pool {pool} serves prod and "
              "non-prod pipelines",
              "One self-hosted runner pool executes both production "
              "and lab/test/dev pipelines, so weaker-reviewed "
              "non-prod code can persist on or reach the runners "
              "that build production artifacts.",
              subject=f"runner:{pool}",
              evidence="; ".join(sorted(
                  f"{name}/{kind}" for name, kind in holders))[:300],
              remediation="Split runner pools by environment; make "
                          "prod runners ephemeral and isolated.",
              cwe="CWE-668")

    # OIDC trust subjects shared across pipelines.
    subject_holders: Dict[str, Set[str]] = defaultdict(set)
    for pipeline in pipelines:
        if not pipeline["active"]:
            continue
        for subject in pipeline["oidc_subjects"]:
            subject_holders[subject].add(pipeline["name"])
    for subject, names in sorted(subject_holders.items()):
        if len(names) < 2:
            continue
        c.add(Severity.HIGH,
              "discovery.oidc_subject_shared_across_pipelines",
              "OIDC trust subject shared across "
              f"{len(names)} pipelines",
              "One cloud trust subject is assumable from more than "
              "one pipeline, so the weakest of them defines the "
              "role's real exposure.",
              subject=f"oidc:{subject[:80]}",
              evidence=f"sub={subject} in "
                       + "; ".join(sorted(names))[:200],
              remediation="Scope one trust subject (repo + "
                          "environment/ref) per pipeline role.",
              cwe="CWE-863")

    # Duplicate pipeline identities.
    id_holders: Dict[str, List[str]] = defaultdict(list)
    for pipeline in pipelines:
        if pipeline["pipeline_id"]:
            id_holders[pipeline["pipeline_id"].lower()].append(
                pipeline["name"])
    for pipeline_id, names in sorted(id_holders.items()):
        if len(names) < 2:
            continue
        c.add(Severity.MEDIUM,
              "discovery.duplicate_pipeline_identity",
              f"Duplicate pipeline identity {pipeline_id}",
              "Two corpus records claim the same pipeline/repository "
              "identity, so protection, owner and gate settings "
              "cannot be attributed reliably.",
              subject=f"identity:{pipeline_id[:80]}",
              evidence="; ".join(sorted(names))[:300],
              remediation="Reconcile the duplicate registry records "
                          "into one owned pipeline record.",
              cwe="CWE-1059")

    # Token-permission drift outliers within a policy group.
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for pipeline in pipelines:
        if pipeline["active"] and pipeline["policy_group"] \
                and pipeline["perm_present"]:
            groups[pipeline["policy_group"]].append(pipeline)
    for group, members in sorted(groups.items()):
        broad = [p for p in members if p["perm_rank"] == 3]
        least = [p for p in members
                 if p["perm_rank"] is not None
                 and p["perm_rank"] <= 1]
        if len(members) >= 4 and len(broad) == 1 and len(least) >= 3:
            outlier = broad[0]
            c.add(Severity.MEDIUM,
                  "discovery.token_permissions_drift_outlier",
                  f"Pipeline {outlier['name']} is the write-all "
                  f"outlier in policy group {group}",
                  "Every peer pipeline in the policy group runs with "
                  "read/none token permissions while this one grants "
                  "write-all, so its compromise can push code and "
                  "publish artifacts the peers cannot.",
                  subject=f"pipeline:{outlier['key']}",
                  evidence=f"{outlier['name']} permissions=write-all "
                           f"group={group} peers={len(members)}",
                  remediation="Re-apply the group least-privilege "
                              "permissions; investigate the drift.",
                  cwe="CWE-269")

    for pipeline in pipelines:
        name = pipeline["name"]
        subject = f"pipeline:{pipeline['key']}"
        base = pipeline["base_checks"]
        if pipeline["archived"]:
            if pipeline["enabled"] is True \
                    or pipeline["triggered"] is True:
                c.add(Severity.HIGH,
                      "discovery.archived_pipeline_still_enabled",
                      f"Archived pipeline {name} still enabled",
                      "The pipeline/repository is archived yet its "
                      "CI is enabled or still triggered, so "
                      "unmaintained definitions keep running with "
                      "their tokens and secrets.",
                      subject=subject,
                      evidence=f"{name} status={pipeline['status']} "
                               f"enabled={pipeline['enabled']} "
                               f"triggered={pipeline['triggered']}",
                      remediation="Disable the pipeline and revoke "
                                  "its secrets, or un-archive with "
                                  "an owner.",
                      cwe="CWE-862")
            continue
        if not pipeline["active"]:
            continue
        prodish = pipeline["prod"] or pipeline["critical"]
        releaseish = pipeline["release"] or prodish
        if "cicd_pipeline.pwn_request" in base and (
                prodish or pipeline["public"]):
            c.add(Severity.CRITICAL,
                  "discovery.dangerous_trigger_untrusted_code_prod",
                  f"Dangerous trigger checks out untrusted code in "
                  f"prod/public pipeline {name}",
                  "A pull_request_target-style workflow checks out "
                  "PR-head code in a production/critical or public "
                  "pipeline, so fork code runs with base-repo "
                  "secrets and a write token.  Path shown from the "
                  "definition, not executed.",
                  subject=subject,
                  evidence=f"{name} env={pipeline['env'] or '-'} "
                           f"visibility={pipeline['exposure'] or '-'}",
                  remediation="Never check out PR-head code under "
                              "pull_request_target; split label/"
                              "comment jobs from build jobs.",
                  cwe="CWE-829")
        if "cicd_pipeline.script_injection" in base and releaseish:
            c.add(Severity.HIGH,
                  "discovery.script_injection_release_pipeline",
                  f"Script injection in release/prod pipeline {name}",
                  "Untrusted event data is interpolated into a shell "
                  "step of a release or production pipeline, where "
                  "the injected command inherits release credentials.",
                  subject=subject, evidence=f"{name} release="
                  f"{pipeline['release']} env={pipeline['env'] or '-'}",
                  remediation="Pass event data via env: and quote it; "
                              "never interpolate it into run:.",
                  cwe="CWE-78")
        if "cicd_pipeline.secrets_to_untrusted_action" in base \
                and prodish:
            c.add(Severity.HIGH,
                  "discovery.untrusted_action_with_secrets_prod",
                  f"Secrets handed to unreviewed action in prod "
                  f"pipeline {name}",
                  "A production pipeline passes secrets to an action "
                  "from an owner outside the known first-party/"
                  "well-known set; that code can exfiltrate them.",
                  subject=subject, evidence=f"{name} env="
                  f"{pipeline['env'] or '-'}",
                  remediation="Review and SHA-pin the action or move "
                              "the secret use into a first-party step.",
                  cwe="CWE-829")
        wildcard_subjects = [s for s in pipeline["oidc_subjects"]
                             if "*" in s]
        if (wildcard_subjects or
                "cicd_pipeline.oidc_subject_wildcard" in base) \
                and (prodish or pipeline["public"]):
            c.add(Severity.HIGH,
                  "discovery.oidc_wildcard_subject_prod_pipeline",
                  f"Wildcard OIDC trust subject on prod/public "
                  f"pipeline {name}",
                  "A wildcard subject lets workflows outside the "
                  "intended repo/environment assume the production "
                  "cloud role.",
                  subject=subject,
                  evidence=f"{name} subjects="
                           + ",".join(sorted(wildcard_subjects))[:200],
                  remediation="Scope sub to one repo and "
                              "environment/ref.",
                  cwe="CWE-863")
        if pipeline["branch_protection"] is False and prodish:
            c.add(Severity.HIGH,
                  "discovery.branch_protection_absent_prod_pipeline",
                  f"Branch protection absent on prod pipeline {name}",
                  "The supplied snapshot explicitly shows no branch "
                  "protection on a production/critical pipeline's "
                  "repository, so changes can land without the "
                  "required gate.",
                  subject=subject,
                  evidence=f"{name} branch_protection=false",
                  remediation="Enable branch protection with required "
                              "reviews and status checks.",
                  cwe="CWE-862")
        if pipeline["required_reviews"] is not None \
                and pipeline["required_reviews"] <= 0 and prodish:
            c.add(Severity.HIGH,
                  "discovery.required_reviews_absent_critical_"
                  "pipeline",
                  f"No required reviews on critical pipeline {name}",
                  "The snapshot explicitly requires zero approving "
                  "reviews for a production/critical pipeline, so "
                  "one account can land and ship a change alone.",
                  subject=subject,
                  evidence=f"{name} required_reviews="
                           f"{pipeline['required_reviews']:.0f}",
                  remediation="Require at least one (ideally two) "
                              "approving reviews, including "
                              "CODEOWNERS for workflow files.",
                  cwe="CWE-862")
        if (pipeline["gate_blocking"] is False or
                "cicd_pipeline.allow_failure_security_job" in base) \
                and prodish:
            c.add(Severity.HIGH,
                  "discovery.security_gate_not_blocking_critical_"
                  "pipeline",
                  f"Security gate not blocking on critical pipeline "
                  f"{name}",
                  "Security jobs are allowed to fail (or the gate is "
                  "explicitly non-blocking) on a production/critical "
                  "pipeline, so findings never stop a merge/release.",
                  subject=subject,
                  evidence=f"{name} gate_blocking="
                           f"{pipeline['gate_blocking']}",
                  remediation="Make security jobs blocking for "
                              "high/critical findings.",
                  cwe="CWE-693")
        if (pipeline["signing"] is False and pipeline["release"]) \
                or "cicd_pipeline.artifact_signing_absent" in base:
            c.add(Severity.MEDIUM,
                  "discovery.artifact_signing_absent_release_"
                  "pipeline",
                  f"Release pipeline {name} has no artifact signing",
                  "The release pipeline explicitly has signing/"
                  "attestation off (or its definition shows a "
                  "release with no signing step), so consumers "
                  "cannot verify artifact origin.",
                  subject=subject,
                  evidence=f"{name} signing={pipeline['signing']} "
                           f"release={pipeline['release']}",
                  remediation="Sign artifacts and publish provenance/"
                              "attestations (cosign/SLSA).",
                  cwe="CWE-347")
        if pipeline["owner_present"] and not pipeline["owners"] \
                and pipeline["public"]:
            c.add(Severity.MEDIUM,
                  "discovery.ownerless_public_pipeline",
                  f"Public pipeline {name} has no owner",
                  "A public pipeline explicitly has no owning team, "
                  "so dangerous-trigger, secret and runner findings "
                  "route nowhere.",
                  subject=subject,
                  evidence=f"{name} visibility="
                           f"{pipeline['exposure']} owner=(empty)",
                  remediation="Assign an owning team or disable the "
                              "pipeline.",
                  cwe="CWE-862")
        if pipeline["owner_status"] in _TERMINATED:
            c.add(Severity.MEDIUM,
                  "discovery.terminated_owner_active_pipeline",
                  f"Active pipeline {name} owned by terminated holder",
                  "The owning holder is terminated/departed while "
                  "the pipeline stays active with its tokens and "
                  "secrets.",
                  subject=subject,
                  evidence=f"{name} owner_status="
                           f"{pipeline['owner_status']}",
                  remediation="Reassign ownership and rotate pipeline "
                              "secrets the holder could access.",
                  cwe="CWE-613")
        if pipeline["last_success_days"] is not None \
                and pipeline["last_success_days"] > STALE_RUN_DAYS \
                and (prodish or pipeline["public"]):
            c.add(Severity.MEDIUM,
                  "discovery.stale_successful_run_critical_pipeline",
                  f"Critical pipeline {name} has no successful run "
                  f"in {pipeline['last_success_days']:.0f} days",
                  "A production/critical or public pipeline has not "
                  "succeeded recently, so its gate is effectively "
                  "dead or bypassed while changes keep landing.",
                  subject=subject,
                  evidence=f"{name} last_success_days_ago="
                           f"{pipeline['last_success_days']:.0f}",
                  remediation="Restore the pipeline to green or "
                              "disable it and remove its secrets.",
                  cwe="CWE-778")
        if "cicd_pipeline.cache_poisoning_pr_key" in base \
                and prodish:
            c.add(Severity.HIGH,
                  "discovery.cache_poisoning_key_prod_pipeline",
                  f"PR-controlled cache key in prod pipeline {name}",
                  "A PR-controlled cache key in a production pipeline "
                  "lets an attacker seed cache entries restored by "
                  "trusted runs.  Path shown from the definition, "
                  "not executed.",
                  subject=subject, evidence=f"{name} env="
                  f"{pipeline['env'] or '-'}",
                  remediation="Key caches on lockfile hashes only; "
                              "never restore PR-seeded caches in "
                              "prod jobs.",
                  cwe="CWE-829")
        if "cicd_pipeline.curl_pipe_shell" in base and releaseish:
            c.add(Severity.HIGH,
                  "discovery.curl_pipe_shell_release_pipeline",
                  f"Download piped into shell in release pipeline "
                  f"{name}",
                  "A release/production pipeline pipes a download "
                  "straight into a shell with release credentials "
                  "present.",
                  subject=subject, evidence=f"{name} release="
                  f"{pipeline['release']}",
                  remediation="Download, verify checksum/signature, "
                              "then run a pinned installer.",
                  cwe="CWE-494")
        if "cicd_pipeline.untrusted_package_index" in base \
                and prodish:
            c.add(Severity.HIGH,
                  "discovery.untrusted_package_index_prod_pipeline",
                  f"Untrusted package index in prod pipeline {name}",
                  "A production pipeline installs dependencies from "
                  "a non-default index (or trusted-host bypass), "
                  "enabling dependency confusion/substitution.",
                  subject=subject, evidence=f"{name} env="
                  f"{pipeline['env'] or '-'}",
                  remediation="Use the default/trusted index with "
                              "lockfiles and hashes.",
                  cwe="CWE-829")

    # Run-event aggregates (provided data, never VERIFIED).
    for event in _shadow_events(snap):
        c.add(Severity.HIGH,
              "discovery.run_event_unknown_pipeline_success",
              f"Successful run for unknown pipeline "
              f"{event['pipeline']}",
              "Run aggregates show a successful run for a pipeline "
              "absent from the supplied corpus, so an unregistered "
              "pipeline is executing with unknown tokens/secrets.  "
              "Provided aggregate data, not a live probe.",
              subject=f"event:{event['pipeline'].lower()}:"
                      f"{event['workflow'].lower()}",
              evidence=f"pipeline={event['pipeline']} workflow="
                       f"{event['workflow'] or '-'} actor="
                       f"{event['actor'] or '-'}",
              remediation="Identify/register the pipeline or disable "
                          "it; audit its secrets and runners.",
              cwe="CWE-862")
    for event in snap["events"]:
        if event["success"] and event["fork"] \
                and event["privileged"]:
            c.add(Severity.HIGH,
                  "discovery.run_event_fork_pr_privileged_success",
                  f"Fork/untrusted PR run succeeded with secrets on "
                  f"{event['pipeline'] or 'pipeline'}",
                  "Run aggregates show a fork/PR-head run succeeding "
                  "while secrets or a write token were available, "
                  "the executed shape of a pwn-request.  Provided "
                  "aggregate data, not a live probe.",
                  subject=f"fork:{event['pipeline'].lower()}:"
                          f"{event['workflow'].lower()}:"
                          f"{event['actor'].lower()}",
                  evidence=f"pipeline={event['pipeline']} trigger="
                           f"{event['trigger'] or '-'} actor="
                           f"{event['actor'] or '-'}",
                  remediation="Remove secrets/write tokens from "
                              "fork-triggered runs; require approval "
                              "for first-time contributors.",
                  cwe="CWE-829")

    summary = _inventory(snap)
    summary["findings"] = len(c.findings)
    return c.findings, summary


# ---------------------------------------------------------------------------
# Differential
# ---------------------------------------------------------------------------

def analyze_cicd_differential(
        baseline: Any, current: Any,
        ) -> Tuple[List[Finding], Dict[str, Any]]:
    """Snapshot differential between two pipeline corpora.

    Only regressions fire: identical snapshots, improvements and
    benign growth (new clean pipelines) produce no findings.
    """
    base = _normalise_snapshot(baseline)
    cur = _normalise_snapshot(current)
    c = _Collector()
    base_pipelines = {p["key"]: p for p in base["pipelines"]}
    cur_pipelines = {p["key"]: p for p in cur["pipelines"]}

    for fp in sorted(_shared_secrets(cur) - _shared_secrets(base)):
        holders = _secret_holders(cur)[fp]
        c.add(Severity.HIGH,
              "diff.secret_fingerprint_newly_shared",
              "Secret fingerprint newly shared across pipelines",
              "The same credential fingerprint now appears in more "
              "than one pipeline where it was not shared at "
              "baseline.  Values are never read; only fingerprints "
              "match.",
              subject=f"secret:{fp[:16]}",
              evidence="; ".join(sorted(
                  f"{n}/{k}" for n, k in holders))[:300],
              remediation="Issue one scoped credential per pipeline; "
                          "rotate the shared value.",
              cwe="CWE-798")
    for pool in sorted(_shared_runner_pools(cur)
                       - _shared_runner_pools(base)):
        holders = _runner_holders(cur)[pool]
        c.add(Severity.HIGH,
              "diff.runner_pool_newly_shared_prod_nonprod",
              f"Runner pool {pool} newly serves prod and non-prod",
              "A self-hosted runner pool that did not mix "
              "environments at baseline now executes both prod and "
              "non-prod pipelines.",
              subject=f"runner:{pool}",
              evidence="; ".join(sorted(
                  f"{n}/{k}" for n, k in holders))[:300],
              remediation="Split runner pools by environment; make "
                          "prod runners ephemeral and isolated.",
              cwe="CWE-668")

    for key, pipeline in sorted(cur_pipelines.items()):
        before = base_pipelines.get(key)
        if before is None:
            continue
        name = pipeline["name"]
        subject = f"pipeline:{key}"
        if pipeline["archived"]:
            was_enabled_archived = before["archived"] and (
                before["enabled"] is True
                or before["triggered"] is True)
            if (pipeline["enabled"] is True
                    or pipeline["triggered"] is True) \
                    and not was_enabled_archived:
                c.add(Severity.HIGH,
                      "diff.archived_pipeline_newly_enabled",
                      f"Archived pipeline {name} newly enabled",
                      "The pipeline is archived and became enabled/"
                      "triggered since baseline, so unmaintained "
                      "definitions started running again.",
                      subject=subject,
                      evidence=f"{name} status={pipeline['status']} "
                               f"enabled={pipeline['enabled']}",
                      remediation="Disable it and revoke its secrets, "
                                  "or un-archive with an owner.",
                      cwe="CWE-862")
            continue
        if not pipeline["active"]:
            continue
        prodish = pipeline["prod"] or pipeline["critical"]
        releaseish = pipeline["release"] or prodish
        was_prodish = before["prod"] or before["critical"] \
            or before["public"]
        base_checks = before["base_checks"]
        cur_checks = pipeline["base_checks"]

        if "cicd_pipeline.pwn_request" in cur_checks and (
                prodish or pipeline["public"]) and (
                "cicd_pipeline.pwn_request" not in base_checks
                or not was_prodish):
            c.add(Severity.CRITICAL,
                  "diff.dangerous_trigger_introduced_prod",
                  f"Dangerous trigger introduced on prod/public "
                  f"pipeline {name}",
                  "A pull_request_target-style checkout of PR-head "
                  "code appeared (or the pipeline became prod/public "
                  "while carrying one) since baseline.",
                  subject=subject,
                  evidence=f"{name} env={pipeline['env'] or '-'} "
                           f"visibility={pipeline['exposure'] or '-'}",
                  remediation="Never check out PR-head code under "
                              "pull_request_target.",
                  cwe="CWE-829")
        if "cicd_pipeline.script_injection" in cur_checks \
                and releaseish \
                and "cicd_pipeline.script_injection" \
                not in base_checks:
            c.add(Severity.HIGH,
                  "diff.script_injection_introduced_release",
                  f"Script injection introduced in release pipeline "
                  f"{name}",
                  "Untrusted event data interpolation into a shell "
                  "step appeared in a release/prod pipeline since "
                  "baseline.",
                  subject=subject, evidence=f"{name} release="
                  f"{pipeline['release']}",
                  remediation="Pass event data via env: and quote it.",
                  cwe="CWE-78")
        # Action pin weakened: same action path SHA-pinned at
        # baseline, mutable ref now.
        before_actions: Dict[str, List[Dict[str, Any]]] = \
            defaultdict(list)
        for action in before["actions"]:
            before_actions[action["path"]].append(action)
        weakened = []
        for action in pipeline["actions"]:
            if action["pinned_sha"]:
                continue
            prior = before_actions.get(action["path"], [])
            if prior and all(a["pinned_sha"] for a in prior):
                weakened.append(action["spec"])
        if weakened:
            c.add(Severity.HIGH, "diff.action_pin_weakened",
                  f"Action pin weakened in {name}",
                  "An action that was pinned to a full commit SHA at "
                  "baseline now floats on a mutable tag/branch, so "
                  "the action repo controls what runs.",
                  subject=subject,
                  evidence=f"{name}: " + ", ".join(
                      sorted(set(weakened)))[:250],
                  remediation="Restore full-SHA pins and review "
                              "action updates centrally.",
                  cwe="CWE-829")
        if "cicd_pipeline.secrets_to_untrusted_action" \
                in cur_checks and \
                "cicd_pipeline.secrets_to_untrusted_action" \
                not in base_checks:
            c.add(Severity.HIGH,
                  "diff.untrusted_action_with_secrets_introduced",
                  f"Secrets newly handed to unreviewed action in "
                  f"{name}",
                  "A step passing secrets to an action from an owner "
                  "outside the known set appeared since baseline.",
                  subject=subject, evidence=f"{name}",
                  remediation="Review and SHA-pin the action or move "
                              "secret use into a first-party step.",
                  cwe="CWE-829")
        new_wildcard = [s for s in pipeline["oidc_subjects"]
                        if "*" in s
                        and s not in before["oidc_subjects"]]
        if before["oidc_present"] and new_wildcard:
            c.add(Severity.HIGH, "diff.oidc_subject_broadened",
                  f"OIDC trust subject broadened on {name}",
                  "A wildcard trust subject replaced or joined the "
                  "scoped subjects present at baseline, widening who "
                  "can assume the cloud role.",
                  subject=subject,
                  evidence=f"{name} subjects="
                           + ",".join(sorted(new_wildcard))[:200],
                  remediation="Scope sub to one repo and "
                              "environment/ref.",
                  cwe="CWE-863")
        if before["branch_protection"] is True \
                and pipeline["branch_protection"] is False:
            c.add(Severity.HIGH, "diff.branch_protection_removed",
                  f"Branch protection removed on {name}",
                  "Branch protection was enabled at baseline and is "
                  "explicitly off now.",
                  subject=subject,
                  evidence=f"{name} branch_protection true -> false",
                  remediation="Re-enable branch protection with "
                              "required reviews/checks.",
                  cwe="CWE-862")
        if before["required_reviews"] is not None \
                and pipeline["required_reviews"] is not None \
                and pipeline["required_reviews"] \
                < before["required_reviews"]:
            c.add(Severity.HIGH, "diff.required_reviews_weakened",
                  f"Required reviews weakened on {name}",
                  "The required approving-review count dropped since "
                  "baseline.",
                  subject=subject,
                  evidence=f"{name} required_reviews "
                           f"{before['required_reviews']:.0f} -> "
                           f"{pipeline['required_reviews']:.0f}",
                  remediation="Restore the baseline review count.",
                  cwe="CWE-862")
        gate_weakened = (
            before["gate_blocking"] is True
            and pipeline["gate_blocking"] is False) or (
            "cicd_pipeline.allow_failure_security_job"
            in cur_checks
            and "cicd_pipeline.allow_failure_security_job"
            not in base_checks)
        if gate_weakened:
            c.add(Severity.HIGH, "diff.security_gate_weakened",
                  f"Security gate weakened on {name}",
                  "The security gate blocks less than at baseline "
                  "(blocking turned off or a security job newly "
                  "allowed to fail).",
                  subject=subject,
                  evidence=f"{name} gate_blocking "
                           f"{before['gate_blocking']} -> "
                           f"{pipeline['gate_blocking']}",
                  remediation="Restore the baseline blocking gate.",
                  cwe="CWE-693")
        if before["signing"] is True \
                and pipeline["signing"] is False:
            c.add(Severity.MEDIUM, "diff.artifact_signing_removed",
                  f"Artifact signing removed on {name}",
                  "Artifact signing/attestation was on at baseline "
                  "and is explicitly off now.",
                  subject=subject,
                  evidence=f"{name} signing true -> false",
                  remediation="Re-enable signing and provenance "
                              "attestation.",
                  cwe="CWE-347")
        if before["perm_present"] and pipeline["perm_present"] \
                and before["perm_rank"] is not None \
                and pipeline["perm_rank"] is not None \
                and pipeline["perm_rank"] > before["perm_rank"]:
            c.add(Severity.HIGH, "diff.token_permissions_broadened",
                  f"Token permissions broadened on {name}",
                  "Workflow token permissions widened since baseline "
                  "(read -> scoped write -> write-all).",
                  subject=subject,
                  evidence=f"{name} permission_rank "
                           f"{before['perm_rank']} -> "
                           f"{pipeline['perm_rank']}",
                  remediation="Restore least-privilege permissions.",
                  cwe="CWE-269")
        owner_lost = (before["owners"] and pipeline["owner_present"]
                      and not pipeline["owners"]) or (
            before["owner_status"] not in _TERMINATED
            and pipeline["owner_status"] in _TERMINATED)
        if owner_lost:
            c.add(Severity.MEDIUM,
                  "diff.pipeline_became_ownerless_or_terminated",
                  f"Pipeline {name} became ownerless/terminated-"
                  "owned",
                  "Ownership was present at baseline and is now "
                  "empty or held by a terminated holder.",
                  subject=subject,
                  evidence=f"{name} owners "
                           f"{sorted(before['owners'])} -> "
                           f"{sorted(pipeline['owners'])} "
                           f"owner_status={pipeline['owner_status']}",
                  remediation="Assign an active owning team; rotate "
                              "secrets the holder could access.",
                  cwe="CWE-862")
        if (prodish or pipeline["public"]) \
                and before["last_success_days"] is not None \
                and before["last_success_days"] <= STALE_RUN_DAYS \
                and pipeline["last_success_days"] is not None \
                and pipeline["last_success_days"] > STALE_RUN_DAYS:
            c.add(Severity.MEDIUM,
                  "diff.run_staleness_crossed_threshold",
                  f"Run staleness crossed threshold on {name}",
                  "The last successful run of a prod/critical or "
                  f"public pipeline crossed {STALE_RUN_DAYS} days "
                  "since baseline.",
                  subject=subject,
                  evidence=f"{name} last_success_days_ago "
                           f"{before['last_success_days']:.0f} -> "
                           f"{pipeline['last_success_days']:.0f}",
                  remediation="Restore the pipeline to green or "
                              "disable it and remove its secrets.",
                  cwe="CWE-778")
        if "cicd_pipeline.cache_poisoning_pr_key" in cur_checks \
                and prodish \
                and "cicd_pipeline.cache_poisoning_pr_key" \
                not in base_checks:
            c.add(Severity.HIGH,
                  "diff.cache_poisoning_introduced_prod",
                  f"PR-controlled cache key introduced in prod "
                  f"pipeline {name}",
                  "A PR-controlled cache key appeared in a "
                  "production pipeline since baseline.",
                  subject=subject, evidence=f"{name}",
                  remediation="Key caches on lockfile hashes only.",
                  cwe="CWE-829")
        install_new = [
            check for check in ("cicd_pipeline.curl_pipe_shell",
                                "cicd_pipeline."
                                "untrusted_package_index")
            if check in cur_checks and check not in base_checks]
        if install_new and releaseish:
            c.add(Severity.HIGH,
                  "diff.untrusted_install_introduced_release",
                  f"Untrusted install introduced in release pipeline "
                  f"{name}",
                  "A download-piped-to-shell or untrusted package "
                  "index step appeared in a release/prod pipeline "
                  "since baseline.",
                  subject=subject,
                  evidence=f"{name}: " + ", ".join(install_new),
                  remediation="Pin installers with checksum/signature "
                              "verification; use trusted indexes "
                              "with lockfiles/hashes.",
                  cwe="CWE-494")

    before_shadow = {(e["pipeline"].lower(), e["workflow"].lower())
                     for e in _shadow_events(base)}
    for event in _shadow_events(cur):
        if (event["pipeline"].lower(),
                event["workflow"].lower()) in before_shadow:
            continue
        c.add(Severity.HIGH, "diff.new_shadow_run_event",
              f"New shadow run event for unknown pipeline "
              f"{event['pipeline']}",
              "Run aggregates gained a successful run for a pipeline "
              "absent from the corpus since baseline.  Provided "
              "aggregate data, not a live probe.",
              subject=f"event:{event['pipeline'].lower()}:"
                      f"{event['workflow'].lower()}",
              evidence=f"pipeline={event['pipeline']} workflow="
                       f"{event['workflow'] or '-'} actor="
                       f"{event['actor'] or '-'}",
              remediation="Identify/register the pipeline or disable "
                          "it; audit its secrets and runners.",
              cwe="CWE-862")

    summary = _inventory(cur)
    summary["baseline_pipelines"] = len(base["pipelines"])
    summary["findings"] = len(c.findings)
    return c.findings, summary
