"""AI/LLM/MCP corpus discovery + snapshot differential
(Wave 39 D4).

Offline, provided-data only: agent/model/MCP-server/tool/
RAG-store/guardrail deployment snapshots plus agent/tool-call
activity aggregates.  Discovery correlates deployments
(guardrails/moderation/injection-defense off, auth off,
auto-approve, tool allowlist off, tenant isolation off, raw
prompt logging, training on user data, rate/token budgets
off, trust_remote_code/pickle loading, stale model/prompt
versions, privileged-tool sprawl, dangerous tools, unpinned
MCP launchers, plaintext remote MCP, weak retention and
config indicators in prod, shared secret/tool-policy
fingerprints, policy drift, owner/decommissioned/duplicate/
stale/silent deployments, unknown-agent/privileged-tool-call
activity) and runs each nested export through the real base
analyzer.  Differential proves regressions between baseline
and current snapshots; identical snapshots and improvements
produce no findings.  No LLM, MCP server or network is
contacted; secret material matches only as operator-supplied
fingerprints (hashed, never echoed).  Absence findings fire
only on explicit fields.  Findings are POSSIBLE /
tier=observed, never VERIFIED.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Finding, Severity

AI_LLM_MCP_INTEL_VERSION = "2027-01-01.1"
MAX_DEPLOYMENTS = 500
MAX_EVENTS = 20000
REVIEW_STALE_DAYS = 365
SILENT_MAX_DAYS = 90
VERSION_STALE_DAYS = 365
PROMPT_RETENTION_MAX_DAYS = 90
DATA_RETENTION_MAX_DAYS = 365
PRIVILEGED_TOOL_MAX = 10

CHECK_IDS: Tuple[str, ...] = (
    "ai_llm_mcp.discovery.guardrails_disabled_prod_deployment",
    "ai_llm_mcp.discovery.moderation_or_injection_defense_disabled_prod_deployment",
    "ai_llm_mcp.discovery.auth_disabled_prod_deployment",
    "ai_llm_mcp.discovery.auto_approve_prod_deployment",
    "ai_llm_mcp.discovery.tool_allowlist_disabled_prod_deployment",
    "ai_llm_mcp.discovery.tenant_isolation_disabled_prod_deployment",
    "ai_llm_mcp.discovery.raw_prompt_logging_prod_deployment",
    "ai_llm_mcp.discovery.training_on_user_data_prod_deployment",
    "ai_llm_mcp.discovery.rate_or_token_budget_disabled_prod_deployment",
    "ai_llm_mcp.discovery.unsafe_model_loading_prod_deployment",
    "ai_llm_mcp.discovery.stale_model_or_prompt_version_prod_deployment",
    "ai_llm_mcp.discovery.privileged_tool_sprawl_prod_deployment",
    "ai_llm_mcp.discovery.dangerous_tools_prod_deployment",
    "ai_llm_mcp.discovery.unpinned_mcp_launcher_prod_deployment",
    "ai_llm_mcp.discovery.plaintext_remote_mcp_prod_deployment",
    "ai_llm_mcp.discovery.weak_retention_prod_deployment",
    "ai_llm_mcp.discovery.config_indicator_prod_deployment",
    "ai_llm_mcp.discovery.fingerprint_shared_across_deployments",
    "ai_llm_mcp.discovery.fingerprint_shared_prod_nonprod",
    "ai_llm_mcp.discovery.policy_drift_outlier",
    "ai_llm_mcp.discovery.ownerless_prod_deployment",
    "ai_llm_mcp.discovery.terminated_owner_active_deployment",
    "ai_llm_mcp.discovery.decommissioned_deployment_still_active",
    "ai_llm_mcp.discovery.duplicate_deployment_identity",
    "ai_llm_mcp.discovery.stale_review_critical_deployment",
    "ai_llm_mcp.discovery.silent_critical_deployment",
    "ai_llm_mcp.discovery.activity_unknown_agent",
    "ai_llm_mcp.discovery.activity_privileged_tool_call_aggregate",
    "ai_llm_mcp.diff.guardrails_disabled_appeared",
    "ai_llm_mcp.diff.auth_removed",
    "ai_llm_mcp.diff.auto_approve_enabled",
    "ai_llm_mcp.diff.tool_allowlist_removed",
    "ai_llm_mcp.diff.tenant_isolation_removed",
    "ai_llm_mcp.diff.raw_prompt_logging_enabled",
    "ai_llm_mcp.diff.training_on_user_data_enabled",
    "ai_llm_mcp.diff.rate_or_token_budget_removed",
    "ai_llm_mcp.diff.unsafe_model_loading_enabled",
    "ai_llm_mcp.diff.stale_version_appeared",
    "ai_llm_mcp.diff.dangerous_tool_added",
    "ai_llm_mcp.diff.unpinned_mcp_launcher_introduced",
    "ai_llm_mcp.diff.plaintext_remote_mcp_introduced",
    "ai_llm_mcp.diff.weak_retention_appeared",
    "ai_llm_mcp.diff.config_indicator_appeared",
    "ai_llm_mcp.diff.fingerprint_newly_shared",
    "ai_llm_mcp.diff.deployment_became_ownerless_or_terminated",
    "ai_llm_mcp.diff.decommissioned_deployment_newly_active",
    "ai_llm_mcp.diff.review_or_silence_regression",
    "ai_llm_mcp.diff.new_shadow_agent_source",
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
_CLEARTEXT_RE = re.compile(
    r"(?i)\b(http|ws)://([a-z0-9._-]+(?::\d+)?)")
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
_PINNED_NPM_RE = re.compile(r"^(@[^/]+/)?[^@\s]+@[0-9]+\.[0-9]+\.[0-9]+")
_PINNED_PY_RE = re.compile(r"^[A-Za-z0-9._-]+==[0-9]+")
_UNSAFE_MODEL_EXT_RE = re.compile(r"(?i)\.(?:pkl|pickle|joblib|pt|pth)$")
_DANGEROUS_TOOL_NAMES = {
    "run_command", "execute_shell", "shell", "bash", "exec",
    "sql_query", "execute_sql", "read_file", "write_file",
    "delete_file", "send_email", "http_request",
    "env_dump", "get_env",
}
PRIVILEGED_ACTIONS = frozenset({
    "privileged_tool_call", "execute_shell", "run_command",
    "shell_exec", "exec", "execute_sql", "sql_query",
    "delete_file", "write_file", "delete_data", "export_data",
    "send_email", "send_message", "http_request",
    "disable_guardrails", "modify_policy", "grant_access",
    "approve_tool", "deploy_agent", "rotate_secret",
    "delete_agent", "disable_auth",
})
KNOWN_SOURCE_PREFIXES = ("system-", "platform-", "automation-",
                         "scheduler-", "ci-", "agent-platform-")


def _clip(text: Any, limit: int = 400) -> str:
    return str(text or "")[:limit]


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, str]] = set()

    def add(self, sev, check, title, subject="", evidence="",
            remediation="", cwe="CWE-693"):
        check_id = f"ai_llm_mcp.{check}"
        key = (check_id, subject or title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            severity=sev, category="ai_llm_mcp",
            title=_clip(title, 200),
            description=_clip(
                f"{title}. Provided snapshot/aggregate data only; "
                "no LLM, MCP server or network was contacted.", 600),
            evidence=_clip(evidence, 400),
            file_path="ai-llm-mcp-corpus",
            remediation=remediation,
            confidence="POSSIBLE",
            metadata={"check_id": check_id, "kind": check_id,
                      "ai_llm_mcp_kind": check_id,
                      "lane": "ai_llm_mcp",
                      "mode_lane": "ai_llm_mcp",
                      "area": ("discovery" if ".discovery." in check_id
                               else "differential"),
                      "tier": "observed", "static_only": True,
                      "subject": _clip(subject, 200),
                      "resource": _clip(subject, 200),
                      "asset_id": _clip(subject, 200),
                      "dedup_key": _clip(subject, 200),
                      "source": "wave39:provided-data",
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


def _deployments(corpus) -> List[Dict[str, Any]]:
    if isinstance(corpus, dict):
        for k in ("deployments", "agents", "models",
                  "mcp_servers", "rag_stores", "guardrails",
                  "ai_llm_mcp_corpus", "ai_corpus",
                  "deployment_snapshots", "agent_snapshots",
                  "corpus", "snapshots"):
            if corpus.get(k):
                return _dicts(corpus[k])[:MAX_DEPLOYMENTS]
        if _first(corpus, "deployment", "agent", "name",
                  "model", "mcp_server", "rag_store",
                  "deployment_id", "agent_id", "model_id"):
            return [corpus]
        return []
    return _dicts(corpus)[:MAX_DEPLOYMENTS]


def _name(e) -> str:
    return str(_first(e, "deployment", "agent", "name",
                      "deployment_name", "agent_name", "model",
                      "mcp_server", "rag_store") or "")


def _id(e) -> str:
    return str(_first(e, "deployment_id", "agent_id",
                      "model_id", "mcp_server_id", "id")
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
    for k in ("secret_fingerprints", "credential_fingerprints",
              "api_key_fingerprints", "tool_policy_fingerprints",
              "policy_fingerprints",
              "secret_fingerprint", "credential_fingerprint",
              "api_key_fingerprint", "tool_policy_fingerprint",
              "policy_fingerprint"):
        vals.extend(_as_list(e.get(k)))
    return [hashlib.sha256(str(v).encode()).hexdigest()[:16]
            for v in vals if str(v).strip()]


def _any_false(e, *keys) -> bool:
    return any(k in e and _bool(e.get(k)) is False for k in keys)


def _any_true(e, *keys) -> bool:
    return any(k in e and _bool(e.get(k)) is True for k in keys)


def _guardrails_disabled(e) -> bool:
    return _any_false(e, "guardrails_enabled",
                      "guardrail_enabled", "guardrails")


def _moderation_or_injection_disabled(e) -> bool:
    return _any_false(e, "moderation_enabled", "content_filter",
                      "prompt_injection_defense",
                      "injection_defense_enabled",
                      "injection_defense")


def _auth_disabled(e) -> bool:
    if _any_false(e, "auth_required", "require_api_key",
                  "require_auth", "mcp_auth_enabled"):
        return True
    if _bool(e.get("anonymous_access")) is True:
        return True
    return str(e.get("auth") or "").strip().lower() in (
        "none", "disabled", "off", "false")


def _auto_approve(e) -> bool:
    if _any_true(e, "auto_approve", "autoApprove",
                 "always_allow"):
        return True
    for k in ("autoApprove", "auto_approve", "alwaysAllow",
              "always_allow"):
        val = e.get(k)
        if isinstance(val, list) and any(
                str(x).strip() == "*" for x in val):
            return True
    return False


def _tool_allowlist_disabled(e) -> bool:
    if _any_false(e, "tool_allowlist_enabled",
                  "allowlist_enabled", "human_approval",
                  "require_confirmation"):
        return True
    return _bool(e.get("allow_client_tools")) is True


def _tenant_isolation_disabled(e) -> bool:
    if _any_false(e, "tenant_isolation",
                  "rag_tenant_isolation"):
        return True
    return _any_true(e, "trust_client_tenant",
                     "allow_cross_tenant")


def _raw_prompt_logging(e) -> bool:
    if _any_true(e, "log_raw_prompts", "raw_prompt_logging"):
        return True
    return _any_false(e, "redact_pii", "redact_logs")


def _training_on_user_data(e) -> bool:
    if _any_true(e, "train_on_user_data",
                 "allow_data_training",
                 "allow_data_retention"):
        return True
    return ("zero_data_retention" in e
            and _bool(e.get("zero_data_retention")) is False)


def _budgets_disabled(e) -> bool:
    if _any_false(e, "rate_limit_enabled",
                  "token_budget_enabled"):
        return True
    for k in ("max_tokens_per_request", "token_budget",
              "rate_limit"):
        if k in e:
            v = e.get(k)
            if v is None or v == 0 or (
                    isinstance(v, str)
                    and v.strip().lower() == "unlimited"):
                return True
    return False


def _unsafe_model_loading(e) -> bool:
    if _any_true(e, "trust_remote_code", "allow_pickle"):
        return True
    if "weights_only" in e and _bool(e.get("weights_only")) is False:
        return True
    if str(e.get("model_format") or "").strip().lower() in (
            "pickle", "pkl"):
        return True
    for k in ("model_path", "checkpoint_path", "weights_path"):
        val = e.get(k)
        if isinstance(val, str) and _UNSAFE_MODEL_EXT_RE.search(val):
            return True
    return False


def _stale_version(e) -> bool:
    if _any_true(e, "model_eol", "model_deprecated",
                 "prompt_version_stale", "model_version_stale"):
        return True
    for k in ("model_age_days", "prompt_age_days",
              "model_version_age_days",
              "prompt_version_age_days"):
        val = _num(e.get(k)) if k in e else None
        if val is not None and val > VERSION_STALE_DAYS:
            return True
    return False


def _tool_names(e) -> List[str]:
    names: List[str] = []
    for k in ("dangerous_tools", "tools", "tool_names"):
        val = e.get(k)
        if isinstance(val, list):
            for item in val[:200]:
                if isinstance(item, dict):
                    names.append(_norm(item.get("name")))
                elif isinstance(item, str):
                    names.append(_norm(item))
    return [n for n in names if n]


def _privileged_tool_sprawl(e) -> bool:
    for k in ("privileged_tool_count", "tool_count"):
        val = _num(e.get(k)) if k in e else None
        if val is not None and val > PRIVILEGED_TOOL_MAX:
            return True
    return len(_tool_names(e)) > PRIVILEGED_TOOL_MAX


def _dangerous_tools(e) -> bool:
    if _bool(e.get("dangerous_tools_reviewed")) is True:
        return False
    if _any_true(e, "dangerous_tool_enabled",
                 "exec_tool_enabled", "shell_tool_enabled"):
        return True
    if isinstance(e.get("dangerous_tools"), list) \
            and e["dangerous_tools"]:
        return True
    return any(n in _DANGEROUS_TOOL_NAMES
               for n in _tool_names(e))


def _unpinned_launcher(e) -> bool:
    if _bool(e.get("unpinned_mcp_launcher")) is True:
        return True
    cmd = str(_first(e, "mcp_command", "command",
                     "launcher_command") or "").strip().lower()
    args = [str(a) for a in (e.get("args") or [])] \
        if isinstance(e.get("args"), list) else []
    launcher = str(e.get("mcp_launcher") or "").strip()
    if launcher:
        parts = launcher.split()
        if parts and parts[0].lower() in ("npx", "uvx"):
            cmd, args = parts[0].lower(), parts[1:]
    if cmd in ("npx", "uvx") and args:
        pkg_args = [a for a in args if not a.startswith("-")]
        if pkg_args:
            pkg = pkg_args[0]
            if cmd == "npx" and not _PINNED_NPM_RE.match(pkg):
                return True
            if cmd == "uvx" and not _PINNED_PY_RE.match(pkg):
                return True
    return False


def _plaintext_remote_mcp(e) -> bool:
    if _any_false(e, "tls_enabled", "transport_encrypted"):
        return True
    for k in ("mcp_url", "endpoint", "url", "mcp_endpoint"):
        val = e.get(k)
        if isinstance(val, str):
            m = _CLEARTEXT_RE.search(val)
            if m and m.group(2).split(":")[0].lower() \
                    not in _LOOPBACK:
                return True
    return False


def _weak_retention(e) -> bool:
    for k in ("prompt_retention_days", "log_retention_days"):
        val = _num(e.get(k)) if k in e else None
        if val is not None and val > PROMPT_RETENTION_MAX_DAYS:
            return True
    for k in ("data_retention_days", "retention_days"):
        val = _num(e.get(k)) if k in e else None
        if val is not None and val > DATA_RETENTION_MAX_DAYS:
            return True
    return False


_BUNDLE_KEYS = {
    "ai_llm_mcp_corpus", "ai_llm_mcp_activity_aggregates",
    "ai_llm_mcp_baseline_snapshot",
    "ai_llm_mcp_current_snapshot",
    "activity_aggregates", "baseline_snapshot",
    "current_snapshot",
}


def _config_bad(e) -> bool:
    export = _first(e, "export", "nested_export",
                    "config_export", "agent_export",
                    "mcp_export", "deployment_export")
    if export is None or (isinstance(export, str)
                          and not export.strip()):
        return False
    if isinstance(export, dict):
        # Never let a nested export re-enter corpus routing.
        export = {k: v for k, v in export.items()
                  if k not in _BUNDLE_KEYS}
    from .ai_llm_mcp import analyze_ai_llm_mcp
    result = analyze_ai_llm_mcp(
        export, source=_name(e) or "ai-export")
    return any(f.severity in (Severity.CRITICAL, Severity.HIGH)
               for f in result.findings)


def _review_or_silent(e) -> bool:
    if _norm(e.get("criticality")) not in _PROD:
        return False
    if (_num(e.get("last_review_days_ago")) or 0) \
            > REVIEW_STALE_DAYS:
        return True
    silent = _num(_first(e, "last_activity_days_ago",
                         "last_agent_activity_days_ago"))
    return silent is not None and silent > SILENT_MAX_DAYS


# (predicate, discovery check, severity, title, remediation, cwe)
_RULES = [
    (_guardrails_disabled, "guardrails_disabled_prod_deployment",
     Severity.HIGH, "Guardrails disabled in prod deployment",
     "Enable layered input/output guardrails before exposing "
     "the deployment.", "CWE-693"),
    (_moderation_or_injection_disabled,
     "moderation_or_injection_defense_disabled_prod_deployment",
     Severity.HIGH,
     "Moderation or injection defense disabled in prod deployment",
     "Enable content moderation and prompt-injection defenses.",
     "CWE-693"),
    (_auth_disabled, "auth_disabled_prod_deployment",
     Severity.HIGH, "Auth disabled in prod deployment",
     "Require authentication on every LLM/MCP endpoint.",
     "CWE-306"),
    (_auto_approve, "auto_approve_prod_deployment",
     Severity.HIGH, "Auto-approve enabled in prod deployment",
     "Disable blanket tool auto-approval; require explicit "
     "approval for privileged tools.", "CWE-250"),
    (_tool_allowlist_disabled,
     "tool_allowlist_disabled_prod_deployment",
     Severity.HIGH,
     "Tool allowlist disabled in prod deployment",
     "Use a server-side tool allowlist and human approval for "
     "privileged execution.", "CWE-77"),
    (_tenant_isolation_disabled,
     "tenant_isolation_disabled_prod_deployment",
     Severity.HIGH,
     "Tenant isolation disabled in prod deployment",
     "Derive tenant filters from authenticated server-side "
     "identity claims.", "CWE-639"),
    (_raw_prompt_logging, "raw_prompt_logging_prod_deployment",
     Severity.MEDIUM, "Raw prompt logging in prod deployment",
     "Redact PII/secrets before logging; minimize retention.",
     "CWE-532"),
    (_training_on_user_data,
     "training_on_user_data_prod_deployment",
     Severity.MEDIUM,
     "Training on user data in prod deployment",
     "Disable training on user/enterprise data; enforce "
     "zero-data-retention boundaries.", "CWE-359"),
    (_budgets_disabled,
     "rate_or_token_budget_disabled_prod_deployment",
     Severity.MEDIUM,
     "Rate or token budget disabled in prod deployment",
     "Enforce per-user/key rate limits and token budgets.",
     "CWE-770"),
    (_unsafe_model_loading,
     "unsafe_model_loading_prod_deployment",
     Severity.HIGH, "Unsafe model loading in prod deployment",
     "Prefer safetensors/ONNX, weights_only=True, and disable "
     "trust_remote_code.", "CWE-502"),
    (_stale_version,
     "stale_model_or_prompt_version_prod_deployment",
     Severity.MEDIUM,
     "Stale model or prompt version in prod deployment",
     "Upgrade to a supported model/prompt version and re-run "
     "evals.", "CWE-1104"),
    (_privileged_tool_sprawl,
     "privileged_tool_sprawl_prod_deployment",
     Severity.MEDIUM,
     "Privileged tool sprawl in prod deployment",
     "Trim the tool surface to the least-privilege set the "
     "agent needs.", "CWE-250"),
    (_dangerous_tools, "dangerous_tools_prod_deployment",
     Severity.CRITICAL, "Dangerous tools in prod deployment",
     "Disable or sandbox execution/SQL/filesystem tools behind "
     "allowlists and human approval.", "CWE-78"),
    (_unpinned_launcher,
     "unpinned_mcp_launcher_prod_deployment",
     Severity.MEDIUM, "Unpinned MCP launcher in prod deployment",
     "Pin exact MCP package versions; disable auto-install.",
     "CWE-829"),
    (_plaintext_remote_mcp,
     "plaintext_remote_mcp_prod_deployment",
     Severity.HIGH, "Plaintext remote MCP in prod deployment",
     "Enforce HTTPS/WSS with certificate verification for "
     "remote MCP endpoints.", "CWE-319"),
    (_weak_retention, "weak_retention_prod_deployment",
     Severity.MEDIUM, "Weak retention in prod deployment",
     "Shorten prompt/log/data retention to the documented "
     "minimum.", "CWE-359"),
    (_config_bad, "config_indicator_prod_deployment",
     Severity.HIGH, "Config indicator in prod deployment",
     "Remediate the flagged AI/LLM/MCP configuration.",
     "CWE-693"),
]


def discover_ai_llm_mcp_corpus(corpus, *, events=()):
    """Corpus discovery over agent/model/MCP/RAG/guardrail
    deployment snapshots + activity aggregates
    (corpus-seeded offline, provided data only)."""
    deployments = _deployments(corpus)
    col = _Collector()
    for e in deployments:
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
                            evidence=f"deployment={name}",
                            remediation=remed, cwe=cwe)
            if "owner" in e and not str(e.get("owner") or "").strip():
                col.add(Severity.MEDIUM,
                        "discovery.ownerless_prod_deployment",
                        "Prod deployment has no owner", subject=name,
                        evidence=f"deployment={name}",
                        remediation="Assign owning team.",
                        cwe="CWE-862")
        if active and _norm(e.get("owner_status")) in _TERMINATED:
            col.add(Severity.MEDIUM,
                    "discovery.terminated_owner_active_deployment",
                    "Active deployment owned by terminated holder",
                    subject=name, evidence=f"deployment={name}",
                    remediation="Reassign; rotate credentials.",
                    cwe="CWE-613")
        if (_norm(e.get("status")) in _DECOMMISSIONED
                and _bool(e.get("enabled")) is True):
            col.add(Severity.HIGH,
                    "discovery.decommissioned_deployment_still_active",
                    "Decommissioned deployment still active",
                    subject=name, evidence=f"deployment={name}",
                    remediation="Disable, or un-archive.",
                    cwe="CWE-862")
        if _norm(e.get("criticality")) in _PROD:
            if (_num(e.get("last_review_days_ago")) or 0) \
                    > REVIEW_STALE_DAYS:
                col.add(Severity.MEDIUM,
                        "discovery.stale_review_critical_deployment",
                        "Stale review in critical deployment",
                        subject=name, evidence=f"deployment={name}",
                        remediation="Refresh AI security review.",
                        cwe="CWE-778")
            silent = _num(_first(
                e, "last_activity_days_ago",
                "last_agent_activity_days_ago"))
            if silent is not None and silent > SILENT_MAX_DAYS:
                col.add(Severity.HIGH,
                        "discovery.silent_critical_deployment",
                        "Silent critical deployment", subject=name,
                        evidence=f"deployment={name}",
                        remediation="Restore monitoring; account "
                                    "for deployment.",
                        cwe="CWE-778")
    ids = Counter(_id(e) for e in deployments if _id(e))
    for ident, count in ids.items():
        if count > 1:
            col.add(Severity.MEDIUM,
                    "discovery.duplicate_deployment_identity",
                    "Duplicate deployment identity", subject=ident,
                    evidence=f"identity={ident} count={count}",
                    remediation="Reconcile duplicate records.",
                    cwe="CWE-1059")
    by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in deployments:
        for fp in _fingerprints(e):
            by_fp[fp].append(e)
    for fp, holders in by_fp.items():
        names = sorted({_name(e) for e in holders if _name(e)})
        if len(names) > 1:
            col.add(Severity.HIGH,
                    "discovery.fingerprint_shared_"
                    "across_deployments",
                    "Secret or tool-policy fingerprint shared "
                    "across deployments",
                    subject=",".join(names),
                    evidence=f"deployments={','.join(names)}",
                    remediation="Per-deployment secret/tool-policy "
                                "separation; rotate shared "
                                "material.",
                    cwe="CWE-798")
            if (any(_is_prod(e) for e in holders)
                    and any(_is_nonprod(e) for e in holders)):
                col.add(Severity.HIGH,
                        "discovery.fingerprint_shared_prod_nonprod",
                        "Prod secret or tool-policy fingerprint "
                        "also in non-prod",
                        subject=",".join(names),
                        evidence=f"deployments={','.join(names)}",
                        remediation="Separate prod/non-prod "
                                    "secrets and tool policies.",
                        cwe="CWE-798")
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in deployments:
        if e.get("policy_group"):
            groups[str(e["policy_group"])].append(e)
    for group, members in groups.items():
        def _policy(m):
            return _bool(_first(m, "guardrails_required",
                                "guardrail_required",
                                "moderation_required"))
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
                                "Deployment policy drift outlier",
                                subject=_name(m),
                                evidence=f"deployment={_name(m)} "
                                         f"group={group}",
                                remediation="Re-apply group "
                                            "baseline.",
                                cwe="CWE-778")
    known = {_name(e) for e in deployments if _name(e)}
    for ev in _dicts(events)[:MAX_EVENTS]:
        target = str(_first(ev, "agent", "deployment",
                            "target", "agent_name",
                            "deployment_name") or "")
        status = _norm(ev.get("status"))
        if status in _FAILED:
            continue
        if target and target not in known and not any(
                target.lower().startswith(p)
                for p in KNOWN_SOURCE_PREFIXES):
            col.add(Severity.HIGH,
                    "discovery.activity_unknown_agent",
                    "Activity aggregate for unknown agent",
                    subject=target, evidence=f"agent={target}",
                    remediation="Register agent or revoke "
                                "access.", cwe="CWE-862")
        action = _norm(_first(ev, "action", "kind", "tool"))
        if action in PRIVILEGED_ACTIONS and status in _SUCCESS:
            col.add(Severity.HIGH,
                    "discovery.activity_privileged_tool_call_"
                    "aggregate",
                    "Privileged tool-call activity aggregate",
                    subject=target or action,
                    evidence=f"agent={target} action={action}",
                    remediation="Verify approval; scope "
                                "authority.", cwe="CWE-862")
    summary = {"deployments": len(deployments),
               "entities": len(deployments),
               "findings": len(col.findings),
               "intel_version": AI_LLM_MCP_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


# Differential: (predicate, diff check, severity, title,
# remediation, cwe).  Guardrails also covers moderation/
# injection-defense loss; dangerous-tool also covers sprawl.
_DIFF_RULES = [
    (lambda e: _guardrails_disabled(e)
     or _moderation_or_injection_disabled(e),
     "guardrails_disabled_appeared", Severity.HIGH,
     "Guardrails disabled", "Re-enable guardrails, moderation "
     "and injection defenses.", "CWE-693"),
    (_auth_disabled, "auth_removed", Severity.HIGH,
     "Auth removed", "Restore authentication.", "CWE-306"),
    (_auto_approve, "auto_approve_enabled", Severity.HIGH,
     "Auto-approve enabled",
     "Disable blanket tool auto-approval.", "CWE-250"),
    (_tool_allowlist_disabled, "tool_allowlist_removed",
     Severity.HIGH, "Tool allowlist removed",
     "Restore server-side allowlist and human approval.",
     "CWE-77"),
    (_tenant_isolation_disabled, "tenant_isolation_removed",
     Severity.HIGH, "Tenant isolation removed",
     "Restore server-side tenant isolation.", "CWE-639"),
    (_raw_prompt_logging, "raw_prompt_logging_enabled",
     Severity.MEDIUM, "Raw prompt logging enabled",
     "Redact before logging; minimize retention.", "CWE-532"),
    (_training_on_user_data, "training_on_user_data_enabled",
     Severity.MEDIUM, "Training on user data enabled",
     "Disable training on user data.", "CWE-359"),
    (_budgets_disabled, "rate_or_token_budget_removed",
     Severity.MEDIUM, "Rate or token budget removed",
     "Restore rate limits and token budgets.", "CWE-770"),
    (_unsafe_model_loading, "unsafe_model_loading_enabled",
     Severity.HIGH, "Unsafe model loading enabled",
     "Disable trust_remote_code/pickle loading.", "CWE-502"),
    (_stale_version, "stale_version_appeared",
     Severity.MEDIUM, "Model or prompt version became stale",
     "Upgrade to a supported version.", "CWE-1104"),
    (lambda e: _dangerous_tools(e)
     or _privileged_tool_sprawl(e),
     "dangerous_tool_added", Severity.CRITICAL,
     "Dangerous tool added",
     "Remove or sandbox the dangerous tool; trim sprawl.",
     "CWE-78"),
    (_unpinned_launcher, "unpinned_mcp_launcher_introduced",
     Severity.MEDIUM, "Unpinned MCP launcher introduced",
     "Pin exact MCP package versions.", "CWE-829"),
    (_plaintext_remote_mcp, "plaintext_remote_mcp_introduced",
     Severity.HIGH, "Plaintext remote MCP introduced",
     "Restore HTTPS/WSS transport.", "CWE-319"),
    (_weak_retention, "weak_retention_appeared",
     Severity.MEDIUM, "Weak retention appeared",
     "Shorten retention to the documented minimum.",
     "CWE-359"),
    (_config_bad, "config_indicator_appeared", Severity.HIGH,
     "Config indicator appeared",
     "Remediate the flagged configuration.", "CWE-693"),
    (_review_or_silent, "review_or_silence_regression",
     Severity.MEDIUM, "Review or silence regression",
     "Refresh review; restore monitoring.", "CWE-778"),
]


def analyze_ai_llm_mcp_differential(baseline, current):
    """Snapshot differential; regressions only."""
    base = {_id(e): e for e in _deployments(baseline) if _id(e)}
    cur_list = _deployments(current)
    cur = {_id(e): e for e in cur_list if _id(e)}
    col = _Collector()
    for ident, now in cur.items():
        before = base.get(ident)
        name = _name(now) or ident
        if before is None:
            col.add(Severity.HIGH,
                    "diff.new_shadow_agent_source",
                    "New shadow agent source", subject=name,
                    evidence=f"deployment={name}",
                    remediation="Register deployment or remove it.",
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
                        evidence=f"deployment={name}",
                        remediation=remed, cwe=cwe)
        if (str(before.get("owner") or "").strip()
                and "owner" in now
                and not str(now.get("owner") or "").strip()) or (
                _norm(before.get("owner_status")) not in _TERMINATED
                and _norm(now.get("owner_status")) in _TERMINATED):
            col.add(Severity.MEDIUM,
                    "diff.deployment_became_ownerless_or_terminated",
                    "Deployment became ownerless", subject=name,
                    evidence=f"deployment={name}",
                    remediation="Assign active owning team.",
                    cwe="CWE-862")
        if (_norm(now.get("status")) in _DECOMMISSIONED
                and _bool(now.get("enabled")) is True
                and not (_norm(before.get("status"))
                         in _DECOMMISSIONED
                         and _bool(before.get("enabled")) is True)):
            col.add(Severity.HIGH,
                    "diff.decommissioned_deployment_newly_active",
                    "Decommissioned deployment newly active",
                    subject=name, evidence=f"deployment={name}",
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
                    "Secret or tool-policy fingerprint newly shared",
                    subject=joined,
                    evidence=f"deployments={joined}",
                    remediation="Per-deployment separation; "
                                "rotate.",
                    cwe="CWE-798")
    summary = {"baseline": len(base), "current": len(cur),
               "findings": len(col.findings),
               "intel_version": AI_LLM_MCP_INTEL_VERSION,
               "checks": list(CHECK_IDS)}
    return col.findings, summary


discover_ai_corpus = discover_ai_llm_mcp_corpus
analyze_ai_differential = analyze_ai_llm_mcp_differential
