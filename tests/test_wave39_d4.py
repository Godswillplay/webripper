"""Wave 39 D4: ai_llm_mcp corpus discovery + differential.

Local fixtures only (provided agent/model/MCP/RAG/guardrail
deployment snapshots + agent/tool-call activity aggregates).
Discovery is corpus-seeded offline; aggregates are provided
data, never VERIFIED; no LLM, MCP server or network is
contacted and secret/tool-policy fingerprints are hashed
only, never shown.
"""
from __future__ import annotations

import copy

from app.ai_llm_mcp import (AiLlmMcpScanner,
                           analyze_ai_llm_mcp,
                           analyze_ai_llm_mcp_differential,
                           discover_ai_llm_mcp_corpus)
from app.check_catalog import list_checks
from app.lane_depth import LANE_DEPTH
from app.models import RipReport, RipperSettings

_FP = "fp-secret-" + "39" * 16
_BAD_EXPORT = {"auth_required": False, "tenant_isolation": False}


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _deployment(name, **over):
    deployment = {
        "deployment": name, "deployment_id": f"id-{name}",
        "environment": "standard", "criticality": "standard",
        "status": "active", "owner": "ai-platform-team",
        "owner_status": "active", "enabled": True,
        "guardrails_enabled": True,
        "moderation_enabled": True,
        "prompt_injection_defense": True,
        "auth_required": True, "anonymous_access": False,
        "auto_approve": False, "autoApprove": [],
        "tool_allowlist_enabled": True,
        "allow_client_tools": False, "human_approval": True,
        "tenant_isolation": True,
        "trust_client_tenant": False,
        "log_raw_prompts": False, "redact_pii": True,
        "train_on_user_data": False,
        "zero_data_retention": True,
        "rate_limit_enabled": True,
        "token_budget": 100000,
        "max_tokens_per_request": 4096,
        "trust_remote_code": False, "allow_pickle": False,
        "weights_only": True,
        "model_path": "models/model.safetensors",
        "model_age_days": 30, "prompt_age_days": 30,
        "privileged_tool_count": 2,
        "dangerous_tools": [],
        "tools": [{"name": "search_docs"}],
        "mcp_command": "npx",
        "args": ["@example/mcp-docs@1.2.3"],
        "mcp_url": "https://mcp.example.com/sse",
        "prompt_retention_days": 30,
        "data_retention_days": 90,
        "guardrails_required": True,
        "last_review_days_ago": 30, "last_activity_days_ago": 0,
        "secret_fingerprints": [f"fp-{name}-" + "39" * 8],
        "tool_policy_fingerprints": [f"tp-{name}-" + "39" * 8],
    }
    deployment.update(over)
    return deployment


def _bad_corpus():
    prod = {"environment": "production"}
    systems = [
        _deployment("no-guardrails", guardrails_enabled=False,
                    **prod),
        _deployment("no-moderation", moderation_enabled=False,
                    **prod),
        _deployment("no-auth", auth_required=False, **prod),
        _deployment("auto-approve", auto_approve=True, **prod),
        _deployment("no-allowlist",
                    tool_allowlist_enabled=False, **prod),
        _deployment("no-tenant", tenant_isolation=False,
                    **prod),
        _deployment("raw-logs", log_raw_prompts=True, **prod),
        _deployment("training", train_on_user_data=True,
                    **prod),
        _deployment("no-budget", rate_limit_enabled=False,
                    **prod),
        _deployment("remote-code", trust_remote_code=True,
                    **prod),
        _deployment("stale-model", model_age_days=500, **prod),
        _deployment("tool-sprawl", privileged_tool_count=25,
                    **prod),
        _deployment("dangerous", dangerous_tools=["run_command"],
                    **prod),
        _deployment("unpinned", args=["-y", "@example/mcp"],
                    **prod),
        _deployment("plaintext",
                    mcp_url="http://mcp.corp.example/sse",
                    **prod),
        _deployment("long-retention", prompt_retention_days=365,
                    **prod),
        _deployment("badexport", export=dict(_BAD_EXPORT),
                    **prod),
        _deployment("key-prod", secret_fingerprints=[_FP],
                    **prod),
        _deployment("key-lab", environment="lab",
                    secret_fingerprints=[_FP]),
        _deployment("ownerless", owner="", **prod),
        _deployment("legacy-owner", owner_status="terminated"),
        _deployment("retired", status="decommissioned",
                    enabled=True),
        _deployment("dup-a", deployment_id="id-duplicate"),
        _deployment("dup-b", deployment_id="id-duplicate"),
        _deployment("stale-review", criticality="critical",
                    last_review_days_ago=500),
        _deployment("silent", criticality="critical",
                    last_activity_days_ago=120),
    ]
    for i in range(4):
        systems.append(_deployment(
            f"drift-{i}", policy_group="acme-ai",
            guardrails_required=(i != 0)))
    events = [
        {"agent": "ghost-agent", "status": "success",
         "action": "chat"},
        {"agent": "no-guardrails", "status": "success",
         "action": "execute_shell"},
    ]
    return systems, events


_DISCOVERY_EXPECTED = {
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
}


def _diff_pair():
    base = [_deployment("main", environment="production",
                        criticality="critical"),
            _deployment("peer",
                        secret_fingerprints=["fp-peer-" + "22" * 8]),
            _deployment("gone-owner"),
            _deployment("retired2")]
    cur = copy.deepcopy(base)
    cur[0].update(
        guardrails_enabled=False, moderation_enabled=False,
        auth_required=False, auto_approve=True,
        tool_allowlist_enabled=False, tenant_isolation=False,
        log_raw_prompts=True, train_on_user_data=True,
        rate_limit_enabled=False, trust_remote_code=True,
        model_age_days=500, privileged_tool_count=25,
        dangerous_tools=["run_command"],
        args=["-y", "@example/mcp"],
        mcp_url="http://mcp.corp.example/sse",
        prompt_retention_days=365,
        last_review_days_ago=500,
        export=dict(_BAD_EXPORT),
        secret_fingerprints=["fp-shared-" + "33" * 8])
    cur[1]["secret_fingerprints"] = ["fp-shared-" + "33" * 8]
    cur[2]["owner"] = ""
    cur[3].update(status="decommissioned", enabled=True)
    cur.append(_deployment("shadow-new"))
    return base, cur


_DIFF_EXPECTED = {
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
}


def test_discovery_finds_all():
    systems, events = _bad_corpus()
    findings, summary = discover_ai_llm_mcp_corpus(
        systems, events=events)
    assert _DISCOVERY_EXPECTED <= _ids(findings), (
        _DISCOVERY_EXPECTED - _ids(findings))
    assert summary["deployments"] == len(systems)
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)
    assert _FP not in str([f.evidence for f in findings])
    assert _FP not in str([f.description for f in findings])


def test_differential_finds_all():
    base, cur = _diff_pair()
    findings, _ = analyze_ai_llm_mcp_differential(base, cur)
    assert _DIFF_EXPECTED <= _ids(findings), (
        _DIFF_EXPECTED - _ids(findings))
    assert all(f.confidence == "POSSIBLE" for f in findings)
    assert all(f.tier == "observed" for f in findings)


def test_clean_corpus_silent():
    systems = [_deployment(f"clean-{i}",
                           environment="production",
                           policy_group="acme-ai")
               for i in range(4)]
    findings, _ = discover_ai_llm_mcp_corpus(systems, events=[
        {"agent": "clean-0", "status": "success",
         "action": "chat"},
        {"agent": "ghost", "status": "failed",
         "action": "execute_shell"}])
    assert findings == []


def test_nonprod_and_partial_traps_silent():
    systems = [_deployment("lab-bad", environment="lab",
                           guardrails_enabled=False,
                           auth_required=False),
               {"deployment": "partial",
                "environment": "production"}]
    findings, _ = discover_ai_llm_mcp_corpus(systems)
    assert findings == []


def test_identical_and_improvement_diff_silent():
    base, cur = _diff_pair()
    findings, _ = analyze_ai_llm_mcp_differential(base, base)
    assert findings == []
    findings, _ = analyze_ai_llm_mcp_differential(cur, base)
    assert not (_DIFF_EXPECTED & _ids(findings))


def test_bundle_routing_and_scanner():
    systems, events = _bad_corpus()
    result = analyze_ai_llm_mcp({
        "auth_required": False,
        "ai_llm_mcp_corpus": systems,
        "ai_llm_mcp_activity_aggregates": events})
    # Base finding untouched, discovery additive.
    assert "ai_llm_mcp.llm_unauthenticated_endpoint" in \
        _ids(result.findings)
    assert _DISCOVERY_EXPECTED <= _ids(result.findings)
    assert result.metadata["summary"]["discovery"][
        "deployments"] == len(systems)
    base, cur = _diff_pair()
    result = analyze_ai_llm_mcp(
        {}, ai_llm_mcp_baseline_snapshot=base,
        ai_llm_mcp_current_snapshot=cur)
    assert _DIFF_EXPECTED <= _ids(result.findings)
    assert result.metadata["summary"]["differential"][
        "current"] == len(cur)
    scanner = AiLlmMcpScanner(RipReport(), RipperSettings())
    assert scanner.name == "ai_llm_mcp"


def test_catalog_and_depth():
    assert len(list_checks()) == 2862  # Wave40 counterfactual D4 (+48)
    lane = LANE_DEPTH["ai_llm_mcp"]
    assert lane.rating == "D4"
    assert lane.gt_planted == 104
    checks = [c for c in list_checks()
              if c.lane == "ai_llm_mcp"]
    assert _DISCOVERY_EXPECTED | _DIFF_EXPECTED <= {
        c.id for c in checks}
