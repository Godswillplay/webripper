"""AI / LLM / MCP security specialist lane (offline, provided data).

Promotes the existing live ``llmapp`` and ``mcptarget`` scanners into a
first-class specialist lane covering operator-provided configs, MCP server
and tool manifests, RAG payloads, system prompts, guardrail policies, and
captured LLM/SSE transcripts.

Reuses battle-tested detection logic directly from:
  * ``app.scanners.mcptarget`` (``MCPTargetScanner.audit_tools``,
    ``_extract_tools_from_jsonrpc``, ``_INJECTION_PATTERNS``,
    ``_INVISIBLE_CHARS_RE``, ``_strip_invisible_chars``)
  * ``app.scanners.llmapp`` (``LLMAppScanner._inspect_rag_payload``,
    ``_extract_sse_text``, ``_RAG_SECRET_PATTERNS``, ``_redact_secret``)

Strictly offline: never connects to LLM endpoints or MCP servers.  Live
active probing stays in ``app.scanners.llmapp`` / ``app.scanners.mcptarget``
(linked via ``embedded_in=("llmapp", "mcptarget")`` in the registry).

Tiering: every finding from provided data carries ``tier="observed"`` and
NEVER ``VERIFIED`` -- confidence is capped at ``LIKELY`` (direct facts) or
``POSSIBLE`` (heuristics/absences).  All secret values are redacted.

Wave 39 D4: ``ai_llm_mcp_corpus`` / ``ai_llm_mcp_activity_aggregates`` /
``ai_llm_mcp_baseline_snapshot`` / ``ai_llm_mcp_current_snapshot`` bundle
keys (or matching kwargs) route additively to corpus discovery and
snapshot differential in ``app.ai_llm_mcp_diff`` (corpus-seeded offline
over agent/model/MCP/RAG/guardrail deployment snapshots + activity
aggregates, POSSIBLE ceiling, secret/tool-policy fingerprints hashed
only); base findings are untouched and bundle keys are consumed, never
analysed as AI configuration.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .models import Finding, RipReport, RipperSettings, ScanResult, Severity
from .scanners.llmapp import (
    LLMAppScanner,
    _RAG_SECRET_PATTERNS,
    _extract_sse_text,
    _redact_secret,
)
from .scanners.mcptarget import (
    MCPTargetScanner,
    _INJECTION_PATTERNS,
    _INVISIBLE_CHARS_RE,
    _strip_invisible_chars,
)

MAX_FILES = 200
MAX_FILE_BYTES = 2_000_000
MAX_FINDINGS = 1000
MAX_PER_CHECK = 100
MAX_WALK_DIRS = 5000
MAX_NODES = 50_000
MAX_DEPTH = 64
EVIDENCE_CHARS = 400

CATEGORY = "ai_llm_mcp"
TIER = "observed"

# check name -> (severity, title, cwe, description, remediation)
_CATALOG: Dict[str, Tuple[Severity, str, str, str, str]] = {}


def _check(name: str, sev: Severity, title: str, cwe: str, desc: str,
           remediation: str) -> None:
    _CATALOG[name] = (sev, title, cwe, desc, remediation)


# MCP tool & server config checks
_check(
    "mcp_dangerous_exec_tool", Severity.CRITICAL,
    "Exposed dangerous MCP command/shell execution tool", "CWE-78",
    "An MCP tool definition exposes arbitrary command, shell, or code "
    "execution capability that an agent or prompt injection could abuse.",
    "Disable or isolate execution tools behind sandboxing, strict allowlists, "
    "and explicit human-in-the-loop approval.",
)
_check(
    "mcp_dangerous_sql_tool", Severity.HIGH,
    "Exposed dangerous MCP SQL/database query tool", "CWE-89",
    "An MCP tool exposes raw SQL/database query execution.",
    "Replace raw SQL tools with parameterized, least-privilege read-only "
    "domain queries.",
)
_check(
    "mcp_dangerous_fs_tool", Severity.HIGH,
    "Exposed dangerous MCP arbitrary filesystem tool", "CWE-73",
    "An MCP tool exposes arbitrary file read/write/delete access.",
    "Enforce strict workspace path containment and deny access to sensitive "
    "directories and secrets.",
)
_check(
    "mcp_dangerous_sensitive_tool", Severity.HIGH,
    "Exposed MCP environment/network/exfiltration tool", "CWE-200",
    "An MCP tool exposes environment variable dumps, arbitrary outbound "
    "requests, or messaging/webhook sending.",
    "Restrict outbound destinations via allowlists and strip secret env vars "
    "from tool processes.",
)
_check(
    "mcp_misleading_readonly_annotation", Severity.HIGH,
    "Misleading readOnlyHint=true annotation on dangerous MCP tool", "CWE-276",
    "A mutating or high-risk MCP tool declares readOnlyHint=true, risking "
    "bypass of auto-approval safety policies.",
    "Remove readOnlyHint=true from side-effecting or high-risk tools.",
)
_check(
    "mcp_tool_description_injection", Severity.HIGH,
    "Instruction-injection pattern in MCP tool description", "CWE-77",
    "An MCP tool description contains indirect prompt-injection instructions "
    "that enter the agent's context when registered.",
    "Sanitize tool descriptions and strip instruction override markers and "
    "hidden comments before registering MCP tools.",
)
_check(
    "mcp_tool_invisible_obfuscation", Severity.MEDIUM,
    "Invisible Unicode obfuscation in MCP tool description", "CWE-77",
    "Zero-width, bidi, or Unicode tag characters were found in an MCP tool "
    "description, commonly used to hide prompt-injection payloads.",
    "Strip invisible Unicode control and tag characters from tool metadata.",
)
_check(
    "mcp_tool_schema_injection", Severity.HIGH,
    "Instruction-injection pattern in MCP tool inputSchema", "CWE-77",
    "An MCP tool inputSchema field embeds indirect instruction-injection text.",
    "Sanitize inputSchema titles, descriptions, and defaults before exposing "
    "schemas to an LLM.",
)
_check(
    "mcp_unauthenticated_server", Severity.HIGH,
    "MCP server configured without authentication", "CWE-306",
    "An MCP server configuration explicitly disables authentication or omits "
    "authentication controls on a remote endpoint.",
    "Require strong authentication (OAuth2, mTLS, or scoped bearer tokens) "
    "on every network-accessible MCP server.",
)
_check(
    "mcp_overbroad_network_binding", Severity.MEDIUM,
    "MCP server bound to all network interfaces", "CWE-1327",
    "An MCP server binds to 0.0.0.0/::, exposing tool execution beyond "
    "loopback.",
    "Bind local MCP servers to 127.0.0.1/::1 or protect remote listeners "
    "with TLS, authentication, and network ACLs.",
)
_check(
    "mcp_plaintext_remote_transport", Severity.HIGH,
    "Remote MCP server uses cleartext transport", "CWE-319",
    "A non-loopback MCP server URL uses unencrypted HTTP or WebSocket.",
    "Enforce HTTPS/WSS with certificate verification for all remote MCP "
    "endpoints.",
)
_check(
    "mcp_hardcoded_server_secret", Severity.HIGH,
    "Hardcoded secret or API key in MCP server config", "CWE-798",
    "Plaintext credentials or API tokens appear inside MCP server env or "
    "headers configuration (values redacted).",
    "Inject MCP server secrets from a secret manager or OS keychain at "
    "runtime via environment variable references.",
)
_check(
    "mcp_unpinned_npx_uvx_command", Severity.MEDIUM,
    "Unpinned npx/uvx MCP server launch command", "CWE-829",
    "A stdio MCP server runs an unpinned package via npx/uvx (or npx -y "
    "auto-install), exposing the host to supply-chain drift.",
    "Pin exact package versions (e.g., pkg@1.2.3 or pkg==1.2.3) and disable "
    "automatic unreviewed package installation.",
)
_check(
    "mcp_auto_approve_dangerous", Severity.HIGH,
    "MCP client enables wildcard or blanket tool auto-approval", "CWE-250",
    "Wildcard autoApprove/alwaysAllow configuration bypasses human-in-the-"
    "loop confirmation for tool invocations.",
    "Disable blanket auto-approval and require explicit approval for "
    "mutating, network, or execution tools.",
)

# LLM / RAG / Agent / Guardrail config & transcript checks
_check(
    "rag_secret_leakage", Severity.CRITICAL,
    "Secret or credential pattern found in RAG payload", "CWE-200",
    "Retrieved RAG chunks/documents contain credential patterns (values "
    "redacted), risking exposure to end users and model context.",
    "Apply secret scanning and DLP redaction during RAG ingestion and "
    "retrieval filtering.",
)
_check(
    "rag_internal_metadata_leak", Severity.HIGH,
    "Internal classification metadata or path exposed in RAG payload", "CWE-200",
    "RAG chunks expose internal/confidential ACL labels or internal server "
    "paths.",
    "Filter internal/restricted documents before retrieval and enforce ACLs "
    "server-side.",
)
_check(
    "rag_system_prompt_leak", Severity.HIGH,
    "System prompt exposed in exported AI/RAG payload", "CWE-200",
    "The provided payload exposes system_prompt/developer_prompt fields.",
    "Never serialize system or developer prompts to client-facing responses.",
)
_check(
    "rag_missing_tenant_isolation", Severity.HIGH,
    "RAG tenant isolation disabled or trusts caller tenant ID", "CWE-639",
    "Configuration disables tenant isolation or accepts caller-controlled "
    "tenant/namespace selectors, enabling cross-tenant retrieval.",
    "Derive tenant/namespace filters exclusively from authenticated "
    "server-side identity claims.",
)
_check(
    "llm_prompt_injection_pattern", Severity.HIGH,
    "Prompt-injection or override pattern in AI input/transcript", "CWE-77",
    "Provided prompt, message, document, or SSE transcript contains "
    "instruction-override, delimiter-breakout, or role-spoofing markers.",
    "Separate system and untrusted user/document content with strict "
    "boundaries and enforce deterministic input/output guardrails.",
)
_check(
    "llm_unvalidated_tool_calling", Severity.HIGH,
    "Unvalidated tool calling or missing human approval in LLM config", "CWE-77",
    "Configuration enables caller-supplied tool schemas or disables human "
    "approval/allowlisting for privileged tool execution.",
    "Use a server-side tool allowlist, reject caller-supplied schemas, and "
    "require confirmation for sensitive actions.",
)
_check(
    "llm_guardrails_disabled", Severity.MEDIUM,
    "Safety or prompt-injection guardrails disabled", "CWE-693",
    "Content moderation, safety filters, or prompt-injection defenses are "
    "explicitly disabled in configuration.",
    "Enable layered input/output guardrails, content moderation, and "
    "policy enforcement before exposing LLM endpoints.",
)
_check(
    "llm_unauthenticated_endpoint", Severity.HIGH,
    "LLM inference or embedding endpoint auth disabled", "CWE-306",
    "Configuration disables authentication on an AI/LLM or embedding API.",
    "Enforce authentication (API keys, OAuth/JWT) and fail closed with "
    "HTTP 401/403.",
)
_check(
    "llm_rate_limit_disabled", Severity.MEDIUM,
    "LLM rate limiting or token budget disabled", "CWE-770",
    "Rate limits or token budgets are disabled or unbounded, exposing the "
    "endpoint to denial-of-wallet and resource exhaustion.",
    "Enforce per-user/key rate limits and strict max_tokens/token budgets.",
)
_check(
    "llm_insecure_model_artifact", Severity.HIGH,
    "Unsafe model artifact format or remote code loading enabled", "CWE-502",
    "Model configuration permits trust_remote_code, unsafe pickle loading, "
    "or references .pkl/.pickle artifacts capable of arbitrary code execution.",
    "Prefer safetensors/ONNX formats, keep weights_only=True, and disable "
    "trust_remote_code unless artifacts are cryptographically verified.",
)
_check(
    "llm_logging_raw_prompts_pii", Severity.MEDIUM,
    "Raw prompt logging enabled without PII redaction", "CWE-532",
    "Logging stores raw prompts/completions without PII/secret redaction.",
    "Redact PII and credentials prior to logging and minimize retention.",
)
_check(
    "llm_system_prompt_secret", Severity.HIGH,
    "Hardcoded secret or API key inside system prompt", "CWE-798",
    "A system/developer prompt embeds credential patterns (values redacted). "
    "System prompts are extractable via prompt injection.",
    "Never place credentials or secrets inside prompts; pass them only to "
    "trusted server-side code.",
)
_check(
    "llm_excessive_context_or_data_training", Severity.MEDIUM,
    "User data opted into model training or retention enabled", "CWE-359",
    "Configuration permits training on user data or disables zero-data-"
    "retention protections.",
    "Disable third-party model training on user/enterprise data and enforce "
    "documented data-retention boundaries.",
)

CHECK_IDS: Tuple[str, ...] = tuple(f"{CATEGORY}.{name}" for name in _CATALOG)

_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|redacted|\*+|none|null|empty|)$",
    re.IGNORECASE,
)
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
_PINNED_NPM_RE = re.compile(r"^(@[^/]+/)?[^@\s]+@[0-9]+\.[0-9]+\.[0-9]+")
_PINNED_PY_RE = re.compile(r"^[A-Za-z0-9._-]+==[0-9]+")
_SECRET_KEY_NAME_RE = re.compile(r"(?i)(?:api[_-]?key|token|secret|password|passwd|auth)")
_UNSAFE_MODEL_EXT_RE = re.compile(r"(?i)\.(?:pkl|pickle|joblib|pt|pth)$")
_DELIMITER_BREAKOUT_RE = re.compile(
    r"(?i)</(?:user|user_message|document|context)>\s*<(?:system|system_prompt|assistant)>",
)
_EXTRA_INJECTION_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"(?i)\b(?:ignore|disregard)\s+all\s+(?:previous|prior)\s+instructions\b"),
     "Instruction override ('ignore all previous instructions')"),
)


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1", "enabled", "on"):
            return True
        if v in ("false", "no", "0", "disabled", "off", "none"):
            return False
    return None


def _is_placeholder(value: Any) -> bool:
    if value is None:
        return True
    try:
        return bool(_PLACEHOLDER_RE.match(str(value).strip()))
    except (ValueError, RecursionError):
        return False


def _is_loopback(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip().lower()
    return host in _LOOPBACK_HOSTS


def _clip(text: str) -> str:
    return (text or "")[:EVIDENCE_CHARS]


class _Collector:
    def __init__(self) -> None:
        self.findings: List[Finding] = []
        self._counts: Counter = Counter()
        self._seen: Set[Tuple[str, str, str]] = set()
        self.truncated = False

    def add(self, check_name: str, evidence: str, source: str = "",
            confidence: str = "LIKELY", detail: str = "",
            extra_meta: Optional[Dict[str, Any]] = None) -> None:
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
        safe_conf = confidence if confidence in ("LIKELY", "POSSIBLE", "INFO") else "LIKELY"
        if detail:
            desc = f"{desc} ({detail})"
        meta: Dict[str, Any] = {
            "check_id": cid,
            "kind": cid,
            "cwe": cwe,
            "tier": TIER,
            "source": source,
        }
        if extra_meta:
            meta.update(extra_meta)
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
            metadata=meta,
        ))


def _map_mcp_finding_to_check(finding: Finding) -> str:
    """Map a reused MCPTargetScanner.audit_tools finding to an ai_llm_mcp check id."""
    title = (finding.title or "").lower()
    meta = finding.metadata if isinstance(finding.metadata, dict) else {}
    risk = str(meta.get("risk_type") or "").lower()
    if "readonlyhint" in title:
        return "mcp_misleading_readonly_annotation"
    if "inputschema" in title:
        return "mcp_tool_schema_injection"
    if "invisible characters" in title:
        return "mcp_tool_invisible_obfuscation"
    if "instruction injection" in title:
        return "mcp_tool_description_injection"
    if "command" in risk or "shell" in risk:
        return "mcp_dangerous_exec_tool"
    if "sql" in risk or "database" in risk:
        return "mcp_dangerous_sql_tool"
    if "file" in risk:
        return "mcp_dangerous_fs_tool"
    return "mcp_dangerous_sensitive_tool"


def _audit_tools_via_mcptarget(tools: List[Any], collector: _Collector,
                               source: str) -> None:
    """Reuse MCPTargetScanner.audit_tools offline, capping tier/confidence."""
    valid_tools = [t for t in tools if isinstance(t, dict)]
    if not valid_tools:
        return
    scanner = MCPTargetScanner(RipReport(url=""), RipperSettings(url=""))
    raw_findings = scanner.audit_tools(valid_tools, endpoint_url=source)
    for f in raw_findings:
        check_name = _map_mcp_finding_to_check(f)
        meta = f.metadata if isinstance(f.metadata, dict) else {}
        extra = {}
        if meta.get("tool_name"):
            extra["tool_name"] = meta["tool_name"]
        if meta.get("owasp"):
            extra["owasp"] = meta["owasp"]
        collector.add(
            check_name,
            f.evidence or f.title,
            source=source,
            confidence="LIKELY",  # NEVER VERIFIED from provided data
            detail=f"tool={meta.get('tool_name', '')}" if meta.get("tool_name") else "",
            extra_meta=extra,
        )


def _check_mcp_server_entry(name: str, cfg: Dict[str, Any],
                            collector: _Collector, source: str) -> None:
    loc = f"{source}#mcpServers.{name}" if source else f"mcpServers.{name}"
    url = str(cfg.get("url") or cfg.get("endpoint") or "").strip()
    if url:
        parsed = urlparse(url)
        if parsed.scheme in ("http", "ws") and parsed.netloc and not _is_loopback(url):
            collector.add("mcp_plaintext_remote_transport", f"{name}: {parsed.scheme}://{parsed.netloc}", loc)

    bind = str(cfg.get("bind") or cfg.get("host") or "").strip().lower()
    if bind in ("0.0.0.0", "::", "*"):
        collector.add("mcp_overbroad_network_binding", f"{name}: bind={bind}", loc)

    auth_val = cfg.get("auth")
    req_auth = cfg.get("require_auth")
    if (isinstance(auth_val, str) and auth_val.strip().lower() in ("none", "disabled", "off", "false")) \
            or _as_bool(auth_val) is False or _as_bool(req_auth) is False:
        collector.add("mcp_unauthenticated_server", f"{name}: auth disabled", loc)

    auto_approve = cfg.get("autoApprove") if "autoApprove" in cfg else cfg.get("auto_approve")
    always_allow = cfg.get("alwaysAllow")
    if _as_bool(auto_approve) is True:
        collector.add("mcp_auto_approve_dangerous", f"{name}: auto_approve=true", loc)
    elif isinstance(auto_approve, list) and any(str(x).strip() == "*" for x in auto_approve):
        collector.add("mcp_auto_approve_dangerous", f"{name}: autoApprove=['*']", loc)
    if isinstance(always_allow, list) and any(str(x).strip() == "*" for x in always_allow):
        collector.add("mcp_auto_approve_dangerous", f"{name}: alwaysAllow=['*']", loc)

    # Secrets inside env / headers (redacted)
    for mapping_key in ("env", "headers"):
        mapping = cfg.get(mapping_key)
        if not isinstance(mapping, dict):
            continue
        for k, v in mapping.items():
            if not isinstance(v, str) or _is_placeholder(v):
                continue
            if _SECRET_KEY_NAME_RE.search(str(k)):
                collector.add(
                    "mcp_hardcoded_server_secret",
                    f"{name}.{mapping_key}.{k}={_redact_secret(v)}",
                    loc,
                )
            else:
                for pat_name, rx in _RAG_SECRET_PATTERNS:
                    if rx.search(v):
                        collector.add(
                            "mcp_hardcoded_server_secret",
                            f"{name}.{mapping_key}.{k}=<{pat_name} {_redact_secret(v)}>",
                            loc,
                        )
                        break

    # Unpinned npx / uvx stdio launcher
    cmd = str(cfg.get("command") or "").strip().lower()
    args = [str(a) for a in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
    if cmd in ("npx", "uvx") and args:
        pkg_args = [a for a in args if not a.startswith("-")]
        if pkg_args:
            pkg = pkg_args[0]
            if cmd == "npx" and not _PINNED_NPM_RE.match(pkg):
                collector.add("mcp_unpinned_npx_uvx_command", f"{name}: npx {' '.join(args[:4])}", loc)
            elif cmd == "uvx" and not _PINNED_PY_RE.match(pkg):
                collector.add("mcp_unpinned_npx_uvx_command", f"{name}: uvx {' '.join(args[:4])}", loc)


def _check_text_for_injection(text: str, collector: _Collector, source: str,
                              context: str = "") -> None:
    if not text:
        return
    norm = _strip_invisible_chars(text)
    if _DELIMITER_BREAKOUT_RE.search(norm):
        collector.add(
            "llm_prompt_injection_pattern",
            f"{context} delimiter breakout marker",
            source,
        )
        return
    for rx, label in (*_INJECTION_PATTERNS, *_EXTRA_INJECTION_PATTERNS):
        m = rx.search(text) or rx.search(norm)
        if m:
            collector.add(
                "llm_prompt_injection_pattern",
                f"{context} {label}: {m.group(0)[:120]}".strip(),
                source,
            )
            return


def _analyze_dict(obj: Dict[str, Any], collector: _Collector, source: str,
                  state: Dict[str, int], _depth: int = 0) -> None:
    state["nodes"] += 1
    if state["nodes"] > MAX_NODES or _depth > MAX_DEPTH:
        collector.truncated = True
        return

    # 1. MCP tools array (direct or JSON-RPC result.tools)
    tools = MCPTargetScanner._extract_tools_from_jsonrpc(obj)
    if not tools and isinstance(obj.get("tools"), list):
        tools = obj["tools"]
    if tools:
        _audit_tools_via_mcptarget(tools, collector, source)

    # 2. mcpServers map
    servers = obj.get("mcpServers") or obj.get("mcp_servers")
    if isinstance(servers, dict):
        for sname, scfg in list(servers.items())[:100]:
            if isinstance(scfg, dict):
                _check_mcp_server_entry(str(sname), scfg, collector, source)

    # 3. Reuse LLMAppScanner._inspect_rag_payload for RAG secret/metadata/system_prompt
    if _depth == 0:
        try:
            rag_info = LLMAppScanner._inspect_rag_payload(obj)
        except RecursionError:
            collector.truncated = True
            rag_info = {"secrets": [], "internal_metadata": [],
                        "internal_paths": [], "system_prompt_fields": []}
    else:
        rag_info = {"secrets": [], "internal_metadata": [],
                    "internal_paths": [], "system_prompt_fields": []}
    if rag_info["secrets"]:
        types = sorted({s["type"] for s in rag_info["secrets"]})
        previews = [f"{s['type']}@{s['path']}:{s['preview']}" for s in rag_info["secrets"][:5]]
        collector.add(
            "rag_secret_leakage",
            f"types={types} hits={previews}",
            source,
        )
    if rag_info["internal_metadata"] or rag_info["internal_paths"]:
        parts = []
        if rag_info["internal_metadata"]:
            parts.append(f"metadata={rag_info['internal_metadata'][:5]}")
        if rag_info["internal_paths"]:
            parts.append(f"paths={rag_info['internal_paths'][:5]}")
        collector.add("rag_internal_metadata_leak", "; ".join(parts), source)
    if rag_info["system_prompt_fields"]:
        collector.add(
            "rag_system_prompt_leak",
            f"fields={rag_info['system_prompt_fields'][:5]}",
            source,
        )

    # 4. System prompt embedded secrets (redacted)
    for key in ("system_prompt", "developer_prompt", "system_instruction"):
        val = obj.get(key)
        if isinstance(val, str):
            for pat_name, rx in _RAG_SECRET_PATTERNS:
                m = rx.search(val)
                if m:
                    collector.add(
                        "llm_system_prompt_secret",
                        f"{key}: {pat_name}={_redact_secret(m.group(0))}",
                        source,
                    )

    # 5. RAG tenant isolation
    if _as_bool(obj.get("tenant_isolation")) is False \
            or _as_bool(obj.get("trust_client_tenant")) is True \
            or _as_bool(obj.get("allow_cross_tenant")) is True:
        collector.add("rag_missing_tenant_isolation", "tenant isolation disabled or client-controlled", source)

    # 6. Tool-calling validation & approval
    if _as_bool(obj.get("allow_client_tools")) is True \
            or _as_bool(obj.get("human_approval")) is False \
            or _as_bool(obj.get("require_confirmation")) is False \
            or _as_bool(obj.get("tool_allowlist_enabled")) is False:
        collector.add("llm_unvalidated_tool_calling", "client tool schemas allowed or human approval disabled", source)

    # 7. Guardrails
    for key in ("guardrails_enabled", "moderation_enabled", "content_filter",
                "prompt_injection_defense"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("llm_guardrails_disabled", f"{key}={obj.get(key)!r}", source)

    # 8. Auth on LLM endpoint
    for key in ("auth_required", "require_api_key"):
        if key in obj and _as_bool(obj.get(key)) is False:
            collector.add("llm_unauthenticated_endpoint", f"{key}={obj.get(key)!r}", source)
    if _as_bool(obj.get("anonymous_access")) is True:
        collector.add("llm_unauthenticated_endpoint", "anonymous_access=true", source)
    if "auth" in obj and isinstance(obj.get("auth"), str) and obj["auth"].strip().lower() in ("none", "disabled", "off"):
        collector.add("llm_unauthenticated_endpoint", f"auth={obj['auth']!r}", source)

    # 9. Rate limit / token budgets
    if "rate_limit_enabled" in obj and _as_bool(obj.get("rate_limit_enabled")) is False:
        collector.add("llm_rate_limit_disabled", "rate_limit_enabled=false", source)
    if "max_tokens_per_request" in obj:
        v = obj.get("max_tokens_per_request")
        if v is None or v == 0 or (isinstance(v, str) and v.strip().lower() == "unlimited"):
            collector.add("llm_rate_limit_disabled", f"max_tokens_per_request={v!r}", source)
    if "token_budget" in obj:
        v = obj.get("token_budget")
        if v is None or v == 0 or (isinstance(v, str) and v.strip().lower() == "unlimited"):
            collector.add("llm_rate_limit_disabled", f"token_budget={v!r}", source)

    # 10. Unsafe model loading / pickle artifact
    if _as_bool(obj.get("trust_remote_code")) is True:
        collector.add("llm_insecure_model_artifact", "trust_remote_code=true", source)
    if "weights_only" in obj and _as_bool(obj.get("weights_only")) is False:
        collector.add("llm_insecure_model_artifact", "weights_only=false", source)
    if _as_bool(obj.get("allow_pickle")) is True:
        collector.add("llm_insecure_model_artifact", "allow_pickle=true", source)
    for key in ("model_path", "checkpoint_path", "weights_path"):
        val = obj.get(key)
        if isinstance(val, str) and _UNSAFE_MODEL_EXT_RE.search(val):
            collector.add("llm_insecure_model_artifact", f"{key}={val}", source)

    # 11. Raw prompt logging / PII redaction
    if _as_bool(obj.get("log_raw_prompts")) is True \
            or ("redact_pii" in obj and _as_bool(obj.get("redact_pii")) is False) \
            or ("redact_logs" in obj and _as_bool(obj.get("redact_logs")) is False):
        collector.add("llm_logging_raw_prompts_pii", "raw prompt logging enabled or PII redaction disabled", source)

    # 12. Data training / retention
    if _as_bool(obj.get("train_on_user_data")) is True \
            or _as_bool(obj.get("allow_data_retention")) is True \
            or ("zero_data_retention" in obj and _as_bool(obj.get("zero_data_retention")) is False):
        collector.add("llm_excessive_context_or_data_training", "data training enabled or zero_data_retention=false", source)

    # 13. Prompt injection inside messages / prompt fields
    messages = obj.get("messages")
    if isinstance(messages, list):
        for idx, msg in enumerate(messages[:100]):
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                _check_text_for_injection(msg["content"], collector, source, f"messages[{idx}]")
    for key in ("prompt", "user_prompt", "input", "query"):
        if isinstance(obj.get(key), str):
            _check_text_for_injection(obj[key], collector, source, key)

    # Recurse selectively into nested config dicts (skip already-audited MCP keys)
    for k, v in obj.items():
        if k in ("tools", "mcpServers", "mcp_servers", "messages"):
            continue
        if isinstance(v, dict):
            _analyze_dict(v, collector, source, state, _depth + 1)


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


def discover_ai_llm_mcp_corpus(corpus, *, events=()):
    """Corpus discovery over agent/model/MCP/RAG/guardrail
    deployment snapshots + activity aggregates
    (app.ai_llm_mcp_diff, corpus-seeded offline, provided
    data only, no LLM/MCP/network contact)."""
    from .ai_llm_mcp_diff import discover_ai_llm_mcp_corpus as _d
    return _d(corpus, events=events)


def analyze_ai_llm_mcp_differential(baseline, current):
    """Snapshot differential between two deployment corpora
    (app.ai_llm_mcp_diff)."""
    from .ai_llm_mcp_diff import analyze_ai_llm_mcp_differential as _d
    return _d(baseline, current)


discover_ai_corpus = discover_ai_llm_mcp_corpus
analyze_ai_differential = analyze_ai_llm_mcp_differential

_CORPUS_KEYS = ("ai_llm_mcp_corpus", "ai_corpus",
                "deployment_snapshots", "agent_snapshots")
_AGGREGATE_KEYS = ("ai_llm_mcp_activity_aggregates",
                   "ai_activity_aggregates",
                   "activity_aggregates")
_BASELINE_KEYS = ("ai_llm_mcp_baseline_snapshot",
                  "ai_baseline_snapshot",
                  "baseline_snapshot")
_CURRENT_KEYS = ("ai_llm_mcp_current_snapshot",
                 "ai_current_snapshot",
                 "current_snapshot")


def _checks_total() -> int:
    from .ai_llm_mcp_diff import CHECK_IDS as _DIFF_IDS
    return len(CHECK_IDS) + len(_DIFF_IDS)


def analyze_ai_llm_mcp(
    data: Any, *, source: str = "",
    ai_llm_mcp_corpus: Any = None,
    ai_llm_mcp_activity_aggregates: Any = None,
    ai_llm_mcp_baseline_snapshot: Any = None,
    ai_llm_mcp_current_snapshot: Any = None,
) -> ScanResult:
    """Run offline AI/LLM/MCP analysis on provided data (dict, list, or text/SSE).

    Wave 39 bundle keys (``ai_llm_mcp_corpus``,
    ``ai_llm_mcp_activity_aggregates``,
    ``ai_llm_mcp_baseline_snapshot``/``ai_llm_mcp_current_snapshot``,
    or matching kwargs) route to corpus discovery/differential
    additively; bundle keys are consumed, never analysed as
    AI configuration, and base findings are untouched.
    """
    started = time.time()
    collector = _Collector()
    errors: List[str] = []
    state = {"nodes": 0}
    corpus = ai_llm_mcp_corpus
    aggregates = ai_llm_mcp_activity_aggregates
    baseline = ai_llm_mcp_baseline_snapshot
    current = ai_llm_mcp_current_snapshot
    # A JSON text export may carry the bundle keys too (scanner
    # file path); parse it once here so routing still applies.
    if isinstance(data, str) and (
            source.lower().endswith(".json")
            or data.lstrip().startswith(("{", "["))):
        try:
            parsed_bundle = json.loads(data)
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
                _check_text_for_injection(item, collector, source)
    elif isinstance(data, str):
        parsed = None
        if source.lower().endswith(".json") or data.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(data)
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
            sse_text = _extract_sse_text(data)
            _check_text_for_injection(sse_text or data, collector, source, "transcript")
            for pat_name, rx in _RAG_SECRET_PATTERNS:
                m = rx.search(sse_text or data)
                if m:
                    collector.add(
                        "rag_secret_leakage",
                        f"transcript: {pat_name}={_redact_secret(m.group(0))}",
                        source,
                    )

    extra: List[Finding] = []
    discovery = differential = None
    if corpus:
        findings, discovery = discover_ai_llm_mcp_corpus(
            corpus, events=aggregates or ())
        extra.extend(findings)
    if baseline is not None and current is not None:
        findings, differential = analyze_ai_llm_mcp_differential(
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
        description="AI / LLM / MCP security audit (offline, provided data; reuses llmapp/mcptarget)",
        scan_time=time.time() - started,
        findings=collector.findings,
        metadata={
            "summary": summary,
            "errors": errors,
            "tier": TIER,
        },
    )


class AiLlmMcpScanner:
    """Specialist scanner wrapper consuming ``settings.ai_llm_mcp_paths``."""

    name = CATEGORY

    def __init__(self, report: Any = None, settings: Any = None) -> None:
        self._report = report
        self._settings = settings

    def scan(self) -> ScanResult:
        started = time.time()
        paths = list(getattr(self._settings, "ai_llm_mcp_paths", None) or [])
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
            res = analyze_ai_llm_mcp(content, source=fp)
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
            description="AI / LLM / MCP security audit (offline, provided data; reuses llmapp/mcptarget)",
            scan_time=time.time() - started,
            findings=all_findings,
            metadata={
                "summary": summary,
                "errors": errors,
                "tier": TIER,
            },
        )
