"""
WebRipper Recon 5.0 — Native Model Context Protocol (MCP) Server.

Enables Claude Code, Antigravity, Cursor, and other MCP-enabled AI coding agents
to perform reconnaissance, query security intelligence, execute canary probes,
and analyze attack chains natively via JSON-RPC 2.0 over stdio.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import ssl
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

# Setup logging to stderr to prevent corrupting stdio JSON-RPC protocol
logging.basicConfig(
    stream=sys.stderr,
    level=logging.INFO,
    format="[WebRipper-MCP] %(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("webripper_mcp")

SERVER_NAME = "webripper-recon"
SERVER_VERSION = "5.0.0"
PROTOCOL_VERSION = "2024-11-05"

# ---------------------------------------------------------------------------
# Tool Definitions
# ---------------------------------------------------------------------------

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "webripper_scan",
        "description": "Execute an automated security reconnaissance audit against an authorized target URL. Discovers endpoints, secrets, CORS issues, missing headers, and fingerprint-targeted scenario vulnerabilities.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target base URL (e.g., https://example.com)"
                },
                "target": {
                    "type": "string",
                    "description": "Alias for target base URL (e.g., https://example.com)"
                },
                "profile": {
                    "type": "string",
                    "enum": ["quick", "standard", "aggressive"],
                    "default": "quick",
                    "description": "Scan depth profile: 'quick' (passive/fast ~10s), 'standard' (balanced depth 2), 'aggressive' (deep active audit)"
                },
                "depth": {
                    "type": "integer",
                    "description": "Explicit crawl depth override (1-5)"
                },
                "authorized": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicit authorization confirmation for standard/aggressive or active modules"
                },
                "scanners": {
                    "type": "string",
                    "description": "Optional comma-separated list of scanners to run (e.g. 'secrets,headers,scenarios,cors,endpoints,api_security'); validated against the CLI scanner names, unknown names are refused. Provided-data specialist inputs (cloud/mobile/database/...) and live specialist targets are CLI-only; see list_specialist_lanes"
                },
                "delay": {
                    "type": "number",
                    "default": 0.0,
                    "description": "Inter-request delay in seconds for respectful gateway pacing"
                },
                "cookie": {
                    "type": "string",
                    "description": "Optional Cookie header value for authenticated reconnaissance"
                },
                "token": {
                    "type": "string",
                    "description": "Optional Bearer token for authenticated reconnaissance"
                },
                "scan_bola": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable BOLA/IDOR and BFLA authorization scanner (adjacent-ID checks run even without identities)"
                },
                "scan_access": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enable forwarding-header trust and SSRF canary checks (default on; skipped in quick profile unless 'access' is in scanners)"
                },
                "scan_business_logic": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable business-logic checks (coupon reuse, negative values, mass assignment; state-changing, opt-in, requires authorized)"
                },
                "scan_graphql": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable GraphQL schema & authorization auditor"
                },
                "scan_api_security": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable API security scanner (excessive data exposure / BOPLA and rate-limit absence; rate-limit burst requires authorized)"
                },
                "scan_auth_session": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable auth/session depth scanner (fixation, logout, reset, MFA, timing; active probes require authorized)"
                },
                "scan_jwt": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enable JWT checks (alg=none replay requires authorized)"
                },
                "scan_oauth": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enable OAuth/OIDC checks (redirect probe requires authorized)"
                },
                "scan_llmapp": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable AI/LLM prompt injection canary scanner"
                },
                "scan_mcptarget": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable MCP target auditor"
                },
                "noise_profile": {
                    "type": "string",
                    "enum": ["quiet", "normal", "loud"],
                    "default": "normal",
                    "description": "Pacing preset; never loosens delay"
                },
                "approval_policy": {
                    "type": "string",
                    "default": "",
                    "description": "Per-class policy e.g. 'state-changing=deny' (ask fails closed over MCP: no interactive prompt)"
                },
                "scan_client_discovery": {
                    "type": "boolean",
                    "default": True,
                    "description": "Client-side JS/source-map discovery"
                }
            }
        }
    },
    {
        "name": "lookup_vulnerability_intelligence",
        "description": "Search the local 30,000+ security intelligence database across HackerOne writeups, Nuclei signatures, PortSwigger research, and CISA KEV active exploits.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search keyword, technology, or vulnerability name (e.g. 'Next.js', 'Spring Boot', 'Request Smuggling', 'Shopify')"
                },
                "tech_stack": {
                    "type": "string",
                    "description": "Optional technology filter (e.g. 'rails', 'nextjs', 'spring')"
                },
                "limit": {
                    "type": "integer",
                    "default": 5,
                    "description": "Maximum number of records to return per dataset"
                }
            },
            "required": ["query"]
        }
    },
    {
        "name": "run_canary_probe",
        "description": "Execute a focused, non-destructive canary verification check for a specific scenario ID on a target URL without running a full crawl.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_url": {
                    "type": "string",
                    "description": "Target website base URL"
                },
                "scenario_id": {
                    "type": "string",
                    "description": "Identifier of the scenario canary recipe (e.g. 'H1-NEXTJS-001', 'H1-SPRING-001', 'H1-LARAVEL-001')"
                }
            },
            "required": ["target_url", "scenario_id"]
        }
    },
    {
        "name": "get_attack_chains",
        "description": "Retrieve correlated multi-step attack chains for a previously audited domain or target from the local history database.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain or hostname"
                }
            },
            "required": ["domain"]
        }
    },
    {
        "name": "list_scans",
        "description": "List previous reconnaissance audit sessions and high-level vulnerability statistics from the local SQLite history.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "default": 10,
                    "description": "Maximum number of scans to retrieve"
                }
            }
        }
    },
    {
        "name": "webripper_watch_poll",
        "description": "Poll continuous monitoring watch mode targets and return change-only delta briefings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Authorized target URL to monitor"
                },
                "authorized": {
                    "type": "boolean",
                    "description": "Explicit statement that target is authorized for monitoring"
                }
            },
            "required": ["target"]
        }
    },
    {
        "name": "webripper_diff_scans",
        "description": "Compute a change-only differential briefing between two scans.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_path": {
                    "type": "string",
                    "description": "Path to baseline scan JSON report"
                },
                "current_path": {
                    "type": "string",
                    "description": "Path to current scan JSON report"
                }
            },
            "required": ["baseline_path", "current_path"]
        }
    },
    {
        "name": "dismiss_finding",
        "description": "Dismiss a false-positive finding or rule pattern for local profile tuning.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {
                    "type": "string",
                    "description": "Rule identifier or title pattern to dismiss"
                },
                "target": {
                    "type": "string",
                    "description": "Optional target URL scope (empty for global)"
                },
                "rationale": {
                    "type": "string",
                    "description": "Reason for false-positive dismissal"
                }
            },
            "required": ["rule_id"]
        }
    },
    {
        "name": "list_specialist_lanes",
        "description": "List every specialist lane/module (provided-data field modules, hypothesis dispatch lanes, gated universal/live lanes) with its CLI input, report field and scan-plan family. Provided-data and live-target inputs are CLI-only by design (MCP clients must not point the server at arbitrary local files or live endpoints); this enumerates them so coverage is auditable.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "get_feedback_stats",
        "description": "Retrieve statistics on local false-positive dismissals and profile tuning.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    }
]

# ---------------------------------------------------------------------------
# Tool Handlers
# ---------------------------------------------------------------------------

class _InvalidParamsError(ValueError):
    """Raised when JSON-RPC tool arguments fail schema/type validation."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from automatically following 3xx redirects during canary checks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_http_target(url: str) -> Optional[str]:
    """Validate http/https URL and block cloud metadata SSRF targets."""
    from ..ai.tools import validate_http_url
    return validate_http_url(url)


def _handle_scan(args: Dict[str, Any]) -> str:
    from ..models import RipperSettings
    from ..worker import RipperWorker

    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return "Error: 'url' (or 'target') parameter is required."

    url_err = _validate_http_target(url)
    if url_err:
        return url_err

    profile = str(args.get("profile") or "quick").strip().lower()
    if profile not in ("quick", "standard", "aggressive"):
        raise _InvalidParamsError(f"Invalid profile '{profile}'. Expected 'quick', 'standard', or 'aggressive'.")

    scanners_arg = str(args.get("scanners") or "")
    try:
        delay = float(args.get("delay", 0.0) if args.get("delay") is not None else 0.0)
    except (ValueError, TypeError) as exc:
        raise _InvalidParamsError(f"Invalid 'delay' parameter: {exc}") from exc

    raw_depth = args.get("depth")
    if raw_depth is not None:
        try:
            depth = int(raw_depth)
        except (ValueError, TypeError) as exc:
            raise _InvalidParamsError(f"Invalid 'depth' parameter: {exc}") from exc
    else:
        depth = 1 if profile == "quick" else (3 if profile == "aggressive" else 2)

    authorized = bool(args.get("authorized", False) or args.get("explicit_authorization", False))
    scan_bola = bool(args.get("scan_bola", False))
    scan_access = bool(args.get("scan_access", True))
    scan_business_logic = bool(args.get("scan_business_logic", False))
    scan_graphql = bool(args.get("scan_graphql", False))
    scan_api_security = bool(args.get("scan_api_security", False))
    scan_auth_session = bool(args.get("scan_auth_session", False))
    scan_jwt = bool(args.get("scan_jwt", True))
    scan_oauth = bool(args.get("scan_oauth", True))
    scan_llmapp = bool(args.get("scan_llmapp", False))
    scan_mcptarget = bool(args.get("scan_mcptarget", False))
    auth_cookie = str(args.get("cookie") or args.get("auth_cookie") or "")
    auth_token = str(args.get("token") or args.get("auth_token") or "")

    active_scanners = [s.strip().lower() for s in scanners_arg.split(",") if s.strip()] if scanners_arg else []
    if active_scanners:
        # Same names the CLI accepts; unknown names are refused here
        # instead of being silently filtered out by the worker.
        from ..cli import _VALID_SCANNERS
        unknown = [s for s in active_scanners if s not in _VALID_SCANNERS]
        if unknown:
            return (f"Refused: Unknown scanner name(s): {', '.join(unknown)}. "
                    f"Valid names are the CLI --scanners values; see "
                    f"list_specialist_lanes for specialist lanes.")

    active_requested = (
        any(s in active_scanners for s in ("vulns", "bola", "mcptarget", "graphql", "llmapp",
                                           "access", "business_logic", "business", "logic",
                                           "api_security", "api", "auth_session"))
        or profile in ("standard", "aggressive")
        or scan_bola
        or scan_business_logic
        or scan_graphql
        or scan_api_security
        or scan_auth_session
        or scan_llmapp
        or scan_mcptarget
    )
    if active_requested and not authorized:
        return (
            "Refused: Active verification modules (vulns, bola, mcptarget, graphql, llmapp, "
            "access, business_logic) "
            "require explicit authorization on the target. Pass 'authorized': true in tool arguments "
            "if this target is within your authorized scope."
        )

    explicit_out = str(args.get("output_dir") or "").strip()
    temp_ctx = None
    if explicit_out:
        out_dir = explicit_out
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="webripper_mcp_")
        out_dir = temp_ctx.name

    try:
        settings = RipperSettings(
            url=url,
            output_dir=out_dir,
            profile=profile,
            depth=depth,
            delay=delay,
            authorized=authorized,
            auth_cookie=auth_cookie,
            auth_token=auth_token,
            scan_bola=scan_bola,
            scan_access=scan_access,
            scan_business_logic=scan_business_logic,
            scan_graphql=scan_graphql,
            scan_api_security=scan_api_security,
            scan_auth_session=scan_auth_session,
            scan_jwt=scan_jwt,
            scan_oauth=scan_oauth,
            engagement_memory=False,
            scan_llmapp=scan_llmapp,
            scan_mcptarget=scan_mcptarget,
            noise_profile=str(args.get("noise_profile") or "normal"),
            approval_policy=str(args.get("approval_policy") or ""),
            approval_decider="mcp",
            scan_client_discovery=bool(args.get("scan_client_discovery", True)),
            scan_scenarios=True,
            use_external_tools=False,
        )
        if active_scanners:
            settings.active_scanners = active_scanners

        events = []
        worker = RipperWorker(settings)
        worker.progress.connect(lambda ev: events.append(ev))
        worker.run()

        report = worker.report
        if not report:
            return f"Scan failed to generate report for {url}."

        findings = report.all_findings
        chains = report.attack_chains

        try:
            from .. import history
            history.save_scan(findings, url, attack_chains=chains)
        except Exception:
            pass
    finally:
        if temp_ctx is not None:
            try:
                temp_ctx.cleanup()
            except Exception:
                pass

    crit_count = sum(1 for f in findings if f.severity.value == "CRITICAL")
    high_count = sum(1 for f in findings if f.severity.value == "HIGH")
    med_count = sum(1 for f in findings if f.severity.value == "MEDIUM")
    low_count = sum(1 for f in findings if f.severity.value == "LOW")

    lines = [
        f"=== WebRipper Recon Scan Summary: {url} ===",
        f"Profile: {profile.upper()} | Risk Grade: {report.risk_score}",
        f"Findings: {len(findings)} total ({crit_count} Critical, {high_count} High, {med_count} Medium, {low_count} Low)",
        f"Correlated Attack Chains: {len(chains)}",
        _specialist_coverage_line(report),
        "\n--- High & Critical Findings ---"
    ]

    high_crit = [f for f in findings if f.severity.value in ("CRITICAL", "HIGH")]
    if not high_crit:
        lines.append("Zero High or Critical findings detected.")
    else:
        for f in high_crit[:10]:
            lines.append(f"[{f.severity.value}] {f.title} ({f.category})")
            if f.url:
                lines.append(f"  URL: {f.url}")
            if f.remediation:
                lines.append(f"  Remediation: {f.remediation[:120]}")
            if f.poc_curl:
                lines.append(f"  PoC: {f.poc_curl}")

    if chains:
        lines.append("\n--- Identified Attack Chains ---")
        for c in chains:
            lines.append(f"⚡ [{c.severity.value}] {c.name}")
            lines.append(f"   Impact: {c.impact}")

    return "\n".join(lines)


def _specialist_coverage_line(report: Any) -> str:
    """One-line specialist coverage accounting for MCP scan output."""
    try:
        from ..specialist_registry import build_specialist_coverage
        coverage = getattr(report, "specialist_coverage", None) or \
            build_specialist_coverage(report)
        summary = coverage.get("summary", {})
        ran = [r["id"] for r in coverage.get("modules", [])
               if r.get("status") == "ran"]
        return (f"Specialist modules: {summary.get('ran', 0)} ran"
                f"{' (' + ', '.join(ran) + ')' if ran else ''}, "
                f"{summary.get('skipped', 0)} skipped, "
                f"{summary.get('no-input', 0)} no-input "
                f"(of {summary.get('total', 0)}; provided-data inputs are "
                f"CLI-only, see list_specialist_lanes)")
    except Exception:
        return "Specialist modules: coverage unavailable"


def _handle_list_specialist_lanes(args: Dict[str, Any]) -> str:
    """Enumerate every specialist lane across CLI/MCP/scan-plan/report."""
    from ..scan_plan import get_scanner_family
    from ..specialist_registry import SPECIALIST_MODULES
    from ..specialists import default_registry

    lines = ["=== WebRipper Specialist Lanes ===",
             f"{len(SPECIALIST_MODULES)} specialist lanes registered",
             "",
             "-- Provided-data specialist modules (CLI input; report field; "
             "scan-plan family) --"]
    try:
        from ..check_catalog import list_checks as _list_checks
        _catalog_counts = {}
        for _c in _list_checks():
            _catalog_counts[_c.lane] = _catalog_counts.get(_c.lane, 0) + 1
    except Exception:
        _catalog_counts = {}
    try:
        from ..benchmark_mapping import LANE_FRAMEWORKS as _frameworks
        from ..lane_depth import LANE_DEPTH as _depth
    except Exception:
        _frameworks, _depth = {}, {}
    for m in SPECIALIST_MODULES:
        lines.append(
            f"{m.id}: {m.title} | input: {', '.join(m.cli_flags)} "
            f"({m.input_kind}) | report: {m.report_field} | "
            f"family: {get_scanner_family(m.id)} | "
            f"scanners: {', '.join(m.scanner_names)} | "
            f"catalog checks: {_catalog_counts.get(m.id, 0)} | "
            f"depth {_depth[m.id].rating if m.id in _depth else 'unrated'}"
            f" | frameworks: {'; '.join(_frameworks.get(m.id, ()))}")
    lines += ["", "-- Hypothesis dispatch lanes (families; scanners) --"]
    for lane in default_registry().lanes:
        lines.append(
            f"{lane.name}: {lane.description} | families: "
            f"{', '.join(sorted(lane.families))} | scanners: "
            f"{', '.join(sorted(lane.scanners))}")
    lines += ["",
              "Gated lanes (not --scanners names): universal simulation "
              "(--universal-input) and live red-team (--live-actions, "
              "authorized + allowlist + approval) results are accounted "
              "in scan-plan families and tagged to the infra lane.",
              "MCP note: provided-data paths and live specialist targets "
              "are CLI-only inputs; MCP validates scanner names against "
              "the CLI set and reports specialist coverage per scan."]
    return "\n".join(lines)


def _handle_lookup_intel(args: Dict[str, Any]) -> str:
    from ..ai.tools import AgentToolbox
    toolbox = AgentToolbox(output_dir=".")
    query = str(args.get("query") or "")
    tech = args.get("tech_stack")
    raw_limit = args.get("limit", 5)
    try:
        limit = int(raw_limit if raw_limit is not None else 5)
    except (ValueError, TypeError) as exc:
        raise _InvalidParamsError(f"Invalid 'limit' parameter: {exc}") from exc
    return toolbox.execute_tool(
        "lookup_vulnerability_intelligence",
        {"query": query, "tech_stack": tech, "limit": limit},
    )


def _join_probe_url(base_url: str, probe_path: str) -> str:
    """Join probe_path onto base_url while preserving any existing base path segments."""
    parsed_base = urlparse(base_url)
    base_path = parsed_base.path.rstrip("/")
    rel = probe_path if probe_path.startswith("/") else f"/{probe_path}"
    if "?" in rel:
        p_only, p_query = rel.split("?", 1)
    else:
        p_only, p_query = rel, ""
    full_path = f"{base_path}{p_only}" if base_path else p_only
    return parsed_base._replace(path=full_path, query=p_query).geturl()


def _handle_run_canary(args: Dict[str, Any]) -> str:
    from ..intelligence.engine import get_engine
    target_url = str(args.get("target_url") or "").strip()
    scenario_id = str(args.get("scenario_id") or "").strip()

    if not target_url or not scenario_id:
        return "Error: Both 'target_url' and 'scenario_id' are required."

    if args.get("authorized") is False:
        return "Refused: Explicit authorization denied ('authorized': false)."

    url_err = _validate_http_target(target_url)
    if url_err:
        return url_err

    engine = get_engine()
    recipe = engine.get_by_id(scenario_id)
    if not recipe:
        return f"Scenario ID '{scenario_id}' not found in intelligence database."

    probe_url = _join_probe_url(target_url, recipe.probe_path)
    headers = {"User-Agent": "WebRipper-Recon/5.0 (MCP Authorized Security Assessment)"}
    if recipe.probe_headers:
        headers.update(recipe.probe_headers)

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = Request(probe_url, headers=headers, method=recipe.probe_method)
    if recipe.probe_body:
        req.data = recipe.probe_body.encode("utf-8")

    expect_3xx = any(300 <= s < 400 for s in (recipe.match_status or []))
    status = 0
    body = ""
    resp_headers: Dict[str, str] = {}
    try:
        if expect_3xx:
            opener = urllib.request.build_opener(
                _NoRedirectHandler(),
                urllib.request.HTTPSHandler(context=ctx),
            )
            with opener.open(req, timeout=15) as resp:
                status = resp.status
                body = resp.read().decode("utf-8", errors="ignore")[:3000]
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        else:
            with urlopen(req, timeout=15, context=ctx) as resp:
                status = resp.status
                body = resp.read().decode("utf-8", errors="ignore")[:3000]
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except HTTPError as e:
        status = e.code
        try:
            body = e.read().decode("utf-8", errors="ignore")[:3000]
        except Exception:
            body = ""
        resp_headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
    except Exception as e:
        return f"Canary probe failed to connect: {e}"

    import re
    is_match = False
    search_corpus = f"{body}\n" + "\n".join(f"{k}: {v}" for k, v in resp_headers.items())
    if status in (recipe.match_status or []):
        if recipe.match_regex and recipe.match_regex.strip() not in ("", ".*", "^.*$", "^.*"):
            try:
                is_match = bool(re.search(recipe.match_regex, search_corpus, re.IGNORECASE))
            except re.error:
                is_match = False

    if is_match and recipe.negative_regex:
        try:
            if re.search(recipe.negative_regex, search_corpus, re.IGNORECASE):
                is_match = False
        except re.error:
            pass

    result_status = "CONFIRMED VULNERABLE" if is_match else "NOT DETECTED / MITIGATED"
    return (
        f"=== Canary Probe Execution: {recipe.title} ({recipe.id}) ===\n"
        f"Target URL: {probe_url}\n"
        f"Status Code: {status}\n"
        f"Vulnerability Match Result: {result_status}\n"
        f"CVSS 3.1: {recipe.cvss_vector} (CWE: {recipe.cwe})\n"
        f"Historical Reference: {recipe.bounty_reference}\n"
        f"Evidence Excerpt:\n{body[:250].strip() or 'None'}\n"
        f"Remediation Guidance:\n{recipe.remediation}"
    )


def _handle_get_attack_chains(args: Dict[str, Any]) -> str:
    from ..history import list_scans
    domain = args.get("domain", "").strip()
    if not domain:
        return "Error: 'domain' is required."

    scans = list_scans(domain=domain)
    if not scans:
        return f"No previous reconnaissance scan history found for domain '{domain}'."

    out = [f"=== Attack Chains for Domain: {domain} ==="]
    chains_found = 0
    for sc in scans[:5]:
        chains = []
        if sc.path and os.path.exists(sc.path):
            try:
                with open(sc.path, "r", encoding="utf-8") as f:
                    hist_data = json.load(f)
                    chains = hist_data.get("attack_chains", [])
            except Exception:
                pass

        if chains:
            chains_found += len(chains)
            out.append(f"\nScan for {sc.domain} at {sc.timestamp} ({len(chains)} Attack Chains):")
            for c in chains:
                c_name = c.get("name", "Unnamed Chain")
                c_sev = c.get("severity", "HIGH")
                c_impact = c.get("impact", "")
                c_steps = c.get("steps", [])
                c_rem = c.get("remediation", "")
                out.append(f"  ● [{c_sev}] {c_name} ({len(c_steps)} steps)")
                if c_impact:
                    out.append(f"    Impact: {c_impact}")
                for s in c_steps:
                    s_desc = s.get("description", "")
                    s_cmd = s.get("command", "")
                    out.append(f"    ➜ Step: {s_desc}")
                    if s_cmd:
                        out.append(f"      PoC: {s_cmd}")
                if c_rem:
                    out.append(f"    Remediation: {c_rem}")
        else:
            out.append(f"\nScan for {sc.domain} at {sc.timestamp}: No attack chains formed (Findings: {sc.finding_count}).")

    if chains_found == 0:
        out.append(f"\nNo attack chains were formed in the recorded scans for domain '{domain}'.")

    return "\n".join(out)


def _handle_list_scans(args: Dict[str, Any]) -> str:
    from ..history import list_scans
    raw_limit = args.get("limit", 10)
    try:
        limit = int(raw_limit if raw_limit is not None else 10)
    except (ValueError, TypeError) as exc:
        raise _InvalidParamsError(f"Invalid 'limit' parameter: {exc}") from exc
    scans = list_scans(limit=limit)
    if not scans:
        return "No scan history records found in local database."

    lines = [f"=== Recent Reconnaissance Audits ({len(scans[:limit])}) ==="]
    for s in scans[:limit]:
        lines.append(
            f"{s.timestamp} | Domain: {s.domain} | "
            f"Findings: {s.finding_count} (C:{s.critical_count}, H:{s.high_count}, M:{s.medium_count})"
        )
    return "\n".join(lines)


def _handle_watch_poll(args: Dict[str, Any]) -> str:
    from ..watch.engine import WatchEngine, WatchConfig, TargetConfig
    target = str(args.get("target") or "").strip()
    authorized = bool(args.get("authorized", False))
    if not target:
        return "Error: 'target' is required."
    if not authorized:
        return "Error: Explicit authorization required ('authorized': true) to monitor this target."
    url_err = _validate_http_target(target)
    if url_err:
        return url_err

    watch_dir = (
        str(args.get("output_dir") or "").strip()
        or os.environ.get("WEBRIPPER_WATCH_DIR", "").strip()
        or os.path.join(os.path.expanduser("~"), ".webripper", "watch")
    )
    tgt_cfg = TargetConfig(url=target, authorised=True)
    cfg = WatchConfig(targets=[tgt_cfg], default_interval_seconds=3600.0, output_dir=watch_dir)
    engine = WatchEngine(cfg, output_dir=watch_dir)
    briefing = engine.execute_cycle(tgt_cfg)
    return (
        f"Watch cycle completed for {target}. "
        f"New findings: {len(briefing.new_findings)}, "
        f"Resolved: {len(briefing.resolved_findings)}, "
        f"Changed: {len(briefing.changed_findings)}."
    )


def _handle_diff_scans(args: Dict[str, Any]) -> str:
    from ..watch.diff import HistoricalDiffEngine
    b_path = str(args.get("baseline_path") or "").strip()
    c_path = str(args.get("current_path") or "").strip()
    if not b_path or not c_path:
        return "Error: Both 'baseline_path' and 'current_path' are required."
    if "\x00" in b_path or "\x00" in c_path:
        return "Error: Invalid file path."

    b_resolved = Path(b_path).expanduser().resolve()
    c_resolved = Path(c_path).expanduser().resolve()
    if not b_resolved.is_file() or not c_resolved.is_file():
        return "Error: Baseline or current scan path not found."
    if b_resolved.suffix.lower() != ".json" or c_resolved.suffix.lower() != ".json":
        return "Error: Scan diff files must have a .json extension."

    try:
        with open(b_resolved, "r", encoding="utf-8") as f:
            b_data = json.load(f)
        with open(c_resolved, "r", encoding="utf-8") as f:
            c_data = json.load(f)
    except Exception as exc:
        return f"Error reading scan JSON: {exc}"

    for label, payload in (("baseline", b_data), ("current", c_data)):
        if not isinstance(payload, (dict, list)):
            return f"Error: Invalid {label} scan JSON structure."
        if isinstance(payload, dict) and not any(
            k in payload for k in ("findings", "scans", "scan_results", "all_findings", "url", "target", "target_url")
        ):
            return f"Error: {label} JSON does not appear to be a WebRipper scan report."

    diff = HistoricalDiffEngine().compare(b_data, c_data)
    return diff.to_markdown()


def _handle_dismiss_finding(args: Dict[str, Any]) -> str:
    from ..intelligence.feedback import dismiss_finding
    rule_id = str(args.get("rule_id") or "").strip()
    target = str(args.get("target") or "").strip()
    rationale = str(args.get("rationale") or "Dismissed via MCP")
    action = str(args.get("action") or "suppress")
    if not rule_id:
        return "Error: 'rule_id' is required."
    dismiss_finding(pattern_type="*", target=target, rule_id=rule_id, rationale=rationale, action=action)
    return f"Rule '{rule_id}' has been dismissed in local profile feedback."


def _handle_get_feedback_stats(args: Dict[str, Any]) -> str:
    from ..intelligence.feedback import get_feedback_stats
    stats = get_feedback_stats()
    return json.dumps(stats, indent=2, default=str)


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 Dispatcher
# ---------------------------------------------------------------------------

def process_request(request: Any) -> Optional[Union[Dict[str, Any], List[Dict[str, Any]]]]:
    """Process a JSON-RPC 2.0 request (single dict or batch list) and return response."""
    if isinstance(request, list):
        if not request:
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty batch"}}
        batch_responses: List[Dict[str, Any]] = []
        for item in request:
            resp = process_request(item)
            if isinstance(resp, dict):
                batch_responses.append(resp)
        return batch_responses if batch_responses else None

    if not isinstance(request, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}}

    msg_id = request.get("id")
    method = request.get("method")
    raw_params = request.get("params")

    if not isinstance(method, str) or not method.strip():
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32600, "message": "Invalid Request: missing or non-string method"}}

    # Notifications do not require responses
    if msg_id is None or method.startswith("notifications/"):
        return None

    if raw_params is None:
        params: Dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Invalid params: params must be an object"}}

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "resources": {},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                }
            }
        }

    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "resources": [
                    {
                        "uri": "recon://intelligence/stats",
                        "name": "Vulnerability Intelligence Statistics",
                        "description": "Statistics of indexed HackerOne disclosures, CVEs, Nuclei templates, and canary recipes.",
                        "mimeType": "application/json",
                    },
                    {
                        "uri": "recon://history/recent",
                        "name": "Recent Reconnaissance Audits",
                        "description": "Summary of historical reconnaissance scans and findings.",
                        "mimeType": "application/json",
                    },
                ]
            }
        }

    if method == "resources/read":
        uri = params.get("uri", "")
        if uri == "recon://intelligence/stats":
            from ..intelligence import get_engine
            engine = get_engine()
            stats = engine.stats()
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(stats, indent=2, default=str),
                    }]
                }
            }
        elif uri == "recon://history/recent":
            from ..history import list_scans
            scans = list_scans(limit=10)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps([s.__dict__ if hasattr(s, "__dict__") else s for s in scans], indent=2, default=str),
                    }]
                }
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32602, "message": f"Resource not found: {uri}"}
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "tools": TOOLS
            }
        }

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: tool 'name' must be a non-empty string"},
            }
        raw_args = params.get("arguments")
        if raw_args is None:
            args: Dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object"},
            }

        try:
            if tool_name == "webripper_scan":
                content_text = _handle_scan(args)
            elif tool_name == "lookup_vulnerability_intelligence":
                content_text = _handle_lookup_intel(args)
            elif tool_name == "run_canary_probe":
                content_text = _handle_run_canary(args)
            elif tool_name == "get_attack_chains":
                content_text = _handle_get_attack_chains(args)
            elif tool_name == "list_scans":
                content_text = _handle_list_scans(args)
            elif tool_name == "webripper_watch_poll":
                content_text = _handle_watch_poll(args)
            elif tool_name == "webripper_diff_scans":
                content_text = _handle_diff_scans(args)
            elif tool_name == "dismiss_finding":
                content_text = _handle_dismiss_finding(args)
            elif tool_name == "list_specialist_lanes":
                content_text = _handle_list_specialist_lanes(args)
            elif tool_name == "get_feedback_stats":
                content_text = _handle_get_feedback_stats(args)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: Tool '{tool_name}' is not recognized."}],
                        "isError": True
                    }
                }

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": content_text
                        }
                    ]
                }
            }
        except _InvalidParamsError as ipe:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"Invalid params: {ipe}"},
            }
        except Exception as e:
            logger.error(f"Error executing tool {tool_name}: {e}")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool execution failed: {e}"}],
                    "isError": True
                }
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method '{method}' not found."}
    }


class WebRipperMCPServer:
    """Object wrapper for WebRipper MCP JSON-RPC Server."""

    def __init__(self):
        self.server_name = SERVER_NAME
        self.server_version = SERVER_VERSION

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return process_request(request)


def _write_mcp_message(payload: Any, use_content_length: bool = False) -> None:
    """Write a JSON-RPC response using either NDJSON or Content-Length framing."""
    encoded = json.dumps(payload, separators=(",", ":"), default=str)
    if use_content_length:
        raw_bytes = encoded.encode("utf-8")
        frame = f"Content-Length: {len(raw_bytes)}\r\n\r\n{encoded}"
        sys.stdout.write(frame)
    else:
        sys.stdout.write(encoded + "\n")
    sys.stdout.flush()


def run_mcp_server() -> int:
    """Run MCP server loop over stdin/stdout (supports NDJSON and Content-Length framing)."""
    logger.info(f"Starting {SERVER_NAME} v{SERVER_VERSION} MCP Server over stdio...")

    while True:
        line = sys.stdin.readline()
        if not line:
            break

        line_clean = line.strip()
        if not line_clean:
            continue

        use_content_length = False
        req_id = None
        try:
            if line_clean.lower().startswith("content-length:"):
                use_content_length = True
                length_val = int(line_clean.split(":", 1)[1].strip())
                # Consume remaining header lines until blank line
                while True:
                    hdr_line = sys.stdin.readline()
                    if not hdr_line or hdr_line.strip() == "":
                        break
                raw_payload = sys.stdin.read(length_val)
                if not raw_payload:
                    break
                request = json.loads(raw_payload)
            else:
                request = json.loads(line_clean)

            if isinstance(request, dict):
                req_id = request.get("id")

            response = process_request(request)
            if response is not None:
                _write_mcp_message(response, use_content_length=use_content_length)
        except json.JSONDecodeError as err:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {err}"}
            }
            _write_mcp_message(err_resp, use_content_length=use_content_length)
        except Exception as general_err:
            logger.error(f"Unexpected MCP server error: {general_err}")
            err_resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Internal error: {general_err}"}
            }
            _write_mcp_message(err_resp, use_content_length=use_content_length)

    return 0


if __name__ == "__main__":
    sys.exit(run_mcp_server())
