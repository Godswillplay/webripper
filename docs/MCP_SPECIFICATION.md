# WebRipper Recon 6.5 — Model Context Protocol (MCP) Specification

> **Protocol Version**: JSON-RPC 2.0  
> **Transport**: Standard Input/Output (`stdio`)  
> **Server Module**: `app/mcp/server.py` (`python -m app.mcp`)

---

## 1. Overview & Architecture

WebRipper Recon 6.5 implements a production-grade, zero-dependency **Model Context Protocol (MCP)** server. The server enables AI assistants (**Claude Code**, **Cursor**, **Antigravity**, **Hermes**, **Claude Desktop**) to execute security reconnaissance scans, query vulnerability intelligence, perform targeted canary probes, and correlate attack chains.

```
┌────────────────────────────────────────────────────────┐
│                   AI AGENT CLIENT                      │
│        (Claude Code / Cursor / Antigravity)            │
└──────────────────────────┬─────────────────────────────┘
                           │ JSON-RPC 2.0 (stdio)
                           ▼
┌────────────────────────────────────────────────────────┐
│            WEBRIPPER RECON MCP SERVER                  │
│               (app/mcp/server.py)                      │
├──────────────────────────┬─────────────────────────────┤
│ • webripper_scan         │ • webripper_watch_poll      │
│ • lookup_vulnerability_  │ • webripper_diff_scans      │
│   intelligence           │ • dismiss_finding           │
│ • run_canary_probe       │ • get_feedback_stats        │
│ • get_attack_chains      │ • Resources: stats & recent │
│ • list_scans             │   history                   │
└──────────────────────────┴─────────────────────────────┘
```

---

## 2. Client Configurations

### 2.1 Cursor IDE (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "webripper": {
      "command": ".venv/Scripts/python.exe",
      "args": ["-m", "app.mcp"]
    }
  }
}
```

### 2.2 Claude Code (`.mcp.json` or Global Config)
```json
{
  "mcpServers": {
    "webripper": {
      "command": ".venv/Scripts/python.exe",
      "args": ["-m", "app.mcp"]
    }
  }
}
```

### 2.3 Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "webripper": {
      "command": "C:\\path\\to\\webripper\\.venv\\Scripts\\python.exe",
      "args": ["-m", "app.mcp"],
      "cwd": "C:\\path\\to\\webripper"
    }
  }
}
```

---

## 3. Tool Specifications & Schemas

WebRipper Recon 6.5 exposes **19 MCP tools** in `app/mcp/server.py`.

### 3.1 `webripper_scan`
Executes a reconnaissance and vulnerability audit against an authorized target URL. Active modules (`vulns`, `bola`, `mcptarget`, `graphql`, `llmapp`) and `standard`/`aggressive` profiles require `"authorized": true`.

* **Schema**:
  ```json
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
          "default": false,
          "description": "Explicit authorization confirmation for standard/aggressive or active modules"
        },
        "scanners": {
          "type": "string",
          "description": "Optional comma-separated list of scanners to run (e.g. 'secrets,headers,scenarios,cors,endpoints')"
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
          "default": false,
          "description": "Enable BOLA/IDOR and BFLA authorization scanner (adjacent-ID checks run even without identities)"
        },
        "scan_access": {
          "type": "boolean",
          "default": true,
          "description": "Enable forwarding-header trust and SSRF canary checks (default on; skipped in quick profile unless 'access' is in scanners)"
        },
        "scan_business_logic": {
          "type": "boolean",
          "default": false,
          "description": "Enable business-logic checks (coupon reuse, negative values, price/total tampering, mass assignment; state-changing, opt-in, requires authorized)"
        },
        "scan_graphql": {
          "type": "boolean",
          "default": false,
          "description": "Enable GraphQL schema & authorization auditor"
        },
        "scan_jwt": {
          "type": "boolean",
          "default": true,
          "description": "Enable JWT checks (alg=none replay requires authorized)"
        },
        "scan_oauth": {
          "type": "boolean",
          "default": true,
          "description": "Enable OAuth/OIDC checks (redirect probe requires authorized)"
        },
        "scan_llmapp": {
          "type": "boolean",
          "default": false,
          "description": "Enable AI/LLM prompt injection canary scanner"
        },
        "scan_mcptarget": {
          "type": "boolean",
          "default": false,
          "description": "Enable Model Context Protocol target auditor"
        },
        "scan_api_security": {
          "type": "boolean",
          "default": false,
          "description": "Enable API excessive-data-exposure/BOPLA and rate-limit-absence checks (burst requires authorized)"
        },
        "scan_auth_session": {
          "type": "boolean",
          "default": false,
          "description": "Enable auth/session depth checks (requires authorized)"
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
          "default": true,
          "description": "Client-side JS/source-map discovery"
        }
      }
    }
  }
  ```

* **Example Call**:
  ```json
  {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "webripper_scan",
      "arguments": {
        "url": "https://staging.example.com",
        "profile": "standard",
        "authorized": true,
        "scanners": "secrets,headers,scenarios"
      }
    }
  }
  ```

---

### 3.2 `lookup_vulnerability_intelligence`
Queries the 34,825-record SQLite FTS5 database for matching bug bounty scenario recipes, Nuclei signatures, CISA KEV entries, PortSwigger research, and HackerOne disclosures.

* **Schema**:
  ```json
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
  }
  ```

---

### 3.3 `run_canary_probe`
Executes a focused, non-destructive HTTP verification request for a specific scenario recipe ID from `intel.db` against an authorized target URL without running a full crawl.

* **Schema**:
  ```json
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
  }
  ```

---

### 3.4 `get_attack_chains`
Retrieves correlated multi-step attack paths synthesized from findings for a previously audited domain in local history.

* **Schema**:
  ```json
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
  }
  ```

---

### 3.5 `list_scans`
Lists historical reconnaissance audit sessions and high-level finding statistics from local SQLite history.

* **Schema**:
  ```json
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
  }
  ```

---

### 3.6 `webripper_watch_poll`
Executes an on-demand watch cycle for an authorized target and returns a change-only delta summary (new, resolved, and changed findings).

* **Schema**:
  ```json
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
  }
  ```

---

### 3.7 `webripper_diff_scans`
Computes a change-only Markdown differential briefing between two saved JSON scan reports.

* **Schema**:
  ```json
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
  }
  ```

---

### 3.8 `dismiss_finding`
Dismisses a false-positive finding or rule pattern in local feedback storage for profile tuning.

* **Schema**:
  ```json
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
  }
  ```

---

### 3.9 `get_feedback_stats`
Retrieves statistics on local false-positive dismissals and profile tuning.

* **Schema**:
  ```json
  {
    "name": "get_feedback_stats",
    "description": "Retrieve statistics on local false-positive dismissals and profile tuning.",
    "inputSchema": {
      "type": "object",
      "properties": {}
    }
  }
  ```

---

### 3.10 `list_specialist_lanes`
Enumerates specialist lanes (provided-data registry, dispatch lanes, gated universal/live lanes) and how each is reached. Provided-data artifact paths and live specialist targets are CLI-only inputs; MCP enumerates lanes, validates scanner names, and reports coverage instead.

* **Schema**:
  ```json
  {
    "name": "list_specialist_lanes",
    "description": "Enumerate specialist lanes and how each is reached.",
    "inputSchema": {
      "type": "object",
      "properties": {}
    }
  }
  ```


### Agent steering tools (planner / leases / retest / approvals)

* **`get_planner_state`**: Read hypothesis planner state, measured hard HTTP budget, chain execution and counterfactual summary from a report JSON (`report_path`, `limit`).
* **`get_counterfactual_experiments`**: Read twin-calibrated counterfactual experiments (priced decision tree, manufactured expected matrix, controls, tiered outcomes incl. negatives, replay) from a report JSON (`report_path`, `limit`).
* **`get_task_leases`**: Read leased objective queue state from a report (`report_path`) or live lease DB (`lease_db_path`).
* **`steer_task_lease`**: Claim/heartbeat/complete/fail/cancel a lease (`lease_db_path`, `item_id`, `action`, `owner`, `reason`).
* **`retest_findings`**: Replay original proof methods from a report (`report_path`; requires `authorized: true`; `allow_state_changing`, `identity_a_cookie`, `identity_b_cookie`, `identity_a_token`, `identity_b_token` for dual-identity BOLA). Never reports `fixed` without replaying the original proof method — otherwise `inconclusive`.
* **`get_approval_gates`**: Read approval-gate decisions from a report (`report_path`).
* **`steer_scan`**: Write tighten-only steering directives (`steering_file`, `budget_requests`, `budget_seconds`, `skip_scanners`, `approval_policy`, `prioritize_families`) consumed by the next scan via `--steering-file`. Steering can only shrink budgets, tighten approvals, skip scanners or prioritise families — it cannot widen scope, grant authorization, or enable execution.
* **`opplan_validate`**: Validate an OPPLAN task DAG (`plan` object: tasks with deps/priority/cost/command, budget, fail_fast) and return its deterministic execution order. Dry-run only; execution is CLI/operator-only (`opplan run PLAN.json`, dry-run unless `--execute`, with `--ledger-out` for the hash-chained ledger and `--audit-out` for the sandbox audit log).
* **`sandbox_check`**: Check whether an `argv` command would be allowed by the execution sandbox (`allowlist`, `jail_root`, `cwd`, `backend`, `image`, `network_mode`, `workspace_writable`, `container_user`, `vm_command`); dry-run only, never spawns. The sandbox (`app/sandbox.py`) supports `host`, `docker`, `podman`, and pluggable `vm` isolation backends with a fail-closed allowlist, argv-only exec, timeout + process-group/tree kill, POSIX rlimits / Windows Job Objects, env scrubbing, cwd jail, output caps and an audit log; OPPLAN (`app/opplan.py`) is the DAG planner over it (waves, critical path, leases, budgets, kill switch, failure propagation, replayable hash-chained ledger).
* `webripper_scan` also accepts `budget_requests`, `budget_discovery_requests`, `budget_seconds` (hard HTTP caps), `ai_proposer`/`ai_endpoint`/`ai_model` (Ollama proposer behind the sanitiser), `chain_executor`/`chain_execute`/`live_allowlist` (stateful chain, dry-run unless execute + authorized + allowlist), `counterfactual`/`counterfactual_execute`/`counterfactual_spec` (inline disposable identity universe object; spec files are CLI-only so MCP clients cannot point the server at arbitrary local files)/`counterfactual_budget`/`counterfactual_budget_ceiling`/`counterfactual_severity_probe`/`counterfactual_auto`/`counterfactual_max_resources`/`counterfactual_live_recon` plus `identity_a_cookie`/`identity_b_cookie`/`identity_a_token`/`identity_b_token`, and `steering_file`. Without `counterfactual_spec`, the universe is auto-discovered from the target OpenAPI spec / captured session and disposable accounts/objects are manufactured canaried (`counterfactual_auto: false` disables). Counterfactual execution requires `authorized: true` and `live_allowlist` (auto manufacture also state-changing approval); dry-run planning sends zero requests.
* Steering property reference: report_path, limit, lease_db_path, item_id, action, owner, reason, authorized, allow_state_changing, identity_a_cookie, identity_b_cookie, identity_a_token, identity_b_token, steering_file, budget_requests, budget_discovery_requests, budget_seconds, skip_scanners, approval_policy, prioritize_families, ai_proposer, ai_endpoint, ai_model, chain_executor, chain_execute, live_allowlist, counterfactual, counterfactual_execute, counterfactual_spec, counterfactual_budget, counterfactual_severity_probe, counterfactual_auto, counterfactual_max_resources, counterfactual_live_recon.

---

## 4. MCP Resources

The server exposes read-only MCP resources (`resources/list` & `resources/read`):

* `recon://intelligence/stats`: Returns real-time counts of indexed intelligence records across all tables.
* `recon://history/recent`: Returns a JSON summary of the 10 most recent reconnaissance scans from local SQLite history.

---

## 5. Standard Error Codes

| Code | Constant | Meaning |
| :---: | :--- | :--- |
| `-32700` | Parse Error | Invalid JSON received by the server. |
| `-32600` | Invalid Request | JSON payload did not match JSON-RPC 2.0 structure. |
| `-32601` | Method Not Found | Requested JSON-RPC method does not exist. |
| `-32602` | Invalid Params | Invalid method/tool arguments or unknown resource URI. |
| `-32603` | Internal Error | Unexpected server error while reading or dispatching stdio frames. |

> **Note**: Tool-level failures (e.g. unrecognized tool name or runtime exception inside a tool handler) return a standard JSON-RPC result with `"isError": true` and a descriptive text payload.
