# WEBRIPPER RECON 6.2 — TECHNICAL ENGINEERING SPECIFICATION

```
========================================================================================
WEBRIPPER RECON 6.2 — PURE-CLI & AGENT-NATIVE TECHNICAL SPECIFICATION
========================================================================================
```

## 1. Specification Scope

This document specifies the internal architecture, data contracts, and algorithmic behavior of **WebRipper Recon 6.2**. 

WebRipper Recon 6.2 is an authorized, non-destructive, agent-native web security reconnaissance and attack-surface auditing engine built in Python 3.11+. The system is designed for automated execution in CI/CD pipelines, autonomous AI coding agent workflows (Claude Code, Cursor, Antigravity), and interactive terminal sessions for human operators.

---

## 2. System Architecture & Component Inventory

### 2.1 File & Module Layout

```
webripper/
├── main.py                          # Unified launcher (delegates to app.main)
├── README.md                        # User manual; complete flag matrix (§7)
├── AGENT_GUIDE.md                   # Operational guide for AI agents
├── CLAUDE.md                        # Developer cheat-sheet
├── WEBRIPPER_RECON_SPECIFICATION.md # This specification
├── BENCHMARK.md                     # Benchmark scorecard (benchmarks/runner.py)
├── app/
│   ├── main.py / cli.py             # Bootstrap, CLI parsers, subcommands, wizard
│   ├── worker.py / ripper.py        # Scan pipeline; stealth Playwright crawler
│   ├── models.py                    # RipperSettings, Finding, ReconReport, tiers
│   ├── specialist_registry.py       # Registry of the 29 specialist lanes
│   ├── cloud.py, mobile.py, container_k8s.py, crypto_tls.py,
│   │   forensics.py, iot_ot.py, wireless.py, osint_defense.py,
│   │   physical.py, privacy.py, web3.py, database.py,
│   │   email_security.py, network_ad.py, supply_chain.py
│   │                                # Provided-data specialist lane modules
│   ├── universal.py / live_redteam.py / live_specialists.py
│   │                                # Universal modes; live-execution lanes
│   ├── correlator.py                # 23 correlated attack chains engine
│   ├── report.py / renderers.py / sarif.py
│   │                                # HTML/JSON reports, drafts, SARIF export
│   ├── intelligence/                # intel.db (34,825 records), engine, updater
│   ├── mcp/                         # Stdio JSON-RPC 2.0 MCP server
│   ├── scanners/                    # 37 scanner modules + discovery.py helper
│   ├── templates/                   # YAML template engine + built-in corpus
│   ├── tools/                       # External CLI tool orchestration
│   └── ...                          # planner, chains, validation, watch, plans,
│                                    # skill packs, dedup, history, engagement
├── docs/                            # ARCHITECTURE, ATTACK_CHAINS,
│                                    # MCP_SPECIFICATION, SCENARIO_INTELLIGENCE,
│                                    # architecture_phases_2_to_8
├── benchmarks/                      # Fixture/live benchmark harness
└── tests/                           # Pytest test suite
```

The authoritative per-flag reference is README §7 (kept in sync with the
parsers by `tests/test_docs_cli_accuracy.py`); the authoritative lane list is
`app/specialist_registry.py`.

---

## 3. Data Contracts & Model Specifications

### 3.1 Severity Metric (`Severity`)
Finding severities are strictly typed and ordered:
```python
class Severity(Enum):
    CRITICAL = "CRITICAL"  # Weight: 40
    HIGH = "HIGH"          # Weight: 20
    MEDIUM = "MEDIUM"      # Weight: 10
    LOW = "LOW"            # Weight: 3
    INFO = "INFO"          # Weight: 0
```

### 3.2 Finding Data Contract (`Finding`)
Each scanner produces normalized `Finding` objects:
```python
@dataclass
class Finding:
    severity: Severity
    category: str           # e.g. "secrets", "headers", "tech", "paths"
    title: str
    description: str
    evidence: str = ""
    file_path: str = ""
    line_number: int = 0
    url: str = ""
    remediation: str = ""
    confidence: str = "POSSIBLE"   # VERIFIED / LIKELY / POSSIBLE / INFO
    metadata: Dict[str, Any] = field(default_factory=dict)
    tier: str = ""  # proof-gated / observed / simulated / operator-confirmed
```

### 3.3 Semantic Exit Codes
The CLI engine evaluates scan outcomes and returns standard semantic exit codes:
- **`0` (`EXIT_CLEAN`)**: All scanners finished without discovering CRITICAL or HIGH findings.
- **`1` (`EXIT_ERROR`)**: Unhandled exception or invalid CLI options.
- **`2` (`EXIT_RISK_DETECTED`)**: One or more **CRITICAL** or **HIGH** severity findings detected.
- **`3` (`EXIT_TARGET_UNREACHABLE`)**: Target host could not be reached (connection refused, host down, DNS error).
- **`4` (`EXIT_RATE_LIMITED`)**: Target enforced HTTP 429 Too Many Requests.
- **`5` (`EXIT_WAF_BLOCKED`)**: Traffic restricted by a Web Application Firewall or security gateway (HTTP 403).
- **`6` (`EXIT_CANDIDATES_INCOMPLETE`)**: Candidate reconciliation queue incomplete; the result is not clean.

---

## 4. Crawling & Auto-Throttling Mechanics

### 4.1 Anti-Fingerprint Evasion
`app/stealth.py` configures Playwright Chromium instances with:
- `AutomationControlled` disabled in Chromium Blink features.
- Realistic `User-Agent` strings matching modern Chrome desktop clients.
- JS evaluation hooks that delete `window.navigator.webdriver`.
- Viewport randomization within realistic desktop display boundaries.

### 4.2 AutoThrottle Algorithm

The `AutoThrottle` class (`app/stealth.py`) keeps a per-domain base delay
(`start_delay`/`min_delay` floor, `max_delay` cap, `target_concurrency`,
`block_backoff`, `jitter` fraction). `get_delay(domain, floor)` returns the
deterministic base delay without jitter; `delay_for(domain, floor)` applies
bounded jitter and never drops below the operator/profile floor;
`record_response(domain, latency, status_code, headers)` adapts the delay
from observed latency and status codes (including backoff on blocking
responses). Deterministic base delays keep tests and backoff algorithms
reproducible; only actual sleeps are jittered.

---

## 5. Testing & Quality Assurance Standards

- **Python Interpreter**: Python 3.11+
- **Test Suite**: Pytest suite in `tests/` covering:
  - CLI argument parsing, interactive wizard, and semantic exit codes.
  - Scanner logic across all 37 scanner modules, the 29 specialist lanes, and external tools.
  - Correlation engine and 17 attack chain synthesis.
  - SQLite FTS5 intelligence engine search and canary probe validation.
  - Model Context Protocol (MCP) server tools, resources, and error handling.
  - AutoThrottle latency adaptation and deterministic delay calculation.
  - Baseline diffing regression calculations.
- **The full pytest suite must pass with zero errors and zero regressions** (run `pytest tests/ -q`; no fixed test count is claimed here because it grows).
