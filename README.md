# WEBRIPPER RECON 5.0 — COMPREHENSIVE ARCHITECTURE & OPERATIONAL MANUAL

```
========================================================================================================
   _       ______________  ______  ____  ____  __________     ____  ________________  _   __   ______
  | |     / / ____/ __ )/ / __ \/ __ \/ __ \/ ____/ __ \   / __ \/ ____/ ____/ __ \/ | / /  / ____/
  | | /| / / __/ / __  / / /_/ / /_/ / /_/ / __/ / /_/ /  / /_/ / __/ / /   / / / /  |/ /  /___ \ 
  | |/ |/ / /___/ /_/ / / _, _/ ____/ ____/ /___/ _, _/  / _, _/ /___/ /___/ /_/ / /|  /  ____/ / 
  |__/|__/_____/_____/_/_/ |_/_/   /_/   /_____/_/ |_|  /_/ |_/_____/\____/\____/_/ |_/  /_____/  
========================================================================================================
 [>] AGENT-NATIVE AUTOMATED RECONNAISSANCE ENGINE // PURE-CLI CYBER DEFENSE PLATFORM // PYTHON 3.11+
========================================================================================================
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │  CORE: Pure Python 3.11+       AUDIT: 24 Specialized Scanners     INTELLIGENCE: 30,296 FTS5 Recs   │
 │  RUNTIME: Headless / Zero-GUI  CHAINS: 17 Attack Path Correlators PROTOCOL: MCP JSON-RPC 2.0 Stdio│
 └────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests: 445+ Passed](https://img.shields.io/badge/tests-445%2B%20passed-brightgreen.svg)](tests/)
[![Offline First](https://img.shields.io/badge/Offline--First-100%25-success.svg)](tests/)
[![MCP Ready](https://img.shields.io/badge/MCP-JSON--RPC%202.0-purple.svg)](app/mcp/)
[![Intelligence: 30K+ Records](https://img.shields.io/badge/Intel%20DB-30%2C296%20Records-orange.svg)](app/intelligence/)

> **WebRipper Recon 5.0** is an authorized, pure-CLI, offline-first, proof-based briefing engine and web security reconnaissance platform. It combines proof-verified vulnerability validation (zero `VERIFIED` without cryptographic or differential proof), SimHash cluster deduplication, dual-identity differential authorization auditing (BOLA/BFLA), non-destructive attack chain verification, continuous diff briefings ("watch" mode), AI/MCP target auditing, and an embedded JSON-RPC 2.0 Model Context Protocol (MCP) server for autonomous AI coding agents (**Claude Code**, **Cursor**, **Antigravity**) and CI/CD pipelines.

---

## 1. Executive Summary & Purpose

**WebRipper Recon 5.0** is an authorized, non-destructive, agent-native web security reconnaissance and attack-surface auditing engine built in Python 3.11+. 

Designed for DevSecOps engineers, security researchers, and autonomous AI coding agents (**Claude Code**, **Cursor**, **Antigravity**, **Hermes**), WebRipper Recon consolidates asset discovery, stealth scraping, 24-scanner vulnerability auditing, offline bug bounty scenario intelligence, and multi-stage attack chain correlation into a high-performance headless architecture.

### Key Capabilities
* **Pure CLI & Agent-Native Architecture**: Completely headless with zero desktop GUI dependencies. Run interactively with the terminal wizard (`--wizard`) or non-interactively in CI/CD pipelines and AI agent tool loops.
* **Semantic Exit Codes**: Deterministic status codes (`0` Clean, `1` Error, `2` High/Critical Finding, `3` Target Unreachable, `4` Rate Limited, `5` WAF Blocked) for automated build gating.
* **Offline Scenario Intelligence (Scanner #21)**: Embedded SQLite FTS5 database (`intel.db`) containing **30,296 indexed intelligence records** (Nuclei templates, HackerOne bug bounty reports, CISA KEV entries, PortSwigger research techniques, and cloud takeover fingerprints). Issues 15–20 focused canary verification probes matching detected tech stacks.
* **Native Model Context Protocol (MCP) Server**: Embedded stdio JSON-RPC 2.0 server (`python -m app.mcp`) providing 9 agent tools (`webripper_scan`, `lookup_vulnerability_intelligence`, `run_canary_probe`, `get_attack_chains`, `list_scans`, `webripper_watch_poll`, `webripper_diff_scans`, `dismiss_finding`, `get_feedback_stats`).
* **Real-Time NDJSON Streaming & Diffing**: Stream live structured audit events via `--json-stream` and automatically calculate security regressions against baselines using `--diff`.
* **17 Correlated Attack Chains**: Correlates isolated findings into composite attack paths (e.g., Next.js Server Actions + Source Maps, Spring Boot Actuators + Cloud IMDS SSRF, Subdomain Takeover + OAuth Callback Whitelist).
* **Stealth Playwright Crawler**: Anti-fingerprinted browser crawling with Shadow DOM penetration, network traffic recording (Fetch/XHR/WebSocket), and adaptive auto-throttling.
* **Interactive D3.js Threat Dossier**: Self-contained single-file HTML reports featuring force-directed attack graphs, CVSS 3.1 risk scores, and machine-readable JSON exports.

```text
                     .---.
                    /     \               [+] MISSION RECONNAISSANCE COCKPIT [+]
                   | () () |
                    \  ^  /               TARGET  : https://staging.example.com
                     |||||                PROFILE : STANDARD (Balanced Audit, Depth 2)
                     |||||                ENGINE  : WebRipper Recon 5.0 (Pure-CLI)
                 .---'     '---.          STATUS  : 21 Scanners Dispatched | AutoThrottle ±15%
                /               \
               |  [!] CRIT : 01  |        [!] FINDINGS RADAR DISCOVERY
               |  [*] HIGH : 02  |        ----------------------------------------------------
               |  [-] MED  : 03  |        CRITICAL [████████████████████] 1 (AWS Secret in JS)
               |  [.] LOW  : 05  |        HIGH     [██████████░░░░░░░░░░] 2 (CORS Creds + Next.js)
                \               /         MEDIUM   [██████░░░░░░░░░░░░░░] 3 (No CSP, No CSRF, SameSite)
                 '-------------'          LOW/INFO [████░░░░░░░░░░░░░░░░] 5 (Server Header, TLS 1.2)
                        |
                        +---------------> OVERALL SECURITY POSTURE GRADE: [ C ] (CVSS: 5.8)
```

---

## 2. High-Level Architectural Flow

```mermaid
flowchart TD
    subgraph INGEST [01. Input & Orchestration]
        Target[Target URL / Subdomains] --> Config[Profile & Concurrency Engine]
        Config --> Auth[Auth Cookies / Bearer / Headers]
        Config --> Mode{Execution Mode}
        Mode -->|Interactive| Wizard[Terminal Wizard: --wizard]
        Mode -->|Programmatic| Headless[Headless CLI: --headless]
        Mode -->|AI Agent| MCP[Native MCP Server: app.mcp]
    end

    subgraph CRAWL [02. Extraction & Stealth Engine]
        Headless & Wizard & MCP --> Ripper[WebRipper Async Core]
        Ripper --> Playwright[Stealth Playwright Chromium]
        Ripper --> Throttle[AutoThrottle & Anti-Ban Jitter]
        Playwright --> ShadowDOM[Shadow DOM Tree Penetration]
        Playwright --> Recorder[NetworkRecorder: Fetch / XHR / WS]
        Recorder --> Mirror[Mirrored Asset Filesystem]
    end

    subgraph AUDIT [03. 24-Scanner Audit Matrix]
        Mirror --> StaticAudit[Static: Secrets, Endpoints, DOM XSS, Forms, Cookies, CVEs, Emails]
        Mirror --> InfraAudit[Perimeter: Headers, Tech, CORS, TLS, DNS, Ports, WAF, Subdomains, Paths]
        Mirror --> ActiveAudit[Active: Injections, BOLA, GraphQL, LLM, MCP Target, GitHub Dorks, Screenshots]
        Mirror --> IntelAudit[Scanner #21: Scenario Intelligence & Canary Probing]
        IntelAudit <--> IntelDB[(Offline SQLite FTS5: 30,296 Records)]
    end

    subgraph BRAIN [04. Correlation & AI Engine]
        StaticAudit & InfraAudit & ActiveAudit & IntelAudit --> Correlator[17 Attack Chain Correlator]
        Correlator --> CVSS[CVSS v3.1 Scoring & Risk Grade]
        Correlator --> History[(SQLite Scan History & Diff Engine)]
    end

    subgraph OUTPUT [05. Telemetry & Reporting]
        CVSS --> HTML[Interactive D3.js Dossier: report.html]
        CVSS --> JSON[Structured Finding Export: report.json]
        CVSS --> NDJSON[Live Event Stream: --json-stream]
        CVSS --> Diff[Regression Diff: recon_diff.json]
    end
```

---

## 3. The 24-Scanner Security Matrix

WebRipper Recon 5.0 executes 24 specialized Python audit scanners plus external CLI tool orchestration against mirrored assets, server headers, and network endpoints:

| Scanner | ID / Module | Category | Capabilities & Detection Logic |
| :--- | :--- | :--- | :--- |
| **01** | `scenarios.py` | Intelligence | Targeted bug bounty canary probes via FTS5 database matching detected tech stacks. |
| **02** | `tech.py` | Perimeter | Fingerprints CMSs, web frameworks, CDNs, servers, and passive Favicon MD5 hashes. |
| **03** | `secrets.py` | AppSec | Shannon entropy analysis & 30+ regexes for AWS, Google, GitHub, JWT, Stripe, SSH keys. |
| **04** | `endpoints.py` | API Recon | Discovers REST, GraphQL, WebSocket, and Next.js routes plus OpenAPI/Swagger (JSON/YAML with local `$ref`), HTML form actions/fields, link query params, response JSON keys, `Allow` methods, and inferred path params. Fetches discovered endpoints when `scan_paths` is enabled on non-`quick` profiles. |
| **05** | `javascript.py` | Client-Side | Static taint analysis for DOM XSS sinks (`eval`, `innerHTML`, `document.write`). |
| **06** | `forms.py` | Auth / CSRF | Audits HTML `<form>` tags for plaintext transmission, missing CSRF tokens, file uploads, external actions, and hidden/readonly sensitive fields; passively inspects downloaded OpenAPI/Swagger and JSON Schema documents for client-supplied price/total/amount/role-like fields (no mutation requests). |
| **07** | `cookies.py` | Session Sec | Verifies `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`, prefix rules). |
| **08** | `cves.py` | Known CVEs | Cross-references identified software versions with public CVE and exploit databases. |
| **09** | `headers.py` | Perimeter | Evaluates `HSTS`, `CSP`, `X-Frame-Options`, `Permissions-Policy`, and security headers. |
| **10** | `cors.py` | Origin Audit | Discovers candidate URLs from captured requests, prior `endpoints`/`paths` findings, direct JS/HTML route extraction, and crawled pages (prioritizing API/JSON paths, skipping static extensions, scope-guarded, capped at 30 URLs). Probes attacker and `null` `Origin` headers; `CORSValidator` marks `VERIFIED` only on dynamic origin reflection with `Access-Control-Allow-Credentials: true`. |
| **11** | `tls.py` | Cryptography | Checks certificate expiration, self-signed chains, and deprecated TLS 1.0/1.1 protocols. |
| **12** | `dns.py` | DNS / OSINT | Resolves A, AAAA, MX, TXT, SPF, CNAME records; detects dangling CNAME pointers. |
| **13** | `portscan.py` | TCP Perimeter | Non-blocking socket port scanner (ports 21–8443) with HTTP active banner grabbing. |
| **14** | `waf.py` | WAF Profiling | Fingerprints Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, and Fastly. |
| **15** | `subdomains.py`| Host Discovery| Resolves curated high-value subdomains (`api`, `dev`, `stage`, `admin`, `vpn`, `auth`). |
| **16** | `paths.py` | Sensitive Paths| Probes for exposed `.env`, `.git`, `backup.sql`, `phpinfo.php`, `/admin`, `.DS_Store` with soft-404/SPA catch-all filtering; detects web server directory listings (`Index of /`, `Directory listing for /`, `Parent Directory` links) in both active probes and crawled HTML pages (ignoring JSON bodies). |
| **17** | `vulns.py` | Active Injections| Non-destructive canary injection probes for Reflected XSS, SQLi errors, Open Redirects, SSRF. |
| **18** | `github_dork.py`| OSINT | Generates targeted GitHub search dork URLs to locate external repository leaks. |
| **19** | `emails.py` | OSINT | Extracts corporate email addresses, author metadata, and contact directories. |
| **20** | `screenshots.py`| Visual Recon | Captures high-resolution full-page PNG screenshots via Playwright. |
| **21** | `bola.py` | AuthZ / IDOR | Dual-identity differential replay for BOLA/IDOR and BFLA (`--identity-a-*`/`--identity-b-*`), plus adjacent numeric ID (`id-1`/`id+1`) checking against a not-found baseline (runs when `--bola`/`scan_bola=True` even without configured identities; capped at 25 path shapes). |
| **22** | `graphql.py` | API Security | GraphQL introspection, field-suggestion schema recovery, depth & batching checks. |
| **23** | `llmapp.py` | AI Security | Prompt injection canary verification (`WR_CANARY_*`) on LLM/chat endpoints (`--llm`). |
| **24** | `mcptarget.py` | Agent Sec | Model Context Protocol (MCP) endpoint tool enumeration & security audit (`--mcp-target`). |
| **Ext** | `app/tools/*` | CLI Tools | Coordinates external binaries (Nmap, Nikto, Nuclei, SQLmap, Gobuster, SSLScan, HTTPX, Subfinder, OWASP ZAP). |

---

## 4. Offline Vulnerability Scenario Intelligence Engine

WebRipper Recon 5.0 embeds an offline SQLite FTS5 database ([`app/intelligence/intel.db`](file:///c:/Users/JAI/Desktop/webripper2.0/app/intelligence/intel.db)) containing **30,296 indexed intelligence records**:

```
┌────────────────────────────────────────────────────────────────────────┐
│                   WEBRIPPER RECON INTELLIGENCE CATALOG                 │
├────────────────────────────────────────────────────────────────────────┤
│ • 11,835 Nuclei Community Signatures & Matchers                       │
│ • 15,219 HackerOne Disclosed Bug Bounty Reports (with Payouts)         │
│ •  1,790 CISA Known Exploited Vulnerabilities (KEV) Catalog            │
│ •  1,362 Curated Scenario Canary Recipes                               │
│ •     76 Subdomain Takeover Cloud Fingerprints                         │
│ •     14 PortSwigger Advanced Web Research Methodologies               │
└────────────────────────────────────────────────────────────────────────┘
```

### Targeted Canary Probing (Zero WAF Noise)
Rather than firing thousands of brute-force requests, **Scanner #21** identifies the target's technology stack (e.g., Next.js, Spring Boot, Laravel, Django, WordPress) and dispatches only **15–20 high-confidence, non-destructive canary verification requests**.

Query the database directly from the CLI:
```bash
python -m app.main --intel-query "Spring Boot Actuator"
python -m app.main --intel-query "Next.js Server Actions"
```

---

## 5. Correlated Attack Chains (Chains 1–15)

The correlation engine ([`app/correlator.py`](file:///c:/Users/JAI/Desktop/webripper2.0/app/correlator.py)) synthesizes isolated low- and medium-severity findings into actionable multi-step attack scenarios:

* **Chain 01**: Source Code Leak (`.git`) → Credential Extraction → Direct Database Access.
* **Chain 02**: DOM XSS Sink + Missing CSP + Missing `HttpOnly` → Session Hijacking.
* **Chain 03**: Sensitive Form + Missing CSRF Token → Unauthorized Account Modification.
* **Chain 04**: Subdomain Takeover + Wildcard Parent Domain Cookie → Global Session Hijacking.
* **Chain 05**: CORS Wildcard Origin + Credentials + Sensitive API → Cross-Origin Data Exfiltration.
* **Chain 06**: Exposed Admin Interface + Disclosed Credentials + No Rate Limit → Administrative Takeover.
* **Chain 07**: Multiple Critical Perimeter Ports Exposed → Direct Infrastructure Attack.
* **Chain 08**: Deprecated TLS 1.0/1.1 + Plaintext Login Form → Network Credential Interception.
* **Chain 09**: Known Unpatched Critical CVE + Exposed Service → Public Exploit Application.
* **Chain 10**: Next.js Server Actions + Exposed Source Maps → Internal Backend Schema Exploitation.
* **Chain 11**: Spring Boot Actuator (`/env`, `/heapdump`) + SSRF → Cloud IMDS / IAM Role Takeover.
* **Chain 12**: Subdomain Takeover + OAuth Callback Whitelist → Global Account Hijacking.
* **Chain 13**: CORS Origin Reflection + User API Endpoint → Client-Side Mass PII Exfiltration.
* **Chain 14**: GraphQL Introspection + Array Query Batching → Rate-Limit Bypass & Data Extraction.
* **Chain 15**: HTTP Request Smuggling (CL.TE / TE.CL) + Cache Header → Persistent Web Cache Poisoning.

```text
  [ ATTACK CHAIN CORRELATION // MULTI-STAGE EXPLOIT MAPPING ]

   ┌────────────────────────────────┐         ┌────────────────────────────────┐
   │  PHASE 1: RECON / ASSET LEAK   │         │  PHASE 2: DECOMPILATION        │
   │  Crawler mirrors production JS ├────────►│  Reconstruct original TS types │
   │  /_next/static/chunks/*.js.map │         │  and internal API endpoints    │
   └────────────────────────────────┘         └────────────────────────────────┘
                                                               │
                                                               ▼
   ┌────────────────────────────────┐         ┌────────────────────────────────┐
   │  CVSS v3.1 SEVERITY: HIGH      │         │  PHASE 3: TARGETED ACTION      │
   │  Impact: Unauthorized backend  │◄────────┤  Forge Next-Action headers &   │
   │  state mutation & data access  │         │  tamper with Server Actions    │
   └────────────────────────────────┘         └────────────────────────────────┘
```

---

## 6. Installation & Prerequisites

### System Requirements
* **Operating System**: Windows 10/11, macOS, Linux (Ubuntu 20.04+, Debian, RHEL).
* **Python Runtime**: Python 3.11, 3.12, 3.13, or 3.14 (64-bit).
* **Chromium**: Managed automatically via Playwright.

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/Godswillplay/webripper.git
cd webripper

# 2. Create and activate a virtual environment
python -m venv .venv

# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 3. Install runtime & dev/test dependencies
pip install -r requirements.txt -r dev-requirements.txt

# 4. Install Playwright browser engine
playwright install chromium

# 5. Verify the installation (445+ tests)
pytest tests/ -v
```

---

## 7. Command-Line Reference & Invocations

### Interactive Terminal Wizard (Live CLI Session)
Run `python -m app.main --wizard` (or `python main.py`) to launch the interactive prompt-driven setup:

```text
 ╔══════════════════════════════════════════════════════════════════════════════════════════════╗
 ║                         WEBRIPPER RECON 5.0 — INTERACTIVE TERMINAL WIZARD                    ║
 ╠══════════════════════════════════════════════════════════════════════════════════════════════╣
 ║  [?] Target domain or URL        : https://staging.example.com                               ║
 ║  [?] Scan profile                : [2] Standard (Balanced passive recon + active probes)    ║
 ║  [?] Crawler traversal depth     : 2                                                         ║
 ║  [?] Concurrency workers [1-50]  : 10                                                        ║
 ║  [?] Request delay jitter (sec)  : 0.1                                                       ║
 ║  [?] HTML report destination     : report.html                                               ║
 ║  [?] JSON findings export path   : report.json                                               ║
 ║  [?] Dispatched security modules : [X] All 21 Active & Passive Scanners                      ║
 ║                                                                                              ║
 ║  [>] Launching headless stealth Playwright engine...                                         ║
 ║  [>] Running 24 scanners & querying 30,296 offline vulnerability scenario recipes...         ║
 ╚══════════════════════════════════════════════════════════════════════════════════════════════╝
```

### Common Operational Commands

```bash
# 1. Interactive Terminal Wizard (human-guided walkthrough)
python -m app.main --wizard

# 2. Automated audit with HTML report and JSON findings
python -m app.main https://target.local -o report.html --json report.json

# 3. Stealth passive reconnaissance (zero active network payloads)
python -m app.main https://target.local --profile quick --scanners secrets,headers,tech,cves

# 4. Authenticated API audit with bearer token and request delay
python -m app.main https://target.local --token "ey..." --delay 0.5 -o report.html

# 5. Real-time NDJSON telemetry stream (ideal for CI/CD & AI agents)
python -m app.main https://target.local --json-stream

# 6. Baseline regression diffing
python -m app.main https://target.local --diff prev_report.json -o diff_report.html

# 7. Start native Model Context Protocol (MCP) server
python -m app.mcp
```

### Complete Flag Matrix

| Flag | Argument | Default | Description |
| :--- | :--- | :--- | :--- |
| `target` or `--url` | String | Positional | Primary target URL or domain for authorized audit. |
| `--profile` | Enum | `standard` | Audit profile: `quick` (passive), `standard` (balanced), `aggressive` (active). |
| `-o`, `--output` | Filepath | None | Destination path for self-contained D3.js interactive HTML report. |
| `--json` | Filepath | None | Destination path for machine-readable JSON finding report. |
| `--depth` | Integer | `2` | Link crawler traversal depth limit. |
| `--timeout` | Integer | `30` | Socket and HTTP request timeout in seconds. |
| `--delay` | Float | `0.0` | Injected delay between requests (seconds) for rate limit evasion. |
| `--scanners` | Comma-List | All | Filter scanners (e.g. `secrets,headers,scenarios,endpoints`). |
| `--bola` | Flag | `False` | Enables BOLA/IDOR & BFLA scanner (`bola.py`); runs adjacent-ID check even without identities. |
| `--graphql` | Flag | `False` | Enables GraphQL schema & authorization auditor (`graphql.py`). |
| `--llm`, `--llmapp` | Flag | `False` | Enables AI/LLM prompt injection canary scanner (`llmapp.py`). |
| `--mcp-target` | Flag | `False` | Enables Model Context Protocol target auditor (`mcptarget.py`). |
| `--source-dir` | Directory | None | Opt-in white-box lane: extract routes, visible auth guards and dangerous sinks from local source. Static candidates are capped at POSSIBLE and feed dynamic hypotheses when a target is also given; target may be omitted for source-only analysis. |
| `--template-dir` | Directory | None | Run declarative YAML HTTP templates. Identical safe requests are clustered/deduplicated and a random-path host calibration suppresses soft-404/catch-all matches (`--no-template-clustering`, `--no-template-calibration` opt out). |
| `--allow-incomplete-candidates` | Flag | `False` | Do not exit `6` when static/template/scanner/hypothesis candidates remain unresolved. |
| `--no-scenarios` | Flag | `False` | Disables Scanner #21 (vulnerability scenario canary probes). |
| `--no-tools` | Flag | `False` | Disables external tool execution (Nmap, Nuclei, SQLmap). |
| `--no-dedup` | Flag | `False` | Disables SimHash clustering and cross-scanner header/cookie deduplication. |
| `--cookie` | String | None | Session cookie string for authenticated audits. |
| `--token` | String | None | Bearer token for authenticated API audits. |
| `--header` | String | None | Custom HTTP header (format `'Name: Value'`, repeatable). |
| `--json-stream` | Flag | `False` | Streams real-time NDJSON audit telemetry directly to `stdout`. |
| `--stream-file` | Filepath | None | Writes real-time NDJSON telemetry to a designated log file. |
| `--diff` | Filepath | None | Compares current scan against a prior JSON baseline report. |
| `--intel-query` | String | None | Queries local SQLite FTS5 intelligence catalog and exits. |
| `--wizard` | Flag | `False` | Launches the interactive terminal configuration wizard. |
| `--mcp` | Flag | `False` | Starts the Model Context Protocol stdio server. |
| `-q`, `--quiet` | Flag | `False` | Suppresses decorative output; preserves machine exit code. |
| `-v`, `--verbose` | Flag | `False` | Displays per-file download and scanning debug telemetry. |

---

## 8. Semantic Exit Codes

WebRipper Recon adheres to deterministic exit codes for programmatic automation and CI/CD gating:

| Exit Code | Constant | Meaning & Recommended Action |
| :---: | :--- | :--- |
| **`0`** | `CLEAN` | Scan completed successfully. Zero CRITICAL or HIGH findings detected. |
| **`1`** | `ERROR` | Operational failure (syntax error, invalid CLI flags, invalid URL scheme). |
| **`2`** | `RISK_DETECTED` | **CRITICAL** or **HIGH** severity security findings detected. Gate the build. |
| **`3`** | `TARGET_UNREACHABLE` | Target host could not be reached (connection refused, host down, DNS error). |
| **`4`** | `RATE_LIMITED` | Target enforced HTTP 429 Too Many Requests. Increase `--delay` and retry. |
| **`5`** | `WAF_BLOCKED` | Request traffic was intercepted by a WAF or Security Gateway (HTTP 403). |
| **`6`** | `CANDIDATES_INCOMPLETE` | Candidate reconciliation queue has queued/testing/blocked leads. This is not a clean result. |

---

## 9. Model Context Protocol (MCP) Integration

WebRipper Recon provides an embedded stdio JSON-RPC 2.0 server ([`app/mcp/server.py`](file:///c:/Users/JAI/Desktop/webripper2.0/app/mcp/server.py)) compatible with **Claude Code**, **Cursor**, **Antigravity**, and **Claude Desktop**.

### Cursor & Claude Code Configuration (`.cursor/mcp.json` or `.mcp.json`)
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

### Available MCP Tools

* **`webripper_scan`**: Runs an authorized background security audit against a target URL with configurable profiles and scanner filters (requires `'authorized': true` for active modules).
* **`lookup_vulnerability_intelligence`**: Instantly searches 30,296 records across Nuclei, HackerOne, CISA KEV, and PortSwigger recipes using SQLite FTS5.
* **`run_canary_probe`**: Executes a single non-destructive canary verification probe against a specific URL endpoint.
* **`get_attack_chains`**: Synthesizes correlated multi-stage attack paths from past or active scan findings with weakest-link confidence validation.
* **`list_scans`**: Queries scan history, finding counts, and risk grades from local SQLite history.
* **`webripper_watch_poll`**: Executes a scheduled watch mode cycle for an authorized target and returns change-only briefings.
* **`webripper_diff_scans`**: Computes an attack-surface diff between two historical scans, surfacing new, resolved, or mutated findings.
* **`dismiss_finding`**: Locally dismisses a finding or rule ID as a known false positive to suppress or downrank it in future audits.
* **`get_feedback_stats`**: Retrieves statistical telemetry on active local false-positive suppression rules.

---

## 10. Proof-Based Validation & Confidence Model

WebRipper Recon 5.0 enforces a strict **Proof Mandate**:
> **Invariant**: No scanner may mark a finding as `VERIFIED`. Scanners output candidates with `LIKELY` or `POSSIBLE` confidence. A finding is elevated to `VERIFIED` **only** when an independent, proof-based validator executes and attaches verifiable cryptographic or differential evidence to `metadata["proof"]`.

### Verified Finding Proof Structure
Every verified finding contains a machine-checkable proof object:
```json
{
  "validator": "cors",
  "request": {
    "url": "https://target.com/api/user",
    "method": "GET",
    "headers": {"Origin": "https://evil-attacker.com"}
  },
  "response": {
    "status": 200,
    "headers": {
      "access-control-allow-origin": "https://evil-attacker.com",
      "access-control-allow-credentials": "true"
    }
  },
  "observed_delta": {
    "origin_reflected": true,
    "credentials_allowed": true
  }
}
```

### Report Quality & External Tool Detector Honesty
* **Confidence-Grouped Report Summary**: Both HTML (`#findings-summary`) and JSON (`findings_summary`) reports start with a summary grouped by confidence (`VERIFIED` → `LIKELY` → `POSSIBLE` → `INFO`) with an explicit `proof_attached` indicator on every entry.
* **Proof Enforcement at Report Time**: A finding is reported as `VERIFIED` only when a non-empty `metadata["proof"]` artifact is attached (and `VERIFIED` findings always include both `proof` and non-empty `evidence` fields). Any finding claiming `VERIFIED` without proof is downgraded to `POSSIBLE` in the report with `downgraded_from: "VERIFIED"` and `downgrade_reason: "missing_proof"`.
* **Honest External Tool Detection (`app/tools/detector.py`)**: Tools with a `check_args` version command are reported as `installed` **only** when that version command executes and exits with code `0` within 5 seconds (resolving interpreters for `.py`/`.pl`/`.jar`/`.bat`/`.cmd` scripts). Failures (missing binary, timeout, missing interpreter, non-zero exit) record the exact reason in `ToolStatus.reason`. Portable files without `check_args` (e.g., Burp JAR) only verify file existence.

### Validator Capabilities:
* **XSS**: Headless DOM canary execution verification. Degrades gracefully to `POSSIBLE` when headless browser is unavailable.
* **SQLi**: Two-stage validation combining database dialect syntax error delta and deterministic boolean-blind timing differential ($\ge 2.5\times$ baseline threshold).
* **CORS**: Differential cross-origin reflection with `Access-Control-Allow-Credentials: true`. Rejects generic wildcard `*` headers.
* **Open Redirect**: Location header target destination verification. Rejects local relative paths (`/login`).
* **Exposed Files**: Magic byte signature checking (`ref: refs/heads/` for `.git`, `[core]` for gitconfig, `PK\x03\x04` for zip archives). Soft-404 catch-all pages are rejected.
* **Secrets**: High Shannon entropy analysis ($H \ge 3.8$), known vendor prefix parsing, and regex exclusion of documentation example bait (`AKIAIOSFODNN7EXAMPLE`).
* **Canaries**: Deterministic response body token delta. Rejects status-only 200 matches.

---

## 11. Submission-Quality Guard & SimHash Deduplication

Eliminates repetitive finding spam across templated paths using a deterministic 64-bit **SimHash** and Hamming distance clustering:

1. **Normalized URL Shapes**: Converts `/users/123/profile` and `/users/456/profile` to normalized structural shapes (`/users/{num}/profile`).
2. **Hamming Distance $\le 4$ Clustering**: Groups similar parameter variants across thousands of pages into a single finding with all URLs indexed under `metadata["grouped_locations"]`.
3. **Cross-Scanner Header/Cookie Deduplication**: `deduplicate_scan_results()` removes duplicate security-header and cookie findings referring to the same URL and issue across `ScanResult` objects when `enable_dedup=True`.
4. **Duplicate Risk Scorer**: Queries local `intel.db` FTS5 tables across HackerOne disclosures, CVEs, and known public templates. Flags findings with `HIGH_DUPLICATE_RISK` and warns when unverified (`NO_PROOF_ATTACHED`).

---

## 12. Dual-Identity Differential Engine (BOLA/IDOR & BFLA)

Automates multi-identity authorization boundary testing across multi-tenant applications:

```bash
# Execute differential BOLA/BFLA authorization audit
python -m app.main https://target.com \
  --identity-a-cookie "session=tenant_a_token" \
  --identity-b-cookie "session=tenant_b_token" \
  --authorized
```

* **Object Replay**: Crawls application objects as Identity A (numeric IDs, UUIDs, tenant routes) and replays identical requests as Identity B and Unauthenticated.
* **Adjacent-ID Check (No Dual Identities Required)**: When `--bola` (`scan_bola=True` or `--scanners bola`) is enabled without identity credentials, `BOLAScanner` skips identity-based BOLA/BFLA replay and runs only the adjacent numeric ID check (`id-1`/`id+1` compared against an `orig_id + 999999999` not-found baseline, capped at 25 deduplicated `<resource>/{id}` path shapes).
* **Leakage Detection**: Flags BOLA when Identity B successfully reads Identity A's data, verified by body similarity ($\ge 85\%$) and tenant marker leakage.
* **BFLA Auditing**: Replays Identity A's privileged/admin routes as Identity B to verify broken function-level authorization.

---

## 13. Validated Attack Chains (Weakest-Link Evaluation)

Synthesizes complex, multi-stage attack scenarios from isolated perimeter findings. Governed by the strict **Weakest-Link Invariant**:
$$\text{Confidence}(\text{Chain}) = \min_{s \in \text{Steps}} \text{Confidence}(s)$$

* **Non-Destructive Step Probing**: Probes each link in the correlated chain using strictly read-only checks (GET/HEAD or passive inspection). Never mutates remote state.
* **Hypothetical Badging**: If any step in a chain cannot be conclusively proven without destructive exploits, the chain confidence remains `POSSIBLE` or `LIKELY` and is badged `HYPOTHETICAL` in HTML and JSON reports.

---

## 14. Continuous Diff Briefings ("Watch" Mode)

Enables autonomous continuous monitoring and attack surface regression testing:

```bash
# Start watch mode from a configuration file
python -m app.main watch --config targets.json

# Or compute a change-only diff between two historical scans
python -m app.main https://target.local --diff previous_scan_recon_report.json
```

* **Change-Only Briefings**: Produces clean, actionable diff summaries (`briefing.md`, `briefing.json`) highlighting **new**, **changed**, and **resolved** findings.
* **Agent Integration**: Exposes `webripper_watch_poll` and `webripper_diff_scans` over MCP for autonomous orchestration in background loops.

---

## 15. AI / LLM Application & MCP Target Testing

Audits emerging generative AI application and agent tool endpoints:

* **LLM Prompt Injection Scanner (`--llm`)**: Identifies chat, completion, and agent prompt endpoints (`/api/chat`, `/v1/chat/completions`). Dispatches prompt-injection canaries carrying unique out-of-band markers (`WR_CANARY_<uuid>`). Elevates to `VERIFIED` strictly when the marker reflects in the completion. **Zero LLM-as-judge hallucinations**.
* **MCP Target Auditor (`--mcp-target`)**: Enumerates Model Context Protocol tools via JSON-RPC stdio/SSE; detects exposed shell/file execution tools accessible without authentication and tool description prompt injections.

---

## 16. GraphQL Security Auditing (`--graphql`)

Deep reconnaissance and security auditing of GraphQL services:
* **Introspection Auditing**: Tests `__schema` queries across common paths (`/graphql`, `/api/graphql`, `/gql`, `/query`).
* **Field-Suggestion Schema Reconstruction**: Automatically recovers hidden types and query fields when introspection is disabled via GraphQL syntax error suggestions.
* **Abuse Controls**: Audits query depth limits, batching amplification, and integrates with the Dual-Identity Engine for GraphQL object-level authorization (BOLA).

---

## 17. Local Feedback Loop & Live Intel Updates

Maintains a personalized false-positive suppression profile stored in local SQLite (`~/.webripper/feedback.db`):

```bash
# View local suppression telemetry and feedback statistics
python -m app.main intel feedback-stats

# Dismiss a known noisy rule or false positive locally
python -m app.main intel dismiss <rule_id>

# Fetch live delta updates for local CVE and threat intelligence database
python -m app.main intel update
```

> **Intel Freshness Warning**: At scan startup, WebRipper checks `intel.db` metadata (`intel_version.updated_at`), falling back to `cisa_kev.date_added` and the bundled `cisa_kev.json` snapshot header (`catalogVersion` / `dateReleased`). If the data is older than 14 days (or metadata is missing), scan startup emits a clear warning naming the refresh command (`py -m app.main intel update`) and **never auto-downloads** during scans.

---

## 18. Public Benchmark Harness & Ground Truth Scorecard

WebRipper Recon 5.0 includes an automated benchmark harness (`benchmarks/runner.py`) evaluated against local fixture suites modelled on OWASP Juice Shop, WebGoat, and crAPI vulnerability classes (plus `--live` mode against an ephemeral local HTTP testbed):
* **OWASP Juice Shop** (15 ground-truth targets in modelled fixtures)
* **OWASP WebGoat** (12 ground-truth targets in modelled fixtures)
* **crAPI** (10 ground-truth targets in modelled fixtures)

```bash
# Execute offline deterministic benchmark evaluation
python -m benchmarks.runner --output BENCHMARK.md --format markdown --min-f1 0.70

# Execute live scanner evaluation against ephemeral local HTTP testbed
python -m benchmarks.runner --live --output "" --min-f1 0.20
```

Current deterministic fixture benchmark performance across 37 modelled testbed targets (32 TP, 27 Verified, 5 Missed, 2 FP):
* **Precision**: $94.12\%$
* **Recall**: $86.49\%$
* **Overall $F_1$ Score**: $0.9014$ ($90.14\%$)
* Comprehensive benchmark results are tracked in [BENCHMARK.md](file:///c:/Users/JAI/Desktop/webripper2.0/BENCHMARK.md).

---

## 19. Semantic Exit Codes

WebRipper returns deterministic semantic exit codes for automated CI/CD gating:

| Code | Status | Meaning |
|:---:|:---|:---|
| **`0`** | `CLEAN` | Scan completed successfully with zero Critical or High findings. |
| **`1`** | `FATAL_ERROR` | Syntax error, bad arguments, or unhandled exception. |
| **`2`** | `HIGH_OR_CRITICAL` | One or more Critical or High severity vulnerabilities detected. |
| **`3`** | `TARGET_UNREACHABLE`| Target host could not be reached, DNS failed, or connection refused. |
| **`4`** | `RATE_LIMITED` | HTTP 429 Too Many Requests encountered during crawl or audit. |
| **`5`** | `WAF_BLOCKED` | WAF/CDN challenge or blocking page encountered (Cloudflare, Akamai, etc.). |
| **`6`** | `CANDIDATES_INCOMPLETE` | Candidate queue incomplete; unresolved leads remain, so the run is not clean. |

> **Exit Code Priority Hierarchy**: $2 > 3 > 5 > 4 > 6 > 1 > 0$. If both a rate limit and a critical vulnerability occur, code `2` is returned.

---

## 20. CI/CD Pipeline Integration (GitHub Actions)

Integrate WebRipper Recon directly into your security regression testing pipeline:

```yaml
name: Security Reconnaissance & Posture Audit

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  security-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4

      - name: Set up Python 3.11
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"
          cache: "pip"

      - name: Install Dependencies
        run: |
          pip install -r requirements.txt
          playwright install chromium

      - name: Execute Security Audit
        run: |
          python -m app.main https://staging.example.com \
            --profile standard \
            -o report.html \
            --json report.json
        # Exit code 2 will automatically fail the job if CRITICAL/HIGH findings are found.

      - name: Upload Security Findings
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-recon-report
          path: |
            report.html
            report.json
```

---

## 21. Security & Legal Notice

WebRipper Recon 5.0 is designed strictly for **authorized security audits, defensive posture assessments, and vulnerability remediation** on systems, domains, and applications owned by you or where you possess explicit, written permission from the system owner.

Unauthorized scanning, probing, or testing of third-party systems without prior authorization violates the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and international cybersecurity statutes.

---
*WebRipper Recon 5.0 — Pure-CLI & Agent-Native Security Engineering.*

## Live-execution red-team core

For operator-owned, lab, or explicitly authorized systems. Live actions
execute for real (managed shell sessions, persistence install/remove,
privilege-escalation checks, credential-access audit, SSH lateral
movement, lab C2 listener/agent, live evasion delivery) and are fenced
in code: explicit `--live-allowlist` (hosts, `*.domains`, IPs, CIDRs,
filesystem roots), `--redteam --authorized`, the state-changing approval
gate, an audit log of every action, a kill switch, dry-run by default
(`--live-execute` to run), and a cleanup registry that records the
inverse of every state change before it happens (`--cleanup` rolls back).

```bash
# Plan only (dry-run):
python -m app.main https://lab.example.com --mode redteam --redteam \
  --authorized --live-redteam --live-allowlist "lab.example.com,/home/lab" \
  --live-root /home/lab --live-actions session,privesc,persistence \
  --live-persistence shell-rc --live-cleanup-registry cleanup.json
# Execute, then roll back:
#   ... same flags plus --live-execute
python -m app.main https://lab.example.com --mode redteam --redteam \
  --authorized --cleanup --live-execute \
  --live-allowlist "lab.example.com,/home/lab" \
  --live-cleanup-registry cleanup.json
```

WinRM is an interface stub (injectable transport, no bundled protocol).
The lab C2 listener binds loopback/private allowlisted addresses only,
and the agent refuses non-allowlisted controllers.
