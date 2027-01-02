# WEBRIPPER RECON 6.5 — COMPREHENSIVE ARCHITECTURE & OPERATIONAL MANUAL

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
 │  CORE: Pure Python 3.11+       AUDIT: 37 Scanner Modules       INTELLIGENCE: 34,825 FTS5 Recs   │
 │  RUNTIME: Headless / Zero-GUI  CHAINS: 23 Correlated Attack Chains PROTOCOL: MCP JSON-RPC 2.0 Stdio│
 └────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Tests: pytest](https://img.shields.io/badge/tests-pytest-brightgreen.svg)](tests/)
[![Local Intel DB](https://img.shields.io/badge/Intel-Local%20SQLite%20FTS5-success.svg)](app/intelligence/)
[![MCP Ready](https://img.shields.io/badge/MCP-JSON--RPC%202.0-purple.svg)](app/mcp/)
[![Intelligence: 34K+ Records](https://img.shields.io/badge/Intel%20DB-34%2C825%20Records-orange.svg)](app/intelligence/)

> **WebRipper Recon 6.5** is an authorized-use, pure-CLI, proof-based briefing engine and web security reconnaissance platform. Its intelligence database is local (SQLite FTS5, no lookup service needed at scan time), but scanning itself talks to the target over the network, and opt-in features (`intel update`, external tools, the local-AI endpoint) may make their own network calls. Default scanner probes are designed to be non-destructive; explicitly opt-in state-changing lanes (`--business-logic`, `--redteam`, `--live-execute`) are not — see §7 and §21. It combines proof-verified vulnerability validation (zero `VERIFIED` without cryptographic or differential proof, universal negative-control gating, and exchange-bound HTTP evidence), SimHash cluster deduplication, dual-identity differential authorization auditing (BOLA/BFLA), counterfactual authorization experiments, attack chain verification, continuous diff briefings ("watch" mode), AI/MCP target auditing, and an embedded JSON-RPC 2.0 Model Context Protocol (MCP) server for autonomous AI coding agents (**Claude Code**, **Cursor**, **Antigravity**) and CI/CD pipelines.

### Table of Contents

1. [Executive Summary & Purpose](#1-executive-summary--purpose)
2. [High-Level Architectural Flow & Repository Layout](#2-high-level-architectural-flow--repository-layout)
3. [The Scanner Matrix (37 scanners)](#3-the-scanner-matrix-37-scanners)
4. [Local Vulnerability Scenario Intelligence Engine](#4-local-vulnerability-scenario-intelligence-engine)
5. [Correlated Attack Chains (Chains 1–23)](#5-correlated-attack-chains-chains-123)
6. [Installation & Prerequisites](#6-installation--prerequisites)
7. [Command-Line Reference & Invocations](#7-command-line-reference--invocations)
8. [Semantic Exit Codes](#8-semantic-exit-codes)
9. [Model Context Protocol (MCP) Integration](#9-model-context-protocol-mcp-integration)
10. [Proof-Based Validation & Confidence Model](#10-proof-based-validation--confidence-model)
11. [Submission-Quality Guard & SimHash Deduplication](#11-submission-quality-guard--simhash-deduplication)
12. [Dual-Identity Differential Engine (BOLA/IDOR & BFLA)](#12-dual-identity-differential-engine-bolaidor--bfla)
13. [Validated Attack Chains (Weakest-Link Evaluation)](#13-validated-attack-chains-weakest-link-evaluation)
14. [Continuous Diff Briefings ("Watch" Mode)](#14-continuous-diff-briefings-watch-mode)
15. [AI / LLM Application & MCP Target Testing](#15-ai--llm-application--mcp-target-testing)
16. [GraphQL Security Auditing (`--graphql`)](#16-graphql-security-auditing---graphql)
17. [Local Feedback Loop & Live Intel Updates](#17-local-feedback-loop--live-intel-updates)
18. [Public Benchmark Harness & Ground Truth Scorecard](#18-public-benchmark-harness--ground-truth-scorecard)
19. [CI/CD Pipeline Integration (GitHub Actions)](#19-cicd-pipeline-integration-github-actions)
20. [Security & Legal Notice](#20-security--legal-notice)
21. [Live-Execution Red-Team Core](#live-redteam)

---

## 1. Executive Summary & Purpose

**WebRipper Recon 6.5** is an agent-native web security reconnaissance and attack-surface auditing engine built in Python 3.11+, for use only on systems you own or are authorized to test. Default probes are designed to be non-destructive; state-changing checks are opt-in and gated (see §7). 

Designed for DevSecOps engineers, security researchers, and autonomous AI coding agents (**Claude Code**, **Cursor**, **Antigravity**, **Hermes**), WebRipper Recon consolidates asset discovery, stealth scraping, 37-scanner-module vulnerability auditing, local bug bounty scenario intelligence, and multi-stage attack chain correlation into a high-performance headless architecture.

### Key Capabilities
* **Pure CLI & Agent-Native Architecture**: Completely headless with zero desktop GUI dependencies. Run interactively with the terminal wizard (`--wizard`) or non-interactively in CI/CD pipelines and AI agent tool loops.
* **Semantic Exit Codes**: Deterministic status codes (`0` Clean, `1` Error, `2` High/Critical Finding, `3` Target Unreachable, `4` Rate Limited, `5` WAF Blocked, `6` Candidate Queue Incomplete) for automated build gating (§8).
* **Local Scenario Intelligence (the `scenarios` scanner)**: Embedded SQLite FTS5 database (`intel.db`) containing **34,825 indexed intelligence records** (Nuclei templates, HackerOne bug bounty reports, CISA KEV entries, PortSwigger research techniques, and cloud takeover fingerprints). Issues 15–20 focused canary verification probes matching detected tech stacks.
* **Native Model Context Protocol (MCP) Server**: Embedded stdio JSON-RPC 2.0 server (`python -m app.mcp`) providing 19 agent tools (`webripper_scan`, `list_specialist_lanes`, `get_counterfactual_experiments`, `lookup_vulnerability_intelligence`, `run_canary_probe`, `get_attack_chains`, `list_scans`, `webripper_watch_poll`, `webripper_diff_scans`, `dismiss_finding`, `get_feedback_stats`, `get_planner_state`, `get_task_leases`, `steer_task_lease`, `retest_findings`, `get_approval_gates`, `steer_scan`, `opplan_validate`, `sandbox_check`).
* **Real-Time NDJSON Streaming & Diffing**: Stream live structured audit events via `--json-stream` and automatically calculate security regressions against baselines using `--diff`.
* **23 Correlated Attack Chains**: Correlates isolated findings into composite attack paths (e.g., Next.js Server Actions + Source Maps, Spring Boot Actuators + Cloud IMDS SSRF, Subdomain Takeover + OAuth Callback Whitelist).
* **Stealth Playwright Crawler**: Anti-fingerprinted browser crawling with Shadow DOM penetration, network traffic recording (Fetch/XHR/WebSocket), and adaptive auto-throttling.
* **Interactive D3.js Threat Dossier**: Self-contained single-file HTML reports featuring force-directed attack graphs, CVSS 3.1 risk scores, and machine-readable JSON exports.

```text
                     .---.
                    /     \               [+] MISSION RECONNAISSANCE COCKPIT [+]
                   | () () |
                    \  ^  /               TARGET  : https://staging.example.com
                     |||||                PROFILE : STANDARD (Balanced Audit, Depth 2)
                     |||||                ENGINE  : WebRipper Recon 6.5 (Pure-CLI)
                 .---'     '---.          STATUS  : Scanners Dispatched     | AutoThrottle ±15%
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

## 2. High-Level Architectural Flow & Repository Layout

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

    subgraph AUDIT [03. 37-Module Scanner Audit Matrix]
        Mirror --> StaticAudit[Static: Secrets, Endpoints, DOM XSS, Forms, Cookies, CVEs, Emails]
        Mirror --> InfraAudit[Perimeter: Headers, Tech, CORS, TLS, DNS, Ports, WAF, Subdomains, Paths]
        Mirror --> ActiveAudit[Active: Injections, BOLA, GraphQL, LLM, MCP Target, GitHub Dorks, Screenshots]
        Mirror --> IntelAudit[scenarios scanner: Scenario Intelligence & Canary Probing]
        IntelAudit <--> IntelDB[(Local SQLite FTS5: 34,825 Records)]
    end

    subgraph BRAIN [04. Correlation & AI Engine]
        StaticAudit & InfraAudit & ActiveAudit & IntelAudit --> Correlator[23 Attack Chain Correlator]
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

```text
webripper2.0/
├── main.py                      # Root entry point delegating to app.main.main()
├── pyproject.toml               # Package metadata (version from app.__version__, console script: webripper)
├── requirements.txt             # Runtime dependencies (playwright, bs4, lxml, aiohttp, brotli, packaging, yarl)
├── app/
│   ├── main.py / cli.py         # CLI entry point, argparse parser, subcommand dispatch, interactive wizard
│   ├── scanners/                # 37 dispatched scanners + discovery.py, cart_stateful.py, base.py
│   ├── *_diff.py / <lane>.py    # 29 D4 specialist modules + corpus discovery / differential / deepening modules
│   ├── specialist_registry.py   # Single registry describing all 29 specialist lanes
│   ├── check_catalog.py         # 2,862 catalogued check definitions (CLI: checks list)
│   ├── lane_depth.py            # Per-lane D4 depth ratings and verification basis
│   ├── benchmark_mapping.py     # CWE / MITRE ATT&CK / framework-family mappings
│   ├── intelligence/            # Local SQLite FTS5 intel DB (34,825 records), updater, feedback store
│   ├── validation/              # Proof validators, receipt gate, universal negative-control gate
│   ├── chains/                  # Attack-chain verifier (read-only weakest-link evaluation)
│   ├── correlator.py            # 23 correlated attack-chain rules (incl. cross-lane chains 18–23)
│   ├── dedup/                   # 64-bit SimHash clustering & cross-scanner deduplication
│   ├── mcp/                     # Native stdio JSON-RPC 2.0 MCP server (19 tools)
│   ├── templates/               # Built-in 192-check YAML HTTP template corpus
│   ├── tools/                   # External CLI tool orchestration (honest version-check detection)
│   ├── watch/                   # Continuous watch & change-only diff briefing engine
│   ├── voi_planner.py           # Value-of-Information hypothesis planner (opt-in --voi-planner)
│   ├── opplan.py / sandbox.py   # Deterministic DAG task planner & fail-closed execution sandbox
│   ├── ledger.py / report.py    # Exchange-bound HTTP ledger, HTML/JSON reports, SARIF & draft renderers
│   └── ...                      # Core crawler, auth contexts, counterfactual engines, red-team core
├── benchmarks/                  # Deterministic fixture & live benchmark harness (runner.py)
├── docs/                        # Detailed architecture, MCP, chain & intelligence specifications
└── tests/                       # pytest suite (incl. test_docs_cli_accuracy.py & specialist ground truth)
```

---

## 3. The Scanner Matrix (37 scanners)

`app/scanners/` contains 37 scanner modules plus the `discovery.py` and `cart_stateful.py` helpers and `base.py` (40 module files besides `__init__.py`); `discovery.py` is a shared discovery-metadata helper and `cart_stateful.py` the stateful cart differential consumed by `business.py`, neither a dispatched scanner, and the template and white-box lanes are dispatched alongside them. The table below lists those scanner modules first, then the provided-data specialist modules that live directly under `app/` (`cloud.py`, `mobile.py`, `container_k8s.py`, `crypto_tls.py`, `network_ad.py`, `forensics.py`, `iot_ot.py`, `wireless.py`, `osint_defense.py`, `physical.py`, `privacy.py`, `web3.py`, `database.py`, `email_security.py`, `identity_sso.py`, `host_endpoint.py`, `cicd_pipeline.py`, `api_security_lane.py`, `saas_posture.py`, `iac.py`, `sast_whitebox.py`, `network_infra.py`, `detection_soc.py`, `binary_malware.py`, `backup_resilience.py`, `ai_llm_mcp.py`, `voip_uc.py`, `counterfactual.py` + `counterfactual_auto.py`, plus deepening modules `cloud_ciem.py` (cloud lane), `cloud_diff.py` (cloud lane), `container_image.py` (container_k8s lane), `mobile_deep.py` (mobile lane), `database_graph.py` (database lane), `email_diff.py` (email_security lane), `api_diff.py` (api_security lane), `identity_diff.py` (identity_sso lane), `physical_diff.py` (physical lane), `host_endpoint_diff.py` (host_endpoint lane), `sast_whitebox_diff.py` (sast_whitebox lane), `cicd_pipeline_diff.py` (cicd_pipeline lane), `saas_posture_diff.py` (saas_posture lane), `voip_diff.py` (voip_uc lane), `iot_diff.py` (iot_ot lane), `network_diff.py` (network_infra lane), `crypto_diff.py` (crypto_tls lane), `wireless_diff.py` (wireless lane), `forensics_diff.py` (forensics lane), `detection_diff.py` (detection_soc lane), `supply_reachability.py` (supply_chain lane), `supply_diff.py` (supply_chain lane), `container_diff.py` (container_k8s lane), `network_ad_diff.py` (network_ad lane), `privacy_diff.py` (privacy lane), `web3_diff.py` (web3 lane), `database_diff.py` (database lane), `iac_diff.py` (iac lane), `binary_malware_diff.py` (binary_malware lane), `backup_diff.py` (backup_resilience lane), `ai_llm_mcp_diff.py` (ai_llm_mcp lane), `counterfactual_diff.py` (counterfactual lane) and `web3_sim.py` (web3 lane); the supply-chain specialist is `app/supply_chain.py`, dispatched via the `supply_chain.py` scanner row) — together the 29 specialist lanes registered in `app/specialist_registry.py` (`cloud`, `mobile`, `supply_chain`, `network_ad`, `container_k8s`, `crypto_tls`, `forensics`, `iot_ot`, `wireless`, `osint_defense`, `physical`, `privacy`, `web3`, `database`, `email_security`, `identity_sso`, `host_endpoint`, `cicd_pipeline`, `api_security`, `saas_posture`, `iac`, `sast_whitebox`, `network_infra`, `detection_soc`, `binary_malware`, `backup_resilience`, `ai_llm_mcp`, `voip_uc`, `counterfactual`). Which scanners actually run depends on profile, `--scanners`, and the opt-in flags in §7 (e.g. `--bola`, `--graphql`, `--llm`, `--mcp-target`, `--business-logic`, `--auth-session`, `--supply-chain`); external CLI tool orchestration runs on top unless `--no-tools`:

| | Module | Category | Capabilities & Detection Logic |
| :--- | :--- | :--- | :--- |
| — | `scenarios.py` | Intelligence | Targeted bug bounty canary probes via FTS5 database matching detected tech stacks. |
| — | `tech.py` | Perimeter | Fingerprints CMSs, web frameworks, CDNs, servers, and passive Favicon MD5 hashes. |
| — | `secrets.py` | AppSec | Shannon entropy analysis & 30+ regexes for AWS, Google, GitHub, JWT, Stripe, SSH keys. |
| — | `endpoints.py` | API Recon | Discovers REST, GraphQL, WebSocket, and Next.js routes plus OpenAPI/Swagger (JSON/YAML with local `$ref`), HTML form actions/fields, link query params, response JSON keys, `Allow` methods, and inferred path params. On non-`quick` profiles with `scan_paths` enabled it also probes bounded common spec locations (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, …) and spec URLs surfaced by path/template findings, ingesting any body that parses as a spec into the endpoint set (scope-checked, capped) so cold API scans see the surface; JS-constructed requests (fetch/axios/XHR/jQuery/Angular-http template literals, concatenation, `JSON.stringify`/FormData/URLSearchParams bodies) contribute method, parameter names, and body encoding (`content_type`) for downstream replay; generic lab-manager wrappers defined in external scripts join with inline `onclick`/`data-endpoint` call sites, and same-origin script bundles (script src/modulepreload/lazy `import()` chunks, bounded 12x4MB, scope-checked) are fetched cold when missing from the downloaded surface. Fetches discovered endpoints when `scan_paths` is enabled on non-`quick` profiles. A clean 401/API-403 root is reachable surface (not unreachable); seeded `--urls` mode runs origin-passive scanners once per origin, shares one crawl surface per origin+auth (depth-1 mini-crawl for seeded URLs outside it), memoizes surface/discovery/offline scanners by (origin, path-shape, surface fingerprint), and dedups active-scanner candidates already tested for a previous seeded URL (`--no-seeded-cache` opts out; stats in `seeded_perf`). |
| — | `javascript.py` | Client-Side | Static taint analysis for DOM XSS sinks (`eval`, `innerHTML`, `document.write`). |
| — | `forms.py` | Auth / CSRF | Audits HTML `<form>` tags for plaintext transmission, missing CSRF tokens, file uploads, external actions, and hidden/readonly sensitive fields; passively inspects downloaded OpenAPI/Swagger and JSON Schema documents for client-supplied price/total/amount/role-like fields (no mutation requests). |
| — | `cookies.py` | Session Sec | Verifies `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`, prefix rules). |
| — | `cves.py` | Known CVEs | Cross-references identified software versions with public CVE and exploit databases. |
| — | `headers.py` | Perimeter | Evaluates `HSTS`, `CSP`, `X-Frame-Options`, `Permissions-Policy`, and security headers. |
| — | `cors.py` | Origin Audit | Discovers candidate URLs from captured requests, prior `endpoints`/`paths` findings, direct JS/HTML route extraction, and crawled pages (prioritizing API/JSON paths, skipping static extensions, scope-guarded, capped at 30 URLs). Probes attacker and `null` `Origin` headers; `CORSValidator` marks `VERIFIED` only on dynamic origin reflection with `Access-Control-Allow-Credentials: true`. |
| — | `tls.py` | Cryptography | Checks certificate expiration, self-signed chains, and deprecated TLS 1.0/1.1 protocols. |
| — | `dns.py` | DNS / OSINT | Resolves A, AAAA, MX, TXT, SPF, CNAME records; detects dangling CNAME pointers. |
| — | `portscan.py` | TCP Perimeter | Non-blocking socket port scanner (ports 21–8443) with HTTP active banner grabbing. |
| — | `waf.py` | WAF Profiling | Fingerprints Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, and Fastly. |
| — | `subdomains.py`| Host Discovery| Resolves curated high-value subdomains (`api`, `dev`, `stage`, `admin`, `vpn`, `auth`). |
| — | `paths.py` | Sensitive Paths| Probes for exposed `.env`, `.git`, `backup.sql`, `phpinfo.php`, `/admin`, `.DS_Store` with soft-404/SPA catch-all filtering; detects web server directory listings (`Index of /`, `Directory listing for /`, `Parent Directory` links) in both active probes and crawled HTML pages (ignoring JSON bodies). |
| — | `vulns.py` | Active Injections| Non-destructive canary injection probes for Reflected XSS, SQLi errors, Open Redirects, SSRF. |
| — | `github_dork.py`| OSINT | Generates targeted GitHub search dork URLs to locate external repository leaks. |
| — | `emails.py` | OSINT | Extracts corporate email addresses, author metadata, and contact directories. |
| — | `screenshots.py`| Visual Recon | Captures high-resolution full-page PNG screenshots via Playwright. |
| — | `auth_flow.py` | Auth Flow | Cold register/login discovery (OpenAPI/crawl, spec fallback); with `--authorized` + an auth lane (`--bola`/`--api-security`/`--business-logic`/`--auth-session` or `--auth-flow`) registers two disposable accounts, hands tokens/test credentials to downstream lanes, and proves templated-path SQLi, canary-object BOLA, registration mass assignment, basket BOLA, catalog tampering, captcha/feedback forgery, and (Wave 16) NoSQL operator injection, XXE (content-type switch + XML upload), unrestricted/oversize file upload, two-factor bypass, and coupon forgery/stacking/reuse — each differential with negative controls, state-changing only under the same authorized rails, secrets never stored; worker re-authenticates/re-registers if a probe kills the disposable session (`--no-auth-flow` opts out). |
| — | `bola.py` | AuthZ / IDOR | Dual-identity differential replay for BOLA/IDOR and BFLA (`--identity-a-*`/`--identity-b-*`), including versioned collection/slug objects (`/books/v1/<slug>`) and owner-only sensitive-field (e.g. `secret`) leak proof with values redacted in proof; plus adjacent numeric ID (`id-1`/`id+1`) checking against a not-found baseline in anonymous / Identity B / session contexts (runs when `--bola`/`scan_bola=True` even without configured identities; capped at 25 path shapes). |
| — | `graphql.py` | API Security | GraphQL introspection, sensitive schema fields, field-suggestion schema recovery, depth, batching, alias amplification, HTTP GET acceptance, and unauthenticated/dual-identity BOLA checks. |
| — | `api_security.py` | API Security | Excessive data exposure / BOPLA (API3:2023) with redacted proof and bounded rate-limit absence checks (API4:2023, authorized only; opt-in via `--scanners api_security`). |
| — | `llmapp.py` | AI Security | Prompt injection canary verification (`WR_CANARY_*`) on LLM/chat endpoints (`--llm`). |
| — | `mcptarget.py` | Agent Sec | Model Context Protocol (MCP) endpoint tool enumeration & security audit (`--mcp-target`). |
| — | `cold_proof.py` | Cold Proof | Bounded unauthenticated GET-only proof conversion from discovered surface: robots.txt/security.txt chains to exposed file directories (listing + listed-file download + extension-allowlist NUL bypass), excessive-data exposure when `--api-security` is off, Prometheus metrics, stack-trace error disclosure (`--cold-proof`/`--no-cold-proof`; on by default, skipped in `quick`; hard 45-request cap, no auth headers sent). |
| — | `spa_catalog.py` | SPA Catalog | Authenticated SPA catalog/menu enumeration: catalog JSON walk, content-page form/API extraction (`--no-spa-catalog`). |
| — | `access.py` | Access Control | Forwarding-header trust and SSRF canary checks (`--access`/`--no-access`; on by default, skipped in `quick`). |
| — | `business.py` (+ `cart_stateful.py` helper) | Business Logic | Coupon reuse, negative values, price/total tampering, mass assignment, and the stateful cart differential (authorized + disposable session only: own item, valid/fake-item controls, negative/zero/fractional/huge quantity (update/PATCH/string/add-path variants) + price/total-field persistence read-back via nested basket price/total, restore/delete, never checkout) (`--business-logic`; state-changing, opt-in only). |
| — | `client_discovery.py` | Client-Side | Client-side JS/source-map discovery feeding the scan surface: Angular/React/Vue route tables incl. nested `children`, hash routes (`#/…`, `#!/…`), `routerLink` arrays, template-literal/concatenated routes and API calls normalized to `:param` (`--no-client-discovery` opts out). |
| — | `discovery.py` | Shared Helper | Consumes endpoint/path discovery metadata (params, forms, link params) for interaction scanners; not dispatched standalone. |
| — | `js_forms.py` | JS Forms | Browser-less JS form execution model: joins form/input inventory with handler code (mutated body objects, `FormData`, `URLSearchParams`, XHR headers, CSRF header/literals) so JS-driven lab/API inputs become vuln targets. |
| — | `jwt.py` | Auth Tokens | JWT checks (`--jwt`/`--no-jwt`; on by default, forgery replay needs `--authorized`: alg=none/case variants and stripped signature with escalated claims, kid path-traversal/SQLi, embedded-jwk self-signing, RS→HS public-key confusion via JWKS, all against rejected no-token/garbage controls); weak HMAC signing keys are checked offline against a bounded dictionary plus issuer/hostname-derived candidates — forged tokens are never sent by that check. |
| — | `oauth.py` | Auth Flows | OAuth/OIDC checks (`--oauth`/`--no-oauth`; on by default, redirect probe needs `--authorized`). |
| — | `auth_session.py` | Auth / Session | Proof-gated session fixation, logout invalidation, password reset flow, MFA bypass surface, and account enumeration timing checks (`--auth-session`; opt-in, active probes need `--authorized`). |
| — | `supply_chain.py` | Supply Chain | Offline dependency confusion, lockfile integrity & manifest drift, CycloneDX 1.5 / SPDX 2.3 SBOM generation, and offline CVE/KEV/advisory-feed matching (`--supply-chain`, `--supply-chain-dir`); Wave 30 D4 corpus discovery over package/registry/build-artifact/SBOM snapshots + download/install/publish aggregates and snapshot differential in `app/supply_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no registry calls or credentials). |
| — | `stored_xss.py` | Client-Side | Stored-XSS rescan of previously submitted canaries. |
| — | `forensics.py` | Forensics/IR | Offline analysis of provided logs/events/artifact listings: auth & web log detectors, IOC extraction with defang/allowlist handling, UTC timeline + correlation, artifact/autorun inventory; observed tier, redacted evidence (`--forensics`); Wave 27 D4 corpus discovery over evidence-source snapshots + event aggregates with snapshot differential in `app/forensics_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no live collection). |
| — | `iot_ot.py` | IoT/Embedded/OT | Offline analysis of provided firmware/update images (bounded in-memory zip/tar/cpio unpacking, squashfs/uImage embedded-filesystem scan, update-signature/downgrade posture, archive-bomb/zip-slip refusal), rootfs listings, device configs, MQTT broker/topic data, OT protocol packs (S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC 60870-5-104) and UPnP descriptions: setuid/world-writable, hardcoded/default credentials, cleartext services, unsigned updates, end-of-life components, anonymous MQTT, writable safety registers, WANIPConnection port mapping; observed tier, redacted evidence (`--iot-ot`); Wave 23 D4 adds offline corpus discovery over device snapshots + device-event aggregates and snapshot differential in `app/iot_diff.py` (corpus-seeded, event aggregates provided data never VERIFIED, never probes devices). |
| — | `wireless.py` | Wireless/RF | Offline analysis of provided Wi-Fi surveys (airodump CSV/JSON), pcap/pcapng captures (radiotap/802.11/Ethernet: handshake/PMKID capture indicators, deauth-flood, rogue-AP correlation over time, SSID/BSSID/channel timelines), hostapd/wpa_supplicant configs, Bluetooth/BLE advertisement/GATT listings and Zigbee/Z-Wave/Thread/Matter, LoRaWAN and NFC/RFID configs: open/WEP/TKIP, WPS, PMF, WPA3 transition/SAE downgrade, PMKID/802.11r/k/v roaming posture, weak PSKs (redacted), EAP method/CA/server-name validation, rogue/evil-twin and time-series correlation, exposed GATT/DFU/UART services, pairing/advertising weaknesses, default IoT/LoRaWAN/card keys, ABP vs OTAA; observed tier, absence-based findings POSSIBLE, no scanning/transmission (`--wireless`); Wave 26 D4 corpus discovery over wireless system/AP snapshots + client-event aggregates and snapshot differential in `app/wireless_diff.py` (corpus-seeded offline, client aggregates provided data never VERIFIED, passive only, no live capture/probing). |
| — | `osint_defense.py` | OSINT Defense | Defensive-only offline analysis of provided artifacts: phishing-kit indicators in listings/page HTML, domain-lookalike scoring against owned domains, SPF/DKIM/DMARC/BIMI/MTA-STS/TLS-RPT depth from provided DNS records, and masked employee/org exposure aggregation, offline seed-corpus discovery (CT/zone/sitemap/robots/crawl corpus -> discovered lookalikes, mail-capable lookalikes, takeover-prone CNAMEs, permutation-watchlist intersection) and snapshot differential (new assets, mail-auth regressions); observed tier, PII masked, nothing fetched or generated for deception (`--osint-defense`, `--owned-domain`). |
| — | `physical.py` | Physical/Hardware | Offline analysis of provided exports only (no device interaction): badge/access-control config (Wiegand 26-bit, 125 kHz prox, MIFARE Classic/default keys, OSDP without Secure Channel, default controller passwords redacted, anti-passback/door alarms), USB policy (mass storage/HID, autorun, allowlist, Thunderbolt DMA), BIOS/UEFI posture (admin password, Secure Boot, boot order, TPM, firmware vs baseline, CSM), disk-encryption status (BitLocker/LUKS/FileVault, suspended/off, escrow, XTS-128 info), endpoint physical (screen lock, auto-login, kiosk escape), facility (CCTV/NVR default creds/cleartext/public exposure/retention/recording/tamper/encryption, alarm panel codes/monitoring/single-path/zone bypass/audit, visitor ID/badge expiry/escort/approval, tailgating/door schedules/stale badges, elevator/HVAC/BMS defaults/cleartext/exposure, key inventory/master keys/cabinet/rekeying), Wave 17 corpus discovery over facility snapshots + badge-event aggregates (site/zone/door/controller graph) + snapshot differential (`app/physical_diff.py`, corpus-seeded offline, badge events provided data never VERIFIED, no live controller/site checks); observed tier, redacted evidence (`--physical`). |
| — | `privacy.py` | Privacy/Compliance | Offline analysis of provided datasets, saved pages, cookie inventories, retention config and privacy-policy text only: PII detection (email/phone, Luhn-checked payment cards + CVV, SSN/Aadhaar/PAN/NI/passport/IBAN with checksum validation, DOB, address, precise geolocation, sensitive-category and children's data, bulk/PII-in-URL/PII-in-logs) with raw values never stored (masked evidence), cookie/consent analysis (known trackers, third-party trackers, Secure/HttpOnly/SameSite, >13-month lifetimes, trackers without a consent signal, dark patterns, fingerprinting, session replay, GPC), retention signals (indefinite log/backup retention, soft-delete never purged, excessive/vague periods) plus stated-schedule vs actual log/backup config cross-checks (mismatch, schedule gaps, erasure-vs-backup lag), GDPR/CCPA surface checks (privacy-policy presence/completeness/staleness, sale/share + opt-out, sensitive-data limit-use, DSR/deletion/export mechanisms, children's-data consent), data-flow/egress analysis (PII fields to third-party domains in HAR/config, cleartext egress, hashed-identifier sharing), consent-signal parsing (TCF v2 core-segment and GPP string decoding, stale/malformed strings, tracker-vs-consent contradictions, Consent Mode v2 completeness for EEA/UK, auto-granted consent), tracker-SDK inventory in mobile/web artifacts (dependency coordinates, consent-gate absence, advertising-ID collection, sensitive-permission combos), DSAR/export completeness (manifest vs collected categories, machine-readability, unprotected export links, response-period and third-party-data checks), re-identification risk (quasi-identifier equivalence classes / k-anonymity, ineffective anonymisation claims, homogeneous-class disclosure), and sensitive-inference detection (inferred health/political/religious/sexual-orientation/race/financial-vulnerability categories, emotion recognition, protected-class targeting, inferred minors); Wave 33 D4 corpus discovery over processing-system snapshots + data-activity aggregates and snapshot differential in `app/privacy_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no consent-flow crawl); observed tier, absence findings POSSIBLE, raw PII never stored (`--privacy`). |
| — | `web3.py` | Blockchain/Web3 | Offline analysis of provided data only (no chain/node interaction): Solidity-like contract source (reentrancy CEI pattern, tx.origin auth, unchecked call returns, delegatecall to user input, selfdestruct, access-control gaps, unprotected initialize/upgrade, pre-0.8/unchecked arithmetic, timestamp dependence, weak block randomness), wallet/key handling (hardcoded/env private keys & mnemonics redacted to fingerprints, known test keys, insecure key storage, secret .env not gitignored), node RPC exposure (open JSON-RPC, personal/debug/admin APIs, unlocked accounts, no-auth, CORS/vhosts wildcards); Wave 34 D4 corpus discovery over contract/deployment snapshots + contract-activity aggregates and snapshot differential in `app/web3_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, key material redacted/hashed only, no chain contact); observed tier, POSSIBLE confidence ceiling (`--web3`). |
| — | `database.py` | Database | Offline analysis of provided data only (never connects to a DB): structured parsers for my.cnf/postgresql.conf/pg_hba/mongod.conf/redis.conf with effective-value semantics (last value wins, pg_hba first-match shadowing, client sections, unresolved includes suppress absence claims) and SQL/NoSQL config posture for MySQL/PostgreSQL/MongoDB/Redis/Elasticsearch/Cassandra/MSSQL (bind 0.0.0.0, auth disabled incl. pg_hba trust/AllowAll/xpack off, unauthenticated-remote combos, default/empty/weak/plaintext passwords and connection-string credentials/TLS params redacted, TLS off/weak, audit logging off, xp_cmdshell/LOAD_FILE/secure_file_priv/local_infile/JS/debug features, Redis protected-mode/requirepass), privilege analysis of provided SHOW GRANTS/role dumps (wildcard scope/host, GRANT/ADMIN OPTION, superuser equivalents), NoSQL injection surface in provided code (operator injection, whole-object passthrough, $where concatenation), exposed DB/admin-UI indicators in provided scan/banner data, query-log analysis (slow/full-scan, injection patterns, error leakage, PII redacted), backup exposure and cross-checks (public/webroot backups, unencrypted dumps, backup credentials, retention/encryption-key/restore-test/staleness); observed tier, redacted evidence (`--database`); Wave 35 D4 adds offline corpus discovery over database snapshots + activity aggregates and snapshot differential in `app/database_diff.py` (corpus-seeded, aggregates provided data never VERIFIED, credential fingerprints hashed only, never connects). |
| — | `email_security.py` | Email/Messaging | Offline analysis of provided mail-server config (open-relay indicators, STARTTLS off/weak protocols/ciphers, AUTH over cleartext, VRFY/EXPN, explicit MTA-STS/TLS-RPT/BIMI absence), provided DNS records (SPF/DKIM/DMARC depth delegated to `osint_defense.py`, not duplicated), raw headers/messages (Authentication-Results failures, Reply-To/Return-Path mismatch, display-name spoofing, lookalike sender domains, Message-ID/Date anomalies, Received-chain gaps), BEC heuristics (payment+urgency/secrecy+impersonation combos, capped LOW/POSSIBLE) and chat-platform config for Slack/Teams/Discord/Telegram (public sensitive channels, external guests, exposed webhooks/bot tokens redacted, retention/eDiscovery/audit off), Wave 14 corpus discovery over domain-portfolio snapshots + DMARC aggregate reports (unauthorised/misaligned senders, DKIM key reuse, dedicated-MX foreign domains, parked mail-capable domains, stale SPF includes, unauthorised report recipients; `app/email_diff.py`, corpus-seeded offline, no DNS crawl) and snapshot differential (DMARC/SPF/DKIM/MX/MTA-STS/TLS-RPT/BIMI/CAA regressions, new unauthorised senders); observed tier, nothing sent or fetched (`--email-security`, `--owned-domain`). |
| — | `cloud.py` | Cloud Posture | Offline effective-access/exposure analysis of provided AWS/Azure/GCP posture JSON/YAML, snapshot/IaC directories, or Terraform plan JSON (`--cloud`): IAM policy semantics (wildcard-pattern expansion, condition strength, permission boundaries, SCP guardrails, PassRole/impersonation chains), security-group/NSG/firewall world-open rules, S3 Public-Access-Block interplay, KMS/Lambda/Key Vault/Cloud SQL exposure, logging guardrails and secrets in user-data/plan values (redacted, observed tier); authorized live anonymous-exposure checks via `--live-cloud-target` (§21); Wave 29 D4 corpus discovery over cloud account/tenant snapshots + activity/audit aggregates with snapshot differential in `app/cloud_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no live cloud calls or credentials). |
| — | `mobile.py` | Mobile | Offline static analysis of a provided Android/iOS package, directory, or config file (`--mobile-artifact`); authorized live app-link checks via `--live-mobile-target` (§21). |
| — | `container_k8s.py` | Container/K8s | Offline audit of provided Dockerfile, image config, compose, and Kubernetes manifests incl. RBAC/NetworkPolicy (`--container-k8s-dir`); Wave 31 D4 corpus discovery over cluster/workload/image/registry snapshots + admission/deploy/pull aggregates and snapshot differential in `app/container_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no cluster/registry calls or credentials); authorized live anonymous-exposure checks via `--live-container-target` (§21). |
| — | `crypto_tls.py` | Crypto/TLS | Offline analysis of provided certificates (PEM/DER), TLS posture JSON, config or source (`--crypto-tls`), incl. batch-GCD shared-prime detection, PQC readiness inventory and Wave 25 D4 corpus discovery over TLS endpoint/cert snapshots + handshake-event aggregates with snapshot differential (`app/crypto_diff.py`, corpus-seeded offline, aggregates never VERIFIED); authorized live protocol/cipher probing via `--live-crypto-tls-target` (§21); also exercised by the `tls` and white-box lanes. |
| — | `network_ad.py` | Network/AD | Offline analysis of provided SMB/LDAP/Kerberos/AD-graph/DNS exports (`--network-ad`); Wave 32 D4 corpus discovery over directory/domain/DC snapshots + auth/directory-event aggregates and snapshot differential in `app/network_ad_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no directory calls, binds or credentials); also reachable via `--universal-input` (`network_ad`/`ad_graph`/`dns` keys). |
| — | `identity_sso.py` | Identity/SSO | Offline analysis of provided IdP exports (Entra/Okta/Google/Keycloak/Auth0), SAML metadata, OIDC discovery and SCIM config: SAML signature/encryption/NameID/IdP-initiated/cert-expiry, OIDC implicit/PKCE/redirect/token-lifetime/rotation, MFA + conditional-access gaps, guest/cross-tenant federation, SCIM scope/deprovisioning, standing privileged roles vs PIM, high-privilege consent grants, password/lockout policy; observed tier, secrets redacted (`--identity-sso`); authorized live OIDC/SAML/JWKS metadata discovery via `--live-identity-sso-target` (§21). |
| — | `host_endpoint.py` | Host/Endpoint | Offline analysis of provided osquery/GPO/Intune/Jamf/EDR exports and sshd/sudoers/sysctl/auditd/service/task listings: LSASS/Credential Guard/WDigest, ASR, firewall, SMB/RDP/WinRM exposure config, patch-vs-KEV, local admins, unquoted/writable service + task privesc paths (simulated tier), sudo/SSH/kernel/auditd hardening, macOS SIP/Gatekeeper/TCC, EDR tamper/sensor/exclusions; observed tier (`--host-endpoint`). |
| — | `cicd_pipeline.py` | CI/CD Pipeline | Offline analysis of provided GitHub Actions/GitLab CI/Jenkins/Azure DevOps definitions and branch-protection/CODEOWNERS/OIDC-trust exports: pwn-request, script injection (simulated), unpinned/untrusted actions, token permissions, OIDC subject breadth, self-hosted runner exposure, secrets in logs/artifacts/cache, cache poisoning, signing/attestation absence, branch protection/CODEOWNERS gaps; Wave 20 D4 corpus discovery over pipeline snapshots + run-event aggregates (pipeline/runner/secret graph, real base analyzer per definition) and snapshot differential in `cicd_pipeline_diff.py`, corpus-seeded offline, run-event aggregates provided data never VERIFIED, no forge crawl; zero recognised pipeline files is a no-input finding, never clean; observed tier (`--cicd-pipeline`). |
| — | `api_security_lane.py` | API Security | Provided-data API lane (promotion of the `api_security` web scanner): OpenAPI/AsyncAPI/WSDL/gRPC schema, schema-vs-live shadow/zombie endpoints, role×endpoint auth-matrix differential (simulated tier), mass assignment/excessive exposure, rate-limit, API-key lifecycle, webhook signature, GraphQL/gRPC/WebSocket config; never VERIFIED from provided data (`--api-security-paths`); offline corpus discovery over service snapshots + gateway-traffic aggregates and snapshot differential (`api_corpus`/`traffic`/`baseline_snapshot` bundle keys), authorized live schema/shadow discovery via `--live-api-security-target` (§21), active API probing stays in `--api-security`. |
| — | `saas_posture.py` | SaaS Posture | Offline analysis of provided M365/Google Workspace/Salesforce/GitHub-org/Slack admin exports: sharing defaults, guest access, marketplace/OAuth grants, audit/DLP/retention, admin sprawl, inactive accounts, forwarding rules; Wave 21 D4 corpus discovery over tenant snapshots + sharing/consent activity aggregates (tenant/app/credential graph, real base analyzer per export) and snapshot differential in `saas_posture_diff.py`, corpus-seeded offline, activity aggregates provided data never VERIFIED, no live tenant collection; observed tier, absence POSSIBLE (`--saas-posture`). |
| — | `iac.py` | Infrastructure as Code | Shared IaC parser library (Terraform HCL/plan/state, CloudFormation, ARM, Pulumi, Ansible; normalized resources with asset_id dedup key) plus thin lane: state secrets, backend encryption/locking, module/provider pinning, insecure variable defaults, plan drift/destructive changes, Ansible plaintext secrets; observed tier (`--iac`); Wave 36 D4 adds offline corpus discovery over stack snapshots + activity aggregates and snapshot differential in `app/iac_diff.py` (corpus-seeded, aggregates provided data never VERIFIED, secret fingerprints hashed only, no backend/registry/cloud contact). |
| — | `sast_whitebox.py` | SAST White-Box | Offline taint analysis of provided source (Python AST + JS/TS/Go/Java/PHP dataflow, sanitizer-aware source→sink paths, plus sink-only shell=True string-command and TLS-verification-disabled checks with a scanner/probe-context exemption, POSSIBLE ceiling; test/fixture/benchmark trees excluded by default, `--include-test-fixtures` opts in tagged; `--sast`/`--sast-whitebox`, repeatable, target optional; distinct from the `--source-dir` white-box route/guard/sink lane); Wave 19 D4 corpus discovery over repository snapshots + scan-event aggregates and snapshot differential (`app/sast_whitebox_diff.py`, `repo_corpus`/`scan_events`/`baseline_snapshot` bundle keys, corpus-seeded offline, no forge crawl). Wave 3 depth also lands in existing lanes: mobile DEX/bundle/SDK inventory + signing + privacy manifest (`mobile_deep.py`), web3 Solidity AST checks + local fork-simulation tier (`web3_sim.py`), database privilege-graph paths/choke points + RLS/masking/audit/TDE gaps (`database_graph.py`), supply-chain reachability triage + provenance/attestation + SBOM/VEX ingest (`supply_reachability.py`). |
| — | `network_infra.py` | Network Infrastructure | Offline analysis of provided scan/config/ACL data (Nmap XML/text, Masscan JSON, iptables/Cisco ACL, structured zones/hosts/rules/NAT/devices/VPN/peering): exposed services, ordered first-match-wins reachability simulation, multi-hop BFS pivot and choke-point graph (`app/graph_engine.py`), trust-boundary segmentation, rule shadowing, NAT/device/SNMP/VPN/peering posture; observed/simulated tiers, never VERIFIED (`--network-infra`); Wave 24 D4 corpus discovery over network snapshots + flow-event aggregates and snapshot differential in `app/network_diff.py`, flow aggregates provided data never VERIFIED, never scans or probes. |
| — | `detection_soc.py` | Detection Engineering & SOC | Offline analysis of provided rules/alerts/telemetry (Sigma YAML, YARA, SPL/KQL text, JSON/YAML/JSONL): MITRE ATT&CK coverage mapping, log-source blind spots/drops/retention/lag, rule quality & hygiene, alert fatigue/FP rates/dedup bursts, suppression hygiene, pipeline heartbeats; observed/simulated tiers, never VERIFIED (`--detection-soc`); Wave 28 D4 corpus discovery over detection rule/sensor snapshots + alert aggregates with snapshot differential in `app/detection_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, no live SIEM collection). |
| — | `binary_malware.py` | Binary & Malware Static Triage | Offline static triage of provided binaries (PE/ELF/Mach-O headers, mitigations, sections, imports/imphash, ASCII/UTF-16LE strings with secret redaction, Shannon entropy, overlays, packer names, extension/magic mismatch, clean-room YARA-like own rules + custom `.yar`/`.yara` files); Wave 37 D4 corpus discovery over binary/sample/artifact snapshots + analysis aggregates and snapshot differential in `app/binary_malware_diff.py`, corpus-seeded offline, aggregates never VERIFIED, signer fingerprints hashed only; never executes or detonates, observed tier (`--binary-malware`, `--binary-triage`). |
| — | `backup_resilience.py` | Backup & DR Resilience | Offline analysis of provided backup/DR/snapshot/replication/immutability/BCP configs and scripts: encryption, WORM/Object Lock, public exposure, offsite/3-2-1/air-gap, retention, restore drills, RTO/RPO, hardcoded credentials (redacted), cleartext transport, and role separation; Wave 38 D4 corpus discovery over backup/vault/repository/job snapshots + backup/restore/delete activity aggregates and snapshot differential in `app/backup_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, credential fingerprints hashed only; never backs up, restores or deletes); observed tier, never VERIFIED (`--backup-resilience`). |
| — | `ai_llm_mcp.py` | AI / LLM / MCP Security | Offline specialist lane promoted from `llmapp` / `mcptarget` (reusing their tool-audit, RAG secret/metadata, and SSE helpers): MCP tool/server config, RAG leakage, prompt injection, guardrails, model loading, logging/training, and auth/rate-limit posture; Wave 39 D4 corpus discovery over agent/model/MCP/RAG/guardrail deployment snapshots + activity aggregates and snapshot differential in `app/ai_llm_mcp_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, secret/tool-policy fingerprints hashed only; no LLM/MCP/network contact); observed tier, never VERIFIED (`--ai-llm-mcp`; live probing stays in `--llm` / `--mcp-target`). |
| — | `voip_uc.py` | VoIP / UC | Offline analysis of provided SIP/RTP/SRTP, registrar/proxy, SBC, PBX dialplan, voicemail, phone-provisioning and UC (Teams/Zoom/Webex) config exports: cleartext SIP/RTP, TLS verification/protocol, digest auth, anonymous/open registrar, default/hardcoded/weak secrets (redacted), toll-fraud dialplan/premium/external forwarding, voicemail PIN/email, SBC exposure/rate limiting, emergency calling/location, recording encryption/retention/access, UC guest/passcode/waiting-room/external sharing, topology hiding, provisioning cleartext, STIR/SHAKEN, CDR logging, device admin; observed tier, never VERIFIED, never registers or calls (`--voip-uc`/`--voip`); Wave 22 D4 adds offline corpus discovery over voice-system snapshots + call/CDR aggregates and snapshot differential in `app/voip_diff.py` (corpus-seeded, call aggregates provided data never VERIFIED). |
| — | `counterfactual.py` + `counterfactual_auto.py` | Counterfactual Authorization | Twin-calibrated authorization experiments over a disposable identity universe (owner/stranger/anonymous x private twin/shared/public/deleted canary objects), operator-supplied via `--counterfactual-spec` or auto-discovered from the target OpenAPI spec / captured session with disposable accounts/objects manufactured canaried: manufactured expected access matrix, exact decision-tree probe pricing, identity/object-id swap, lifecycle pre/post replay and collection invariants, canary proof-gated VERIFIED vs shape-only LIKELY/observed, inconclusive negatives for broken controls; dry-run plan by default, execution needs `--counterfactual-execute` + `--authorized` + allowlist + active-probe (auto manufacture also state-changing) approval, one hard budget over spec fetch/manufacture/probes/cleanup, kill switch, audit (`--counterfactual`, `--no-counterfactual-auto`, `--no-counterfactual-live-recon` opts out); Wave 40 D4 corpus discovery over experiment/authorization-test snapshots + activity aggregates with snapshot differential in `app/counterfactual_diff.py` (corpus-seeded offline, aggregates provided data never VERIFIED, session/secret fingerprints hashed only, no target/network contact or probes; bundle keys in the spec or `--counterfactual-corpus` files) — the twenty-ninth and final D4 lane, all 29 specialist lanes are D4. |
| — | `cloud_ciem.py` | Cloud CIEM | Deepens the cloud lane: effective-permission policy math (identity/resource/SCP/boundary/session, explicit-deny wins, condition strength), privesc + public-exposure graphs on the graph engine, `can_principal` simulated-tier decisions with citations (`--cloud-ciem`). |
| — | `container_image.py` | Container Image / RBAC | Deepens container_k8s: image config/OCI/layer secrets, package inventory → SBOM + offline CVE match, binding-scoped RBAC path-to-cluster-admin graph, PSS simulation, NetworkPolicy metadata-egress (`--container-image`). |
| **Ext** | `app/tools/*` | CLI Tools | Coordinates external binaries (nmap, nikto, sqlmap, hashid, gobuster, nuclei, sslscan, httpx, subfinder, Burp Suite, wpscan, whatweb, OWASP ZAP); a tool counts as installed only when its version command actually executes (Burp Suite, a portable JAR, is existence-checked). |

---

## 4. Local Vulnerability Scenario Intelligence Engine

WebRipper Recon 6.5 embeds a local SQLite FTS5 database ([`app/intelligence/intel.db`](app/intelligence/intel.db)) containing **34,825 indexed intelligence records**:

```
┌────────────────────────────────────────────────────────────────────────┐
│                   WEBRIPPER RECON INTELLIGENCE CATALOG                 │
├────────────────────────────────────────────────────────────────────────┤
│ • 14,941 Nuclei Community Signatures & Matchers                       │
│ • 15,219 HackerOne Disclosed Bug Bounty Reports (with Payouts)         │
│ •  1,883 CISA Known Exploited Vulnerabilities (KEV) Catalog            │
│ •  2,692 Curated Scenario Canary Recipes                               │
│ •     76 Subdomain Takeover Cloud Fingerprints                         │
│ •     14 PortSwigger Advanced Web Research Methodologies               │
└────────────────────────────────────────────────────────────────────────┘
```

### Targeted Canary Probing (Zero WAF Noise)
Rather than firing thousands of brute-force requests, **the `scenarios` scanner** identifies the target's technology stack (e.g., Next.js, Spring Boot, Laravel, Django, WordPress) and dispatches only **15–20 high-confidence canary verification requests**, designed to be read-only verification probes (they still hit the target over the network).

Query the database directly from the CLI:
```bash
python -m app.main --intel-query "Spring Boot Actuator"
python -m app.main --intel-query "Next.js Server Actions"
```

**EPSS/KEV prioritization (offline):** `intel update` also refreshes the highest FIRST EPSS scores (top 10,000 by EPSS; the API page cap) into the local DB (`epss_scores`) and preserves CISA KEV `dueDate` / `knownRansomwareCampaignUse`. Reports enrich CVE findings from the local DB only (read-only, never downloaded during a scan): each CVE finding carries an `intel` block (KEV membership, ransomware use, KEV due date, EPSS score/percentile) and a deterministic `priority` (P1–P4 from severity + KEV + ransomware + EPSS) that orders findings within each confidence group without changing severity, confidence or proof tier. The JSON report carries a top-level `intel` status block (freshness, KEV/EPSS coverage, stale warning) and the HTML report banners stale intel. Set `WEBRIPPER_INTEL_DB` to point scans, reports and `intel` commands at a custom intel DB.

---

## 5. Correlated Attack Chains (Chains 1–23)

The correlation engine ([`app/correlator.py`](app/correlator.py)) synthesizes isolated low- and medium-severity findings into actionable multi-step attack scenarios. The 23 chain rules, in code order:

* **Chain 1**: Source Code Leak → Credential Theft → Database Access.
* **Chain 2**: XSS → Session Hijack → Account Takeover.
* **Chain 3**: CSRF + No Token → Account Manipulation.
* **Chain 4**: Subdomain Takeover → Cookie Theft.
* **Chain 5**: CORS Misconfiguration → Data Theft (fallback when no sensitive route matched Chain 15).
* **Chain 6**: Exposed Admin + Weak Auth → Full Control.
* **Chain 7**: Dangerous Open Ports → Direct Server Compromise.
* **Chain 8**: TLS Weakness + Login Form → Credential Interception.
* **Chain 9**: Active XSS + Insecure Cookies → Session Hijacking.
* **Chain 10**: SQL Injection → Full Database Compromise.
* **Chain 11**: Known CVE + Exposed Service → Known Exploit.
* **Chain 12**: Next.js Server Actions Host Reflection + Source Maps → Internal API Compromise.
* **Chain 13**: Spring Boot Actuator + Cloud Metadata / SSRF → Cloud IAM Takeover.
* **Chain 14**: Subdomain Takeover + OAuth Callback Whitelist → Global Account Hijacking.
* **Chain 15**: CORS Origin Reflection + Sensitive API Route → Client-Side Mass Data Exfiltration.
* **Chain 16**: Production GraphQL Introspection + Disclosed IDOR / Batch Mutation.
* **Chain 17**: HTTP Request Smuggling + Unkeyed Header → Web Cache Poisoning.
* **Chain 18**: Identity Weakness → Cloud Privilege Escalation (cross-lane: `identity_sso`/`saas_posture` + `cloud`/`cloud_ciem`).
* **Chain 19**: CI/CD Compromise → Supply-Chain Tampering → Container Workload (cross-lane: `cicd_pipeline` + `supply_chain`, optional `container_image` hop).
* **Chain 20**: Email/OSINT Spoofing → Identity Compromise (cross-lane: `email_security`/`osint_defense` + `identity_sso`).
* **Chain 21**: Mobile Weakness → API Abuse (cross-lane: `mobile` + `api_security`).
* **Chain 22**: Network/Host Exposure → Active Directory Compromise (cross-lane: `network_infra`/`host_endpoint` + `network_ad`, optional host credential hop).
* **Chain 23**: Container/Kubernetes Escape Path → Cloud Compromise (cross-lane: `container_image` + `cloud`/`cloud_ciem`).

Cross-lane chains 18–23 match only on real `check_id`/`kind` values from the correct lanes (titles alone never chain), require every hop to be at least MEDIUM, and take severity, confidence and tier from the weakest hop — correlation never upgrades a hop. One chain per family; chains appear in the HTML/JSON report with lane and weakest-hop provenance, and members are boosted in the priority queue.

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

# 5. Verify the installation
pytest tests/ -q
```

---

## 7. Command-Line Reference & Invocations

### Interactive Terminal Wizard (Live CLI Session)
Run `python -m app.main --wizard` (aliases `-w`, `-i`, `--interactive`; also launched when no arguments are given) to launch the interactive prompt-driven setup. It requires an interactive TTY and asks exactly these questions, in order:

```text
=== WebRipper Recon 6.5 — Interactive Mission Setup ===
[?] Target URL: https://staging.example.com
Select Audit Profile:
  [1] quick      - Fast passive audit (metadata, headers, secrets, TLS)
  [2] standard   - Standard comprehensive recon (crawl, CVEs, ports, canary probes) [DEFAULT]
  [3] aggressive - Deep full-surface inspection (subdomains, all canary probes, active audits)
[?] Profile [1/2/3] (default: 2): 2
[?] Crawl Depth [1-10] (default: 2): 2
[?] Enable Bug Bounty Scenario Canary Probes? [Y/n]: y
[?] Orchestrate installed external tools (nuclei, nmap)? [Y/n]: y
[?] Session cookie for authenticated scanning (optional, press Enter to skip):
[?] Output HTML Report path (default: report.html): report.html
[?] Auto-open HTML report in web browser upon completion? [Y/n]: y
[*] Mission configured successfully. Launching reconnaissance engine...
```

Answering `n` to the scenario/tools prompts appends `--no-scenarios`/`--no-tools`; a cookie appends `--cookie`; auto-open appends `--open`. Everything else is configured via flags (§7), not the wizard.

### Common Operational Commands

```bash
# 1. Interactive Terminal Wizard (human-guided walkthrough)
python -m app.main --wizard

# 2. Automated audit with HTML report and JSON findings
python -m app.main https://target.local -o report.html --json report.json

# 3. Quick profile with a passive-leaning scanner subset (still fetches the target)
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

Every flag accepted by the main parser (`app/cli.py: build_parser()`), grouped by area. `tests/test_docs_cli_accuracy.py` fails if a documented flag does not exist in the parser or a parser flag is undocumented here, so this table cannot silently drift. Run `python -m app.main --help` for the same list from the binary itself.

#### Target, mode & authorization

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--url` | — | Target URL to scan |
| `--target` | — | Target URL to scan (flag) |
| `--urls` | — | File with one URL per line (multi-target) |
| `-w`, `--wizard`, `-i`, `--interactive` | — | Launch interactive terminal wizard |
| `--mcp` | — | Launch native stdio JSON-RPC 2.0 MCP server |
| `--headless` | — | Explicit headless mode for AI agents and CI/CD |
| `--profile` | `standard` | Scan intensity profile. Choices: `quick`, `standard`, `aggressive`. |
| `--mode` | `scanner` | Toolkit mode: scanner (default), redteam, audit, simulate. Choices: `scanner`, `redteam`, `audit`, `simulate`. |
| `--authorized` | — | Explicit target authorization scope for active modules |
| `--redteam` | — | Opt-in authorized red-team module pack (requires --authorized and state-changing approval) |

#### Output & reporting

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-o`, `--output` | — | Output report path (HTML file, e.g. report.html) |
| `--out-dir` | `webripper_output/` | Directory for downloaded assets and artifacts |
| `--json` | — | JSON output path |
| `--sarif` | — | SARIF 2.1.0 output path |
| `--sarif-all` | — | Include POSSIBLE and INFO findings in SARIF export (default: VERIFIED + LIKELY only) |
| `--renderers-dir` | — | Write human-review renderer drafts (HackerOne-style, CSV, GitHub/Jira issues) to this directory; never auto-submits |
| `--renderer-formats` | — | Comma-separated renderer formats: hackerone,csv,github,jira (default: all) |
| `--open` | — | Automatically open generated HTML report in browser |
| `--json-stream` | — | Stream real-time NDJSON events to stdout (agent-native) |
| `--stream-file` | — | Write real-time NDJSON telemetry stream to file |
| `-q`, `--quiet` | — | Minimal output (agent/pipeline friendly) |
| `-v`, `--verbose` | — | Verbose real-time progress logging |
| `-h`, `--help` | — | Show this help message and exit |
| `--version` | — | Show version and exit |

#### Crawl & request controls

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--depth` | `2` | Crawl depth (default: 2) |
| `--timeout` | `30` | Per-request timeout in seconds (default: 30) |
| `--delay` | — | Polite delay between requests in seconds (default: 0.0) |
| `--workers` | `3` | Concurrent crawl workers (default: 3) |
| `--max-files` | `1000` | Maximum files/pages to crawl (default: 1000) |
| `--max-pages-per-pattern` | — | Anti-loop budget: max pages per normalized URL pattern (0 = unlimited) |
| `--suppress-duplicates` | — | Anti-loop budget: suppress crawled pages with duplicate content hashes |
| `--robots`, `--respect-robots` | — | Respect robots.txt disallow rules |
| `--no-dynamic` | — | Disable Playwright dynamic browser capture |
| `--include-external` | — | Include external origin assets in crawl |
| `--proxy` | — | HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080) |
| `--user-agent` | — | Custom User-Agent header string |
| `--ua-rotation` | — | Rotate User-Agent between requests (default: off, stable identity) |
| `--noise` | `normal` | Noise profile: quiet (delay>=1s, 1 worker), normal, loud (higher concurrency cap); never loosens `--delay`. Choices: `quiet`, `normal`, `loud`. |
| `--wordlist` | — | Custom wordlist file path for path/directory discovery |
| `--header` | — | Custom request header (Format: 'Key: Value') |
| `--cookie` | — | Cookie header value for authenticated scans |
| `--custom-cookies` | — | Additional custom cookies string |
| `--token` | — | Bearer authorization token |

#### Sessions, auth contexts, plans & skills

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--session-db` | — | Local SQLite file path for resumable scan state |
| `--session-id` | — | Explicit scan session identifier for persistence/resume |
| `--resume` | — | Resume an interrupted scan without redoing completed scanner families |
| `--plan` | — | Path to YAML/JSON automation plan file |
| `--skills-dir` | — | Directory containing markdown skill packs |
| `--auto-skills` | — | Suggest and enable scanners from matched skill packs |
| `--list-skills` | — | List available markdown skill packs and exit |
| `--auth-context` | — | Named auth context to use and tag findings with |
| `--auth-contexts-file` | — | YAML/JSON file defining named auth contexts |
| `--auth-probe-url` | — | Session-validity probe URL for active auth context |
| `--auth-probe-marker` | — | Expected response marker confirming auth session validity |
| `--browser-session` | — | Exported browser session JSON (cookie-editor/EditThisCookie/Playwright storage state) imported as auth contexts; values never written to reports |
| `--identity-a-cookie` | — | Identity A cookie for dual-identity BOLA testing |
| `--identity-a-token` | — | Identity A bearer token for dual-identity BOLA testing |
| `--identity-b-cookie` | — | Identity B cookie for dual-identity BOLA testing |
| `--identity-b-token` | — | Identity B bearer token for dual-identity BOLA testing |
| `--identity-a-tenant-marker` | — | Tenant marker for Identity A in BOLA/BFLA checks |
| `--identity-b-tenant-marker` | — | Tenant marker for Identity B in BOLA/BFLA checks |
| `--feedback-profile` | — | Local false-positive feedback profile name |

#### Scanners, templates & white-box

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--scanners` | — | Comma-separated list of active scanners to run (e.g. secrets,headers,scenarios) |
| `--no-scenarios` | — | Disable Scenario Intelligence canary probes |
| `--template-dir`, `--templates-dir` | — | Directory containing YAML HTTP check templates |
| `--template-corpus` | — | Run the built-in original template corpus (192 checks; combine with tags/severity/KEV filters) |
| `--template-tags` | — | Comma-separated template tags to select |
| `--template-severity` | — | Comma-separated template severities to select (e.g. high,critical) |
| `--template-kev-only` | — | Run only templates whose CVE IDs appear in local CISA KEV intel |
| `--template-budget` | `500` | Maximum HTTP requests for template checks (default: 500, covers the 192-template corpus; a smaller budget truncates loudly in the report) |
| `--no-template-clustering` | `on` | Disable deduplication of identical safe template requests |
| `--no-template-calibration` | `on` | Disable random-path host calibration for template soft-404 suppression |
| `--no-seeded-cache` | `on` | Disable seeded `--urls` shared crawl/surface/candidate caches (full rescan per seeded URL) |
| `--no-spa-catalog` | `on` | Disable authenticated SPA catalog/menu enumeration |
| `--source-dir`, `--whitebox-source-dir` | — | Opt-in local source tree for white-box route/guard/sink candidates (target optional) |
| `--mobile-artifact`, `--mobile` | — | Opt-in Android/iOS package, directory, or config file for offline static analysis (target optional) |
| `--container-k8s-dir`, `--container-dir` | — | Opt-in local directory/file for offline container & Kubernetes audit (Dockerfile, image config JSON, docker-compose, K8s manifests incl. RBAC/NetworkPolicy; Wave 31 D4 corpus discovery over cluster/workload snapshots + activity aggregates and snapshot differential in `app/container_diff.py`, corpus-seeded offline, aggregates provided data never VERIFIED, no cluster/registry calls or credentials; target optional) |
| `--forensics` | — | Opt-in provided log/event/artifact-listing file or directory for offline forensics/IR analysis (Wave 27 D4 corpus discovery over evidence-source snapshots + event aggregates and snapshot differential in app.forensics_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no live collection; repeatable; target optional) |
| `--iot-ot` | — | Opt-in provided firmware/update image (zip/tar/cpio/squashfs/uImage), rootfs/config/MQTT/UPnP artifact or OT protocol pack (S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC104) file or directory for offline IoT/embedded/OT analysis (repeatable; target optional) |
| `--wireless` | — | Opt-in provided Wi-Fi survey/config, pcap/pcapng capture, Bluetooth/BLE listing, or Zigbee/Z-Wave config file or directory for offline wireless/RF analysis (Wave 26 D4 corpus discovery over wireless system/AP snapshots + client-event aggregates and snapshot differential in app.wireless_diff, corpus-seeded offline, client aggregates provided data never VERIFIED, passive only, no live capture/probing; repeatable; target optional) |
| `--osint-defense` | — | Opt-in provided artifact file or directory for offline social-engineering/OSINT defense analysis: phishing-kit indicators, domain lookalikes, email-auth depth, exposure (repeatable; target optional; defensive only) |
| `--owned-domain` | — | Owned domain for `--osint-defense` lookalike/impersonation scoring (repeatable, comma-separated allowed) |
| `--physical` | — | Opt-in provided physical/hardware export file or directory for offline analysis — badge/access-control, USB policy, BIOS/UEFI, disk encryption, endpoint (repeatable; target optional) |
| `--privacy` | — | Opt-in provided dataset/page/cookie/retention/privacy-policy file or directory for offline privacy/compliance analysis (PII masked, cookies/consent, retention, GDPR/CCPA surface; Wave 33 D4 corpus discovery over processing-system snapshots + data-activity aggregates and snapshot differential in app.privacy_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no consent-flow crawl; repeatable; target optional) |
| `--web3`, `--blockchain` | — | Opt-in provided smart-contract source, wallet/key config or node RPC config file or directory for offline blockchain/Web3 analysis (Wave 34 D4 corpus discovery over contract/deployment snapshots + contract-activity aggregates and snapshot differential in app.web3_diff, corpus-seeded offline, aggregates provided data never VERIFIED, key material redacted/hashed only, no chain contact; repeatable; target optional) |
| `--database` | — | Opt-in provided database config/scan/query-log/backup/grants/code file or directory for offline analysis — structured MySQL/Postgres/pg_hba/Mongo/Redis config parsing and posture, privilege-grant and NoSQL-code analysis, exposed DB indicators, query logs, backup exposure/cross-checks (repeatable; target optional; never connects to a DB) |
| `--email-security` / `--messaging-security` | — | Opt-in provided mail-server config, DNS records, raw headers/messages (.eml), or chat-platform config file or directory for offline email/messaging security analysis (repeatable; target optional; nothing sent; `--owned-domain` applies) |
| `--cloud`, `--cloud-posture` | — | Opt-in provided cloud posture JSON/YAML file or snapshot/IaC directory for offline AWS/Azure/GCP analysis (Wave 29 D4 corpus discovery over cloud account/tenant snapshots + activity/audit aggregates and snapshot differential in app.cloud_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no live cloud calls or credentials; repeatable; target optional) |
| `--network-ad`, `--ad` | — | Opt-in provided SMB/LDAP/Kerberos/AD-graph/DNS export file or directory for offline network/AD analysis (Wave 32 D4 corpus discovery over directory/domain/DC snapshots + auth/directory-event aggregates and snapshot differential in app.network_ad_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no directory calls, binds or credentials; repeatable; target optional) |
| `--crypto-tls`, `--crypto` | — | Opt-in provided certificate (PEM/DER), TLS posture JSON, config or source file/directory for offline crypto/TLS analysis (Wave 25 D4 corpus discovery over TLS endpoint/cert snapshots + handshake-event aggregates and snapshot differential in app.crypto_diff, corpus-seeded offline, handshake aggregates provided data never VERIFIED, no probing beyond existing authorized live; repeatable; target optional) |
| `--identity-sso`, `--sso` | — | Opt-in provided IdP export, SAML metadata XML, OIDC discovery or SCIM config file or directory for offline identity/SSO analysis (repeatable; target optional) |
| `--host-endpoint`, `--host` | — | Opt-in provided host/endpoint export (osquery, GPO/Intune/Jamf, EDR policy, sshd/sudoers/sysctl/auditd, service/task listings) file or directory for offline host hardening analysis (repeatable; target optional) |
| `--cicd-pipeline`, `--cicd` | — | Opt-in provided CI/CD pipeline definitions, branch-protection/CODEOWNERS/OIDC-trust exports, or pipeline-corpus/run-event snapshot bundle JSON file or directory for offline pipeline analysis + corpus discovery/differential (repeatable; target optional) |
| `--saas-posture`, `--saas` | — | Opt-in provided SaaS admin export (M365/Google Workspace/Salesforce/GitHub-org/Slack) file or directory for offline SaaS posture analysis (repeatable; target optional) |
| `--iac` | — | Opt-in provided infrastructure-as-code file or directory (Terraform/CloudFormation/ARM/Pulumi/Ansible) for offline IaC analysis (repeatable; target optional) |
| `--network-infra`, `--net-infra` | — | Opt-in provided network scan/config export (Nmap XML/text, Masscan JSON, iptables/Cisco ACL, zones/hosts/rules/NAT/devices/VPN/peering JSON/YAML) for offline reachability simulation, segmentation and exposed-service analysis (repeatable; target optional) |
| `--detection-soc`, `--soc` | — | Opt-in provided detection rules/alerts/SOC export (Sigma YAML, YARA, SPL/KQL text, JSON/YAML/JSONL) for offline ATT&CK coverage mapping, rule quality and alert-tuning analysis (Wave 28 D4 corpus discovery over detection rule/sensor snapshots + alert aggregates and snapshot differential in app.detection_diff, corpus-seeded offline, aggregates provided data never VERIFIED, no live SIEM collection; repeatable; target optional) |
| `--binary-malware`, `--binary-triage` | — | Opt-in provided binary file, directory, or custom `.yar`/`.yara` rule file for offline static triage (headers, strings, entropy, imports, YARA-like own rules; Wave 37 D4 corpus discovery over binary/sample/artifact snapshots + analysis aggregates and snapshot differential in app.binary_malware_diff, corpus-seeded offline, aggregates provided data never VERIFIED, signer fingerprints hashed only; never executes or detonates; repeatable; target optional) |
| `--backup-resilience`, `--backup` | — | Opt-in provided backup/DR/snapshot/replication/immutability/BCP config or export file/directory for offline resilience analysis (Wave 38 D4 corpus discovery over backup/vault/repository/job snapshots + backup/restore/delete activity aggregates and snapshot differential in app.backup_diff, corpus-seeded offline, aggregates provided data never VERIFIED, credential fingerprints hashed only; repeatable; target optional; never connects, backs up, restores or deletes) |
| `--ai-llm-mcp`, `--ai-security`, `--mcp-config` | — | Opt-in provided MCP server/tool JSON, LLM/RAG/guardrail config, or AI/SSE transcript file/directory for offline AI/LLM/MCP analysis (repeatable; target optional; never VERIFIED; live probing stays in `--llm`/`--mcp-target`) |
| `--voip-uc`, `--voip` | — | Opt-in provided VoIP/UC config or export file/directory for offline analysis (SIP/RTP/SRTP, registrar/proxy, SBC, PBX dialplan, voicemail, phone provisioning, Teams/Zoom/Webex policy; repeatable; target optional; never connects, registers or calls) |
| `--cloud-ciem` | — | Opt-in provided cloud IAM export file or directory for offline CIEM effective-permission/privesc-graph analysis (repeatable; target optional) |
| `--container-image` | — | Opt-in provided container image/OCI/layer or K8s RBAC export file or directory for offline image/SBOM + RBAC path-graph analysis (repeatable; target optional) |
| `--sast`, `--sast-whitebox` | — | Opt-in provided source file or directory for offline SAST white-box taint analysis (Python AST + JS/TS/Go/Java/PHP, sanitizer-aware, POSSIBLE ceiling; repeatable; target optional) |
| `--api-security-paths`, `--api-schema` | — | Opt-in provided API schema (OpenAPI/AsyncAPI/WSDL/gRPC), auth-matrix or API-key/webhook/rate-limit config file or directory for offline API security lane analysis (repeatable; target optional) |
| `--allow-incomplete-candidates` | `on` | Do not exit 6 when the candidate reconciliation queue is incomplete |
| `--no-tools` | — | Skip external tool orchestration (nmap, nuclei, etc.) |
| `--no-zap` | — | Disable OWASP ZAP passive proxy inspection |
| `--tool-timeout` | `120` | Timeout for external tools in seconds (default: 120) |
| `--auth-flow` / `--no-auth-flow` | on with auth lane | Cold auth-flow disposable-account bootstrap (requires `--authorized`; default on when `--bola`/`--api-security`/`--business-logic`/`--auth-session` is enabled) |
| `--bola` | — | Enable BOLA/IDOR and BFLA authorization scanner (adjacent-ID checks run even without identities) |
| `--access` | `on` | Enable forwarding-header trust and SSRF canary checks (default: on, skipped in quick profile) |
| `--no-access` | `on` | Disable forwarding-header trust and SSRF canary checks |
| `--business-logic` | — | Enable business-logic checks (coupon reuse, negative values, price/total tampering, mass assignment, stateful cart differential under --authorized + disposable session; state-changing, opt-in) |
| `--graphql` | — | Enable GraphQL schema and authorization auditor |
| `--api-security` | — | Enable API security scanner (excessive data exposure / BOPLA, rate-limit absence, login enumeration oracle, login rate-limit burst on a synthetic account, and unauthorized other-user password-change verification with restore; active auth probes require `--authorized`, password change also needs `--auth-test-user`/`--auth-test-password` + state-changing approval; also `--scanners api_security`) |
| `--cold-proof`, `--no-cold-proof` | — | Bounded unauthenticated cold-proof checks (default on, skipped in quick) |
| `--jwt` | `on` | Enable JWT checks (default: on; alg=none replay needs --authorized) |
| `--no-jwt` | `on` | Disable JWT checks |
| `--oauth` | `on` | Enable OAuth/OIDC checks (default: on; redirect probe needs --authorized) |
| `--no-oauth` | `on` | Disable OAuth/OIDC checks |
| `--auth-session` | — | Enable auth/session depth scanner (fixation, logout, reset, MFA, timing; active probes require `--authorized`) |
| `--auth-login-url` | — | Login endpoint URL for auth/session depth checks |
| `--auth-logout-url` | — | Logout endpoint URL for logout-invalidation check |
| `--auth-reset-url` | — | Password reset initiation endpoint URL |
| `--auth-reset-confirm-url` | — | Password reset confirmation endpoint URL |
| `--auth-mfa-url` | — | MFA/OTP verification endpoint URL |
| `--auth-timing-url` | — | Endpoint URL for account enumeration timing check |
| `--auth-test-user` | — | Test account username/email for auth/session checks |
| `--auth-test-password` | — | Test account password for auth/session checks (never serialized) |
| `--auth-mfa-pending-cookie` | — | Pre-MFA session cookie for step-skip check (never serialized) |
| `--auth-mfa-pending-token` | — | Pre-MFA bearer token for step-skip check (never serialized) |
| `--auth-timing-samples` | `8` | Paired samples per group for timing enumeration (4–20) |
| `--auth-timing-min-delta-ms` | `40.0` | Minimum median delta (ms) for timing enumeration |
| `--supply-chain` | — | Enable offline supply-chain scanner (dependency confusion, lockfile integrity, SBOM, offline intel; Wave 30 D4 corpus discovery over package snapshots + activity aggregates and snapshot differential in `app/supply_diff.py`, corpus-seeded offline, aggregates provided data never VERIFIED, no registry calls or credentials) |
| `--supply-chain-dir` | — | Opt-in local directory for offline supply-chain analysis (target optional; scans `requirements*.txt`/`*-requirements.txt`, `pyproject.toml` and `setup.py` dependency declarations as well as lockfiles) |
| `--include-test-fixtures` | — | Also scan `tests/`/`fixtures/`/`benchmarks/` trees in the SAST, privacy and supply-chain lanes (findings tagged `fixture`, counted separately; excluded from the headline by default) |
| `--sbom-format` | — | SBOM format to emit (`cyclonedx`, `spdx`, or `both`) |
| `--sbom-out` | — | Write generated SBOM JSON to this file path |
| `--registry-catalog` | — | Offline public-registry catalog JSON fixture for dependency confusion checks |
| `--advisory-feed` | — | Offline advisory JSON feed (WebRipper or OSV format) for vulnerability matching |
| `--supply-source-dir` | — | Opt-in local source tree for supply-chain vulnerability reachability triage (needs `--supply-chain-dir` or `--supply-chain` with a target; offline) |
| `--supply-metadata` | — | Opt-in package-metadata/provenance JSON file for supply-chain attestation/maintainer checks (needs `--supply-chain-dir` or `--supply-chain` with a target; offline) |
| `--llm`, `--llmapp` | — | Enable AI/LLM prompt injection canary scanner |
| `--mcp-target` | — | Enable MCP target auditor |
| `--no-client-discovery` | `on` | Disable client-side JS/source-map discovery |
| `--no-dedup` | — | Disable SimHash clustering deduplication |
| `--no-scope-path` | — | Disable base-path scope containment (a directory-like target path such as `http://host/app/` normally scopes probing/crawling to that subtree instead of the origin root) |
| `--enable-ai` | — | Enable local AI executive summary generation (included in CLI `--json` as `ai_summary`) |
| `--ai-proposer` | — | Ollama-backed hypothesis proposer behind the sanitiser (propose-only; uses `--ai-endpoint`/`--ai-model`) |
| `--ai-model` | `dolphin3-cyber:8b` | Local AI model name |
| `--ai-endpoint` | `http://127.0.0.1:11434` | Local AI endpoint URL |

#### Planner, specialists, graph, leases, engagement & approvals

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--hypothesis-max` | `250` | Cap on tracked planner hypotheses (default: 250) |
| `--budget-requests` | — | Hard HTTP request cap enforced in the HTTP layer incl. discovery (0 = unlimited); external tools/browser capture disabled while set |
| `--budget-discovery-requests` | — | Hard discovery sub-cap within `--budget-requests` (0 = global cap only) |
| `--voi-planner` | off | Price hypotheses by value of information (expected verified value per expected request, Bayesian per-family posteriors, marginal-value stop) instead of static priority when ordering scanners and selecting under `--budget-requests` |
| `--voi-threshold` | `0.0015` | VOI marginal-value floor: stop selecting hypotheses below this expected verified value per request |
| `--budget-seconds` | — | Hard HTTP time cap in seconds enforced in the HTTP layer (0 = unlimited) |
| `--chain-executor` | — | Stateful leaked-creds -> login -> authenticated re-crawl -> authz chain executor (dry-run plan unless `--chain-execute`) |
| `--counterfactual` | — | Twin-calibrated counterfactual authorization experiments over a disposable identity universe (dry-run plan unless `--counterfactual-execute`; without `--counterfactual-spec` the universe is auto-discovered from the OpenAPI spec / captured session and manufactured) |
| `--counterfactual-execute` | — | Execute counterfactual probes; requires `--authorized` + `--live-allowlist`/`--scope-hosts` + active-probe approval (read GET/HEAD; write/delete only on disposable objects with verified rollback; hard budget, kill switch, audit) |
| `--counterfactual-spec` | — | JSON spec file: identities by session source (`identity_a`/`identity_b`/`anonymous`, never credentials) and disposable canary objects (private twin/shared/public/deleted) |
| `--counterfactual-budget` | base `24` | Probe budget across counterfactual experiments; unset scales (auto-discovery) to the priced modelled universe, any explicit value is a hard cap |
| `--counterfactual-budget-ceiling` | `96` | Hard ceiling for adaptive counterfactual budget scaling (pin equal to the budget for a flat cap) |
| `--no-counterfactual-severity-probe` | — | Skip the extra anonymous probe after a stranger-confirmed leak that splits stranger vs anonymous severity |
| `--no-counterfactual-auto` | — | Disable counterfactual universe auto-discovery (require an explicit `--counterfactual-spec`) |
| `--no-counterfactual-live-recon` | — | Disable live recon auto-discovery (shell/JS/catalog/content/OpenAPI walk inside the counterfactual budget+rails) when the captured surface cannot build a universe |
| `--counterfactual-max-resources` | `2` | Owned-object resources modelled/manufactured per auto-discovery run |
| `--counterfactual-corpus` | — | Opt-in provided experiment/authorization-test snapshot corpus or bundle JSON file for offline counterfactual analysis (Wave 40 D4 corpus discovery over experiment snapshots + activity aggregates and snapshot differential in app.counterfactual_diff, corpus-seeded offline, aggregates provided data never VERIFIED, session/secret fingerprints hashed only; repeatable; target optional; no target/network contact or probes; live proof stays in `--counterfactual-execute`) |
| `--chain-execute` | — | Execute chain steps; requires `--authorized` + `--live-allowlist`/`--scope-hosts` + state-changing approval |
| `--steering-file` | — | Steering directives JSON (MCP `steer_scan`; tighten-only) |
| `--no-planner` | — | Disable the deterministic hypothesis planner |
| `--no-specialists` | — | Disable specialist lane dispatch |
| `--lane-budgets` | — | Per-lane planned-request budgets, e.g. auth=100,api=50 |
| `--graph-db` | — | Persist asset/exploration graph to this SQLite path |
| `--lease-db` | — | Persist leased objective queue to this SQLite path (resumable) |
| `--lease-seconds` | `300.0` | Objective lease duration in seconds (default: 300) |
| `--engagement-db` | — | Engagement-memory SQLite path (default: history dir) |
| `--no-engagement-memory` | `on` | Do not record this run in per-target engagement memory |
| `--approval-policy` | — | Approval policy per action class, e.g. 'active-probe=ask,state-changing=deny' (classes: passive, active-probe, state-changing; policies: auto, ask, deny) |
| `--approval-decider` | `operator` | Name recorded as decider on approval decisions |

#### Universal lanes, red-team & live execution

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--universal-input` | — | JSON input for universal lanes (access_context, network_graph, network, network_ad, ad_graph, dns, logs, plus inline specialist bundles) |
| `--snapshot-dir` | — | Provided filesystem snapshot for audit/post-exploitation analysis |
| `--scope-hosts` | — | Comma-separated in-scope hosts for universal lanes |
| `--audit-log` | — | Append-only audit log JSONL path for universal lanes |
| `--kill-switch-file` | — | Presence of this file engages the kill switch |
| `--kill-switch` | — | Engage kill switch immediately |
| `--beacon-count` | `5` | Loopback beacon simulation count |
| `--beacon-interval` | `0.05` | Loopback beacon interval seconds |
| `--beacon-jitter` | — | Loopback beacon jitter fraction |
| `--evasion-payload` | — | Benign payload for filter evasion variant testing |
| `--evasion-target` | — | Operator's own fixture URL for evasion testing |
| `--live-redteam` | — | Enable live-execution red-team core (requires --redteam --authorized --live-allowlist; dry-run unless --live-execute) |
| `--live-execute` | — | Actually execute live actions (default: dry-run plan only) |
| `--cleanup` | — | Roll back registered live actions from the cleanup registry (DRY-RUN unless `--live-execute`: nothing is rolled back, loud warning printed) |
| `--live-allowlist` | — | Comma-separated live target allowlist: hosts, *.domains, IPs, CIDRs, filesystem roots |
| `--live-root` | — | Allowlisted filesystem root for live persistence/credential lanes |
| `--live-actions` | — | Comma list: session,privesc,credentials,persistence,lateral,c2,evasion |
| `--live-session` | `local` | Live session transport. Choices: `local`, `ssh`, `winrm`. |
| `--live-host` | — | Allowlisted SSH/WinRM/lateral host |
| `--live-user` | — | Live session user |
| `--live-ssh-port` | `22` | SSH port for live session/lateral |
| `--live-ssh-key` | — | SSH private key path for live session/lateral |
| `--live-command` | — | Command for live session / C2 task |
| `--live-persistence` | — | Comma list: cron,systemd-user,shell-rc,authorized-keys |
| `--live-persistence-command` | — | Command installed by persistence mechanisms |
| `--live-public-key` | — | Public key for authorized-keys persistence |
| `--live-cleanup-registry` | — | JSON cleanup registry path (inverse operations) |
| `--live-recording` | — | Session recording JSONL path |
| `--live-c2-host` | `127.0.0.1` | Lab C2 listener host (loopback/private allowlisted only) |
| `--live-c2-port` | — | Lab C2 listener port (0 = ephemeral) |
| `--live-c2-agent-id` | `lab-agent` | Lab C2 agent id |
| `--live-cloud-target` | — | Authorized live cloud anonymous-exposure check target URL (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET, no credentials sent) |
| `--live-mobile-target` | — | Authorized live mobile app-domain URL for app-link verification checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET) |
| `--live-container-target` | — | Authorized live Docker/kubelet/registry/Kubernetes API base URL for anonymous-exposure checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET) |
| `--live-email-target` | — | Authorized live domain for email-security DNS/MTA-STS checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute) |
| `--live-smtp-target` | — | Authorized live SMTP target (`HOST[:PORT]`) for read-only banner/EHLO/STARTTLS checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; never sends mail) |
| `--live-osint-target` | — | Authorized live domain for OSINT-defense DNS/CT checks (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute) |
| `--live-ct-endpoint` | — | Allowlisted CT JSON endpoint base URL for `--live-osint-target` (no query string; domain appended as path segment) |
| `--live-crypto-tls-target` | — | Authorized live TLS endpoint URL for protocol/cipher/PQC/batch-GCD probing (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only TLS handshake) |
| `--live-identity-sso-target` | — | Authorized live IdP issuer/base URL for OIDC/SAML metadata discovery (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET, no credentials sent) |
| `--live-api-security-target` | — | Authorized live API base URL for schema/shadow discovery (repeatable; requires --authorized --live-allowlist; dry-run unless --live-execute; read-only GET, no credentials sent) |

#### Import, watch, intel, diff & retest

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--import` | — | Import recorded traffic (HAR or raw HTTP requests) as scan surface; repeatable |
| `--watch` | — | Start continuous monitoring watch mode |
| `--watch-config` | — | Path to watch mode targets config file |
| `--intel-update` | — | Fetch intel updates and update local intel DB |
| `--feedback-stats` | — | Display local false-positive feedback statistics |
| `--dismiss` | — | Dismiss a rule ID or finding pattern locally |
| `--dismiss-target` | — | Target scope for dismissal (optional) |
| `--intel-query` | — | Query local vulnerability intelligence SQLite database and exit |
| `--diff` | — | Compare current audit against previous recon_report.json baseline |
| `--retest` | — | Retest VERIFIED/LIKELY findings from a previous report JSON |
| `--allow-state-changing` | — | Explicitly opt in to retesting state-changing business-logic findings |

### Feature Areas Behind the Flags

* **Modes & authorization**: `--mode {scanner,redteam,audit,simulate}` selects the toolkit mode (default `scanner`); `--authorized` declares explicit target authorization for active modules; `--redteam` opts into the authorized red-team module pack (requires `--authorized` and the state-changing approval gate). Live execution is separate and dry-run by default (§21).
* **SARIF & renderers**: `--sarif <path>` writes SARIF 2.1.0 (VERIFIED + LIKELY by default; `--sarif-all` adds POSSIBLE/INFO). `--renderers-dir <dir>` writes human-review drafts (HackerOne-style, CSV, GitHub/Jira issues; `--renderer-formats` selects) and never auto-submits.
* **Sessions, auth, plans, skills, browser session**: `--session-db`/`--session-id`/`--resume` persist and resume scan state in SQLite without redoing completed scanner families. `--auth-context` + `--auth-contexts-file` define named auth contexts, validated via `--auth-probe-url`/`--auth-probe-marker`; `--browser-session <file>` imports an exported browser session (cookie-editor/EditThisCookie/Playwright storage state) as auth contexts, with values never written to reports. `--plan <file>` runs a YAML/JSON automation plan; `--skills-dir`, `--auto-skills` and `--list-skills` manage markdown skill packs that suggest/enable scanners.
* **Template corpus**: `--template-dir` runs your YAML HTTP check templates; `--template-corpus` runs the built-in original corpus (192 checks), filtered by `--template-tags`, `--template-severity`, `--template-kev-only` and capped by `--template-budget`. `--no-template-clustering`/`--no-template-calibration` opt out of request deduplication and soft-404 host calibration.
* **Planner, specialists, graph, leases**: the deterministic hypothesis planner (`--hypothesis-max`, `--budget-requests`, `--budget-seconds`, `--no-planner`) prices and orders active checks; opt-in `--voi-planner` (`--voi-threshold`) prices hypotheses by value of information (expected verified value per expected request with Bayesian per-family posteriors); specialist lanes dispatch under `--lane-budgets` (`--no-specialists` opts out); the 29 specialist modules (provided-data, plus authorized live checks for cloud/mobile/container/crypto-TLS/email/OSINT-defense and the opt-in counterfactual authorization experiments) (cloud, mobile, supply chain, network/AD, container/K8s, crypto/TLS, forensics, IoT/OT (firmware unpacking + OT protocol packs), wireless (pcap correlation), OSINT defense, physical, privacy, Web3, database, email security, identity/SSO, host/endpoint, CI/CD pipeline, API security, SaaS posture, IaC, SAST white-box, network infrastructure, detection engineering & SOC, binary/malware triage, backup/DR resilience, AI/LLM/MCP security, VoIP/UC, counterfactual authorization experiments) are described by one registry (`app/specialist_registry.py`), can be combined without a target, and every report carries a `specialist_coverage` summary (ran / skipped / no-input per lane); the check catalog holds 2862 catalogued check definitions (`checks list [--lane X]`) and the specialist ground-truth harness measures 3016/3016 planted issues found with 0 clean/trap false positives; `--graph-db` persists the asset/exploration graph and `--lease-db`/`--lease-seconds` the resumable leased objective queue.
* **JWT / OAuth / access / business-logic**: `--jwt`/`--no-jwt` and `--oauth`/`--no-oauth` are on by default (their active replays/probes need `--authorized`); `--access`/`--no-access` controls forwarding-header trust + SSRF canary checks; `--business-logic` is state-changing and opt-in only.
* **Engagement memory, approvals, noise, import, client discovery**: runs are recorded per target in engagement memory (`--engagement-db`, `--no-engagement-memory` opts out; see `history` below). `--approval-policy` sets per-action-class policy (`passive`, `active-probe`, `state-changing` × `auto`/`ask`/`deny`) with `--approval-decider` recorded on decisions. `--noise {quiet,normal,loud}` and `--ua-rotation` shape request footprint (noise never loosens an explicit `--delay`). `--import <file>` (repeatable) imports HAR/raw-HTTP recorded traffic as scan surface; `--no-client-discovery` disables client-side JS/source-map discovery.
* **Universal & live flags**: `--universal-input`, `--snapshot-dir`, `--scope-hosts`, `--audit-log`, `--kill-switch`/`--kill-switch-file`, `--beacon-*` and `--evasion-*` drive the universal lanes; the `--live-*` family plus `--cleanup` drives live execution (§21).

### Lane Examples (one runnable command per lane)

Provided-data specialist lanes are offline and need no target; several can be
combined in one run and land in one report with a `specialist_coverage`
summary. The `--mode` values are scan modes and still require a target
(`audit` adds post-exploitation/network/cloud analysis of provided snapshot
and universal-input data; `simulate` adds loopback beacon and evasion-variant
simulation). Target lanes marked `--authorized` are active/state-changing and
require explicit authorization for that target.

```bash
# Specialist lanes (provided data, offline, target optional)
python -m app.main --cloud posture.json --json report.json
python -m app.main --mobile-artifact app.apk --json report.json
python -m app.main --container-k8s-dir ./k8s --json report.json
python -m app.main --crypto-tls cert.pem --json report.json
python -m app.main --forensics ./logs --json report.json
python -m app.main --iot-ot ./firmware --json report.json
python -m app.main --wireless survey.csv --json report.json
python -m app.main --osint-defense ./artifacts --owned-domain example.com --json report.json
python -m app.main --physical ./exports --json report.json
python -m app.main --privacy ./dataset --json report.json
python -m app.main --web3 ./contracts --json report.json
python -m app.main --database ./db-config --json report.json
python -m app.main --email-security message.eml --owned-domain example.com --json report.json
python -m app.main --network-ad ad-export.json --json report.json
python -m app.main --identity-sso idp-export.json --json report.json
python -m app.main --host-endpoint ./host-exports --json report.json
python -m app.main --cicd-pipeline . --json report.json
python -m app.main --saas-posture tenant-export.json --json report.json
python -m app.main --iac ./infra --json report.json
python -m app.main --network-infra net-export.json --json report.json
python -m app.main --detection-soc soc-export.json --json report.json
python -m app.main --binary-malware sample.bin --binary-malware rules.yar --json report.json
python -m app.main --backup-resilience backup.json --json report.json
python -m app.main --ai-llm-mcp mcp.json --json report.json
python -m app.main --voip-uc pbx-export.json --json report.json
python -m app.main --cloud-ciem iam-export.json --json report.json
python -m app.main --container-image image-config.json --json report.json
python -m app.main --api-security-paths openapi.json --json report.json
python -m app.main --sast ./src --json report.json
python -m app.main checks list --lane sast_whitebox
python -m app.main --supply-chain --supply-chain-dir . --supply-source-dir ./src --supply-metadata package-metadata.json --sbom-format both --sbom-out sbom.json --json report.json
python -m app.main --source-dir ./src --json report.json   # white-box lane

# Web/API/auth/AI lanes (target required)
python -m app.main https://target.local --mode scanner --json report.json
python -m app.main https://target.local --scanners api_security --authorized --json report.json
python -m app.main https://target.local --graphql --authorized --json report.json
python -m app.main https://target.local --bola --authorized --json report.json
python -m app.main https://target.local --counterfactual --counterfactual-spec universe.json --counterfactual-execute --authorized --live-allowlist target.local --identity-a-cookie "$OWNER_COOKIE" --identity-b-cookie "$STRANGER_COOKIE" --json report.json
python -m app.main https://target.local --access --json report.json
python -m app.main https://target.local --business-logic --authorized --json report.json
python -m app.main https://target.local --jwt --oauth --json report.json
python -m app.main https://target.local --auth-session --auth-login-url https://target.local/login --authorized --json report.json
python -m app.main https://target.local --llm --authorized --json report.json
python -m app.main https://target.local --mcp-target --authorized --json report.json
python -m app.main https://target.local --template-corpus --template-severity high,critical --json report.json

# Modes, universal lanes, live execution (dry-run unless --live-execute)
python -m app.main https://target.local --mode audit --snapshot-dir ./snapshot --universal-input universal.json --json report.json
python -m app.main https://target.local --mode simulate --universal-input universal.json --beacon-count 5 --json report.json
python -m app.main https://lab.example.com --mode redteam --redteam --authorized --live-redteam --live-allowlist lab.example.com --json report.json
python -m app.main --live-cloud-target https://storage.example.com --authorized --live-allowlist storage.example.com --json report.json
python -m app.main --live-mobile-target https://app.example.com --authorized --live-allowlist app.example.com --json report.json
python -m app.main --live-container-target http://127.0.0.1:2375 --authorized --live-allowlist 127.0.0.1 --json report.json

# Intel and reporting
python -m app.main intel verify --json
python -m app.main https://target.local -o report.html --json report.json --sarif report.sarif --renderers-dir ./drafts
```

### Subcommands

Subcommands are dispatched on the first argument; each has its own `--help`.

```bash
# Engagement-memory run history (omit target for all targets)
python -m app.main history [target] [--limit N] [--engagement-db PATH] [--json]

# Retest VERIFIED/LIKELY findings from a previous report JSON
# (exit 2 if any are still present; state-changing retests need the opt-in)
python -m app.main retest report.json [--url URL] [-o OUT] [--json OUT]
    [--out-dir DIR] [--delay S] [--timeout S] [--proxy URL]
    [--user-agent UA] [--cookie C] [--custom-cookies C] [--token T]
    [--header 'K: V'] [--include-external] [--allow-state-changing] [-q] [-v]
# Equivalent flag form on a scan: --retest report.json

# Automation plans (YAML/JSON)
python -m app.main plan validate plan.yaml
python -m app.main plan run plan.yaml [--resume] [-q] [-v]

# Markdown skill packs
python -m app.main skills list [--dir DIR] [--json]
python -m app.main skills match --report report.json [--dir DIR] [--json]

# Import HAR / raw HTTP traffic as scan surface (no target requests sent)
python -m app.main import capture.har [more.har ...] [-o surface.json] [--json]

# Local recording HTTP proxy (redacted ledger; loopback by default)
python -m app.main proxy [--host 127.0.0.1] [--port 8899] [-o surface.json]
    [--max-requests N] [--allow-non-loopback] [-q]

# Continuous watch / diff briefings
python -m app.main watch [target] [-t TARGET|--target TARGET]
    [-c CONFIG|--config CONFIG] [-b BASELINE|--baseline BASELINE]
    [--current CURRENT] [-i INTERVAL|--interval INTERVAL]
    [-o OUTPUT_DIR|--output-dir OUTPUT_DIR]
    [--profile PROFILE] [--once] [--no-auth-check] [-q] [--json]

# Check catalog inspection
python -m app.main checks list [--lane LANE]

# OPPLAN deterministic DAG planner (dry-run by default)
python -m app.main opplan validate PLAN.json
python -m app.main opplan run PLAN.json [--execute] [--ledger-out PATH] [--audit-out PATH]

# Local intel & false-positive feedback
python -m app.main intel update [--offline] [--db PATH] [--version-tag TAG]
    [--timeout SECONDS] [--sources cisa_kev,hackerone,nuclei,epss]
python -m app.main intel feedback-stats [--feedback-profile NAME]
python -m app.main intel dismiss <rule_id> [--target T]
    [--action {suppress,dismiss,downrank}] [--rationale TEXT]
    [--pattern-type TYPE] [--feedback-profile NAME]
python -m app.main intel verify [--db PATH] [--json] [--deep] [--max-age-days N]
```

`--allow-non-loopback` on `proxy` binds a non-loopback interface and creates an open-proxy risk; only use it on a trusted network. `intel update` without `--offline` fetches updates over the network; scans themselves never auto-download intel.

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

> **Exit Code Priority Hierarchy** (multi-target runs return the highest-priority code): $2 > 3 > 5 > 4 > 6 > 1 > 0$. If both a rate limit and a critical vulnerability occur, code `2` is returned.

---

## 9. Model Context Protocol (MCP) Integration

WebRipper Recon provides an embedded stdio JSON-RPC 2.0 server ([`app/mcp/server.py`](app/mcp/server.py)) compatible with **Claude Code**, **Cursor**, **Antigravity**, and **Claude Desktop**.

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
* **`lookup_vulnerability_intelligence`**: Instantly searches 34,825 records across Nuclei, HackerOne, CISA KEV, and PortSwigger recipes using SQLite FTS5.
* **`run_canary_probe`**: Executes a single canary verification probe (designed read-only) against a specific URL endpoint.
* **`get_attack_chains`**: Synthesizes correlated multi-stage attack paths from past or active scan findings with weakest-link confidence validation.
* **`list_scans`**: Queries scan history, finding counts, and risk grades from local SQLite history.
* **`webripper_watch_poll`**: Executes a scheduled watch mode cycle for an authorized target and returns change-only briefings.
* **`webripper_diff_scans`**: Computes an attack-surface diff between two historical scans, surfacing new, resolved, or mutated findings.
* **`dismiss_finding`**: Locally dismisses a finding or rule ID as a known false positive to suppress or downrank it in future audits.
* **`get_feedback_stats`**: Retrieves statistical telemetry on active local false-positive suppression rules.

### Agent steering tools (planner / leases / retest / approvals)

* **`get_planner_state`**: Read hypothesis planner state, measured hard HTTP budget, chain execution and counterfactual summary from a report JSON (`report_path`, `limit`).
* **`get_counterfactual_experiments`**: Read twin-calibrated counterfactual experiments (priced decision tree, manufactured expected matrix, controls, tiered outcomes incl. refuted/inconclusive negatives, replay records) from a report JSON (`report_path`, `limit`).
* **`get_task_leases`**: Read leased objective queue state from a report (`report_path`) or live lease DB (`lease_db_path`).
* **`steer_task_lease`**: Claim/heartbeat/complete/fail/cancel a lease (`lease_db_path`, `item_id`, `action`, `owner`, `reason`).
* **`retest_findings`**: Replay original proof methods from a report (`report_path`; requires `authorized: true`; `allow_state_changing`, `identity_a_cookie`, `identity_b_cookie`, `identity_a_token`, `identity_b_token` for dual-identity BOLA). Never reports `fixed` without replaying the original proof method — otherwise `inconclusive`.
* **`get_approval_gates`**: Read approval-gate decisions from a report (`report_path`).
* **`steer_scan`**: Write tighten-only steering directives (`steering_file`, `budget_requests`, `budget_seconds`, `skip_scanners`, `approval_policy`, `prioritize_families`) consumed by the next scan via `--steering-file`. Steering can only shrink budgets, tighten approvals, skip scanners or prioritise families — it cannot widen scope, grant authorization, or enable execution.
* **`opplan_validate`**: Validate an OPPLAN task DAG (`plan` object: tasks with deps/priority/cost/command, budget, fail_fast) and return its deterministic execution order. Dry-run only; execution is CLI/operator-only (`opplan run PLAN.json`, dry-run unless `--execute`, with `--ledger-out` for the hash-chained ledger and `--audit-out` for the sandbox audit log).
* **`sandbox_check`**: Check whether an `argv` command would be allowed by the execution sandbox (`allowlist`, `jail_root`, `cwd`, `backend`, `image`, `network_mode`, `workspace_writable`, `container_user`, `vm_command`); dry-run only, never spawns. The sandbox (`app/sandbox.py`) supports `host`, `docker`, `podman`, and pluggable `vm` isolation backends with a fail-closed allowlist, argv-only exec, timeout + process-group/tree kill, POSIX rlimits / Windows Job Objects, env scrubbing, cwd jail, output caps and an audit log; OPPLAN (`app/opplan.py`) is the DAG planner over it (waves, critical path, leases, budgets, kill switch, failure propagation, replayable hash-chained ledger).
* `webripper_scan` also accepts `budget_requests`, `budget_discovery_requests`, `budget_seconds` (hard HTTP caps), `ai_proposer`/`ai_endpoint`/`ai_model` (Ollama proposer behind the sanitiser), `chain_executor`/`chain_execute`/`live_allowlist` (stateful chain, dry-run unless execute + authorized + allowlist), `counterfactual`/`counterfactual_execute`/`counterfactual_spec` (inline disposable identity universe object; spec files are CLI-only)/`counterfactual_budget`/`counterfactual_budget_ceiling`/`counterfactual_severity_probe`/`counterfactual_auto`/`counterfactual_max_resources`/`counterfactual_live_recon` plus `identity_a_cookie`/`identity_b_cookie`/`identity_a_token`/`identity_b_token`, and `steering_file`.
* Steering property reference: report_path, limit, lease_db_path, item_id, action, owner, reason, authorized, allow_state_changing, identity_a_cookie, identity_b_cookie, identity_a_token, identity_b_token, steering_file, budget_requests, budget_discovery_requests, budget_seconds, skip_scanners, approval_policy, prioritize_families, ai_proposer, ai_endpoint, ai_model, chain_executor, chain_execute, live_allowlist.
* **`list_specialist_lanes`**: Enumerates specialist lanes (provided-data registry, dispatch lanes, gated universal/live lanes) and how each is reached; artifact-path/live-target inputs stay CLI-only.

### Stateful chain executor, hard budgets, retest discipline

* **Counterfactual authorization experiments** (`--counterfactual`, dry-run default; `--counterfactual-execute` + `--authorized` + `--live-allowlist`/`--scope-hosts` + active-probe approval + `--counterfactual-budget` hard cap + kill switch + audit to run; `--counterfactual-spec` JSON, `--no-counterfactual-severity-probe` to skip the severity split): the operator supplies a disposable identity universe — owner/stranger/anonymous sessions referenced by source (`identity_a`/`identity_b`/`anonymous`, credential keys in a spec are rejected) and canary objects of known ownership/visibility/lifecycle (owner-private, stranger-private twin, shared, public, deleted/nonexistent). The expected access matrix is manufactured from that universe, never observed, so shared/public readability is a trap cell that cannot become a finding. Competing hypotheses (patched, authenticated bypass, anonymous bypass, anonymous-only bypass, owner/stranger session invalid, soft-404, redacted shape leak) are priced by exact optimal-decision-tree search for the cheapest decisive adaptive probe sequence under calibration controls: confirmed requires the owner positive control and the deleted negative twin, refuted additionally requires a stranger positive control, so an expired stranger session never reads as patched. Execution re-prices after every observation and stops when decisive (expected ~3.6 requests, worst 5, vs the 15-cell full matrix for the canonical universe). An exact canary reaching an unauthorized actor is proof-gated VERIFIED (`counterfactual.stranger_private_canary_leak` HIGH / `counterfactual.anonymous_private_canary_leak` CRITICAL); no-canary shape similarity is LIKELY/observed only (`counterfactual.private_shape_leak`); broken controls, soft-404s, 429/5xx, budget/kill stops and unmodelled behaviour are inconclusive negatives in `counterfactual_experiments`, the hypothesis ledger (`counterfactual-authz` family), coverage ledger and HTML report, with secret-free replay records. Single-operation probes are read-only GET/HEAD with redirects not followed. Wave 8 multi-operation specs (`operations: [read, write, delete]`, `app/counterfactual_ops.py`) run several operations over the same universe with a manufactured matrix per kind (shared-with/public grant read only, never write/delete), an independent verdict per operation, and joint pricing that orders operations to reuse session calibration; every plan/result carries measured request economy vs full-matrix, fixed-checklist and uncalibrated two-session-replay baselines (canonical 3-operation universe: expected ~25.3 requests, actual 26 patched/write-vulnerable, vs 114 full matrix and 36 fixed checklist). Write/delete probes run only on `disposable` objects with a mandatory restore template and read-back verification: snapshot, ledger-registered mutation, owner read-back (soft-accept/echo without persistence is never proof), immediate rollback plus a final sweep that kill switch and budget cannot block, rollback reserve checked before mutating, and residue reported in the experiment and finding proof. An optional patched-twin universe runs first as a negative control: twin confirming abstains with no findings, twin inconclusive downgrades VERIFIED to LIKELY/observed. Wave 13 live recon (`app/counterfactual_recon.py`, `--no-counterfactual-live-recon` opts out): when captured recon cannot build a universe, execution walks the live surface itself inside the same rails+budget -- shell/auth forms, shell JS API/catalog candidates, authenticated catalog, prioritised content pages early-stopped once the universe is sufficient (priced vs the full discovery matrix, recon capped at half the budget), then well-known OpenAPI locations; the recon-manufactured disposable identity is reused as owner and an own-profile item sibling may be inferred as a labelled hypothesis the twin oracle calibrates or abstains on. Wave 9 auto-discovery (`app/counterfactual_auto.py`, default when no spec is given; `--no-counterfactual-auto`, `--no-counterfactual-live-recon` opts out, `--counterfactual-max-resources` caps modelled resources): operations/auth/owned-object resources are modelled from the discovered OpenAPI document (JSON/YAML; well-known spec locations fetched only under execution rails when the surface is insufficient) and/or the captured session/endpoint surface (field names/types only, captured values never retained), disposable identities are registered (or configured `identity_a`/`identity_b` sessions reused) and canaried owner-private/stranger-twin/public-trap/nonexistent objects manufactured with pre-state read-back verification, then identity-swap/object-id-swap/negative-twin experiments run through the same priced engines (multi-operation when rollback is manufacturable), plus lifecycle replay (create/read/owner-delete/post-state reads; `counterfactual.deleted_object_still_readable`) and the collection invariant (`counterfactual.collection_canary_leak`). One hard budget covers spec fetch, registration, manufacture, verification, probes, lifecycle and cleanup; Wave 42 budget economy (`app/counterfactual_budget.py`) prices experiment cells and reserves the decisive ones before manufacture, reuses the learned identity-manufacture session recipe (encoding/credential shape/hidden-field reuse/register-issued token) with retries priced against the reserve, selects optional cells by value per request so later decisive reads are never starved, and scales the default base budget to the priced universe up to `--counterfactual-budget-ceiling` (an operator-set `--counterfactual-budget` stays a hard cap); manufacture additionally needs state-changing approval; cleanup deletes manufactured objects via the effective delete operation (discovered shape or inferred candidate) and residue is reported. Wave 16 delete-op auto (`app/counterfactual_delete.py`): recon no longer early-stops at read sufficiency -- delete operations are auto-discovered in exact-REST, action-suffix/prefix and body-id shapes from OpenAPI, shell JS (fetch/axios/jQuery concat) and catalog content forms/links (modelled, never fetched), spec-first when only delete is missing; when nothing is discoverable a labelled inferred REST candidate (`DELETE /collection/{id}`) is twin-calibrated on sacrificial objects (unsupported candidate abstains inconclusive, never patched). Each delete cell records its disposable lifecycle (create -> owner pre-state -> stranger/anon attempt -> owner verify gone/survives + collection-list verify against soft-delete) with rollback/residue accounting finalised after the sweep; delete pricing expected 13 / worst 16 vs 32 full matrix (fixture empty-recon: JS action delete proven in 40 requests total, recon 2; spec-hidden delete 42, recon 3; catalog-form delete 43, recon 7; inferred candidate 44, recon 12; patched twin refuted, soft-delete and unsupported candidate abstain; VAmPI empty-recon live 21 requests total, read VERIFIED retained, inferred book-delete candidate refuted as existing by negative-twin 405, residue 2 accounts + 2 books). Wave 15 write-operation cells (`app/counterfactual_write.py`) close the cells the multi-op engine cannot: sacrificial disposable objects per cell prove/refute stranger/anonymous update and delete (including server-assigned-id delete, since the object is disposable by construction) and anonymous create on authenticated resources (`counterfactual.anonymous_create_persisted`), with owner pre-state, stranger-positive and negative-twin calibration, rollback reserve checked before any mutation, a residue sweep, and joint pricing vs the actor x object x operation matrix (fixture: delete proof in 13 write requests vs 80 matrix (expected 16, worst 22; patched twin refuted in 17); VAmPI empty-recon 18 requests total, anon-create refuted in 1). Limits: resources need a collection create + item read + canary-carrier field (account/password operations are never resources), shared-with traps are not auto-manufactured, priors are fixed defaults, and a universe missing its stranger twin or deleted control is priced indecisive instead of guessed.
  Counterfactual spec example (`universe.json`; canary values are unique markers planted in the disposable objects, session values stay in `--identity-a-cookie`/`--identity-b-cookie`):
  ```json
  {
    "name": "doc-authz",
    "operation": {"method": "GET", "url_template": "https://target.local/api/docs/{object_id}"},
    "identities": [
      {"label": "owner", "role": "owner", "source": "identity_a"},
      {"label": "stranger", "role": "stranger", "source": "identity_b"},
      {"label": "anon", "role": "anonymous", "source": "anonymous"}
    ],
    "objects": [
      {"label": "owner-private", "object_id": "101", "owner": "owner", "visibility": "private", "canary": "wr-canary-REPLACE-ME-1"},
      {"label": "stranger-private", "object_id": "202", "owner": "stranger", "visibility": "private", "canary": "wr-canary-REPLACE-ME-2"},
      {"label": "shared", "object_id": "303", "owner": "owner", "visibility": "shared", "shared_with": ["stranger"], "canary": "wr-canary-REPLACE-ME-3"},
      {"label": "public", "object_id": "404", "owner": "owner", "visibility": "public", "canary": "wr-canary-REPLACE-ME-4"},
      {"label": "deleted", "object_id": "505", "owner": "owner", "visibility": "private", "lifecycle": "deleted", "canary": "wr-canary-REPLACE-ME-5"}
    ]
  }
  ```
* **Chain executor** (`--chain-executor`, dry-run default; `--chain-execute` + `--authorized` + `--live-allowlist`/`--scope-hosts` + state-changing approval + kill switch + audit to run): captures credentials from exposed-file/secrets findings (e.g. `.env`), discovers login forms/JSON login, carries the session/token in memory only, re-crawls authenticated surface, and executes adjacent-ID/admin authz intents. Verdict is `verified` only on executed proof (login + session + authz proof); secrets/session values never appear in report or audit (key names, statuses, hashes only). Confirmed secrets/access findings spawn `credential-reuse` and `authenticated-authz` follow-on hypotheses. Limits: no MFA/CAPTCHA/WebAuthn/complex OAuth-SAML, no sandbox/container isolation, WinRM remains a transport stub.
* **Hard HTTP budgets** (`--budget-requests`, `--budget-discovery-requests`, `--budget-seconds`): enforced in the HTTP layer before sending, including discovery/crawl; measured usage/denials land in `http_budget` (also in CLI `--json` with `ai_summary` and `chain_execution`). External tools, ZAP and browser capture are disabled while a hard cap is set because subprocess traffic cannot be counted; DNS/port scans are not HTTP and are outside the cap.
* **Retest** (`retest` subcommand / MCP `retest_findings`): BOLA/IDOR (adjacent-ID and dual-identity, `--identity-a-cookie`/`--identity-b-cookie`/tokens), header-trust and path-normalization findings replay their original proof method. A finding is never `fixed` unless that method was replayed — otherwise `inconclusive`.
* **AI proposer** (`--ai-proposer`): Ollama proposals pass the existing sanitiser (pending only, priority capped, off-scope/bogus dropped); the model proposes, deterministic validators decide truth.

---

## 10. Proof-Based Validation & Confidence Model

WebRipper Recon 6.5 enforces a strict **Proof Mandate**:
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
* **Executive Summary, Priority Queue & Trend**: every HTML/JSON report carries a deterministic `executive_summary` (posture, narrative, top risks, P1-P5 remediation roadmap with SLAs, coverage caveats — an unreachable or incompletely-covered target is never called clean), a cross-lane `priority_queue` (0-100 score from CVSS, effective post-gate confidence, tier, known-exploited/EPSS/public-exploit signals, attack-chain membership, exposure, breadth and age, with per-factor rationale; also in CSV exports and issue/disclosure drafts), and a `trend` section diffing against the previous engagement-memory run (new/fixed/persisting, severity transitions, multi-run risk-weight series; `history` shows the same). No AI is required; the optional AI narrative stays separate and labelled.
* **Confidence-Grouped Report Summary**: Both HTML (`#findings-summary`) and JSON (`findings_summary`) reports start with a summary grouped by confidence (`VERIFIED` → `LIKELY` → `POSSIBLE` → `INFO`) with an explicit `proof_attached` indicator on every entry.
* **Proof Enforcement at Report Time**: A finding is reported as `VERIFIED` only when a non-empty `metadata["proof"]` artifact is attached (and `VERIFIED` findings always include both `proof` and non-empty `evidence` fields). Any finding claiming `VERIFIED` without proof is downgraded to `POSSIBLE` in the report with `downgraded_from: "VERIFIED"` and `downgrade_reason: "missing_proof"`.
* **Universal Negative-Control Gate (`app/validation/negative_control.py`)**: Proof-gated `VERIFIED` claims must record a negative control that ran and stayed silent (missing, inconclusive, or fired controls downgrade to `POSSIBLE` with `missing_negative_control`, `negative_control_inconclusive`, or `negative_control_fired`). Contradictions resolve to fired; positive controls alone never satisfy the gate.
* **Exchange-Bound `VERIFIED` Evidence (`app/validation/receipt.py`, `app/ledger.py`)**: Proof-gated `VERIFIED` HTTP findings must bind to real ledger exchange IDs (receipt quote verbatim in a bound exchange snippet/headers, matching captured-response hash, or explicitly claimed exchange corroborating host/status). Unbound or forged claims downgrade to `POSSIBLE` at ledger finalization and in HTML/JSON/SARIF/renderer outputs.
* **Honest External Tool Detection (`app/tools/detector.py`)**: Tools with a `check_args` version command are reported as `installed` **only** when that version command executes and exits with code `0` within 5 seconds (resolving interpreters for `.py`/`.pl`/`.jar`/`.bat`/`.cmd` scripts). Failures (missing binary, timeout, missing interpreter, non-zero exit) record the exact reason in `ToolStatus.reason`. Portable files without `check_args` (e.g., Burp JAR) only verify file existence.

### Validator Capabilities:
* **XSS**: Headless DOM canary execution verification. Degrades gracefully to `POSSIBLE` when headless browser is unavailable.
* **SQLi**: Two-stage validation combining database dialect syntax error delta (incl. paren-close UNION column-count oracle and control-gated masked-error status differential), LIKE-context boolean differential, and deterministic boolean-blind timing differential ($\ge 2.5\times$ baseline threshold).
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

* **Read-Only Step Probing**: Chain verification (`app/chains/verifier.py`) restricts itself to GET/HEAD/OPTIONS, plus POST only for JSON-RPC/GraphQL introspection; other methods are downgraded to GET. That is a property of the chain verifier, not of every opt-in lane in the toolkit.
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

# Fetch live updates for the local CVE/threat intelligence database:
# CISA KEV catalog (incl. due date/ransomware), FIRST EPSS top-10,000
# scores by EPSS, HackerOne hacktivity disclosed-report delta
# (unauthenticated GraphQL, newest first), and the ProjectDiscovery
# nuclei-templates archive (parsed locally; upstream-removed templates
# pruned only on a clean full-archive parse). Per-source timeouts
# (20-90s) and offline fallback per source; --sources refreshes a
# subset, --timeout pins one timeout for every source.
python -m app.main intel update [--sources cisa_kev,hackerone,nuclei,epss] [--timeout SECONDS]

# Verify local intel DB integrity + freshness offline (read-only;
# exit 1 on integrity errors or stale intel; --deep = full integrity_check,
# --json = machine-readable, --max-age-days N = staleness limit, default 14)
python -m app.main intel verify [--db PATH] [--json] [--deep] [--max-age-days N]
```

> **Intel Freshness Warning**: At scan startup, WebRipper checks when the intel data was actually refreshed (`data_as_of` — offline/fallback re-stamps do not advance it, so `intel update --offline` cannot make stale data look fresh), falling back to `intel_version.updated_at`, `cisa_kev.date_added` and the bundled `cisa_kev.json` snapshot header (`catalogVersion` / `dateReleased`). Future timestamps, a corrupt/missing DB, and EPSS scores older than the limit also count as stale/unverifiable. If the data is older than 14 days (or metadata is missing), scan startup emits a clear warning naming the refresh command (`py -m app.main intel update`), reports carry the same warning in their `intel` block/banner, and scans **never auto-download** intel. `intel verify` runs the full offline integrity check (SQLite integrity, required tables/columns, CVE/date/EPSS row sanity, FTS drift, metadata count drift, bundled `cisa_kev.json` snapshot drift, freshness). A live `intel update` rewrites that snapshot from the same fetched catalog it ingests into the DB (full-snapshot semantics: CISA-removed KEV entries and EPSS scores that fell out of the top-10,000 page are pruned), so the offline fallback and freshness header cannot lag the DB; per-source status (including fallback sources) is printed on every update.

---

## 18. Public Benchmark Harness & Ground Truth Scorecard

WebRipper Recon 6.5 includes an automated benchmark harness (`benchmarks/runner.py`) evaluated against local fixture suites modelled on OWASP Juice Shop, WebGoat, and crAPI vulnerability classes (plus `--live` mode against an ephemeral local HTTP testbed):
* **OWASP Juice Shop** (15 ground-truth targets in modelled fixtures)
* **OWASP WebGoat** (12 ground-truth targets in modelled fixtures)
* **crAPI** (10 ground-truth targets in modelled fixtures)

```bash
# Execute deterministic fixture benchmark evaluation (no target network;
# --fixture-mode is the default, --testbed selects all|juice-shop|webgoat|crapi)
python -m benchmarks.runner --fixture-mode --testbed all --output BENCHMARK.md --format markdown --min-f1 0.70

# Execute live scanner evaluation against ephemeral local HTTP testbed
python -m benchmarks.runner --live --output "" --min-f1 0.20
```

Current deterministic fixture benchmark performance across 37 modelled testbed targets (32 TP, 27 Verified, 5 Missed, 2 FP):
* **Precision**: $94.12\%$
* **Recall**: $86.49\%$
* **Overall $F_1$ Score**: $0.9014$ ($90.14\%$)
* Comprehensive benchmark results are tracked in [BENCHMARK.md](BENCHMARK.md).

### Specialist lane depth ratings & benchmark mapping

Depth scale: **D1** = pattern/config checks on provided text; **D2** =
structured multi-format parsing + cross-field correlation; **D3** = D2 +
graph/path analysis, live checks, or differential proof; **D4** =
dedicated-tool parity (own discovery, own intel, own ground truth of at
least 100 planted cases); **D5** = measurably better than the reference
tool. Half steps mark lanes part-way to the next rung. Honest current
state: **all 29 specialist lanes are D4** (`database`, `iac`, `binary_malware`, `backup_resilience`, `ai_llm_mcp`, and `counterfactual` completed D4 in Waves 35–40 alongside the 23 lanes listed below) -- `osint_defense` (Wave 12: own
offline seed-corpus discovery + permutation watchlist, own
takeover/exfil intel, snapshot differential proof, 104 planted GT
cases), `mobile` (Wave 13: own offline corpus discovery over app
snapshots/artifacts, own SDK/permission intel, version differential
proof, 104 planted GT cases; no bytecode taint or dynamic lane) and
`email_security` (Wave 14: own offline corpus discovery over
domain-portfolio snapshots + DMARC aggregate reports, own
shared-MX/sender intel, snapshot differential proof, 104 planted GT
cases; never sends mail) and `api_security` (Wave 15: own offline
corpus discovery over service-contract snapshots + gateway-traffic
aggregates, own managed-gateway/deprecated-auth intel, snapshot
differential proof, 104 planted GT cases; traffic aggregates are
provided data, never VERIFIED) and `identity_sso` (Wave 16: own
offline corpus discovery over tenant snapshots + sign-in aggregates,
own privileged-role/high-privilege-scope/weak-auth intel, snapshot
differential proof, 104 planted GT cases; sign-in aggregates are
provided data, never VERIFIED) and `physical` (Wave 17: own
offline corpus discovery over facility snapshots + badge-event
aggregates, own weak-credential/zone-classification intel,
snapshot differential proof, 104 planted GT cases; badge-event
aggregates are provided data, never VERIFIED, and there are no
live controller/site checks) and `host_endpoint` (Wave 18: own
offline corpus discovery over fleet snapshots + auth-event
aggregates, own EOL-OS/critical-role/cleartext-protocol intel,
snapshot differential proof, 104 planted GT cases; auth-event
aggregates are provided data, never VERIFIED, and there is no
live host collection) and `sast_whitebox` (Wave 19: own offline
corpus discovery over repository snapshots + scan-event
aggregates, own supported/unsupported-language and
security-ruleset intel, snapshot differential proof, 104 planted
GT cases; scan-event aggregates are provided data, never
VERIFIED, and there is no forge crawl) and `cicd_pipeline`
(Wave 20: own offline corpus discovery over pipeline snapshots +
run-event aggregates, own trusted-action-owner/hosted-runner/
system-pipeline intel, snapshot differential proof, 104 planted
GT cases; run-event aggregates are provided data, never
VERIFIED, and there is no forge crawl) and `saas_posture`
(Wave 21: own offline corpus discovery over tenant snapshots +
sharing/consent activity aggregates, own consumer-domain/
broad-scope/system-tenant intel, snapshot differential proof,
104 planted GT cases; activity aggregates are provided data,
never VERIFIED, and there is no live tenant collection) and
`voip_uc` (Wave 22: own offline corpus discovery over voice-system
snapshots + call/CDR aggregates, own premium-prefix/system-trunk
intel, snapshot differential proof, 104 planted GT cases; call
aggregates are provided data, never VERIFIED, and it never
registers, calls or probes live SIP) and `iot_ot` (Wave 23: own
offline corpus discovery over device snapshots + device-event
aggregates, own EOL/default-community/known-device intel, snapshot
differential proof, 104 planted GT cases; event aggregates are
provided data, never VERIFIED, and there is no protocol fuzzing or
live OT probing) and `network_infra` (Wave 24: own offline
corpus discovery over network snapshots + flow-event aggregates,
own EOL/default-community/known-network intel, snapshot
differential proof, 104 planted GT cases; flow aggregates are
provided data, never VERIFIED, and there is no scanning or live
network probing) and `crypto_tls` (Wave 25: own offline corpus
discovery over TLS endpoint/certificate snapshots +
handshake-event aggregates, own EOL-protocol/weak-cipher/weak-CA
intel, snapshot differential proof, 104 planted GT cases;
handshake aggregates are provided data, never VERIFIED, and
there is no probing beyond the existing authorized live lane)
and `wireless` (Wave 26: own offline corpus discovery over
wireless system/AP snapshots + client-event aggregates, own
weak-EAP/default-SSID/known-system intel, snapshot differential
proof, 104 planted GT cases; client aggregates are provided
data, never VERIFIED, passive only, no live capture or probing)
and `forensics` (Wave 27: own offline corpus discovery over
evidence-source snapshots + event aggregates, own
known-source/collector intel, snapshot differential proof, 104
planted GT cases; event aggregates are provided data, never
VERIFIED, and there is no memory/disk forensics or live
collection) and `detection_soc` (Wave 28: own offline corpus
discovery over detection rule/sensor snapshots + alert
aggregates, own known-system/sensor intel, snapshot
differential proof, 104 planted GT cases; alert aggregates are
provided data, never VERIFIED, and there is no live
SIEM/SOAR/EDR collection) and `cloud` (Wave 29: own offline
corpus discovery over cloud account/tenant snapshots +
activity/audit aggregates, own public-exposure/privileged-
action/external-access/EOL-runtime/weak-encryption intel,
snapshot differential proof, 104 planted GT cases; activity
aggregates are provided data, never VERIFIED, and discovery
makes no live cloud calls and uses no credentials) and
`supply_chain` (Wave 30: own offline corpus discovery over
package/registry/build-artifact/SBOM snapshots +
download/install/publish aggregates, own floating-version/
public-registry/weak-hash/install-script/privileged-publish
intel, snapshot differential proof, 104 planted GT cases;
activity aggregates are provided data, never VERIFIED, and
discovery makes no registry calls and uses no credentials) and
`container_k8s` (Wave 31: own offline corpus discovery over
cluster/workload/image/registry snapshots + admission/deploy/pull
aggregates, own floating-tag/public-registry/dangerous-capability/
EOL-base-image/privileged-deploy intel, snapshot differential
proof, 104 planted GT cases; activity aggregates are provided
data, never VERIFIED, and discovery makes no cluster/registry
calls and uses no credentials) and `network_ad` (Wave 32: own
offline corpus discovery over directory/domain/DC snapshots +
auth/directory-event aggregates, own weak-Kerberos/delegation/
roastable/DCSync/ADCS-ESC/legacy-auth/privileged-action intel,
snapshot differential proof, 104 planted GT cases; activity
aggregates are provided data, never VERIFIED, and discovery
makes no directory calls, binds or authentication attempts and
uses no credentials) and `privacy` (Wave 33: own offline corpus
discovery over processing-system snapshots + data-activity
aggregates, own sensitive-category/children's/sensitive-export
intel, snapshot differential proof, 104 planted GT cases;
activity aggregates are provided data, never VERIFIED, raw
personal data is masked only, and discovery crawls no consent
flow and contacts no third party) and `web3` (Wave 34: own
offline corpus discovery over contract/deployment snapshots +
contract-activity aggregates, own privileged-action/weak-
custody/spot-oracle intel, snapshot differential proof, 104
planted GT cases; activity aggregates are provided data,
never VERIFIED, key material is redacted/hashed only, and
discovery contacts no chain, node, RPC endpoint or wallet).
All discoveries are corpus-seeded offline, not internet/store/DNS/gateway/directory/site/network/forge/tenant/registrar/device/cloud-organisation/registry/cluster/directory/consent-flow/chain-wide.
Ratings live in `app/lane_depth.py`;
catalog counts are derived from the check catalog and GT counts are
guard-checked against `tests/groundtruth_specialists.py`, so this table
cannot silently go stale.

| Lane | Depth | Catalog checks | GT planted | GT traps | Basis |
|---|---|---:|---:|---:|---|
| `cloud` | D4 | 180 | 104 | 12 | Own offline corpus discovery (cloud account/tenant snapshots + activity/audit aggregates -> account/credential/policy graph, real base analyzer per export: audit logging, threat detection, account public-access block, encryption by default, MFA enforcement, key rotation and config recording off, short log retention, stale credentials and admin sprawl in prod accounts, public-exposure/wildcard-admin/external-access/weak-encryption/metadata-service indicators in prod accounts, end-of-life runtimes and silent or stale-reviewed critical accounts, credential fingerprints shared across accounts or prod/non-prod, policy fingerprints shared across accounts, posture-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled accounts, duplicate identities, unknown-account and privileged-action activity aggregates) with public-exposure/privileged-action/external-access/EOL-runtime/weak-encryption/known-account intel, snapshot differential proof (audit/threat-detection/public-access-block/encryption/MFA/key-rotation/config regressions, retention/credential-age/admin-count threshold crossings, exposure indicators appearing, runtime support ending, credential newly shared, owner/decommissioned/review regressions, new shadow activity sources), CIEM effective-permission/path analysis plus authorized live anonymous-exposure checks; discovery is corpus-seeded offline, not a cloud organisation crawl, activity aggregates are provided data (never VERIFIED), accounts absent from supplied snapshots are invisible, and discovery/differential make no live cloud calls and use no credentials. |
| `mobile` | D4 | 79 | 104 | 13 | Own offline corpus discovery (app snapshots/artifact paths -> package/signer/scheme/domain/endpoint/SDK graph: lookalike packages, multi-signer packages and App-Link domains, scheme/authority/component collisions, foreign credential and cleartext endpoints, signer-family permission outliers, SDK version skew) with SDK-vulnerability and dangerous-permission intel, version differential proof (exported-component, permission, SDK-level, signer/scheme, endpoint, tracker-SDK, network-config and posture regressions), APK/IPA + DEX/bundle/SDK inventory and authorized live app-link checks; discovery is corpus-seeded offline, not a store crawl, and there is still no bytecode taint or dynamic lane. |
| `supply_chain` | D4 | 104 | 104 | 12 | Own offline corpus discovery (package/registry/build-artifact/SBOM snapshots + download/install/publish aggregates -> package/signing/policy graph, real base analyzer per export: attestation, signature, hash integrity, namespace isolation, trusted publishing, install-script policy and SBOM generation off, short provenance retention, stale signing credentials and publisher sprawl in prod packages, unpinned-version/dependency-confusion/weak-integrity/install-script/vulnerable-component indicators in prod packages, end-of-support and silent or stale-reviewed critical packages, signing fingerprints shared across packages or prod/non-prod, build-policy fingerprints shared across packages, posture-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled packages, duplicate identities, unknown-package and privileged-publish activity aggregates) with floating-version/public-registry/weak-hash/install-script/privileged-publish/known-package intel, snapshot differential proof (attestation/signature/hash/namespace/trusted-publishing/install-script-policy/SBOM regressions, retention/signing-age/publisher-count threshold crossings, exposure indicators appearing, support ending, signing credential newly shared, owner/decommissioned/review regressions, new shadow activity sources), SBOM (CycloneDX/SPDX) generation and ingest, offline CVE/KEV matching, reachability triage and provenance checks; discovery is corpus-seeded offline, not a registry crawl, activity aggregates are provided data (never VERIFIED), packages absent from supplied snapshots are invisible, and discovery/differential make no registry calls and use no credentials. |
| `network_ad` | D4 | 67 | 104 | 12 | Own offline corpus discovery (directory/domain/DC snapshots + auth/directory-event aggregates -> domain/forest/credential/policy graph, real base analyzer per export: SMB signing/encryption, LDAP signing/channel binding and audit logging off, anonymous LDAP bind, short audit retention, weak password policy and privileged-group sprawl in prod domains, Kerberos-RC4/DES/unconstrained-delegation/AS-REP-roastable/Kerberoastable-SPN/stale-privileged/DCSync-shadow-credential/ADCS-ESC/tiering-attack-path/DNS-zone-transfer-unsigned/NTLMv1-LLMNR-NBT-NS indicators in prod domains, silent or stale-reviewed critical domains, credential fingerprints shared across domains or prod/non-prod, posture-policy drift outliers, ownerless/terminated-owner/decommissioned-but-active domains, duplicate identities, unknown-domain and privileged-auth activity aggregates) with weak-Kerberos/delegation/roastable/DCSync/ADCS-ESC/legacy-auth/privileged-action/known-source intel, snapshot differential proof (SMB/LDAP/audit-logging regressions, anonymous bind enabled, retention/privileged-count threshold crossings, password policy weakened, exposure indicators appearing, credential newly shared, owner/decommissioned/review regressions, new shadow activity sources), SMB/LDAP/Kerberos posture, ADCS ESC family, DCSync/shadow-credential holders and attack-path/choke-point analysis on exports; discovery is corpus-seeded offline, not live directory collection, activity aggregates are provided data (never VERIFIED), domains absent from supplied snapshots are invisible, and discovery/differential contact no directory/DC/DNS service, attempt no bind or authentication and use no credentials. |
| `container_k8s` | D4 | 151 | 104 | 12 | Own offline corpus discovery (cluster/workload/image/registry snapshots + admission/deploy/pull aggregates -> workload/namespace/credential/policy graph, real base analyzer per export: image signature verification, admission policy, Pod Security enforcement, NetworkPolicy default-deny, runtime monitoring, registry scanning and audit logging off, short audit retention, stale service-account tokens and namespace sprawl in prod workloads, unpinned-image/privileged-container/root-user/host-namespace/EOL-base-image/vulnerable-image indicators in prod workloads, silent or stale-reviewed critical workloads, image-pull-secret fingerprints shared across namespaces or prod/non-prod, admission-policy fingerprints shared across workloads, posture-policy drift outliers, ownerless/terminated-owner/decommissioned-but-running workloads, duplicate identities, unknown-workload and privileged-deploy activity aggregates) with floating-tag/public-registry/dangerous-capability/EOL-base-image/privileged-deploy/known-workload intel, snapshot differential proof (signature/admission/Pod-Security/default-deny/runtime-monitoring/registry-scanning/audit-logging regressions, retention/token-age/namespace-count threshold crossings, exposure indicators appearing, support ending, pull secret newly shared, owner/decommissioned/review regressions, new shadow activity sources), manifest/RBAC/NetworkPolicy audit, image config/SBOM lane and authorized live Docker/kubelet/registry/K8s anonymous-exposure checks; discovery is corpus-seeded offline, not a cluster or registry crawl, activity aggregates are provided data (never VERIFIED), workloads absent from supplied snapshots are invisible, and discovery/differential make no cluster/registry calls and use no credentials. |
| `crypto_tls` | D4 | 121 | 104 | 12 | Own offline corpus discovery (TLS endpoint/certificate snapshots + handshake-event aggregates -> endpoint/key graph, real base posture/cert analyzers per export: end-of-life protocol, weak cipher, no forward secrecy, cleartext HTTP, expired/self-signed/weak-signature/weak-key/SAN-mismatch/broad-wildcard/weak-CA/incomplete-chain certificates, compression, insecure renegotiation, weak DH/curve, missing HSTS/OCSP stapling in prod endpoints, expiring-soon critical certificates, key fingerprints shared across endpoints or prod/non-prod, TLS-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled endpoints, duplicate identities, stale certificate reviews, unknown-endpoint and weak-negotiated handshake events) with EOL-protocol/weak-cipher/weak-CA intel, snapshot differential proof (EOL-protocol/weak-cipher/cleartext/self-signed/weak-signature/weak-key/SAN/weak-CA/chain/compression/renegotiation introduction, forward-secrecy/HSTS/OCSP loss, certificate expiry, key newly shared, owner/decommissioned/review regressions, new shadow handshake events), cert-chain/weak-alg/batch-GCD/PQC analysis plus authorized live TLS probing; discovery is corpus-seeded offline, not a DNS/CT/internet crawl, handshake aggregates are provided data (never VERIFIED), endpoints absent from supplied snapshots are invisible, and there is no probing beyond the existing authorized live lane and no HSM depth. |
| `forensics` | D4 | 103 | 104 | 12 | Own offline corpus discovery (evidence-source snapshots + event aggregates -> source/credential/indicator graph, real base analyzer per export: audit logging, central forwarding, integrity chaining, evidence encryption, tamper protection and process/command-line/script-block logging off, short retention and large clock skew in prod sources, log-cleared/auth-compromise/persistence/credential-access/artifact-tampering indicators in prod sources, end-of-life collectors and silent or stale-reviewed critical sources, credential fingerprints shared across sources or prod/non-prod, indicator fingerprints shared across sources, collection-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled sources, duplicate identities, unknown-source and log-cleared event aggregates) with known-source/collector intel, snapshot differential proof (audit/forwarding/integrity/encryption/tamper/process/command-line/script-block regressions, retention/clock-skew threshold crossings, compromise indicators appearing, collector support ending, credential newly shared, owner/decommissioned/review regressions, new shadow event sources), EVTX/binary-artifact parsers, Sigma-rule subset and cross-source correlation; discovery is corpus-seeded offline, not a host/SIEM crawl, event aggregates are provided data (never VERIFIED), sources absent from supplied snapshots are invisible, and there is no memory/disk forensics or live collection. |
| `iot_ot` | D4 | 127 | 104 | 11 | Own offline corpus discovery (device snapshots + device-event aggregates -> device/credential graph, real base analyzer per export: internet-exposed, cleartext-management, default-credential, authentication-disabled, unsigned-update, cleartext-update, debug-interface, anonymous-MQTT, unauthenticated OT-protocol, unsegmented, UPnP port-mapping, weak-crypto, default-SNMP-community and unrestricted remote-access prod devices, writable safety registers and end-of-life/stale firmware on critical devices, credential fingerprints shared across devices or prod/non-prod, management-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled devices, duplicate identities, stale access reviews, unknown-device and unauthenticated-control events) with EOL/default-community/known-device intel, snapshot differential proof (internet-exposure/cleartext-management/default-credential/authentication/unsigned-update/debug/MQTT/OT-protocol/segmentation/UPnP/weak-crypto/SNMP regressions, remote-access broadening, firmware-support end, credential newly shared, owner/archived/review regressions, new shadow device events), bounded in-memory firmware unpacking (zip/tar/cpio listing, squashfs/uImage headers) plus OT protocol packs (S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC 104); discovery is corpus-seeded offline, not a network/broker/controller crawl, device-event aggregates are provided data (never VERIFIED), devices absent from supplied snapshots are invisible, and there is no protocol fuzzing or live OT probing. |
| `wireless` | D4 | 143 | 104 | 12 | Own offline corpus discovery (wireless system/AP snapshots + client-event aggregates -> system/SSID/credential graph, real base analyzer per export: open/WEP/legacy-WPA-TKIP networks, WPS, PMF disabled, WPA3-transition downgrade, weak PSK, EAP without CA/server-name validation or with weak methods, default SSIDs, 802.11r PMKID exposure, OWE transition open leg, client isolation off, exposed controller management, rogue-AP detection off and end-of-life firmware in prod/critical systems, credential fingerprints shared across systems or prod/non-prod, policy drift outliers, evil-twin SSID candidates, ownerless/terminated-owner/decommissioned-but-enabled systems, duplicate identities, stale reviews, unknown-system and weak-association client events) with weak-EAP/default-SSID/known-system intel, snapshot differential proof (open/WEP/legacy/WPS/PMF/transition/weak-PSK/EAP/default-SSID/isolation/management/rogue-detection/firmware regressions, credential newly shared, owner/decommissioned/review regressions, evil twin appearing, new shadow client events), Wi-Fi/BLE/Zigbee/Z-Wave survey and config analysis plus pcap/pcapng correlation (deauth, evil-twin, PMF, probe leakage); discovery is corpus-seeded offline, not an RF scan, client aggregates are provided data (never VERIFIED), systems absent from supplied snapshots are invisible, and it is passive only by design: no live capture, transmission or probing. |
| `osint_defense` | D4 | 88 | 104 | 10 | Own offline seed-corpus discovery (CT/zone/sitemap/robots/crawl corpus -> asset graph, discovered lookalikes, mail-capable lookalikes, takeover-prone CNAMEs) with a generated permutation watchlist and takeover/exfil intel, snapshot differential proof (new assets + mail-auth regressions), phishing-kit/lookalike/email-auth analysis plus authorized live DNS/CT checks; defensive only, nothing generated for deception, discovery is corpus-seeded offline, not internet-wide. |
| `physical` | D4 | 120 | 104 | 13 | Own offline corpus discovery (facility snapshots + badge-event aggregates -> site/zone/door/controller graph: weak-credential and badge-only restricted doors, uncontrolled public-to-restricted paths, controllers in public zones or ownerless/unknown, controller credentials shared across sites or critical/non-critical, dormant/terminated/visitor/clearance-mismatched badges, single-controller blast radius, restricted doors without camera coverage or with alarms disabled, fail-open restricted doors, uncontrolled master keys, wildcard access levels, unknown-badge and impossible-travel badge events) with weak-credential/zone-classification intel, snapshot differential proof (restricted-grant/visitor/terminated-badge/door-auth/credential/anti-passback/alarm/schedule/fail-mode/camera/master-key/visitor/alarm/CCTV/elevator regressions, new shared controller credentials and shadow badge events), badge/USB/BIOS/disk-encryption plus facility systems (CCTV/NVR, alarm, visitor management, tailgating, elevator/HVAC/BMS, key management); discovery is corpus-seeded offline, not a site/controller crawl, badge-event aggregates are provided data (never VERIFIED), doors/badges/controllers absent from supplied snapshots are invisible, and there are no live controller or site checks. |
| `privacy` | D4 | 145 | 104 | 12 | Own offline corpus discovery (processing-system snapshots + data-activity aggregates -> system/subject/policy graph, real base analyzer per export: consent default/auto-granted, pre-consent and post-reject/withdrawal tracking, GPC not honoured, consent dark patterns, indefinite/excessive retention, absent deletion/DSR mechanisms, sale/share without opt-out, sensitive/children's data without limit-use/parental consent, biometric/emotion/inferred-sensitive processing, session replay/fingerprinting, tracker sprawl/ungated SDKs, international transfer without safeguard, personal-data egress/bulk-dataset, re-identification risk, overdue DSAR response and precise-geolocation/advertising-ID indicators in prod systems, silent or stale-reviewed critical systems, subject-identifier fingerprints shared across systems or prod/non-prod, posture-policy drift outliers, ownerless/terminated-owner/decommissioned-but-active systems, duplicate identities, unknown-system and sensitive-export activity aggregates) with sensitive-category/children's/sensitive-export/known-source intel, snapshot differential proof (consent/tracking/GPC/dark-pattern regressions, retention/tracker threshold crossings, rights-mechanism/DSAR, sale-share, sensitive/children's, biometric, replay, transfer, egress and re-identification indicators appearing, subject fingerprint newly shared, owner/decommissioned/review regressions, new shadow activity sources), checksum-validated PII, tracker/consent differential analysis and retention checks; discovery is corpus-seeded offline, not live consent-flow crawling, activity aggregates are provided data (never VERIFIED), systems absent from supplied snapshots are invisible, raw personal data is masked only and never shown, and discovery/differential contact no third party. |
| `web3` | D4 | 101 | 104 | 16 | Own offline corpus discovery (contract/deployment snapshots + contract-activity aggregates -> contract/admin/key graph, real base analyzer per export: unprotected upgrade and pause/mint/privileged functions, single-EOA admin, weak multisig threshold, absent/short timelock, stale/spot oracle, proxy-admin/logic-owner overlap, unverified/unaudited implementation, exposed/test key material, open or privileged-API RPC, weak key custody, weak governance quorum, unprotected initializer, absent pause mechanism, contract-vulnerability, signature-auth and DeFi-economic indicators in prod contracts, silent or stale-reviewed critical contracts, admin-key fingerprints shared across contracts or prod/non-prod, posture-policy drift outliers, ownerless/terminated-owner/decommissioned-but-active contracts, duplicate identities, unknown-contract and privileged-action activity aggregates) with privileged-action/weak-custody/spot-oracle/known-source intel, snapshot differential proof (admin became single EOA, threshold lowered, timelock removed/shortened, pause protection lost, oracle became spot/stale, upgrade authority gained, implementation became unverified, exposure indicators appearing, admin-key fingerprint newly shared, owner/decommissioned/review regressions, new shadow activity sources), Solidity AST checks plus local fork-simulation tier and key/RPC exposure; discovery is corpus-seeded offline, not live chain collection, activity aggregates are provided data (never VERIFIED), contracts absent from supplied snapshots are invisible, key material is redacted/hashed only and never shown, and discovery/differential contact no chain, node, RPC endpoint or wallet. |
| `database` | D4 | 137 | 104 | 13 | Own offline corpus discovery (database snapshots + activity aggregates -> instance/credential graph, real base analyzer per export: public/auth-disabled/default-credential/TLS/encryption/audit/backup/restore/RLS-masking/app-superuser/public-grant/dangerous-feature/EOL/admin-UI/config indicators in prod, credential fingerprints shared across databases or prod/non-prod, policy drift outliers, ownerless/terminated-owner/decommissioned-but-active databases, duplicate identities, stale/silent critical databases, unknown and privileged activity aggregates) with privileged-action/dangerous-feature/known-source intel, snapshot differential proof, multi-engine posture plus privilege-graph paths/choke points and RLS/masking/audit/TDE gaps; discovery is corpus-seeded offline, aggregates are provided data (never VERIFIED), instances absent from supplied snapshots are invisible, credential fingerprints are hashed only, and it never connects to a database. |
| `email_security` | D4 | 83 | 104 | 13 | Own offline corpus discovery (domain-portfolio snapshots + DMARC aggregate reports -> sender/dependency graph: unauthorised and known-but-misaligned senders, forwarders, SPF-only senders, DKIM key reuse, dedicated MX serving foreign domains, parked mail-capable domains, subdomain DMARC gaps, stale SPF includes, unauthorised report recipients, MX without STARTTLS, BIMI without enforcement) with shared-MX provider intel, snapshot differential proof (DMARC/SPF/DKIM/MX/MTA-STS/TLS-RPT/BIMI/CAA/report-recipient/transport regressions, parked activation, new unauthorised senders), mail/chat config, header forensics and BEC heuristics plus authorized live DNS/SMTP checks; never sends mail, discovery is corpus-seeded offline, not a DNS crawl, and senders absent from supplied reports are invisible. |
| `identity_sso` | D4 | 115 | 104 | 10 | Own offline corpus discovery (tenant snapshots + sign-in aggregates -> identity graph: guests/dormant/weak-MFA privileged accounts, service principals holding directory roles, orphaned and unverified-publisher high-privilege apps, credentials shared across tenants or prod/non-prod, stale app credentials, group-owner/dynamic-group escalation paths, federation MFA-claim trust, foreign redirect hosts, legacy/privileged-without-MFA/unknown/disabled/high-risk successful sign-ins) with privileged-role/high-privilege-scope/weak-auth intel, snapshot differential proof (privilege/consent/MFA/legacy-auth/guest/password/session/CA/federation/group/app/SAML-OIDC regressions, new shadow sign-in principals), IdP/SAML/OIDC/SCIM/MFA/consent posture plus authorized live OIDC/JWKS/SAML metadata checks; discovery is corpus-seeded offline, not a directory crawl, sign-in aggregates are provided data (never VERIFIED), and principals absent from supplied snapshots are invisible. |
| `host_endpoint` | D4 | 89 | 104 | 9 | Own offline corpus discovery (fleet snapshots + auth-event aggregates -> device/policy/credential graph: critical hosts with absent/unhealthy EDR, unmanaged devices in sensitive segments, end-of-life OS still active, critical hosts missing KEV patches, local-admin credentials shared across hosts or prod/non-prod, dormant local admins, terminated-owner/ownerless critical hosts, duplicate device identities, policy-drift outliers, broad EDR exclusions, any/any firewall and internet-exposed remote access on critical hosts, cleartext management, disk-encryption/platform/credential-protection/audit gaps, writable privileged service paths, unknown-host/disabled-account/impossible-travel auth events) with EOL-OS/critical-role/cleartext-protocol intel, snapshot differential proof (local-admin/EDR/firewall/encryption/credential/remote-access/cleartext/KEV/exclusion/audit/platform/policy/shared-credential/unmanaged/privesc/EOL regressions, new shadow-host events), host hardening/EDR posture; discovery is corpus-seeded offline, not a network/directory crawl, auth-event aggregates are provided data (never VERIFIED), devices absent from supplied snapshots are invisible, and there is no live host collection. |
| `cicd_pipeline` | D4 | 81 | 104 | 10 | Own offline corpus discovery (pipeline snapshots + run-event aggregates -> pipeline/runner/secret graph, real base analyzer per definition: dangerous triggers and script injection in prod/release pipelines, unpinned actions shared across pipelines, untrusted actions handed secrets in prod, secret fingerprints shared across pipelines or prod/non-prod, self-hosted runner pools shared prod/non-prod, wildcard/shared OIDC trust subjects, branch-protection/review/security-gate/signing gaps on prod/critical/release pipelines, token-permission drift outliers, ownerless public and terminated-owner pipelines, archived-but-enabled pipelines, duplicate identities, stale successful runs, PR-controlled cache keys, curl-pipe-shell and untrusted package indexes in prod/release pipelines, unknown-pipeline and fork-PR privileged run events) with trusted-action-owner/hosted-runner/system-pipeline intel, snapshot differential proof (dangerous-trigger/script-injection/cache/untrusted-install introduction, action-pin weakening, untrusted-action secrets, newly shared secrets/runner pools, OIDC broadening, protection/review/gate/signing/permission regressions, owner/archived/staleness regressions, new shadow run events), workflow/pipeline integrity checks (pwn-request, script injection, OIDC scope, runner exposure); discovery is corpus-seeded offline, not a forge crawl, run-event aggregates are provided data (never VERIFIED), pipelines absent from supplied snapshots are invisible, and the POSSIBLE ceiling holds. |
| `api_security` | D4 | 97 | 104 | 8 | Own offline corpus discovery (service-contract snapshots + gateway-traffic aggregates -> service/consumer graph: undocumented trafficked endpoints, deprecated/zombie surface still trafficked, anonymous sensitive traffic, unregistered clients, credentials shared across services or prod/non-prod, stale active credentials, unused privileged scopes, internal operations/private hosts in public contracts, route auth conflicts, deprecated auth and unknown hosts in traffic, cleartext traffic) with managed-gateway/deprecated-auth intel, snapshot differential proof (auth/scheme/rate/CORS/pagination/upload/body-limit/token/webhook/GraphQL/key regressions, sensitive/privileged field additions, new shadow and anonymous traffic), schema/auth-matrix analysis and authorized live schema/shadow checks; discovery is corpus-seeded offline, not a gateway/internet crawl, traffic aggregates are provided data (never VERIFIED), and active API probing stays in the web lane. |
| `saas_posture` | D4 | 79 | 104 | 10 | Own offline corpus discovery (tenant snapshots + sharing/consent activity aggregates -> tenant/app/credential graph, real base analyzer per export: anyone-link/external sharing, unrestricted guests, public invites and marketplace installs in prod tenants, broad-scope OAuth apps shared across tenants, unverified apps in prod, broad domain-wide delegation, app-credential fingerprints shared across tenants or prod/non-prod, consumer domains in critical allowlists, MFA/SSO enforcement off in prod/critical tenants, audit disabled or short-retained, DLP not enforced, retention absent (explicit fields only), admin sprawl in prod, sharing-policy drift outliers, ownerless/terminated-owner/archived-but-enabled tenants, duplicate identities, stale access reviews, unknown-tenant and guest external-share activity events) with consumer-domain/broad-scope/system-tenant intel, snapshot differential proof (anyone-link introduction, sharing/guest broadening, marketplace/OAuth/credential/allowlist regressions, MFA/SSO/audit removal, audit-retention/DLP/retention/admin/owner/archived/review regressions, new shadow activity events), M365/Workspace/Salesforce/GitHub-org/Slack tenant posture checks; discovery is corpus-seeded offline, not a tenant crawl, activity aggregates are provided data (never VERIFIED), tenants absent from supplied snapshots are invisible, MFA/SSO are export enforcement switches (IdP policy stays in identity_sso), and there is no live tenant collection. |
| `iac` | D4 | 65 | 104 | 13 | Own offline corpus discovery (stack snapshots + activity aggregates -> stack/secret graph, real base analyzer per export: public/unencrypted/unlocked state, hardcoded-secret, unpinned module/provider, approval/plan-review/policy/drift/auto-apply/destroy-protection/sensitive-output/insecure-default/long-lived-backend-credential/config indicators in prod, secret fingerprints shared across stacks or prod/non-prod, policy drift outliers, ownerless/terminated-owner/decommissioned-but-active stacks, duplicate identities, stale/silent critical stacks, unknown and privileged activity aggregates) with privileged-action/unpinned-source/known-source intel, snapshot differential proof, Terraform/CFN/ARM/Pulumi/Ansible parser library plus state/backend/pinning/plan checks; discovery is corpus-seeded offline, aggregates are provided data (never VERIFIED), stacks absent from supplied snapshots are invisible, secret fingerprints are hashed only, and no backend, registry or cloud is contacted. |
| `sast_whitebox` | D4 | 62 | 104 | 11 | Own offline corpus discovery (repository snapshots + scan-event aggregates -> service/scan-coverage graph, real taint engine per repo: taint flows in internet-facing services, identical vulnerable files shared across services or prod/non-prod, hardcoded-secret fingerprints shared across repos, unsupported-language coverage gaps, shell-string/TLS-off findings in critical/internet services, SAST disabled or non-blocking on critical services, severity-gate drift outliers, broad/expired/unjustified suppressions, source-tree scan exclusions, absent security rulesets, ownerless/terminated-owner/archived-but-exposed services, duplicate identities, stale scans, unknown-repo/aged/suppressed-no-expiry scan events) with supported/unsupported-language and security-ruleset intel, snapshot differential proof (new/introduced taint, newly exposed tainted service, newly shared vulnerable file/secret, SAST/gate/ruleset/suppression/exclusion/owner/archived/staleness regressions, new shadow scan events), multi-language AST/taint source-to-sink analysis with sanitizer awareness plus sink-only shell-string/TLS-verify-off checks; discovery is corpus-seeded offline, not a forge crawl, scan-event aggregates are provided data (never VERIFIED), repos absent from supplied snapshots are invisible, and the POSSIBLE ceiling holds. |
| `network_infra` | D4 | 79 | 104 | 11 | Own offline corpus discovery (network snapshots + flow-event aggregates -> network/credential graph, real base analyzer per export: internet-exposed admin/data, any-any allow, unrestricted egress, cleartext-protocol, unauthenticated-service, segmentation-breach, prod/non-prod bridge, flat, management-plane-exposed, weak-SNMP, weak-VPN, broad-peering, sensitive-NAT-forward, firewall-disabled and default-deny-missing prod networks, end-of-life/stale firmware on critical networks, credential fingerprints shared across networks or prod/non-prod, egress-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled networks, duplicate identities, stale access reviews, unknown-network and anonymous-admin flow events) with EOL/default-community/known-network intel, snapshot differential proof (admin/data exposure, any-any, egress, cleartext, segmentation, management, SNMP, VPN, NAT, firewall, default-deny and firmware-support regressions, peering broadening, credential newly shared, owner/archived/review regressions, new shadow flow events), reachability simulation (ordered ACL evaluation), multi-hop pivot/choke-point graph and segmentation checks on exports; discovery is corpus-seeded offline, not a network scan/crawl, flow-event aggregates are provided data (never VERIFIED), networks absent from supplied snapshots are invisible, and there is no live network probing. |
| `detection_soc` | D4 | 76 | 104 | 12 | Own offline corpus discovery (detection rule/sensor snapshots + alert aggregates -> system/credential/rule graph, real base analyzer per export: detection engine, alert routing, heartbeat monitoring, tamper protection, telemetry ingestion, correlation and rule-testing/CI off, short retention, high ingest lag and high drop rate in prod systems, overly-broad-rule/disabled-critical-coverage/high-false-positive/auto-close/overbroad-suppression indicators in prod systems, end-of-life sensors and silent or stale-reviewed critical systems, credential fingerprints shared across systems or prod/non-prod, rule fingerprints shared across systems, detection-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled systems, duplicate identities, unknown-system and critical-unactioned alert aggregates) with known-system/sensor intel, snapshot differential proof (detection/routing/heartbeat/tamper/telemetry/correlation/rule-testing regressions, retention/lag/drop-rate threshold crossings, rule/alert indicators appearing, sensor support ending, credential newly shared, owner/decommissioned/review regressions, new shadow alert sources), ATT&CK coverage mapping, rule-quality and alert-tuning analysis; discovery is corpus-seeded offline, not a SIEM/sensor-fleet crawl, alert aggregates are provided data (never VERIFIED), systems absent from supplied snapshots are invisible, and there is no live SIEM/SOAR/EDR collection. |
| `binary_malware` | D4 | 79 | 104 | 16 | Own offline corpus discovery (binary/sample/artifact snapshots + analysis aggregates -> sample/signer graph, real base analyzer per export: unsigned/expired/revoked/weak-algorithm signing, unreviewed packer/entropy, injection/credential/downloader-exec/crypto import-table risk, RWX sections, overlay anomalies, debug/PDB leakage, ASLR/DEP/CFG absent, timestamp anomalies and analysis indicators in prod, signer/cert/hash fingerprints shared across samples or prod/non-prod, policy drift outliers, ownerless/terminated-owner/decommissioned-but-active samples, duplicate identities, stale/silent critical samples, unknown and privileged activity aggregates) with privileged-action/import-risk/packer/known-source intel, snapshot differential proof, PE/ELF/Mach-O static triage with YARA-like rule evaluation; discovery is corpus-seeded offline, aggregates are provided data (never VERIFIED), samples absent from supplied snapshots are invisible, signer/cert/hash fingerprints are hashed only, and nothing is executed, detonated or contacted over the network. |
| `backup_resilience` | D4 | 74 | 104 | 15 | Own offline corpus discovery (backup/vault/repository/job snapshots + backup/restore/delete activity aggregates -> backup/credential graph, real base analyzer per export: encryption disabled/weak, key colocation, immutability/WORM/Object-Lock weakness, public exposure, unrestricted sharing, isolation/3-2-1/air-gap and replication gaps, weak retention, versioning/MFA-delete off, restore testing unverified, stale/failed backups, cleartext transport, overprivileged delete authority, integrity/alerting off and config indicators in prod, credential fingerprints shared across backups or prod/non-prod, policy drift outliers, ownerless/terminated-owner/decommissioned-but-active backups, duplicate identities, stale/silent critical backups, unknown and privileged activity aggregates) with privileged-action/known-source intel, snapshot differential proof, backup/DR posture (immutability, isolation, restore-test evidence); discovery is corpus-seeded offline, aggregates are provided data (never VERIFIED), backups absent from supplied snapshots are invisible, credential fingerprints are hashed only, and nothing is backed up, restored, deleted or contacted over the network. |
| `ai_llm_mcp` | D4 | 75 | 104 | 15 | Own offline corpus discovery (agent/model/MCP/RAG/guardrail deployment snapshots + activity aggregates -> deployment/tool/credential graph, real base analyzer per export: guardrails/moderation/injection-defense off, auth off, auto-approve, tool allowlist off, tenant isolation off, raw prompt logging, training on user data, rate/token budgets off, trust_remote_code/pickle loading, stale model/prompt versions, privileged-tool sprawl, dangerous tools, unpinned MCP launchers, plaintext remote MCP, weak retention and config indicators in prod, secret/tool-policy fingerprints shared across deployments or prod/non-prod, policy drift outliers, ownerless/terminated-owner/decommissioned-but-active deployments, duplicate identities, stale/silent critical deployments, unknown-agent and privileged tool-call activity aggregates) with privileged-action/dangerous-tool/known-source intel, snapshot differential proof, MCP tool/server config, RAG, prompt-injection and guardrail posture; discovery is corpus-seeded offline, aggregates are provided data (never VERIFIED), deployments absent from supplied snapshots are invisible, secret/tool-policy fingerprints are hashed only, no LLM, MCP server or network is contacted, and live probing stays in the llm/mcp-target lanes. |
| `voip_uc` | D4 | 80 | 104 | 10 | Own offline corpus discovery (voice-system snapshots + call/CDR aggregates -> system/trunk/credential graph, real base analyzer per export: cleartext SIP, SRTP off, anonymous calling, open registrar, unrestricted international/premium/external-forwarding dialling in prod, trunk credential fingerprints shared across systems or prod/non-prod, emergency calling missing in prod or location stale in critical systems, recording unencrypted/access unrestricted, UC guest access unrestricted and meeting passcodes off in prod, SBC management exposed, rate limiting off, STIR/SHAKEN off, cleartext provisioning in prod, transport-policy drift outliers, ownerless/terminated-owner/decommissioned-but-enabled systems, duplicate identities, stale access reviews, unknown-system and anonymous-external call events) with premium-prefix/system-trunk intel, snapshot differential proof (cleartext SIP introduction, SRTP/anonymous/open-registrar/premium/emergency/recording/passcode/management/rate-limit/STIR-SHAKEN regressions, dialling/forwarding/guest broadening, credential newly shared, owner/archived/review regressions, new shadow call events), SIP/RTP/SRTP, registrar/proxy and SBC posture, PBX dialplan/toll-fraud, voicemail and phone provisioning, Teams/Zoom/Webex UC policy and emergency calling checks; discovery is corpus-seeded offline, not a registrar/PBX crawl, call aggregates are provided data (never VERIFIED), systems absent from supplied snapshots are invisible, and it never registers, calls or probes live SIP. |
| `counterfactual` | D4 | 62 | 104 | 28 | Own offline corpus discovery (experiment/authorization-test snapshots + activity aggregates -> experiment/identity/session graph, real spec parser + pricer per nested export: twin/negative control disabled, canary absent, rollback disabled, budget caps off, approval off, allowlist off, anonymous/stranger identities missing, write/delete without rollback reserve, residue cleanup off, pricing/baseline absent, stale experiments, identity sprawl, dangerous operation kinds, audit/kill-switch off and config indicators in prod, session/secret fingerprints shared across experiments or prod/non-prod, policy drift outliers, ownerless/terminated-owner/decommissioned-but-active experiments, duplicate identities, stale/silent critical experiments, unknown-experiment and privileged-operation activity aggregates) with privileged-action/dangerous-operation/known-source intel, snapshot differential proof, twin-calibrated counterfactual authorization experiments: universe auto-discovered from OpenAPI/captured surface and manufactured canaried (or operator spec), manufactured expected access matrix per operation kind (read/write/delete) over a disposable identity universe, exact decision-tree probe pricing with shared session calibration and measured request economy vs baselines, write/delete proofs verified by owner read-back with guaranteed rollback, patched-twin negative control gating proof tier, container+child+catalog multi-resource graph and lesson-catalog profile experiments over form-auth session identities, and delete-operation auto-discovery from empty recon (OpenAPI/REST/catalog shapes plus twin-calibrated inferred candidate); discovery is corpus-seeded offline, aggregates are provided data (never VERIFIED), experiments absent from supplied snapshots are invisible, session/secret fingerprints are hashed only, and discovery/differential contact no target or network and send no probes -- live canary proof stays behind the execution rails. |

Benchmark mapping (`app/benchmark_mapping.py`): every catalogued check
names the framework family its lane is audited against (CIS, OWASP,
NIST, IETF SPF/DKIM/DMARC, SLSA, MITRE ATT&CK/ATLAS as applicable) --
framework families only, never invented clause numbers. CWE coverage is
2788/2862 catalogued definitions and MITRE ATT&CK technique
coverage is 1837/2862; checks no rule
honestly covers (pure inventory, attack-indicator detections) stay
unmapped rather than being stretched. Mapping is visible in
`checks list [--lane X]`, in each report's `specialist_coverage`
(per-lane `depth_rating`, `frameworks`, `checks_mapped_cwe`,
`checks_mapped_attack`, plus a `benchmark_mapping` summary), and in the
MCP `list_specialist_lanes` tool.


---

## 19. CI/CD Pipeline Integration (GitHub Actions)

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

## 20. Security & Legal Notice

WebRipper Recon 6.5 is designed strictly for **authorized security audits, defensive posture assessments, and vulnerability remediation** on systems, domains, and applications owned by you or where you possess explicit, written permission from the system owner.

Unauthorized scanning, probing, or testing of third-party systems without prior authorization violates the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and international cybersecurity statutes.

> **License**: this repository currently contains **no `LICENSE` file**, so no license terms are granted by this README; do not assume MIT or any other license until one is added.

---

<a id="live-redteam"></a>
## 21. Live-Execution Red-Team Core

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

### Live specialist checks (cloud / mobile / container / crypto-TLS / email / OSINT-defense / identity-SSO / API-security)

The cloud, mobile, container/K8s, crypto/TLS, email-security,
OSINT-defense, identity/SSO and API-security lanes also have
authorized live modes:
`--live-cloud-target <url>`, `--live-mobile-target <url>`,
`--live-container-target <url>`, `--live-crypto-tls-target <url>`,
`--live-email-target <domain>`, `--live-smtp-target <host[:port]>`
(read-only banner/EHLO/STARTTLS, never sends mail) and
`--live-osint-target <domain>` (DNS/CT, with `--live-ct-endpoint` for
the allowlisted CT endpoint), `--live-identity-sso-target <url>`
(OIDC/OAuth discovery, SAML metadata and advertised JWKS) and
`--live-api-security-target <url>` (schema/docs/GraphQL/version and
shadow-root discovery; no schema operation is invoked and no
introspection query is sent) (all repeatable, target optional — they
combine with provided-data inputs and with each other). These are
read-only `GET` checks, so they use the `active-probe` approval class
instead of `state-changing`, but every other rail is the same:
`--authorized`, a non-empty `--live-allowlist` covering every target
(and every redirect hop), the approval gate, an audit log, the kill
switch, and dry-run by default (`--live-execute` to actually send).
Bounds: at most 20 targets and 64 requests per lane, 3 redirects,
10s timeout, 256 KiB response cap. No credentials are ever sent;
targets with userinfo or a query string (signed URLs) and cloud
metadata endpoints are refused outright, and response bodies are never
stored — findings record status, markers and counts only. Checks:
cloud storage anonymous listing/read; mobile `assetlinks.json` /
`apple-app-site-association` validity, signing fingerprints, app IDs,
wildcard paths and cleartext app domains; Docker `/containers/json`,
kubelet `/pods`, registry `/v2/_catalog`, Kubernetes `/api` + `/version`
and `/metrics` anonymous exposure (no secret/exec endpoints, ever);
identity/SSO implicit/password grants, PKCE advertisement, cleartext
or mismatched-issuer endpoints, weak ID-token/JWKS keys and SAML
metadata signing/cleartext/expiry; API schema anonymous exposure and
weakness counts, docs-UI/GraphQL reachability, shadow/internal and
legacy-version roots, wildcard-CORS-with-credentials and Basic-auth
challenges (schema path names are never stored, counts only).
Results land in each lane's report section under `live`
(`dry_run`, `planned_requests`, `requests_made`, `checks`, `denied`,
`audit`).

```bash
# Plan only (dry-run), then execute:
python -m app.main --live-container-target http://127.0.0.1:2375 \
  --authorized --live-allowlist 127.0.0.1 --json report.json
#   ... same flags plus --live-execute
```

---
*WebRipper Recon 6.5 — Pure-CLI & Agent-Native Security Engineering.*
