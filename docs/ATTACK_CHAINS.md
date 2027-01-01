# WebRipper Recon 6.5 — Correlated Attack Chains Catalog

## 1. Overview & Correlation Theory

Real-world security breaches rarely result from a single isolated vulnerability. Instead, attackers chain multiple lower-severity weaknesses together to achieve high-impact outcomes (e.g. data breaches, administrative takeovers, or remote code execution).

WebRipper Recon's **Correlation Engine** ([`app/correlator.py`](../app/correlator.py)) analyzes findings across all 37 scanner modules plus external tools and synthesizes them into **23 composite attack chains**.

---

## 2. Complete Attack Chains Matrix

| Chain ID | Name | Severity | Contributing Scanners | Impact |
| :---: | :--- | :---: | :--- | :--- |
| **01** | Source Code Leak → Credential Theft → Database Access | **CRITICAL** | `paths`, `secrets`, `portscan`/`nmap` | Complete database compromise. |
| **02** | XSS → Session Hijack → Account Takeover | **CRITICAL** | `javascript`, `headers`, `cookies` | Full user account takeover. |
| **03** | CSRF → Unauthorized Actions | **HIGH** | `forms` | State-changing action manipulation. |
| **04** | Subdomain Takeover → Cookie Theft | **HIGH** | `subdomains`, `cookies` | Domain-wide session theft. |
| **05** | CORS Bypass → Authenticated Data Theft | **CRITICAL** | `cors`, `endpoints` | Unauthorized API data extraction. |
| **06** | Exposed Admin Interface → Credential Exploitation → Takeover | **HIGH** | `paths`/`endpoints`, `secrets`, `headers` | Administrative control. |
| **07** | Multiple Dangerous Services Exposed | **CRITICAL** | `portscan`, `nmap` | Perimeter compromise. |
| **08** | Weak TLS + Login Form → Credential Interception | **HIGH** | `tls`, `forms` | Network MITM credential theft. |
| **09** | XSS → Session Hijacking | **CRITICAL** | `vulns`, `cookies` | Active XSS session token theft. |
| **10** | SQL Injection → Database Extraction (& Direct Access) | **CRITICAL** | `vulns`, `portscan`/`nmap` | Full database extraction & auth bypass. |
| **11** | Known CVE → Public Exploit Available | **CRITICAL** | `cves` | Direct exploit execution. |
| **12** | Next.js Source Maps & Server Actions → Internal API Exploitation | **HIGH** | `scenarios`/`paths`, `endpoints` | Internal backend route bypass. |
| **13** | Spring Boot Actuator Exposure → Cloud Infrastructure Takeover | **CRITICAL** | `scenarios`/`paths`, `vulns` | Cloud IAM credential theft. |
| **14** | Subdomain Takeover + OAuth Redirect Whitelist → Account Hijacking | **CRITICAL** | `subdomains`, `scenarios`/`paths`/`endpoints` | Global account hijacking without credentials. |
| **15** | CORS Origin Reflection + Sensitive API → Client-Side Data Exfiltration | **HIGH** | `cors`, `paths`/`endpoints` | Client-side private PII exfiltration. |
| **16** | GraphQL Introspection → Batched Mutation Rate-Limit Bypass | **HIGH** | `graphql`/`scenarios`/`endpoints`/`paths`, `bola`/`vulns` | Schema leak & brute-force bypass. |
| **17** | HTTP Request Smuggling → Persistent Web Cache Poisoning | **CRITICAL** | `scenarios`/`vulns`, `headers` | Mass client-side code execution. |
| **18** | Identity Weakness → Cloud Privilege Escalation | weakest hop | `identity_sso`/`saas_posture`, `cloud`/`cloud_ciem` | SSO flaw reaches cloud privesc role. |
| **19** | CI/CD Compromise → Supply-Chain Tampering → Container Workload | weakest hop | `cicd_pipeline`, `supply_chain`, `container_image` | Poisoned build ships to production workload. |
| **20** | Email/OSINT Spoofing → Identity Compromise | weakest hop | `email_security`/`osint_defense`, `identity_sso` | Spoofed phishing lands on weak identity controls. |
| **21** | Mobile Weakness → API Abuse | weakest hop | `mobile`, `api_security` | Extracted mobile trust replayed against flawed API. |
| **22** | Network/Host Exposure → Active Directory Compromise | weakest hop | `network_infra`/`host_endpoint`, `network_ad` | Entry host credentials reach AD dominance path. |
| **23** | Container/Kubernetes Escape Path → Cloud Compromise | weakest hop | `container_image`, `cloud`/`cloud_ciem` | Workload identity/RBAC reaches cloud privesc. |

Cross-lane chains 18–23 (plus the earlier CI/CD-OIDC, network-to-internal and detection-blind-spot correlations) match only on real `check_id`/`kind` values with lane proof, require MEDIUM-or-above hops, dedup to one chain per family, and take severity/confidence/tier from the weakest hop — no tier upgrade. Unrelated or title-only lookalike findings do not chain.

---

## 3. Deep-Dive Specification for Major Chains

### Chain 12: Next.js Source Maps & Server Actions → Internal API Exploitation
* **Trigger Conditions**:
  1. Frontend source maps (`.js.map`) exposed under `/_next/static/chunks/`.
  2. Discovered sensitive API endpoint (`/api/...`).
* **Exploitation Mechanics**:
  Attackers decompile minified production bundles to reveal full TypeScript interfaces, internal RPC endpoints, and unpublished Server Action IDs (`Next-Action` header values), enabling targeted parameter tampering.
* **Remediation**:
  Disable production source maps in `next.config.js`:
  ```javascript
  module.exports = {
    productionBrowserSourceMaps: false,
  };
  ```

### Chain 13: Spring Boot Actuator Exposure → Cloud Infrastructure Takeover
* **Trigger Conditions**:
  1. Exposed Spring Boot Actuator endpoints (`/actuator/env`, `/actuator/heapdump`).
  2. SSRF vulnerability or cloud environment deployment (AWS/GCP).
* **Exploitation Mechanics**:
  The `/actuator/env` endpoint exposes cleartext environment variables, including AWS access keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), database passwords, and third-party API tokens. Combined with SSRF, attackers reach cloud link-local metadata (`http://169.254.169.254`).
* **Remediation**:
  Restrict Actuator endpoints in `application.properties`:
  ```properties
  management.endpoints.web.exposure.exclude=env,heapdump,threaddump
  ```

### Chain 14: Subdomain Takeover + OAuth Redirect Whitelist → Account Hijacking
* **Trigger Conditions**:
  1. Dangling DNS CNAME record pointing to an unclaimed cloud service (e.g. AWS S3, GitHub Pages).
  2. OAuth authorization endpoint with broad redirect whitelist (e.g. `*.example.com`).
* **Exploitation Mechanics**:
  The attacker registers the abandoned cloud resource to gain control of `subdomain.example.com`. The attacker crafts an OAuth link with `redirect_uri=https://subdomain.example.com/callback`. When legitimate users click the link, their OAuth authorization code is delivered to the attacker-controlled subdomain.
* **Remediation**:
  Remove stale DNS records and strictly whitelist explicit, exact callback URLs in OAuth provider configurations.

### Chain 17: HTTP Request Smuggling → Persistent Web Cache Poisoning
* **Trigger Conditions**:
  1. Front-end reverse proxy and backend server disagree on request message boundaries (CL.TE or TE.CL desync).
  2. Shared web cache (CDN or reverse proxy cache) caching response objects.
* **Exploitation Mechanics**:
  An attacker transmits a malformed chunked HTTP request with both `Content-Length` and `Transfer-Encoding`. The front-end forwards the request, but the back-end leaves an unconsumed payload prefix in the connection buffer. The subsequent user's request is prepended with the smuggled payload, poisoning the shared cache with a malicious response.
* **Remediation**:
  Enforce HTTP/2 end-to-end and configure front-end reverse proxies to normalize or reject ambiguous `Transfer-Encoding` headers.
