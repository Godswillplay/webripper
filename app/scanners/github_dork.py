"""
GitHub dorking scanner for WebRipper Recon 6.3.

Searches GitHub for leaked credentials, secrets, and code mentioning the target domain.
Uses the public GitHub search API (no API key needed for basic search).
"""

from __future__ import annotations

import json
import os
import time
from typing import Dict, List, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import ProxyHandler, Request, build_opener, urlopen

from .. import DEFAULT_USER_AGENT
from .base import BaseScanner, extract_base_domain
from ..ledger import recorded_urlopen
from ..models import Finding, ScanResult, Severity


# GitHub dork queries — (description, query_template, severity)
_DORK_QUERIES = [
    ("Passwords/Secrets", '"{domain}" (password OR secret OR api_key OR apikey OR token)', Severity.HIGH),
    ("Configuration Files", '"{domain}" (filename:.env OR filename:.config OR filename:config.json)', Severity.HIGH),
    ("AWS Keys", '"{domain}" (AKIA OR aws_secret_access_key OR AWS_ACCESS_KEY)', Severity.CRITICAL),
    ("Private Keys", '"{domain}" (filename:id_rsa OR filename:id_dsa OR filename:.pem OR "BEGIN RSA")', Severity.CRITICAL),
    ("Database Credentials", '"{domain}" (password OR passwd OR jdbc OR mysql OR postgres) (filename:.properties OR filename:.yml)', Severity.HIGH),
    ("Internal URLs", '"{domain}" (internal OR staging OR dev OR test) (filename:.json OR filename:.yml)', Severity.MEDIUM),
    ("SQL Dumps", '"{domain}" (filename:.sql OR filename:dump.sql OR "CREATE TABLE")', Severity.HIGH),
    ("Backup Files", '"{domain}" (filename:.bak OR filename:.backup OR filename:.old OR filename:.swp)', Severity.MEDIUM),
    ("JWT Secrets", '"{domain}" (JWT_SECRET OR jwt_key OR jsonwebtoken)', Severity.HIGH),
    ("OAuth/API Tokens", '"{domain}" (client_secret OR oauth OR bearer OR access_token)', Severity.MEDIUM),
]


class GitHubDorkScanner(BaseScanner):
    """Searches GitHub for leaked code, credentials, and secrets mentioning the target domain."""

    @property
    def name(self) -> str:
        return "github_dork"

    @property
    def description(self) -> str:
        return "Searches GitHub for leaked credentials, secrets, and code mentioning the target"

    def scan(self) -> ScanResult:
        start = time.time()
        domain = urlparse(self._settings.url).hostname or ""
        base_domain = extract_base_domain(domain)

        if not base_domain:
            self._log("Cannot extract domain for GitHub dorking")
            return self._build_result(start)

        self._log(f"GitHub dorking for {base_domain}...")

        total_results = 0
        leaks_found = 0
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        rate_limited = False
        api_error = False
        auth_error = False

        if not token:
            self._log("  No GITHUB_TOKEN configured. GitHub Code Search API requires authentication.")
            dork_links = []
            for desc, query_tpl, _ in _DORK_QUERIES[:6]:
                q = query_tpl.replace("{domain}", base_domain)
                search_url = f"https://github.com/search?q={quote(q)}&type=code"
                dork_links.append(f"• {desc}: {search_url}")

            self._add_finding(Finding(
                severity=Severity.INFO,
                category="github_dork",
                title=f"GitHub Reconnaissance Queries ({base_domain})",
                description="GitHub Code Search API requires authentication (set GITHUB_TOKEN). Manual search links generated below.",
                evidence="\n".join(dork_links),
                url=self._settings.url,
                remediation="Configure a GitHub Personal Access Token (GITHUB_TOKEN environment variable) for automated dorking.",
                metadata={
                    "exploit": "Manual code searches on GitHub often reveal exposed API keys, private keys, database passwords, and .env files.",
                    "impact": "Information disclosure / credential exposure",
                    "cwe": "CWE-200", "owasp": "A05:2021 Security Misconfiguration",
                    "time_to_exploit": "~5 minutes",
                },
            ))
            return self._build_result(start, leaks_found=0, total_results=0, note="manual_links_generated")

        delay = max(1.0, float(self._settings.delay or 0.0))

        for desc, query_tpl, severity in _DORK_QUERIES:
            query = query_tpl.replace("{domain}", base_domain)
            try:
                count, items, rate_limited = self._search_github(query, token)
                if rate_limited:
                    self._log(f"  GitHub rate limit encountered on '{desc}'. Stopping remaining dorks.")
                    break

                if count > 0:
                    leaks_found += 1
                    total_results += count

                    # Build evidence from top results
                    evidence_lines = [f"Query: {query}", f"Total matches: {count}", ""]
                    top_item_url = ""
                    for item in items[:5]:
                        repo = item.get("repository", {}).get("full_name", "unknown")
                        path = item.get("path", "unknown")
                        html_url = item.get("html_url", "")
                        if not top_item_url and html_url:
                            top_item_url = html_url
                        evidence_lines.append(f"  • {repo}/{path}")
                        if html_url:
                            evidence_lines.append(f"    {html_url}")

                    search_url = f"https://github.com/search?q={quote(query)}&type=code"
                    self._add_finding(Finding(
                        severity=severity,
                        category="github_dork",
                        title=f"GitHub Leak: {desc} ({count} results)",
                        description=f"Found {count} GitHub results matching '{desc}' dork for {base_domain}. "
                                    f"This may indicate leaked credentials, configurations, or source code.",
                        evidence="\n".join(evidence_lines),
                        url=top_item_url or search_url,
                        remediation="1. Review each GitHub result for sensitive data. "
                                    "2. Rotate any exposed credentials immediately. "
                                    "3. Contact repository owners to remove sensitive files. "
                                    "4. Use GitHub secret scanning and .gitignore properly.",
                        metadata={
                            "dork_type": desc,
                            "result_count": count,
                            "search_query": query,
                            "exploit": f"GitHub search reveals {desc.lower()} for {base_domain}. "
                                       f"Attacker extracts credentials from public repos and uses them for direct access. "
                                       f"Search URL: {search_url}",
                            "impact": f"Leaked {desc.lower()} — potential credential compromise and unauthorized access",
                            "cwe": "CWE-798" if severity == Severity.CRITICAL else "CWE-200",
                            "owasp": "A02:2021 Cryptographic Failures" if severity in (Severity.CRITICAL, Severity.HIGH) else "A05:2021 Security Misconfiguration",
                            "time_to_exploit": "~5 minutes to extract and use leaked credentials",
                        },
                    ))

                time.sleep(delay)

            except HTTPError as e:
                api_error = True
                if e.code == 401:
                    auth_error = True
                    self._log("  GitHub authentication failed (HTTP 401 — invalid or expired GITHUB_TOKEN). Stopping remaining dorks.")
                    break
                self._log(f"  GitHub search HTTP error ({desc}): {e}")
            except Exception as e:
                api_error = True
                self._log(f"  GitHub search error ({desc}): {e}")

        if leaks_found == 0 and not rate_limited and not api_error:
            self._add_finding(Finding(
                severity=Severity.INFO,
                category="github_dork",
                title="No GitHub Leaks Found",
                description=f"No leaked credentials or sensitive code found on GitHub for {base_domain}.",
                url=self._settings.url,
                metadata={
                    "exploit": "No public code leaks detected. This is a positive finding.",
                    "impact": "Low — no public code exposure detected",
                    "cwe": "", "owasp": "", "time_to_exploit": "N/A",
                },
            ))
        elif leaks_found == 0 and (rate_limited or api_error):
            reason = (
                "authentication error (invalid GITHUB_TOKEN)"
                if auth_error
                else "rate limit" if rate_limited
                else "network or API error"
            )
            self._add_finding(Finding(
                severity=Severity.LOW,
                category="github_dork",
                title="GitHub Search Incomplete (Rate Limited or Error)",
                description=f"GitHub code search could not complete for {base_domain} due to {reason}.",
                evidence=f"GitHub search API failed due to {reason}.",
                url=self._settings.url,
                metadata={"cwe": "", "owasp": "", "time_to_exploit": "N/A"},
            ))

        self._log(f"GitHub dorking complete: {leaks_found} dork types matched, {total_results} total results")
        return self._build_result(start, leaks_found=leaks_found, total_results=total_results)

    def _search_github(self, query: str, token: str = "") -> Tuple[int, List[Dict], bool]:
        """Search GitHub code search API. Returns (total_count, items, rate_limited)."""
        url = f"https://api.github.com/search/code?q={quote(query)}&per_page=5"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": self._settings.user_agent or DEFAULT_USER_AGENT,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = Request(url, headers=headers)
        proxy = self._get_proxy()
        timeout = self._settings.timeout

        try:
            if proxy:
                opener = build_opener(ProxyHandler({"http": proxy, "https": proxy}))
                resp_ctx = recorded_urlopen(req, opener=opener, timeout=timeout)
            else:
                resp_ctx = recorded_urlopen(req, timeout=timeout)
            with resp_ctx as resp:
                data = json.loads(resp.read(5 * 1024 * 1024).decode("utf-8", errors="ignore"))
                return data.get("total_count", 0), data.get("items", []), False
        except HTTPError as e:
            if e.code in (403, 429):
                return 0, [], True
            elif e.code == 422:
                # Validation failed — query too complex
                return 0, [], False
            raise
        except URLError:
            raise
