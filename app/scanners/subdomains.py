"""
Subdomain discovery scanner for WebRipper Recon.

Passive extraction from downloaded files + active crt.sh CT log lookup.
Detects takeover candidates and classifies subdomain types.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import aiohttp
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner, extract_base_domain
from ..models import Finding, ScanResult, Severity

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

_TAKEOVER_CNAMES = {
    "github.io", "herokuapp.com", "pantheonsite.io", "domains.tumblr.com",
    "wpengine.com", "ghost.io", "myshopify.com", "surge.sh",
    "bitbucket.io", "custom.intercom.help", "proxy.webflow.com",
    "landing.subscribepage.com", "endpoint.mykajabi.com",
    "s3.amazonaws.com", "cloudfront.net", "azurewebsites.net",
    "cloudapp.net", "trafficmanager.net", "blob.core.windows.net",
    "netlify.app", "vercel.app", "fly.dev", "render.onrender.com",
}

_SUBDOMAIN_TYPES: Dict[str, str] = {
    "staging": "Staging environment — may have debug mode, test credentials, weaker security",
    "stage": "Staging environment",
    "dev": "Development environment — often has debug enabled, test accounts, verbose errors",
    "develop": "Development environment",
    "test": "Test environment — may contain test data and weaker access controls",
    "qa": "QA environment",
    "uat": "User acceptance testing environment",
    "api": "API endpoint — check for authentication bypass, rate limiting, exposed documentation",
    "admin": "Admin panel — high-value target for brute-force and credential stuffing",
    "cms": "Content management system",
    "mail": "Mail server — check for open relay, SPF/DKIM/DMARC",
    "smtp": "SMTP server",
    "ftp": "FTP server — check for anonymous access",
    "vpn": "VPN endpoint — check for known VPN vulnerabilities",
    "internal": "Internal service — should not be publicly accessible",
    "intranet": "Intranet — should not be publicly accessible",
    "portal": "Portal — likely has login functionality",
    "dashboard": "Dashboard — administrative interface",
    "jenkins": "Jenkins CI/CD — check for unauthenticated access",
    "gitlab": "GitLab — check for public repositories and registration",
    "jira": "Jira — check for public projects and user enumeration",
    "grafana": "Grafana — check for default credentials and public dashboards",
    "kibana": "Kibana — check for unauthenticated access to logs",
    "elastic": "Elasticsearch — check for unauthenticated access",
    "mongo": "MongoDB — check for unauthenticated access",
    "redis": "Redis — check for unauthenticated access",
    "db": "Database — should never be publicly accessible",
    "backup": "Backup — may contain sensitive data",
    "old": "Old/legacy — likely unpatched and unmaintained",
    "legacy": "Legacy system — likely has known vulnerabilities",
    "debug": "Debug endpoint — should never be in production",
}

_RE_SUBDOMAIN = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}")
_RE_VALID_HOSTNAME = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_BINARY_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
    ".pdf", ".mp4", ".mp3", ".avi", ".mov", ".exe", ".dll", ".so", ".bin",
)
_MEDIUM_SUBDOMAIN_TYPES = frozenset({
    "staging", "stage", "dev", "develop", "test", "internal",
    "intranet", "debug", "admin", "backup", "old", "legacy",
    "jenkins", "grafana", "kibana", "elastic", "mongo", "redis", "db",
})


def _clean_cname_pattern(raw: str) -> str:
    """Normalize a CNAME pattern from intel.db (strip schemes, wildcards, reject IPs)."""
    val = (raw or "").strip().lower()
    if not val:
        return ""
    if "://" in val:
        val = (urlparse(val).hostname or "").lower()
    while val.startswith("*."):
        val = val[2:]
    val = val.strip(".")
    if not val or " " in val or "." not in val:
        return ""
    try:
        ipaddress.ip_address(val)
        return ""
    except ValueError:
        pass
    return val


def _get_takeover_entries() -> Dict[str, Dict[str, Any]]:
    """Retrieve normalized takeover entries from builtin list + intel.db (excluding Not vulnerable)."""
    entries: Dict[str, Dict[str, Any]] = {
        c: {"service": c, "fingerprint": "", "nxdomain": True, "status": "Vulnerable"}
        for c in _TAKEOVER_CNAMES
    }
    try:
        from ..intelligence import get_engine
        engine = get_engine()
        for to in engine.get_takeovers():
            status = (to.get("status") or "").strip()
            if status.lower() == "not vulnerable":
                continue
            service = (to.get("service") or "").strip()
            fingerprint = (to.get("fingerprint") or "").strip()
            nxdomain = bool(to.get("nxdomain", False))
            for raw_cname in to.get("cnames", []):
                cleaned = _clean_cname_pattern(raw_cname)
                if cleaned:
                    entries[cleaned] = {
                        "service": service or cleaned,
                        "fingerprint": fingerprint,
                        "nxdomain": nxdomain,
                        "status": status,
                    }
    except Exception:
        pass
    return entries


def _get_takeover_targets() -> Dict[str, str]:
    """Retrieve mapping of CNAME patterns to service provider names from intelligence DB."""
    return {k: v["service"] for k, v in _get_takeover_entries().items()}


def _match_takeover_entry(cname_host: str, entries: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Match a CNAME hostname by case-insensitive domain suffix boundary (longest match wins)."""
    cname_norm = (cname_host or "").lower().strip(".")
    if not cname_norm:
        return None
    best_len = -1
    best_entry: Optional[Dict[str, Any]] = None
    for target, info in entries.items():
        if cname_norm == target or cname_norm.endswith("." + target):
            if len(target) > best_len:
                best_len = len(target)
                best_entry = info
    return best_entry


def _fingerprint_matches(fingerprint: str, status: int, body_lower: str) -> bool:
    """Check whether an HTTP response matches an intel.db takeover fingerprint."""
    if not fingerprint or fingerprint.upper() == "NXDOMAIN":
        return False
    if fingerprint.upper().startswith("HTTP_STATUS="):
        try:
            expected_status = int(fingerprint.split("=", 1)[1].strip())
            return status == expected_status
        except ValueError:
            return False
    # intel.db occasionally separates alternate fingerprints with backticks
    parts = [p.strip().strip("`") for p in re.split(r"`\s*`", fingerprint) if p.strip().strip("`")]
    for part in parts:
        cleaned = part.replace("\\.", ".").replace("&#124;", "|")
        if cleaned.lower() in body_lower:
            return True
    return False


class SubdomainScanner(BaseScanner):
    """Discovers subdomains via passive extraction and crt.sh CT log lookup."""

    @property
    def name(self) -> str:
        return "subdomains"

    @property
    def description(self) -> str:
        return "Discovers subdomains via passive extraction and Certificate Transparency logs"

    def scan(self) -> ScanResult:
        start = time.time()
        parsed = urlparse(self._settings.url)
        domain = (parsed.hostname or "").lower().strip(".")

        is_ip = False
        if domain:
            try:
                ipaddress.ip_address(domain)
                is_ip = True
            except ValueError:
                pass

        if not domain or is_ip:
            self._log("Cannot run subdomain discovery on IP address or empty hostname")
            return self._build_result(start, total_subdomains=0, passive=0, ct_log=0)

        base_domain = extract_base_domain(domain)
        self._takeover_entries = _get_takeover_entries()

        self._log(f"Discovering subdomains for {base_domain}")

        # Passive: extract from downloaded files
        passive_subs = self._passive_extract(base_domain)
        self._log(f"Passive extraction: {len(passive_subs)} subdomains")

        # Active: crt.sh lookup
        ct_subs: Set[str] = set()
        try:
            ct_subs = self._run_coro_sync(self._crtsh_lookup(base_domain))
            self._log(f"crt.sh: {len(ct_subs)} subdomains from Certificate Transparency")
        except Exception as exc:
            self._log(f"crt.sh lookup failed: {exc}")

        all_subs = passive_subs | ct_subs
        all_subs.discard(domain)
        all_subs.discard(f"www.{base_domain}")

        if all_subs:
            self._add_finding(Finding(
                severity=Severity.INFO,
                category="subdomains",
                title=f"Discovered {len(all_subs)} subdomains",
                description="Subdomains found via passive extraction and Certificate Transparency logs.",
                evidence="\n".join(sorted(all_subs)[:50]),
                url=self._settings.url,
                metadata={
                    "all_subdomains": sorted(all_subs),
                    "passive_count": len(passive_subs),
                    "ct_count": len(ct_subs),
                    "cwe": "", "owasp": "",
                },
            ))

        sorted_subs = sorted(all_subs)
        precomputed: Dict[str, Dict[str, Any]] = {}
        if sorted_subs:
            try:
                precomputed = self._run_coro_sync(self._check_subdomains_takeover(sorted_subs))
            except Exception as exc:
                self._log(f"Concurrent takeover check error: {exc}")

        # Classify and flag interesting subdomains
        for sub in sorted_subs:
            self._classify_subdomain(sub, base_domain, precomputed=precomputed.get(sub))

        self._log(f"Subdomain scan complete: {len(self._findings)} findings")
        return self._build_result(
            start, total_subdomains=len(all_subs),
            passive=len(passive_subs), ct_log=len(ct_subs),
        )

    def _passive_extract(self, base_domain: str) -> Set[str]:
        """Extract subdomains from downloaded text files."""
        subs: Set[str] = set()
        suffix = base_domain.lower()

        for f in self._report.files:
            if not f.local_path or getattr(f, "error", ""):
                continue
            if not os.path.isfile(f.local_path):
                continue
            lower_path = f.local_path.lower()
            if any(lower_path.endswith(ext) for ext in _BINARY_EXTENSIONS):
                continue
            ct = getattr(f, "content_type", "").lower()
            if any(b in ct for b in ("image/", "font/", "audio/", "video/", "application/zip", "application/octet-stream")):
                continue
            try:
                with open(f.local_path, "rb") as bfh:
                    if b"\x00" in bfh.read(512):
                        continue
                with open(f.local_path, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(500_000)
                for match in _RE_SUBDOMAIN.finditer(content):
                    hostname = match.group(0).lower().strip(".")
                    if hostname.endswith("." + suffix) and _RE_VALID_HOSTNAME.match(hostname):
                        subs.add(hostname)
            except (OSError, IOError):
                pass

        return subs

    async def _crtsh_lookup(self, domain: str) -> Set[str]:
        """Query crt.sh Certificate Transparency logs using clean public headers."""
        subs: Set[str] = set()
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        timeout = aiohttp.ClientTimeout(total=self._settings.timeout)
        proxy = self._get_proxy()

        try:
            clean_headers = {"User-Agent": self._settings.user_agent or "WebRipper", "Accept": "application/json"}
            async with aiohttp.ClientSession(
            trace_configs=aiohttp_trace_configs(),
                timeout=timeout,
                headers=clean_headers,
                max_line_size=131072,
                max_field_size=131072,
            ) as session:
                get_kwargs: Dict[str, Any] = {}
                if proxy:
                    get_kwargs["proxy"] = proxy
                    get_kwargs["ssl"] = False
                async with session.get(url, **get_kwargs) as resp:
                    if resp.status != 200:
                        self._log(f"crt.sh returned HTTP {resp.status}")
                        return subs
                    data = await resp.json(content_type=None)
                    if not isinstance(data, list):
                        self._log("crt.sh returned non-list JSON payload")
                        return subs
                    for entry in data:
                        if not isinstance(entry, dict):
                            continue
                        name = entry.get("name_value", "")
                        if not isinstance(name, str):
                            continue
                        for line in name.split("\n"):
                            line = line.strip().lower().strip(".")
                            if (
                                line
                                and "*" not in line
                                and line.endswith("." + domain)
                                and _RE_VALID_HOSTNAME.match(line)
                            ):
                                subs.add(line)
        except (aiohttp.ClientError, asyncio.TimeoutError, json.JSONDecodeError, ValueError) as exc:
            self._log(f"crt.sh lookup error: {exc}")

        return subs

    def _resolve_cname(self, subdomain: str) -> str:
        """Query explicit CNAME record for subdomain via nslookup with socket fallback."""
        timeout_sec = max(2, min(int(self._settings.timeout or 10), 10))
        try:
            res = subprocess.run(
                ["nslookup", "-type=CNAME", subdomain],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            output = (res.stdout or "") + "\n" + (res.stderr or "")
            for line in output.splitlines():
                m = re.search(r"canonical name\s*=\s*([^\s]+)", line, re.IGNORECASE)
                if m:
                    cname = m.group(1).strip().rstrip(".").lower()
                    if cname and cname != subdomain.lower().strip("."):
                        return cname
        except Exception:
            pass

        try:
            canonical, _, _ = socket.gethostbyname_ex(subdomain)
            canonical_norm = canonical.strip().rstrip(".").lower()
            if canonical_norm and canonical_norm != subdomain.lower().strip("."):
                return canonical_norm
        except socket.gaierror:
            pass
        except Exception:
            pass

        return ""

    @staticmethod
    def _cname_target_resolves(cname_host: str) -> bool:
        """Return True if the CNAME target resolves in DNS, False on NXDOMAIN/gaierror."""
        try:
            socket.getaddrinfo(cname_host, None)
            return True
        except socket.gaierror:
            return False
        except Exception:
            return True

    async def _check_http_takeover_fingerprint(
        self,
        session: aiohttp.ClientSession,
        subdomain: str,
        fingerprint: str,
        proxy: Optional[str],
    ) -> bool:
        """Fetch subdomain over HTTP/HTTPS and check if provider takeover fingerprint matches."""
        if not fingerprint or fingerprint.upper() == "NXDOMAIN":
            return False
        for scheme in ("https", "http"):
            url = f"{scheme}://{subdomain}/"
            try:
                async with session.get(url, allow_redirects=True, ssl=False, proxy=proxy) as resp:
                    raw = await resp.content.read(512 * 1024)
                    body = raw.decode("utf-8", errors="ignore")
                    if _fingerprint_matches(fingerprint, resp.status, body.lower()):
                        return True
            except Exception:
                continue
        return False

    async def _check_subdomains_takeover(self, subdomains: List[str]) -> Dict[str, Dict[str, Any]]:
        """Concurrently resolve CNAMEs and test dangling/takeover fingerprints."""
        results: Dict[str, Dict[str, Any]] = {}
        entries = getattr(self, "_takeover_entries", None)
        if entries is None:
            entries = _get_takeover_entries()
            self._takeover_entries = entries

        sem = asyncio.Semaphore(10)
        try:
            raw_timeout = float(self._settings.timeout or 10.0)
        except (TypeError, ValueError):
            raw_timeout = 10.0
        timeout = aiohttp.ClientTimeout(total=max(0.1, min(raw_timeout, 10.0)))
        proxy = self._get_proxy()
        headers = {"User-Agent": self._settings.user_agent or "WebRipper-Recon/5.0"}

        async with aiohttp.ClientSession(timeout=timeout, headers=headers, trace_configs=aiohttp_trace_configs()) as session:
            async def _check_one(sub: str) -> Tuple[str, Dict[str, Any]]:
                async with sem:
                    cname_host = await asyncio.to_thread(self._resolve_cname, sub)
                    if not cname_host:
                        return sub, {"cname_host": "", "matched": None, "dangling": False}
                    matched = _match_takeover_entry(cname_host, entries)
                    if not matched:
                        return sub, {"cname_host": cname_host, "matched": None, "dangling": False}

                    resolves = await asyncio.to_thread(self._cname_target_resolves, cname_host)
                    dangling = not resolves
                    if not dangling and matched.get("fingerprint"):
                        dangling = await self._check_http_takeover_fingerprint(
                            session, sub, matched["fingerprint"], proxy,
                        )
                    return sub, {"cname_host": cname_host, "matched": matched, "dangling": dangling}

            checked = await asyncio.gather(*(_check_one(s) for s in subdomains), return_exceptions=True)
            for item in checked:
                if isinstance(item, tuple) and len(item) == 2:
                    sub, info = item
                    results[sub] = info

        return results

    def _classify_subdomain(
        self,
        subdomain: str,
        base_domain: str,
        precomputed: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Classify subdomain type and flag takeover candidates / interesting subdomains."""
        sub_url = f"https://{subdomain}"
        entries = getattr(self, "_takeover_entries", None)
        if entries is None:
            entries = _get_takeover_entries()
            self._takeover_entries = entries

        # Check for takeover candidates via CNAME resolution
        try:
            if precomputed is not None:
                cname_host = precomputed.get("cname_host", "")
                matched = precomputed.get("matched")
                dangling = bool(precomputed.get("dangling", False))
            else:
                cname_host = self._resolve_cname(subdomain)
                matched = _match_takeover_entry(cname_host, entries) if cname_host else None
                dangling = False
                if matched and cname_host:
                    dangling = not self._cname_target_resolves(cname_host)

            if matched:
                matched_provider = matched["service"]
                sev = Severity.HIGH if dangling else Severity.LOW
                conf = "LIKELY" if dangling else "POSSIBLE"
                desc = (
                    f"Subdomain {subdomain} points to unclaimed/dangling {matched_provider} host ({cname_host})."
                    if dangling else
                    f"Subdomain {subdomain} points to {matched_provider} ({cname_host or 'CNAME'}). Verify asset ownership."
                )
                self._add_finding(Finding(
                    severity=sev,
                    confidence=conf,
                    category="subdomains",
                    title=f"Subdomain Takeover Target: {subdomain} ({matched_provider})" if dangling else f"Cloud Hosted Subdomain: {subdomain} ({matched_provider})",
                    description=desc,
                    evidence=f"Target: {subdomain} -> CNAME: {cname_host or 'Unresolved'} ({'Dangling / Takeover Fingerprint Matched' if dangling else 'Active'})\nProvider: {matched_provider}",
                    url=sub_url,
                    remediation=f"Verify {matched_provider} resource ownership or remove dangling DNS CNAME record.",
                    metadata={
                        "cname": cname_host,
                        "provider": matched_provider,
                        "dangling": dangling,
                        "exploit": f"If unclaimed on {matched_provider}, attacker claims the resource and controls content on {subdomain}.",
                        "impact": "Subdomain takeover, phishing, session hijacking",
                        "cwe": "CWE-284", "owasp": "A05:2021 Security Misconfiguration",
                        "time_to_exploit": "~10 minutes",
                    },
                ))
                if dangling:
                    return
        except Exception as exc:
            self._log(f"Takeover check error for {subdomain}: {exc}")

        # Classify across all subdomain labels and hyphenated tokens (e.g. api.staging.x, staging-api.x)
        suffix = f".{base_domain.lower()}"
        sub_lower = subdomain.lower()
        sub_part = sub_lower[:-len(suffix)] if sub_lower.endswith(suffix) else sub_lower.split(".")[0]
        tokens: List[str] = []
        for label in sub_part.split("."):
            if label:
                tokens.append(label)
                for part in re.split(r"[-_]", label):
                    if part and part != label:
                        tokens.append(part)

        matched_types: List[Tuple[Severity, str, str]] = []
        for tok in tokens:
            if tok in _SUBDOMAIN_TYPES:
                sev = Severity.MEDIUM if tok in _MEDIUM_SUBDOMAIN_TYPES else Severity.LOW
                matched_types.append((sev, tok, _SUBDOMAIN_TYPES[tok]))

        if matched_types:
            # Prefer highest severity token match
            matched_types.sort(key=lambda item: item[0].weight, reverse=True)
            sev, prefix, classification = matched_types[0]

            self._add_finding(Finding(
                severity=sev,
                category="subdomains",
                title=f"Interesting subdomain: {subdomain}",
                description=f"[{prefix}] {classification}",
                evidence=subdomain,
                url=sub_url,
                remediation="Review if this subdomain should be publicly accessible. Apply same security standards as production. Remove unused subdomains.",
                metadata={
                    "exploit": f"Attacker targets {subdomain} because {classification.lower()}. Non-production environments often have: debug mode enabled, test credentials (admin/admin), verbose error messages revealing stack traces, and unpatched vulnerabilities.",
                    "impact": "Depends on the service — potential for unauthorized access, data exposure, or pivot to production",
                    "cwe": "CWE-200", "owasp": "A05:2021 Security Misconfiguration",
                    "time_to_exploit": "~15 minutes to enumerate and test",
                    "subdomain_type": prefix,
                },
            ))
