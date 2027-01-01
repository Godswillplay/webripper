"""
Scenario Intelligence Scanner for WebRipper Recon 6.4.

Dynamically matches target technology fingerprints against real-world
HackerOne bug bounty scenario recipes, executing non-destructive canary probes
with zero rate-limit noise.
"""

from __future__ import annotations

import re
import ssl
import time
import urllib.request
from typing import Dict, List, Set
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from .base import BaseScanner
from ..cvss import CVSSScore
from ..intelligence import get_engine, ScenarioRecipe
from ..ledger import recorded_urlopen
from ..models import Finding, ScanResult, Severity


class ScenarioScanner(BaseScanner):
    """Executes fingerprint-targeted canary probes based on real-world HackerOne bug bounty writeups."""

    @property
    def name(self) -> str:
        return "scenarios"

    @property
    def description(self) -> str:
        return "Executes fingerprint-targeted canary probes based on real-world bug bounty disclosures"

    def scan(self) -> ScanResult:
        start = time.time()
        authorized = bool(getattr(self._settings, "authorized", False))
        if not authorized:
            self._log("Scenario intelligence scan running without explicit authorized=True flag.")

        target_url = (getattr(self._settings, "url", "") or "").strip()
        parsed_target = urlparse(target_url)
        if parsed_target.scheme not in ("http", "https") or not parsed_target.netloc:
            self._log(f"Skipping scenario scan: invalid or schemeless target URL '{target_url}'.")
            return self._build_result(start, tested_scenarios=0, confirmed_vulnerabilities=0, authorized=authorized)

        base_origin = f"{parsed_target.scheme}://{parsed_target.netloc}"
        self._log("Analyzing target tech stack for matching bug bounty scenarios...")

        # 1. Extract detected technologies from crawl and headers
        detected_techs = self._detect_technologies()
        self._log(f"Detected technologies for scenario matching: {', '.join(detected_techs) if detected_techs else 'Generic Web'}")

        # 2. Retrieve targeted scenarios from Intelligence Engine (exact tech tag matching)
        engine = get_engine()
        scenarios: List[ScenarioRecipe] = []
        seen_ids: Set[str] = set()

        def _add_scenarios(items: List[ScenarioRecipe], allowed_tags: Set[str]) -> None:
            for item in items:
                if item.id in seen_ids:
                    continue
                recipe_tags = {t.lower() for t in (item.tech_stack or [])}
                if recipe_tags & allowed_tags:
                    seen_ids.add(item.id)
                    scenarios.append(item)

        if detected_techs:
            detected_lower = {t.lower() for t in detected_techs}
            matched = engine.find_scenarios_for_tech(list(detected_lower))
            # Prioritize curated H1/core recipes ahead of bulk language-wide CVE probes
            core_matched = [s for s in matched if s.id.startswith("H1-")]
            other_matched = [s for s in matched if not s.id.startswith("H1-")]
            _add_scenarios(core_matched, detected_lower)
            _add_scenarios(other_matched[:30], detected_lower)

        # Always include baseline universal scenarios (exact tag match for git, cors, aws)
        universal_tags = {"git", "cors", "aws"}
        universal = engine.find_scenarios_for_tech(list(universal_tags))
        _add_scenarios(universal, universal_tags)

        # Cap total probes to prevent excessive fanout on generic tags (e.g., php)
        if len(scenarios) > 60:
            scenarios = scenarios[:60]

        self._log(f"Executing {len(scenarios)} targeted scenario canary probes (pacing enforced)...")

        # 3. Execute targeted canary probes
        tested_count = 0
        matched_count = 0
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        delay = getattr(self._settings, "delay", 0.0) or 0.0

        proxy = self._get_proxy()
        # Base-path containment: scenario recipes carry origin-root
        # probe paths (/manager/html, /examples/...).  When the
        # target declares a mount (/altoromutual/), the same recipe
        # must probe inside that mount, not sibling webapps at the
        # origin root.
        from ..scope_path import contained_probe_url, primary_prefix
        scope_prefix = primary_prefix(self._settings)
        if scope_prefix:
            self._log(
                f"Scope-path containment: scenario probes rebased "
                f"under {scope_prefix}/")
        for sc in scenarios:
            tested_count += 1
            probe_url = contained_probe_url(
                self._settings, base_origin, sc.probe_path or "/")
            try:
                headers = self._build_headers()
                headers.setdefault("Accept", "*/*")
                if sc.probe_headers:
                    headers.update(sc.probe_headers)

                data = sc.probe_body.encode("utf-8") if sc.probe_body else None
                req = Request(probe_url, data=data, headers=headers, method=sc.probe_method)

                status_code = 0
                body = ""
                resp_headers = {}

                try:
                    if proxy:
                        proxy_handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
                        opener = urllib.request.build_opener(proxy_handler, urllib.request.HTTPSHandler(context=ctx))
                        with recorded_urlopen(req, opener=opener, timeout=self._settings.timeout) as resp:
                            status_code = resp.status
                            body = resp.read().decode("utf-8", errors="ignore")[:65536]
                            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    else:
                        with recorded_urlopen(req, timeout=self._settings.timeout, context=ctx, urlopen_fn=urlopen) as resp:
                            status_code = resp.status
                            body = resp.read().decode("utf-8", errors="ignore")[:65536]
                            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                except HTTPError as e:
                    status_code = e.code
                    try:
                        body = e.read().decode("utf-8", errors="ignore")[:65536]
                    except Exception:
                        body = ""
                    resp_headers = {k.lower(): v for k, v in e.headers.items()}
                except (URLError, TimeoutError, OSError):
                    continue

                self._record_response_anomalies(
                    status=status_code,
                    body=body,
                    url=probe_url,
                    metadata={"scenario_id": sc.id},
                )

                # 4. Evaluate match criteria
                if status_code in sc.match_status:
                    is_match = False
                    search_corpus = f"{body}\n" + "\n".join(f"{k}: {v}" for k, v in resp_headers.items())

                    # Harden overly broad catalog regexes (e.g. H1-AWS-001 generic word regex)
                    effective_regex = (sc.match_regex or "").strip()
                    if sc.id == "H1-AWS-001" or effective_regex in (r"[a-zA-Z0-9_\-]+", r"[a-zA-Z0-9_-]+"):
                        effective_regex = r"(?:ami-id|instance-id|security-credentials|latest/meta-data)"

                    # Code guard: Wildcard/empty/missing/invalid match_regex must NEVER confirm a finding
                    if not effective_regex or effective_regex in ("", ".*", "^.*$", "^.*", ".*$"):
                        self._log(f"Scenario {sc.id} has empty/wildcard match_regex; skipping to avoid false positive.")
                        continue

                    try:
                        if re.search(effective_regex, search_corpus, re.IGNORECASE):
                            is_match = True
                    except re.error as re_err:
                        self._log(f"Scenario {sc.id} regex error: {re_err}; skipping.")
                        continue

                    # Negative filter check
                    if is_match and sc.negative_regex:
                        if re.search(sc.negative_regex, search_corpus, re.IGNORECASE):
                            is_match = False

                    if is_match:
                        matched_count += 1
                        cvss_score = CVSSScore.from_vector(sc.cvss_vector) if sc.cvss_vector else CVSSScore.from_score(7.5)
                        severity_map = {
                            "Critical": Severity.CRITICAL,
                            "High": Severity.HIGH,
                            "Medium": Severity.MEDIUM,
                            "Low": Severity.LOW,
                            "None": Severity.INFO,
                        }
                        sev = severity_map.get(cvss_score.label, Severity.HIGH)
                        # 401/403 = auth challenge: exposure only, not
                        # unauthenticated access (see canaries validator).
                        auth_challenge = status_code in (401, 403)
                        if auth_challenge and sev in (Severity.CRITICAL, Severity.HIGH):
                            sev = Severity.MEDIUM

                        evidence_snippet = body[:250].strip() or f"Status code: {status_code}"

                        # Synthesize reproduction cURL PoC
                        hdr_parts = [f'-H "{k}: {v}"' for k, v in headers.items() if k.lower() != "user-agent"]
                        hdr_str = (" " + " ".join(hdr_parts)) if hdr_parts else ""
                        data_str = f" --data '{sc.probe_body}'" if sc.probe_body else ""
                        poc_curl = f"curl -i -s -k -X {sc.probe_method} '{probe_url}'{hdr_str}{data_str}".strip()

                        self._add_finding(Finding(
                            severity=sev,
                            confidence="POSSIBLE" if auth_challenge else "LIKELY",
                            category=sc.category,
                            title=f"Scenario: {sc.title}",
                            description=(
                                f"{sc.author_insight}\n\n"
                                f"Historical Reference: {sc.bounty_reference}\n"
                                f"Applicable Tech Stack: {', '.join(sc.tech_stack)}"
                            ),
                            evidence=f"URL: {probe_url}\nStatus: {status_code}\nEvidence: {evidence_snippet}",
                            url=probe_url,
                            remediation=sc.remediation,
                            metadata={
                                "scenario_id": sc.id,
                                "cwe": sc.cwe,
                                "cvss": sc.cvss_vector,
                                "cvss_score": cvss_score.score,
                                "bounty_reference": sc.bounty_reference,
                                "tech_stack": ", ".join(sc.tech_stack),
                                "author_insight": sc.author_insight,
                                "impact": f"Real-world verified vulnerability scenario ({sc.bounty_reference})",
                                "poc_curl": poc_curl,
                                "probe_method": sc.probe_method,
                                "probe_path": sc.probe_path,
                                "probe_headers": dict(sc.probe_headers or {}),
                                "probe_body": sc.probe_body,
                                "match_regex": effective_regex,
                                "negative_regex": sc.negative_regex,
                                "probe_status": status_code,
                                "auth_challenge_status": status_code if auth_challenge else None,
                            },
                        ))

            except Exception as probe_err:
                self._log(f"Scenario probe note ({sc.id}): {probe_err}")
            finally:
                if delay > 0:
                    time.sleep(delay)

        # 4. Cross-reference detected technologies with CISA Known Exploited Vulnerabilities (KEV)
        confirmed_cves: Set[str] = set()
        tech_versions: Dict[str, str] = {}
        scan_results_ctx = []
        if self._recon and hasattr(self._recon, "scan_results"):
            scan_results_ctx = self._recon.scan_results
        elif hasattr(self._report, "scan_results"):
            scan_results_ctx = getattr(self._report, "scan_results", []) or []
        for sr in scan_results_ctx:
            sname = getattr(sr, "scanner_name", "")
            for f in getattr(sr, "findings", []) or []:
                meta = getattr(f, "metadata", {}) or {}
                if sname == "cves":
                    cid = meta.get("cve_id") or meta.get("cve")
                    if cid:
                        confirmed_cves.add(str(cid).upper())
                elif sname == "tech":
                    tname = str(meta.get("technology") or meta.get("tech") or "").lower().strip()
                    tver = str(meta.get("version") or "").strip()
                    if tname and tver and tver.lower() != "unknown":
                        tech_versions[tname] = tver

        # Also extract versions from response headers if TechScanner hasn't run
        for f in getattr(self._report, "files", None) or getattr(self._report, "downloaded_files", None) or []:
            hdrs = getattr(f, "response_headers", None) or {}
            if not isinstance(hdrs, dict):
                continue
            for hk, hv in hdrs.items():
                hkl = str(hk).lower()
                hval = "\n".join(str(x) for x in hv) if isinstance(hv, list) else str(hv or "")
                if hkl == "server" and hval:
                    for m in re.finditer(r'(Apache|nginx|IIS|LiteSpeed|PHP|OpenSSL)[/ ]+([\d.]+)', hval, re.I):
                        tech_versions.setdefault(m.group(1).lower(), m.group(2))
                elif hkl == "x-powered-by" and hval:
                    m = re.search(r'PHP/([\d.]+)', hval, re.I)
                    if m:
                        tech_versions.setdefault("php", m.group(1))

        def _match_cisa_kev_for_tech(tech_name: str) -> List[Dict]:
            tl = tech_name.lower().strip()
            if not tl or tl in ("api", "cms", "express", "node", "static"):
                return []
            if tl == "apache":
                rows = engine.search_cisa_kev("http server", limit=10)
                return [
                    r for r in rows
                    if r.get("vendor", "").lower() == "apache" and "http server" in r.get("product", "").lower()
                ][:2]
            if tl == "wordpress":
                rows = engine.search_cisa_kev("wordpress", limit=10)
                return [
                    r for r in rows
                    if r.get("vendor", "").lower() == "wordpress" and "wordpress" in r.get("product", "").lower()
                ][:2]
            if tl == "php":
                rows = engine.search_cisa_kev("php", limit=10)
                return [r for r in rows if r.get("product", "").lower() == "php"][:2]
            rows = engine.search_cisa_kev(tech_name, limit=8)
            prod_re = re.compile(rf"(?<![a-z0-9_]){re.escape(tl)}(?![a-z0-9_])", re.IGNORECASE)
            return [r for r in rows if prod_re.search(r.get("product", ""))][:2]

        kev_count = 0
        seen_kevs: Set[str] = set()
        for tech in sorted(detected_techs)[:5]:
            kevs = _match_cisa_kev_for_tech(tech)
            for kev in kevs:
                cve_id = kev["cve_id"]
                if cve_id in seen_kevs:
                    continue
                seen_kevs.add(cve_id)
                kev_count += 1
                matched_comp = kev.get("matched_component") or f"{kev['vendor']} {kev['product']}"
                detected_ver = tech_versions.get(tech.lower(), "")
                kev_text = f"{kev.get('vuln_name', '')} {kev.get('short_description', '')}"
                version_confirmed = (
                    cve_id.upper() in confirmed_cves
                    or bool(detected_ver and detected_ver in kev_text)
                )
                is_high_conf = version_confirmed and kev.get("match_type") != "description"
                self._add_finding(Finding(
                    severity=Severity.HIGH if is_high_conf else Severity.INFO,
                    confidence="LIKELY" if is_high_conf else "POSSIBLE",
                    category="cves",
                    title=f"CISA KEV Active Exploit: {cve_id} ({kev['vendor']} {kev['product']})",
                    description=(
                        f"Active In-The-Wild Exploitation Advisory (CISA KEV):\n"
                        f"{kev['vuln_name']}\n\n"
                        f"{kev['short_description']}\n\n"
                        f"Required Action: {kev['required_action']}"
                    ),
                    evidence=f"Component match: {tech} -> {matched_comp} ({cve_id})",
                    url=target_url,
                    remediation=kev['required_action'],
                    metadata={
                        "cve": cve_id,
                        "cve_id": cve_id,
                        "cwe": kev['cwes'],
                        "cwes": kev['cwes'],
                        "cisa_kev": True,
                        "date_added": kev['date_added'],
                        "matched_component": matched_comp,
                        "version_confirmed": version_confirmed,
                    },
                ))

        self._log(f"Scenario Intelligence scan complete: {matched_count} canary vulnerabilities, {kev_count} CISA KEV advisories ({tested_count} probes executed).")
        return self._build_result(
            start,
            tested_scenarios=tested_count,
            confirmed_vulnerabilities=matched_count,
            authorized=authorized,
        )

    def _detect_technologies(self) -> Set[str]:
        """Collect technology tags from tech scanner results, crawled assets, headers, and extensions."""
        techs: Set[str] = set()

        if not self._report and not self._recon:
            return techs

        # 1. Harvest technologies directly from TechScanner findings if already executed
        scan_results = []
        if self._recon and hasattr(self._recon, "scan_results"):
            scan_results = self._recon.scan_results
        elif hasattr(self._report, "scan_results"):
            scan_results = self._report.scan_results

        for sr in scan_results:
            if sr.scanner_name == "tech":
                for f in sr.findings:
                    if f.metadata:
                        tech_val = str(f.metadata.get("technology") or f.metadata.get("tech") or "").lower()
                        if tech_val:
                            techs.add(tech_val)
                            techs.add(tech_val.replace(".", "").replace(" ", "").replace("-", ""))
                    t_title = f.title.lower()
                    for kw in [
                        "react", "next.js", "vue", "nuxt", "angular", "svelte", "gatsby",
                        "wordpress", "drupal", "joomla", "ghost",
                        "nginx", "apache", "iis", "litespeed", "express",
                        "spring", "django", "laravel", "rails", "fastapi", "flask",
                        "supabase", "firebase", "graphql", "apollo",
                        "aws", "gcp", "azure", "cloudflare", "docker", "kubernetes",
                        "jenkins", "elasticsearch", "kibana", "prometheus", "git",
                    ]:
                        if kw in t_title:
                            techs.add(kw.replace(".", ""))

        # 2. Check response paths and signatures from downloaded files
        files_list = getattr(self._report, "files", None) or getattr(self._report, "downloaded_files", None) or []
        for f in files_list:
            url_lower = getattr(f, "url", "").lower()
            if "/_next/" in url_lower:
                techs.update(["nextjs", "react", "node", "vercel"])
            if "/wp-content/" in url_lower or "/wp-includes/" in url_lower:
                techs.update(["wordpress", "php", "cms"])
            if "/graphql" in url_lower:
                techs.update(["graphql", "apollo"])
            if ".php" in url_lower:
                techs.update(["php", "laravel"])
            if "/static/" in url_lower:
                techs.update(["django", "python"])
            if "/actuator" in url_lower:
                techs.update(["spring", "springboot", "java"])
            if "/swagger" in url_lower or "/openapi" in url_lower:
                techs.update(["swagger", "openapi", "api"])

        # 3. Check crawled pages and captured requests
        for page_url in getattr(self._report, "pages", []) or []:
            page_lower = page_url.lower()
            if "/_next/" in page_lower:
                techs.update(["nextjs", "react", "node", "vercel"])
            if "/wp-content/" in page_lower or "/wp-includes/" in page_lower:
                techs.update(["wordpress", "php", "cms"])
            if "/graphql" in page_lower:
                techs.update(["graphql", "apollo"])
            if ".php" in page_lower:
                techs.update(["php", "laravel"])
            if "/static/" in page_lower:
                techs.update(["django", "python"])
            if "/actuator" in page_lower:
                techs.update(["spring", "springboot", "java"])
            if "/swagger" in page_lower or "/openapi" in page_lower:
                techs.update(["swagger", "openapi", "api"])

        for req in getattr(self._report, "captured_requests", []) or []:
            req_url = (req.get("url", "") if isinstance(req, dict) else getattr(req, "url", "")).lower()
            if "/_next/" in req_url:
                techs.update(["nextjs", "react", "node", "vercel"])
            if "/wp-content/" in req_url or "/wp-includes/" in req_url:
                techs.update(["wordpress", "php", "cms"])
            if "/graphql" in req_url:
                techs.update(["graphql", "apollo"])
            if ".php" in req_url:
                techs.update(["php", "laravel"])
            if "/static/" in req_url:
                techs.update(["django", "python"])
            if "/actuator" in req_url:
                techs.update(["spring", "springboot", "java"])
            if "/swagger" in req_url or "/openapi" in req_url:
                techs.update(["swagger", "openapi", "api"])

        # 4. Also inspect base URL path and settings
        url_parsed = urlparse(self._settings.url)
        path = url_parsed.path.lower()
        if "graphql" in path:
            techs.add("graphql")
        if "actuator" in path:
            techs.update(["spring", "springboot"])

        return techs
