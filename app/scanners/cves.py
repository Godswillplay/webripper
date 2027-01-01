"""
CVE mapper for WebRipper Recon 6.3.

Maps detected technologies and library versions to known CVEs using
the NVD (National Vulnerability Database) API and a built-in lookup table
for the most common JS libraries.

Turns "jQuery 3.2.1 detected" into "CVE-2020-11022: XSS via HTML injection (CVSS 6.1)".
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener, urlopen

from packaging.version import InvalidVersion, Version

from .. import DEFAULT_USER_AGENT
from .base import BaseScanner
from ..ledger import recorded_urlopen
from ..models import Finding, ScanResult, Severity


# ---------------------------------------------------------------------------
# Built-in CVE database for common JS/web libraries
# Each entry: (library_regex, version_range, cve_id, cvss, description, fix_version)
# ---------------------------------------------------------------------------

_KNOWN_CVES: List[Tuple[str, str, str, float, str, str]] = [
    # jQuery
    ("jquery", "<3.5.0", "CVE-2020-11022", 6.1, "XSS via HTML even when sanitized (passing HTML from untrusted sources)", "3.5.0"),
    ("jquery", "<3.5.0", "CVE-2020-11023", 6.1, "XSS in jQuery.htmlPrefilter regex", "3.5.0"),
    ("jquery", "<3.0.0", "CVE-2019-11358", 6.1, "Prototype pollution via Object.extend", "3.4.0"),
    ("jquery", "<1.12.0", "CVE-2015-9251", 6.1, "XSS via cross-domain Ajax request without dataType", "1.12.0"),
    ("jquery", "<1.9.0", "CVE-2012-6708", 6.1, "XSS via selector interpreter when input includes tag names", "1.9.0"),

    # Lodash
    ("lodash", "<4.17.21", "CVE-2021-23337", 7.2, "Command injection via template function", "4.17.21"),
    ("lodash", "<4.17.20", "CVE-2020-28500", 5.3, "ReDoS via trim, trimEnd, trimStart methods", "4.17.21"),
    ("lodash", "<4.17.12", "CVE-2019-10744", 9.1, "Prototype pollution via defaultsDeep", "4.17.12"),
    ("lodash", "<4.17.5", "CVE-2018-16487", 5.6, "Prototype pollution via merge, mergeWith, defaultsDeep", "4.17.11"),

    # Angular
    ("angular", "<1.8.0", "CVE-2022-25869", 6.1, "XSS via xlink:href attribute in SVG tags", "1.8.0"),
    ("angular", "<1.6.9", "CVE-2019-14863", 6.1, "XSS via SVG animate elements", "1.6.9"),

    # React
    ("react", "<16.4.2", "CVE-2018-6341", 6.1, "XSS via server-side rendering of user input", "16.4.2"),

    # Vue
    ("vue", "<2.5.17", "CVE-2018-11235", 5.3, "Prototype pollution in util functions", "2.5.17"),

    # Bootstrap
    ("bootstrap", "<3.4.1", "CVE-2019-8331", 6.1, "XSS in tooltip/popover data-template attribute", "3.4.1"),
    ("bootstrap", ">=4.0.0, <4.3.1", "CVE-2019-8331", 6.1, "XSS in tooltip/popover data-template attribute", "4.3.1"),
    ("bootstrap", "<3.4.0", "CVE-2018-14042", 6.1, "XSS in data-target attribute of collapse plugin", "3.4.0"),
    ("bootstrap", "<3.4.0", "CVE-2018-14040", 6.1, "XSS in data-parent attribute of collapse plugin", "3.4.0"),

    # Moment.js
    ("moment", "<2.29.4", "CVE-2022-31129", 7.5, "ReDoS via rfc2822 date parsing", "2.29.4"),
    ("moment", "<2.29.2", "CVE-2022-24785", 7.5, "Path traversal in locale loading", "2.29.2"),

    # Axios
    ("axios", "<1.6.0", "CVE-2023-45857", 6.5, "CSRF token exposure via cross-site request", "1.6.0"),
    ("axios", "<0.21.1", "CVE-2021-3749", 7.5, "ReDoS in trim function", "0.21.2"),

    # Express
    ("express", "<4.17.3", "CVE-2022-24999", 7.5, "Prototype pollution via qs module", "4.17.3"),

    # Handlebars
    ("handlebars", "<4.7.7", "CVE-2021-23369", 9.8, "Remote code execution via template compilation", "4.7.7"),
    ("handlebars", "<4.6.0", "CVE-2019-19919", 9.8, "Prototype pollution leading to RCE", "4.6.0"),

    # DOMPurify (ironically, the sanitizer)
    ("dompurify", "<2.3.1", "CVE-2021-23648", 6.1, "XSS bypass via mXSS in mutation handler", "2.3.1"),

    # Underscore
    ("underscore", "<1.13.6", "CVE-2021-23358", 7.2, "Arbitrary code execution via template function", "1.13.6"),

    # Socket.IO
    ("socket.io", "<4.4.1", "CVE-2022-21676", 7.5, "Uncontrolled resource consumption", "4.4.1"),

    # Marked (markdown parser)
    ("marked", "<4.0.10", "CVE-2022-21680", 7.5, "ReDoS in inline parsing", "4.0.10"),

    # highlight.js
    ("highlight.js", "<10.4.1", "CVE-2020-26237", 6.5, "Prototype pollution in lang auto-detection", "10.4.1"),

    # Webpack dev server
    ("webpack-dev-server", "<3.1.11", "CVE-2018-14732", 7.5, "Missing origin validation in WebSocket", "3.1.11"),

    # Next.js
    ("next", "<13.4.20", "CVE-2023-46298", 7.5, "Server-Side Request Forgery", "13.4.20"),

    # Apache Struts
    ("struts", "<2.5.33", "CVE-2023-50164", 9.8, "Apache Struts file upload path traversal leading to RCE (S2-066)", "2.5.33"),

    # WordPress
    ("wordpress", "<6.4.2", "CVE-2022-21661", 8.0, "SQL injection in WP_Query / core deserialization gadget", "6.4.2"),

    # PHP (detected from headers)
    ("php", "<8.1.27", "CVE-2024-2756", 6.5, "Cookie bypass via __Host-/__Secure- prefix", "8.1.27"),
    ("php", "<8.0.0", "CVE-2023-0568", 8.1, "Path resolution overflow", "8.0.0"),
]


_LIB_ALIASES: Dict[str, str] = {
    "vue.js": "vue",
    "vuejs": "vue",
    "next.js": "next",
    "nextjs": "next",
    "moment.js": "moment",
    "momentjs": "moment",
    "react.js": "react",
    "reactjs": "react",
    "angular.js": "angular",
    "angularjs": "angular",
    "jquery.js": "jquery",
    "lodash.js": "lodash",
    "underscore.js": "underscore",
    "axios.js": "axios",
    "handlebars.js": "handlebars",
    "bootstrap.js": "bootstrap",
    "socket.io-client": "socket.io",
    "apache http server": "apache",
    "httpd": "apache",
}

_MAX_NVD_QUERIES = 10


def _canonical_lib_name(lib_name: str) -> str:
    """Normalize library name and resolve explicit aliases without loose substring splits."""
    lib_lower = lib_name.lower().strip()
    return _LIB_ALIASES.get(lib_lower, lib_lower)


def _parse_version(v: str) -> Tuple[Tuple[int, ...], str, int, str]:
    """Parse a version string into a comparable (nums, letter_suffix, is_final, prerelease) tuple."""
    raw = v.strip().lstrip("vV")
    base_part = raw.split("+", 1)[0]
    if "-" in base_part:
        ver_part, pre_part = base_part.split("-", 1)
        is_final = 0
    else:
        ver_part, pre_part = base_part, ""
        is_final = 1
    m_suffix = re.match(r"^([\d.]+)([a-zA-Z]+)$", ver_part)
    if m_suffix:
        ver_nums_str, letter_suffix = m_suffix.group(1), m_suffix.group(2).lower()
    else:
        ver_nums_str, letter_suffix = ver_part, ""
    parts = re.findall(r"\d+", ver_nums_str)
    nums = tuple(int(p) for p in parts) if parts else (0,)
    return (nums, letter_suffix, is_final, pre_part.lower())


def _compare_versions(detected: str, target: str) -> Optional[int]:
    """Compare two version strings (-1, 0, +1), honoring pre-releases and letter suffixes."""
    d_clean = detected.strip().lstrip("vV")
    t_clean = target.strip().lstrip("vV")
    try:
        dv = Version(d_clean)
        tv = Version(t_clean)
        if dv < tv:
            return -1
        if dv > tv:
            return 1
        return 0
    except InvalidVersion:
        d_nums, d_let, d_final, d_pre = _parse_version(d_clean)
        t_nums, t_let, t_final, t_pre = _parse_version(t_clean)
        max_len = max(len(d_nums), len(t_nums))
        d_pad = d_nums + (0,) * (max_len - len(d_nums))
        t_pad = t_nums + (0,) * (max_len - len(t_nums))
        d_key = (d_pad, d_let, d_final, d_pre)
        t_key = (t_pad, t_let, t_final, t_pre)
        if d_key < t_key:
            return -1
        if d_key > t_key:
            return 1
        return 0


def _single_version_match(detected: str, constraint: str) -> bool:
    """Check if detected version matches a single constraint like '<3.5.0'."""
    m = re.match(r"([<>=!]+)\s*([0-9][0-9A-Za-z.\-+]*)", constraint.strip())
    if not m:
        return False
    op, target = m.group(1), m.group(2)
    cmp_val = _compare_versions(detected, target)
    if cmp_val is None:
        return False

    if op == "<":
        return cmp_val < 0
    if op == "<=":
        return cmp_val <= 0
    if op == ">":
        return cmp_val > 0
    if op == ">=":
        return cmp_val >= 0
    if op in ("==", "="):
        return cmp_val == 0
    if op == "!=":
        return cmp_val != 0
    return False


def _version_match(detected: str, constraint: str) -> bool:
    """Check if detected version matches single or comma-separated constraints."""
    if not detected or not constraint:
        return False
    parts = [p.strip() for p in constraint.split(",") if p.strip()]
    if not parts:
        return False
    return all(_single_version_match(detected, part) for part in parts)


class CVEScanner(BaseScanner):
    """Maps detected technologies to known CVEs."""

    @property
    def name(self) -> str:
        return "cves"

    @property
    def description(self) -> str:
        return "Maps detected libraries and technologies to known CVEs"

    def scan(self) -> ScanResult:
        start = time.time()

        # Gather detected technologies from the tech scanner results
        techs = self._gather_detected_tech()
        if not techs:
            self._log("No versioned technologies detected to map")
            return self._build_result(start, checked=0, cves_found=0)

        self._log(f"Mapping {len(techs)} detected technologies to CVE database...")

        cve_count = 0
        seen_cves: Set[Tuple[str, str]] = set()
        for lib_name, version in techs.items():
            if not version:
                continue
            matches = self._check_local_db(lib_name, version)
            for cve_id, cvss, desc, fix_ver in matches:
                dedup_key = (cve_id, lib_name.lower())
                if dedup_key in seen_cves:
                    continue
                seen_cves.add(dedup_key)
                cve_count += 1
                sev = (Severity.CRITICAL if cvss >= 9.0 else
                       Severity.HIGH if cvss >= 7.0 else
                       Severity.MEDIUM if cvss >= 4.0 else Severity.LOW)
                self._add_finding(Finding(
                    severity=sev,
                    category="cves",
                    title=f"{cve_id}: {lib_name} {version}",
                    description=f"{desc}. Detected version {version} is vulnerable (fixed in {fix_ver}).",
                    evidence=f"Library: {lib_name} {version}\nCVE: {cve_id}\nCVSS: {cvss}\nFixed in: {fix_ver}",
                    url=self._settings.url,
                    confidence="LIKELY",
                    remediation=f"Upgrade {lib_name} to version {fix_ver} or later.",
                    metadata={
                        "vuln_type": "Known CVE",
                        "library": lib_name,
                        "detected_version": version,
                        "cve_id": cve_id,
                        "cvss_score": cvss,
                        "fix_version": fix_ver,
                        "exploit": f"{lib_name} {version} has known vulnerability {cve_id} (CVSS {cvss}). "
                                   f"Search: 'https://www.exploit-db.com/search?cve={cve_id}' for public exploits. "
                                   f"Description: {desc}",
                        "impact": f"Depends on vulnerability type — CVSS {cvss}. {desc}",
                        "cwe": "CWE-1395",
                        "owasp": "A06:2021 Vulnerable and Outdated Components",
                        "time_to_exploit": "~5-30 minutes (public exploit likely exists)",
                    },
                ))

        # Try NVD API for remaining versioned tech with no local matches
        nvd_queries = 0
        for lib_name, version in techs.items():
            if not version or self._has_local_match(lib_name):
                continue
            if nvd_queries >= _MAX_NVD_QUERIES:
                break
            if nvd_queries > 0:
                time.sleep(max(1.0, float(self._settings.delay or 0.0)))
            nvd_queries += 1

            nvd_cves = self._query_nvd(lib_name, version)
            for cve_id, cvss, desc in nvd_cves[:3]:  # Limit to top 3
                dedup_key = (cve_id, lib_name.lower())
                if dedup_key in seen_cves:
                    continue
                seen_cves.add(dedup_key)
                cve_count += 1
                sev = (Severity.CRITICAL if cvss >= 9.0 else
                       Severity.HIGH if cvss >= 7.0 else
                       Severity.MEDIUM if cvss >= 4.0 else Severity.LOW)
                self._add_finding(Finding(
                    severity=sev,
                    category="cves",
                    title=f"{cve_id}: {lib_name} {version}",
                    description=f"NVD match: {desc[:200]}",
                    evidence=f"Library: {lib_name} {version}\nCVE: {cve_id}\nCVSS: {cvss}",
                    url=self._settings.url,
                    confidence="LIKELY",
                    remediation=f"Review {cve_id} and upgrade {lib_name} if affected.",
                    metadata={
                        "vuln_type": "Known CVE (NVD)",
                        "library": lib_name,
                        "detected_version": version,
                        "fix_version": "",
                        "cve_id": cve_id,
                        "cvss_score": cvss,
                        "exploit": f"Search exploit-db or GitHub for {cve_id} PoC",
                        "impact": desc[:200],
                        "cwe": "CWE-1395",
                        "owasp": "A06:2021 Vulnerable and Outdated Components",
                        "time_to_exploit": "varies",
                    },
                ))

        self._log(f"CVE scan complete: {cve_count} known vulnerabilities found")
        return self._build_result(start, checked=len(techs), cves_found=cve_count)

    @staticmethod
    def _set_tech(techs: Dict[str, str], name: str, ver: str) -> None:
        """Record detected tech version without overwriting an existing non-empty version."""
        key = name.lower().strip()
        if not key:
            return
        if key not in techs or not techs[key]:
            techs[key] = ver.strip()

    def _gather_detected_tech(self) -> Dict[str, str]:
        """Extract versioned technology detections from tech scanner results and headers."""
        techs: Dict[str, str] = {}

        # Check scan results for tech scanner findings from recon
        if self._recon and hasattr(self._recon, 'scan_results'):
            for sr in self._recon.scan_results:
                for finding in sr.findings:
                    if finding.category == "tech":
                        tech_name = finding.metadata.get("technology", "")
                        ver = finding.metadata.get("version", "")
                        if tech_name and ver and ver != "unknown":
                            self._set_tech(techs, tech_name, ver)

        # Parse tech from the downloaded files' response headers
        for f in self._report.files:
            hdrs = getattr(f, "response_headers", None) or {}
            if not isinstance(hdrs, dict):
                continue
            hdrs_lower = {
                str(k).lower(): ("\n".join(str(x) for x in v) if isinstance(v, list) else str(v or ""))
                for k, v in hdrs.items()
            }

            # Server header (extract all product/version tokens)
            server = hdrs_lower.get("server", "")
            if server:
                for m in re.finditer(r'(Apache|nginx|IIS|LiteSpeed|PHP|OpenSSL)[/ ]+([\d.]+[a-zA-Z]?(?:-[\w.]+)?)', server, re.I):
                    self._set_tech(techs, m.group(1), m.group(2))

            # X-Powered-By
            powered = hdrs_lower.get("x-powered-by", "")
            if powered:
                m = re.search(r'PHP/([\d.]+)', powered, re.I)
                if m:
                    self._set_tech(techs, "php", m.group(1))
                m = re.search(r'ASP\.NET|Express', powered, re.I)
                if m:
                    self._set_tech(techs, m.group(0), "")

        # Parse JS library versions from downloaded JavaScript files
        for f in self._report.files:
            if getattr(f, "error", "") or not f.local_path:
                continue
            ct = (getattr(f, "content_type", "") or "").lower()
            if not (f.local_path.lower().endswith((".js", ".mjs", ".cjs")) or "javascript" in ct or "ecmascript" in ct):
                continue
            try:
                with open(f.local_path, "r", encoding="utf-8", errors="ignore") as fh:
                    head = fh.read(5000)  # First 5KB usually has version comments

                # jQuery: /*! jQuery v3.6.0 (avoid "Requires jQuery 1.9.1")
                m = re.search(r'(?<!Requires\s)(?<!requires\s)(?<!needs\s)(?<!with\s)(?<!for\s)\bjQuery(?:[.\-_/@ ]+v?|\s+JavaScript\s+Library\s+v?)([\d.]+)', head)
                if m:
                    self._set_tech(techs, "jquery", m.group(1))

                # Lodash: lodash 4.17.21 / lodash-4.17.15
                _js_dep_lb = r'(?<!Requires\s)(?<!requires\s)(?<!needs\s)(?<!with\s)(?<!for\s)'
                m = re.search(_js_dep_lb + r'\blodash[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "lodash", m.group(1))

                # Angular: angular(?:js)? v1.8.0
                m = re.search(_js_dep_lb + r'\bangular(?:js)?[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "angular", m.group(1))

                # React: react.production.min.js 16.4.0
                m = re.search(_js_dep_lb + r'react[.\-](?:production|development)[.\-]min.*?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "react", m.group(1))

                # Vue: Vue.js v2.6.14 or Vue v3.2.47
                m = re.search(_js_dep_lb + r'\bVue(?:\.js)?[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "vue", m.group(1))

                # Bootstrap: Bootstrap v5.1.3 / bootstrap 3.3.7
                m = re.search(_js_dep_lb + r'\bBootstrap(?!-icons)[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "bootstrap", m.group(1))

                # Moment.js
                m = re.search(_js_dep_lb + r'\bmoment(?:\.js)?[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "moment", m.group(1))

                # Axios
                m = re.search(_js_dep_lb + r'\baxios[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "axios", m.group(1))

                # Handlebars
                m = re.search(_js_dep_lb + r'\bHandlebars[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "handlebars", m.group(1))

                # highlight.js
                m = re.search(_js_dep_lb + r'\bhighlight\.js[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "highlight.js", m.group(1))

                # Socket.IO
                m = re.search(_js_dep_lb + r'socket\.io(?:[- ]client)?[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "socket.io", m.group(1))

                # DOMPurify
                m = re.search(_js_dep_lb + r'\bDOMPurify[.\-_/@ ]+v?([\d.]+)', head, re.I)
                if m:
                    self._set_tech(techs, "dompurify", m.group(1))

            except (OSError, IOError):
                continue

        # Also check package.json if downloaded (including query-hashed package__<hash>.json)
        for f in self._report.files:
            if getattr(f, "error", "") or not f.local_path:
                continue
            basename = os.path.basename(f.local_path).lower()
            if basename != "package.json" and not re.match(r"^package__[0-9a-f]+\.json$", basename):
                continue
            try:
                with open(f.local_path, "r", encoding="utf-8") as fh:
                    pkg = json.loads(fh.read())
                if not isinstance(pkg, dict):
                    continue
                for section in ("dependencies", "devDependencies"):
                    deps = pkg.get(section, {})
                    if not isinstance(deps, dict):
                        continue
                    for name, ver in deps.items():
                        if not isinstance(name, str) or not isinstance(ver, str):
                            continue
                        ver_str = ver.strip()
                        # Reject compound ranges ("||", whitespace-separated bounds), wildcards, or URLs
                        if not ver_str or "||" in ver_str or " " in ver_str or "*" in ver_str:
                            continue
                        if re.search(r"[xX]$", ver_str) or ".x" in ver_str.lower():
                            continue
                        m_ver = re.match(
                            r"^[\^~>=<]*\s*(\d+(?:\.\d+){1,2}(?:-[0-9A-Za-z.\-]+)?)$",
                            ver_str,
                        )
                        if not m_ver:
                            continue
                        # Preserve @scope/pkg identity so scoped impostors (e.g. @evil/lodash)
                        # never alias to unscoped packages in CVE matching.
                        clean_name = name.lower().strip()
                        self._set_tech(techs, clean_name, m_ver.group(1))
            except (OSError, json.JSONDecodeError):
                pass

        return techs

    def _check_local_db(self, lib_name: str, version: str) -> List[Tuple[str, float, str, str]]:
        """Check local CVE database for exact/aliased package matches."""
        results = []
        canonical = _canonical_lib_name(lib_name)
        for pattern, constraint, cve_id, cvss, desc, fix_ver in _KNOWN_CVES:
            if pattern == canonical and _version_match(version, constraint):
                results.append((cve_id, cvss, desc, fix_ver))
        return results

    def _has_local_match(self, lib_name: str) -> bool:
        """Check if a library has any entries in the local DB."""
        canonical = _canonical_lib_name(lib_name)
        return any(p == canonical for p, *_ in _KNOWN_CVES)

    @staticmethod
    def _nvd_cve_matches_version(cve: Dict[str, Any], keyword: str, version: str, desc: str) -> bool:
        """Validate NVD CVE CPE configurations (or description fallback) against keyword/version."""
        kw = _canonical_lib_name(keyword)
        configs = cve.get("configurations") or []
        if not configs:
            # Require product name + version token (word-bounded) when no CPE data is present
            desc_l = desc.lower()
            ver_l = version.lower().lstrip("v")
            return bool(
                re.search(rf"(?<![a-z0-9_]){re.escape(kw)}(?![a-z0-9_])", desc_l)
                and ver_l
                and re.search(rf"(?<![\d.]){re.escape(ver_l)}(?![\d.])", desc_l)
            )

        for cfg in configs:
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable", True):
                        continue
                    criteria = (match.get("criteria") or "").lower()
                    parts = criteria.split(":")
                    product = parts[4] if len(parts) > 4 else ""
                    cpe_ver = parts[5] if len(parts) > 5 else "*"
                    product_tokens = set(re.split(r"[^a-z0-9]+", product))
                    kw_norm = re.sub(r"[^a-z0-9]+", "_", kw).strip("_")
                    if product != kw and product != kw_norm and kw not in product_tokens:
                        continue

                    if cpe_ver not in ("*", "-", ""):
                        if _compare_versions(version, cpe_ver) == 0:
                            return True
                        continue

                    # Check bounded version range fields
                    has_bound = False
                    in_range = True
                    vsi = match.get("versionStartIncluding")
                    vse = match.get("versionStartExcluding")
                    vei = match.get("versionEndIncluding")
                    vee = match.get("versionEndExcluding")
                    if vsi:
                        has_bound = True
                        if not _single_version_match(version, f">={vsi}"):
                            in_range = False
                    if vse:
                        has_bound = True
                        if not _single_version_match(version, f">{vse}"):
                            in_range = False
                    if vei:
                        has_bound = True
                        if not _single_version_match(version, f"<={vei}"):
                            in_range = False
                    if vee:
                        has_bound = True
                        if not _single_version_match(version, f"<{vee}"):
                            in_range = False
                    if has_bound and in_range:
                        return True
        return False

    def _query_nvd(self, keyword: str, version: str) -> List[Tuple[str, float, str]]:
        """Query NVD API for CVEs matching a keyword. Returns [(cve_id, cvss, description)]."""
        if not version:
            return []
        try:
            query = quote(f"{keyword} {version}")
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={query}&resultsPerPage=5"
            req = Request(url, headers={
                "User-Agent": self._settings.user_agent or DEFAULT_USER_AGENT,
                "Accept": "application/json",
            })
            proxy = self._get_proxy()
            timeout = self._settings.timeout
            if proxy:
                opener = build_opener(ProxyHandler({"http": proxy, "https": proxy}))
                resp_ctx = recorded_urlopen(req, opener=opener, timeout=timeout)
            else:
                resp_ctx = recorded_urlopen(req, timeout=timeout)

            with resp_ctx as resp:
                data = json.loads(resp.read(5 * 1024 * 1024).decode("utf-8", errors="ignore"))

            results = []
            for vuln in data.get("vulnerabilities", []):
                cve = vuln.get("cve", {})
                cve_id = cve.get("id", "")
                desc_list = cve.get("descriptions", [])
                desc = next((d["value"] for d in desc_list if d.get("lang") == "en"), "")

                if not self._nvd_cve_matches_version(cve, keyword, version, desc):
                    continue

                # Get CVSS score
                metrics = cve.get("metrics", {})
                cvss = 0.0
                for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    metric_list = metrics.get(metric_key, [])
                    if metric_list:
                        cvss = metric_list[0].get("cvssData", {}).get("baseScore", 0.0)
                        break

                if cve_id and cvss > 0:
                    results.append((cve_id, cvss, desc[:300]))

            return sorted(results, key=lambda x: -x[1])  # Highest CVSS first

        except (URLError, HTTPError, json.JSONDecodeError, Exception):
            return []
