"""
Access-control checks for WebRipper Recon.

Two proof-based checks against discovered, in-scope endpoints:

1. Forwarding-header trust: endpoints answering 401/403 are retried once
   per spoofable forwarding header. VERIFIED only when a retry returns 200
   with a body clearly differing from the baseline denial/login body.
2. SSRF URL-parameter: parameters that accept URLs are pointed only at an
   in-process 127.0.0.1 ephemeral canary listener. VERIFIED only when the
   listener receives the request. External/metadata addresses are never used.
"""

from __future__ import annotations

import asyncio
import difflib
import http.server
import re
import secrets as _secrets
import socketserver
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import aiohttp

from ..localhost_resolver import lab_connector
from yarl import URL
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner, read_body_capped
from .discovery import input_params, is_destructive_path, iter_discovered
from ..models import Finding, ScanResult, Severity

_MAX_HEADER_ENDPOINTS = 20
_MAX_SSRF_PARAMS = 20
_MAX_BODY_BYTES = 200_000
_SSRF_WAIT_SECONDS = 5.0
_URL_PARAMS = frozenset({"url", "uri", "callback", "fetch", "proxy", "redirect", "dest"})
_STATIC_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3", ".webm",
)
_LOGIN_MARKERS = (
    'type="password"', "type='password'", 'name="password"', "name='password'",
    "please log in", "please sign in", "login required", "sign in to continue",
)
_DENIAL_ERROR_MARKERS = (
    "403 forbidden", "401 unauthorized", "404 not found",
    "access denied", "not authorized", "permission denied",
    "page not found", "does not exist", "request blocked",
    "ip address is not authorized",
)


def _forwarding_headers(path: str) -> List[Tuple[str, str]]:
    """One spoofable forwarding header per retry."""
    return [
        ("X-Forwarded-For", "127.0.0.1"),
        ("X-Real-IP", "127.0.0.1"),
        ("X-Original-URL", path or "/"),
        ("X-Rewrite-URL", path or "/"),
    ]


def _looks_like_login(body: str) -> bool:
    low = body.lower()
    return any(marker in low for marker in _LOGIN_MARKERS)


def _looks_like_denial_or_error(body: str) -> bool:
    low = body.lower()
    if re.search(r"<(?:title|h[12])[^>]*>[^<]*(?:403|401|404|forbidden|unauthorized|not found|access denied)", low):
        return True
    if len(low) < 1000 and (
        any(marker in low for marker in _DENIAL_ERROR_MARKERS)
        or low.strip() in ("forbidden", "unauthorized", "not found")
    ):
        return True
    return False


def _body_clearly_differs(baseline: str, retry: str) -> bool:
    """True when retry body is not the baseline denial/login/error page."""
    if not retry.strip():
        return False
    if _looks_like_login(retry) or _looks_like_denial_or_error(retry):
        return False
    norm_base = re.sub(r"\s+", " ", baseline.strip().lower())
    norm_retry = re.sub(r"\s+", " ", retry.strip().lower())
    if norm_base == norm_retry:
        return False
    if not norm_base:
        return True
    ratio = difflib.SequenceMatcher(None, norm_base[:20000], norm_retry[:20000]).ratio()
    return ratio < 0.9


class _CanaryHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    def do_GET(self):
        with self.server.lock:
            self.server.hits.append(self.path)
        body = b"webripper-canary"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class _CanaryServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # socketserver's default listen backlog is 5, but up to
    # _MAX_SSRF_PARAMS probes can fetch the canary near-simultaneously.
    # Under load the accept thread lags and overflow connections are
    # reset before the handler records the hit, silently losing proof.
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass):
        self.hits: List[str] = []
        self.lock = threading.Lock()
        super().__init__(server_address, RequestHandlerClass)


class AccessScanner(BaseScanner):
    """Forwarding-header trust and SSRF canary checks on discovered endpoints."""

    @property
    def name(self) -> str:
        return "access"

    @property
    def description(self) -> str:
        return "Tests forwarding-header trust on denied endpoints and URL parameters against a local canary"

    # -- shared helpers ---------------------------------------------------

    def _effective_delay(self) -> float:
        raw = getattr(self._settings, "delay", 0.0) or getattr(
            self._settings, "rate_limit_delay", 0.0
        )
        try:
            delay = float(raw or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

    def _is_url_in_scope(self, url: str) -> bool:
        """Respect same_origin_only / include_external / multi_targets guards."""
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        allowed: List[str] = []
        target = self._get_target_url()
        if target:
            allowed.append(target)
        for mt in getattr(self._settings, "multi_targets", []) or []:
            if mt:
                allowed.append(mt)
        if not allowed:
            return True
        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        req_netloc = parsed.netloc.lower()
        req_host = (parsed.hostname or "").lower()
        for base in allowed:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if req_netloc == bp.netloc.lower():
                    return True
            else:
                base_host = (bp.hostname or "").lower()
                if base_host and (req_host == base_host or req_host.endswith("." + base_host)):
                    return True
        return False

    def _collect_candidate_urls(self) -> List[str]:
        """Discovered URLs (query strings preserved) from report + recon."""
        target_url = self._get_target_url()
        raw_items: List[object] = []

        for req in getattr(self._report, "captured_requests", None) or []:
            raw_items.append(req.get("url") if isinstance(req, dict) else getattr(req, "url", ""))
        for f in getattr(self._report, "files", None) or []:
            if not getattr(f, "error", ""):
                raw_items.append(getattr(f, "url", ""))
        for p in getattr(self._report, "pages", None) or []:
            raw_items.append(p)
        if target_url:
            raw_items.append(target_url)
        for mt in getattr(self._settings, "multi_targets", []) or []:
            raw_items.append(mt)
        # Discovered endpoints/paths first, prioritized so the header-check
        # cap cannot be flooded by crawled files/pages: known 401/403 and
        # admin/API-shaped paths go first.
        discovered = iter_discovered(self._recon, target_url or "")
        self._discovered = discovered

        def _priority(entry):
            path = entry["path"].lower()
            score = 0
            if entry.get("status_code") in (401, 403):
                score -= 4
            if any(h in path for h in ("/admin", "/internal", "/manage", "/dashboard")):
                score -= 3
            if "/api" in path:
                score -= 2
            if any(h in path for h in ("fetch", "proxy", "redirect", "callback")):
                score -= 1
            return score

        discovered_urls: List[str] = []
        for entry in sorted(discovered, key=_priority):
            discovered_urls.append(entry["url"])
            for form in entry["forms"]:
                action = str(form.get("action") or "")
                if action:
                    discovered_urls.append(action)
        raw_items = discovered_urls + raw_items

        urls: List[str] = []
        seen = set()
        for raw in raw_items:
            if not isinstance(raw, str):
                continue
            u = raw.strip()
            if not u or u.startswith(("//", "data:", "blob:", "javascript:", "ws://", "wss://", "#")):
                continue
            if "${" in u or "{" in u or "}" in u:
                continue
            if u.startswith("/") and target_url:
                u = urljoin(target_url, u)
            u = u.split("#")[0]
            if u in seen or not self._is_url_in_scope(u):
                continue
            if is_destructive_path(u):
                continue
            if urlparse(u).path.lower().endswith(_STATIC_EXTS):
                continue
            seen.add(u)
            urls.append(u)
        return urls

    # -- entry point --------------------------------------------------------

    def scan(self) -> ScanResult:
        start = time.time()
        candidates = self._collect_candidate_urls()
        if not candidates:
            self._log("No in-scope discovered endpoints for access checks")
            return self._build_result(start, target=self._settings.url)
        self._log(f"Access checks on {len(candidates)} discovered endpoints")
        try:
            self._run_coro_sync(self._run_checks(candidates))
        except Exception as exc:
            self._log(f"Access check error: {exc}")
        self._log(f"Access scan complete: {len(self._findings)} findings")
        return self._build_result(
            start,
            target=self._settings.url,
            candidates_count=len(candidates),
        )

    async def _run_checks(self, candidates: List[str]) -> None:
        timeout = aiohttp.ClientTimeout(total=float(getattr(self._settings, "timeout", 30) or 30))
        connector = lab_connector()
        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=self._build_headers(),
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            denied_baselines = await self._check_forwarding_headers(session, candidates)
            await self._check_path_normalization(session, denied_baselines)
            await self._check_ssrf_params(session, candidates)

    async def _fetch(
        self,
        session: aiohttp.ClientSession,
        url: str,
        extra_headers: Optional[Dict[str, str]] = None,
        method: str = "GET",
        data: Optional[Dict[str, str]] = None,
    ) -> Optional[Tuple[int, str]]:
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            async with session.request(
                method, url,
                headers=extra_headers or {},
                data=data,
                proxy=self._get_proxy(),
                allow_redirects=False,
            ) as resp:
                body = (await read_body_capped(resp, _MAX_BODY_BYTES)).decode("utf-8", "ignore")
                return resp.status, body
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return None

    # -- 1. forwarding-header trust -----------------------------------------

    async def _check_forwarding_headers(
        self, session: aiohttp.ClientSession, candidates: List[str]
    ) -> List[Tuple[str, int, str]]:
        # One baseline per unique (netloc, path); query strings kept from first sighting.
        by_path: Dict[Tuple[str, str], str] = {}
        for u in candidates:
            pu = urlparse(u)
            by_path.setdefault((pu.netloc.lower(), pu.path or "/"), u)
        from ..perf_cache import filter_new_candidates_capped
        endpoints = filter_new_candidates_capped(
            self, list(by_path.values()),
            key=lambda u: f"forwarding:{u}",
            cap=_MAX_HEADER_ENDPOINTS)
        denied_baselines: List[Tuple[str, int, str]] = []

        async def _check_one(url: str):
            """Baseline + forwarding retries for one endpoint."""
            baseline = await self._fetch(session, url)
            if baseline is None:
                return None
            base_status, base_body = baseline
            if base_status not in (401, 403):
                return None
            path = urlparse(url).path or "/"
            for header_name, header_value in _forwarding_headers(path):
                retry = await self._fetch(session, url, {header_name: header_value})
                if retry is None:
                    continue
                status, body = retry
                if status != 200 or not _body_clearly_differs(base_body, body):
                    continue
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    confidence="VERIFIED",
                    category="access",
                    title=f"Forwarding-header trust bypass via {header_name}: {path}",
                    description=(
                        f"Endpoint returned {base_status} without headers but 200 with "
                        f"{header_name}: {header_value}, serving a body that differs from "
                        "the baseline denial/login response. The server trusts a "
                        "client-supplied forwarding header for access control."
                    ),
                    evidence=(
                        f"Baseline GET {url} -> {base_status} ({len(base_body)} bytes)\n"
                        f"Retry with {header_name}: {header_value} -> 200 ({len(body)} bytes)\n"
                        f"Retry body excerpt: {body[:200]!r}"
                    ),
                    url=url,
                    remediation=(
                        "Do not base access control on X-Forwarded-For/X-Real-IP/"
                        "X-Original-URL/X-Rewrite-URL unless set by a trusted proxy "
                        "that strips client-supplied values."
                    ),
                    metadata={
                        "cwe": "CWE-290",
                        "owasp": "A01:2021 Broken Access Control",
                        "header": header_name,
                        "header_value": header_value,
                        "baseline_status": base_status,
                        "proof": {
                            "validator": "access_forwarding_header",
                            "verified_at": datetime.now(timezone.utc).isoformat(),
                            "request": {
                                "method": "GET",
                                "url": url,
                                "headers": {header_name: header_value},
                                "verification_type": "differential_forwarding_header",
                            },
                            "response": {
                                "status": status,
                                "baseline_status": base_status,
                                "body_excerpt": body[:200],
                            },
                            "observed_delta": (
                                f"{base_status} without header -> 200 with "
                                f"{header_name}: {header_value}; body differs from baseline."
                            ),
                        },
                    },
                ))
                break  # one verified header per endpoint is proof enough
            return (url, base_status, base_body)

        # Bounded concurrency across endpoints when no operator pacing
        # is set; retries for one endpoint stay sequential.
        delay = self._effective_delay()
        from ..perf_cache import active_probe_concurrency
        workers = active_probe_concurrency(
            self._settings,
            getattr(self._settings, "url", "") or "", default=5)
        if delay > 0 or workers == 1 or len(endpoints) <= 1:
            for url in endpoints:
                denied = await _check_one(url)
                if denied is not None:
                    denied_baselines.append(denied)
        else:
            sem = asyncio.Semaphore(workers)

            async def _bounded(u: str):
                async with sem:
                    return await _check_one(u)

            for denied in await asyncio.gather(
                    *(_bounded(u) for u in endpoints),
                    return_exceptions=True):
                if isinstance(denied, tuple):
                    denied_baselines.append(denied)

        return denied_baselines

    # -- 1b. path-normalization ACL bypass ----------------------------------

    @staticmethod
    def _path_normalization_variants(path: str) -> List[str]:
        """Generate bounded read-only path normalization variants for a denied path."""
        if not path or path == "/":
            return []
        variants: List[str] = []
        if path.endswith("/"):
            variants.append(path.rstrip("/") or "/")
        else:
            variants.append(path + "/")
        trimmed = path.lstrip("/")
        if trimmed:
            variants.append(f"/%2e/{trimmed}")
            if not path.endswith("/"):
                variants.append(f"{path};.js")
            segs = trimmed.split("/")
            last = segs[-1]
            if last and last[0].isalpha():
                flipped = last[0].swapcase() + last[1:]
                if flipped != last:
                    variants.append("/" + "/".join(segs[:-1] + [flipped]))
        return variants

    async def _check_path_normalization(
        self,
        session: aiohttp.ClientSession,
        denied_baselines: List[Tuple[str, int, str]],
    ) -> None:
        """Probe denied (401/403) endpoints with read-only path normalization variants.

        Reuses baselines from forwarding-header check (zero duplicate baseline GETs)
        and compares against a per-origin random-path negative control to reject SPA fallbacks.
        """
        if not denied_baselines:
            return
        random_controls: Dict[str, Tuple[int, str]] = {}

        for url, base_status, base_body in denied_baselines:
            parsed = urlparse(url)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            path = parsed.path or "/"
            variants = self._path_normalization_variants(path)
            if not variants:
                continue

            for variant_path in variants:
                variant_url = f"{origin}{variant_path}"
                if parsed.query:
                    variant_url = f"{variant_url}?{parsed.query}"
                delay = self._effective_delay()
                if delay > 0:
                    await asyncio.sleep(delay)
                try:
                    async with session.get(
                        URL(variant_url, encoded=True),
                        proxy=self._get_proxy(),
                        allow_redirects=False,
                    ) as resp:
                        body = (await read_body_capped(resp, _MAX_BODY_BYTES)).decode("utf-8", "ignore")
                        status = resp.status
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                    continue

                if status != 200 or not _body_clearly_differs(base_body, body):
                    continue

                if origin not in random_controls:
                    ctrl_url = f"{origin}/wr-acl-ctrl-{_secrets.token_hex(6)}"
                    ctrl = await self._fetch(session, ctrl_url)
                    random_controls[origin] = ctrl if ctrl is not None else (0, "")
                ctrl_status, ctrl_body = random_controls[origin]
                if ctrl_status == 200:
                    sim = difflib.SequenceMatcher(
                        None, ctrl_body[:4000].lower(), body[:4000].lower()
                    ).ratio()
                    if sim >= 0.80:
                        continue

                quote = body.strip().splitlines()[0][:200] if body.strip() else ""
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    confidence="VERIFIED",
                    category="access",
                    title=f"Path-normalization ACL bypass on {path} via {variant_path}",
                    description=(
                        f"Endpoint {path} returned {base_status}, but the normalized variant "
                        f"{variant_path} returned 200 with content distinct from both the denial "
                        "page and a random-path negative control."
                    ),
                    evidence=quote,
                    url=variant_url,
                    remediation=(
                        "Normalize and canonicalize request paths consistently across reverse proxies, "
                        "routers, and authorization middleware before evaluating access-control rules."
                    ),
                    metadata={
                        "cwe": "CWE-288",
                        "owasp": "A01:2021 Broken Access Control",
                        "baseline_status": base_status,
                        "variant_path": variant_path,
                        "proof_attached": True,
                        "evidence_quote": quote,
                        "proof": {
                            "validator": "access_path_normalization",
                            "verified_at": datetime.now(timezone.utc).isoformat(),
                            "request": {
                                "method": "GET",
                                "url": variant_url,
                                "verification_type": "differential_path_normalization",
                            },
                            "response": {
                                "status": status,
                                "baseline_status": base_status,
                                "body_snippet": body[:500],
                            },
                            "captured_response": {"body": body[:2000]},
                            "evidence_quote": quote,
                            "observed_delta": (
                                f"{path} returned {base_status}; {variant_path} returned 200 "
                                f"(random control status={ctrl_status})"
                            ),
                            "negative_control": {
                                "baseline_status": base_status,
                                "random_path_status": ctrl_status,
                            },
                        },
                    },
                ))
                break

    # -- 2. SSRF URL-parameter canary ----------------------------------------

    async def _check_ssrf_params(
        self, session: aiohttp.ClientSession, candidates: List[str]
    ) -> None:
        # (url, param, method, form_fields_or_None)
        targets: List[Tuple[str, str, str, Optional[Dict[str, str]]]] = []
        seen = set()

        def _add(url: str, param: str, method: str = "GET",
                 fields: Optional[Dict[str, str]] = None) -> None:
            if param.lower() not in _URL_PARAMS or not self._is_url_in_scope(url):
                return
            pu = urlparse(url)
            dedup = (pu.netloc.lower(), pu.path, param.lower(), method)
            if dedup in seen:
                return
            seen.add(dedup)
            targets.append((url, param, method, fields))

        for u in candidates:
            parsed = urlparse(u)
            for key, _value in parse_qsl(parsed.query, keep_blank_values=True):
                _add(u, key)
            # Path-implied URL param (e.g. /fetch -> url) even with no query.
            segments = {seg.lower() for seg in parsed.path.split("/") if seg}
            if segments & {"fetch", "proxy", "redirect", "callback"}:
                _add(u, "url")

        # Bounded path hypotheses: fetch-like endpoints often answer 400 to
        # a bare probe (no url param) and never become discovery findings.
        target_url = self._get_target_url()
        if target_url:
            for hyp_path in ("/fetch", "/proxy", "/redirect", "/callback",
                             "/api/fetch", "/api/proxy"):
                _add(urljoin(target_url, hyp_path), "url")

        # Discovery metadata: inferred/observed input params and forms.
        for entry in getattr(self, "_discovered", []) or []:
            for name in input_params(entry):
                _add(entry["url"], name)
            for form in entry["forms"]:
                action = str(form.get("action") or entry["url"])
                if action.startswith("/") and self._get_target_url():
                    action = urljoin(self._get_target_url(), action)
                method = str(form.get("method") or "GET").upper()
                fields: Dict[str, str] = {}
                for fld in form.get("fields") or []:
                    if isinstance(fld, dict) and fld.get("name") and not fld.get("disabled"):
                        fields[str(fld["name"])] = str(fld.get("value") or "")
                for name in fields:
                    if method == "GET":
                        _add(action, name)
                    else:
                        _add(action, name, method=method, fields=dict(fields))
        from ..perf_cache import filter_new_candidates_capped
        targets = filter_new_candidates_capped(
            self, targets,
            key=lambda t: f"ssrf:{t[2]}:{t[0]}|{t[1]}",
            cap=_MAX_SSRF_PARAMS)
        if not targets:
            return

        server = _CanaryServer(("127.0.0.1", 0), _CanaryHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Send all probes first, then one shared canary wait, so
            # non-fetching params cost one wait total, not one each.
            probes = []
            probe_statuses = []

            async def _send(url, param, method, form_fields):
                token = _secrets.token_hex(8)
                canary_url = f"http://127.0.0.1:{port}/wrcanary/{token}"
                parsed = urlparse(url)
                if form_fields is not None:
                    probe_url = url
                    data = dict(form_fields)
                    data[param] = canary_url
                    resp = await self._fetch(
                        session, probe_url, method=method, data=data)
                else:
                    pairs = [
                        (k, canary_url if k == param else v)
                        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                    ]
                    if param not in [k for k, _ in pairs]:
                        pairs.append((param, canary_url))
                    probe_url = urlunparse(parsed._replace(query=urlencode(pairs)))
                    resp = await self._fetch(session, probe_url)
                if resp is None:
                    # Transport failure (reset/refused/timeout): a single
                    # dropped connection under load must not void the
                    # probe. Retry once with the same token; a duplicate
                    # fetch is harmless (one finding per probe).
                    await asyncio.sleep(0.2)
                    if form_fields is not None:
                        resp = await self._fetch(
                            session, probe_url, method=method, data=data)
                    else:
                        resp = await self._fetch(session, probe_url)
                return (url, param, method, probe_url, token, parsed), \
                    (resp[0] if resp else 0)

            if self._effective_delay() > 0 or len(targets) <= 1:
                for target in targets:
                    probe, status = await _send(*target)
                    probes.append(probe)
                    probe_statuses.append(status)
            else:
                for probe, status in await asyncio.gather(
                        *(_send(*target) for target in targets)):
                    probes.append(probe)
                    probe_statuses.append(status)
            # Early termination: every probe endpoint answered
            # 404/405/410 -- no handler exists to fetch the canary,
            # synchronously or asynchronously, so the shared wait
            # can only burn wall time. Any live (or unreachable)
            # probe keeps the full wait for async fetchers.
            if probes and all(s in (404, 405, 410)
                               for s in probe_statuses):
                return
            # Only live probes can fetch: dead hypotheses (404/405/410)
            # never hit the canary, so waiting for *every* probe token
            # always burned the full wait even after proof arrived.
            live_tokens = [probe[4] for probe, status
                           in zip(probes, probe_statuses)
                           if status not in (404, 405, 410)]
            deadline = time.monotonic() + _SSRF_WAIT_SECONDS
            while time.monotonic() < deadline:
                with server.lock:
                    hits = list(server.hits)
                if live_tokens and all(
                        any(tok in h for h in hits) for tok in live_tokens):
                    break
                await asyncio.sleep(0.1)
            with server.lock:
                hits = list(server.hits)
            for url, param, method, probe_url, token, parsed in probes:
                if not any(token in h for h in hits):
                    continue
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    confidence="VERIFIED",
                    category="access",
                    title=f"SSRF via '{param}' parameter: {parsed.path or '/'}",
                    description=(
                        f"Server fetched an attacker-supplied URL from the '{param}' "
                        "parameter: the in-process 127.0.0.1 canary listener received "
                        "a request bearing the unique probe token."
                    ),
                    evidence=(
                        f"Probe GET {probe_url}\n"
                        f"Canary listener 127.0.0.1:{port} received /wrcanary/{token}"
                    ),
                    url=url,
                    remediation=(
                        "Validate and allowlist outbound URLs server-side; block "
                        "private/loopback destinations and resolve DNS before fetching."
                    ),
                    metadata={
                        "cwe": "CWE-918",
                        "owasp": "A10:2021 SSRF",
                        "parameter": param,
                        "proof": {
                            "validator": "access_ssrf_canary",
                            "verified_at": datetime.now(timezone.utc).isoformat(),
                            "request": {
                                "method": method,
                                "url": probe_url,
                                "verification_type": "local_canary_listener",
                            },
                            "response": {
                                "canary_hit": f"/wrcanary/{token}",
                                "canary_listener": f"127.0.0.1:{port}",
                            },
                            "observed_delta": (
                                "Canary listener received a request with the unique "
                                "token supplied only via the target parameter."
                            ),
                        },
                    },
                ))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
