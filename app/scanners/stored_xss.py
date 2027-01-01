"""
Permanent / Stored XSS rescan module for WebRipper Recon.

After a scan submits stored-content probes (e.g. POST/PUT/PATCH form or JSON
XSS payloads containing unique canaries), this module revisits candidate pages
where submitted content may render using clean GET requests and reports stored
XSS ONLY on exact, verbatim, case-sensitive canary presence in a later response.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import aiohttp

from ..localhost_resolver import lab_connector

from ..models import (
    Finding,
    ProgressEvent,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from ..ledger import aiohttp_trace_configs
from .base import BaseScanner


_MAX_RENDER_PAGES = 140
_STATIC_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf",
    ".eot", ".otf", ".map", ".mp4", ".webm", ".mp3", ".wav", ".pdf",
    ".zip", ".gz", ".tar",
)
_HTML_ENCODED_MARKERS = ("&lt;", "&#60;", "&#x3c;", "\\u003c", "\\x3c")


def _origin_of(url: str) -> str:
    try:
        parsed = urlparse(url or "")
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https") or not parsed.netloc:
            return ""
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    return f"{scheme}://{netloc}"


def _is_in_scope(url: str, settings: RipperSettings) -> bool:
    parsed = urlparse(url or "")
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.netloc:
        return False
    if getattr(settings, "include_external", False):
        return True
    target = getattr(settings, "url", "") or ""
    allowed = [target] + [u for u in (getattr(settings, "multi_targets", None) or []) if u]
    allowed = [a for a in allowed if a]
    if not allowed:
        return True
    req_origin = _origin_of(url)
    req_host = (parsed.hostname or "").lower()
    same_origin = bool(getattr(settings, "same_origin_only", True))
    for base in allowed:
        bp = urlparse(base)
        if not bp.netloc:
            continue
        if same_origin:
            if req_origin and req_origin == _origin_of(base):
                return True
        else:
            bh = (bp.hostname or "").lower()
            if bh and (req_host == bh or req_host.endswith("." + bh)):
                return True
    return False


def _is_renderable_url(url: str) -> bool:
    parsed = urlparse(url or "")
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.netloc:
        return False
    path_lower = (parsed.path or "").lower()
    return not any(path_lower.endswith(ext) for ext in _STATIC_EXTENSIONS)


def collect_render_pages(
    probes: List[Dict[str, Any]],
    rip_report: Optional[RipReport],
    settings: RipperSettings,
    extra_pages: Optional[List[str]] = None,
    max_pages: int = _MAX_RENDER_PAGES,
) -> List[str]:
    """Build a prioritized, deduplicated list of in-scope GET URLs where stored content may render."""
    candidates: List[str] = []
    seen: Set[str] = set()

    def _add(raw_url: str) -> None:
        if not raw_url or len(candidates) >= max_pages:
            return
        url = str(raw_url).strip()
        if url.startswith("/") and settings.url:
            url = urljoin(settings.url, url)
        # Strip fragment only; preserve query strings that select views/pages
        url = url.split("#", 1)[0]
        if url in seen:
            return
        if not _is_renderable_url(url):
            return
        if not _is_in_scope(url, settings):
            return
        seen.add(url)
        candidates.append(url)

    # 1. Explicit render pages passed by caller
    for u in extra_pages or []:
        _add(u)

    # 2. Same-origin redirect destinations from stored-content submissions
    for p in probes:
        _add(str(p.get("redirect_url") or ""))
        for hint in p.get("render_urls") or []:
            _add(str(hint or ""))

    # 3. Submission URLs themselves (revisited via GET). Probes
    # whose submit response already carried the canary render
    # first: persistent endpoints answer with the stored content,
    # reflected-only ones are likelier to be noise under the cap.
    for p in sorted(probes, key=lambda p: not p.get(
            "submit_body_had_canary")):
        _add(str(p.get("submit_url") or ""))

    # 4. Crawled pages from RipReport
    if rip_report is not None:
        for page_url in getattr(rip_report, "pages", None) or []:
            _add(str(page_url or ""))
        for fr in getattr(rip_report, "files", None) or []:
            if getattr(fr, "error", ""):
                continue
            ct = str(getattr(fr, "content_type", "") or "").lower()
            if ct and not any(t in ct for t in ("html", "xhtml", "xml", "svg")):
                continue
            _add(str(getattr(fr, "url", "") or ""))

    # 5. Primary target URL
    if settings.url:
        _add(settings.url)

    return candidates


def _is_payload_html_encoded(body: str, canary: str, payload: str) -> bool:
    """Return True when an HTML-tag payload only appears HTML-escaped around *canary*."""
    if not payload or ("<" not in payload and ">" not in payload):
        return False
    # If the full raw payload is present verbatim, it was NOT encoded
    if payload in body:
        return False
    idx = body.find(canary)
    if idx < 0:
        return False
    prefix = body[max(0, idx - 80):idx].lower()
    return any(marker in prefix for marker in _HTML_ENCODED_MARKERS)


class StoredXSSRescanner(BaseScanner):
    """Revisits candidate render pages to verify verbatim stored-XSS canary persistence."""

    def __init__(
        self,
        rip_report: RipReport,
        settings: RipperSettings,
        progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
        probes: Optional[List[Dict[str, Any]]] = None,
        render_pages: Optional[List[str]] = None,
        recon: Optional[ReconReport] = None,
    ) -> None:
        super().__init__(rip_report, settings, progress_callback, recon=recon)
        self._probes: List[Dict[str, Any]] = list(probes or [])
        self._render_pages: Optional[List[str]] = list(render_pages) if render_pages is not None else None
        self._requests_sent = 0
        self._pages_revisited = 0

    @property
    def name(self) -> str:
        return "stored_xss"

    @property
    def description(self) -> str:
        return "Permanent/Stored XSS rescan revisiting render pages for verbatim canary presence"

    def scan(self) -> ScanResult:
        start = time.time()
        valid_probes = [
            p for p in self._probes
            if isinstance(p, dict) and str(p.get("canary") or "").strip()
        ]
        if not valid_probes:
            return self._build_result(
                start,
                probes_checked=0,
                pages_revisited=0,
                requests_sent=0,
            )

        pages = collect_render_pages(
            valid_probes,
            self._report,
            self._settings,
            extra_pages=self._render_pages,
        )
        if not pages:
            self._log("No in-scope render pages available for stored-XSS rescan")
            return self._build_result(
                start,
                probes_checked=len(valid_probes),
                pages_revisited=0,
                requests_sent=0,
            )

        self._log(
            f"Revisiting {len(pages)} page(s) to check {len(valid_probes)} stored-content canary probe(s)"
        )
        try:
            self._run_coro_sync(self._rescan_async(valid_probes, pages))
        except Exception as exc:
            self._log(f"Stored-XSS rescan error: {exc}")

        self._log(
            f"Stored-XSS rescan complete: {len(self._findings)} finding(s) across "
            f"{self._pages_revisited} revisited page(s)"
        )
        return self._build_result(
            start,
            probes_checked=len(valid_probes),
            pages_revisited=self._pages_revisited,
            requests_sent=self._requests_sent,
        )

    async def _rescan_async(
        self,
        probes: List[Dict[str, Any]],
        pages: List[str],
    ) -> None:
        timeout = aiohttp.ClientTimeout(total=min(max(float(getattr(self._settings, "timeout", 10) or 10), 1.0), 30.0))
        connector = lab_connector()
        headers = self._build_headers()
        proxy = self._get_proxy()
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        if not delay and getattr(self._settings, "rate_limit_delay", None):
            delay = float(self._settings.rate_limit_delay or 0.0)

        reported_keys: Set[tuple] = set()

        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            for page_url in pages:
                if delay > 0:
                    await asyncio.sleep(delay)
                try:
                    self._requests_sent += 1
                    async with session.get(page_url, allow_redirects=True, proxy=proxy) as resp:
                        body = await resp.text(errors="ignore")
                        status = resp.status
                        resp_headers = dict(resp.headers.items())
                        final_url = str(resp.url)
                        self._pages_revisited += 1
                except (aiohttp.ClientError, asyncio.TimeoutError):
                    continue

                self._record_response_anomalies(
                    status=status,
                    body=body,
                    url=page_url,
                    metadata={"phase": "stored_xss_rescan"},
                )

                if status < 200 or status >= 400 or not body:
                    continue

                for probe in probes:
                    canary = str(probe.get("canary") or "")
                    if not canary:
                        continue
                    # Strict exact, case-sensitive verbatim presence check
                    if canary not in body:
                        continue

                    payload = str(probe.get("payload") or canary)
                    if _is_payload_html_encoded(body, canary, payload):
                        continue

                    submit_url = str(probe.get("submit_url") or "")
                    param = str(probe.get("parameter") or "")
                    key = (canary, submit_url, param, page_url)
                    if key in reported_keys:
                        continue
                    reported_keys.add(key)

                    idx = body.find(canary)
                    snippet = body[max(0, idx - 120):min(len(body), idx + len(canary) + 120)]
                    verbatim_evidence = payload if payload in body else canary
                    render_path = urlparse(page_url).path or "/"
                    submit_path = urlparse(submit_url).path or "/"

                    self._add_finding(Finding(
                        severity=Severity.HIGH,
                        category="vulns",
                        title=f"Stored XSS: {param or 'input'} @ {submit_path} -> {render_path}",
                        description=(
                            f"Permanent/Stored XSS detected. Unique canary '{canary}' submitted via "
                            f"{probe.get('method', 'POST')} to '{submit_url}' appeared verbatim in a "
                            f"subsequent GET response from '{page_url}'."
                        ),
                        evidence=verbatim_evidence,
                        url=page_url,
                        confidence="LIKELY",
                        remediation=(
                            "Sanitize and context-encode all stored user input on output. "
                            "Apply a strict Content-Security-Policy header and validate inputs server-side."
                        ),
                        metadata={
                            "vuln_type": "Stored XSS",
                            "stored_xss": True,
                            "state_changing": True,
                            "canary": canary,
                            "payload": payload,
                            "parameter": param,
                            "method": str(probe.get("method") or "POST"),
                            "submit_url": submit_url,
                            "render_url": page_url,
                            "final_render_url": final_url,
                            "render_status": status,
                            "evidence_quote": verbatim_evidence,
                            "body_snippet": snippet,
                            "response_headers": resp_headers,
                            "cwe": "CWE-79",
                            "owasp": "A03:2021 Injection",
                        },
                    ))


def collect_stored_probes_from_results(scan_results: List[ScanResult]) -> List[Dict[str, Any]]:
    """Aggregate stored-content probe records from completed ScanResults."""
    probes: List[Dict[str, Any]] = []
    for sr in scan_results:
        meta = getattr(sr, "metadata", None)
        if not isinstance(meta, dict):
            continue
        raw = meta.get("stored_probes")
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict) and item.get("canary"):
                    probes.append(item)
    return probes


def rescan_stored_xss(
    probes: List[Dict[str, Any]],
    rip_report: RipReport,
    settings: RipperSettings,
    render_pages: Optional[List[str]] = None,
    progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
) -> ScanResult:
    """Convenience helper to run a permanent-XSS rescan over *probes*."""
    scanner = StoredXSSRescanner(
        rip_report=rip_report,
        settings=settings,
        progress_callback=progress_callback,
        probes=probes,
        render_pages=render_pages,
    )
    return scanner.scan()
