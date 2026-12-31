"""
Base scanner interface for WebRipper Recon.

All scanner modules inherit from BaseScanner and implement the scan() method.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import ipaddress
import time
from abc import ABC, abstractmethod
from typing import Any, Callable, Coroutine, List, Optional, TypeVar

from ..models import (
    Anomaly,
    Finding,
    ProgressEvent,
    EventType,
    RipReport,
    RipperSettings,
    ScanResult,
)


_MULTI_PART_TLDS = frozenset({
    "co.uk", "gov.uk", "ac.uk", "org.uk", "net.uk", "me.uk", "ltd.uk",
    "com.au", "gov.au", "edu.au", "org.au", "net.au",
    "co.nz", "govt.nz", "ac.nz", "org.nz",
    "com.br", "gov.br", "edu.br", "org.br",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "co.in", "gov.in", "edu.in", "org.in", "net.in",
    "co.za", "gov.za", "edu.za", "org.za",
    "qc.ca", "gc.ca",
})


def extract_base_domain(hostname: str) -> str:
    """Robust apex domain extractor aware of multi-part ccTLDs and IP addresses."""
    if not hostname:
        return ""
    clean_host = hostname.strip().lower()
    if clean_host.startswith("[") and "]" in clean_host:
        clean_host = clean_host[1:clean_host.index("]")]
    else:
        # Try IP address directly first (handles IPv6 literals like ::1 and 2001:db8::1)
        try:
            ipaddress.ip_address(clean_host)
            return clean_host
        except ValueError:
            pass
        if clean_host.count(":") == 1:
            clean_host = clean_host.split(":", 1)[0]

    clean_host = clean_host.strip(".")
    if not clean_host:
        return ""

    try:
        ipaddress.ip_address(clean_host)
        return clean_host
    except ValueError:
        pass

    parts = clean_host.split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    two_part = f"{parts[-2]}.{parts[-1]}"
    if two_part in _MULTI_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def read_body_capped(resp: Any, max_bytes: int) -> bytes:
    """Read a response body to EOF, bounded at ``max_bytes``.

    ``resp.content.read(n)`` returns one buffered chunk, not n
    bytes, so single-read call sites truncated bodies wherever TCP
    chunking split them -- discovery nondeterminism (forms late in
    a page found only sometimes). Iterate chunks instead.
    """
    chunks: List[bytes] = []
    total = 0
    async for chunk in resp.content.iter_chunked(65536):
        chunks.append(chunk)
        total += len(chunk)
        if total >= max_bytes:
            break
    return b"".join(chunks)[:max_bytes]


class BaseScanner(ABC):
    """Abstract base class for all scanner modules.

    Subclasses must implement:
        - name: str property
        - description: str property
        - scan(): performs the analysis and returns a ScanResult
    """

    def __init__(
        self,
        rip_report: RipReport,
        settings: RipperSettings,
        progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
        recon: Optional[Any] = None,
    ) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon
        self._findings: List[Finding] = []
        self._anomalies: List[Anomaly] = []
        self._anomaly_keys: set = set()
        self._ua_index = 0
        # Seeded multi-URL shared cache, attached by the worker only in
        # seeded mode (None = single-target, behaviour unchanged).
        self._perf_cache = None

    @property
    @abstractmethod
    def name(self) -> str:
        """Short scanner identifier (e.g. 'secrets', 'headers')."""
        ...

    @property
    @abstractmethod
    def description(self) -> str:
        """Human-readable description of what this scanner checks."""
        ...

    @abstractmethod
    def scan(self) -> ScanResult:
        """Run the scan and return a ScanResult."""
        ...

    # ------------------------------------------------------------------
    # Helpers available to all scanners
    # ------------------------------------------------------------------

    def _add_finding(self, finding: Finding) -> None:
        """Record a finding and emit a progress event."""
        auth_ctx = (getattr(self._settings, "auth_context_name", "") or "").strip()
        if auth_ctx:
            if finding.metadata is None:
                finding.metadata = {}
            finding.metadata.setdefault("auth_context", auth_ctx)
        self._findings.append(finding)
        self._callback(ProgressEvent(
            event_type=EventType.SCAN_FINDING,
            message=f"[{finding.severity.value}] {finding.title}",
            finding=finding,
        ))

    def _log(self, message: str) -> None:
        """Emit a scan progress log message."""
        self._callback(ProgressEvent(
            event_type=EventType.SCAN_PROGRESS,
            message=f"[{self.name.upper()}] {message}",
        ))

    def _record_response_anomalies(
        self,
        status: int,
        body: Any = "",
        url: str = "",
        metadata: Optional[dict] = None,
    ) -> List[Anomaly]:
        """Classify and record operational anomalies (5xx / stack trace), never as findings."""
        from ..anomalies import classify_response_anomaly
        recorded: List[Anomaly] = []
        for anom in classify_response_anomaly(
            status=status,
            body=body,
            url=url,
            scanner=self.name,
            metadata=metadata,
        ):
            key = (anom.kind, anom.url, int(anom.status_code or 0), anom.signature)
            if key not in self._anomaly_keys:
                self._anomaly_keys.add(key)
                self._anomalies.append(anom)
                recorded.append(anom)
        return recorded

    def _build_result(self, start_time: float, **metadata) -> ScanResult:
        """Build the final ScanResult from accumulated findings."""
        return ScanResult(
            scanner_name=self.name,
            description=self.description,
            scan_time=time.time() - start_time,
            findings=list(self._findings),
            metadata=metadata,
            anomalies=list(self._anomalies),
        )

    def _get_downloaded_files(self, extensions: tuple = ()) -> list:
        """Get FileResult entries that were successfully downloaded.

        Args:
            extensions: If provided, filter to files matching these extensions.
                        e.g. ('.js', '.mjs', '.cjs')
        """
        results = []
        files = getattr(self._report, "files", None) or getattr(self._report, "downloaded_files", None) or []
        for f in files:
            if getattr(f, "error", "") or not getattr(f, "local_path", ""):
                continue
            if extensions:
                lower = f.local_path.lower()
                if not any(lower.endswith(ext) for ext in extensions):
                    continue
            results.append(f)
        return results

    def _build_headers(self) -> dict:
        """Build HTTP headers with auth cookies/tokens and custom headers.

        All scanners that make HTTP requests MUST use this method
        to ensure consistent authentication across the scanning pipeline.
        """
        headers: dict = {}
        custom_ua: Optional[str] = None
        if self._settings.custom_headers:
            for k, v in self._settings.custom_headers.items():
                kl = k.lower()
                if kl == "user-agent":
                    custom_ua = v
                    continue
                for existing in [ek for ek in headers if ek.lower() == kl]:
                    headers.pop(existing, None)
                headers[k] = v

        if custom_ua:
            headers["User-Agent"] = custom_ua
        elif getattr(self._settings, "ua_rotation", False):
            from ..noise import resolve_noise_profile
            profile = resolve_noise_profile(
                getattr(self._settings, "noise_profile", "normal") or "normal",
                ua_rotation=True)
            headers["User-Agent"] = profile.user_agent_for(
                self._ua_index, self._settings.user_agent)
            self._ua_index += 1
        else:
            headers["User-Agent"] = self._settings.user_agent

        # Inject authentication
        def _clean_cookie_val(raw: str) -> str:
            cleaned = (raw or "").strip()
            if cleaned.lower().startswith("cookie:"):
                cleaned = cleaned.split(":", 1)[1].strip()
            parts = [p.strip() for p in cleaned.split(";") if p.strip()]
            return "; ".join(parts)

        cookie_parts = []
        for k in list(headers.keys()):
            if k.lower() == "cookie":
                val = headers.pop(k)
                cleaned = _clean_cookie_val(str(val or ""))
                if cleaned:
                    cookie_parts.append(cleaned)
        if getattr(self._settings, "custom_cookies", ""):
            cleaned = _clean_cookie_val(self._settings.custom_cookies)
            if cleaned:
                cookie_parts.append(cleaned)
        if getattr(self._settings, "auth_cookie", ""):
            cleaned = _clean_cookie_val(self._settings.auth_cookie)
            if cleaned:
                cookie_parts.append(cleaned)
        if cookie_parts:
            headers["Cookie"] = "; ".join(cookie_parts)
        raw_tok = (getattr(self._settings, "auth_token", "") or "").strip()
        if raw_tok.lower().startswith("cookie:"):
            # Legacy form-login session stored in the token slot.
            cookie_val = _clean_cookie_val(raw_tok)
            if cookie_val and cookie_val not in cookie_parts:
                headers["Cookie"] = "; ".join(cookie_parts + [cookie_val])
            raw_tok = ""
        if raw_tok:
            for k in list(headers.keys()):
                if k.lower() == "authorization":
                    headers.pop(k)
            if raw_tok.lower().startswith("bearer "):
                raw_tok = raw_tok[7:].strip()
            if raw_tok:
                headers["Authorization"] = f"Bearer {raw_tok}"
        return headers

    def _paced_delay(self) -> float:
        """Profile delay with bounded jitter (never under operator floor)."""
        from ..noise import resolve_noise_profile
        profile = resolve_noise_profile(
            getattr(self._settings, "noise_profile", "normal") or "normal",
            ua_rotation=bool(getattr(self._settings, "ua_rotation", False)))
        return profile.paced_delay(
            getattr(self._settings, "delay", 0.0) or 0.0)

    def _get_proxy(self) -> str | None:
        """Return proxy URL if configured, else None."""
        return self._settings.proxy or None

    def _get_target_url(self) -> str:
        """Return the target URL from settings."""
        return self._settings.url

    def _run_coro_sync(self, coro: Coroutine[Any, Any, _T]) -> _T:
        """Safely execute an async coroutine from synchronous scanner code.

        Avoids clobbering/closing any existing thread event loop and falls back
        to a worker thread when invoked inside an active running event loop.
        """
        return run_coro_sync(coro)


_T = TypeVar("_T")


def run_coro_sync(coro: Coroutine[Any, Any, _T]) -> _T:
    """Run an async coroutine synchronously without leaking or clobbering loops."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
