"""
Web asset extraction engine for WebRipper Recon 6.5.

Implements the full extraction pipeline:
  1. Fetch root HTML (+ recursive crawling with depth control)
  2. Parse HTML for asset URLs (tags, attributes, srcset, meta)
  3. Scan inline <script> blocks for module imports, fetches, asset URLs
  4. Scan inline <style> blocks for url() and @import references
  5. Probe well-known paths (robots.txt, manifest.json, etc.)
  6. Deep-scan discovered JS/CSS files for additional URLs
  7. Parse source maps and save embedded sourcesContent
  8. Dynamic browser capture via Playwright (optional)
  9. Deduplicate & filter discovered URLs
  10. Download all assets concurrently with progress reporting
  11. Write report.json
"""

from __future__ import annotations

import asyncio
import collections
import hashlib
import json
import logging
import os
import posixpath
import re
import ssl
import threading
import time
import urllib.robotparser
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import (
    parse_qs,
    unquote,
    urlencode,
    urljoin,
    urlparse,
    urlunparse,
)

import aiohttp

from . import DEFAULT_USER_AGENT
from .localhost_resolver import lab_connector
from .ledger import aiohttp_trace_configs
from .urlutil import clean_extracted_url
from bs4 import BeautifulSoup

from .models import (
    EventType,
    FileResult,
    ProgressEvent,
    RipperSettings,
    RipReport,
    _format_size,
    resolve_output_dir,
)
from .stealth import (
    STEALTH_CHROMIUM_ARGS,
    STEALTH_INIT_SCRIPT,
    AutoThrottle,
    NetworkRecorder,
    generate_browser_headers,
    get_stealth_profile,
    is_ad_or_tracker,
    parse_retry_after,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------


_RE_SITEMAP_LOC = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.IGNORECASE | re.DOTALL)
_MAX_SITEMAP_URLS = 5000
_MAX_SITEMAP_DEPTH = 2


def parse_sitemap_xml(text: str) -> Tuple[List[str], List[str]]:
    """Parse sitemap XML into (page_urls, child_sitemap_urls).

    Regex-only <loc> extraction (no XML parser, so no XXE surface).
    A <sitemapindex> yields child sitemaps; a <urlset> yields pages.
    """
    import html as _html

    locs = [
        _html.unescape(m.group(1).strip())
        for m in _RE_SITEMAP_LOC.finditer(text or "")
    ]
    locs = [u for u in locs if u.lower().startswith(("http://", "https://"))]
    if "<sitemapindex" in (text or "").lower():
        return [], locs[:_MAX_SITEMAP_URLS]
    return locs[:_MAX_SITEMAP_URLS], []


def sitemap_candidates(base_url: str) -> List[str]:
    """Sitemap URLs to try for a target: host root plus context path.

    Apps mounted under a context path (e.g. /VulnerableApp/) serve their
    sitemap under that path, not the host root — probing only the root
    misses the entire listed surface.
    """
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    cands = [f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml"]
    path = parsed.path or "/"
    base_dir = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"
    if base_dir != "/":
        cands.append(f"{origin}{base_dir}sitemap.xml")
        cands.append(f"{origin}{base_dir}sitemap_index.xml")
    return cands


WELL_KNOWN_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/manifest.json",
    "/manifest.webmanifest",
    "/service-worker.js",
    "/sw.js",
    "/favicon.ico",
    "/browserconfig.xml",
    "/humans.txt",
    "/.well-known/security.txt",
]

ASSET_EXTENSIONS = re.compile(
    r"\.(js|mjs|cjs|css|json|woff2?|ttf|eot|otf|"
    r"png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff?|"
    r"mp4|webm|ogv|mp3|ogg|wav|flac|aac|"
    r"wasm|map|xml|txt|csv|pdf)(?:[?#]|$)",
    re.IGNORECASE,
)

_WINDOWS_RESERVED = re.compile(r'[<>:"|?*\x00-\x1f]')
_MAX_COMPONENT = 200
_MAX_HTML_BYTES = 10 * 1024 * 1024  # 10MB safety cap for HTML pages
_MAX_DISCOVERED_URLS = 10000
_MAX_PATTERN_KEYS = 5000
_MAX_DOMAIN_ENTRIES = 5000
_MAX_SOURCEMAP_ENTRY_BYTES = 10 * 1024 * 1024  # 10MB safety cap per source map entry
_MAX_TOTAL_DOWNLOAD_BYTES = 30 * 1024 * 1024  # total mirror budget; unbounded mirrors fill disks (KAYAK 2027: 512MB tmpfs)
_TRANSIENT_HTTP_STATUSES = frozenset({429, 502, 503, 504})
_TRANSIENT_NETWORK_ERRORS = (
    aiohttp.ServerDisconnectedError,
    aiohttp.ClientPayloadError,
    aiohttp.ClientOSError,
    asyncio.TimeoutError,
)

_WINDOWS_DEVICE_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})


# ---------------------------------------------------------------------------
# Regex patterns for JS / CSS scanning
# ---------------------------------------------------------------------------

_RE_JS_IMPORT_FROM = re.compile(
    r"""(?:import|export)\s+[^\n;]+?\s+from\s+['"`]([^'"`]+)['"`]"""
)
_RE_JS_IMPORT_BARE = re.compile(r"""import\s+['"`]([^'"`]+)['"`]""")
_RE_JS_DYNAMIC_IMPORT = re.compile(r"""import\(\s*['"`]([^'"`]+)['"`]\s*\)""")
_RE_JS_REQUIRE = re.compile(r"""require\(\s*['"`]([^'"`]+)['"`]\s*\)""")
_RE_JS_FETCH = re.compile(
    r"""(?:fetch|axios\.get|axios\.post|axios)\(\s*['"`]([^'"`]+)['"`]\s*"""
)
_RE_JS_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
_RE_JS_ASSET_URL = re.compile(
    r"""['"`]([^'"`]*?\.(?:js|mjs|css|json|woff2?|ttf|eot|otf|"""
    r"""png|jpe?g|gif|svg|webp|avif|ico|mp4|webm|mp3|ogg|wav|"""
    r"""wasm|map)(?:\?[^'"`]*?)?)['"`]""",
    re.IGNORECASE,
)

_RE_CSS_URL = re.compile(
    r"""url\(\s*['"]?([^'")\s]+?)['"]?\s*\)""", re.IGNORECASE
)
_RE_CSS_IMPORT = re.compile(
    r"""@import\s+(?:url\(\s*['"]?([^'")\s]+?)['"]?\s*\)|['"]([^'"]+)['"])""",
    re.IGNORECASE,
)
_RE_CSS_SOURCEMAP = re.compile(r"/\*[#@]\s*sourceMappingURL=(\S+?)\s*\*/")
_RE_JS_REDIRECT = re.compile(
    r"""(?:window\.location|location\.href|location\.replace|location\.assign)\s*(?:=|\()\s*['"`]([^'"`]+)['"`]""",
    re.I,
)
_RE_JS_API_PATH = re.compile(
    r"""['"`]((?:/api/|/v[1-9]/|/graphql)[^'"`\s\\]+)['"`]""",
    re.I,
)
# Destructive/session-ending paths are never crawled or downloaded:
# following /logout/ kills the operator session before authenticated
# discovery (lab-start flows, seeded pages) can run, and GETting a
# stop/delete action is state-changing by accident.
_RE_DESTRUCTIVE_PATH = re.compile(
    r"(?:^|/)(?:logout|signout|sign-out|log-out|stop|delete|destroy|"
    r"remove|terminate|shutdown|start[-_]over)(?:[/_\-.]|$)|(?:^|/)difficulty(?:/|$)",
    re.IGNORECASE)

_LAZY_ATTRS = (
    "data-src", "data-background", "data-lazy", "data-original",
    "data-lazy-src", "data-href", "data-url", "data-bg", "data-poster", "data-image",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalize_url(url: str, base: str) -> Optional[str]:
    """Resolve *url* against *base*, strip fragments, normalize ports & paths, return absolute URL or None."""
    if not url:
        return None
    # Recover JSON-escaped hrefs (\"https://...\") and reject
    # extraction garbage (quotes / scheme-in-path) instead of
    # fetching it as a same-origin route.
    url = clean_extracted_url(url)
    if not url or url.startswith("#"):
        return None

    url_lower = url.lower()
    if url_lower.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:", "callto:", "sms:", "geo:", "viber:", "whatsapp:")):
        return None

    # Handle mistyped leading double-slash paths like "//api/v1/users" vs real protocol-relative URLs ("//cdn.example.com/a.js")
    if url.startswith("//"):
        after_slashes = url.lstrip("/")
        first_seg = after_slashes.split("/", 1)[0]
        is_host_like = (
            "." in first_seg
            or ":" in first_seg
            or first_seg.lower() == "localhost"
            or first_seg.startswith("[")
        )
        if not is_host_like:
            url = "/" + after_slashes

    try:
        resolved = urljoin(base, url)
        parsed = urlparse(resolved)
        _ = parsed.port  # validate port range / syntax
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None

    # Lowercase netloc and strip standard default ports
    netloc = parsed.netloc.lower()
    if netloc.endswith(":80") and parsed.scheme == "http":
        netloc = netloc[:-3]
    elif netloc.endswith(":443") and parsed.scheme == "https":
        netloc = netloc[:-4]

    # Normalize dot segments and collapse duplicate slashes (including leading "//" preserved by posixpath.normpath)
    path = parsed.path or "/"
    if "//" in path or "/." in path:
        ends_slash = path.endswith("/")
        path = posixpath.normpath(path)
        while path.startswith("//"):
            path = path[1:]
        if ends_slash and not path.endswith("/"):
            path += "/"

    clean = urlunparse(parsed._replace(netloc=netloc, path=path, fragment=""))
    return clean


def _sanitize_path(url: str, output_dir: str) -> str:
    """Convert a URL into a safe local filesystem path under *output_dir*.

    An empty *output_dir* resolves to the default output directory, never
    cwd: joining the host dir onto "" is what littered repo roots with
    ``127.0.0.1_<port>/`` mirror dirs.
    """
    output_dir = resolve_output_dir(output_dir)
    parsed = urlparse(url)
    # hostname/port only: netloc would embed URL userinfo (passwords)
    # into on-disk directory names and report local_path fields.
    host = parsed.hostname or "unknown_host"
    try:
        if parsed.port:
            host = f"{host}_{parsed.port}"
    except ValueError:
        pass

    raw_path = unquote(parsed.path or "/").replace("\\", "/")
    segments = [s for s in raw_path.split("/") if s and s not in ("..", ".")]

    safe_segments: list[str] = []
    for seg in segments:
        seg = _WINDOWS_RESERVED.sub("_", seg)
        seg = seg.strip(". ")
        if not seg:
            continue
        if len(seg) > _MAX_COMPONENT:
            seg = seg[:_MAX_COMPONENT]
        # Check DOS device names (e.g. aux.js -> _aux.js, con -> _con)
        base_name = seg.split(".")[0].upper()
        if base_name in _WINDOWS_DEVICE_NAMES:
            seg = f"_{seg}"
        safe_segments.append(seg)

    if parsed.query:
        query_hash = hashlib.md5(parsed.query.encode("utf-8", errors="replace")).hexdigest()[:10]
        if safe_segments and not raw_path.endswith("/"):
            name = safe_segments[-1]
            dot = name.rfind(".")
            if dot > 0:
                name = f"{name[:dot]}__{query_hash}{name[dot:]}"
            else:
                name = f"{name}__{query_hash}"
            safe_segments[-1] = name
        else:
            safe_segments.append(f"index__{query_hash}.html")

    if not safe_segments or (raw_path.endswith("/") and not parsed.query):
        safe_segments.append("index.html")

    host = _WINDOWS_RESERVED.sub("_", host).strip(". ")
    target_path = os.path.normpath(os.path.join(output_dir, host, *safe_segments))
    canonical_out = os.path.normpath(output_dir)
    try:
        Path(target_path).resolve().relative_to(Path(canonical_out).resolve())
    except ValueError:
        target_path = os.path.normpath(os.path.join(output_dir, host, "safe_fallback_" + hashlib.md5(url.encode("utf-8", errors="replace")).hexdigest()[:8] + ".html"))
    return target_path


def _parse_srcset(srcset_value: str) -> List[str]:
    """Extract URLs from an HTML srcset attribute value."""
    urls: list[str] = []
    for entry in srcset_value.split(","):
        parts = entry.strip().split()
        if parts:
            urls.append(parts[0])
    return urls


def _headers_to_dict(headers: Any) -> Dict[str, str]:
    """Convert HTTP response headers (including CIMultiDictProxy) to dict, preserving multi-value Set-Cookie."""
    if not headers:
        return {}
    result: Dict[str, str] = {}
    if hasattr(headers, "getall"):
        seen_lower: Set[str] = set()
        for k in headers.keys():
            kl = str(k).lower()
            if kl in seen_lower:
                continue
            seen_lower.add(kl)
            vals = [str(v) for v in headers.getall(k, []) if v is not None]
            if kl == "set-cookie":
                result[k] = "\n".join(vals)
            else:
                result[k] = vals[-1] if vals else ""
    else:
        for k, v in headers.items():
            if isinstance(v, list):
                result[k] = "\n".join(str(x) for x in v) if str(k).lower() == "set-cookie" else (str(v[-1]) if v else "")
            else:
                result[k] = str(v) if v is not None else ""
    return result


# ---------------------------------------------------------------------------
# WebRipper
# ---------------------------------------------------------------------------


class WebRipper:
    """Asynchronous web asset extraction engine with recursive crawling.

    Fetches a root URL, discovers linked assets through HTML parsing,
    inline JS/CSS scanning, well-known path probing, deep CSS/JS scanning,
    optional Playwright-based dynamic capture, then downloads everything
    into a mirrored directory tree.

    Supports recursive link-following with depth control and concurrent
    downloads with configurable worker count.
    """

    def __init__(
        self,
        settings: RipperSettings,
        progress_callback: Callable[[ProgressEvent], None],
    ) -> None:
        self._settings = settings
        self._callback = progress_callback
        self._cancel_event = asyncio.Event()
        self._deadline = None
        self._deadline_logged = False

        self._discovered: Set[str] = set()
        self._downloaded_count = 0
        self._failed_count = 0
        self._total_bytes = 0
        self._results: List[FileResult] = []
        self._base_url = settings.url
        self._origin = ""
        self._root_html = ""

        # Recursive crawling state
        self._visited_pages: Set[str] = set()
        self._downloaded_urls: Set[str] = set()
        self._probed_well_known: Set[str] = set()
        self._recorded_redirect_urls: Set[str] = set()
        self._pages_crawled = 0
        self._pages: List[str] = []
        self._robot_disallowed: Set[str] = set()
        self._robot_parser: Optional[urllib.robotparser.RobotFileParser] = None
        self._robots_sitemaps: List[str] = []
        # Anti-loop budget ledgers
        self._pattern_counts: Dict[str, int] = {}
        self._content_hashes: Set[str] = set()
        self._skipped_pattern_budget = 0
        self._skipped_duplicate_content = 0
        self._skipped_depth_budget = 0

        # Concurrency & domain pacing state
        self._domain_locks: Dict[str, asyncio.Lock] = collections.defaultdict(asyncio.Lock)
        self._domain_last_request: Dict[str, float] = {}
        self._background_tasks: Set[asyncio.Task] = set()
        self._crawl_lock: Optional[asyncio.Lock] = None
        self._fs_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._loop_thread_id: Optional[int] = None

        # Modern scraper state (inspired by Scrapling)
        self._captured_requests: List[Dict[str, Any]] = []
        self._network_recorder = NetworkRecorder()
        self._errors: List[str] = []
        self._unreachable = False
        self._blocked_status: Optional[int] = None
        from .noise import resolve_noise_profile
        _noise = resolve_noise_profile(
            getattr(settings, "noise_profile", "normal") or "normal",
            ua_rotation=bool(getattr(settings, "ua_rotation", False)))
        from .perf_cache import download_concurrency
        self._download_workers = download_concurrency(
            settings, settings.url or "")
        self._throttle = AutoThrottle(
            start_delay=settings.delay,
            max_delay=30.0,
            target_concurrency=max(self._download_workers, 1),
            jitter=_noise.jitter,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def run(self) -> RipReport:
        """Execute the full extraction pipeline and return a ``RipReport``."""
        start = datetime.now(timezone.utc)
        _budget = float(getattr(self._settings, "hypothesis_time_budget_seconds", 0) or 0)
        self._deadline = (time.monotonic() + _budget) if _budget > 0 else None
        cancelled = False
        self._loop = asyncio.get_running_loop()
        self._loop_thread_id = threading.get_ident()
        self._crawl_lock = asyncio.Lock()

        parsed_origin = urlparse(self._base_url)
        self._origin = f"{parsed_origin.scheme.lower()}://{parsed_origin.netloc.lower()}"

        try:
            eff_timeout = max(0.5, float(self._settings.timeout or 30.0))
        except (TypeError, ValueError):
            eff_timeout = 30.0
        try:
            timeout = aiohttp.ClientTimeout(total=eff_timeout)
            connector = lab_connector()

            # Build realistic browser headers with client hints and custom overrides
            headers = generate_browser_headers(
                user_agent=self._settings.user_agent,
                custom_headers=self._settings.custom_headers,
            )
            self._merge_auth_headers(headers)

            # unsafe=True: aiohttp's default jar drops cookies for IP hosts,
            # so IP-hosted targets redirect-loop on their session cookie
            # (e.g. ;jsessionid= login) and look unreachable. Same at every
            # scanner session site; DummyCookieJar sites stay isolated.
            async with aiohttp.ClientSession(trust_env=True, 
                cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
                timeout=timeout,
                connector=connector,
                headers=headers,
                max_line_size=131072,
                max_field_size=131072,
            ) as session:
                # Phase 1: Fetch root HTML (resolve redirects & reachability first)
                self._emit_phase("Fetching root page")
                root_ok = await self._fetch_root(session)
                if self._is_cancelled():
                    cancelled = True
                elif not root_ok:
                    if self._blocked_status in (403, 429):
                        self._emit_log(f"Target returned HTTP {self._blocked_status} — aborting crawl")
                        self._unreachable = False
                        return self._build_report(start, unreachable=False)
                    self._emit_log("Failed to fetch root page — aborting")
                    self._unreachable = True
                    return self._build_report(start, unreachable=True)

                # Phase 0 (post-reachability/redirect): Robots.txt
                if not cancelled and self._settings.respect_robots:
                    await self._fetch_robots(session)

                if self._is_cancelled():
                    cancelled = True
                elif not cancelled:
                    # Phase 2-4: Parse HTML, scan inline JS & CSS
                    self._emit_phase("Parsing HTML & extracting URLs")
                    self._parse_html()
                    self._emit_log(
                        f"Discovered {len(self._discovered)} URLs from HTML"
                    )

                    # Phase 2a: Sitemap ingestion (root + context path +
                    # robots Sitemap: + homepage-linked sitemap). A linked
                    # sitemap is the app's own map of its surface; ignoring
                    # it leaves JS-driven apps looking empty.
                    sitemap_seeds = await self._ingest_sitemaps(session)

                    # Phase 2b: Recursive crawling
                    if self._effective_depth() > 1:
                        self._emit_phase(f"Recursive crawling (depth {self._effective_depth()})")
                        await self._recursive_crawl(session, seed_urls=sitemap_seeds)

                    # Release root HTML once parsing and link extraction are complete
                    self._root_html = ""

                if self._is_cancelled():
                    cancelled = True
                elif not cancelled:
                    # Phase 5: Probe well-known paths
                    self._emit_phase("Probing well-known paths")
                    await self._probe_well_known(session)

                if self._is_cancelled():
                    cancelled = True
                elif not cancelled:
                    # Phase 6-7: Deep scan JS/CSS and source maps
                    self._emit_phase("Deep scanning JS & CSS assets")
                    await self._deep_scan(session)

                if self._is_cancelled():
                    cancelled = True
                elif not cancelled:
                    # Phase 8: Dynamic browser capture (optional)
                    if self._settings.dynamic_capture:
                        self._emit_phase("Dynamic browser capture")
                        await self._dynamic_capture()

                if self._is_cancelled():
                    cancelled = True
                elif not cancelled:
                    # Phase 9: Deduplicate & filter
                    self._emit_phase("Filtering & deduplicating")
                    download_list = self._filter_urls()
                    self._emit_log(
                        f"{len(download_list)} assets to download after filtering"
                    )

                    # Phase 10: Download (concurrently)
                    self._emit_phase(f"Downloading assets ({self._download_workers} workers)")
                    await self._download_all(session, download_list)

                if self._is_cancelled():
                    cancelled = True

        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:
            self._emit_log(f"Unexpected pipeline error: {exc}")
            logger.exception("Pipeline error")
        finally:
            if self._background_tasks:
                for t in list(self._background_tasks):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*list(self._background_tasks), return_exceptions=True)
                self._background_tasks.clear()

        report = self._build_report(start, cancelled=cancelled)

        # Phase 11: Write report.json
        self._emit_phase("Writing report")
        self._write_report(report)

        if cancelled:
            self._callback(
                ProgressEvent(
                    event_type=EventType.CANCELLED,
                    message="Rip cancelled by user",
                    downloaded=self._downloaded_count,
                    failed=self._failed_count,
                    total=len(self._results),
                )
            )
        else:
            self._callback(
                ProgressEvent(
                    event_type=EventType.COMPLETE,
                    message=(
                        f"Complete — {self._downloaded_count} downloaded, "
                        f"{self._failed_count} failed, "
                        f"{_format_size(self._total_bytes)} total"
                    ),
                    downloaded=self._downloaded_count,
                    failed=self._failed_count,
                    total=len(self._results),
                )
            )

        return report

    def cancel(self) -> None:
        """Signal cancellation (thread-safe across event loop threads)."""
        def _do_cancel() -> None:
            self._cancel_event.set()
            for t in list(self._background_tasks):
                if not t.done():
                    t.cancel()

        loop = self._loop
        if (
            loop is not None
            and not loop.is_closed()
            and loop.is_running()
            and self._loop_thread_id != threading.get_ident()
        ):
            try:
                loop.call_soon_threadsafe(_do_cancel)
                return
            except RuntimeError:
                pass
        _do_cancel()

    # ------------------------------------------------------------------
    # Phase 0: Robots.txt
    # ------------------------------------------------------------------

    async def _fetch_robots(self, session: aiohttp.ClientSession) -> None:
        """Fetch and parse robots.txt using standard RobotFileParser, reusing the response."""
        robots_url = urljoin(self._origin + "/", "robots.txt")
        proxy = self._settings.proxy or None
        self._probed_well_known.add(robots_url)
        try:
            async with session.get(robots_url, proxy=proxy) as resp:
                if resp.status == 200:
                    text = await resp.text(errors="replace")
                    resp_headers = _headers_to_dict(resp.headers)
                    content_type = resp.headers.get("Content-Type", "text/plain")
                    rp = urllib.robotparser.RobotFileParser()
                    rp.set_url(robots_url)
                    rp.parse(text.splitlines())
                    self._robot_parser = rp
                    for line in text.splitlines():
                        line = line.strip()
                        if line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if path:
                                self._robot_disallowed.add(path)
                        elif line.lower().startswith("sitemap:"):
                            sm = line.split(":", 1)[1].strip()
                            if sm:
                                self._robots_sitemaps.append(sm)
                    # Record robots.txt directly so well-known probing & download phases don't re-fetch it
                    if "text/html" not in (content_type or "").lower():
                        self._discovered.add(robots_url)
                        if (
                            robots_url not in self._downloaded_urls
                            and self._downloaded_count < self._settings.max_files
                        ):
                            try:
                                raw_bytes = text.encode("utf-8", errors="replace")
                                local_path = _sanitize_path(robots_url, self._settings.output_dir)
                                local_path = self._safe_write_bytes(local_path, raw_bytes)
                                self._results.append(FileResult(
                                    url=robots_url,
                                    status=200,
                                    size=len(raw_bytes),
                                    content_type=content_type,
                                    local_path=local_path,
                                    response_headers=resp_headers,
                                ))
                                self._downloaded_urls.add(robots_url)
                                self._downloaded_count += 1
                                self._total_bytes += len(raw_bytes)
                            except OSError:
                                pass
                    self._emit_log(f"Parsed robots.txt ({len(self._robot_disallowed)} disallow rules)")
        except Exception:
            pass

    def _is_robot_allowed(self, url: str) -> bool:
        """Check if URL is allowed by robots.txt."""
        if not self._settings.respect_robots:
            return True
        if self._robot_parser:
            try:
                ua = self._settings.user_agent or DEFAULT_USER_AGENT
                return self._robot_parser.can_fetch(ua, url)
            except Exception:
                pass
        if not self._robot_disallowed:
            return True
        path = urlparse(url).path
        for disallowed in self._robot_disallowed:
            if disallowed == "/":
                continue  # Don't block all root URLs on naive match
            if path.startswith(disallowed):
                return False
        return True

    # ------------------------------------------------------------------
    # Phase 1: Fetch root HTML
    # ------------------------------------------------------------------

    @staticmethod
    def _is_reachable_auth_status(status: int, headers: Any) -> bool:
        """401/403/404 from the target itself means reachable.

        A seeded endpoint like /me answering a clean 401 (or an
        API-shaped 403: JSON body / WWW-Authenticate) is a live
        surface scanners must still run against. A 404 likewise proves
        the origin answered -- the seeded path may simply not exist
        (e.g. an object title that was never created) while the rest
        of the API surface is live. An HTML 403 block page keeps the
        WAF semantics handled by the fallback.
        """
        if status in (401, 404):
            return True
        if status == 403:
            ct = ""
            www_auth = ""
            try:
                ct = (headers.get("Content-Type", "") or "").lower()
                www_auth = headers.get("WWW-Authenticate", "") or ""
            except Exception:
                pass
            return "json" in ct or bool(www_auth)
        return False

    async def _fetch_root(self, session: aiohttp.ClientSession) -> bool:
        """Fetch the root page HTML. Returns True on success, with fallback for oversized headers & WAFs."""
        proxy = self._settings.proxy or None
        try:
            orig_base_url = self._base_url
            async with session.get(self._base_url, proxy=proxy) as resp:
                self._record_redirect_hops(resp, orig_base_url)
                root_status = resp.status
                if resp.status != 200 and not self._is_reachable_auth_status(
                        resp.status, resp.headers):
                    self._emit_log(f"Root page returned HTTP {resp.status} — attempting fallback")
                    return await self._fetch_root_fallback(status_code=resp.status)
                if root_status != 200:
                    self._emit_log(
                        f"Root page returned HTTP {root_status} — "
                        "target reachable (live surface), continuing")
                final_url = str(resp.url)
                if final_url != self._base_url:
                    self._base_url = final_url
                    parsed_fin = urlparse(final_url)
                    self._origin = f"{parsed_fin.scheme.lower()}://{parsed_fin.netloc.lower()}"
                self._root_html = await self._read_capped_text(resp, _MAX_HTML_BYTES)
                root_headers = _headers_to_dict(resp.headers)

                # Save root HTML to disk
                root_path = _sanitize_path(self._base_url, self._settings.output_dir)
                root_path = self._safe_write_text(root_path, self._root_html)
                root_size = len(self._root_html.encode("utf-8", errors="replace"))

                self._results.append(FileResult(
                    url=self._base_url,
                    status=root_status,
                    size=root_size,
                    content_type=resp.headers.get("Content-Type", ""),
                    local_path=root_path,
                    response_headers=root_headers,
                ))
                self._downloaded_count += 1
                self._total_bytes += root_size
                self._pages_crawled += 1
                self._pages.append(self._base_url)
                self._visited_pages.add(self._base_url)
                self._downloaded_urls.add(self._base_url)
                self._downloaded_urls.add(orig_base_url)
                self._register_page_pattern(self._base_url)
                self._register_content_hash(self._root_html)
                self._emit_log(f"Fetched root page ({_format_size(root_size)})")
                return True
        except Exception as exc:
            # If this is a connection-level error (refused, DNS resolution failed, host unreachable),
            # retrying with 512KB buffer or Playwright browser is futile and wastes 60s.
            is_conn_error = isinstance(
                exc,
                (
                    aiohttp.ClientConnectorError,
                    aiohttp.ClientConnectorCertificateError,
                    aiohttp.ClientOSError,
                    ConnectionRefusedError,
                    OSError,
                ),
            )
            if not is_conn_error and hasattr(exc, "os_error") and isinstance(exc.os_error, OSError):
                is_conn_error = True
            if is_conn_error:
                self._emit_log(f"Target connection failed ({exc}) — target unreachable.")
                self._unreachable = True
                self._errors.append(f"Connection failed: {exc}")
                self._failed_count += 1
                return False

            self._emit_log(f"Initial root fetch error ({exc}) — activating resilient fallback")
            return await self._fetch_root_fallback(original_error=exc)

    async def _fetch_root_fallback(
        self,
        original_error: Optional[Exception] = None,
        status_code: Optional[int] = None,
    ) -> bool:
        """Resilient fallback mechanism when root page fails due to oversized headers, LineTooLong, or WAF blocks."""
        if self._is_cancelled():
            return False
        proxy = self._settings.proxy or None
        observed_status: Optional[int] = status_code
        observed_headers: Dict[str, str] = {}

        # Fallback 1: Ultra-large HTTP header buffer (512 KB) with safe standard compression
        self._emit_log("Retrying root page fetch with expanded 512KB HTTP header buffer...")
        try:
            headers = generate_browser_headers(
                user_agent=self._settings.user_agent,
                custom_headers=self._settings.custom_headers,
            )
            # Force standard gzip/deflate on retry to bypass any Brotli decoding errors
            headers["Accept-Encoding"] = "gzip, deflate"
            self._merge_auth_headers(headers)

            timeout = aiohttp.ClientTimeout(total=self._settings.timeout)
            connector = lab_connector()
            async with aiohttp.ClientSession(trust_env=True, 
                cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
                timeout=timeout,
                connector=connector,
                headers=headers,
                max_line_size=524288,
                max_field_size=524288,
            ) as fb_session:
                orig_base_url = self._base_url
                async with fb_session.get(self._base_url, proxy=proxy) as resp:
                    self._record_redirect_hops(resp, orig_base_url)
                    observed_status = resp.status
                    observed_headers = _headers_to_dict(resp.headers)
                    if resp.status == 200 or self._is_reachable_auth_status(
                            resp.status, resp.headers):
                        final_url = str(resp.url)
                        if final_url != self._base_url:
                            self._base_url = final_url
                            parsed_fin = urlparse(final_url)
                            self._origin = f"{parsed_fin.scheme.lower()}://{parsed_fin.netloc.lower()}"
                        self._root_html = await self._read_capped_text(resp, _MAX_HTML_BYTES)
                        root_path = _sanitize_path(self._base_url, self._settings.output_dir)
                        root_path = self._safe_write_text(root_path, self._root_html)
                        root_size = len(self._root_html.encode("utf-8", errors="replace"))

                        self._results.append(FileResult(
                            url=self._base_url,
                            status=observed_status or 200,
                            size=root_size,
                            content_type=resp.headers.get("Content-Type", ""),
                            local_path=root_path,
                            response_headers=observed_headers,
                        ))
                        self._downloaded_count += 1
                        self._total_bytes += root_size
                        self._pages_crawled += 1
                        self._pages.append(self._base_url)
                        self._visited_pages.add(self._base_url)
                        self._downloaded_urls.add(self._base_url)
                        self._downloaded_urls.add(orig_base_url)
                        self._emit_log(f"Fetched root page via extended 512KB buffer ({_format_size(root_size)})")
                        return True
        except Exception as buffer_err:
            self._emit_log(f"Extended buffer retry encountered: {buffer_err}")

        # Fallback 2: Dynamic Chromium Browser Render via Playwright (only when dynamic_capture is enabled)
        if self._is_cancelled():
            return False
        if not self._settings.dynamic_capture:
            self._emit_log("Dynamic capture disabled (--no-dynamic) — skipping Playwright browser fallback")
        else:
            self._emit_log("Attempting Playwright stealth browser fallback for root page...")
            try:
                from playwright.async_api import async_playwright
                self._ensure_playwright_browsers_path()

                async with async_playwright() as pw:
                    launch_options: Dict[str, Any] = {
                        "headless": True,
                        "args": STEALTH_CHROMIUM_ARGS,
                    }
                    if proxy:
                        launch_options["proxy"] = {"server": proxy}

                    browser = await self._launch_browser(pw, launch_options)
                    try:
                        profile = get_stealth_profile(0)
                        ua_clean = (self._settings.user_agent or "").strip()
                        effective_ua = (
                            profile["user_agent"]
                            if (not ua_clean or ua_clean.lower() == DEFAULT_USER_AGENT.lower())
                            else ua_clean
                        )
                        pw_extra_headers = self._playwright_extra_headers()
                        context_kwargs: Dict[str, Any] = {
                            "viewport": profile["viewport"],
                            "user_agent": effective_ua,
                            "ignore_https_errors": True,
                        }
                        if pw_extra_headers:
                            context_kwargs["extra_http_headers"] = pw_extra_headers
                        context = await browser.new_context(**context_kwargs)
                        await context.add_init_script(script=STEALTH_INIT_SCRIPT)
                        await self._inject_playwright_cookies(context)
                        page = await context.new_page()
                        resp = await page.goto(
                            self._base_url,
                            timeout=max(self._settings.timeout, 1) * 1000,
                            wait_until="domcontentloaded",
                        )
                        pw_status = resp.status if resp else 0
                        pw_headers: Dict[str, str] = {}
                        if resp:
                            try:
                                pw_headers = await resp.all_headers()
                            except Exception:
                                pass

                        if pw_status:
                            observed_status = pw_status
                            observed_headers = pw_headers

                        if pw_status in (403, 429):
                            self._emit_log(f"Playwright fallback received HTTP {pw_status} on {self._base_url}")
                        elif pw_status == 200 or (pw_status == 0 and await page.content()):
                            orig_base_url = self._base_url
                            final_url = page.url or self._base_url
                            if final_url != self._base_url and final_url.startswith(("http://", "https://")):
                                self._base_url = final_url
                                parsed_fin = urlparse(final_url)
                                self._origin = f"{parsed_fin.scheme.lower()}://{parsed_fin.netloc.lower()}"
                            self._root_html = await page.content()
                            root_path = _sanitize_path(self._base_url, self._settings.output_dir)
                            root_path = self._safe_write_text(root_path, self._root_html)
                            root_size = len(self._root_html.encode("utf-8", errors="replace"))

                            self._results.append(FileResult(
                                url=self._base_url,
                                status=pw_status or 200,
                                size=root_size,
                                content_type=pw_headers.get("content-type", "text/html"),
                                local_path=root_path,
                                response_headers=pw_headers,
                            ))
                            self._downloaded_count += 1
                            self._total_bytes += root_size
                            self._pages_crawled += 1
                            self._pages.append(self._base_url)
                            self._visited_pages.add(self._base_url)
                            self._downloaded_urls.add(self._base_url)
                            self._downloaded_urls.add(orig_base_url)
                            self._emit_log(f"Successfully retrieved root page via Playwright browser ({_format_size(root_size)})")
                            return True
                    finally:
                        await browser.close()
            except Exception as pw_err:
                self._emit_log(f"Playwright browser fallback error: {pw_err}")

        if observed_status in (403, 429):
            self._blocked_status = observed_status
            self._unreachable = False
            err_msg = (
                "HTTP 429 Rate Limited (Too Many Requests)"
                if observed_status == 429
                else "HTTP 403 WAF Blocked / Access Denied"
            )
            self._results.append(FileResult(
                url=self._base_url,
                status=observed_status,
                error=err_msg,
                response_headers=observed_headers,
            ))
            self._errors.append(err_msg)
            self._failed_count += 1
            return False

        self._unreachable = True
        self._errors.append(f"Root fetch fallback failed: {original_error or (f'HTTP {observed_status}' if observed_status else 'Unknown error')}")
        self._failed_count += 1
        return False

    async def _launch_browser(self, pw, base_options: Dict[str, Any]):
        """Launch Playwright browser with multi-channel fallback (Chromium -> Edge -> Chrome)."""
        # 1. Try standard managed Chromium
        try:
            return await pw.chromium.launch(**base_options)
        except Exception as e_chromium:
            # 2. Try Microsoft Edge (built-in on Windows)
            try:
                edge_options = dict(base_options)
                edge_options["channel"] = "msedge"
                browser = await pw.chromium.launch(**edge_options)
                self._emit_log("Using system Microsoft Edge for browser automation")
                return browser
            except Exception:
                pass

            # 3. Try Google Chrome (if installed)
            try:
                chrome_options = dict(base_options)
                chrome_options["channel"] = "chrome"
                browser = await pw.chromium.launch(**chrome_options)
                self._emit_log("Using system Google Chrome for browser automation")
                return browser
            except Exception:
                pass

            # 4. If PLAYWRIGHT_BROWSERS_PATH was pointing to a mismatched folder, try default location
            if "PLAYWRIGHT_BROWSERS_PATH" in os.environ:
                saved = os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
                try:
                    browser = await pw.chromium.launch(**base_options)
                    return browser
                except Exception:
                    pass
                finally:
                    if saved:
                        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = saved

            raise e_chromium

    # ------------------------------------------------------------------
    # Phase 2-4: Parse HTML
    # ------------------------------------------------------------------

    def _parse_html(self) -> None:
        """Parse the root HTML and extract all discoverable asset URLs."""
        self._parse_html_content(self._root_html, self._base_url)

    def _parse_html_content(self, html: str, base: str) -> None:
        """Parse HTML content and extract all discoverable asset URLs."""
        soup = BeautifulSoup(html, "lxml")

        # Respect <base href="..."> if present in document
        base_tag = soup.find("base", href=True)
        if base_tag and base_tag.get("href"):
            base = urljoin(base, str(base_tag["href"]).strip())

        # <script src>
        for tag in soup.find_all("script", src=True):
            self._add(tag["src"], base)

        # <link href>
        for tag in soup.find_all("link", href=True):
            self._add(tag["href"], base)

        # <img>
        for tag in soup.find_all("img"):
            if tag.get("src"):
                self._add(tag["src"], base)
            if tag.get("data-src"):
                self._add(tag["data-src"], base)
            for attr in ("srcset", "data-srcset"):
                val = tag.get(attr)
                if val:
                    for u in _parse_srcset(val):
                        self._add(u, base)

        # <source>
        for tag in soup.find_all("source"):
            if tag.get("src"):
                self._add(tag["src"], base)
            if tag.get("srcset"):
                for u in _parse_srcset(tag["srcset"]):
                    self._add(u, base)

        # <video>, <audio>
        for tag_name in ("video", "audio"):
            for tag in soup.find_all(tag_name):
                if tag.get("src"):
                    self._add(tag["src"], base)
                if tag.get("poster"):
                    self._add(tag["poster"], base)

        # <iframe>, <object>, <embed>, <track>, <input type="image">, <area>
        for tag in soup.find_all("iframe", src=True):
            self._add(tag["src"], base)
        for tag in soup.find_all("object", data=True):
            self._add(tag["data"], base)
        for tag in soup.find_all("embed", src=True):
            self._add(tag["src"], base)
        for tag in soup.find_all("track", src=True):
            self._add(tag["src"], base)
        for tag in soup.find_all("input", src=True):
            if tag.get("type", "").lower() == "image":
                self._add(tag["src"], base)
        for tag in soup.find_all("area", href=True):
            self._add(tag["href"], base)
        for tag in soup.find_all("form", action=True):
            self._add(tag["action"], base)

        # <a href> page links are endpoints too: a hub/index page's links
        # are the app surface even when crawl depth never visits them.
        # Scope-filter so external links don't flood the discovered set.
        for tag in soup.find_all("a", href=True):
            href = (tag.get("href") or "").strip()
            if not href or href.startswith("#"):
                continue
            normalized = _normalize_url(href, base)
            if normalized and self._is_page_in_scope(normalized):
                self._add(normalized, base)

        # <meta> og/twitter
        for tag in soup.find_all("meta"):
            prop = tag.get("property", "") or tag.get("name", "")
            if prop.lower() in (
                "og:image", "og:image:url", "og:image:secure_url",
                "og:video", "og:audio",
                "twitter:image", "twitter:image:src",
                "twitter:player:stream",
            ):
                content = tag.get("content")
                if content:
                    self._add(content, base)

        # Generic modern frontend lazy attributes on any tag
        for tag in soup.find_all(True):
            for attr in _LAZY_ATTRS:
                val = tag.get(attr)
                if val:
                    self._add(val, base)

            # Inline style attribute scanning
            style = tag.get("style")
            if style:
                self._scan_css(style, base)

        # Inline <script> & JSON-LD
        for tag in soup.find_all("script"):
            type_attr = (tag.get("type") or "").lower()
            if "application/ld+json" in type_attr and tag.string:
                try:
                    ld_data = json.loads(tag.string)
                    self._extract_jsonld_urls(ld_data, base)
                except Exception:
                    pass
            elif tag.string:
                self._scan_js(tag.string, base)

        # Inline <style>
        for tag in soup.find_all("style"):
            if tag.string:
                self._scan_css(tag.string, base)

    def _extract_jsonld_urls(self, data: Any, base: str) -> None:
        """Recursively scan JSON-LD objects for image, url, contentUrl, etc."""
        if isinstance(data, dict):
            for k, v in data.items():
                if k.lower() in ("url", "image", "contenturl", "thumbnailurl", "logo") and isinstance(v, str):
                    self._add(v, base)
                else:
                    self._extract_jsonld_urls(v, base)
        elif isinstance(data, list):
            for item in data:
                self._extract_jsonld_urls(item, base)

    # ------------------------------------------------------------------
    # Phase 2b: Recursive crawling
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_url_pattern(url: str) -> str:
        """Normalize a URL into its structural path+query pattern for anti-loop budgets."""
        from .dedup.simhash import extract_endpoint_shape
        return extract_endpoint_shape(url)

    @staticmethod
    def _compute_content_hash(html: str) -> str:
        """Compute a deterministic SHA-256 hash of whitespace-normalized HTML content."""
        normalized = re.sub(r"\s+", " ", (html or "").strip()).lower()
        return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()

    def _register_page_pattern(self, url: str) -> None:
        pat = self._normalize_url_pattern(url)
        if pat not in self._pattern_counts and len(self._pattern_counts) >= _MAX_PATTERN_KEYS:
            return
        self._pattern_counts[pat] = self._pattern_counts.get(pat, 0) + 1

    def _register_content_hash(self, html: str) -> bool:
        """Record content hash; return True if new, False if duplicate."""
        h = self._compute_content_hash(html)
        if h in self._content_hashes:
            return False
        self._content_hashes.add(h)
        return True

    def get_crawl_ledger(self) -> Dict[str, Any]:
        """Return crawler anti-loop budget counters and visited URLs for persistence."""
        return {
            "pages_crawled": self._pages_crawled,
            "visited_urls": sorted(self._visited_pages),
            "pattern_counts": dict(self._pattern_counts),
            "content_hashes_count": len(self._content_hashes),
            "skipped_pattern_budget": self._skipped_pattern_budget,
            "skipped_duplicate_content": self._skipped_duplicate_content,
            "skipped_depth_budget": self._skipped_depth_budget,
        }

    async def _ingest_sitemaps(self, session: aiohttp.ClientSession) -> Set[str]:
        """Fetch and parse sitemaps; record listed URLs as discovered.

        Candidates: host-root and context-path sitemap.xml /
        sitemap_index.xml, robots.txt Sitemap: directives, and any
        sitemap URL linked from already-parsed HTML. Sitemap indexes
        recurse (bounded depth/total). Returns in-scope page URLs to
        seed the recursive crawl.
        """
        if getattr(self._settings, "_perf_known_urls", None):
            return set()
        proxy = self._settings.proxy or None
        queue: List[Tuple[str, int]] = [
            (u, 0) for u in sitemap_candidates(self._base_url)
        ]
        queue += [(u, 0) for u in self._robots_sitemaps]
        for u in list(self._discovered):
            if re.search(r"sitemap[^/]*\.xml(?:[?#]|$)", urlparse(u).path, re.I):
                queue.append((u, 0))
        seen_sitemaps: Set[str] = set()
        seeds: Set[str] = set()
        while queue and len(seeds) < _MAX_SITEMAP_URLS:
            sm_url, depth = queue.pop(0)
            if sm_url in seen_sitemaps or depth > _MAX_SITEMAP_DEPTH:
                continue
            seen_sitemaps.add(sm_url)
            if not self._is_page_in_scope(sm_url):
                continue
            try:
                async with session.get(sm_url, proxy=proxy) as resp:
                    if resp.status != 200:
                        continue
                    ct = (resp.headers.get("Content-Type") or "").lower()
                    if "text/html" in ct:
                        continue  # soft-404 / SPA shell, not a sitemap
                    text = await self._read_capped_text(resp, _MAX_HTML_BYTES)
            except Exception:
                continue
            if "<loc>" not in text.lower():
                continue
            pages, children = parse_sitemap_xml(text)
            self._discovered.add(sm_url)
            for child in children:
                queue.append((child, depth + 1))
            for page in pages:
                if len(seeds) >= _MAX_SITEMAP_URLS:
                    break
                if not self._is_page_in_scope(page):
                    continue
                if not self._is_robot_allowed(page):
                    continue
                self._add(page, sm_url)
                seeds.add(page)
            if pages or children:
                self._emit_log(
                    f"Sitemap {sm_url}: {len(pages)} page(s), "
                    f"{len(children)} child sitemap(s)"
                )
        return seeds

    async def _recursive_crawl(
        self,
        session: aiohttp.ClientSession,
        seed_urls: Optional[Set[str]] = None,
    ) -> None:
        """Follow <a href> links up to settings.depth levels with concurrency, AutoThrottle, and anti-loop budgets."""
        proxy = self._settings.proxy or None
        current_urls = self._extract_page_links(self._root_html, self._base_url)
        if seed_urls:
            current_urls |= set(seed_urls)
        sem = asyncio.Semaphore(max(1, self._settings.workers))
        if self._crawl_lock is None:
            self._crawl_lock = asyncio.Lock()
        active_reserved = 0
        max_per_pattern = int(getattr(self._settings, "max_pages_per_pattern", 0) or 0)
        suppress_dups = bool(getattr(self._settings, "suppress_duplicate_content", False))

        for depth in range(2, self._effective_depth() + 1):
            if self._is_cancelled():
                return

            self._emit_log(f"Crawl depth {depth}: {len(current_urls)} pages to visit")
            next_urls: Set[str] = set()

            async def crawl_page(page_url: str):
                nonlocal active_reserved
                if self._is_cancelled():
                    return
                from .scanners.discovery import is_destructive_path
                if is_destructive_path(page_url):
                    return  # DB-init/reset GET would wipe test state
                if not self._is_robot_allowed(page_url):
                    return
                if not self._is_page_in_scope(page_url):
                    return

                pat = self._normalize_url_pattern(page_url)
                async with self._crawl_lock:
                    if page_url in self._visited_pages:
                        return
                    if self._pages_crawled + active_reserved >= self._settings.max_files:
                        return
                    if max_per_pattern > 0 and self._pattern_counts.get(pat, 0) >= max_per_pattern:
                        self._visited_pages.add(page_url)
                        self._skipped_pattern_budget += 1
                        self._emit_log(f"Anti-loop budget: skipping {page_url} (pattern '{pat}' reached limit {max_per_pattern})")
                        return
                    self._visited_pages.add(page_url)
                    if pat in self._pattern_counts or len(self._pattern_counts) < _MAX_PATTERN_KEYS:
                        self._pattern_counts[pat] = self._pattern_counts.get(pat, 0) + 1
                    active_reserved += 1

                page_domain = urlparse(page_url).netloc.lower()
                slot_counted = False
                is_duplicate = False
                try:
                    async with sem:
                        if self._is_cancelled():
                            return
                        # Per-domain pacing lock — release BEFORE HTTP network I/O
                        self._bound_domain_maps()
                        async with self._domain_locks[page_domain]:
                            last_time = self._domain_last_request.get(page_domain, 0.0)
                            d = self._throttle.delay_for(page_domain, floor=self._settings.delay)
                            elapsed = time.time() - last_time
                            if elapsed < d:
                                if await self._cancellable_sleep(d - elapsed):
                                    return
                            self._domain_last_request[page_domain] = time.time()

                        t0 = time.time()
                        try:
                            async with session.get(page_url, proxy=proxy) as resp:
                                latency = time.time() - t0
                                await self._throttle.record(
                                    page_domain, latency, resp.status,
                                    _headers_to_dict(resp.headers), floor=self._settings.delay
                                )
                                self._record_redirect_hops(resp, page_url)
                                if resp.status != 200:
                                    return
                                final_url = str(resp.url)
                                if not self._is_page_in_scope(final_url):
                                    self._emit_log(f"Skipping cross-origin redirect from {page_url} to {final_url}")
                                    return
                                ct = resp.headers.get("Content-Type", "")
                                if "text/html" not in ct.lower():
                                    self._add(final_url, self._base_url)
                                    return
                                page_html = await self._read_capped_text(resp, _MAX_HTML_BYTES)
                                page_headers = _headers_to_dict(resp.headers)
                        except Exception as exc:
                            self._emit_log(f"Crawl error {page_url}: {exc}")
                            return

                    async with self._crawl_lock:
                        if final_url != page_url and (
                            final_url in self._visited_pages or final_url in self._downloaded_urls
                        ):
                            return
                        self._visited_pages.add(final_url)
                        if suppress_dups:
                            if not self._register_content_hash(page_html):
                                self._skipped_duplicate_content += 1
                                is_duplicate = True
                                self._emit_log(f"Anti-loop budget: suppressing duplicate content at {final_url}")
                        else:
                            self._register_content_hash(page_html)
                        if not is_duplicate:
                            if self._pages_crawled >= self._settings.max_files:
                                return
                            self._pages_crawled += 1
                            self._pages.append(final_url)
                            slot_counted = True
                finally:
                    async with self._crawl_lock:
                        active_reserved = max(0, active_reserved - 1)

                if not slot_counted:
                    return

                # Save the page
                page_path = _sanitize_path(final_url, self._settings.output_dir)
                try:
                    page_path = self._safe_write_text(page_path, page_html)
                except OSError as exc:
                    self._emit_log(f"Failed to write {page_path}: {exc}")
                    return

                page_size = len(page_html.encode("utf-8", errors="replace"))
                self._results.append(FileResult(
                    url=final_url, status=200, size=page_size,
                    content_type=ct, local_path=page_path,
                    response_headers=page_headers,
                ))
                self._downloaded_urls.add(final_url)
                self._downloaded_count += 1
                self._total_bytes += page_size

                # Parse for assets and deeper links
                self._parse_html_content(page_html, final_url)
                extracted = self._extract_page_links(page_html, final_url)
                if depth < self._effective_depth():
                    next_urls.update(extracted)
                else:
                    unseen_deeper = extracted - self._visited_pages
                    if unseen_deeper:
                        self._skipped_depth_budget += len(unseen_deeper)
                        # Depth budget stops *visiting*, not recording:
                        # links seen at max depth are known endpoints and
                        # must reach the scanner surface, not be discarded.
                        for u in unseen_deeper:
                            if self._is_page_in_scope(u):
                                self._add(u, final_url)
                self._emit_log(f"Crawled: {final_url}")

            tasks = [crawl_page(u) for u in current_urls if u not in self._visited_pages]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

            current_urls = next_urls - self._visited_pages
            if not current_urls or self._pages_crawled >= self._settings.max_files:
                break

        self._emit_log(f"Recursive crawl complete: {self._pages_crawled} pages")

    def _extract_page_links(self, html: str, base_url: str) -> Set[str]:
        """Extract <a href> links from HTML."""
        links: Set[str] = set()
        try:
            soup = BeautifulSoup(html, "lxml")
            base_tag = soup.find("base", href=True)
            if base_tag and base_tag.get("href"):
                base_url = urljoin(base_url, str(base_tag["href"]).strip())
            for tag in soup.find_all("a", href=True):
                href = (tag.get("href") or "").strip()
                if not href or href.startswith("#"):
                    continue
                href_lower = href.lower()
                if href_lower.startswith(("javascript:", "mailto:", "tel:", "callto:", "sms:", "blob:", "data:")):
                    continue
                normalized = _normalize_url(href, base_url)
                if normalized and not _RE_DESTRUCTIVE_PATH.search(
                        urlparse(normalized).path or ""):
                    links.add(normalized)
        except Exception:
            pass
        return links

    # ------------------------------------------------------------------
    # JS / CSS content scanners
    # ------------------------------------------------------------------

    def _spawn_source_map_task(self, decoded: str, base: str) -> None:
        """Create and track an asynchronous source map decoding task to prevent memory/lifecycle leaks."""
        task = asyncio.create_task(self._handle_source_map(decoded, base))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    def _scan_js(self, text: str, base: str) -> None:
        """Scan JavaScript text for URLs."""
        for pat in (
            _RE_JS_IMPORT_FROM,
            _RE_JS_IMPORT_BARE,
            _RE_JS_DYNAMIC_IMPORT,
            _RE_JS_REQUIRE,
            _RE_JS_FETCH,
        ):
            for m in pat.finditer(text):
                self._add(m.group(1), base)

        for m in _RE_JS_SOURCEMAP.finditer(text):
            sm_val = m.group(1).strip()
            if sm_val.startswith("data:application/json") and "base64," in sm_val:
                import base64
                try:
                    b64_data = sm_val.split("base64,", 1)[1]
                    decoded = base64.b64decode(b64_data).decode("utf-8", errors="replace")
                    self._spawn_source_map_task(decoded, base)
                except Exception:
                    pass
            else:
                self._add(sm_val, base)

        for m in _RE_JS_ASSET_URL.finditer(text):
            candidate = m.group(1)
            if "/" in candidate or candidate.startswith("."):
                self._add(candidate, base)
            elif ASSET_EXTENSIONS.search(candidate):
                self._add(candidate, base)

        # JS redirects (window.location, location.href, location.replace)
        for m in _RE_JS_REDIRECT.finditer(text):
            self._add(m.group(1), base)

        # Common API paths in JS code (/api/..., /v1/..., /graphql...)
        for m in _RE_JS_API_PATH.finditer(text):
            self._add(m.group(1), base)

    def _scan_css(self, text: str, base: str) -> None:
        """Scan CSS text for url() references and @import directives."""
        for m in _RE_CSS_URL.finditer(text):
            val = m.group(1).strip()
            if not val.startswith("data:"):
                self._add(val, base)

        for m in _RE_CSS_IMPORT.finditer(text):
            val = m.group(1) or m.group(2)
            if val:
                self._add(val.strip(), base)

        for m in _RE_CSS_SOURCEMAP.finditer(text):
            sm_val = m.group(1).strip()
            if sm_val.startswith("data:application/json") and "base64," in sm_val:
                import base64
                try:
                    b64_data = sm_val.split("base64,", 1)[1]
                    decoded = base64.b64decode(b64_data).decode("utf-8", errors="replace")
                    self._spawn_source_map_task(decoded, base)
                except Exception:
                    pass
            else:
                self._add(sm_val, base)

    # ------------------------------------------------------------------
    # Phase 5: Probe well-known paths
    # ------------------------------------------------------------------

    async def _probe_well_known(self, session: aiohttp.ClientSession) -> None:
        """Probe well-known paths concurrently via HEAD (falling back to GET on 405), filtering soft-404s."""
        if getattr(self._settings, "_perf_known_urls", None):
            # Seeded mini-crawl: origin well-known paths were already
            # probed by the shared full crawl.
            return
        proxy = self._settings.proxy or None
        delay = float(self._settings.delay or 0.0)
        pending = []
        # Base-path containment: well-known guesses belong to the
        # declared mount, not the origin root (robots.txt is the
        # exception -- it governs the mount and is fetched at the
        # origin in phase 0, so it is already in _probed_well_known).
        from .scope_path import contained_probe_url, primary_prefix
        _prefix = primary_prefix(self._settings)
        for path in WELL_KNOWN_PATHS:
            if _prefix and path != "/robots.txt":
                probe_url = contained_probe_url(
                    self._settings, self._origin, path)
                probe_path = _prefix + path
            else:
                probe_url = urljoin(self._origin + "/", path.lstrip("/"))
                probe_path = path
            if probe_url in self._probed_well_known or probe_url in self._downloaded_urls:
                continue
            self._probed_well_known.add(probe_url)
            pending.append((probe_path, probe_url))
        if not pending:
            return

        sem = asyncio.Semaphore(1 if delay > 0 else min(max(1, self._settings.workers), len(pending)))

        async def _probe_one(path: str, probe_url: str) -> None:
            if self._is_cancelled():
                return
            async with sem:
                if self._is_cancelled():
                    return
                if delay > 0:
                    domain = urlparse(probe_url).netloc.lower()
                    self._bound_domain_maps()
                    async with self._domain_locks[domain]:
                        last_time = self._domain_last_request.get(domain, 0.0)
                        d = self._throttle.delay_for(domain, floor=delay)
                        elapsed = time.time() - last_time
                        if elapsed < d:
                            if await self._cancellable_sleep(d - elapsed):
                                return
                        self._domain_last_request[domain] = time.time()
                try:
                    async with session.head(probe_url, allow_redirects=True, proxy=proxy) as resp:
                        status = resp.status
                        final_path = urlparse(str(resp.url)).path
                        ct = (resp.headers.get("Content-Type") or "").lower()
                        if status == 405:
                            async with session.get(probe_url, allow_redirects=True, proxy=proxy) as g_resp:
                                status = g_resp.status
                                final_path = urlparse(str(g_resp.url)).path
                                ct = (g_resp.headers.get("Content-Type") or "").lower()
                        if status == 200:
                            if final_path.rstrip("/") != path.rstrip("/"):
                                return
                            if not path.endswith((".html", ".htm")) and "text/html" in ct:
                                return
                            self._discovered.add(probe_url)
                            self._emit_log(f"Found well-known: {path}")
                except Exception:
                    pass

        await asyncio.gather(*(_probe_one(p, u) for p, u in pending), return_exceptions=True)

    # ------------------------------------------------------------------
    # Phase 6-7: Deep scan & source maps
    # ------------------------------------------------------------------

    async def _deep_scan(self, session: aiohttp.ClientSession) -> None:
        """Fetch discovered JS/CSS files (within configured scope) concurrently, save them, and scan for more URLs."""
        delay = float(self._settings.delay or 0.0)
        _known = set(getattr(self._settings, "_perf_known_urls", None)
                     or ())
        to_scan = sorted(
            (u for u in list(self._discovered)
             if u not in _known
             and self._is_scannable(u) and self._is_asset_in_scope(u)
             and self._is_robot_allowed(u)),
            # JS before CSS/maps so bundles persist within max_files.
            key=lambda u: (0 if urlparse(u).path.lower().endswith(
                (".js", ".mjs", ".cjs")) else 1, u))
        scanned: Set[str] = set()
        worker_count = 1 if delay > 0 else min(max(1, self._settings.workers), 8)
        sem = asyncio.Semaphore(worker_count)

        async def _scan_one(url: str) -> None:
            if self._is_cancelled():
                return
            async with sem:
                if self._is_cancelled():
                    return
                if delay > 0:
                    domain = urlparse(url).netloc.lower()
                    self._bound_domain_maps()
                    async with self._domain_locks[domain]:
                        last_time = self._domain_last_request.get(domain, 0.0)
                        d = self._throttle.delay_for(domain, floor=delay)
                        elapsed = time.time() - last_time
                        if elapsed < d:
                            if await self._cancellable_sleep(d - elapsed):
                                return
                        self._domain_last_request[domain] = time.time()
                try:
                    fetched = await self._fetch_asset_for_scan(session, url)
                    if fetched is None:
                        return
                    raw_bytes, content_type, resp_headers, final_url = fetched
                    # Persist fetched asset immediately so _download_all won't GET it a second time
                    if (
                        url not in self._downloaded_urls
                        and self._downloaded_count < self._settings.max_files
                        and (self._settings.include_external or not is_ad_or_tracker(url))
                    ):
                        try:
                            local_path = _sanitize_path(url, self._settings.output_dir)
                            local_path = self._safe_write_bytes(local_path, raw_bytes)
                            size = len(raw_bytes)
                            self._results.append(FileResult(
                                url=url,
                                status=200,
                                size=size,
                                content_type=content_type,
                                local_path=local_path,
                                response_headers=resp_headers,
                            ))
                            self._downloaded_urls.add(url)
                            if final_url:
                                self._downloaded_urls.add(final_url)
                            self._downloaded_count += 1
                            self._total_bytes += size
                            self._callback(ProgressEvent(
                                event_type=EventType.FILE_DOWNLOADED,
                                message=f"Downloaded: {url} ({_format_size(size)})",
                                downloaded=self._downloaded_count,
                                failed=self._failed_count,
                                total=len(self._discovered),
                            ))
                        except OSError as exc:
                            self._emit_log(f"Failed to write {url}: {exc}")

                    content = raw_bytes.decode("utf-8", errors="replace")
                    path_lower = urlparse(url).path.lower()
                    if path_lower.endswith((".js", ".mjs", ".cjs")):
                        self._scan_js(content, url)
                    elif path_lower.endswith(".css"):
                        self._scan_css(content, url)
                    if path_lower.endswith(".map"):
                        await self._handle_source_map(content, url)
                except Exception as exc:
                    self._emit_log(f"Deep scan error for {url}: {exc}")

        for _pass in range(2):
            batch = [u for u in to_scan if u not in scanned]
            if not batch:
                break
            scanned.update(batch)
            await asyncio.gather(*(_scan_one(u) for u in batch), return_exceptions=True)

            to_scan = [
                u for u in list(self._discovered)
                if self._is_scannable(u) and self._is_asset_in_scope(u) and self._is_robot_allowed(u) and u not in scanned
            ]

        if self._background_tasks:
            await asyncio.gather(*list(self._background_tasks), return_exceptions=True)

    @staticmethod
    def _is_scannable(url: str) -> bool:
        lower = urlparse(url).path.lower()
        return lower.endswith((".js", ".mjs", ".cjs", ".css", ".map"))

    @staticmethod
    async def _read_capped_text(resp: Any, max_bytes: int) -> str:
        """Read at most *max_bytes* from an aiohttp response and decode safely as UTF-8."""
        chunks: List[bytes] = []
        total = 0
        async for chunk in resp.content.iter_chunked(65536):
            remaining = max_bytes - total
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")

    async def _fetch_asset_for_scan(
        self, session: aiohttp.ClientSession, url: str
    ) -> Optional[Tuple[bytes, str, Dict[str, str], str]]:
        proxy = self._settings.proxy or None
        max_scan_size = 10 * 1024 * 1024  # 10MB safety cap for scannable assets
        domain = urlparse(url).netloc.lower()
        try:
            t0 = time.time()
            async with session.get(url, proxy=proxy) as resp:
                latency = time.time() - t0
                resp_headers = _headers_to_dict(resp.headers)
                await self._throttle.record(
                    domain, latency, resp.status, resp_headers, floor=self._settings.delay
                )
                self._record_redirect_hops(resp, url)
                if resp.status != 200:
                    return None
                cl = resp.headers.get("Content-Length")
                if cl:
                    try:
                        if int(cl) > max_scan_size:
                            return None
                    except (TypeError, ValueError):
                        pass
                sm_hdr = resp.headers.get("SourceMap") or resp.headers.get("X-SourceMap")
                if sm_hdr:
                    self._add(sm_hdr.strip(), url)
                chunks: List[bytes] = []
                total = 0
                async for chunk in resp.content.iter_chunked(65536):
                    total += len(chunk)
                    if total > max_scan_size:
                        return None
                    chunks.append(chunk)
                content_type = resp.headers.get("Content-Type", "")
                return b"".join(chunks), content_type, resp_headers, str(resp.url)
        except Exception:
            return None

    async def _fetch_text(
        self, session: aiohttp.ClientSession, url: str
    ) -> Optional[str]:
        fetched = await self._fetch_asset_for_scan(session, url)
        if fetched is None:
            return None
        return fetched[0].decode("utf-8", errors="replace")

    async def _handle_source_map(self, content: str, map_url: str) -> None:
        """Parse a source map JSON; save embedded sourcesContent to disk."""
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, ValueError, RecursionError, TypeError):
            return
        if not isinstance(data, dict):
            return

        sources = data.get("sources", [])
        sources_content = data.get("sourcesContent", [])
        if not isinstance(sources, list):
            sources = []
        if not isinstance(sources_content, list):
            sources_content = []
        if not sources_content:
            for src in sources:
                if isinstance(src, str):
                    self._add(src, map_url)
            return

        for src_path, src_text in zip(sources, sources_content):
            if self._is_cancelled():
                return
            if self._downloaded_count >= self._settings.max_files:
                self._emit_log(
                    f"Source map extraction capped at max_files={self._settings.max_files}"
                )
                return
            if not isinstance(src_path, str) or not isinstance(src_text, str):
                continue
            if len(src_text) > _MAX_SOURCEMAP_ENTRY_BYTES:
                self._emit_log(f"Skipping oversized source map entry {src_path}")
                continue
            resolved = _normalize_url(src_path, map_url)
            if resolved:
                local = _sanitize_path(resolved, self._settings.output_dir)
            else:
                safe_name = _WINDOWS_RESERVED.sub("_", src_path).replace("..", "_").lstrip("/\\")
                parsed_map = urlparse(map_url)
                host = _WINDOWS_RESERVED.sub("_", parsed_map.hostname or "unknown")
                base_out = Path(resolve_output_dir(self._settings.output_dir), host, "_sourcemap").resolve()
                target_path = (base_out / safe_name).resolve()
                try:
                    target_path.relative_to(base_out)
                except ValueError:
                    import hashlib
                    h = hashlib.sha256(src_path.encode("utf-8", errors="replace")).hexdigest()[:12]
                    target_path = base_out / f"safe_src_{h}.txt"
                local = str(target_path)

            try:
                local = self._safe_write_text(local, src_text)
                size = len(src_text.encode("utf-8", errors="replace"))
                self._results.append(
                    FileResult(
                        url=src_path,
                        status=200,
                        size=size,
                        content_type="text/plain",
                        local_path=local,
                    )
                )
                self._downloaded_count += 1
                self._total_bytes += size
            except Exception as exc:
                self._emit_log(f"Failed to save source map entry {src_path}: {exc}")

    # ------------------------------------------------------------------
    # Phase 8: Dynamic browser capture (Stealth Playwright + Network Recorder)
    # ------------------------------------------------------------------

    async def _dynamic_capture(self) -> None:
        """Use Playwright with hardened stealth, Shadow DOM extraction and API recording."""
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self._emit_log(
                "Playwright not installed — skipping dynamic capture. "
                "Install with: pip install playwright && playwright install chromium"
            )
            return

        self._ensure_playwright_browsers_path()

        captured: Set[str] = set()

        try:
            async with async_playwright() as pw:
                launch_options: Dict[str, Any] = {
                    "headless": True,
                    "args": STEALTH_CHROMIUM_ARGS,
                }
                if self._settings.proxy:
                    launch_options["proxy"] = {"server": self._settings.proxy}

                browser = None
                context = None
                page = None
                try:
                    browser = await self._launch_browser(pw, launch_options)

                    profile = get_stealth_profile(0)
                    ua_clean = (self._settings.user_agent or "").strip()
                    effective_ua = (
                        profile["user_agent"]
                        if (not ua_clean or ua_clean.lower() == DEFAULT_USER_AGENT.lower())
                        else ua_clean
                    )
                    pw_extra_headers = self._playwright_extra_headers()
                    context_kwargs: Dict[str, Any] = {
                        "viewport": {"width": 1920, "height": 1080},
                        "user_agent": effective_ua,
                        "ignore_https_errors": True,
                    }
                    if pw_extra_headers:
                        context_kwargs["extra_http_headers"] = pw_extra_headers

                    context = await browser.new_context(**context_kwargs)

                    # Inject stealth anti-fingerprinting and shadow DOM crawler
                    await context.add_init_script(script=STEALTH_INIT_SCRIPT)

                    # Inject custom & auth cookies safely (including localhost/IP and JSON cookie values)
                    await self._inject_playwright_cookies(context)

                    page = await context.new_page()

                    # Response listener for asset discovery and API capture
                    async def _on_response(response) -> None:
                        try:
                            u = response.url
                            if not u or urlparse(u).scheme not in ("http", "https"):
                                return
                            if is_ad_or_tracker(u):
                                return
                            captured.add(u)

                            ct = response.headers.get("content-type", "").lower()
                            status = response.status
                            req = response.request
                            method = req.method
                            res_type = req.resource_type

                            is_binary_ct = any(
                                b in ct
                                for b in ("image/", "audio/", "video/", "font/", "application/pdf", "application/octet-stream", "application/zip")
                            )
                            is_text_api = any(
                                t in ct
                                for t in ("application/json", "text/", "javascript", "xml", "graphql", "x-www-form-urlencoded")
                            )
                            body_preview = ""
                            if not is_binary_ct and (is_text_api or "/api/" in u or "/graphql" in u):
                                try:
                                    body_bytes = await response.body()
                                    body_preview = body_bytes[:4000].decode("utf-8", errors="replace")
                                except Exception:
                                    pass

                            rec_id = self._network_recorder.record_response(
                                url=u, method=method, status=status,
                                resource_type=res_type, content_type=ct,
                                post_data=req.post_data or "",
                                response_preview=body_preview,
                                headers=dict(response.headers),
                            )
                            rec = self._network_recorder._records.get(rec_id)
                            if rec:
                                rec_copy = dict(rec)
                                rec_copy["response_body"] = rec_copy.get("response_preview", "")
                                self._captured_requests.append(rec_copy)
                            if len(self._captured_requests) > self._network_recorder.max_records:
                                self._captured_requests = self._captured_requests[-self._network_recorder.max_records:]
                        except Exception:
                            pass

                    page.on("response", _on_response)

                    if self._is_cancelled():
                        return

                    # Navigate to root page (respect configured timeout)
                    try:
                        await page.goto(
                            self._base_url,
                            wait_until="domcontentloaded",
                            timeout=max(self._settings.timeout, 1) * 1000,
                        )
                    except Exception as e:
                        self._emit_log(f"Navigation note: {e}")

                    if self._is_cancelled():
                        return

                    # Wait up to 5s for network idle
                    try:
                        await page.wait_for_load_state("networkidle", timeout=5000)
                    except Exception:
                        pass

                    if self._is_cancelled():
                        return

                    # Auto-scroll to trigger lazy loading / IntersectionObservers
                    try:
                        await page.evaluate("""
                            async () => {
                                await new Promise((resolve) => {
                                    let totalHeight = 0;
                                    const distance = 400;
                                    const timer = setInterval(() => {
                                        const scrollHeight = document.body ? document.body.scrollHeight : 1000;
                                        window.scrollBy(0, distance);
                                        totalHeight += distance;
                                        if (totalHeight >= scrollHeight || totalHeight > 8000) {
                                            clearInterval(timer);
                                            resolve();
                                        }
                                    }, 80);
                                });
                            }
                        """)
                        await asyncio.sleep(0.5)
                    except Exception:
                        pass

                    if self._is_cancelled():
                        return

                    # Extract URLs from Shadow DOM
                    try:
                        shadow_urls = await page.evaluate(
                            "window.__extract_shadow_dom_urls ? window.__extract_shadow_dom_urls() : []"
                        )
                        for s_url in shadow_urls:
                            norm = _normalize_url(s_url, page.url)
                            if norm:
                                captured.add(norm)
                    except Exception:
                        pass

                    # Parse dynamic rendered HTML content
                    try:
                        rendered_html = await page.content()
                        if rendered_html:
                            self._parse_html_content(rendered_html, page.url)
                    except Exception:
                        pass

                finally:
                    if page:
                        try:
                            await page.close()
                        except Exception:
                            pass
                    if context:
                        try:
                            await context.close()
                        except Exception:
                            pass
                    if browser:
                        try:
                            await browser.close()
                        except Exception:
                            pass

            before = len(self._discovered)
            for url in captured:
                normalized = _normalize_url(url, self._base_url)
                if normalized:
                    if is_ad_or_tracker(normalized):
                        continue
                    self._discovered.add(normalized)
            new_count = len(self._discovered) - before
            self._emit_log(
                f"Stealth capture found {len(captured)} requests "
                f"({len(self._captured_requests)} APIs recorded, {new_count} new URLs)"
            )
        except Exception as exc:
            self._emit_log(f"Dynamic capture error (continuing): {exc}")

    # ------------------------------------------------------------------
    # Phase 9: Deduplicate & filter
    # ------------------------------------------------------------------

    def _filter_urls(self) -> List[str]:
        """Apply same-origin, external filters, tracker filters, and max_files cap."""
        origin_parsed = urlparse(self._origin)
        origin_netloc = origin_parsed.netloc.lower()
        already_downloaded = self._downloaded_urls | {
            r.url for r in self._results if r.url and r.status == 200 and r.local_path
        } | set(getattr(self._settings, "_perf_known_urls", None) or ())
        filtered: list[str] = []
        # Script/style bundles first: they carry the SPA route surface,
        # and an alphabetical cap can drop main.<hash>.js behind images.
        for url in sorted(
                self._discovered,
                key=lambda u: (0 if urlparse(u).path.lower().endswith(
                    (".js", ".mjs", ".cjs", ".css", ".map")) else 1, u)):
            if url in already_downloaded:
                continue
            from .scanners.discovery import is_destructive_path
            if is_destructive_path(url):
                continue  # never download DB-init/reset routes
            parsed = urlparse(url)
            if self._settings.same_origin_only:
                if parsed.netloc.lower() != origin_netloc:
                    if not self._settings.include_external:
                        continue
            # Drop known ad/tracker telemetry domains unless explicitly allowed
            if not self._settings.include_external and is_ad_or_tracker(url):
                continue
            # Check robots.txt
            if not self._is_robot_allowed(url):
                continue
            filtered.append(url)

        remaining_cap = max(0, self._settings.max_files - self._downloaded_count)
        if len(filtered) > remaining_cap:
            self._emit_log(
                f"Capping downloads from {len(filtered)} to "
                f"{remaining_cap} (max_files={self._settings.max_files}, already_downloaded={self._downloaded_count})"
            )
            filtered = filtered[:remaining_cap]

        return filtered

    # ------------------------------------------------------------------
    # Phase 10: Download all assets (concurrent + AutoThrottle)
    # ------------------------------------------------------------------

    async def _download_all(
        self, session: aiohttp.ClientSession, urls: List[str]
    ) -> None:
        """Download URLs concurrently with adaptive AutoThrottle rate limiting and bounded task queue."""
        if not urls:
            return
        total = len(urls) + self._downloaded_count
        worker_count = min(
            max(1, getattr(self, "_download_workers",
                           self._settings.workers)), len(urls))
        queue: asyncio.Queue[str] = asyncio.Queue()
        for u in urls:
            queue.put_nowait(u)

        async def _worker() -> None:
            while not self._is_cancelled():
                try:
                    url = queue.get_nowait()
                except asyncio.QueueEmpty:
                    break

                domain = urlparse(url).netloc.lower()

                # Per-domain pacing lock — reserve timing slot
                self._bound_domain_maps()
                async with self._domain_locks[domain]:
                    last_time = self._domain_last_request.get(domain, 0.0)
                    d = self._throttle.delay_for(domain, floor=self._settings.delay)
                    elapsed = time.time() - last_time
                    if elapsed < d:
                        if await self._cancellable_sleep(d - elapsed):
                            queue.task_done()
                            break
                    self._domain_last_request[domain] = time.time()

                if self._total_bytes >= _MAX_TOTAL_DOWNLOAD_BYTES:
                    if not getattr(self, "_download_budget_logged", False):
                        self._download_budget_logged = True
                        self._emit_log("Download mirror budget reached — skipping remaining downloads")
                    queue.task_done()
                    continue
                # Perform actual network download OUTSIDE lock for true worker concurrency
                result = await self._download_one(session, url)

                self._results.append(result)
                queue.task_done()

                if self._is_cancelled() and result.error == "Cancelled":
                    break

                if result.error:
                    self._failed_count += 1
                    self._callback(
                        ProgressEvent(
                            event_type=EventType.FILE_FAILED,
                            message=f"Failed: {url} — {result.error}",
                            downloaded=self._downloaded_count,
                            failed=self._failed_count,
                            total=total,
                        )
                    )
                else:
                    self._downloaded_count += 1
                    self._total_bytes += result.size
                    self._callback(
                        ProgressEvent(
                            event_type=EventType.FILE_DOWNLOADED,
                            message=(
                                f"Downloaded: {url} "
                                f"({_format_size(result.size)})"
                            ),
                            downloaded=self._downloaded_count,
                            failed=self._failed_count,
                            total=total,
                        )
                    )

        tasks = []
        for _ in range(worker_count):
            t = asyncio.create_task(_worker())
            tasks.append(t)
            self._background_tasks.add(t)
            t.add_done_callback(self._background_tasks.discard)
        try:
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

    async def _download_one(
        self, session: aiohttp.ClientSession, url: str
    ) -> FileResult:
        """Download a single URL to disk (streaming) with AutoThrottle and transient retry backoff."""
        import random

        local_path = _sanitize_path(url, self._settings.output_dir)
        proxy = self._settings.proxy or None
        domain = urlparse(url).netloc.lower()
        max_file_size = 100 * 1024 * 1024  # 100MB safety cap
        max_attempts = 3

        for attempt in range(max_attempts):
            if self._is_cancelled():
                return FileResult(url=url, error="Cancelled")
            tmp_path: Optional[str] = None
            try:
                t0 = time.time()
                async with session.get(url, proxy=proxy) as resp:
                    latency = time.time() - t0
                    resp_headers = _headers_to_dict(resp.headers)
                    await self._throttle.record(
                        domain, latency, resp.status, resp_headers, floor=self._settings.delay
                    )
                    self._record_redirect_hops(resp, url)

                    if resp.status in _TRANSIENT_HTTP_STATUSES and attempt < max_attempts - 1:
                        retry_after = parse_retry_after(resp_headers)
                        if retry_after is not None and retry_after > 0:
                            wait_sec = min(retry_after, 15.0)
                        else:
                            wait_sec = min((2.0 ** (attempt + 1)) + random.uniform(0.1, 0.5), 15.0)
                        self._emit_log(
                            f"Transient HTTP {resp.status} on {url} — backing off "
                            f"{wait_sec:.1f}s (attempt {attempt + 1}/{max_attempts})"
                        )
                        if await self._cancellable_sleep(wait_sec):
                            return FileResult(url=url, error="Cancelled")
                        continue

                    if resp.status != 200:
                        return FileResult(
                            url=url,
                            status=resp.status,
                            error=f"HTTP {resp.status}",
                        )

                    content_type = resp.headers.get("Content-Type", "")
                    content_length = resp.headers.get("Content-Length")
                    if content_length:
                        try:
                            if int(content_length) > max_file_size:
                                return FileResult(
                                    url=url,
                                    status=resp.status,
                                    error=f"File exceeds max size limit ({content_length} bytes)",
                                )
                        except (TypeError, ValueError):
                            pass

                    # Stream response directly to a temporary file so peak RAM stays ~64KB
                    local_path, tmp_path = self._prepare_stream_target(local_path)
                    size = 0
                    with open(tmp_path, "wb") as fh:
                        async for chunk in resp.content.iter_chunked(65536):
                            if self._is_cancelled():
                                self._remove_quietly(tmp_path)
                                return FileResult(url=url, error="Cancelled")
                            size += len(chunk)
                            if size > max_file_size:
                                fh.close()
                                self._remove_quietly(tmp_path)
                                return FileResult(
                                    url=url,
                                    status=resp.status,
                                    error="File exceeded max size limit",
                                )
                            fh.write(chunk)

                    with self._fs_lock:
                        if os.path.isdir(local_path):
                            local_path = os.path.join(local_path, "index.html")
                        os.replace(tmp_path, local_path)
                        tmp_path = None
                        self._persisted_bytes = getattr(self, "_persisted_bytes", 0) + size

                    return FileResult(
                        url=url,
                        status=200,
                        size=size,
                        content_type=content_type,
                        local_path=local_path,
                        response_headers=resp_headers,
                    )

            except asyncio.CancelledError:
                self._remove_quietly(tmp_path)
                return FileResult(url=url, error="Cancelled")
            except _TRANSIENT_NETWORK_ERRORS as exc:
                self._remove_quietly(tmp_path)
                if attempt < max_attempts - 1 and not self._is_cancelled():
                    wait_sec = min((2.0 ** attempt) + random.uniform(0.1, 0.4), 10.0)
                    self._emit_log(
                        f"Transient network error on {url} ({exc}) — retrying "
                        f"in {wait_sec:.1f}s (attempt {attempt + 1}/{max_attempts})"
                    )
                    if await self._cancellable_sleep(wait_sec):
                        return FileResult(url=url, error="Cancelled")
                    continue
                if isinstance(exc, asyncio.TimeoutError):
                    return FileResult(url=url, error="Timeout")
                return FileResult(url=url, error=f"Network error: {exc}")
            except aiohttp.ClientSSLError as exc:
                self._remove_quietly(tmp_path)
                return FileResult(url=url, error=f"SSL error: {exc}")
            except aiohttp.ClientError as exc:
                self._remove_quietly(tmp_path)
                return FileResult(url=url, error=f"Network error: {exc}")
            except OSError as exc:
                self._remove_quietly(tmp_path)
                return FileResult(url=url, error=f"File write error: {exc}")
            except Exception as exc:
                self._remove_quietly(tmp_path)
                return FileResult(url=url, error=str(exc))

        return FileResult(url=url, error="Rate limited after retry")

    # ------------------------------------------------------------------
    # Phase 11: Write report.json
    # ------------------------------------------------------------------

    def _write_report(self, report: RipReport) -> None:
        try:
            out_dir = resolve_output_dir(self._settings.output_dir)
            os.makedirs(out_dir, exist_ok=True)
            report_path = os.path.join(out_dir, "report.json")
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(report.to_json(indent=2))
            self._emit_log(f"Report saved to {report_path}")
        except Exception as exc:
            self._emit_log(f"Failed to write report: {exc}")

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _ensure_playwright_browsers_path() -> None:
        """Only point PLAYWRIGHT_BROWSERS_PATH to managed dir when a binary actually exists there."""
        if "PLAYWRIGHT_BROWSERS_PATH" in os.environ:
            return
        try:
            from .dependencies import BrowserManager
            mgr = BrowserManager()
            if mgr._find_managed_browser_path() is not None:
                os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(mgr.BROWSER_DIR)
        except Exception:
            pass

    def _has_auth_session(self) -> bool:
        s = self._settings
        return bool(
            getattr(s, "auth_cookie", "") or getattr(s, "custom_cookies", "")
            or getattr(s, "auth_token", "")
            or getattr(s, "identity_a_cookie", "")
            or getattr(s, "identity_a_token", ""))

    def _effective_depth(self) -> int:
        """Crawl depth, with an authenticated floor of 3.

        Root-seeded authenticated scans otherwise stop at the
        post-login landing page (depth 2): its links are recorded
        as known endpoints but never visited, so their forms and
        parameters never reach the scanner surface. One extra
        level visits the authenticated area itself. Explicit
        depth 1 (single page) and depth >= 3 are unchanged;
        pattern/max-files anti-loop budgets still bound the crawl.
        """
        try:
            depth = int(self._settings.depth or 1)
        except (TypeError, ValueError):
            depth = 1
        if depth == 2 and self._has_auth_session():
            return 3
        return depth

    def _merge_auth_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Merge custom/auth cookies and bearer token into headers case-insensitively."""
        cookie_parts: List[str] = []
        existing_cookie_key = next((k for k in headers if k.lower() == "cookie"), None)
        if existing_cookie_key and headers[existing_cookie_key]:
            cookie_parts.append(headers[existing_cookie_key].strip().rstrip(";"))
        auth_cookie = self._settings.auth_cookie or getattr(
            self._settings, "identity_a_cookie", "")
        for raw_c in (self._settings.custom_cookies, auth_cookie):
            if raw_c:
                cleaned = raw_c.strip()
                if cleaned.lower().startswith("cookie:"):
                    cleaned = cleaned.split(":", 1)[1].strip()
                cleaned = cleaned.rstrip(";")
                if cleaned:
                    cookie_parts.append(cleaned)
        if cookie_parts:
            if existing_cookie_key and existing_cookie_key != "Cookie":
                del headers[existing_cookie_key]
            headers["Cookie"] = "; ".join(cookie_parts)

        auth_token = self._settings.auth_token or getattr(
            self._settings, "identity_a_token", "")
        if auth_token and not any(k.lower() == "authorization" for k in headers):
            tok = auth_token.strip()
            headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
        return headers

    def _playwright_extra_headers(self) -> Dict[str, str]:
        """Build Playwright extra_http_headers without document-only Sec-Fetch-* or Cookie/UA overrides."""
        skip_lower = {
            "user-agent",
            "cookie",
            "accept-encoding",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
            "sec-fetch-user",
            "upgrade-insecure-requests",
        }
        merged: Dict[str, str] = {}
        for k, v in (self._settings.custom_headers or {}).items():
            if k.lower() not in skip_lower:
                merged[k] = v
        if self._settings.auth_token and not any(k.lower() == "authorization" for k in merged):
            tok = self._settings.auth_token.strip()
            merged["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
        return merged

    @staticmethod
    def _parse_cookie_header(raw_cookie_str: str) -> List[Tuple[str, str, str]]:
        """Parse Cookie header string into (name, value, path) tuples, handling JSON values."""
        cleaned = (raw_cookie_str or "").strip()
        if cleaned.lower().startswith("cookie:"):
            cleaned = cleaned.split(":", 1)[1].strip()
        if not cleaned:
            return []

        from http.cookies import SimpleCookie
        sc = SimpleCookie()
        parsed_pairs: List[Tuple[str, str, str]] = []
        try:
            sc.load(cleaned)
            for k, morsel in sc.items():
                parsed_pairs.append((k, morsel.value, morsel.get("path") or "/"))
        except Exception:
            parsed_pairs = []

        if parsed_pairs:
            return parsed_pairs

        # Fallback manual split when SimpleCookie rejects unquoted JSON/special chars
        for segment in cleaned.split(";"):
            part = segment.strip()
            if not part or "=" not in part:
                continue
            name, val = part.split("=", 1)
            name = name.strip()
            if name and name.lower() not in ("path", "domain", "expires", "max-age", "samesite", "secure", "httponly"):
                parsed_pairs.append((name, val.strip(), "/"))
        return parsed_pairs

    async def _inject_playwright_cookies(self, context) -> None:
        """Inject custom & auth cookies into Playwright context safely across domains and IP/localhost."""
        domain = urlparse(self._base_url).hostname or ""
        all_cookie_str = "; ".join(
            p.strip().rstrip(";")
            for p in (self._settings.custom_cookies,
                      self._settings.auth_cookie or getattr(
                          self._settings, "identity_a_cookie", ""))
            if p and p.strip()
        )
        if not all_cookie_str or not domain:
            return
        pairs = self._parse_cookie_header(all_cookie_str)
        if not pairs:
            return
        is_ip_or_local = (
            domain in ("localhost", "127.0.0.1", "::1")
            or ":" in domain
            or bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain))
        )
        cookies_to_add = []
        for k, v, cpath in pairs:
            if is_ip_or_local:
                # Playwright forbids passing both 'url' and 'path'
                cookies_to_add.append({"name": k, "value": v, "url": self._base_url})
            else:
                cookies_to_add.append({"name": k, "value": v, "domain": domain, "path": cpath or "/"})
        if cookies_to_add:
            try:
                await context.add_cookies(cookies_to_add)
            except Exception as exc:
                self._emit_log(f"Cookie note: {exc}")

    def _path_contained(self, url: str) -> bool:
        """Base-path containment for same-origin URLs (robots exempt)."""
        from .scope_path import path_in_scope, scope_prefixes
        prefixes = scope_prefixes(self._settings)
        if not prefixes:
            return True
        path = urlparse(url).path or "/"
        if path == "/robots.txt":
            return True
        return path_in_scope(path, prefixes)

    def _is_page_in_scope(self, url: str) -> bool:
        """Check whether a crawled page URL matches same_origin_only or subdomain scope."""
        origin_parsed = urlparse(self._origin)
        page_parsed = urlparse(url)
        if page_parsed.scheme not in ("http", "https"):
            return False
        if self._settings.same_origin_only:
            if page_parsed.netloc.lower() != origin_parsed.netloc.lower():
                return False
            return self._path_contained(url)
        origin_host = (origin_parsed.hostname or "").lower()
        page_host = (page_parsed.hostname or "").lower()
        return page_host == origin_host or page_host.endswith("." + origin_host)

    def _is_asset_in_scope(self, url: str) -> bool:
        """Check whether a scannable asset URL is permitted under same_origin_only / include_external."""
        if self._settings.include_external or not self._settings.same_origin_only:
            return True
        if urlparse(url).netloc.lower() != urlparse(self._origin).netloc.lower():
            return False
        return self._path_contained(url)

    def _safe_write_text(self, local_path: str, text: str) -> str:
        return self._safe_write_bytes(local_path, text.encode("utf-8", errors="replace"))

    def _ensure_parent_dirs(self, local_path: str) -> str:
        """Create parent directories and resolve existing file/directory collisions under _fs_lock."""
        out_abs = os.path.abspath(resolve_output_dir(self._settings.output_dir))
        parent_dir = os.path.dirname(os.path.abspath(local_path))

        # Walk ancestors between out_abs and parent_dir; if any ancestor is an existing file,
        # convert it into <ancestor>/index.html and update matching FileResult.local_path.
        ancestors: List[str] = []
        cur = parent_dir
        while cur and cur != out_abs and len(cur) > len(out_abs):
            ancestors.append(cur)
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        for anc in reversed(ancestors):
            if os.path.isfile(anc):
                tmp_path = anc + ".__wr_tmp__"
                os.replace(anc, tmp_path)
                os.makedirs(anc, exist_ok=True)
                moved_path = os.path.join(anc, "index.html")
                os.replace(tmp_path, moved_path)
                for r in self._results:
                    if r.local_path and os.path.abspath(r.local_path) == anc:
                        r.local_path = moved_path

        os.makedirs(parent_dir, exist_ok=True)
        if os.path.isdir(local_path):
            local_path = os.path.join(local_path, "index.html")
        return local_path

    def _prepare_stream_target(self, local_path: str) -> Tuple[str, str]:
        """Prepare parent directories and return (final_path, unique_temp_path)."""
        import uuid
        # Mirror budget gate for streamed downloads: no byte count yet,
        # refuse new streams once persisted total already hit the cap.
        if getattr(self, "_persisted_bytes", 0) >= _MAX_TOTAL_DOWNLOAD_BYTES:
            raise OSError("download mirror budget reached")
        with self._fs_lock:
            resolved = self._ensure_parent_dirs(local_path)
            tmp_path = f"{resolved}.__wr_tmp__.{uuid.uuid4().hex[:8]}"
            return resolved, tmp_path

    @staticmethod
    def _remove_quietly(path: Optional[str]) -> None:
        if not path:
            return
        try:
            if os.path.exists(path):
                os.unlink(path)
        except OSError:
            pass

    def _safe_write_bytes(self, local_path: str, data: bytes) -> str:
        """Atomically write file safely under lock, resolving file/directory path collisions."""
        import uuid
        # Total mirror budget across every persist path (deep-scan assets
        # bypassed _download_all and wrote 200MB on KAYAK).
        if getattr(self, "_persisted_bytes", 0) + len(data) > _MAX_TOTAL_DOWNLOAD_BYTES:
            raise OSError("download mirror budget reached")
        self._persisted_bytes = getattr(self, "_persisted_bytes", 0) + len(data)
        with self._fs_lock:
            local_path = self._ensure_parent_dirs(local_path)
            tmp_path = f"{local_path}.__wr_tmp__.{uuid.uuid4().hex[:8]}"
            try:
                with open(tmp_path, "wb") as f:
                    f.write(data)
                os.replace(tmp_path, local_path)
            except BaseException:
                self._remove_quietly(tmp_path)
                raise
            return local_path

    def _record_redirect_hops(self, resp: Any, original_url: str) -> None:
        """Preserve pre-redirect parameterized URLs in captured_requests when HTTP redirects occur."""
        final_url = str(getattr(resp, "url", "") or "")
        history = getattr(resp, "history", None) or ()
        hops: List[Tuple[str, int, Dict[str, str]]] = []
        for h in history:
            h_url = str(getattr(h, "url", "") or "")
            if h_url:
                hops.append((h_url, int(getattr(h, "status", 302) or 302), _headers_to_dict(getattr(h, "headers", None))))
        if original_url and final_url and original_url != final_url:
            if not any(hu == original_url for hu, _, _ in hops):
                hops.append((original_url, 302, {}))

        for hop_url, hop_status, hop_headers in hops:
            if not urlparse(hop_url).query:
                continue
            if hop_url in self._recorded_redirect_urls:
                continue
            self._recorded_redirect_urls.add(hop_url)
            rec_id = self._network_recorder.record_response(
                url=hop_url,
                method="GET",
                status=hop_status,
                resource_type="document",
                content_type=hop_headers.get("Content-Type", ""),
                headers=hop_headers,
            )
            rec = self._network_recorder._records.get(rec_id)
            if rec:
                rec_copy = dict(rec)
                rec_copy["response_body"] = rec_copy.get("response_preview", "")
                self._captured_requests.append(rec_copy)
                if len(self._captured_requests) > self._network_recorder.max_records:
                    self._captured_requests = self._captured_requests[-self._network_recorder.max_records:]

    def _bound_domain_maps(self) -> None:
        """Evict idle domain pacing entries when distinct domains exceed _MAX_DOMAIN_ENTRIES."""
        if len(self._domain_last_request) > _MAX_DOMAIN_ENTRIES:
            oldest = sorted(self._domain_last_request.items(), key=lambda kv: kv[1])
            for dom, _ in oldest[: len(oldest) - (_MAX_DOMAIN_ENTRIES // 2)]:
                self._domain_last_request.pop(dom, None)
                lock = self._domain_locks.get(dom)
                if lock is not None and not lock.locked():
                    self._domain_locks.pop(dom, None)

    async def _cancellable_sleep(self, seconds: float) -> bool:
        """Sleep up to *seconds*, returning True immediately if cancelled."""
        if seconds <= 0:
            return self._is_cancelled()
        if self._is_cancelled():
            return True
        try:
            await asyncio.wait_for(self._cancel_event.wait(), timeout=seconds)
            return True
        except asyncio.TimeoutError:
            return self._is_cancelled()

    def _add(self, raw_url: str, base: str) -> None:
        max_disc = min(max(int(self._settings.max_files or 0) * 20, 1000), _MAX_DISCOVERED_URLS)
        if len(self._discovered) >= max_disc:
            return
        normalized = _normalize_url(raw_url, base)
        if normalized:
            if _RE_DESTRUCTIVE_PATH.search(urlparse(normalized).path or ""):
                return
            if not self._settings.include_external and is_ad_or_tracker(normalized):
                return
            from .scanners.discovery import is_destructive_path
            if is_destructive_path(normalized):
                return  # DB-init/reset routes are never crawl targets
            self._discovered.add(normalized)

    def _is_cancelled(self) -> bool:
        if self._cancel_event.is_set():
            return True
        if self._deadline is not None and time.monotonic() >= self._deadline:
            if not self._deadline_logged:
                self._deadline_logged = True
                self._emit_log("Time budget reached — stopping crawl/download, keeping findings so far")
            return True
        return False

    def _emit_phase(self, phase: str) -> None:
        self._callback(
            ProgressEvent(
                event_type=EventType.PHASE_CHANGE,
                message=phase,
                downloaded=self._downloaded_count,
                failed=self._failed_count,
                total=len(self._discovered),
                phase=phase,
            )
        )

    def _emit_log(self, message: str) -> None:
        logger.info(message)
        self._callback(
            ProgressEvent(
                event_type=EventType.LOG,
                message=message,
                downloaded=self._downloaded_count,
                failed=self._failed_count,
                total=len(self._discovered),
            )
        )

    def _build_report(
        self, start: datetime, *, cancelled: bool = False, unreachable: bool = False
    ) -> RipReport:
        return RipReport(
            url=self._base_url,
            start_time=start.isoformat(),
            end_time=datetime.now(timezone.utc).isoformat(),
            settings=self._settings.to_dict(),
            files=list(self._results),
            total_downloaded=self._downloaded_count,
            total_failed=self._failed_count,
            total_size=self._total_bytes,
            pages_crawled=self._pages_crawled,
            pages=list(self._pages),
            captured_requests=list(self._captured_requests),
            errors=list(self._errors),
            unreachable=unreachable or getattr(self, "_unreachable", False),
        )
