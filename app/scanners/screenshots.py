"""
Screenshot capture scanner for WebRipper Recon 6.3.

Auto-screenshots admin panels, login pages, and interesting endpoints.
Uses Playwright (bundled with WebRipper) for browser-based captures.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import tempfile
import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from .. import DEFAULT_USER_AGENT
from ..ledger import record_exchange
from .base import BaseScanner
from ..models import Finding, ScanResult, Severity


# Patterns that indicate interesting pages worth screenshotting
_INTERESTING_PATTERNS = re.compile(
    r"(?:login|signin|sign-in|auth|admin|dashboard|panel|manager|console|portal|backend"
    r"|wp-admin|wp-login|phpmyadmin|cpanel|webmail|owa|remote|vpn|sso|register"
    r"|signup|sign-up|forgot|reset|password|account|profile|settings|config"
    r"|api/docs|swagger|graphql|api-explorer|status|health|debug|monitoring"
    r"|upload|file-manager|terminal|shell|\.env|\.git|backup)",
    re.IGNORECASE,
)

_STATIC_ASSET_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3", ".webm",
)

_COOKIE_ATTRS = frozenset({
    "path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "priority",
})


def _parse_playwright_cookies(cookie_sources: List[str], target_url: str) -> List[Dict[str, str]]:
    """Parse cookie header strings into Playwright add_cookies dicts safely."""
    parsed_target = urlparse(target_url)
    hostname = (parsed_target.hostname or "").strip()
    origin_url = (
        f"{parsed_target.scheme}://{parsed_target.netloc}/"
        if parsed_target.scheme and parsed_target.netloc
        else ""
    )

    is_ip_or_local = not hostname or hostname.lower() == "localhost"
    if hostname and not is_ip_or_local:
        try:
            ipaddress.ip_address(hostname)
            is_ip_or_local = True
        except ValueError:
            pass

    if not hostname and not origin_url:
        return []

    cookies: List[Dict[str, str]] = []
    seen_names: Set[str] = set()
    for raw in cookie_sources:
        if not raw:
            continue
        cleaned = raw.strip()
        if cleaned.lower().startswith("cookie:"):
            cleaned = cleaned.split(":", 1)[1].strip()
        for part in cleaned.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            key, val = part.split("=", 1)
            key = key.strip()
            val = val.strip()
            if not key or key.lower() in _COOKIE_ATTRS or key in seen_names:
                continue
            seen_names.add(key)
            entry: Dict[str, str] = {"name": key, "value": val}
            if is_ip_or_local and origin_url:
                entry["url"] = origin_url
            elif hostname:
                entry["domain"] = hostname
                entry["path"] = "/"
            elif origin_url:
                entry["url"] = origin_url
            cookies.append(entry)
    return cookies


def _is_html_candidate(file_result: Any) -> bool:
    """Return True if a crawled FileResult represents an HTML page (not JS/CSS/images)."""
    ct = (getattr(file_result, "content_type", "") or "").lower()
    if ct and "html" not in ct and "xhtml" not in ct:
        return False
    path_lower = urlparse(file_result.url).path.lower()
    if any(path_lower.endswith(ext) for ext in _STATIC_ASSET_EXTS):
        return False
    return True


class ScreenshotScanner(BaseScanner):
    """Captures screenshots of interesting pages (login, admin, dashboards)."""

    @property
    def name(self) -> str:
        return "screenshots"

    @property
    def description(self) -> str:
        return "Auto-captures screenshots of admin panels, login pages, and interesting endpoints"

    def scan(self) -> ScanResult:
        start = time.time()
        self._log("Identifying pages to screenshot...")

        # Identify interesting URLs
        interesting: List[Dict] = []
        seen_urls: Set[str] = set()

        for f in self._report.files:
            if not f.url or f.error:
                continue
            url_lower = f.url.lower()
            if f.url in seen_urls:
                continue

            # Only screenshot HTML pages that returned 200 OK
            if f.status and f.status != 200:
                continue
            if not _is_html_candidate(f):
                continue

            # Check if URL matches interesting patterns
            path = urlparse(f.url).path
            if _INTERESTING_PATTERNS.search(url_lower) or _INTERESTING_PATTERNS.search(path):
                category = self._categorize_url(url_lower)
                interesting.append({"url": f.url, "category": category})
                seen_urls.add(f.url)

        if not interesting:
            self._log("No interesting pages found to screenshot")
            return self._build_result(start, screenshots=0)

        # Limit to 20 pages to avoid excessive time
        interesting = interesting[:20]
        self._log(f"Found {len(interesting)} interesting pages to screenshot")

        # Create screenshots directory
        if self._settings.output_dir:
            screenshot_dir = os.path.join(self._settings.output_dir, "screenshots")
            os.makedirs(screenshot_dir, exist_ok=True)
        else:
            screenshot_dir = tempfile.mkdtemp(prefix="webripper_screenshots_")

        # Capture screenshots
        captured = []
        try:
            captured = self._run_coro_sync(
                self._capture_screenshots(interesting, screenshot_dir)
            )
        except Exception as e:
            self._log(f"Screenshot capture error: {e}")
            self._add_finding(Finding(
                severity=Severity.INFO,
                category="screenshots",
                title="Screenshot Capture Failed",
                description=f"Could not capture screenshots: {e}. Playwright/Chromium may not be available.",
                url=self._settings.url,
                metadata={
                    "exploit": "N/A — informational",
                    "impact": "Screenshots not available in report",
                    "cwe": "", "owasp": "", "time_to_exploit": "N/A",
                },
            ))

        # Create findings for each captured screenshot
        for cap in captured:
            sev = Severity.HIGH if cap["category"] in ("admin", "debug") else (
                Severity.MEDIUM if cap["category"] in ("login", "upload") else Severity.INFO
            )
            self._add_finding(Finding(
                severity=sev,
                category="screenshots",
                title=f"Screenshot: {cap['category'].title()} — {cap['url'][:60]}",
                description=f"Captured screenshot of {cap['category']} page: {cap['url']}",
                evidence=f"Screenshot saved: {cap['path']}",
                url=cap["url"],
                remediation=self._get_remediation(cap["category"]),
                metadata={
                    "screenshot_path": cap["path"],
                    "page_category": cap["category"],
                    "url": cap["url"],
                    "exploit": self._get_exploit_info(cap["category"]),
                    "impact": self._get_impact(cap["category"]),
                    "cwe": "CWE-200",
                    "owasp": "A01:2021 Broken Access Control",
                    "time_to_exploit": "~5 minutes",
                },
            ))

        self._log(f"Screenshot scan complete: {len(captured)} pages captured")
        return self._build_result(start, screenshots=len(captured))

    def _resolve_browser_executable(self) -> Optional[str]:
        """Resolve Chromium path via BrowserManager without trapping PLAYWRIGHT_BROWSERS_PATH on empty dirs."""
        had_pw_env = "PLAYWRIGHT_BROWSERS_PATH" in os.environ
        try:
            from ..dependencies import BrowserManager
            bm = BrowserManager()
            exe_path = bm.get_browser_path()
            if not had_pw_env:
                if exe_path is None or not str(exe_path).startswith(str(bm.BROWSER_DIR)):
                    os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
            if exe_path is not None and exe_path.is_file():
                return str(exe_path)
        except Exception:
            if not had_pw_env:
                os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
        return None

    async def _launch_browser(self, pw: Any, base_options: Dict[str, Any]) -> Any:
        """Launch Playwright browser with Chromium -> msedge -> chrome -> default-path fallback."""
        try:
            return await pw.chromium.launch(**base_options)
        except Exception as e_chromium:
            # Try Microsoft Edge channel (without managed executable_path override)
            fallback_base = {k: v for k, v in base_options.items() if k != "executable_path"}
            for channel in ("msedge", "chrome"):
                try:
                    opts = dict(fallback_base)
                    opts["channel"] = channel
                    browser = await pw.chromium.launch(**opts)
                    self._log(f"Using system {channel} for screenshot capture")
                    return browser
                except Exception:
                    pass

            # Retry without PLAYWRIGHT_BROWSERS_PATH if set to an incompatible/empty dir
            if "PLAYWRIGHT_BROWSERS_PATH" in os.environ:
                saved = os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
                try:
                    return await pw.chromium.launch(**fallback_base)
                except Exception:
                    pass
                finally:
                    if saved is not None:
                        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = saved

            raise e_chromium

    async def _capture_screenshots(self, pages: List[Dict], output_dir: str) -> List[Dict]:
        """Capture screenshots using Playwright."""
        captured: List[Dict] = []
        from playwright.async_api import async_playwright

        base_options: Dict[str, Any] = {"headless": True}
        exe_path = self._resolve_browser_executable()
        if exe_path:
            base_options["executable_path"] = exe_path
        proxy = self._get_proxy()
        if proxy:
            base_options["proxy"] = {"server": proxy}

        parsed_target = urlparse(self._settings.url)
        target_origin = (parsed_target.scheme.lower(), parsed_target.netloc.lower())
        timeout_ms = int(max(1, self._settings.timeout or 30) * 1000)

        browser = None
        context = None
        page = None

        async with async_playwright() as p:
            try:
                browser = await self._launch_browser(p, base_options)
                context = await browser.new_context(
                    viewport={"width": 1280, "height": 720},
                    ignore_https_errors=True,
                    user_agent=self._settings.user_agent or DEFAULT_USER_AGENT,
                )

                # Inject custom_cookies + auth_cookie cleanly
                cookie_sources = [
                    getattr(self._settings, "custom_cookies", "") or "",
                    getattr(self._settings, "auth_cookie", "") or "",
                ]
                cookies = _parse_playwright_cookies(cookie_sources, self._settings.url)
                if cookies:
                    await context.add_cookies(cookies)

                # Extract custom headers (keep Authorization separate so we scope it to target origin)
                extra_headers: Dict[str, str] = {}
                auth_header_value = ""
                if self._settings.custom_headers:
                    for k, v in self._settings.custom_headers.items():
                        kl = k.lower()
                        if kl in ("cookie", "user-agent"):
                            continue
                        if kl == "authorization":
                            auth_header_value = v
                            continue
                        extra_headers[k] = v
                raw_tok = (getattr(self._settings, "auth_token", "") or "").strip()
                if raw_tok:
                    if raw_tok.lower().startswith("bearer "):
                        raw_tok = raw_tok[7:].strip()
                    if raw_tok:
                        auth_header_value = f"Bearer {raw_tok}"
                if extra_headers:
                    await context.set_extra_http_headers(extra_headers)

                page = await context.new_page()

                def _record_browser_response(resp: Any) -> None:
                    # Browser traffic is target traffic too: count every
                    # response in the exchange ledger (headers redacted
                    # by the ledger itself).
                    try:
                        record_exchange(
                            method=str(resp.request.method or "GET"),
                            url=str(resp.url or ""),
                            status=int(resp.status or 0),
                            response_headers=dict(resp.headers or {}),
                        )
                    except Exception:
                        pass

                try:
                    _on_result = page.on("response", _record_browser_response)
                    if asyncio.iscoroutine(_on_result):
                        _on_result.close()
                except Exception:
                    pass

                # Scope Authorization header strictly to the target origin (avoid leaking to CDNs)
                if auth_header_value and target_origin[0] and target_origin[1]:
                    async def _scope_auth_route(route: Any) -> None:
                        req_parsed = urlparse(route.request.url)
                        if (req_parsed.scheme.lower(), req_parsed.netloc.lower()) == target_origin:
                            headers = dict(route.request.headers)
                            headers["Authorization"] = auth_header_value
                            await route.continue_(headers=headers)
                        else:
                            await route.continue_()

                    await page.route("**/*", _scope_auth_route)

                for i, info in enumerate(pages):
                    if self._settings.delay > 0 and i > 0:
                        await asyncio.sleep(self._settings.delay)
                    try:
                        self._log(f"  Screenshotting ({i+1}/{len(pages)}): {info['url'][:60]}")
                        safe_name = re.sub(r'[^\w\-.]', '_', urlparse(info["url"]).path)[:50] or "index"
                        filename = f"{i:02d}_{info['category']}_{safe_name}.png"
                        filepath = os.path.join(output_dir, filename)

                        await page.goto(info["url"], timeout=timeout_ms, wait_until="domcontentloaded")
                        await page.wait_for_timeout(1000)  # Allow JS to render
                        await page.screenshot(path=filepath, full_page=False)

                        captured.append({
                            "url": info["url"],
                            "category": info["category"],
                            "path": filepath,
                        })
                    except Exception as e:
                        self._log(f"  Skip {info['url'][:40]}: {e}")
            finally:
                for res in (page, context, browser):
                    if res is not None:
                        try:
                            await res.close()
                        except Exception:
                            pass

        return captured

    @staticmethod
    def _categorize_url(url: str) -> str:
        """Categorize a URL by its type."""
        if re.search(r"admin|panel|dashboard|manager|console|backend|cpanel", url):
            return "admin"
        if re.search(r"login|signin|sign-in|auth|sso|wp-login", url):
            return "login"
        if re.search(r"register|signup|sign-up", url):
            return "registration"
        if re.search(r"swagger|api-doc|graphql|api-explorer", url):
            return "api_docs"
        if re.search(r"upload|file-manager", url):
            return "upload"
        if re.search(r"debug|status|health|monitoring|\.env|\.git", url):
            return "debug"
        if re.search(r"forgot|reset|password", url):
            return "password_reset"
        return "interesting"

    @staticmethod
    def _get_exploit_info(category: str) -> str:
        exploits = {
            "admin": "Admin panel exposed. Attempt default credentials (admin:admin, admin:password). Check for auth bypass, IDOR, or direct URL access.",
            "login": "Login page found. Attack vectors: credential stuffing, brute force, SQL injection in login form, session fixation.",
            "api_docs": "API documentation exposed. Extract all endpoints, test each for auth bypass, IDOR, mass assignment.",
            "upload": "Upload functionality found. Test: unrestricted file upload (webshell), path traversal, MIME type bypass.",
            "debug": "Debug/diagnostic page exposed. May leak: stack traces, environment variables, database connections, internal IPs.",
            "registration": "Registration form found. Test: mass account creation, email enumeration, weak password policy bypass.",
            "password_reset": "Password reset flow found. Test: token predictability, user enumeration, host header injection.",
        }
        return exploits.get(category, "Interesting page discovered — manual review recommended.")

    @staticmethod
    def _get_impact(category: str) -> str:
        impacts = {
            "admin": "Full application control if admin credentials are compromised",
            "login": "Account takeover via credential attacks",
            "api_docs": "Complete API attack surface mapped",
            "upload": "Remote code execution via malicious file upload",
            "debug": "Sensitive configuration and internal architecture exposure",
        }
        return impacts.get(category, "Information disclosure")

    @staticmethod
    def _get_remediation(category: str) -> str:
        remediations = {
            "admin": "Restrict admin panel access by IP whitelist or VPN. Enable MFA. Change default credentials.",
            "login": "Implement rate limiting, account lockout, CAPTCHA. Use MFA.",
            "api_docs": "Restrict API documentation to authenticated users or internal networks only.",
            "upload": "Validate file types server-side, use random filenames, store outside webroot.",
            "debug": "Disable debug endpoints in production. Restrict access by IP.",
        }
        return remediations.get(category, "Review page for sensitive information exposure.")
