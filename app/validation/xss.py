"""
XSSValidator — Proof-based verification for Cross-Site Scripting (XSS) candidates.

Methodology:
  1. Identifies XSS candidate findings.
  2. Synthesizes safe DOM canary payload (e.g. window.__wr_xss_proof = 1337).
  3. Attempts real browser execution via Playwright Chromium (headless).
  4. If browser launches and executes payload / triggers DOM canary:
       -> Sets confidence = "VERIFIED", attaches machine-checkable proof
          with browser execution log and DOM canary state.
  5. If Playwright or browser binary is not installed / available:
       -> Gracefully degrades confidence to "POSSIBLE" per defensive policy.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse


_DOM_CANARY_VAR = "__wr_xss_proof"
_DOM_CANARY_VALUE = 1337
_CANARY_PAYLOADS = [
    f"<script>window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE};</script>",
    f'"><script>window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE};</script>',
    f"'><script>window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE};</script>",
    f"<img src=x onerror=\"window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE}\">",
    f'"><img src=x onerror="window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE}">',
    f"'><img src=x onerror=\"window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE}\">",
    f"<svg onload=\"window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE}\">",
    f'"><svg onload="window.{_DOM_CANARY_VAR}={_DOM_CANARY_VALUE}">',
]


class XSSValidator(BaseValidator):
    """Validator for candidate Cross-Site Scripting (XSS) findings."""

    name = "xss"

    def can_validate(self, finding: Finding) -> bool:
        """Match XSS candidates without hijacking unrelated vulnerability types or static JS sinks."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        cat = (finding.category or "").lower()
        if cat in (
            "javascript", "headers", "paths", "exposed_files", "secrets",
            "cookies", "forms", "endpoints", "cors", "tech", "emails", "waf",
        ):
            return False

        title = (finding.title or "").lower()
        desc = (finding.description or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()

        if cat == "vulns":
            if vuln_type:
                return "xss" in vuln_type or "cross-site scripting" in vuln_type
            if any(other in title for other in ("ssrf", "lfi", "sqli", "sql injection", "redirect", "xxe", "ssti", "rce", "command injection")):
                return False
            return "xss" in title or "cross-site scripting" in title or "cross-site scripting" in desc

        return (
            cat == "xss"
            or "xss" in title
            or "cross-site scripting" in desc
            or "xss" in vuln_type
        )

    def _build_browser_context_kwargs(self) -> Dict[str, Any]:
        """Build Playwright new_context() options propagating auth, headers, and UA."""
        headers = self._build_request_headers()
        ua = headers.pop("User-Agent", None) or headers.pop("user-agent", None)
        ctx_kwargs: Dict[str, Any] = {"ignore_https_errors": True}
        if ua:
            ctx_kwargs["user_agent"] = ua
        if headers:
            ctx_kwargs["extra_http_headers"] = headers
        return ctx_kwargs

    def _launch_browser(self, p: Any, launch_args: List[str], proxy_url: str) -> Any:
        """Launch headless Chromium using BrowserManager resolution with channel fallbacks."""
        launch_kwargs: Dict[str, Any] = {"headless": True, "args": launch_args}
        if proxy_url:
            launch_kwargs["proxy"] = {"server": proxy_url}

        exe_path = None
        try:
            from ..dependencies import BrowserManager
            exe_path = BrowserManager().get_browser_path()
        except Exception:
            exe_path = None

        attempts: List[Dict[str, Any]] = []
        if exe_path is not None:
            attempts.append({**launch_kwargs, "executable_path": str(exe_path)})
        attempts.append(dict(launch_kwargs))
        attempts.append({**launch_kwargs, "channel": "msedge"})
        attempts.append({**launch_kwargs, "channel": "chrome"})

        for opts in attempts:
            try:
                return p.chromium.launch(**opts)
            except Exception:
                continue
        return None

    def validate(self, finding: Finding) -> Finding:
        """
        Validate XSS finding using real browser execution.
        Degrades gracefully to POSSIBLE if browser is not available.
        """
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        target_url = finding.url or meta.get("url", "")
        param = meta.get("parameter") or meta.get("param") or ""
        method = str(meta.get("method", "GET") or "GET").upper()
        is_post = (method == "POST")
        content_type = str(meta.get("content_type", "") or "").lower()

        if not target_url:
            # Cannot probe without a target URL
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "No target URL provided for browser verification; degraded to POSSIBLE."
            return finding

        # Determine injection URL
        parsed = urlparse(target_url)
        if not parsed.scheme or not parsed.netloc:
            finding.confidence = "POSSIBLE"
            finding.metadata["validation_note"] = "Invalid or schemeless target URL for browser verification."
            return finding

        params = parse_qs(parsed.query, keep_blank_values=True)

        if not param and params:
            param = list(params.keys())[0]

        raw_timeout = getattr(self.settings, "timeout", 10)
        try:
            timeout_sec = float(raw_timeout) if raw_timeout is not None else 10.0
        except (TypeError, ValueError):
            timeout_sec = 10.0
        timeout_ms = int(min(max(timeout_sec, 1.0), 30.0) * 1000)

        proxy_url = getattr(self.settings, "proxy", "") or ""
        launch_args = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]

        # Try Playwright real browser execution
        browser_available = False
        execution_verified = False
        execution_details: Dict[str, Any] = {}

        try:
            from playwright.sync_api import sync_playwright

            # Attempt browser launch
            with sync_playwright() as p:
                browser = self._launch_browser(p, launch_args, proxy_url)

                if browser is not None:
                    browser_available = True
                    try:
                        ctx_kwargs = self._build_browser_context_kwargs()
                        context = browser.new_context(**ctx_kwargs)
                        page = context.new_page()

                        # Collect console logs and dialog triggers
                        dialog_messages: List[str] = []
                        page.on("dialog", lambda d: (dialog_messages.append(d.message), d.dismiss()))

                        base_post_params: Dict[str, str] = {}
                        if is_post:
                            all_p = meta.get("all_params")
                            if isinstance(all_p, dict):
                                base_post_params = {str(k): str(v) for k, v in all_p.items()}
                            else:
                                base_post_params = {k: (v[0] if v else "") for k, v in params.items()}

                        for payload in _CANARY_PAYLOADS:
                            target_param = param or "xss"
                            encoded_body = ""
                            if is_post:
                                post_params = dict(base_post_params)
                                post_params[target_param] = payload
                                if content_type == "json":
                                    encoded_body = json.dumps(post_params)
                                    post_ctype = "application/json"
                                else:
                                    encoded_body = urlencode(post_params)
                                    post_ctype = "application/x-www-form-urlencoded"
                                probe_url = target_url

                                def _handle_post_route(route, _body=encoded_body, _ctype=post_ctype):
                                    req = route.request
                                    if req.method == "GET" and req.url.split("#", 1)[0].rstrip("/") == target_url.split("#", 1)[0].rstrip("/"):
                                        hdrs = dict(req.headers or {})
                                        hdrs["content-type"] = _ctype
                                        route.continue_(method="POST", post_data=_body, headers=hdrs)
                                    else:
                                        route.continue_()

                                page.route("**/*", _handle_post_route)
                                try:
                                    page.goto(probe_url, timeout=timeout_ms, wait_until="domcontentloaded")
                                except Exception:
                                    pass
                                finally:
                                    try:
                                        page.unroute("**/*", _handle_post_route)
                                    except Exception:
                                        pass
                            else:
                                probe_params = dict(params)
                                probe_params[target_param] = [payload]
                                new_query = urlencode(probe_params, doseq=True)
                                probe_url = urllib.parse.urlunparse(parsed._replace(query=new_query))

                                try:
                                    page.goto(probe_url, timeout=timeout_ms, wait_until="domcontentloaded")
                                except Exception:
                                    pass

                            # Evaluate if canary variable was executed in DOM
                            canary_val = None
                            try:
                                canary_val = page.evaluate(f"() => window.{_DOM_CANARY_VAR}")
                            except Exception:
                                canary_val = None

                            if canary_val == _DOM_CANARY_VALUE or dialog_messages:
                                execution_verified = True
                                execution_details = {
                                    "engine": "Playwright Headless Chromium",
                                    "method": "POST" if is_post else "GET",
                                    "probe_url": probe_url,
                                    "payload": payload,
                                    "canary_variable": _DOM_CANARY_VAR,
                                    "canary_value": canary_val,
                                    "dialog_triggered": bool(dialog_messages),
                                    "dialog_messages": dialog_messages,
                                }
                                if is_post:
                                    execution_details["post_data"] = encoded_body
                                break
                    finally:
                        try:
                            browser.close()
                        except Exception:
                            pass
        except ImportError:
            browser_available = False
        except Exception as exc:
            execution_details["error"] = str(exc)

        if execution_verified:
            # Verified with real browser execution proof!
            req_info: Dict[str, Any] = {
                "method": "POST" if is_post else "GET",
                "url": execution_details.get("probe_url", target_url),
                "parameter": param,
                "payload": execution_details.get("payload", ""),
                "verification_method": "headless_browser_dom_execution",
            }
            if is_post and execution_details.get("post_data"):
                req_info["post_data"] = execution_details["post_data"]
            self.package_proof(
                finding=finding,
                request_info=req_info,
                response_info={
                    "dom_execution_confirmed": True,
                    "canary_value": execution_details.get("canary_value"),
                    "browser_engine": execution_details.get("engine"),
                },
                observed_delta=(
                    f"Real browser executed XSS payload in victim DOM context: "
                    f"window.{_DOM_CANARY_VAR} set to {execution_details.get('canary_value')}."
                ),
                extra=execution_details,
            )
            return finding

        # Graceful degradation policy
        finding.confidence = "POSSIBLE"
        if not browser_available:
            finding.metadata["validation_note"] = (
                "Playwright browser engine not available or executable missing; "
                "gracefully degraded candidate to POSSIBLE per defensive policy."
            )
        else:
            finding.metadata["validation_note"] = (
                "Browser executed without DOM canary trigger; retained as POSSIBLE."
            )
        return finding
