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
import secrets
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

from ..models import Finding
from .base import BaseValidator, HTTPResponse
from .negative_control import silent_control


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


_NON_EXEC_HTML_TAGS = frozenset({
    "textarea", "title", "style", "noscript", "xmp", "noembed", "noframes",
})


def is_html_fragment(body: str) -> bool:
    """True when a body is an HTML fragment despite its Content-Type.

    Fragment endpoints return markup the client inserts via
    innerHTML, frequently mislabeled text/plain. Unencoded payload
    markup inside such a fragment is executable in the app's DOM;
    JSON/plain-text bodies (starting with {/[ or prose) are not.
    """
    stripped = (body or "").lstrip()
    return bool(re.match(r"<[A-Za-z][A-Za-z0-9\-]*(?:\s|>|/>)", stripped))

_JS_URI_ATTRS = frozenset({
    "href", "src", "action", "formaction", "data", "xlink:href",
})


_JS_SCRIPT_TYPES = frozenset({
    "",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/ecmascript",
    "application/ecmascript",
    "module",
})


class _ExecutableXSSContextParser(HTMLParser):
    """Minimal HTML parser (convert_charrefs=False) detecting unencoded canary execution contexts."""

    def __init__(self, canary: str, expect_context: str = "") -> None:
        super().__init__(convert_charrefs=False)
        self.canary = canary
        self.expect_context = expect_context
        self._in_script = False
        self._non_exec_depth = 0
        self.matched_context: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if self.matched_context:
            return
        tag_l = tag.lower()
        if self._non_exec_depth > 0:
            if tag_l in _NON_EXEC_HTML_TAGS:
                self._non_exec_depth += 1
            return
        if tag_l in _NON_EXEC_HTML_TAGS:
            self._non_exec_depth = 1
            return
        if tag_l == "script":
            script_type = ""
            for attr_name, attr_val in attrs:
                if attr_name and attr_name.lower() == "type" and attr_val is not None:
                    script_type = attr_val.split(";", 1)[0].strip().lower()
                    break
            if script_type in _JS_SCRIPT_TYPES:
                self._in_script = True
            return

        if not self._in_script:
            for attr_name, attr_val in attrs:
                if not attr_name or not attr_val:
                    continue
                an = attr_name.lower()
                if self.canary not in attr_val:
                    continue
                # Event-handler attribute (e.g. onerror, onload, onmouseover)
                if re.fullmatch(r"on[a-z]+", an) and self.expect_context in ("", "event_handler"):
                    self.matched_context = "event_handler"
                    return
                # javascript: URI attribute (e.g. href="javascript:canary")
                if an in _JS_URI_ATTRS and self.expect_context in ("", "javascript_uri"):
                    cleaned = attr_val.lstrip(" \t\r\n").lower()
                    if cleaned.startswith("javascript:") and self.canary.lower() in cleaned:
                        self.matched_context = "javascript_uri"
                        return

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "script":
            self._in_script = False
        elif tag_l in _NON_EXEC_HTML_TAGS and self._non_exec_depth > 0:
            self._non_exec_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.matched_context or self._non_exec_depth > 0:
            return
        if self._in_script and self.canary in data and self.expect_context in ("", "script"):
            self.matched_context = "script"


def _find_executable_xss_context(body: str, canary: str, payload: str, expect_context: str = "") -> Optional[str]:
    """
    Return the executable context name ('script', 'event_handler', 'javascript_uri')
    if the unique canary appears unencoded in an executable HTML context, else None.
    """
    if not body or not canary or canary not in body:
        return None

    # For <script> injection payloads, require raw unencoded <script>{canary}</script>
    # so HTML-encoded (&lt;script&gt;) or tag-stripped reflections inside an existing <script> don't FP.
    if expect_context == "script" and "<script>" in payload.lower():
        if f"<script>{canary}</script>".lower() not in body.lower():
            return None

    parser = _ExecutableXSSContextParser(canary=canary, expect_context=expect_context)
    try:
        parser.feed(body)
        parser.close()
    except Exception:
        return None
    return parser.matched_context


class XSSValidator(BaseValidator):
    """Validator for candidate Cross-Site Scripting (XSS) findings."""

    name = "xss"

    def can_validate(self, finding: Finding) -> bool:
        """Match XSS candidates without hijacking unrelated vulnerability types or static JS sinks."""
        meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
        # Assignment-proof findings already carry a primed
        # differential proof with controls; the recorded proof is
        # authoritative (unprimed replay would 500 on stateful
        # assignment endpoints and downgrade a proven hit).
        _proof = meta.get("proof") if isinstance(meta.get("proof"), dict) else {}
        if meta.get("assignment_proof") and \
                _proof.get("validator") == "assignment_proof":
            return False
        # Completed differential proofs (identity/captcha-primed,
        # controls included) are authoritative; unprimed generic
        # replay cannot reproduce them and must not downgrade.
        if meta.get("differential_proof") and _proof.get("validator"):
            return False
        cat = (finding.category or "").lower()
        if cat in (
            "javascript", "headers", "paths", "exposed_files", "secrets",
            "cookies", "forms", "endpoints", "cors", "tech", "emails", "waf",
        ):
            return False

        title = (finding.title or "").lower()
        desc = (finding.description or "").lower()
        vuln_type = str(meta.get("vuln_type", "") or "").lower()

        # Stored/permanent XSS is verified by post-submission render rescanning, not reflected GET replay
        if (
            meta.get("stored_xss") is True
            or "stored" in vuln_type
            or "persistent" in vuln_type
            or "permanent xss" in vuln_type
            or title.startswith("stored xss")
        ):
            return False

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

    def _verify_differential_canary_reflection(
        self,
        target_url: str,
        parsed: urllib.parse.ParseResult,
        params: Dict[str, List[str]],
        param: str,
        is_post: bool,
        content_type: str,
        meta: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """
        Confirm reflected XSS via differential HTTP requests using a unique canary:
        1. Sends a baseline request without the canary.
        2. Sends probes containing the unique canary in script, event-handler, and javascript: URI contexts.
        3. Confirms ONLY when the canary is absent from baseline and reflects unencoded in an executable context.
        """
        target_param = param or "xss"
        canary = f"wrxss{secrets.token_hex(6)}"

        base_post_params: Dict[str, str] = {}
        if is_post:
            all_p = meta.get("all_params")
            if isinstance(all_p, dict):
                base_post_params = {str(k): str(v) for k, v in all_p.items()}
            else:
                base_post_params = {k: (v[0] if v else "") for k, v in params.items()}

        meta_orig = meta.get("original")
        raw_val = params.get(target_param, [""])[0] if not is_post else base_post_params.get(target_param, "")

        def _has_xss_syntax(val: str) -> bool:
            if not val:
                return False
            vl = val.lower()
            return any(tok in vl for tok in ("<", ">", "javascript:", "onerror=", "onload=", "onmouseover="))

        if meta_orig is not None and str(meta_orig) != "" and not _has_xss_syntax(str(meta_orig)):
            baseline_val = str(meta_orig)
        elif raw_val and not _has_xss_syntax(raw_val):
            baseline_val = raw_val
        else:
            baseline_val = "wrbaseline"

        def _dispatch(val: str) -> Tuple[str, HTTPResponse, str]:
            if is_post:
                post_params = dict(base_post_params)
                post_params[target_param] = val
                if content_type == "json":
                    encoded = json.dumps(post_params)
                    resp = self.send_request(
                        target_url,
                        method="POST",
                        headers={"Content-Type": "application/json"},
                        data=encoded,
                        allow_redirects=False,
                    )
                else:
                    encoded = urlencode(post_params)
                    resp = self.send_request(
                        target_url,
                        method="POST",
                        data=post_params,
                        allow_redirects=False,
                    )
                return target_url, resp, encoded
            probe_params = dict(params)
            probe_params[target_param] = [val]
            probe_url = urllib.parse.urlunparse(parsed._replace(query=urlencode(probe_params, doseq=True)))
            return probe_url, self.send_request(probe_url, method="GET", allow_redirects=False), ""

        baseline_url, baseline_resp, _ = _dispatch(baseline_val)
        if baseline_resp.error or baseline_resp.status == 0:
            return None
        if canary in baseline_resp.body:
            return None

        probes: List[Tuple[str, str]] = [
            (f"<script>{canary}</script>", "script"),
            (f'"><script>{canary}</script>', "script"),
            (f"'><script>{canary}</script>", "script"),
            (f"<img src=x onerror={canary}>", "event_handler"),
            (f'"><img src=x onerror={canary}>', "event_handler"),
            (f"'><svg onload={canary}>", "event_handler"),
            (f"javascript:{canary}", "javascript_uri"),
        ]

        for payload, expect_ctx in probes:
            probe_url, probe_resp, encoded_body = _dispatch(payload)
            if probe_resp.error or probe_resp.status == 0 or (300 <= probe_resp.status < 400):
                continue
            ct = probe_resp.header("content-type").lower()
            if ct and not any(t in ct for t in ("html", "xhtml", "xml", "svg")) \
                    and not is_html_fragment(probe_resp.body):
                continue
            if canary not in probe_resp.body or canary in baseline_resp.body:
                continue

            matched_ctx = _find_executable_xss_context(probe_resp.body, canary, payload, expect_context=expect_ctx)
            if matched_ctx:
                idx = probe_resp.body.find(canary)
                if idx >= 0:
                    s_start = max(0, idx - 200)
                    s_end = min(len(probe_resp.body), idx + len(canary) + 200)
                    snippet = probe_resp.body[s_start:s_end]
                else:
                    snippet = probe_resp.body[:500]
                details: Dict[str, Any] = {
                    "verification_method": "differential_canary_reflection",
                    "method": "POST" if is_post else "GET",
                    "baseline_url": baseline_url,
                    "baseline_status": baseline_resp.status,
                    "baseline_body_hash": baseline_resp.body_hash,
                    "probe_url": probe_url,
                    "probe_status": probe_resp.status,
                    "probe_body_hash": probe_resp.body_hash,
                    "probe_body_snippet": snippet,
                    "probe_headers": dict(probe_resp.raw_headers or probe_resp.headers),
                    "payload": payload,
                    "canary": canary,
                    "context": matched_ctx,
                }
                if is_post:
                    details["post_data"] = encoded_body
                return details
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

                        # Negative control: the canary variable must
                        # be absent from the target page loaded
                        # without the payload, or execution proof is
                        # ambiguous (ambient/stored canary).
                        baseline_params = dict(params)
                        if param in baseline_params:
                            baseline_params[param] = ["wrbaseline"]
                        baseline_url = urllib.parse.urlunparse(
                            parsed._replace(query=urlencode(
                                baseline_params, doseq=True)))
                        baseline_canary_present = False
                        try:
                            page.goto(baseline_url, timeout=timeout_ms,
                                      wait_until="domcontentloaded")
                        except Exception:
                            pass
                        try:
                            baseline_canary_present = (
                                page.evaluate(
                                    f"() => window.{_DOM_CANARY_VAR}")
                                == _DOM_CANARY_VALUE)
                        except Exception:
                            baseline_canary_present = False
                        execution_details[
                            "baseline_canary_present"] = \
                            baseline_canary_present

                        base_post_params: Dict[str, str] = {}
                        if is_post:
                            all_p = meta.get("all_params")
                            if isinstance(all_p, dict):
                                base_post_params = {str(k): str(v) for k, v in all_p.items()}
                            else:
                                base_post_params = {k: (v[0] if v else "") for k, v in params.items()}

                        for payload in (() if baseline_canary_present
                                        else _CANARY_PAYLOADS):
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

                            if canary_val == _DOM_CANARY_VALUE:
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
                negative_control=silent_control(
                    "baseline_page_without_payload",
                    baseline_canary_present=False),
            )
            return finding

        # Fallback: differential unique canary reflection in an executable context
        diff_details = self._verify_differential_canary_reflection(
            target_url=target_url,
            parsed=parsed,
            params=params,
            param=param,
            is_post=is_post,
            content_type=content_type,
            meta=meta,
        )
        if diff_details:
            req_info = {
                "method": diff_details["method"],
                "url": diff_details["probe_url"],
                "baseline_url": diff_details["baseline_url"],
                "parameter": param,
                "payload": diff_details["payload"],
                "verification_method": "differential_canary_reflection",
            }
            if is_post and diff_details.get("post_data"):
                req_info["post_data"] = diff_details["post_data"]
            self.package_proof(
                finding=finding,
                request_info=req_info,
                response_info={
                    "status": diff_details["probe_status"],
                    "body_hash": diff_details["probe_body_hash"],
                    "body_snippet": diff_details.get("probe_body_snippet", ""),
                    "headers": diff_details.get("probe_headers", {}),
                    "baseline_status": diff_details["baseline_status"],
                    "baseline_body_hash": diff_details["baseline_body_hash"],
                    "context": diff_details["context"],
                    "canary": diff_details["canary"],
                    "unencoded_reflection": True,
                },
                observed_delta=(
                    f"Unique canary '{diff_details['canary']}' reflected unencoded in executable "
                    f"'{diff_details['context']}' context and was absent in baseline request without canary."
                ),
                extra=diff_details,
                evidence_quote=diff_details["canary"],
                negative_control=silent_control(
                    "baseline_without_canary",
                    baseline_status=diff_details["baseline_status"],
                    baseline_canary_present=False),
            )
            return finding

        # Graceful degradation policy
        finding.confidence = "POSSIBLE"
        if not browser_available:
            finding.metadata["validation_note"] = (
                "Playwright browser engine not available and differential canary reflection did not "
                "confirm an unencoded executable context; retained as POSSIBLE."
            )
        else:
            finding.metadata["validation_note"] = (
                "Browser executed without DOM canary trigger and differential canary reflection did not "
                "confirm an unencoded executable context; retained as POSSIBLE."
            )
        return finding
