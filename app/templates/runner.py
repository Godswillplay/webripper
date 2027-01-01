"""
Safe, scoped HTTP template runner and BaseScanner integration.

Guarantees:
  - Enforces target scope before every request (including negative controls and redirects).
  - Honors pacing delay and hard per-run request budget.
  - Safe `{{Variable}}` substitution with zero code execution and CRLF sanitization.
  - Findings graded `POSSIBLE` by default; `VERIFIED` only when a negative-control
    request is executed and does NOT match, with machine-checkable proof attached.
"""

from __future__ import annotations

import hashlib
import re
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse

from .. import DEFAULT_USER_AGENT
from ..ledger import recorded_urlopen
from ..models import Finding, ProgressEvent, RipReport, RipperSettings, ScanResult, Severity
from ..scanners.base import BaseScanner
from ..validation.receipt import enforce_receipt_gate
from .models import (
    Template,
    TemplateExtractor,
    TemplateMatcher,
    TemplateRequest,
    TemplateRunReport,
    TemplateSkipRecord,
)
from .clustering import (
    HostCalibration,
    body_similarity,
    calibration_url,
    cluster_key,
    cluster_template_requests,
    is_dedupable,
    request_signature,
)
from .parser import load_templates_from_dir
from .selection import filter_templates
from .version import VersionVerdict, evaluate_version_check

_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_MAX_REDIRECT_HOPS = 5
# Regex matchers run against hostile response bodies; cap the haystack
# and refuse catastrophic-backtracking shapes (a group quantified with
# + or * whose body itself contains a quantifier or alternation, e.g.
# ``(a+)+$`` or ``(\w+\s?)*$``).  Bounded repeats like ``(?:\d+\.){3}``
# stay allowed.
_MAX_REGEX_HAYSTACK = 512_000


def is_catastrophic_regex(pattern: str) -> bool:
    """Heuristic ReDoS screen for template/canary-supplied regexes."""
    if not isinstance(pattern, str) or len(pattern) > 4096:
        return True
    # Stack of [has_inner_quantifier_or_alternation] per open group.
    stack: List[bool] = []
    i = 0
    n = len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            stack.append(False)
            # Skip group-type prefixes (?:, ?=, ?P<name>, ?i, ...) so a
            # '?' there is not mistaken for a quantifier.
            if pattern.startswith("?", i + 1):
                j = i + 2
                while j < n and pattern[j] not in "):":
                    j += 1
                if j < n and pattern[j] == ")":
                    stack.pop()  # flag group (?i): no body
                i = j
        elif ch == ")":
            inner_risky = stack.pop() if stack else False
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in ("+", "*") and inner_risky:
                return True
            if stack and (inner_risky or nxt in ("+", "*", "?", "{")):
                stack[-1] = True
        elif ch in ("+", "*", "?", "|"):
            if stack:
                stack[-1] = True
        elif ch == "{":
            # {m,n} quantifier (not a literal brace)
            if re.match(r"\{\d*(,\d*)?\}", pattern[i:]):
                if stack:
                    stack[-1] = True
        i += 1
    return False


def _safe_regex_search(pattern: str, haystack: str, flags: int = 0):
    if is_catastrophic_regex(pattern):
        return None
    return re.search(pattern, haystack[:_MAX_REGEX_HAYSTACK], flags)


def _safe_regex_finditer(pattern: str, haystack: str, flags: int = 0):
    if is_catastrophic_regex(pattern):
        return iter(())
    return re.finditer(pattern, haystack[:_MAX_REGEX_HAYSTACK], flags)
_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


@dataclass
class _HTTPResult:
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)  # lowercase keys
    raw_headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    body_size: int = 0
    body_hash: str = ""
    url: str = ""
    location: str = ""
    error: str = ""

    def headers_text(self) -> str:
        return "\n".join(f"{k}: {v}" for k, v in self.raw_headers.items())


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _origin_of(url: str) -> str:
    try:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if not scheme or not host:
            return ""
        port = parsed.port
    except ValueError:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    return f"{scheme}://{netloc}"


def is_url_in_scope(url: str, target_url: str, settings: RipperSettings) -> bool:
    """Return True iff *url* is permitted under current scope settings."""
    parsed = urlparse(url)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.netloc:
        return False
    if getattr(settings, "include_external", False):
        return True

    allowed: List[str] = []
    for candidate in [target_url, getattr(settings, "url", "")] + list(getattr(settings, "multi_targets", []) or []):
        if candidate and candidate not in allowed:
            allowed.append(candidate)

    if not allowed:
        return False

    same_origin = bool(getattr(settings, "same_origin_only", True))
    req_origin = _origin_of(url)
    req_host = (parsed.hostname or "").lower()

    for base in allowed:
        bp = urlparse(base)
        if not bp.netloc:
            continue
        if same_origin:
            if req_origin and req_origin == _origin_of(base):
                # Base-path containment: template requests/redirects
                # must stay inside the declared mount.
                from ..scope_path import path_in_scope, scope_prefixes
                prefixes = scope_prefixes(settings)
                if prefixes:
                    return path_in_scope(parsed.path or "/", prefixes)
                return True
        else:
            bh = (bp.hostname or "").lower()
            if bh and (req_host == bh or req_host.endswith("." + bh)):
                return True
    return False


def build_target_variables(target_url: str) -> Dict[str, str]:
    """Build standard template variables (`{{BaseURL}}`, `{{Hostname}}`, etc.) from *target_url*."""
    parsed = urlparse(target_url)
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    host_display = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    hostname = f"{host_display}:{port}" if port is not None else host_display
    root_url = f"{scheme}://{hostname}"
    base_path = parsed.path.rstrip("/") if parsed.path else ""
    base_url = f"{root_url}{base_path}"
    return {
        "BaseURL": base_url,
        "RootURL": root_url,
        "Hostname": hostname,
        "Host": host_display,
        "Port": str(effective_port),
        "Scheme": scheme,
        "Path": parsed.path or "/",
    }


def _strip_crlf(value: str) -> str:
    return value.replace("\r", "").replace("\n", "")


def substitute_variables(
    value: str,
    variables: Dict[str, str],
    *,
    strip_crlf: bool = False,
) -> str:
    """Safely substitute `{{Name}}` placeholders without code evaluation.

    Unknown placeholders and non-identifier expressions are left untouched.
    """
    if not value or "{{" not in value:
        return _strip_crlf(value) if strip_crlf else value

    def _replace(match: re.Match) -> str:
        key = match.group(1)
        if key in variables:
            rep = str(variables[key])
            return _strip_crlf(rep) if strip_crlf else rep
        return match.group(0)

    rendered = _VAR_RE.sub(_replace, value)
    return _strip_crlf(rendered) if strip_crlf else rendered


def _resolve_request_url(raw_path: str, base_url: str, variables: Dict[str, str]) -> str:
    rendered = substitute_variables(raw_path, variables, strip_crlf=True).strip()
    if not rendered:
        return ""
    if rendered.startswith(("http://", "https://")):
        return rendered
    if "://" in rendered:
        # Preserve non-http(s) scheme so scope enforcement explicitly refuses it
        return rendered
    if rendered.startswith("//"):
        scheme = urlparse(base_url).scheme or "http"
        return f"{scheme}:{rendered}"
    return urljoin(base_url.rstrip("/") + "/", rendered.lstrip("/"))


def _get_part_text(resp: _HTTPResult, part: str) -> str:
    if part == "header":
        return resp.headers_text()
    if part == "all":
        return f"{resp.headers_text()}\n\n{resp.body}"
    return resp.body


def _evaluate_matcher(matcher: TemplateMatcher, resp: _HTTPResult) -> Tuple[bool, Optional[str]]:
    """Evaluate a single matcher against *resp*.

    Returns ``(matched, evidence_quote)`` where ``evidence_quote`` is an exact
    verbatim substring of the matched response body/headers when available.
    """
    mtype = matcher.type
    cond = matcher.condition
    matched = False
    quote: Optional[str] = None

    if mtype == "status":
        matched = resp.status in matcher.status

    elif mtype == "size":
        matched = resp.body_size in matcher.size

    elif mtype == "word":
        haystack = _get_part_text(resp, matcher.part)
        if matcher.case_insensitive:
            cmp_hay = haystack.lower()
            hits = []
            for w in matcher.words:
                idx = cmp_hay.find(w.lower())
                hits.append(idx >= 0)
                if idx >= 0 and quote is None:
                    quote = haystack[idx : idx + len(w)]
        else:
            hits = []
            for w in matcher.words:
                idx = haystack.find(w)
                hits.append(idx >= 0)
                if idx >= 0 and quote is None:
                    quote = w
        matched = all(hits) if cond == "and" else any(hits)

    elif mtype == "regex":
        haystack = _get_part_text(resp, matcher.part)
        flags = re.IGNORECASE if matcher.case_insensitive else 0
        hits = []
        for pat in matcher.regex:
            try:
                m = _safe_regex_search(pat, haystack, flags)
            except re.error:
                hits.append(False)
                continue
            hits.append(m is not None)
            if m is not None and quote is None:
                quote = m.group(0)[:200]
        matched = all(hits) if cond == "and" else any(hits)

    elif mtype == "header":
        headers_txt = resp.headers_text()
        if matcher.regex:
            flags = re.IGNORECASE if matcher.case_insensitive else 0
            hits = []
            for pat in matcher.regex:
                try:
                    m = _safe_regex_search(pat, headers_txt, flags)
                except re.error:
                    hits.append(False)
                    continue
                hits.append(m is not None)
                if m is not None and quote is None:
                    quote = m.group(0)[:200]
            matched = all(hits) if cond == "and" else any(hits)
        elif matcher.words:
            hits = []
            lower_hdr_keys = {k.lower(): (k, v) for k, v in resp.raw_headers.items()}
            cmp_txt = headers_txt.lower()
            for w in matcher.words:
                w_low = w.lower()
                if ":" in w:
                    if matcher.case_insensitive:
                        idx = cmp_txt.find(w_low)
                        hits.append(idx >= 0)
                        if idx >= 0 and quote is None:
                            quote = headers_txt[idx : idx + len(w)]
                    else:
                        idx = headers_txt.find(w)
                        hits.append(idx >= 0)
                        if idx >= 0 and quote is None:
                            quote = w
                else:
                    # Bare header name check is always case-insensitive for HTTP header names
                    if w_low in lower_hdr_keys:
                        hits.append(True)
                        if quote is None:
                            orig_k, orig_v = lower_hdr_keys[w_low]
                            quote = f"{orig_k}: {orig_v}"
                    else:
                        idx = cmp_txt.find(w_low) if matcher.case_insensitive else headers_txt.find(w)
                        hits.append(idx >= 0)
                        if idx >= 0 and quote is None:
                            quote = headers_txt[idx : idx + len(w)]
            matched = all(hits) if cond == "and" else any(hits)

    if matcher.negative:
        return (not matched), None
    return matched, (quote if matched else None)


def _evaluate_matchers(
    matchers: List[TemplateMatcher],
    condition: str,
    resp: _HTTPResult,
) -> Tuple[bool, Optional[str]]:
    if not matchers:
        return False, None
    results: List[bool] = []
    evidence_quote: Optional[str] = None
    for m in matchers:
        ok, quote = _evaluate_matcher(m, resp)
        results.append(ok)
        if ok and quote and evidence_quote is None:
            evidence_quote = quote
    overall = all(results) if condition == "and" else any(results)
    return overall, (evidence_quote if overall else None)


def _run_extractors(
    extractors: List[TemplateExtractor],
    resp: _HTTPResult,
) -> Tuple[Dict[str, List[str]], Dict[str, str]]:
    """Run extractors against *resp*.

    Returns ``(public_extracted, template_vars_updates)``.
    """
    public: Dict[str, List[str]] = {}
    var_updates: Dict[str, str] = {}

    for idx, ex in enumerate(extractors):
        key = ex.name or f"{ex.type}_{idx + 1}"
        values: List[str] = []

        if ex.type == "regex":
            haystack = _get_part_text(resp, ex.part)
            for pat in ex.regex:
                try:
                    for m in _safe_regex_finditer(pat, haystack):
                        try:
                            val = m.group(ex.group)
                        except IndexError:
                            continue
                        if val is not None:
                            values.append(str(val))
                except re.error:
                    continue

        elif ex.type == "header":
            if ex.header:
                val = resp.headers.get(ex.header.lower())
                if val is not None:
                    values.append(val)
            for hname in ex.headers:
                val = resp.headers.get(hname.lower())
                if val is not None:
                    values.append(val)
            if ex.regex:
                hdr_text = resp.headers_text()
                for pat in ex.regex:
                    try:
                        for m in _safe_regex_finditer(pat, hdr_text, re.IGNORECASE):
                            try:
                                val = m.group(ex.group)
                            except IndexError:
                                continue
                            if val is not None:
                                values.append(str(val))
                    except re.error:
                        continue

        if values:
            deduped = list(dict.fromkeys(values))
            if ex.name:
                var_updates[ex.name] = deduped[0]
            if not ex.internal:
                public[key] = deduped

    return public, var_updates


class TemplateRunner:
    """Executes parsed HTTP templates safely against an in-scope target."""

    def __init__(
        self,
        settings: Optional[RipperSettings] = None,
        *,
        max_requests: Optional[int] = None,
        delay: Optional[float] = None,
        timeout: Optional[float] = None,
        progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
        clustering: Optional[bool] = None,
        calibration: Optional[bool] = None,
    ) -> None:
        self.settings = settings or RipperSettings()
        if max_requests is not None:
            self.max_requests = max(0, int(max_requests))
        else:
            self.max_requests = max(0, int(getattr(self.settings, "template_budget", 500)))

        raw_delay = delay if delay is not None else getattr(self.settings, "delay", 0.0)
        try:
            self.delay = max(0.0, float(raw_delay or 0.0))
        except (TypeError, ValueError):
            self.delay = 0.0

        raw_timeout = timeout if timeout is not None else getattr(self.settings, "timeout", 15)
        try:
            self.timeout = max(0.5, float(raw_timeout or 15.0))
        except (TypeError, ValueError):
            self.timeout = 15.0

        self._callback = progress_callback
        self.clustering = (
            bool(getattr(self.settings, "template_clustering", True))
            if clustering is None else bool(clustering)
        )
        self.calibration = (
            bool(getattr(self.settings, "template_calibration", True))
            if calibration is None else bool(calibration)
        )
        self._response_cache: Dict[Tuple[Any, ...], _HTTPResult] = {}
        self._calibrations: Dict[Tuple[str, str], HostCalibration] = {}
        self._deduped_requests = 0
        self._calibration_requests = 0
        self._cluster_runtime: Dict[str, Dict[str, Any]] = {}
        self._last_request_ts: Optional[float] = None
        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

    def _build_base_headers(self, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        req_headers: Dict[str, str] = {}

        def _set_ci(k: str, v: str) -> None:
            kl = k.lower()
            for existing in [ek for ek in req_headers if ek.lower() == kl]:
                req_headers.pop(existing, None)
            req_headers[_strip_crlf(k)] = _strip_crlf(v)

        custom_headers = getattr(self.settings, "custom_headers", None) or {}
        if isinstance(custom_headers, dict):
            for k, v in custom_headers.items():
                if k and v is not None:
                    _set_ci(str(k), str(v))

        if not any(k.lower() == "user-agent" for k in req_headers):
            ua = getattr(self.settings, "user_agent", "") or DEFAULT_USER_AGENT
            req_headers["User-Agent"] = _strip_crlf(ua)

        if not any(k.lower() == "accept" for k in req_headers):
            req_headers["Accept"] = "*/*"

        cookie_parts: List[str] = []
        for k in [ek for ek in req_headers if ek.lower() == "cookie"]:
            val = req_headers.pop(k)
            if val:
                cookie_parts.append(val)
        for attr in ("custom_cookies", "auth_cookie"):
            cv = (getattr(self.settings, attr, "") or "").strip()
            if cv:
                cookie_parts.append(cv)
        if cookie_parts:
            req_headers["Cookie"] = _strip_crlf("; ".join(cookie_parts))

        auth_token = (getattr(self.settings, "auth_token", "") or "").strip()
        if auth_token:
            if auth_token.lower().startswith(("bearer ", "basic ", "token ")):
                _set_ci("Authorization", auth_token)
            else:
                _set_ci("Authorization", f"Bearer {auth_token}")

        if extra_headers:
            for k, v in extra_headers.items():
                if k and v is not None:
                    _set_ci(str(k), str(v))

        return req_headers

    def _pace(self) -> None:
        if self.delay <= 0:
            return
        now = time.monotonic()
        if self._last_request_ts is not None:
            elapsed = now - self._last_request_ts
            remaining = self.delay - elapsed
            if remaining > 0:
                time.sleep(remaining)

    def _send_single_http(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: str,
    ) -> _HTTPResult:
        self._pace()
        data = body.encode("utf-8") if body else None

        handlers: List[Any] = [
            urllib.request.HTTPSHandler(context=self._ssl_ctx),
            _NoRedirectHandler(),
        ]
        proxy = getattr(self.settings, "proxy", "") or ""
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        status_code = 0
        raw_bytes = b""
        resp_headers: Dict[str, str] = {}
        raw_headers: Dict[str, str] = {}
        error_msg = ""

        try:
            with recorded_urlopen(req, opener=opener, timeout=self.timeout) as resp:
                status_code = int(resp.status)
                raw_bytes = resp.read(2 * 1024 * 1024)
                for k, v in resp.headers.items():
                    raw_headers[k] = v
                    resp_headers[k.lower()] = v
        except HTTPError as exc:
            status_code = int(exc.code)
            try:
                raw_bytes = exc.read(2 * 1024 * 1024)
            except Exception:
                raw_bytes = b""
            for k, v in exc.headers.items():
                raw_headers[k] = v
                resp_headers[k.lower()] = v
        except (URLError, TimeoutError, OSError) as exc:
            error_msg = str(getattr(exc, "reason", exc))
        except Exception as exc:
            error_msg = str(exc)
        finally:
            self._last_request_ts = time.monotonic()

        body_text = raw_bytes.decode("utf-8", errors="ignore")
        return _HTTPResult(
            status=status_code,
            headers=resp_headers,
            raw_headers=raw_headers,
            body=body_text,
            body_size=len(raw_bytes),
            body_hash=hashlib.sha256(raw_bytes).hexdigest(),
            url=url,
            location=resp_headers.get("location", ""),
            error=error_msg,
        )

    def _dispatch(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: str,
        target_url: str,
        template_id: str,
        report: TemplateRunReport,
        *,
        follow_redirects: bool = False,
    ) -> Optional[_HTTPResult]:
        current_url = url
        current_method = method
        current_body = body
        current_headers = dict(headers)

        for _hop in range(_MAX_REDIRECT_HOPS + 1):
            if not is_url_in_scope(current_url, target_url, self.settings):
                report.scope_refusals.append({
                    "template_id": template_id,
                    "url": current_url,
                    "reason": "out_of_scope",
                })
                return None

            signature = request_signature(
                current_method, current_url, current_headers, current_body,
                follow_redirects=follow_redirects,
            )
            if self.clustering and is_dedupable(current_method) \
                    and signature in self._response_cache:
                self._deduped_requests += 1
                self._record_cluster(current_method, current_url, deduped=True)
                return self._response_cache[signature]

            if report.requests_sent >= self.max_requests:
                report.budget_exhausted = True
                return None

            report.requests_sent += 1
            self._record_cluster(current_method, current_url, deduped=False)
            resp = self._send_single_http(current_url, current_method, current_headers, current_body)
            if self.clustering and is_dedupable(current_method) and not resp.error \
                    and not (follow_redirects and resp.status in (301, 302, 303, 307, 308)
                             and resp.location):
                self._response_cache[signature] = resp

            if not follow_redirects or resp.status not in (301, 302, 303, 307, 308) or not resp.location:
                return resp

            try:
                next_url = urljoin(current_url, resp.location)
                next_origin = _origin_of(next_url)
            except ValueError:
                return resp
            if not next_origin:
                return resp
            # Never leak Authorization/Cookie across origin changes or HTTPS downgrades.
            if next_origin != _origin_of(current_url):
                current_headers = {
                    k: v for k, v in current_headers.items()
                    if k.lower() not in ("authorization", "cookie", "proxy-authorization")
                }
            current_url = next_url
            if resp.status == 303:
                current_method = "GET"
                current_body = ""

        return resp

    def _record_cluster(self, method: str, url: str, *, deduped: bool) -> None:
        key = cluster_key(method, url)
        entry = self._cluster_runtime.setdefault(key, {
            "key": key, "sent": 0, "deduped": 0,
        })
        entry["deduped" if deduped else "sent"] += 1

    def _calibration_for(
        self,
        target: str,
        template_id: str,
        report: TemplateRunReport,
        headers: Dict[str, str],
    ) -> Optional[HostCalibration]:
        """Fetch (once per origin+auth context) a random-path baseline."""
        origin = _origin_of(target)
        auth_material = "|".join(
            f"{k.lower()}={v}" for k, v in sorted(headers.items())
            if k.lower() in ("authorization", "cookie")
        )
        auth_hash = hashlib.sha256(auth_material.encode("utf-8")).hexdigest()
        cache_key = (origin, auth_hash)
        if cache_key in self._calibrations:
            return self._calibrations[cache_key]
        url = calibration_url(target)
        before = report.requests_sent
        resp = self._dispatch(
            url, "GET", headers, "", target, template_id, report,
            follow_redirects=False,
        )
        if report.requests_sent > before:
            self._calibration_requests += 1
        if resp is None:
            calibration = HostCalibration(
                origin=origin, url=url,
                error="calibration skipped by scope or request budget",
            )
        else:
            calibration = HostCalibration(
                origin=origin, url=url, status=resp.status,
                body_hash=resp.body_hash, body_size=resp.body_size,
                error=resp.error, response=resp,
            )
        self._calibrations[cache_key] = calibration
        report.calibrations.append(calibration.to_dict())
        return calibration

    @staticmethod
    def _calibration_suppresses(
        req: TemplateRequest,
        resp: _HTTPResult,
        calibration: Optional[HostCalibration],
    ) -> bool:
        if calibration is None or not calibration.ok or calibration.response is None:
            return False
        baseline = calibration.response
        baseline_matched, _ = _evaluate_matchers(
            req.matchers, req.matchers_condition, baseline)
        if not baseline_matched:
            return False
        # Negative matchers (e.g. a missing security header) can match a
        # baseline legitimately; suppress those only when the whole
        # response is effectively the catch-all page.
        if any(matcher.negative for matcher in req.matchers):
            return (
                baseline.status == resp.status
                and (baseline.body_hash == resp.body_hash
                     or body_similarity(baseline.body, resp.body) >= 0.92)
            )
        return True

    def run(
        self,
        templates: List[Template],
        target_url: Optional[str] = None,
    ) -> TemplateRunReport:
        """Execute *templates* against *target_url* (defaults to ``self.settings.url``)."""
        target = (target_url or getattr(self.settings, "url", "") or "").strip()
        report = TemplateRunReport(target=target, budget_limit=self.max_requests)

        if not is_url_in_scope(target, target, self.settings):
            report.scope_refusals.append({
                "template_id": "*",
                "url": target,
                "reason": "invalid_or_out_of_scope_target",
            })
            return report

        if self.max_requests < len(templates):
            report.warnings.append(
                f"template budget ({self.max_requests} requests) is "
                f"below the selected template count "
                f"({len(templates)}); the run may truncate before "
                "every template executes -- raise --template-budget")
        base_vars = build_target_variables(target)
        self._response_cache = {}
        self._calibrations = {}
        self._deduped_requests = 0
        self._calibration_requests = 0
        self._cluster_runtime = {}
        report.clusters = cluster_template_requests(templates)

        for tmpl in templates:
            if tmpl.skipped or not tmpl.requests:
                report.skipped_templates.append(TemplateSkipRecord(
                    template_id=tmpl.id,
                    source_path=tmpl.source_path,
                    reasons=list(tmpl.skip_reasons) or ["no supported HTTP requests"],
                    unsupported_features=list(tmpl.unsupported_features),
                    fully_skipped=True,
                ))
                continue

            if tmpl.unsupported_features or tmpl.skip_reasons:
                report.skipped_templates.append(TemplateSkipRecord(
                    template_id=tmpl.id,
                    source_path=tmpl.source_path,
                    reasons=list(tmpl.skip_reasons),
                    unsupported_features=list(tmpl.unsupported_features),
                    fully_skipped=False,
                ))

            if report.budget_exhausted:
                break

            report.executed_templates += 1
            tmpl_vars: Dict[str, str] = {}
            tmpl_vars.update(tmpl.variables)
            tmpl_vars.update(base_vars)
            tmpl_matched = False

            for req_idx, req in enumerate(tmpl.requests):
                if report.budget_exhausted:
                    break
                req_matched = False

                for raw_path in req.paths:
                    if report.budget_exhausted:
                        break
                    resolved_url = _resolve_request_url(raw_path, target, tmpl_vars)
                    if not resolved_url:
                        continue

                    rendered_headers = {
                        k: substitute_variables(v, tmpl_vars, strip_crlf=True)
                        for k, v in req.headers.items()
                    }
                    final_headers = self._build_base_headers(rendered_headers)
                    rendered_body = substitute_variables(req.body, tmpl_vars)

                    resp = self._dispatch(
                        resolved_url,
                        req.method,
                        final_headers,
                        rendered_body,
                        target,
                        tmpl.id,
                        report,
                        follow_redirects=req.follow_redirects,
                    )
                    if resp is None:
                        continue
                    if resp.error:
                        report.errors.append({
                            "template_id": tmpl.id,
                            "url": resolved_url,
                            "error": resp.error,
                        })
                        continue

                    if not req.matchers:
                        # Still run extractors for multi-request chaining even when a
                        # preparatory request has no matchers.
                        _, var_updates = _run_extractors(req.extractors, resp)
                        tmpl_vars.update(var_updates)
                        continue

                    matched, evidence_quote = _evaluate_matchers(
                        req.matchers,
                        req.matchers_condition,
                        resp,
                    )
                    if not matched:
                        continue

                    calibration = None
                    if self.calibration and req.negative_control is None:
                        calibration = self._calibration_for(
                            target, tmpl.id, report, final_headers)
                        if self._calibration_suppresses(req, resp, calibration):
                            report.suppressed_matches.append({
                                "template_id": tmpl.id,
                                "url": resolved_url,
                                "method": req.method,
                                "severity": tmpl.info.severity,
                                "reason": (
                                    "host calibration baseline also matched "
                                    "(soft-404/catch-all response)"
                                ),
                                "calibration": calibration.to_dict() if calibration else {},
                            })
                            continue

                    # Version confirmation: a fingerprint match on a
                    # patched release is refuted before any negative
                    # control is spent; confirmed/unobserved verdicts
                    # grade the finding in _build_finding.
                    version_verdict = None
                    if req.version_check is not None:
                        version_verdict = evaluate_version_check(
                            req.version_check, resp.raw_headers, resp.body)
                        if version_verdict.status == "refuted":
                            report.suppressed_matches.append({
                                "template_id": tmpl.id,
                                "url": resolved_url,
                                "method": req.method,
                                "severity": tmpl.info.severity,
                                "reason": version_verdict.reason,
                                "version": version_verdict.to_dict(),
                            })
                            continue

                    extracted, var_updates = _run_extractors(req.extractors, resp)
                    tmpl_vars.update(var_updates)

                    finding = self._build_finding(
                        tmpl=tmpl,
                        req=req,
                        req_index=req_idx,
                        url=resolved_url,
                        method=req.method,
                        req_headers=final_headers,
                        req_body=rendered_body,
                        resp=resp,
                        evidence_quote=evidence_quote,
                        extracted=extracted,
                        tmpl_vars=tmpl_vars,
                        target=target,
                        report=report,
                        calibration=calibration,
                        version_verdict=version_verdict,
                    )
                    report.findings.append(finding)
                    req_matched = True
                    tmpl_matched = True

                    if req.stop_at_first_match:
                        break

                if req_matched and req.stop_at_first_match:
                    break

            if tmpl_matched:
                report.matched_templates += 1

        report.cluster_stats = {
            "planned_clusters": len(report.clusters),
            "planned_requests": sum(c.get("requests", 0) for c in report.clusters),
            "runtime_clusters": sorted(
                self._cluster_runtime.values(), key=lambda c: c["key"]),
            "deduped_requests": self._deduped_requests,
            "calibration_requests": self._calibration_requests,
            "suppressed_matches": len(report.suppressed_matches),
            "clustering_enabled": self.clustering,
            "calibration_enabled": self.calibration,
        }
        if report.budget_exhausted:
            # Loud truncation: never silently execute a prefix of
            # the corpus (dogfood: default budget ran 103/154).
            report.warnings.append(
                f"template budget exhausted: executed "
                f"{report.executed_templates} of {len(templates)} "
                f"selected templates ({report.requests_sent}/"
                f"{report.budget_limit} requests); results are a "
                "truncated prefix, not full coverage -- raise "
                "--template-budget")
        return report

    def _build_finding(
        self,
        *,
        tmpl: Template,
        req: TemplateRequest,
        req_index: int,
        url: str,
        method: str,
        req_headers: Dict[str, str],
        req_body: str,
        resp: _HTTPResult,
        evidence_quote: Optional[str],
        extracted: Dict[str, List[str]],
        tmpl_vars: Dict[str, str],
        target: str,
        report: TemplateRunReport,
        calibration: Optional[HostCalibration] = None,
        version_verdict: Optional[VersionVerdict] = None,
    ) -> Finding:
        sev = _SEVERITY_MAP.get((tmpl.info.severity or "info").lower(), Severity.INFO)
        confidence = "POSSIBLE"
        meta: Dict[str, Any] = {
            "template_id": tmpl.id,
            "template_name": tmpl.info.name,
            "template_path": tmpl.source_path,
            "template_tags": list(tmpl.info.tags),
            "request_index": req_index,
            "method": method,
            "status_code": resp.status,
            "response_body_hash": resp.body_hash,
            "response_headers": dict(resp.raw_headers),
        }
        if tmpl.info.cve_ids:
            meta["cve_ids"] = list(tmpl.info.cve_ids)
        if tmpl.info.cwe_ids:
            meta["cwe"] = tmpl.info.cwe_ids[0]
            meta["cwe_ids"] = list(tmpl.info.cwe_ids)
        if tmpl.info.reference:
            meta["reference"] = list(tmpl.info.reference)
        if tmpl.unsupported_features:
            meta["skipped_unsupported_features"] = list(tmpl.unsupported_features)
        if extracted:
            meta["extracted"] = extracted
        if calibration is not None:
            meta["calibration"] = calibration.to_dict()
            meta["calibration_status"] = (
                "baseline_distinct" if calibration.ok else "unavailable")
        if evidence_quote:
            meta["evidence_quote"] = evidence_quote
        if version_verdict is not None:
            meta["version"] = version_verdict.to_dict()
            meta["version_status"] = version_verdict.status

        proof: Optional[Dict[str, Any]] = None
        nc_passed = False
        nc_matched = False
        nc = req.negative_control
        if nc is not None:
            nc_url = _resolve_request_url(nc.path, target, tmpl_vars)
            nc_method = (nc.method or method or "GET").upper()
            nc_headers_raw = {
                k: substitute_variables(v, tmpl_vars, strip_crlf=True)
                for k, v in (nc.headers or {}).items()
            }
            nc_headers = self._build_base_headers(nc_headers_raw)
            nc_body = substitute_variables(nc.body if nc.body is not None else "", tmpl_vars)

            nc_resp = self._dispatch(
                nc_url,
                nc_method,
                nc_headers,
                nc_body,
                target,
                tmpl.id,
                report,
                follow_redirects=False,
            )
            if nc_resp is None:
                meta["negative_control_status"] = "skipped_scope_or_budget"
            elif nc_resp.error:
                meta["negative_control_status"] = "error"
                meta["negative_control_error"] = nc_resp.error
            elif nc_resp.status in (0, 429, 502, 503, 504):
                meta["negative_control_status"] = "inconclusive_status"
                meta["negative_control_url"] = nc_url
                meta["negative_control_status_code"] = nc_resp.status
            else:
                nc_matched, _ = _evaluate_matchers(req.matchers, req.matchers_condition, nc_resp)
                meta["negative_control_matched"] = nc_matched
                meta["negative_control_url"] = nc_url
                meta["negative_control_status_code"] = nc_resp.status
                if not nc_matched:
                    nc_passed = True
                    body_snippet = resp.body[:2000]
                    if (
                        evidence_quote
                        and evidence_quote not in body_snippet
                        and evidence_quote not in resp.headers_text()
                        and evidence_quote in resp.body
                    ):
                        pos = resp.body.find(evidence_quote)
                        start_idx = max(0, pos - 200)
                        end_idx = min(len(resp.body), pos + len(evidence_quote) + 200)
                        body_snippet = resp.body[start_idx:end_idx]
                    proof = {
                        "validator": "template_negative_control",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {
                            "method": method,
                            "url": url,
                            "headers": dict(req_headers),
                            "body": req_body,
                        },
                        "response": {
                            "status": resp.status,
                            "headers": dict(resp.raw_headers),
                            "body_snippet": body_snippet,
                            "body_hash": resp.body_hash,
                            "url": resp.url,
                        },
                        "negative_control": {
                            "request": {
                                "method": nc_method,
                                "url": nc_url,
                            },
                            "response": {
                                "status": nc_resp.status,
                                "body_hash": nc_resp.body_hash,
                                "url": nc_resp.url,
                            },
                            "matched": False,
                        },
                        "observed_delta": (
                            f"Probe {url} matched (status {resp.status}); "
                            f"negative control {nc_url} did not match (status {nc_resp.status})."
                        ),
                    }
                    if evidence_quote:
                        proof["evidence_quote"] = evidence_quote
                    if version_verdict is not None:
                        proof["version"] = version_verdict.to_dict()
                else:
                    meta["negative_control_status"] = "matched_same_as_probe"
        else:
            meta["negative_control_status"] = "not_configured"

        # Grading.  Without a version check this is exactly the historic
        # rule (VERIFIED iff the negative control passed).  With one, a
        # fingerprint alone can no longer verify -- a patched product
        # serves the same surface -- so VERIFIED additionally requires
        # the observed version to sit inside the affected range;
        # confirmed-but-uncontrolled grades LIKELY, and an unobserved,
        # conflicting, inconclusive (vendor-unevaluated train) or
        # unobservable (ungradeable scheme) version caps at
        # fingerprint-only POSSIBLE.
        # Refuted versions never reach here (suppressed in run()).
        if version_verdict is None:
            confidence = "VERIFIED" if nc_passed else "POSSIBLE"
        elif version_verdict.status == "confirmed":
            if nc_passed:
                confidence = "VERIFIED"
            elif nc_matched:
                confidence = "POSSIBLE"
            else:
                confidence = "LIKELY"
        else:  # unobserved | conflict | inconclusive | unobservable
            confidence = "POSSIBLE"
        if confidence == "VERIFIED" and proof is not None:
            meta["proof"] = proof
            meta["proof_attached"] = True

        evidence_parts = [f"Template: {tmpl.id}", f"URL: {url}", f"Status: {resp.status}"]
        if evidence_quote:
            evidence_parts.append(f"Match: {evidence_quote}")
        if version_verdict is not None:
            evidence_parts.append(
                f"Version: {version_verdict.status} -- {version_verdict.reason}")
        if extracted:
            evidence_parts.append(f"Extracted: {extracted}")

        finding = Finding(
            severity=sev,
            confidence=confidence,
            category="templates",
            title=f"Template: {tmpl.info.name}",
            description=tmpl.info.description or f"Matched HTTP check template '{tmpl.id}'.",
            evidence="\n".join(evidence_parts),
            url=url,
            remediation=tmpl.info.remediation or "Review the matched endpoint and restrict exposure if unintended.",
            metadata=meta,
        )
        if confidence == "VERIFIED":
            enforce_receipt_gate(finding, mutate=True)
        return finding


class TemplateScanner(BaseScanner):
    """WebRipper BaseScanner wrapper for running YAML HTTP check templates."""

    @property
    def name(self) -> str:
        return "templates"

    @property
    def description(self) -> str:
        return "Runs declarative YAML HTTP check templates with scope, budget, and negative-control guards"

    def scan(self) -> ScanResult:
        start = time.time()
        template_dir = (getattr(self._settings, "template_dir", "") or "").strip()
        if not template_dir and getattr(self._settings, "template_corpus", False):
            from . import builtin_corpus_dir
            template_dir = builtin_corpus_dir()
        if not template_dir:
            return self._build_result(
                start,
                executed_templates=0,
                matched_templates=0,
                skipped_templates=[],
                requests_sent=0,
            )

        runnable, skip_records = load_templates_from_dir(template_dir)
        selected = filter_templates(
            runnable,
            tags=getattr(self._settings, "template_tags", "") or None,
            severity=getattr(self._settings, "template_severity", "") or None,
            kev_only=bool(getattr(self._settings, "template_kev_only", False)),
        )

        runner = TemplateRunner(
            settings=self._settings,
            max_requests=int(getattr(self._settings, "template_budget", 500)),
            progress_callback=self._callback,
        )
        run_report = runner.run(selected, target_url=self._get_target_url())

        # Include parse-time skip records (avoid duplicating hybrid templates already logged)
        seen_skip = {(s.template_id, s.source_path) for s in run_report.skipped_templates}
        for sr in skip_records:
            if (sr.template_id, sr.source_path) not in seen_skip:
                run_report.skipped_templates.append(sr)

        for finding in run_report.findings:
            self._add_finding(finding)

        return self._build_result(
            start,
            template_dir=template_dir,
            loaded_templates=len(runnable),
            selected_templates=len(selected),
            executed_templates=run_report.executed_templates,
            matched_templates=run_report.matched_templates,
            skipped_templates=[s.to_dict() for s in run_report.skipped_templates],
            requests_sent=run_report.requests_sent,
            budget_limit=run_report.budget_limit,
            budget_exhausted=run_report.budget_exhausted,
            warnings=list(run_report.warnings),
            templates_not_executed=max(
                0, len(selected) - run_report.executed_templates),
            scope_refusals=run_report.scope_refusals,
            clusters=run_report.clusters,
            cluster_stats=run_report.cluster_stats,
            calibrations=run_report.calibrations,
            suppressed_matches=run_report.suppressed_matches,
            errors=run_report.errors,
        )
