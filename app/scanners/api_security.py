"""
API Security Depth Scanner for WebRipper Recon.

Proof-based checks for REST/API endpoints discovered in scope:
  1. Excessive Data Exposure / BOPLA (OWASP API3:2023, CWE-213 / CWE-359):
     Inspects JSON API responses for non-empty, non-masked credential/secret
     fields, regulated PII/financial fields, and bulk PII list responses.
     Sensitive values are strictly redacted in evidence and proof metadata.
  2. Rate-Limit Absence (OWASP API4:2023, CWE-770):
     Runs a strictly bounded, non-destructive burst of safe GET requests
     against rate-limit-sensitive API endpoints (auth/OTP/reset/search/
     export-shaped paths only). Reports absence only when the whole
     burst completes without HTTP 429, rate-limit headers
     (RateLimit-*, X-RateLimit-*, Retry-After), lockout markers,
     progressive delay or 5xx degradation -- a throttled endpoint
     (the negative control) stays silent. Hard caps: <=5 endpoints,
     <=10 requests each, stop at the first throttling signal.
  3. Login enumeration oracle (CWE-204): known test account vs synthetic
     nonexistent accounts, wrong password for all; named finding only when
     the known/unknown responses differ while unknown/unknown controls match.
  4. Login rate-limit absence (CWE-307): bounded failed-login burst
     (<=12) against a synthetic nonexistent account (never a real
     user, so no account lockout state), same throttling-signal
     differential as (2), runs last.
  5. Unauthorized password change (CWE-862/CWE-639): non-owner Identity B
     (or anonymous) changes the test account password with no current
     password, verified by login, then restored. Requires state-changing
     approval + test credentials; passwords are never recorded in findings.

  6. RegexDoS (CWE-1333): timing differential on regex-validated
     fields (derived profile email-update route, discovered
     email/username/search-shaped fields). Invalid-input controls
     (short, and same-length non-word) must stay fast while
     evil-input latency grows superlinearly over a capped length
     ladder (<=23 chars, stop once proof latency is reached, 5s
     per-probe timeout, post-probe health check), so the target is
     never hung. Payloads are invalid by construction (never stored
     by a validating endpoint). Linear-regex control stays silent.

Authorization rails for 2+3+4+5+6 (seeded parity): --authorized, OR
the seeded+auth shape -- operator supplied two distinct test
identities and enabled an auth lane (auth_flow.auth_flow_authorized,
same shape as the auth-flow proofs). Supplying an identity pair is
already an active-testing opt-in; gating on --authorized alone made
seeded scans miss checks cold --authorized found (wave10: login
enumeration + password change; wave11: rate-limit + RegexDoS, the
last two planted classes). Stateful variants stay stricter: the
login burst only ever targets a synthetic nonexistent account, the
password-change victim is only ever an account whose password we
know and restore (disposable or operator-supplied test account,
never a token/cookie-only supplied account), and non-GET RegexDoS
probes pass the state-changing approval gate. A lone identity
authorizes nothing. Enumeration needs only a known username:
auth_test_*, else derived read-only from the profile endpoint / JWT
claims of Identity A (one wrong-password attempt).
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import re
import secrets as _secrets
import statistics
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse

import aiohttp

from ..localhost_resolver import lab_connector

from .base import BaseScanner, read_body_capped
from .discovery import is_destructive_path, iter_discovered
from ..ledger import aiohttp_trace_configs
from ..models import Finding, ScanResult, Severity

_MAX_EXPOSURE_ENDPOINTS = 25
_MAX_RATE_LIMIT_ENDPOINTS = 5
_DEFAULT_BURST_SIZE = 10
_LOGIN_BURST_SIZE = 12
# RegexDoS ladder: evil-input lengths (payload = "a"*n + "!"). Capped
# at 23 chars and escalation stops at proof latency, so a single
# probe burns at most a few seconds of one worker -- never a hang.
_REDOS_LADDER = (10, 14, 17, 20, 22, 23)
_REDOS_STOP_MS = 500.0
_REDOS_PROBE_TIMEOUT_S = 5.0
_REDOS_MAX_CANDIDATES = 3
_REDOS_FIELDS = ("email", "username", "search", "query", "q", "name",
                 "phone", "url", "code", "keyword", "term")
# GET rate-limit bursts only where throttling is expected: auth and
# expensive/abuse-prone shapes, not every collection endpoint (a
# 10-request burst proves nothing about a generic GET limit).
_RATE_LIMIT_SENSITIVE_RE = re.compile(
    r"/(?:auth|login|signin|sign-in|token|otp|mfa|2fa|reset|forgot|"
    r"verify|password|register|signup|search|export|report|upload|"
    r"invite|coupon|redeem|checkout|payment|send|sms|email)",
    re.IGNORECASE,
)
_LOGIN_PATH_RE = re.compile(r"/(?:login|signin|sign-in)/?$", re.IGNORECASE)
_PW_CHANGE_PATH_RE = re.compile(
    r"^(.*/(?:users|accounts|members|customers)(?:/v\d+)?)/([^/]+)/"
    r"(password|change-password)/?$", re.IGNORECASE)
_LOGIN_COLLECTION_RE = re.compile(
    r"^(.*/(?:users|accounts|members|customers)(?:/v\d+)?)/"
    r"(?:login|signin|sign-in)/?$", re.IGNORECASE)
_USER_NOT_FOUND_MARKERS = (
    "user not found", "no such user", "unknown user", "user does not exist",
    "username does not exist", "account not found", "no account",
    "not registered", "user_not_found",
)
_WRONG_PASSWORD_MARKERS = (
    "invalid password", "incorrect password", "wrong password",
    "password is incorrect", "password is not correct",
    "not correct for the given username", "invalid_password",
)
_LOCKOUT_MARKERS = (
    "locked", "too many", "rate limit", "try again later", "throttl",
    "captcha", "temporarily blocked", "account disabled",
)
_MAX_BODY_BYTES = 262_144

_CREDENTIAL_SECRET_KEYS = frozenset({
    "password", "passwordhash", "passwd", "pwd", "salt",
    "apikey", "secret", "secretkey", "privatekey",
    "accesstoken", "refreshtoken", "sessiontoken",
    "resettoken", "verificationtoken",
    "totpsecret", "mfasecret", "clientsecret",
})

_FINANCIAL_GOV_PII_KEYS = frozenset({
    "ssn", "socialsecurity", "socialsecuritynumber",
    "taxid", "nationalid", "passportnumber",
    "creditcard", "cardnumber", "cvv", "cvc",
    "iban", "routingnumber", "bankaccount", "accountnumber",
})

_BULK_PII_KEYS = frozenset({
    "email", "phone", "phonenumber", "mobile",
    "address", "streetaddress", "homeaddress",
    "dob", "birthdate", "dateofbirth", "ipaddress",
    "lastloginip", "role", "isadmin", "permissions",
})

_INTERNAL_KEYS = frozenset({
    "internalnotes", "adminnotes", "staffnotes", "debuginfo",
})

_RATE_LIMIT_HEADERS = (
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "retry-after",
    "x-rate-limit-limit",
    "x-rate-limit-remaining",
)

_AUTH_SENSITIVE_PATH_RE = re.compile(
    r"/(?:auth|login|signin|token|otp|mfa|2fa|reset|forgot|verify|password|register|signup)",
    re.IGNORECASE,
)

_STATIC_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip",
)

_MASKED_PLACEHOLDER_RE = re.compile(
    r"^(?:\*+|[xX•·]+|\*{2,}.*|<\s*(?:redacted|hidden|masked|omitted|secret)\s*>"
    r"|\[?\s*(?:redacted|hidden|masked|omitted|n/a|none|null|placeholder)\s*\]?)$",
    re.IGNORECASE,
)


_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:your[-_ ].*|.*[-_ ]here|change[-_ ]?me.*|example.*|"
    r"placeholder.*|insert[-_ ].*|replace[-_ ].*|todo.*|tbd|"
    r"\$\{[^}]*\}|\{\{[^}]*\}\}|<[^>]*>|x{4,}|.*x{8,}.*)$")


def auth_surface_authorized(settings) -> Tuple[bool, str]:
    """Rails for the auth-surface checks (enumeration, password
    change, rate-limit bursts, RegexDoS).

    --authorized, or supplied distinct identity pair + auth lane
    (seeded parity; see module docstring). Stateful variants keep
    their own stricter gates inside each check.
    """
    if getattr(settings, "authorized", False):
        return True, "authorized_flag"
    from .auth_flow import auth_flow_authorized
    return auth_flow_authorized(settings)


def _norm_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _is_masked_or_empty(val: Any) -> bool:
    if val is None or isinstance(val, bool):
        return True
    if isinstance(val, (list, dict)):
        return len(val) == 0
    s = str(val).strip()
    if not s:
        return True
    if _MASKED_PLACEHOLDER_RE.match(s):
        return True
    if "redacted" in s.lower() and ("*" in s or "<" in s or "[" in s):
        return True
    if _PLACEHOLDER_VALUE_RE.search(s):
        return True
    return False


def _redact_preview(val: Any) -> str:
    s = str(val)
    if len(s) <= 4:
        return "***"
    return f"<{type(val).__name__} len={len(s)} redacted>"


def analyze_json_exposure(payload: Any) -> Dict[str, Any]:
    """Inspect a parsed JSON API response for excessive data exposure.

    Returns dict with keys:
      - high_fields: List[str]   (credential/secret/financial/gov PII paths)
      - internal_fields: List[str]
      - bulk_pii_fields: List[str] (only populated for lists of >= 2 records)
      - record_count: int
      - redacted_samples: Dict[str, str]
    """
    high_fields: List[str] = []
    internal_fields: List[str] = []
    redacted_samples: Dict[str, str] = {}
    seen_high: Set[str] = set()
    seen_internal: Set[str] = set()

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    continue
                child_path = f"{path}.{k}" if path else k
                nk = _norm_key(k)
                if (nk in _CREDENTIAL_SECRET_KEYS or nk in _FINANCIAL_GOV_PII_KEYS):
                    if not _is_masked_or_empty(v) and child_path not in seen_high:
                        seen_high.add(child_path)
                        high_fields.append(child_path)
                        redacted_samples[child_path] = _redact_preview(v)
                elif nk in _INTERNAL_KEYS:
                    if not _is_masked_or_empty(v) and child_path not in seen_internal:
                        seen_internal.add(child_path)
                        internal_fields.append(child_path)
                        redacted_samples[child_path] = _redact_preview(v)
                if isinstance(v, (dict, list)):
                    _walk(v, child_path, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:10]):
                _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(payload, "", 0)

    # Detect bulk PII exposure across list/collection responses (>= 2 objects)
    records: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        records = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        for k, v in payload.items():
            if isinstance(v, list) and k.lower() in ("items", "data", "results", "users", "records", "members"):
                cand = [x for x in v if isinstance(x, dict)]
                if len(cand) >= 2:
                    records = cand
                    break

    bulk_pii_fields: Set[str] = set()
    if len(records) >= 2:
        for rec in records[:20]:
            for k, v in rec.items():
                if isinstance(k, str) and _norm_key(k) in _BULK_PII_KEYS and not _is_masked_or_empty(v):
                    bulk_pii_fields.add(k)
        # Require at least 2 distinct PII attributes (e.g., email + phone/address) to avoid flagging plain contact lists
        if len(bulk_pii_fields) < 2:
            bulk_pii_fields.clear()

    return {
        "high_fields": sorted(high_fields),
        "internal_fields": sorted(internal_fields),
        "bulk_pii_fields": sorted(bulk_pii_fields),
        "record_count": len(records),
        "redacted_samples": redacted_samples,
    }


def _login_succeeded(body: str) -> bool:
    """True only when a login response actually authenticated.

    Guards against APIs that return HTTP 200 with ``status: fail`` for
    bad credentials -- status alone must never prove a password change.
    """
    try:
        data = json.loads(body or "{}")
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict):
        stack = [data]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for key in ("auth_token", "access_token", "token", "jwt",
                            "id_token", "accessToken"):
                    if isinstance(cur.get(key), str) and len(cur[key]) >= 8:
                        return True
                status = str(cur.get("status", "")).lower()
                if status in ("success", "ok", "authenticated"):
                    return True
                if status in ("fail", "failed", "error", "denied"):
                    return False
                stack.extend(v for v in cur.values()
                             if isinstance(v, (dict, list)))
            elif isinstance(cur, list):
                stack.extend(x for x in cur if isinstance(x, (dict, list)))
    low = (body or "").lower()
    if any(m in low for m in _USER_NOT_FOUND_MARKERS + _WRONG_PASSWORD_MARKERS):
        return False
    return any(m in low for m in ("logged in", "welcome", "dashboard"))


def _has_rate_limit_headers(headers: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    for k in headers:
        if str(k).lower() in _RATE_LIMIT_HEADERS:
            found.append(str(k))
    return sorted(found)


def redos_verdict(control_ms: List[float],
                  ladder: List[Tuple[int, float]]) -> Tuple[str, float, float]:
    """Classify a RegexDoS timing ladder against invalid-input controls.

    Returns (confidence, control_median_ms, growth). VERIFIED needs
    absolute latency a linear validator cannot explain (>=350ms),
    >=10x the control median, and superlinear growth across the
    ladder (>=6x from the early rungs to the top) -- constant-factor
    slowness (slow endpoint, network jitter) stays silent because
    the controls share it.
    """
    if not control_ms or len(ladder) < 3:
        return "", 0.0, 0.0
    control_med = statistics.median(control_ms)
    top_ms = max(ms for _, ms in ladder)
    early = [ms for n, ms in ladder if n <= 17] or [ladder[0][1]]
    growth = top_ms / max(statistics.median(early), 1.0)
    ratio = top_ms / max(control_med, 1.0)
    if top_ms >= 350 and ratio >= 10 and growth >= 6:
        return "VERIFIED", control_med, growth
    if top_ms >= 250 and ratio >= 8 and growth >= 4:
        return "LIKELY", control_med, growth
    return "", control_med, growth


class APISecurityScanner(BaseScanner):
    """Excessive data exposure (BOPLA) and rate-limit absence checks for APIs."""

    def __init__(
        self,
        rip_report,
        settings,
        progress_callback=None,
        recon=None,
        burst_size: int = _DEFAULT_BURST_SIZE,
    ) -> None:
        super().__init__(rip_report, settings, progress_callback=progress_callback, recon=recon)
        self._burst_size = max(5, min(int(burst_size or _DEFAULT_BURST_SIZE), 25))

    @property
    def name(self) -> str:
        return "api_security"

    @property
    def description(self) -> str:
        return "Checks APIs for excessive data exposure (BOPLA/API3) and absent rate limiting (API4)"

    def _effective_delay(self) -> float:
        raw = getattr(self._settings, "delay", 0.0) or getattr(self._settings, "rate_limit_delay", 0.0)
        try:
            delay = float(raw or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

    def _is_url_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        allowed = [self._get_target_url()] + list(getattr(self._settings, "multi_targets", []) or [])
        allowed = [a for a in allowed if a]
        if not allowed:
            return True
        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        for base in allowed:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if parsed.netloc.lower() == bp.netloc.lower():
                    return True
            else:
                bh = (bp.hostname or "").lower()
                rh = (parsed.hostname or "").lower()
                if bh and (rh == bh or rh.endswith("." + bh)):
                    return True
        return False

    def _collect_candidate_urls(self) -> List[str]:
        target = self._get_target_url()
        raw_items: List[str] = []
        meta_by_url: Dict[str, Dict[str, Any]] = {}

        for req in getattr(self._report, "captured_requests", None) or []:
            u = req.get("url", "") if isinstance(req, dict) else getattr(req, "url", "")
            method = (req.get("method", "GET") if isinstance(req, dict) else getattr(req, "method", "GET")) or "GET"
            if str(method).upper() in ("GET", "HEAD"):
                raw_items.append(str(u))

        for entry in iter_discovered(self._recon, target or ""):
            if entry.get("method", "GET") == "GET":
                raw_items.append(entry["url"])
                meta_by_url.setdefault(entry["url"], entry)

        for f in getattr(self._report, "files", None) or []:
            if not getattr(f, "error", ""):
                u = getattr(f, "url", "")
                if u:
                    raw_items.append(u)

        seen: Set[str] = set()
        out: List[str] = []
        for raw in raw_items:
            u = (raw or "").strip().split("#", 1)[0]
            if not u or "${" in u or "{" in u:
                continue
            if u.startswith("/") and target:
                u = urljoin(target, u)
            if not self._is_url_in_scope(u):
                continue
            path_l = urlparse(u).path.lower()
            if path_l.endswith(_STATIC_EXTS):
                continue
            if is_destructive_path(u):
                continue  # DB-init/reset GET would wipe test accounts
            if u not in seen:
                seen.add(u)
                out.append(u)
        # Request economy: capped exposure checks must reach API
        # collections/search first, not SPA client routes that cold
        # bundle discovery floods the list with. Shape dedup also
        # collapses /api/Users vs /api/Users/ repeats.
        from .discovery import prioritize_urls
        return prioritize_urls(out, meta_by_url)

    def scan(self) -> ScanResult:
        start = time.time()
        candidates = self._collect_candidate_urls()
        authorized = bool(getattr(self._settings, "authorized", False))
        surface, surface_reason = auth_surface_authorized(self._settings)
        if not candidates and not (surface and self._login_url()):
            self._log("No in-scope API endpoints found for API security checks")
            return self._build_result(start, target=self._settings.url)

        self._log(
            f"API security scan on {len(candidates)} candidate endpoints "
            f"(auth surface={'enabled (' + surface_reason + ')' if surface else 'skipped (' + surface_reason + ')'})"
        )
        try:
            self._run_coro_sync(self._run_checks(candidates, authorized, surface))
        except Exception as exc:
            self._log(f"API security scanner error: {exc}")

        return self._build_result(
            start,
            target=self._settings.url,
            candidates_count=len(candidates),
            authorized=authorized,
        )

    async def _run_checks(self, candidates: List[str], authorized: bool,
                          surface: bool = False) -> None:
        timeout = aiohttp.ClientTimeout(total=min(float(getattr(self._settings, "timeout", 15) or 15), 15.0))
        connector = lab_connector()
        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=self._build_headers(),
        ) as session:
            # 1. Excessive data exposure check (safe GET). Bounded
            # concurrency across candidates when no operator pacing is
            # set; rate-limit/auth checks below stay sequential.
            from ..perf_cache import filter_new_candidates_capped
            exposure_urls = filter_new_candidates_capped(
                self, candidates,
                key=lambda u: f"exposure:{u}",
                cap=_MAX_EXPOSURE_ENDPOINTS)
            delay = self._effective_delay()
            workers = max(1, min(5, int(
                getattr(self._settings, "workers", 3) or 3)))
            if delay > 0 or workers == 1 or len(exposure_urls) <= 1:
                for url in exposure_urls:
                    await self._check_exposure(session, url)
            else:
                sem = asyncio.Semaphore(workers)

                async def _bounded_exposure(u: str) -> None:
                    async with sem:
                        await self._check_exposure(session, u)

                await asyncio.gather(
                    *(_bounded_exposure(u) for u in exposure_urls),
                    return_exceptions=True)

            # 2. Rate-limit absence check (strictly bounded burst,
            #    auth-surface rails). Login paths get the POST
            #    failed-login burst below instead of a meaningless
            #    GET burst; only throttling-expected shapes qualify.
            if surface:
                rl_pool = [u for u in candidates
                           if not _LOGIN_PATH_RE.search(urlparse(u).path)
                           and _RATE_LIMIT_SENSITIVE_RE.search(urlparse(u).path)]
                rl_sorted = sorted(
                    rl_pool,
                    key=lambda u: (0 if _AUTH_SENSITIVE_PATH_RE.search(urlparse(u).path) else 1,
                                   0 if "/api" in urlparse(u).path.lower() else 1),
                )
                from ..perf_cache import filter_new_candidates_capped
                rl_candidates = filter_new_candidates_capped(
                    self, rl_sorted,
                    key=lambda u: f"ratelimit:{u}",
                    cap=_MAX_RATE_LIMIT_ENDPOINTS)
                for url in rl_candidates:
                    await self._check_rate_limit(session, url)

            # 3+4+5+6. Auth-surface checks (origin-level, not per
            # seeded URL: in seeded mode they run once per
            # origin+auth). Rails: --authorized or supplied identity
            # pair + auth lane (seeded parity). Login rate-limit
            # burst (4) runs last so a per-IP lockout cannot block
            # password-change restoration or the RegexDoS probes.
            if surface:
                run_auth_surface = True
                cache = getattr(self, "_perf_cache", None)
                if cache is not None:
                    from ..perf_cache import (auth_fingerprint,
                                              origin_of)
                    kept, _ = cache.filter_candidates(
                        "api_security_auth",
                        [f"{origin_of(self._get_target_url() or '')}:"
                         f"{auth_fingerprint(self._settings)}"],
                        key=lambda x: x)
                    run_auth_surface = bool(kept)
                if run_auth_surface:
                    await self._check_login_enumeration(session)
                    await self._check_unauthorized_password_change(session)
                    await self._check_regexdos(session)
                    await self._check_login_rate_limit(session)

    async def _check_exposure(self, session: aiohttp.ClientSession, url: str) -> None:
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            async with session.get(url, proxy=self._get_proxy(), allow_redirects=False) as resp:
                if resp.status < 200 or resp.status >= 300:
                    return
                raw = await read_body_capped(resp, _MAX_BODY_BYTES)
                ct = (resp.headers.get("Content-Type", "") or "").lower()
                text = raw.decode("utf-8", errors="ignore").strip()
                if not text or ("json" not in ct and not text.startswith(("{", "["))):
                    return
                try:
                    data = json.loads(text)
                except (ValueError, TypeError, RecursionError):
                    return
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return

        analysis = analyze_json_exposure(data)
        high_fields = analysis["high_fields"]
        internal_fields = analysis["internal_fields"]
        bulk_pii_fields = analysis["bulk_pii_fields"]
        if not (high_fields or internal_fields or bulk_pii_fields):
            return

        path = urlparse(url).path or "/"
        all_exposed = high_fields + internal_fields + [f"[]{f}" for f in bulk_pii_fields]

        if high_fields:
            severity = Severity.HIGH
            confidence = "VERIFIED"
            title = f"Excessive Data Exposure (Sensitive Fields): {path}"
            desc = (
                f"API endpoint {url} returned {len(high_fields)} sensitive credential, secret, "
                "or regulated PII field(s) with non-empty, unmasked values."
            )
            sample_lines = [f"  - {k}: {analysis['redacted_samples'][k]}" for k in high_fields[:10]]
            evidence = f"GET {url} -> HTTP 200 JSON exposing:\n" + "\n".join(sample_lines)
        else:
            severity = Severity.MEDIUM
            confidence = "LIKELY"
            title = f"Excessive Data Exposure (Bulk PII / Internal Fields): {path}"
            detail_parts = []
            if bulk_pii_fields:
                detail_parts.append(
                    f"collection of {analysis['record_count']} records exposes PII fields: {', '.join(bulk_pii_fields)}"
                )
            if internal_fields:
                detail_parts.append(f"internal fields exposed: {', '.join(internal_fields)}")
            desc = f"API endpoint {url} exhibits excessive data exposure ({'; '.join(detail_parts)})."
            evidence = f"GET {url} -> HTTP 200 JSON ({'; '.join(detail_parts)})"

        self._add_finding(Finding(
            severity=severity,
            confidence=confidence,
            category="api_security",
            title=title,
            description=desc,
            evidence=evidence,
            url=url,
            remediation=(
                "Use explicit response DTOs/serializers (allowlists) so credentials, hashes, "
                "secrets, internal notes, and unnecessary PII are never serialized to clients."
            ),
            metadata={
                "cwe": "CWE-213",
                "owasp": "API3:2023 - Broken Object Property Level Authorization",
                "exposed_fields": all_exposed,
                "high_fields": high_fields,
                "internal_fields": internal_fields,
                "bulk_pii_fields": bulk_pii_fields,
                "record_count": analysis["record_count"],
                "proof": {
                    "validator": "api_excessive_data_exposure",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "GET", "url": url},
                    "response": {
                        "status": 200,
                        "exposed_fields": all_exposed[:20],
                        "redacted_samples": {k: analysis["redacted_samples"][k] for k in list(analysis["redacted_samples"])[:10]},
                    },
                    "observed_delta": f"JSON response exposed unmasked sensitive fields: {', '.join(all_exposed[:10])}",
                },
                "proof_attached": True,
            },
        ))

    async def _check_rate_limit(self, session: aiohttp.ClientSession, url: str) -> None:
        if self._effective_delay() >= 1.0:
            return  # operator pacing: a paced sequence is not a burst
        statuses: List[int] = []
        latencies: List[float] = []
        rl_headers_seen: Set[str] = set()
        t0 = time.perf_counter()

        for _ in range(self._burst_size):
            req_t0 = time.perf_counter()
            try:
                async with session.get(url, proxy=self._get_proxy(), allow_redirects=False) as resp:
                    raw = await read_body_capped(resp, 4096)
                    statuses.append(resp.status)
                    latencies.append((time.perf_counter() - req_t0) * 1000.0)
                    for h in _has_rate_limit_headers(dict(resp.headers)):
                        rl_headers_seen.add(h)
                    if resp.status == 429:
                        return  # throttled control behaviour: silent
                    if any(m in raw.decode("utf-8", errors="ignore").lower()
                           for m in _LOCKOUT_MARKERS):
                        return
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                return

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not statuses or 429 in statuses or rl_headers_seen:
            return
        if all(s >= 500 or s in (404, 405) for s in statuses):
            return
        # Degradation under burst (later 5xx) or progressive delay is
        # a throttling/overload signal, not clean absence.
        if any(s >= 500 for s in statuses[len(statuses) // 2:]):
            return
        if len(latencies) >= 6:
            first = statistics.median(latencies[:3])
            last = statistics.median(latencies[-3:])
            if last > max(3 * first, first + 2000):
                return

        path = urlparse(url).path or "/"
        is_sensitive = bool(_AUTH_SENSITIVE_PATH_RE.search(path))
        severity = Severity.MEDIUM if is_sensitive else Severity.LOW

        self._add_finding(Finding(
            severity=severity,
            confidence="LIKELY",
            category="api_security",
            title=f"Rate Limit Absent on API Endpoint: {path}",
            description=(
                f"A bounded burst of {len(statuses)} consecutive GET requests to {url} "
                "completed without HTTP 429 throttling, rate-limit headers, "
                "lockout markers, progressive delay or 5xx degradation "
                f"(statuses={statuses[:10]}, elapsed={elapsed_ms:.0f}ms). "
                "No throttling within the burst; a limit set above the "
                "burst size is not excluded."
            ),
            evidence=(
                f"Burst: {len(statuses)} GET requests to {url} in {elapsed_ms:.0f}ms\n"
                f"Statuses: {statuses}\n"
                "Rate-limit headers observed: none"
            ),
            url=url,
            remediation=(
                "Enforce per-IP and per-account rate limiting returning HTTP 429 with "
                "Retry-After and standard RateLimit-* headers."
            ),
            metadata={
                "cwe": "CWE-770",
                "owasp": "API4:2023 - Unrestricted Resource Consumption",
                "burst_size": len(statuses),
                "statuses": statuses,
                "rate_limit_headers": [],
                "elapsed_ms": round(elapsed_ms, 2),
                "auth_sensitive": is_sensitive,
                "proof": {
                    "validator": "api_rate_limit_absence",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "GET", "url": url, "burst_size": len(statuses)},
                    "response": {"statuses": statuses, "rate_limit_headers": [], "elapsed_ms": round(elapsed_ms, 2)},
                    "observed_delta": (
                        f"All {len(statuses)} burst requests succeeded without HTTP 429 or rate-limit headers"
                    ),
                },
                "proof_attached": True,
            },
        ))

    # -- auth-surface discovery ------------------------------------------
    def _auth_pool(self) -> List[Tuple[str, str]]:
        pool: List[Tuple[str, str]] = []
        for req in getattr(self._report, "captured_requests", None) or []:
            if isinstance(req, dict) and req.get("url"):
                pool.append((str(req.get("method") or "GET").upper(),
                             str(req["url"])))
            elif getattr(req, "url", ""):
                pool.append((str(getattr(req, "method", "GET") or "GET").upper(),
                             str(req.url)))
        target = self._get_target_url()
        for entry in iter_discovered(self._recon, target or ""):
            pool.append((str(entry.get("method") or "GET").upper(),
                         str(entry["url"])))
        for page in getattr(self._report, "pages", None) or []:
            if isinstance(page, str) and page:
                pool.append(("GET", page))
        return [(m, u.split("#")[0]) for m, u in pool
                if u and "${" not in u and self._is_url_in_scope(u.split("#")[0])]

    def _login_url(self) -> str:
        explicit = str(getattr(self._settings, "auth_login_url", "") or "").strip()
        if explicit:
            target = self._get_target_url()
            cand = urljoin(target, explicit) if explicit.startswith("/") and target else explicit
            return cand if self._is_url_in_scope(cand) else ""
        pool = self._auth_pool()
        for wanted in ("POST", "PUT", None):
            for method, url in pool:
                if wanted and method != wanted:
                    continue
                if _LOGIN_PATH_RE.search(urlparse(url).path):
                    return url
        return ""

    def _password_change_template(self) -> Tuple[str, str]:
        """Return (url_template_with_{user}, method) or ('', '')."""
        for method, url in self._auth_pool():
            m = _PW_CHANGE_PATH_RE.match(urlparse(url).path)
            if m:
                parsed = urlparse(url)
                template = (f"{parsed.scheme}://{parsed.netloc}"
                            f"{m.group(1)}/{{user}}/{m.group(3)}")
                return template, method if method in ("PUT", "PATCH", "POST") else "PUT"
        login = self._login_url()
        if login:
            parsed = urlparse(login)
            m = _LOGIN_COLLECTION_RE.match(parsed.path)
            if m:
                template = (f"{parsed.scheme}://{parsed.netloc}"
                            f"{m.group(1)}/{{user}}/password")
                return template, "PUT"
        return "", ""

    async def _auth_req(self, session, method, url, *, headers=None,
                        json_body=None, timeout_s=None):
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        t0 = time.perf_counter()
        try:
            extra = ({"timeout": aiohttp.ClientTimeout(total=timeout_s)}
                     if timeout_s else {})
            async with session.request(
                method, url, headers=headers or {}, json=json_body,
                proxy=self._get_proxy(), allow_redirects=False, **extra,
            ) as resp:
                raw = await read_body_capped(resp, _MAX_BODY_BYTES)
                return (int(resp.status),
                        {str(k).lower(): str(v) for k, v in resp.headers.items()},
                        raw.decode("utf-8", errors="replace"),
                        (time.perf_counter() - t0) * 1000.0)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return 0, {}, "", (time.perf_counter() - t0) * 1000.0

    @staticmethod
    def _login_payload(username: str, password: str) -> Dict[str, str]:
        if "@" in username:
            return {"email": username, "password": password}
        return {"username": username, "password": password}

    def _synthetic_user(self, known: str = "") -> str:
        suffix = _secrets.token_hex(4)
        if "@" in known:
            return f"webripper-nonexistent-{suffix}@example.invalid"
        return f"webripper-nonexistent-{suffix}"

    def _unauth_headers(self) -> Dict[str, str]:
        return {k: v for k, v in self._build_headers().items()
                if k.lower() not in ("authorization", "cookie")}

    async def _known_username(self, session) -> str:
        """Known-existing username for the enumeration oracle.

        Prefer auth_test_* (disposable victim or operator-supplied
        test account: the wrong-password attempt then never touches a
        supplied account). Fallback, seeded token/cookie-only: derive
        Identity A's username read-only from a discovered profile
        endpoint, else from JWT claims -- one wrong-password attempt
        on that account, no state change.
        """
        known = str(getattr(self._settings, "auth_test_username", "") or "").strip()
        if known:
            return known
        headers = self._unauth_headers()
        token = str(getattr(self._settings, "identity_a_token", "")
                    or getattr(self._settings, "auth_token", "") or "")
        cookie = str(getattr(self._settings, "identity_a_cookie", "") or "")
        if token:
            headers["Authorization"] = (
                token if token.lower().startswith("bearer ")
                else f"Bearer {token}")
        elif cookie:
            headers["Cookie"] = cookie
        else:
            return ""
        for method, url in self._auth_pool():
            if method != "GET" or not re.search(
                    r"/(?:me|profile|whoami)/?$", urlparse(url).path, re.I):
                continue
            status, _, body, _ = await self._auth_req(
                session, "GET", url, headers=headers)
            if status != 200:
                continue
            try:
                data = json.loads(body or "{}")
            except (ValueError, TypeError):
                continue
            stack = [data]
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    for key in ("username", "email", "preferred_username",
                                "login", "name"):
                        val = cur.get(key)
                        if isinstance(val, str) and val.strip() \
                                and len(val) <= 128 and " " not in val.strip():
                            return val.strip()
                    stack.extend(v for v in cur.values()
                                 if isinstance(v, (dict, list)))
                elif isinstance(cur, list):
                    stack.extend(x for x in cur if isinstance(x, (dict, list)))
        # JWT claims (unverified read of our own supplied token).
        parts = token.split(".")
        if len(parts) == 3:
            try:
                import base64
                payload = parts[1] + "=" * (-len(parts[1]) % 4)
                claims = json.loads(base64.urlsafe_b64decode(payload))
            except Exception:
                claims = {}
            if isinstance(claims, dict):
                for key in ("username", "email", "preferred_username",
                            "sub", "name"):
                    val = claims.get(key)
                    if isinstance(val, str) and val.strip() \
                            and len(val) <= 128 and " " not in val.strip() \
                            and not val.strip().isdigit() \
                            and not re.fullmatch(
                                r"[0-9a-fA-F-]{36}", val.strip()):
                        return val.strip()
        return ""

    # -- 3. login enumeration oracle --------------------------------------
    async def _check_login_enumeration(self, session) -> None:
        login_url = self._login_url()
        known_user = await self._known_username(session)
        if not (login_url and known_user):
            return
        wrong_pw = "Wr-Wrong-" + _secrets.token_urlsafe(12) + "!9"
        unknown1 = self._synthetic_user(known_user)
        unknown2 = self._synthetic_user(known_user)
        headers = self._unauth_headers()
        results = {}
        for label, user in (("known", known_user), ("unknown1", unknown1),
                            ("unknown2", unknown2)):
            results[label] = await self._auth_req(
                session, "POST", login_url, headers=headers,
                json_body=self._login_payload(user, wrong_pw))
        statuses = {k: v[0] for k, v in results.items()}
        if any(s in (0, 429, 503) for s in statuses.values()):
            return  # throttled/unreachable: oracle would be unreliable
        if (statuses["known"] in (200, 201, 302)
                and _login_succeeded(results["known"][2])) or all(
                s == 404 for s in statuses.values()):
            return  # wrong password accepted, or not a login endpoint
        # HTTP 200 with status=fail is a denial, not acceptance; the
        # known/unknown body oracle below still applies.

        def _norm(body: str, user: str) -> str:
            text = body.replace(user, "<user>").replace(wrong_pw, "<pw>")
            return re.sub(r"\d{4,}", "<n>", text)[:2000]

        bodies = {k: _norm(v[2], u) for k, v, u in (
            ("known", results["known"], known_user),
            ("unknown1", results["unknown1"], unknown1),
            ("unknown2", results["unknown2"], unknown2))}
        sim_controls = difflib.SequenceMatcher(
            None, bodies["unknown1"], bodies["unknown2"]).ratio()
        sim_known = difflib.SequenceMatcher(
            None, bodies["known"], bodies["unknown1"]).ratio()
        status_oracle = (statuses["known"] != statuses["unknown1"]
                         and statuses["unknown1"] == statuses["unknown2"])
        known_low = bodies["known"].lower()
        unknown_low = bodies["unknown1"].lower()
        marker_oracle = (
            (any(m in unknown_low for m in _USER_NOT_FOUND_MARKERS)
             and any(m in known_low for m in _WRONG_PASSWORD_MARKERS))
            or (any(m in known_low for m in _USER_NOT_FOUND_MARKERS)
                and any(m in unknown_low for m in _WRONG_PASSWORD_MARKERS)))
        body_oracle = sim_controls >= 0.95 and sim_known < 0.85
        if not (status_oracle or marker_oracle or body_oracle):
            return
        confidence = "VERIFIED" if (status_oracle or marker_oracle) else "LIKELY"
        path = urlparse(login_url).path or "/"
        self._add_finding(Finding(
            severity=Severity.MEDIUM, confidence=confidence,
            category="api_security",
            title=f"Account Enumeration via Login Response Oracle: {path}",
            description=(
                f"Login at {login_url} answers differently for the known test "
                f"account (HTTP {statuses['known']}) than for synthetic "
                f"nonexistent accounts (HTTP {statuses['unknown1']}), while two "
                "nonexistent-account controls match each other. Attackers can "
                "enumerate valid usernames before password attacks."),
            evidence=(
                f"known user + wrong password -> HTTP {statuses['known']}\n"
                f"nonexistent user + wrong password -> HTTP {statuses['unknown1']} "
                f"(control repeat HTTP {statuses['unknown2']})\n"
                f"body similarity known-vs-unknown={sim_known:.2f}, "
                f"unknown-vs-unknown={sim_controls:.2f}"),
            url=login_url,
            remediation=(
                "Return one generic authentication failure (same status, body "
                "and timing) whether the account exists or the password is wrong."),
            metadata={
                "cwe": "CWE-204",
                "owasp": "API2:2023 - Broken Authentication",
                "statuses": statuses,
                "similarity_known_vs_unknown": round(sim_known, 3),
                "similarity_unknown_controls": round(sim_controls, 3),
                "proof": {
                    "validator": "login_enumeration_oracle",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "POST", "url": login_url,
                                "note": "known test account vs synthetic "
                                        "nonexistent accounts, wrong password"},
                    "response": {"statuses": statuses},
                    "observed_delta": (
                        f"known={statuses['known']} unknown={statuses['unknown1']} "
                        f"control={statuses['unknown2']}"),
                },
                "proof_attached": True,
            },
        ))

    # -- 4. login rate-limit absence ---------------------------------------
    async def _check_login_rate_limit(self, session) -> None:
        if self._effective_delay() >= 1.0:
            return  # operator pacing: a paced sequence is not a burst
        login_url = self._login_url()
        if not login_url:
            return
        known_user = str(getattr(self._settings, "auth_test_username", "") or "")
        synthetic = self._synthetic_user(known_user)
        headers = self._unauth_headers()
        statuses: List[int] = []
        elapsed: List[float] = []
        for _ in range(_LOGIN_BURST_SIZE):
            status, resp_headers, body, ms = await self._auth_req(
                session, "POST", login_url, headers=headers,
                json_body=self._login_payload(
                    synthetic, "Wr-Wrong-" + _secrets.token_urlsafe(9) + "!9"))
            if status in (0, 405):
                return  # unreachable or not a POST login endpoint
            statuses.append(status)
            elapsed.append(ms)
            if status == 429 or _has_rate_limit_headers(resp_headers):
                return
            if any(m in body.lower() for m in _LOCKOUT_MARKERS):
                return
        if len(statuses) < _LOGIN_BURST_SIZE:
            return
        # Progressive delay is a throttling signal, not absence.
        first = statistics.median(elapsed[:3])
        last = statistics.median(elapsed[-3:])
        if last > max(3 * first, first + 2000):
            return
        path = urlparse(login_url).path or "/"
        self._add_finding(Finding(
            severity=Severity.MEDIUM, confidence="LIKELY",
            category="api_security",
            title=f"Rate Limit Absent on Login Endpoint: {path}",
            description=(
                f"A bounded burst of {_LOGIN_BURST_SIZE} failed logins for a "
                f"synthetic nonexistent account at {login_url} completed with "
                "no HTTP 429, lockout, CAPTCHA, rate-limit headers or "
                f"progressive delay (statuses={statuses}). No throttling "
                "within the burst; a limit set above the burst size is "
                "not excluded."),
            evidence=(
                f"Burst: {_LOGIN_BURST_SIZE} POST failed logins to {login_url}\n"
                f"Statuses: {statuses}\nRate-limit signals observed: none"),
            url=login_url,
            remediation=(
                "Enforce per-account and per-IP login throttling/lockout "
                "returning HTTP 429 with Retry-After after a small number "
                "of failures."),
            metadata={
                "cwe": "CWE-307",
                "owasp": "API4:2023 - Unrestricted Resource Consumption",
                "burst_size": _LOGIN_BURST_SIZE,
                "statuses": statuses,
                "proof": {
                    "validator": "login_rate_limit_absence",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "POST", "url": login_url,
                                "burst_size": _LOGIN_BURST_SIZE,
                                "account": "synthetic nonexistent"},
                    "response": {"statuses": statuses},
                    "observed_delta": (
                        f"All {_LOGIN_BURST_SIZE} failed logins processed "
                        "without throttling signals"),
                },
                "proof_attached": True,
            },
        ))

    # -- 6. RegexDoS timing differential ------------------------------------
    def _identity_a_headers(self) -> Dict[str, str]:
        headers = self._unauth_headers()
        token = str(getattr(self._settings, "identity_a_token", "")
                    or getattr(self._settings, "auth_token", "") or "")
        cookie = str(getattr(self._settings, "identity_a_cookie", "") or "")
        if token:
            headers["Authorization"] = (
                token if token.lower().startswith("bearer ")
                else f"Bearer {token}")
        elif cookie:
            headers["Cookie"] = cookie
        return headers

    def _redos_candidates(self, known_user: str) -> List[Dict[str, Any]]:
        """Regex-validated field candidates, email-shaped first.

        Sources: the derived profile email-update route (login
        collection + /{user}/email, PUT/PATCH/POST variants probed
        with one control each), discovered endpoints carrying a
        regex-validated field name, and captured query parameters.
        Login/register/password surfaces are excluded (credential
        hashing confounds timing; account creation is stateful).
        """
        cands: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str, str]] = set()

        def _add(method, url, field, location, priority, variants=None,
                 display_path=""):
            path = urlparse(url).path
            if re.search(r"/(?:login|signin|register|signup|password)",
                         path, re.I):
                return
            key = (method, re.sub(r"/[^/]+(?=/email$)", "/{user}", path),
                   field)
            if key in seen or not self._is_url_in_scope(url):
                return
            seen.add(key)
            cands.append({"method": method, "url": url, "field": field,
                          "location": location, "priority": priority,
                          "variants": variants or [method],
                          "display_path": display_path or path})

        login = self._login_url()
        if login:
            parsed = urlparse(login)
            m = _LOGIN_COLLECTION_RE.match(parsed.path)
            if m:
                user = quote(known_user or "me", safe="")
                url = (f"{parsed.scheme}://{parsed.netloc}"
                       f"{m.group(1)}/{user}/email")
                _add("PUT", url, "email", "json", 0,
                     variants=["PUT", "PATCH", "POST"],
                     display_path=f"{m.group(1)}/{{user}}/email")
        target = self._get_target_url()
        for entry in iter_discovered(self._recon, target or ""):
            method = str(entry.get("method") or "GET").upper()
            fields = [str(p).lower() for p in
                      (entry.get("params") or []) + (entry.get("json_keys") or [])]
            for field in _REDOS_FIELDS:
                if field in fields:
                    _add(method, entry["url"], field,
                         "query" if method == "GET" else "json",
                         0 if field == "email" else 1)
                    break
        for method, url in self._auth_pool():
            if method != "GET":
                continue
            for name, _ in parse_qsl(urlparse(url).query):
                if name.lower() in _REDOS_FIELDS:
                    _add("GET", url, name.lower(), "query", 1)
                    break
        cands.sort(key=lambda c: c["priority"])
        return cands[:_REDOS_MAX_CANDIDATES]

    async def _check_regexdos(self, session) -> None:
        if self._effective_delay() >= 1.0:
            return  # pacing noise would swamp the timing differential
        known_user = str(getattr(self._settings, "auth_test_username", "")
                         or "").strip()
        if not known_user:
            known_user = await self._known_username(session)
        headers = self._identity_a_headers()
        for cand in self._redos_candidates(known_user):
            if await self._probe_redos_candidate(session, cand, headers):
                return  # one proven field is enough; stay bounded

    async def _probe_redos_candidate(self, session, cand, headers) -> bool:
        """Timing ladder for one candidate. True if a finding fired."""
        field, url = cand["field"], cand["url"]
        # Non-GET probes touch a profile-shaped route: same
        # state-changing approval gate as password change, even
        # though payloads are invalid by construction.
        if cand["method"] != "GET":
            try:
                from ..approvals import ApprovalGate
                gate = ApprovalGate(
                    getattr(self._settings, "approval_policy", "") or None,
                    decider=str(getattr(self._settings, "approval_decider", "")
                                or "operator"))
                if not gate.check("regexdos_probe", "state-changing"):
                    return False
            except Exception:
                return False

        async def _send(method: str, payload: str):
            if cand["location"] == "query":
                parsed = urlparse(url)
                qs = [(k, payload if k.lower() == field else v)
                      for k, v in parse_qsl(parsed.query)]
                if not any(k.lower() == field for k, _ in qs):
                    qs.append((field, payload))
                probe_url = parsed._replace(query=urlencode(qs)).geturl()
                return await self._auth_req(
                    session, method, probe_url, headers=headers,
                    timeout_s=_REDOS_PROBE_TIMEOUT_S)
            return await self._auth_req(
                session, method, url, headers=headers,
                json_body={field: payload},
                timeout_s=_REDOS_PROBE_TIMEOUT_S)

        # Controls: short invalid + same-length non-word invalid.
        # Both must be processed (not 401/404/405) and fast. Method
        # variants share the first control probe.
        short_control = "aaa!"
        long_control = "!" * (_REDOS_LADDER[-1] + 1)
        method = ""
        control_ms: List[float] = []
        for cand_method in cand["variants"]:
            status, _, _, ms = await _send(cand_method, short_control)
            if status in (0, 401, 403, 404, 405):
                continue
            method = cand_method
            control_ms.append(ms)
            break
        if not method:
            return False
        status, _, _, ms = await _send(method, long_control)
        if status in (0, 401, 403, 404, 405):
            return False
        control_ms.append(ms)

        ladder: List[Tuple[int, float]] = []
        top_status = 0
        for n in _REDOS_LADDER:
            status, _, _, ms = await _send(method, "a" * n + "!")
            if status in (401, 403, 404, 405):
                return False
            ladder.append((n, ms))
            top_status = status
            if ms >= _REDOS_STOP_MS or status == 0:
                break  # proof latency reached (or probe timed out)
        # Health check: target must answer a control normally again.
        h_status, _, _, h_ms = await _send(method, short_control)
        control_med = statistics.median(control_ms)
        health_ok = h_status not in (0,) and h_ms < max(10 * control_med, 1000.0)
        confidence, control_med, growth = redos_verdict(control_ms, ladder)
        if not confidence:
            return False
        top_n, top_ms = max(ladder, key=lambda x: x[1])
        path = cand.get("display_path") or urlparse(url).path or "/"
        ladder_text = ", ".join(f"len{n + 1}={ms:.0f}ms" for n, ms in ladder)
        self._add_finding(Finding(
            severity=Severity.HIGH if confidence == "VERIFIED" else Severity.MEDIUM,
            confidence=confidence,
            category="api_security",
            title=(f"RegexDoS (Catastrophic Backtracking) in {field} "
                   f"field: {path}"),
            description=(
                f"{method} {url} validates the {field} field with a "
                "regular expression whose runtime grows superlinearly "
                f"on invalid input: controls answered in "
                f"{control_med:.0f}ms (median) while a {top_n + 1}-char "
                f"evil input took {top_ms:.0f}ms "
                f"({top_ms / max(control_med, 1.0):.0f}x control, "
                f"{growth:.0f}x growth across the ladder). Longer "
                "inputs extrapolate to worker exhaustion; probing "
                "stopped at proof latency with a capped payload."),
            evidence=(
                f"controls (invalid, short + same-length non-word): "
                f"{[round(m) for m in control_ms]}ms\n"
                f"evil ladder 'a'*n+'!': {ladder_text}\n"
                f"top probe HTTP {top_status}; post-probe health "
                f"control HTTP {h_status} in {h_ms:.0f}ms "
                f"(healthy={health_ok})"),
            url=url,
            remediation=(
                "Replace nested-quantifier validation regexes with a "
                "linear-time pattern or a real parser, cap field "
                "length before validation, and add a validation "
                "timeout."),
            metadata={
                "cwe": "CWE-1333",
                "owasp": "API4:2023 - Unrestricted Resource Consumption",
                "field": field,
                "method": method,
                "control_ms": round(control_med, 2),
                "evil_ms": round(top_ms, 2),
                "growth": round(growth, 2),
                "ladder": [[n, round(ms, 2)] for n, ms in ladder],
                "max_payload_len": top_n + 1,
                "health_ok": health_ok,
                "proof": {
                    "validator": "regexdos_timing_differential",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": method, "url": url,
                                "field": field,
                                "payload_shape": "'a'*n + '!'",
                                "max_payload_len": top_n + 1},
                    "response": {"control_ms": round(control_med, 2),
                                 "evil_ms": round(top_ms, 2),
                                 "ladder": [[n, round(ms, 2)]
                                            for n, ms in ladder],
                                 "health_ok": health_ok},
                    "observed_delta": (
                        f"evil {top_ms:.0f}ms vs control "
                        f"{control_med:.0f}ms, growth {growth:.0f}x"),
                },
                "proof_attached": True,
            },
        ))
        return True

    # -- 5. unauthorized password change -----------------------------------
    async def _check_unauthorized_password_change(self, session) -> None:
        login_url = self._login_url()
        victim = str(getattr(self._settings, "auth_test_username", "") or "").strip()
        victim_pw = str(getattr(self._settings, "auth_test_password", "") or "")
        template, method = self._password_change_template()
        if not (login_url and template):
            return
        if not (victim and victim_pw):
            # No safe victim: a token/cookie-only supplied account's
            # original password is unknown, so changing it could not
            # be restored and would lock the operator out. Skip --
            # never prove this by locking out a supplied account.
            self._log("Unauthorized password-change check skipped: no "
                      "disposable or operator-supplied test-account "
                      "credentials (supplied sessions are never the victim)")
            return
        victim_source = ("disposable" if getattr(
            self._settings, "auth_test_disposable", False)
            else "operator_supplied_test_account")
        # State-changing: approval policy must allow it (ask/deny fail closed
        # in a headless scan). Victim is the operator's own test account and
        # the original password is restored after verification.
        try:
            from ..approvals import ApprovalGate
            gate = ApprovalGate(
                getattr(self._settings, "approval_policy", "") or None,
                decider=str(getattr(self._settings, "approval_decider", "")
                            or "operator"))
            if not gate.check("unauthorized_password_change", "state-changing"):
                self._log("Unauthorized password-change check skipped: "
                          "state-changing approval denied")
                return
        except Exception:
            return

        attacker_headers = self._unauth_headers()
        attacker_label = "anonymous"
        b_token = str(getattr(self._settings, "identity_b_token", "") or "")
        b_cookie = str(getattr(self._settings, "identity_b_cookie", "") or "")
        if b_token:
            attacker_headers["Authorization"] = (
                b_token if b_token.lower().startswith("bearer ")
                else f"Bearer {b_token}")
            attacker_label = "Identity B (non-owner)"
        elif b_cookie:
            attacker_headers["Cookie"] = b_cookie
            attacker_label = "Identity B (non-owner)"

        temp_pw = "Wr-" + _secrets.token_urlsafe(18) + "!9"
        body = {"password": temp_pw, "new_password": temp_pw,
                "confirm_password": temp_pw}
        methods = [method] + [m for m in ("PUT", "PATCH", "POST") if m != method]
        control_status = 0
        attack_status = 0
        used_method = method
        for cand_method in methods:
            control_url = template.format(
                user=quote(self._synthetic_user(victim), safe=""))
            control_status, _, _, _ = await self._auth_req(
                session, cand_method, control_url,
                headers=attacker_headers, json_body=body)
            if control_status == 405:
                continue
            used_method = cand_method
            attack_url = template.format(user=quote(victim, safe=""))
            attack_status, _, _, _ = await self._auth_req(
                session, cand_method, attack_url,
                headers=attacker_headers, json_body=body)
            break
        if attack_status not in (200, 201, 204):
            return  # enforced (401/403/404) or endpoint absent

        # Verify effect by logging in with the temporary password, then
        # restore the original password whatever the outcome.
        login_status, _, login_body, _ = await self._auth_req(
            session, "POST", login_url, headers=self._unauth_headers(),
            json_body=self._login_payload(victim, temp_pw))
        # Some APIs answer failed logins with HTTP 200 + status=fail;
        # only a token / explicit success proves the takeover.
        verified = login_status in (200, 201) and _login_succeeded(login_body)
        restored = await self._restore_password(
            session, template, used_method, victim, victim_pw, temp_pw,
            attacker_headers, login_body)
        path = urlparse(template.format(user="{user}")).path
        self._add_finding(Finding(
            severity=Severity.CRITICAL if verified else Severity.HIGH,
            confidence="VERIFIED" if verified else "LIKELY",
            category="api_security",
            title=(f"Unauthorized Password Change (Other User, No Current "
                   f"Password): {path}"),
            description=(
                f"{attacker_label} changed the test account's password via "
                f"{used_method} {template.format(user=victim)} without the "
                "current password"
                + ("; login with the temporary password succeeded, proving "
                   "account takeover of any user." if verified else
                   "; the change was accepted but login verification did "
                   "not confirm the effect.")
                + (" Original password was restored after the check."
                   if restored else
                   " WARNING: original password could not be restored; "
                   "reset the test account manually.")),
            evidence=(
                f"control (nonexistent user) -> HTTP {control_status}\n"
                f"attack ({attacker_label}) -> HTTP {attack_status}\n"
                f"login with temporary password -> HTTP {login_status}\n"
                f"password restored: {restored}"),
            url=template.format(user=victim),
            remediation=(
                "Require authentication as the account owner (or an admin), "
                "verify the current password for self-service changes, and "
                "authorize the target user id server-side on every request."),
            metadata={
                "cwe": "CWE-862",
                "owasp": "API5:2023 - Broken Function Level Authorization",
                "attacker_identity": attacker_label,
                "victim_source": victim_source,
                "method": used_method,
                "control_status": control_status,
                "attack_status": attack_status,
                "login_verify_status": login_status,
                "password_restored": restored,
                "temp_password_fingerprint": (
                    "sha256:" + hashlib.sha256(temp_pw.encode()).hexdigest()[:12]),
                "proof": {
                    "validator": "unauthorized_password_change",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": used_method,
                                "url": template.format(user=victim),
                                "identity": attacker_label,
                                "body": {"password": "<redacted temporary>"}},
                    "response": {"status": attack_status,
                                 "control_status": control_status,
                                 "login_verify_status": login_status,
                                 "password_restored": restored},
                    "observed_delta": (
                        f"non-owner password change accepted "
                        f"({attack_status}); temporary-password login "
                        f"{login_status}; restored={restored}"),
                },
                "proof_attached": True,
            },
        ))

    async def _restore_password(self, session, template, method, victim,
                                original_pw, temp_pw, attacker_headers,
                                login_body) -> bool:
        url = template.format(user=quote(victim, safe=""))
        body = {"password": original_pw, "new_password": original_pw,
                "confirm_password": original_pw,
                "current_password": temp_pw}
        status, _, _, _ = await self._auth_req(
            session, method, url, headers=attacker_headers, json_body=body)
        if status not in (200, 201, 204):
            # Fall back to the temporary-login token, if one was issued.
            token = ""
            try:
                data = json.loads(login_body or "{}")
                if isinstance(data, dict):
                    for key in ("auth_token", "access_token", "token", "jwt"):
                        if isinstance(data.get(key), str) and data[key]:
                            token = data[key]
                            break
            except Exception:
                token = ""
            if token:
                headers = self._unauth_headers()
                headers["Authorization"] = f"Bearer {token}"
                status, _, _, _ = await self._auth_req(
                    session, method, url, headers=headers, json_body=body)
        if status not in (200, 201, 204):
            return False
        login_url = self._login_url()
        if not login_url:
            return True
        verify_status, _, verify_body, _ = await self._auth_req(
            session, "POST", login_url, headers=self._unauth_headers(),
            json_body=self._login_payload(victim, original_pw))
        return verify_status in (200, 201) and _login_succeeded(verify_body)
