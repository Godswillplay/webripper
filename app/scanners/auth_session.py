"""Auth/session depth scanner for WebRipper Recon.

Proof-gated, non-destructive verification across five authentication and
session-management surfaces (active probes require ``authorized=True``):

1. Session fixation: verifies pre-auth session cookies are rotated on login
   and checks whether attacker-supplied arbitrary cookie values are adopted.
2. Logout invalidation: verifies server-side session revocation after logout
   by replaying the original credential against a protected endpoint.
3. Password reset flow: passive URL/entropy/Referrer-Policy analysis plus
   authorized Host/X-Forwarded-Host poisoning, token-in-response leakage,
   reset account enumeration, and single-use token reuse verification.
4. MFA bypass surface: OTP/secret leakage in responses, pre-MFA step-skip
   forced browsing, empty/null/boolean/omitted code validation bypass, and
   bounded missing-lockout signalling (never brute-forces codes).
5. Account enumeration timing: interleaved paired sampling with warm-up,
   robust median/IQR/MAD statistics, exact sign-test consistency, a
   nonexistent-vs-nonexistent negative control, and immediate 429/503 abort.
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import math
import re
import secrets as _secrets
import statistics
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

import aiohttp

from ..localhost_resolver import lab_connector

from ..ledger import aiohttp_trace_configs
from ..models import Finding, ScanResult, Severity
from .base import BaseScanner, read_body_capped
from .discovery import iter_discovered

_MAX_BODY_BYTES = 128_000
_PROBE_HOST = "webripper-probe.invalid"
_MFA_BURST_CAP = 6
_MIN_TIMING_SAMPLES = 4
_MAX_TIMING_SAMPLES = 20
_DEFAULT_TIMING_SAMPLES = 8
_DEFAULT_MIN_DELTA_MS = 40.0
_DEFAULT_MIN_RATIO = 1.8

_SESSION_COOKIE_RE = re.compile(
    r"(?:^|[._\-])(?:session(?:id)?|sess(?:id)?|sid|phpsessid|jsessionid|connect\.sid|"
    r"aspsessionid\w*|asp\.net_sessionid|auth(?:_?token)?)(?:$|[._\-])",
    re.IGNORECASE,
)
_LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/auth/login", "/api/login", "/api/auth/login")
_LOGOUT_PATHS = ("/logout", "/signout", "/sign-out", "/auth/logout", "/api/logout", "/api/auth/logout")
_RESET_PATHS = (
    "/password-reset", "/forgot-password", "/reset-password",
    "/api/password-reset", "/api/forgot-password", "/api/auth/forgot-password",
)
_RESET_CONFIRM_PATHS = (
    "/password-reset/confirm", "/reset-password/confirm",
    "/api/password-reset/confirm", "/api/reset-password/confirm",
)
_MFA_PATHS = (
    "/mfa/verify", "/2fa/verify", "/otp/verify", "/verify-otp",
    "/api/mfa/verify", "/api/2fa/verify", "/api/otp/verify", "/totp/verify",
)
_PROTECTED_PATHS = ("/api/me", "/me", "/profile", "/api/profile", "/account", "/api/account", "/dashboard")

_RESET_TOKEN_KEYS = frozenset({
    "reset_token", "resettoken", "password_reset_token", "recovery_token", "token",
})
_RESET_LINK_KEYS = frozenset({
    "reset_url", "reset_link", "preview_link", "recovery_url", "link",
})
_RESET_QUERY_KEYS = frozenset({"token", "reset_token", "code", "recovery_token", "key"})

_OTP_SECRET_KEYS = frozenset({
    "otp", "otp_code", "otpcode", "totp", "totp_code", "totp_secret",
    "mfa_code", "mfacode", "verification_code", "backup_codes", "recovery_codes",
})
_OTP_DEBUG_HEADERS = frozenset({"x-debug-otp", "x-otp-code", "x-mfa-code", "x-totp-code"})

_LOGIN_MARKERS = (
    'type="password"', "type='password'", 'name="password"', "name='password'",
    "please log in", "please sign in", "login required", "sign in to continue",
    "authentication required",
)
_LOCKOUT_MARKERS = (
    "locked", "too many", "rate limit", "try again later", "throttl", "temporarily blocked",
)
_REUSED_TOKEN_MARKERS = (
    "already used", "expired", "invalid token", "used token", "no longer valid",
)
_MFA_REQUIRED_MARKERS = (
    "mfa_required", "2fa_required", "two_factor", "totp", "otp_required",
    "verification required", "enter verification code", "two-factor",
)
_SAFE_REFERRER_POLICIES = frozenset({
    "no-referrer", "same-origin", "strict-origin", "no-referrer-when-downgrade",
})


def _fingerprint(value: str) -> str:
    return "sha256:" + hashlib.sha256((value or "").encode("utf-8", errors="replace")).hexdigest()[:12]


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _parse_set_cookie_pairs(headers: Dict[str, List[str]]) -> Dict[str, str]:
    """Return {cookie_name: cookie_value} parsed from Set-Cookie headers."""
    out: Dict[str, str] = {}
    for key, values in headers.items():
        if key.lower() != "set-cookie":
            continue
        for raw in values:
            first = raw.split(";", 1)[0].strip()
            if "=" not in first:
                continue
            cname, cval = first.split("=", 1)
            cname = cname.strip()
            cval = cval.strip()
            if cname:
                out[cname] = cval
    return out


def _pick_session_cookie(pairs: Dict[str, str]) -> Optional[Tuple[str, str]]:
    """Choose the most likely session cookie (non-empty value)."""
    for name, val in pairs.items():
        if val and _SESSION_COOKIE_RE.search(name):
            return name, val
    return None


def _parse_cookie_header(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    cleaned = (raw or "").strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    for part in cleaned.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                out[k.strip()] = v.strip()
    return out


def _looks_like_login_or_unauth(status: int, body: str, location: str = "") -> bool:
    if status in (401, 403):
        return True
    if status in (301, 302, 303, 307, 308):
        loc = (location or "").lower()
        if any(tok in loc for tok in ("login", "signin", "sign-in", "auth", "mfa", "2fa")):
            return True
    low = (body or "").lower()
    if any(m in low for m in _LOGIN_MARKERS):
        return True
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            if parsed.get("authenticated") is False:
                return True
            err = str(parsed.get("error") or parsed.get("message") or "").lower()
            if err and any(tok in err for tok in ("unauth", "login", "sign in", "forbidden", "mfa", "2fa")):
                return True
    except (ValueError, TypeError, RecursionError):
        pass
    return False


def _is_authenticated_response(status: int, body: str, unauth_body: str = "") -> bool:
    if status != 200 or not (body or "").strip():
        return False
    if _looks_like_login_or_unauth(status, body):
        return False
    if unauth_body:
        norm_a = re.sub(r"\s+", " ", unauth_body.strip().lower())[:10000]
        norm_b = re.sub(r"\s+", " ", body.strip().lower())[:10000]
        if norm_a == norm_b:
            return False
    return True


def _body_similarity(a: str, b: str) -> float:
    na = re.sub(r"\s+", " ", (a or "").strip().lower())[:10000]
    nb = re.sub(r"\s+", " ", (b or "").strip().lower())[:10000]
    if not na and not nb:
        return 1.0
    if not na or not nb:
        return 0.0
    return difflib.SequenceMatcher(None, na, nb).ratio()


def _redact_secrets_in_text(text: str, secrets_to_hide: List[str]) -> str:
    out = text or ""
    for sec in secrets_to_hide:
        if sec and len(sec) >= 4 and sec in out:
            out = out.replace(sec, f"<redacted:{_fingerprint(sec)}>")
    return out


def _redact_json_keys(obj: Any, keys_lower: frozenset,
                      _depth: int = 0) -> Tuple[Any, List[str]]:
    """Deep-copy JSON-like structure redacting values for matching keys."""
    if _depth > 32:
        return "<truncated>", []
    found_keys: List[str] = []
    if isinstance(obj, dict):
        new_d: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in keys_lower and v not in (None, "", []):
                found_keys.append(str(k))
                new_d[k] = "<redacted>"
            else:
                rv, sub = _redact_json_keys(v, keys_lower, _depth + 1)
                new_d[k] = rv
                found_keys.extend(sub)
        return new_d, found_keys
    if isinstance(obj, list):
        new_l = []
        for item in obj:
            ri, sub = _redact_json_keys(item, keys_lower, _depth + 1)
            new_l.append(ri)
            found_keys.extend(sub)
        return new_l, found_keys
    return obj, found_keys


def _extract_reset_token(body: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract (token_value, source_key) from a password reset response body."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError, RecursionError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    stack: List[Dict[str, Any]] = [data]
    while stack:
        cur = stack.pop()
        for k, v in cur.items():
            kl = str(k).lower()
            if kl in _RESET_TOKEN_KEYS and isinstance(v, str) and v.strip():
                return v.strip(), str(k)
            if kl in _RESET_LINK_KEYS and isinstance(v, str) and v.strip():
                parsed = urlparse(v.strip())
                for qk, qv in parse_qsl(parsed.query):
                    if qk.lower() in _RESET_QUERY_KEYS and qv.strip():
                        return qv.strip(), str(k)
            if isinstance(v, dict):
                stack.append(v)
    return None, None


def _exact_two_sided_sign_test(wins: int, losses: int) -> float:
    """Exact two-sided binomial sign test p-value (p=0.5)."""
    n = wins + losses
    if n <= 0:
        return 1.0
    k = min(wins, losses)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


def _mad(values: List[float]) -> float:
    if not values:
        return 0.0
    med = statistics.median(values)
    return statistics.median([abs(v - med) for v in values])


def _iqr(values: List[float]) -> float:
    if len(values) < 4:
        return 0.0
    sv = sorted(values)
    q1 = statistics.median(sv[: len(sv) // 2])
    q3 = statistics.median(sv[(len(sv) + 1) // 2 :])
    return max(0.0, q3 - q1)


def _timing_summary(xs: List[float], ys: List[float]) -> Dict[str, Any]:
    """Compute robust timing statistics for paired samples (ms)."""
    med_x = statistics.median(xs)
    med_y = statistics.median(ys)
    delta_ms = abs(med_x - med_y)
    slow = max(med_x, med_y)
    fast = max(min(med_x, med_y), 0.1)
    ratio = slow / fast
    diffs = [x - y for x, y in zip(xs, ys)]
    pos = sum(1 for d in diffs if d > 0)
    neg = sum(1 for d in diffs if d < 0)
    n_pairs = pos + neg
    agreement = (max(pos, neg) / n_pairs) if n_pairs else 0.0
    p_value = _exact_two_sided_sign_test(pos, neg)
    pooled_mad = max(_mad(xs), _mad(ys), 0.5)
    return {
        "samples_per_group": len(xs),
        "existing_median_ms": round(med_x, 2),
        "missing_median_ms": round(med_y, 2),
        "existing_iqr_ms": round(_iqr(xs), 2),
        "missing_iqr_ms": round(_iqr(ys), 2),
        "delta_ms": round(delta_ms, 2),
        "ratio": round(ratio, 2),
        "pooled_mad_ms": round(pooled_mad, 2),
        "pair_agreement": round(agreement, 3),
        "sign_test_p": round(p_value, 4),
    }


def _proof(
    request: Dict[str, Any],
    response: Dict[str, Any],
    delta: str,
    *,
    quote: str,
    captured: str,
    check_name: str,
) -> Dict[str, Any]:
    return {
        "validator": "auth_session",
        "check": check_name,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "request": request,
        "response": response,
        "observed_delta": delta,
        "evidence_quote": quote,
        "captured_response": {"body": captured[:4000]},
    }


def _extract_response_headers_map(raw_headers: Any) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    if raw_headers is None:
        return out
    if hasattr(raw_headers, "getall"):
        for k in set(raw_headers.keys()):
            out[str(k)] = [str(v) for v in raw_headers.getall(k, [])]
        return out
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if isinstance(v, list):
                out[str(k)] = [str(item) for item in v]
            else:
                out[str(k)] = [str(v)]
    return out


class AuthSessionScanner(BaseScanner):
    """Proof-gated auth and session depth checks."""

    @property
    def name(self) -> str:
        return "auth_session"

    @property
    def description(self) -> str:
        return (
            "Checks session fixation, logout invalidation, password reset flow, "
            "MFA bypass surface, and account enumeration timing (active probes "
            "require --authorized)"
        )

    # -- helpers ------------------------------------------------------------

    def _effective_delay(self) -> float:
        raw = getattr(self._settings, "delay", 0.0) or getattr(
            self._settings, "rate_limit_delay", 0.0
        )
        try:
            delay = float(raw or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

    def _is_in_scope(self, url: str) -> bool:
        if not url:
            return False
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
                bh = (bp.hostname or "").lower()
                if bh and (req_host == bh or req_host.endswith("." + bh)):
                    return True
        return False

    def _discover_url(self, explicit: str, path_hints: Tuple[str, ...]) -> str:
        if explicit:
            target = self._get_target_url()
            cand = urljoin(target, explicit) if explicit.startswith("/") and target else explicit
            return cand if self._is_in_scope(cand) else ""
        pool: List[str] = []
        for req in getattr(self._report, "captured_requests", None) or []:
            if isinstance(req, dict) and isinstance(req.get("url"), str):
                pool.append(req["url"])
        for entry in iter_discovered(self._recon, self._get_target_url() or ""):
            pool.append(entry["url"])
        for p in getattr(self._report, "pages", None) or []:
            if isinstance(p, str):
                pool.append(p)
        for u in pool:
            if not self._is_in_scope(u):
                continue
            path = urlparse(u).path.lower().rstrip("/") or "/"
            if any(path == h or path.endswith(h) for h in path_hints):
                return u.split("#")[0]
        return ""

    def _probe_url(self) -> str:
        return self._discover_url(
            str(getattr(self._settings, "auth_probe_url", "") or "").strip(),
            _PROTECTED_PATHS,
        )

    def _login_url(self) -> str:
        return self._discover_url(
            str(getattr(self._settings, "auth_login_url", "") or "").strip(),
            _LOGIN_PATHS,
        )

    def _logout_url(self) -> str:
        return self._discover_url(
            str(getattr(self._settings, "auth_logout_url", "") or "").strip(),
            _LOGOUT_PATHS,
        )

    def _reset_url(self) -> str:
        return self._discover_url(
            str(getattr(self._settings, "auth_reset_url", "") or "").strip(),
            _RESET_PATHS,
        )

    def _reset_confirm_url(self) -> str:
        return self._discover_url(
            str(getattr(self._settings, "auth_reset_confirm_url", "") or "").strip(),
            _RESET_CONFIRM_PATHS,
        )

    def _mfa_url(self) -> str:
        return self._discover_url(
            str(getattr(self._settings, "auth_mfa_url", "") or "").strip(),
            _MFA_PATHS,
        )

    def _timing_url(self) -> str:
        explicit = str(getattr(self._settings, "auth_timing_url", "") or "").strip()
        if explicit:
            target = self._get_target_url()
            cand = urljoin(target, explicit) if explicit.startswith("/") and target else explicit
            return cand if self._is_in_scope(cand) else ""
        return self._login_url()

    def _base_unauth_headers(self) -> Dict[str, str]:
        return {
            k: v
            for k, v in self._build_headers().items()
            if k.lower() not in ("cookie", "authorization")
        }

    def _active_auth_headers(self) -> Dict[str, str]:
        return self._build_headers()

    async def _req(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Any = None,
        data: Any = None,
        measure: bool = False,
    ) -> Tuple[int, Dict[str, List[str]], str, float]:
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        t0 = time.perf_counter() if measure else 0.0
        try:
            async with session.request(
                method,
                url,
                headers=headers or {},
                json=json_body,
                data=data,
                proxy=self._get_proxy(),
                allow_redirects=False,
            ) as resp:
                raw = await read_body_capped(resp, _MAX_BODY_BYTES)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0 if measure else 0.0
                return (
                    int(resp.status),
                    _extract_response_headers_map(resp.headers),
                    raw.decode("utf-8", errors="replace"),
                    elapsed_ms,
                )
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return 0, {}, "", 0.0

    # -- entry point --------------------------------------------------------

    def scan(self) -> ScanResult:
        start = time.time()
        self._passive_password_reset_checks()
        authorized = bool(getattr(self._settings, "authorized", False))
        if authorized:
            try:
                self._run_coro_sync(self._run_active_checks())
            except Exception as exc:
                self._log(f"Auth/session active check error: {exc}")
        else:
            self._log("Active auth/session probes skipped: authorized flag not set")
        self._log(f"Auth/session scan complete: {len(self._findings)} findings")
        return self._build_result(
            start,
            target=self._settings.url,
            authorized=authorized,
        )

    # -- passive checks -----------------------------------------------------

    def _passive_password_reset_checks(self) -> None:
        seen_urls = set()
        for req in getattr(self._report, "captured_requests", None) or []:
            if not isinstance(req, dict):
                continue
            url = str(req.get("url") or "")
            if not url or url in seen_urls or not self._is_in_scope(url):
                continue
            parsed = urlparse(url)
            path_low = parsed.path.lower()
            if not any(k in path_low for k in ("reset", "forgot", "recover")):
                continue
            params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            matched_key = next(
                (k for k in params if k.lower() in _RESET_QUERY_KEYS and params[k].strip()),
                None,
            )
            if not matched_key:
                continue
            seen_urls.add(url)
            tok = params[matched_key].strip()
            fp = _fingerprint(tok)
            resp_hdrs = {
                str(k).lower(): str(v).lower()
                for k, v in (req.get("response_headers") or {}).items()
                if isinstance(v, str)
            }
            ref_pol = resp_hdrs.get("referrer-policy", "")
            safe_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{matched_key}=<redacted:{fp}>"

            if not ref_pol or ref_pol not in _SAFE_REFERRER_POLICIES:
                self._add_finding(Finding(
                    severity=Severity.MEDIUM,
                    confidence="LIKELY",
                    category="auth_session",
                    title="Password Reset Token in URL Without Strict Referrer-Policy",
                    description=(
                        f"Password reset URL carries '{matched_key}' in the query string "
                        "and the response lacks a strict Referrer-Policy header "
                        "(no-referrer / same-origin), risking token leakage via Referer."
                    ),
                    evidence=f"GET {safe_url} (Referrer-Policy: {ref_pol or 'missing'})",
                    url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                    remediation=(
                        "Set Referrer-Policy: no-referrer on password-reset pages and avoid "
                        "loading third-party resources before consuming the token."
                    ),
                    metadata={
                        "cwe": "CWE-598",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "token_param": matched_key,
                        "token_fingerprint": fp,
                        "referrer_policy": ref_pol or "missing",
                    },
                ))

            ent = _shannon_entropy(tok)
            if len(tok) < 16 or ent < 3.0 or (tok.isdigit() and len(tok) <= 8):
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    confidence="LIKELY",
                    category="auth_session",
                    title="Weak Low-Entropy Password Reset Token",
                    description=(
                        f"Observed password reset token parameter '{matched_key}' has "
                        f"length {len(tok)} and Shannon entropy {ent:.2f} bits/char, "
                        "making brute-force or prediction attacks feasible."
                    ),
                    evidence=f"param={matched_key} length={len(tok)} entropy={ent:.2f} ({fp})",
                    url=f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                    remediation=(
                        "Generate reset tokens with a CSPRNG using at least 128 bits of "
                        "entropy, enforce short expiry, and invalidate after single use."
                    ),
                    metadata={
                        "cwe": "CWE-640",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "token_param": matched_key,
                        "token_fingerprint": fp,
                        "token_length": len(tok),
                        "entropy_bits_per_char": round(ent, 2),
                    },
                ))

    # -- active checks orchestrator -----------------------------------------

    async def _run_active_checks(self) -> None:
        timeout = aiohttp.ClientTimeout(total=min(float(getattr(self._settings, "timeout", 15) or 15), 20.0))
        connector = lab_connector()
        async with aiohttp.ClientSession(trust_env=True, 
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            cookie_jar=aiohttp.DummyCookieJar(),
        ) as session:
            await self._check_session_fixation(session)
            await self._check_logout_invalidation(session)
            await self._check_password_reset(session)
            await self._check_mfa_surface(session)
            await self._check_account_enumeration_timing(session)

    # -- 1. Session fixation ------------------------------------------------

    async def _check_session_fixation(self, session: aiohttp.ClientSession) -> None:
        login_url = self._login_url()
        probe_url = self._probe_url()
        username = str(getattr(self._settings, "auth_test_username", "") or "").strip()
        password = str(getattr(self._settings, "auth_test_password", "") or "")
        if not (login_url and probe_url and username and password):
            return

        base_hdrs = self._base_unauth_headers()
        # Step A: obtain pre-auth session cookie from GET /login
        g_status, g_hdrs, _g_body, _ = await self._req(session, "GET", login_url, headers=base_hdrs)
        if g_status == 0:
            return
        pre_pair = _pick_session_cookie(_parse_set_cookie_pairs(g_hdrs))
        if not pre_pair:
            return
        cookie_name, pre_val = pre_pair

        # Negative control: pre-auth cookie must be rejected on protected endpoint
        pre_cookie_hdr = dict(base_hdrs)
        pre_cookie_hdr["Cookie"] = f"{cookie_name}={pre_val}"
        p_before_status, p_before_hdrs, p_before_body, _ = await self._req(
            session, "GET", probe_url, headers=pre_cookie_hdr
        )
        loc_before = (p_before_hdrs.get("Location") or p_before_hdrs.get("location") or [""])[0]
        if not _looks_like_login_or_unauth(p_before_status, p_before_body, loc_before):
            return

        # Step B: login while presenting the pre-auth session cookie
        login_hdrs = dict(pre_cookie_hdr)
        login_hdrs["Content-Type"] = "application/json"
        l_status, l_hdrs, l_body, _ = await self._req(
            session,
            "POST",
            login_url,
            headers=login_hdrs,
            json_body={"email": username, "username": username, "password": password},
        )
        if l_status not in (200, 201, 204, 302, 303):
            return
        post_pair = _pick_session_cookie(_parse_set_cookie_pairs(l_hdrs))

        # Step C: check if pre-auth cookie is now accepted on protected endpoint
        p_after_status, _p_after_hdrs, p_after_body, _ = await self._req(
            session, "GET", probe_url, headers=pre_cookie_hdr
        )
        if _is_authenticated_response(p_after_status, p_after_body, p_before_body):
            rotated = bool(post_pair and post_pair[1] != pre_val)
            if not rotated:
                quote = p_after_body.strip().splitlines()[0][:160]
                safe_body = _redact_secrets_in_text(p_after_body[:2000], [password, pre_val])
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    confidence="VERIFIED",
                    category="auth_session",
                    title=f"Session Fixation: '{cookie_name}' Not Rotated on Login",
                    description=(
                        f"Pre-authentication cookie '{cookie_name}' was rejected on {probe_url} "
                        f"before login (HTTP {p_before_status}), was not rotated during POST {login_url}, "
                        f"and granted authenticated access (HTTP {p_after_status}) afterward."
                    ),
                    evidence=quote,
                    url=login_url,
                    remediation=(
                        "Regenerate the session identifier immediately upon authentication "
                        "and invalidate the pre-authentication session server-side."
                    ),
                    metadata={
                        "cwe": "CWE-384",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "cookie_name": cookie_name,
                        "fixation_mode": "no_rotation",
                        "pre_auth_fingerprint": _fingerprint(pre_val),
                        "negative_controls": {
                            "pre_login_probe_status": p_before_status,
                        },
                        "proof_attached": True,
                        "evidence_quote": quote,
                        "proof": _proof(
                            {"method": "POST", "url": login_url, "cookie_name": cookie_name},
                            {"status": p_after_status, "body": safe_body},
                            f"pre_login={p_before_status} post_login={p_after_status} cookie_rotated=false",
                            quote=quote,
                            captured=safe_body,
                            check_name="session_fixation_no_rotation",
                        ),
                    },
                ))

        # Step D: arbitrary attacker-supplied session cookie adoption test
        arb_val = "wrfix" + _secrets.token_hex(8)
        arb_cookie_hdr = dict(base_hdrs)
        arb_cookie_hdr["Cookie"] = f"{cookie_name}={arb_val}"
        ab_status, ab_hdrs, ab_body, _ = await self._req(
            session, "GET", probe_url, headers=arb_cookie_hdr
        )
        ab_loc = (ab_hdrs.get("Location") or ab_hdrs.get("location") or [""])[0]
        if not _looks_like_login_or_unauth(ab_status, ab_body, ab_loc):
            return
        arb_login_hdrs = dict(arb_cookie_hdr)
        arb_login_hdrs["Content-Type"] = "application/json"
        al_status, _al_hdrs, _al_body, _ = await self._req(
            session,
            "POST",
            login_url,
            headers=arb_login_hdrs,
            json_body={"email": username, "username": username, "password": password},
        )
        if al_status not in (200, 201, 204, 302, 303):
            return
        aa_status, _aa_hdrs, aa_body, _ = await self._req(
            session, "GET", probe_url, headers=arb_cookie_hdr
        )
        if _is_authenticated_response(aa_status, aa_body, ab_body):
            quote = aa_body.strip().splitlines()[0][:160]
            safe_body = _redact_secrets_in_text(aa_body[:2000], [password, arb_val])
            self._add_finding(Finding(
                severity=Severity.CRITICAL,
                confidence="VERIFIED",
                category="auth_session",
                title=f"Session Fixation: Arbitrary '{cookie_name}' Adopted on Login",
                description=(
                    f"Login accepted an arbitrary client-supplied session cookie '{cookie_name}' "
                    f"and elevated it to an authenticated session on {probe_url}."
                ),
                evidence=quote,
                url=login_url,
                remediation=(
                    "Never adopt client-supplied unknown session identifiers; always generate "
                    "a fresh CSPRNG session ID server-side upon authentication."
                ),
                metadata={
                    "cwe": "CWE-384",
                    "owasp": "A07:2021 Identification and Authentication Failures",
                    "cookie_name": cookie_name,
                    "fixation_mode": "arbitrary_cookie",
                    "negative_controls": {
                        "pre_login_probe_status": ab_status,
                    },
                    "proof_attached": True,
                    "evidence_quote": quote,
                    "proof": _proof(
                        {"method": "POST", "url": login_url, "cookie_name": cookie_name,
                         "fixation_mode": "arbitrary_cookie"},
                        {"status": aa_status, "body": safe_body},
                        f"arbitrary_cookie pre_login={ab_status} post_login={aa_status}",
                        quote=quote,
                        captured=safe_body,
                        check_name="session_fixation_arbitrary_cookie",
                    ),
                },
            ))

    # -- 2. Logout invalidation ---------------------------------------------

    async def _check_logout_invalidation(self, session: aiohttp.ClientSession) -> None:
        logout_url = self._logout_url()
        probe_url = self._probe_url()
        auth_hdrs = self._active_auth_headers()
        raw_cookie = auth_hdrs.get("Cookie", "")
        raw_auth = auth_hdrs.get("Authorization", "")
        if not (logout_url and probe_url and (raw_cookie or raw_auth)):
            return

        unauth_hdrs = self._base_unauth_headers()
        secrets_list: List[str] = []
        if raw_cookie:
            secrets_list.extend(v for v in _parse_cookie_header(raw_cookie).values() if v)
        if raw_auth:
            secrets_list.append(raw_auth.split(" ", 1)[-1].strip())

        # Negative control: unauthenticated must be denied
        u_status, u_hdrs, u_body, _ = await self._req(session, "GET", probe_url, headers=unauth_hdrs)
        u_loc = (u_hdrs.get("Location") or u_hdrs.get("location") or [""])[0]
        if not _looks_like_login_or_unauth(u_status, u_body, u_loc):
            return

        # Baseline: authenticated must succeed
        b_status, _b_hdrs, b_body, _ = await self._req(session, "GET", probe_url, headers=auth_hdrs)
        if not _is_authenticated_response(b_status, b_body, u_body):
            return

        # Trigger logout (POST first, fallback GET on 405)
        lo_status, _lo_hdrs, _lo_body, _ = await self._req(session, "POST", logout_url, headers=auth_hdrs)
        if lo_status == 405:
            lo_status, _lo_hdrs, _lo_body, _ = await self._req(session, "GET", logout_url, headers=auth_hdrs)
        if lo_status not in (200, 204, 302, 303):
            return

        # Replay pre-logout credential against protected endpoint
        r_status, _r_hdrs, r_body, _ = await self._req(session, "GET", probe_url, headers=auth_hdrs)
        if _is_authenticated_response(r_status, r_body, u_body) and _body_similarity(b_body, r_body) >= 0.70:
            cred_fp = _fingerprint(raw_cookie or raw_auth)
            safe_body = _redact_secrets_in_text(r_body[:2000], secrets_list)
            quote = safe_body.strip().splitlines()[0][:160]
            self._add_finding(Finding(
                severity=Severity.HIGH,
                confidence="VERIFIED",
                category="auth_session",
                title="Session Not Invalidated Server-Side on Logout",
                description=(
                    f"After calling logout ({logout_url} -> HTTP {lo_status}), replaying the "
                    f"pre-logout credential ({cred_fp}) against {probe_url} still returned "
                    f"HTTP {r_status} with authenticated content matching the baseline."
                ),
                evidence=quote,
                url=logout_url,
                remediation=(
                    "Delete or revoke the session record/token server-side during logout "
                    "in addition to clearing cookies client-side."
                ),
                metadata={
                    "cwe": "CWE-613",
                    "owasp": "A07:2021 Identification and Authentication Failures",
                    "credential_fingerprint": cred_fp,
                    "logout_status": lo_status,
                    "negative_controls": {
                        "unauthenticated_status": u_status,
                        "baseline_authenticated_status": b_status,
                    },
                    "proof_attached": True,
                    "evidence_quote": quote,
                    "proof": _proof(
                        {"method": "GET", "url": probe_url, "credential_fingerprint": cred_fp},
                        {"status": r_status, "body": safe_body},
                        f"unauth={u_status} baseline={b_status} logout={lo_status} post_logout={r_status}",
                        quote=quote,
                        captured=safe_body,
                        check_name="logout_invalidation",
                    ),
                },
            ))

    # -- 3. Password reset flow ---------------------------------------------

    async def _check_password_reset(self, session: aiohttp.ClientSession) -> None:
        reset_url = self._reset_url()
        if not reset_url:
            return
        known_user = str(getattr(self._settings, "auth_test_username", "") or "").strip()
        target_email = known_user or f"wr-reset-{_secrets.token_hex(4)}@example.invalid"
        base_hdrs = self._base_unauth_headers()
        json_hdrs = dict(base_hdrs)
        json_hdrs["Content-Type"] = "application/json"

        # Baseline reset request
        b_status, b_hdrs, b_body, _ = await self._req(
            session, "POST", reset_url, headers=json_hdrs, json_body={"email": target_email}
        )
        if b_status == 0:
            return
        b_loc = (b_hdrs.get("Location") or b_hdrs.get("location") or [""])[0]

        # 3a. Token leaked directly in reset initiation response
        leaked_tok, leaked_key = _extract_reset_token(b_body)
        if leaked_tok and leaked_key:
            # Negative control: a nonexistent account must not be
            # issued a reset token in the response either.
            _c_status, _c_hdrs, c_body, _ = await self._req(
                session, "POST", reset_url, headers=json_hdrs,
                json_body={"email":
                           f"wr-noexist-{_secrets.token_hex(5)}"
                           "@example.invalid"})
            ctrl_tok, _ctrl_key = _extract_reset_token(c_body)
            if not ctrl_tok:  # control silent: account-specific leak
                tok_fp = _fingerprint(leaked_tok)
                safe_body = _redact_secrets_in_text(b_body[:2000], [leaked_tok])
                quote = f'"{leaked_key}"' if f'"{leaked_key}"' in safe_body else leaked_key
                self._add_finding(Finding(
                    severity=Severity.HIGH,
                    confidence="VERIFIED",
                    category="auth_session",
                    title="Password Reset Token Leaked in API Response",
                    description=(
                        f"POST {reset_url} returned a password reset token directly inside "
                        f"the response field '{leaked_key}' ({tok_fp}), enabling account takeover "
                        "without access to the victim's email."
                    ),
                    evidence=quote,
                    url=reset_url,
                    remediation=(
                        "Deliver password reset tokens exclusively via out-of-band verified "
                        "channels (email/SMS) and never return them in HTTP responses."
                    ),
                    metadata={
                        "cwe": "CWE-640",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "leaked_field": leaked_key,
                        "token_fingerprint": tok_fp,
                        "negative_controls": {
                            "kind": "nonexistent_account",
                            "status": "silent",
                            "signal_present": False,
                            "control_status": _c_status},
                        "proof_attached": True,
                        "evidence_quote": quote,
                        "proof": _proof(
                            {"method": "POST", "url": reset_url},
                            {"status": b_status, "body": safe_body},
                            f"response includes reset token field '{leaked_key}' ({tok_fp})",
                            quote=quote,
                            captured=safe_body,
                            check_name="password_reset_token_leak",
                        ),
                    },
                ))

        # 3b. Host header / X-Forwarded-Host poisoning
        poison_hdrs = dict(json_hdrs)
        poison_hdrs["X-Forwarded-Host"] = _PROBE_HOST
        p_status, p_hdrs, p_body, _ = await self._req(
            session, "POST", reset_url, headers=poison_hdrs, json_body={"email": target_email}
        )
        p_loc = (p_hdrs.get("Location") or p_hdrs.get("location") or [""])[0]
        if (
            _PROBE_HOST not in b_body
            and _PROBE_HOST not in b_loc
            and (_PROBE_HOST in p_body or _PROBE_HOST in p_loc)
        ):
            p_tok, _ = _extract_reset_token(p_body)
            hide = [t for t in (leaked_tok, p_tok) if t]
            safe_body = _redact_secrets_in_text(f"{p_loc}\n{p_body}"[:2000], hide)
            self._add_finding(Finding(
                severity=Severity.HIGH,
                confidence="VERIFIED",
                category="auth_session",
                title="Password Reset Host Header Poisoning (X-Forwarded-Host)",
                description=(
                    f"Supplying X-Forwarded-Host: {_PROBE_HOST} caused {reset_url} to "
                    "embed the attacker-controlled host inside the reset link/response."
                ),
                evidence=_PROBE_HOST,
                url=reset_url,
                remediation=(
                    "Construct password reset links from a static configured origin allowlist "
                    "and ignore untrusted Host/X-Forwarded-Host headers."
                ),
                metadata={
                    "cwe": "CWE-640",
                    "owasp": "A07:2021 Identification and Authentication Failures",
                    "header": "X-Forwarded-Host",
                    "negative_controls": {"baseline_contains_probe_host": False},
                    "proof_attached": True,
                    "evidence_quote": _PROBE_HOST,
                    "proof": _proof(
                        {"method": "POST", "url": reset_url,
                         "headers": {"X-Forwarded-Host": _PROBE_HOST}},
                        {"status": p_status, "body": safe_body},
                        f"baseline lacks {_PROBE_HOST}; poisoned response reflects {_PROBE_HOST}",
                        quote=_PROBE_HOST,
                        captured=safe_body,
                        check_name="password_reset_host_poisoning",
                    ),
                },
            ))

        # 3c. Account enumeration on password reset endpoint (requires known user)
        if known_user:
            miss1 = f"wr-noexist-{_secrets.token_hex(5)}@example.invalid"
            miss2 = f"wr-noexist-{_secrets.token_hex(5)}@example.invalid"
            m1_status, _m1_hdrs, m1_body, _ = await self._req(
                session, "POST", reset_url, headers=json_hdrs, json_body={"email": miss1}
            )
            m2_status, _m2_hdrs, m2_body, _ = await self._req(
                session, "POST", reset_url, headers=json_hdrs, json_body={"email": miss2}
            )
            # Negative control: two nonexistent emails must behave consistently
            ctrl_consistent = (m1_status == m2_status and _body_similarity(m1_body, m2_body) >= 0.85)
            diff_status = b_status != m1_status
            diff_body = _body_similarity(b_body, m1_body) < 0.70
            if ctrl_consistent and m1_status != 0 and (diff_status or diff_body):
                hide = [t for t in (leaked_tok,) if t]
                safe_m1 = _redact_secrets_in_text(m1_body[:2000], hide)
                quote = safe_m1.strip().splitlines()[0][:160] if safe_m1.strip() else str(m1_status)
                self._add_finding(Finding(
                    severity=Severity.MEDIUM,
                    confidence="VERIFIED",
                    category="auth_session",
                    title="Account Enumeration via Password Reset Response",
                    description=(
                        f"POST {reset_url} distinguished existing account ({b_status}) "
                        f"from nonexistent accounts ({m1_status}) consistently across "
                        "negative-control probes."
                    ),
                    evidence=quote,
                    url=reset_url,
                    remediation=(
                        "Return an identical generic status code and message regardless of "
                        "whether the submitted email address is registered."
                    ),
                    metadata={
                        "cwe": "CWE-204",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "existing_status": b_status,
                        "nonexistent_status": m1_status,
                        "negative_controls": {
                            "nonexistent_1_status": m1_status,
                            "nonexistent_2_status": m2_status,
                            "control_consistent": ctrl_consistent,
                        },
                        "proof_attached": True,
                        "evidence_quote": quote,
                        "proof": _proof(
                            {"method": "POST", "url": reset_url},
                            {"status": m1_status, "body": safe_m1},
                            f"existing={b_status} missing={m1_status} ctrl={m1_status}/{m2_status}",
                            quote=quote,
                            captured=safe_m1,
                            check_name="password_reset_enumeration",
                        ),
                    },
                ))

        # 3d. Reset token reuse (when a token and confirm URL are available)
        confirm_url = self._reset_confirm_url()
        if confirm_url and leaked_tok:
            garbage_tok = "wr_invalid_" + _secrets.token_hex(12)
            temp_pw = "WrResetFixture!99"
            g_status, _g_hdrs, g_body, _ = await self._req(
                session, "POST", confirm_url, headers=json_hdrs,
                json_body={"token": garbage_tok, "password": temp_pw},
            )
            if g_status in (400, 401, 403, 404):
                u1_status, _u1_hdrs, u1_body, _ = await self._req(
                    session, "POST", confirm_url, headers=json_hdrs,
                    json_body={"token": leaked_tok, "password": temp_pw},
                )
                if u1_status in (200, 204, 302, 303):
                    u2_status, _u2_hdrs, u2_body, _ = await self._req(
                        session, "POST", confirm_url, headers=json_hdrs,
                        json_body={"token": leaked_tok, "password": temp_pw},
                    )
                    low_u2 = (u2_body or "").lower()
                    if (
                        u2_status in (200, 204, 302, 303)
                        and not any(m in low_u2 for m in _REUSED_TOKEN_MARKERS)
                    ):
                        safe_u2 = _redact_secrets_in_text(u2_body[:2000], [leaked_tok, temp_pw])
                        quote = safe_u2.strip().splitlines()[0][:160] if safe_u2.strip() else str(u2_status)
                        self._add_finding(Finding(
                            severity=Severity.HIGH,
                            confidence="VERIFIED",
                            category="auth_session",
                            title="Password Reset Token Reuse Accepted",
                            description=(
                                f"POST {confirm_url} rejected a garbage token (HTTP {g_status}) "
                                f"but accepted the same reset token ({_fingerprint(leaked_tok)}) "
                                f"twice in succession (HTTP {u1_status} and HTTP {u2_status})."
                            ),
                            evidence=quote,
                            url=confirm_url,
                            remediation=(
                                "Atomically mark password reset tokens as consumed and invalidate "
                                "all outstanding reset tokens for the account upon first use."
                            ),
                            metadata={
                                "cwe": "CWE-640",
                                "owasp": "A07:2021 Identification and Authentication Failures",
                                "token_fingerprint": _fingerprint(leaked_tok),
                                "negative_controls": {"garbage_token_status": g_status},
                                "proof_attached": True,
                                "evidence_quote": quote,
                                "proof": _proof(
                                    {"method": "POST", "url": confirm_url,
                                     "token_fingerprint": _fingerprint(leaked_tok)},
                                    {"status": u2_status, "body": safe_u2},
                                    f"garbage={g_status} use1={u1_status} use2={u2_status}",
                                    quote=quote,
                                    captured=safe_u2,
                                    check_name="password_reset_token_reuse",
                                ),
                            },
                        ))

    # -- 4. MFA bypass surface ----------------------------------------------

    async def _check_mfa_surface(self, session: aiohttp.ClientSession) -> None:
        login_url = self._login_url()
        probe_url = self._probe_url()
        mfa_url = self._mfa_url()
        username = str(getattr(self._settings, "auth_test_username", "") or "").strip()
        password = str(getattr(self._settings, "auth_test_password", "") or "")
        pending_cookie = str(getattr(self._settings, "auth_mfa_pending_cookie", "") or "").strip()
        pending_token = str(getattr(self._settings, "auth_mfa_pending_token", "") or "").strip()

        base_hdrs = self._base_unauth_headers()
        pre_mfa_hdrs: Dict[str, str] = {}
        mfa_signalled = False

        if pending_cookie or pending_token:
            pre_mfa_hdrs = dict(base_hdrs)
            if pending_cookie:
                pre_mfa_hdrs["Cookie"] = pending_cookie
            if pending_token:
                pre_mfa_hdrs["Authorization"] = (
                    pending_token if pending_token.lower().startswith("bearer ")
                    else f"Bearer {pending_token}"
                )
            mfa_signalled = True

        # Step A: Attempt password login to observe MFA challenge & OTP leakage
        if login_url and username and password:
            lh = dict(base_hdrs)
            lh["Content-Type"] = "application/json"
            l_status, l_hdrs, l_body, _ = await self._req(
                session, "POST", login_url, headers=lh,
                json_body={"email": username, "username": username, "password": password},
            )
            if l_status in (200, 201, 202, 401, 403):
                low_body = (l_body or "").lower()
                if any(m in low_body for m in _MFA_REQUIRED_MARKERS):
                    mfa_signalled = True
                    pair = _pick_session_cookie(_parse_set_cookie_pairs(l_hdrs))
                    if pair and not pre_mfa_hdrs:
                        pre_mfa_hdrs = dict(base_hdrs)
                        pre_mfa_hdrs["Cookie"] = f"{pair[0]}={pair[1]}"

                # 4a. Check OTP / secret leakage in login response JSON or debug headers
                leaked_keys: List[str] = []
                safe_captured = ""
                try:
                    parsed = json.loads(l_body)
                    if isinstance(parsed, dict):
                        redacted_obj, leaked_keys = _redact_json_keys(parsed, _OTP_SECRET_KEYS)
                        safe_captured = json.dumps(redacted_obj, sort_keys=True)
                except (ValueError, TypeError, RecursionError):
                    pass
                for hk, hv in l_hdrs.items():
                    if hk.lower() in _OTP_DEBUG_HEADERS and hv and any(x.strip() for x in hv):
                        leaked_keys.append(hk)
                        safe_captured = (safe_captured + f"\n{hk}: <redacted>").strip()
                if leaked_keys:
                    # Negative control: a nonexistent account's login
                    # response must not leak OTP material either.
                    _cu = f"wr-noexist-{_secrets.token_hex(5)}@example.invalid"
                    c_status, c_hdrs, c_body, _ = await self._req(
                        session, "POST", login_url, headers=lh,
                        json_body={"email": _cu, "username": _cu,
                                   "password": "WrControl!99"})
                    ctrl_keys: List[str] = []
                    try:
                        c_parsed = json.loads(c_body)
                        if isinstance(c_parsed, dict):
                            _r, ctrl_keys = _redact_json_keys(
                                c_parsed, _OTP_SECRET_KEYS)
                    except (ValueError, TypeError, RecursionError):
                        pass
                    ctrl_keys += [hk for hk, hv in c_hdrs.items()
                                  if hk.lower() in _OTP_DEBUG_HEADERS
                                  and hv and any(x.strip() for x in hv)]
                    if ctrl_keys:
                        leaked_keys = []  # control fired
                if leaked_keys:
                    first_key = leaked_keys[0]
                    quote = f'"{first_key}"' if f'"{first_key}"' in safe_captured else first_key
                    self._add_finding(Finding(
                        severity=Severity.HIGH,
                        confidence="VERIFIED",
                        category="auth_session",
                        title="MFA / OTP Code Leaked in Authentication Response",
                        description=(
                            f"Authentication response from {login_url} leaked MFA secret/code "
                            f"material via field/header '{first_key}' (value redacted)."
                        ),
                        evidence=quote,
                        url=login_url,
                        remediation=(
                            "Never return OTP codes, TOTP secrets, or recovery codes in "
                            "login responses or debug HTTP headers."
                        ),
                        metadata={
                            "cwe": "CWE-200",
                            "owasp": "A07:2021 Identification and Authentication Failures",
                            "leaked_fields": sorted(set(leaked_keys)),
                            "negative_controls": {
                                "kind": "nonexistent_account_login",
                                "status": "silent",
                                "signal_present": False,
                                "control_status": c_status},
                            "proof_attached": True,
                            "evidence_quote": quote,
                            "proof": _proof(
                                {"method": "POST", "url": login_url},
                                {"status": l_status, "body": safe_captured},
                                f"response contains redacted MFA field(s): {', '.join(sorted(set(leaked_keys)))}",
                                quote=quote,
                                captured=safe_captured,
                                check_name="mfa_otp_leak",
                            ),
                        },
                    ))

        # 4b. Pre-MFA step-skip check against protected endpoint
        if mfa_signalled and pre_mfa_hdrs and probe_url:
            u_status, u_hdrs, u_body, _ = await self._req(session, "GET", probe_url, headers=base_hdrs)
            u_loc = (u_hdrs.get("Location") or u_hdrs.get("location") or [""])[0]
            if _looks_like_login_or_unauth(u_status, u_body, u_loc):
                s_status, _s_hdrs, s_body, _ = await self._req(session, "GET", probe_url, headers=pre_mfa_hdrs)
                if _is_authenticated_response(s_status, s_body, u_body):
                    safe_body = _redact_secrets_in_text(
                        s_body[:2000], [password, pending_cookie, pending_token]
                    )
                    quote = safe_body.strip().splitlines()[0][:160]
                    self._add_finding(Finding(
                        severity=Severity.CRITICAL,
                        confidence="VERIFIED",
                        category="auth_session",
                        title="MFA Step-Skip Bypass via Pre-MFA Session",
                        description=(
                            f"A pre-MFA session credential accessed protected endpoint "
                            f"{probe_url} (HTTP {s_status}) without completing MFA verification "
                            f"(unauthenticated control returned HTTP {u_status})."
                        ),
                        evidence=quote,
                        url=probe_url,
                        remediation=(
                            "Enforce MFA completion server-side on every protected endpoint; "
                            "issue only a restricted pending-MFA token until the second factor succeeds."
                        ),
                        metadata={
                            "cwe": "CWE-287",
                            "owasp": "A07:2021 Identification and Authentication Failures",
                            "negative_controls": {"unauthenticated_status": u_status},
                            "proof_attached": True,
                            "evidence_quote": quote,
                            "proof": _proof(
                                {"method": "GET", "url": probe_url},
                                {"status": s_status, "body": safe_body},
                                f"unauth={u_status} pre_mfa_access={s_status}",
                                quote=quote,
                                captured=safe_body,
                                check_name="mfa_step_skip",
                            ),
                        },
                    ))

        if not mfa_url:
            return

        mfa_hdrs = dict(pre_mfa_hdrs or base_hdrs)
        mfa_hdrs["Content-Type"] = "application/json"

        # Negative control: bogus code must be rejected
        ctrl_status, _ctrl_hdrs, ctrl_body, _ = await self._req(
            session, "POST", mfa_url, headers=mfa_hdrs, json_body={"code": "918273"}
        )
        ctrl_rejected = ctrl_status in (400, 401, 403)
        if not ctrl_rejected:
            try:
                cj = json.loads(ctrl_body)
                if isinstance(cj, dict) and cj.get("verified") is False:
                    ctrl_rejected = True
            except (ValueError, TypeError, RecursionError):
                pass
        if not ctrl_rejected:
            return

        # 4c. Empty / null / boolean / array / omitted code validation bypass
        bypass_cases: List[Tuple[str, Dict[str, Any]]] = [
            ("empty_string", {"code": ""}),
            ("omitted_field", {}),
            ("null_value", {"code": None}),
            ("boolean_true", {"code": True}),
            ("empty_array", {"code": []}),
        ]
        for label, payload in bypass_cases:
            st, _hdrs, body, _ = await self._req(
                session, "POST", mfa_url, headers=mfa_hdrs, json_body=payload
            )
            accepted = False
            if st in (200, 204):
                try:
                    pj = json.loads(body)
                    if isinstance(pj, dict) and (pj.get("verified") is True or pj.get("ok") is True):
                        accepted = True
                except (ValueError, TypeError, RecursionError):
                    pass
            elif st in (302, 303):
                accepted = True
            if accepted:
                safe_body = _redact_secrets_in_text(body[:2000], [password])
                quote = safe_body.strip().splitlines()[0][:160] if safe_body.strip() else str(st)
                self._add_finding(Finding(
                    severity=Severity.CRITICAL,
                    confidence="VERIFIED",
                    category="auth_session",
                    title=f"MFA Verification Bypass via Empty/Malformed Code ({label})",
                    description=(
                        f"POST {mfa_url} rejected a bogus 6-digit code (HTTP {ctrl_status}) "
                        f"but accepted the malformed payload '{label}' (HTTP {st})."
                    ),
                    evidence=quote,
                    url=mfa_url,
                    remediation=(
                        "Require a non-empty string matching the expected OTP format and "
                        "verify with strict constant-time comparison before marking MFA complete."
                    ),
                    metadata={
                        "cwe": "CWE-287",
                        "owasp": "A07:2021 Identification and Authentication Failures",
                        "bypass_case": label,
                        "negative_controls": {"bogus_code_status": ctrl_status},
                        "proof_attached": True,
                        "evidence_quote": quote,
                        "proof": _proof(
                            {"method": "POST", "url": mfa_url, "case": label},
                            {"status": st, "body": safe_body},
                            f"bogus_code={ctrl_status} {label}={st}",
                            quote=quote,
                            captured=safe_body,
                            check_name="mfa_code_validation_bypass",
                        ),
                    },
                ))
                break

        # 4d. Bounded rate-limit / lockout signal check (no brute force)
        saw_limit = False
        statuses: List[int] = []
        prev_rem: Optional[int] = None
        for _ in range(_MFA_BURST_CAP):
            rnd_code = f"{_secrets.randbelow(900000) + 100000}"
            st, hdrs, body, _ = await self._req(
                session, "POST", mfa_url, headers=mfa_hdrs, json_body={"code": rnd_code}
            )
            statuses.append(st)
            low_b = (body or "").lower()
            hdr_low = {k.lower(): v for k, v in hdrs.items()}
            if st == 429 or "retry-after" in hdr_low or any(m in low_b for m in _LOCKOUT_MARKERS):
                saw_limit = True
                break
            rem_vals = hdr_low.get("x-ratelimit-remaining") or []
            if rem_vals:
                try:
                    rem = int(rem_vals[0])
                    if prev_rem is not None and rem < prev_rem:
                        saw_limit = True
                        break
                    prev_rem = rem
                except ValueError:
                    pass
        if not saw_limit and len(statuses) == _MFA_BURST_CAP and all(s in (400, 401, 403) for s in statuses):
            self._add_finding(Finding(
                severity=Severity.MEDIUM,
                confidence="LIKELY",
                category="auth_session",
                title="MFA Endpoint Shows No Rate-Limiting or Lockout Signal",
                description=(
                    f"{_MFA_BURST_CAP} consecutive invalid MFA verification attempts to "
                    f"{mfa_url} all returned {statuses[0]} with no HTTP 429, Retry-After, "
                    "X-RateLimit-Remaining decrement, or lockout response."
                ),
                evidence=f"{_MFA_BURST_CAP} invalid attempts -> statuses {statuses}",
                url=mfa_url,
                remediation=(
                    "Enforce strict per-account and per-IP rate limiting and temporary "
                    "lockout on MFA verification endpoints."
                ),
                metadata={
                    "cwe": "CWE-307",
                    "owasp": "A07:2021 Identification and Authentication Failures",
                    "attempts_sent": _MFA_BURST_CAP,
                    "statuses": statuses,
                },
            ))

    # -- 5. Account enumeration timing --------------------------------------

    async def _check_account_enumeration_timing(self, session: aiohttp.ClientSession) -> None:
        timing_url = self._timing_url()
        known_user = str(getattr(self._settings, "auth_test_username", "") or "").strip()
        if not (timing_url and known_user):
            return

        raw_samples = int(getattr(self._settings, "auth_timing_samples", _DEFAULT_TIMING_SAMPLES) or _DEFAULT_TIMING_SAMPLES)
        n_pairs = max(_MIN_TIMING_SAMPLES, min(_MAX_TIMING_SAMPLES, raw_samples))
        min_delta_ms = float(getattr(self._settings, "auth_timing_min_delta_ms", _DEFAULT_MIN_DELTA_MS) or _DEFAULT_MIN_DELTA_MS)
        if min_delta_ms <= 0:
            min_delta_ms = _DEFAULT_MIN_DELTA_MS

        hdrs = self._base_unauth_headers()
        hdrs["Content-Type"] = "application/json"
        probe_pw = "WrTimingProbe!00"

        missing_user = f"wr-noexist-{_secrets.token_hex(6)}@example.invalid"
        ctrl_a = f"wr-ctrl-a-{_secrets.token_hex(6)}@example.invalid"
        ctrl_b = f"wr-ctrl-b-{_secrets.token_hex(6)}@example.invalid"

        # Warm-up pair (discarded)
        for u in (known_user, missing_user):
            st, _, _, _ = await self._req(
                session, "POST", timing_url, headers=hdrs,
                json_body={"email": u, "username": u, "password": probe_pw},
            )
            if st in (0, 429, 503):
                return

        xs: List[float] = []
        ys: List[float] = []
        for i in range(n_pairs):
            order = (
                (("existing", known_user), ("missing", missing_user))
                if i % 2 == 0
                else (("missing", missing_user), ("existing", known_user))
            )
            for label, u in order:
                st, _, _, dt = await self._req(
                    session, "POST", timing_url, headers=hdrs,
                    json_body={"email": u, "username": u, "password": probe_pw},
                    measure=True,
                )
                if st in (0, 429, 503):
                    return
                if label == "existing":
                    xs.append(dt)
                else:
                    ys.append(dt)

        stats = _timing_summary(xs, ys)
        if (
            stats["delta_ms"] < min_delta_ms
            or stats["ratio"] < _DEFAULT_MIN_RATIO
            or stats["pair_agreement"] < 0.80
            or stats["sign_test_p"] > 0.05
            or stats["delta_ms"] < 2.0 * stats["pooled_mad_ms"]
        ):
            return

        # Negative control: two distinct nonexistent accounts
        ca: List[float] = []
        cb: List[float] = []
        for i in range(n_pairs):
            order = (
                (("a", ctrl_a), ("b", ctrl_b))
                if i % 2 == 0
                else (("b", ctrl_b), ("a", ctrl_a))
            )
            for label, u in order:
                st, _, _, dt = await self._req(
                    session, "POST", timing_url, headers=hdrs,
                    json_body={"email": u, "username": u, "password": probe_pw},
                    measure=True,
                )
                if st in (0, 429, 503):
                    return
                if label == "a":
                    ca.append(dt)
                else:
                    cb.append(dt)

        ctrl_stats = _timing_summary(ca, cb)
        # Suppress when nonexistent-vs-nonexistent also fluctuates strongly
        if (
            ctrl_stats["delta_ms"] >= min_delta_ms * 0.75
            or stats["delta_ms"] <= 2.0 * max(ctrl_stats["delta_ms"], 1.0)
        ):
            return

        summary_payload = json.dumps(
            {"timing_stats": stats, "negative_control": ctrl_stats},
            sort_keys=True,
        )
        quote = f'"delta_ms": {stats["delta_ms"]}'
        self._add_finding(Finding(
            severity=Severity.MEDIUM,
            confidence="VERIFIED",
            category="auth_session",
            title="Account Enumeration via Authentication Timing Discrepancy",
            description=(
                f"Interleaved paired timing across {n_pairs} samples on {timing_url} "
                f"showed a consistent median difference of {stats['delta_ms']:.2f} ms "
                f"({stats['ratio']:.2f}x; existing={stats['existing_median_ms']:.2f} ms vs "
                f"missing={stats['missing_median_ms']:.2f} ms; sign-test p={stats['sign_test_p']:.4f}) "
                f"while the nonexistent-vs-nonexistent control delta was "
                f"{ctrl_stats['delta_ms']:.2f} ms."
            ),
            evidence=quote,
            url=timing_url,
            remediation=(
                "Perform constant-work password verification (e.g., hash against a dummy "
                "salt/cost when the account is missing) so response timing does not leak "
                "account existence."
            ),
            metadata={
                "cwe": "CWE-208",
                "owasp": "A07:2021 Identification and Authentication Failures",
                "timing_stats": stats,
                "negative_controls": {
                    "kind": "nonexistent_vs_nonexistent",
                    "status": "silent", "signal_present": False,
                    **ctrl_stats},
                "proof_attached": True,
                "evidence_quote": quote,
                "proof": _proof(
                    {"method": "POST", "url": timing_url, "samples_per_group": n_pairs},
                    {"status": 200, "body": summary_payload},
                    f"delta_ms={stats['delta_ms']} ratio={stats['ratio']}x ctrl_delta_ms={ctrl_stats['delta_ms']}",
                    quote=quote,
                    captured=summary_payload,
                    check_name="account_enumeration_timing",
                ),
            },
        ))
