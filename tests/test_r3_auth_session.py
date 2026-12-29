"""Round 3 lane: Auth/session depth (local fixtures, proof-gated).

Covers:
  1. Session fixation (no rotation on login + attacker-supplied cookie adoption)
  2. Logout invalidation (server-side session remains valid after logout)
  3. Password reset flow (Host/X-Forwarded-Host poisoning, token leak in response/URL,
     low-entropy token, account enumeration on reset, token reuse)
  4. MFA bypass surface (step-skip with pre-MFA token, empty/null/boolean/omitted
     code acceptance, missing rate-limit signal, OTP/secret leakage)
  5. Account enumeration timing (interleaved paired sampling, robust statistics,
     nonexistent-vs-nonexistent negative control, 429 abort)
  6. AuthContext stale auth_token cleanup on context switch
  7. CLI, RipperSettings redaction, and worker registration

All fixtures are in-process 127.0.0.1 HTTP servers; no external network.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Set
from urllib.parse import parse_qs, urlparse

import pytest

from app.auth_context import AuthContext
from app.cli import build_parser, _VALID_SCANNERS
from app.models import RipReport, RipperSettings
from app.scan_plan import get_scanner_family
from app.validation.receipt import verify_receipt_evidence


# ---------------------------------------------------------------------------
# Local auth/session test fixture
# ---------------------------------------------------------------------------

class AuthSessionFixture:
    """Configurable local HTTP server modelling vulnerable or hardened auth flows."""

    def __init__(
        self,
        *,
        # 1. Session fixation
        rotate_on_login: bool = False,
        accept_arbitrary_sid: bool = False,
        # 2. Logout invalidation
        invalidate_on_logout: bool = False,
        # 3. Password reset
        poison_reset_host: bool = False,
        leak_reset_token: bool = False,
        enumerate_reset: bool = False,
        single_use_reset_token: bool = False,
        # 4. MFA bypass
        mfa_required: bool = False,
        mfa_allow_step_skip: bool = False,
        mfa_accept_empty_or_bool: bool = False,
        mfa_rate_limit: bool = False,
        mfa_leak_otp: bool = False,
        # 5. Account enumeration timing
        timing_delay_existing_s: float = 0.0,
        timing_delay_missing_s: float = 0.0,
        timing_noisy_control: bool = False,
        timing_rate_limit_429: bool = False,
    ) -> None:
        self.rotate_on_login = rotate_on_login
        self.accept_arbitrary_sid = accept_arbitrary_sid
        self.invalidate_on_logout = invalidate_on_logout
        self.poison_reset_host = poison_reset_host
        self.leak_reset_token = leak_reset_token
        self.enumerate_reset = enumerate_reset
        self.single_use_reset_token = single_use_reset_token
        self.mfa_required = mfa_required
        self.mfa_allow_step_skip = mfa_allow_step_skip
        self.mfa_accept_empty_or_bool = mfa_accept_empty_or_bool
        self.mfa_rate_limit = mfa_rate_limit
        self.mfa_leak_otp = mfa_leak_otp
        self.timing_delay_existing_s = timing_delay_existing_s
        self.timing_delay_missing_s = timing_delay_missing_s
        self.timing_noisy_control = timing_noisy_control
        self.timing_rate_limit_429 = timing_rate_limit_429

        self.valid_user = "alice@example.local"
        self.valid_password = "FixturePassword!42"
        self.known_token = "tok-active-session-9999"
        self.known_mfa_pending = "mfa-pending-session-8888"
        self.issued_reset_token = "rst_" + secrets.token_hex(16)
        self.used_reset_tokens: Set[str] = set()

        self.sessions: Dict[str, Dict[str, Any]] = {
            "sid-active-fixture-1234567890abcdef": {"user": self.valid_user, "mfa_ok": True},
        }
        self.pending_mfa_sessions: Dict[str, str] = {
            "sid-mfa-pending-1234567890abcdef": self.valid_user,
        }
        self.mfa_attempts = 0
        self.timing_requests = 0
        self.logout_calls = 0
        self.lock = threading.Lock()

        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _send(
                self,
                status: int,
                body: str,
                ctype: str = "application/json",
                headers: Optional[Dict[str, str]] = None,
            ) -> None:
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _cookies(self) -> Dict[str, str]:
                out: Dict[str, str] = {}
                raw = self.headers.get("Cookie", "")
                for part in raw.split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        out[k.strip()] = v.strip()
                return out

            def _read_payload(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0:
                    return {}
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                ctype = (self.headers.get("Content-Type") or "").lower()
                if "json" in ctype or raw.lstrip().startswith("{"):
                    try:
                        parsed = json.loads(raw)
                        return parsed if isinstance(parsed, dict) else {}
                    except ValueError:
                        return {}
                qs = parse_qs(raw, keep_blank_values=True)
                return {k: v[0] for k, v in qs.items()}

            def _is_authenticated(self) -> Optional[Dict[str, Any]]:
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Bearer "):
                    tok = auth[7:].strip()
                    with outer.lock:
                        if tok in outer.sessions:
                            return outer.sessions[tok]
                    if tok == outer.known_token:
                        return {"user": outer.valid_user, "mfa_ok": True}
                    if tok == outer.known_mfa_pending and outer.mfa_allow_step_skip:
                        return {"user": outer.valid_user, "mfa_ok": False}
                sid = self._cookies().get("sid", "")
                if sid:
                    with outer.lock:
                        sess = outer.sessions.get(sid)
                        if sess:
                            if sess.get("mfa_ok") or outer.mfa_allow_step_skip:
                                return sess
                        if sid in outer.pending_mfa_sessions and outer.mfa_allow_step_skip:
                            return {"user": outer.pending_mfa_sessions[sid], "mfa_ok": False}
                return None

            def do_GET(self):
                p = urlparse(self.path)
                if p.path == "/login":
                    sid = self._cookies().get("sid")
                    headers = {}
                    if not sid:
                        sid = "pre_" + secrets.token_hex(12)
                        with outer.lock:
                            outer.sessions[sid] = {"user": None, "mfa_ok": False, "anon": True}
                        headers["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"
                    return self._send(
                        200,
                        '<html><form method="POST" action="/login">'
                        '<input name="email"><input type="password" name="password">'
                        '</form></html>',
                        ctype="text/html",
                        headers=headers,
                    )

                if p.path in ("/api/me", "/profile", "/dashboard"):
                    sess = self._is_authenticated()
                    if sess and not sess.get("anon"):
                        return self._send(
                            200,
                            json.dumps({"user": sess["user"], "role": "member", "authenticated": True}),
                        )
                    return self._send(401, json.dumps({"error": "authentication required"}))

                if p.path == "/logout":
                    return self._handle_logout()

                return self._send(404, json.dumps({"error": "not found"}))

            def _handle_logout(self):
                with outer.lock:
                    outer.logout_calls += 1
                    sid = self._cookies().get("sid", "")
                    if outer.invalidate_on_logout and sid:
                        outer.sessions.pop(sid, None)
                    auth = self.headers.get("Authorization", "")
                    if outer.invalidate_on_logout and auth.startswith("Bearer "):
                        tok = auth[7:].strip()
                        outer.sessions.pop(tok, None)
                return self._send(
                    200,
                    json.dumps({"logged_out": True}),
                    headers={"Set-Cookie": "sid=; Path=/; Max-Age=0"},
                )

            def do_POST(self):
                p = urlparse(self.path)
                payload = self._read_payload()

                if p.path == "/login":
                    email = str(payload.get("email") or payload.get("username") or "")
                    password = str(payload.get("password") or "")
                    if email == outer.valid_user:
                        if outer.timing_delay_existing_s > 0:
                            time.sleep(outer.timing_delay_existing_s)
                    else:
                        if outer.timing_rate_limit_429:
                            with outer.lock:
                                outer.timing_requests += 1
                                count = outer.timing_requests
                            if count >= 3:
                                return self._send(429, json.dumps({"error": "too many requests"}))
                        if outer.timing_noisy_control:
                            # Alternate slow/fast on nonexistent accounts to simulate noisy jitter
                            with outer.lock:
                                outer.timing_requests += 1
                                odd = outer.timing_requests % 2 == 1
                            time.sleep(0.08 if odd else 0.001)
                        elif outer.timing_delay_missing_s > 0:
                            time.sleep(outer.timing_delay_missing_s)

                    if email != outer.valid_user or password != outer.valid_password:
                        return self._send(401, json.dumps({"error": "invalid credentials"}))

                    incoming_sid = self._cookies().get("sid", "")
                    with outer.lock:
                        if outer.rotate_on_login:
                            if incoming_sid:
                                outer.sessions.pop(incoming_sid, None)
                            sid = "auth_" + secrets.token_hex(12)
                        elif incoming_sid and (incoming_sid in outer.sessions or outer.accept_arbitrary_sid):
                            sid = incoming_sid
                        else:
                            sid = "auth_" + secrets.token_hex(12)

                        if outer.mfa_required:
                            outer.pending_mfa_sessions[sid] = email
                            outer.sessions.pop(sid, None)
                        else:
                            outer.sessions[sid] = {"user": email, "mfa_ok": True}

                    resp: Dict[str, Any] = {"ok": True, "user": email}
                    if outer.mfa_required:
                        resp["mfa_required"] = True
                        if outer.mfa_leak_otp:
                            resp["otp_code"] = "482910"
                    headers = {"Set-Cookie": f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"}
                    return self._send(200, json.dumps(resp), headers=headers)

                if p.path == "/logout":
                    return self._handle_logout()

                if p.path == "/api/password-reset":
                    email = str(payload.get("email") or "")
                    xfh = self.headers.get("X-Forwarded-Host", "")
                    host = xfh if (outer.poison_reset_host and xfh) else self.headers.get("Host", outer.base.split("//", 1)[1])
                    if outer.enumerate_reset and email != outer.valid_user:
                        return self._send(404, json.dumps({"error": "No account found for that email"}))
                    body: Dict[str, Any] = {"message": "Password reset email sent"}
                    if outer.poison_reset_host and xfh:
                        body["preview_link"] = f"http://{host}/reset?token={outer.issued_reset_token}"
                    if outer.leak_reset_token:
                        body["reset_token"] = outer.issued_reset_token
                    return self._send(200, json.dumps(body))

                if p.path == "/api/password-reset/confirm":
                    tok = str(payload.get("token") or "")
                    new_pw = str(payload.get("password") or "")
                    if not tok or not new_pw or tok != outer.issued_reset_token:
                        return self._send(400, json.dumps({"error": "invalid token"}))
                    with outer.lock:
                        if outer.single_use_reset_token and tok in outer.used_reset_tokens:
                            return self._send(400, json.dumps({"error": "token already used"}))
                        outer.used_reset_tokens.add(tok)
                    return self._send(200, json.dumps({"status": "password_updated"}))

                if p.path == "/api/mfa/verify":
                    code = payload.get("code")
                    with outer.lock:
                        outer.mfa_attempts += 1
                        if outer.mfa_rate_limit and outer.mfa_attempts >= 4:
                            return self._send(
                                429,
                                json.dumps({"error": "account temporarily locked"}),
                                headers={"Retry-After": "60"},
                            )
                    if outer.mfa_accept_empty_or_bool and (
                        code is None or code == "" or code is True or code == []
                    ):
                        new_sid = "mfaok_" + secrets.token_hex(12)
                        with outer.lock:
                            outer.sessions[new_sid] = {"user": outer.valid_user, "mfa_ok": True}
                        return self._send(
                            200,
                            json.dumps({"verified": True, "user": outer.valid_user}),
                            headers={"Set-Cookie": f"sid={new_sid}; Path=/; HttpOnly"},
                        )
                    if str(code) == "482910":
                        new_sid = "mfaok_" + secrets.token_hex(12)
                        with outer.lock:
                            outer.sessions[new_sid] = {"user": outer.valid_user, "mfa_ok": True}
                        return self._send(
                            200,
                            json.dumps({"verified": True, "user": outer.valid_user}),
                            headers={"Set-Cookie": f"sid={new_sid}; Path=/; HttpOnly"},
                        )
                    return self._send(401, json.dumps({"verified": False, "error": "invalid otp code"}))

                return self._send(404, json.dumps({"error": "not found"}))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _report(base: str, pages=None, captured=None) -> RipReport:
    return RipReport(url=base, pages=pages or [base + "/"], captured_requests=captured or [])


def _settings(base: str, **kw) -> RipperSettings:
    kw.setdefault("timeout", 5)
    kw.setdefault("delay", 0.0)
    kw.setdefault("authorized", True)
    return RipperSettings(url=base, **kw)


# ---------------------------------------------------------------------------
# 1. Session fixation
# ---------------------------------------------------------------------------

def test_session_fixation_verified_when_not_rotated():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(rotate_on_login=False)
    try:
        settings = _settings(
            fx.base,
            auth_login_url=fx.base + "/login",
            auth_probe_url=fx.base + "/api/me",
            auth_test_username=fx.valid_user,
            auth_test_password=fx.valid_password,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        hits = [f for f in result.findings if "Session Fixation" in f.title]
        assert hits, f"Expected session fixation finding, got {[f.title for f in result.findings]}"
        f = hits[0]
        assert f.confidence == "VERIFIED"
        assert verify_receipt_evidence(f)[0]
        assert fx.valid_password not in json.dumps(f.metadata)
        assert fx.valid_password not in f.evidence
    finally:
        fx.close()


def test_session_fixation_verified_on_arbitrary_cookie_adoption():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(rotate_on_login=False, accept_arbitrary_sid=True)
    try:
        settings = _settings(
            fx.base,
            auth_login_url=fx.base + "/login",
            auth_probe_url=fx.base + "/api/me",
            auth_test_username=fx.valid_user,
            auth_test_password=fx.valid_password,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        hits = [f for f in result.findings if "Session Fixation" in f.title]
        assert hits
        assert any("arbitrary" in f.title.lower() or f.metadata.get("fixation_mode") == "arbitrary_cookie" for f in hits)
        assert all(verify_receipt_evidence(f)[0] for f in hits if f.confidence == "VERIFIED")
    finally:
        fx.close()


def test_session_fixation_not_reported_when_rotated():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(rotate_on_login=True)
    try:
        settings = _settings(
            fx.base,
            auth_login_url=fx.base + "/login",
            auth_probe_url=fx.base + "/api/me",
            auth_test_username=fx.valid_user,
            auth_test_password=fx.valid_password,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        assert not [f for f in result.findings if "Session Fixation" in f.title]
    finally:
        fx.close()


def test_session_fixation_skipped_when_unauthorized():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(rotate_on_login=False)
    try:
        settings = _settings(
            fx.base,
            authorized=False,
            auth_login_url=fx.base + "/login",
            auth_probe_url=fx.base + "/api/me",
            auth_test_username=fx.valid_user,
            auth_test_password=fx.valid_password,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        assert not [f for f in result.findings if f.confidence == "VERIFIED"]
    finally:
        fx.close()


# ---------------------------------------------------------------------------
# 2. Logout invalidation
# ---------------------------------------------------------------------------

def test_logout_invalidation_verified_when_cookie_still_valid():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(invalidate_on_logout=False)
    try:
        raw_cookie = "sid=sid-active-fixture-1234567890abcdef"
        settings = _settings(
            fx.base,
            auth_cookie=raw_cookie,
            auth_logout_url=fx.base + "/logout",
            auth_probe_url=fx.base + "/api/me",
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        hits = [f for f in result.findings if "Logout" in f.title and "Invalidat" in f.title]
        assert hits, f"Expected logout invalidation finding, got {[f.title for f in result.findings]}"
        f = hits[0]
        assert f.confidence == "VERIFIED"
        assert verify_receipt_evidence(f)[0]
        # Raw session secret must not leak into evidence or metadata
        assert "sid-active-fixture-1234567890abcdef" not in json.dumps(f.metadata)
        assert "sid-active-fixture-1234567890abcdef" not in f.evidence
    finally:
        fx.close()


def test_logout_invalidation_not_reported_when_revoked():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(invalidate_on_logout=True)
    try:
        settings = _settings(
            fx.base,
            auth_cookie="sid=sid-active-fixture-1234567890abcdef",
            auth_logout_url=fx.base + "/logout",
            auth_probe_url=fx.base + "/api/me",
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        assert not [f for f in result.findings if "Logout" in f.title]
        assert fx.logout_calls >= 1
    finally:
        fx.close()


# ---------------------------------------------------------------------------
# 3. Password reset flow
# ---------------------------------------------------------------------------

def test_password_reset_host_poisoning_token_leak_and_enumeration():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(
        poison_reset_host=True,
        leak_reset_token=True,
        enumerate_reset=True,
        single_use_reset_token=False,
    )
    try:
        settings = _settings(
            fx.base,
            auth_reset_url=fx.base + "/api/password-reset",
            auth_reset_confirm_url=fx.base + "/api/password-reset/confirm",
            auth_test_username=fx.valid_user,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        titles = [f.title for f in result.findings]
        assert any("Host" in t and "Reset" in t for t in titles), titles
        assert any("Token" in t and "Leak" in t for t in titles), titles
        assert any("Enumeration" in t and "Reset" in t for t in titles), titles
        assert any("Reuse" in t and "Reset" in t for t in titles), titles
        for f in result.findings:
            if f.confidence == "VERIFIED":
                assert verify_receipt_evidence(f)[0], f"Receipt failed for {f.title}"
            # Never leak the live reset token value
            assert fx.issued_reset_token not in json.dumps(f.metadata)
            assert fx.issued_reset_token not in f.evidence
    finally:
        fx.close()


def test_password_reset_hardened_no_findings():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(
        poison_reset_host=False,
        leak_reset_token=False,
        enumerate_reset=False,
        single_use_reset_token=True,
    )
    try:
        settings = _settings(
            fx.base,
            auth_reset_url=fx.base + "/api/password-reset",
            auth_reset_confirm_url=fx.base + "/api/password-reset/confirm",
            auth_test_username=fx.valid_user,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        assert not [f for f in result.findings if "Reset" in f.title]
    finally:
        fx.close()


def test_password_reset_passive_url_token_without_referrer_policy():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture()
    try:
        captured = [{
            "url": f"{fx.base}/reset-password?token=123456",
            "method": "GET",
            "status": 200,
            "response_headers": {"Content-Type": "text/html"},
        }]
        settings = _settings(fx.base, authorized=False)
        result = AuthSessionScanner(_report(fx.base, captured=captured), settings).scan()
        titles = [f.title for f in result.findings]
        assert any("Referrer" in t or "URL" in t for t in titles), titles
        assert any("Entropy" in t or "Weak" in t for t in titles), titles
        for f in result.findings:
            assert "123456" not in json.dumps(f.metadata)
    finally:
        fx.close()


# ---------------------------------------------------------------------------
# 4. MFA bypass surface
# ---------------------------------------------------------------------------

def test_mfa_step_skip_and_code_bypass_and_otp_leak_verified():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(
        mfa_required=True,
        mfa_allow_step_skip=True,
        mfa_accept_empty_or_bool=True,
        mfa_rate_limit=False,
        mfa_leak_otp=True,
    )
    try:
        settings = _settings(
            fx.base,
            auth_login_url=fx.base + "/login",
            auth_probe_url=fx.base + "/api/me",
            auth_mfa_url=fx.base + "/api/mfa/verify",
            auth_test_username=fx.valid_user,
            auth_test_password=fx.valid_password,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        titles = [f.title for f in result.findings]
        assert any("Step" in t or "Skip" in t for t in titles), titles
        assert any("MFA" in t and ("Empty" in t or "Bypass" in t or "Validation" in t) for t in titles), titles
        assert any("OTP" in t or "MFA" in t and "Leak" in t for t in titles), titles
        assert any("Rate" in t or "Lockout" in t for t in titles), titles
        for f in result.findings:
            if f.confidence == "VERIFIED":
                assert verify_receipt_evidence(f)[0], f"Receipt failed for {f.title}"
            # Never leak raw OTP digit value
            assert "482910" not in json.dumps(f.metadata)
            assert "482910" not in f.evidence
    finally:
        fx.close()


def test_mfa_hardened_no_findings():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(
        mfa_required=True,
        mfa_allow_step_skip=False,
        mfa_accept_empty_or_bool=False,
        mfa_rate_limit=True,
        mfa_leak_otp=False,
    )
    try:
        settings = _settings(
            fx.base,
            auth_login_url=fx.base + "/login",
            auth_probe_url=fx.base + "/api/me",
            auth_mfa_url=fx.base + "/api/mfa/verify",
            auth_test_username=fx.valid_user,
            auth_test_password=fx.valid_password,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        assert not [f for f in result.findings if "MFA" in f.title or "OTP" in f.title]
    finally:
        fx.close()


# ---------------------------------------------------------------------------
# 5. Account enumeration timing
# ---------------------------------------------------------------------------

def test_timing_enumeration_verified_on_consistent_delay():
    from app.scanners.auth_session import AuthSessionScanner

    fx = AuthSessionFixture(timing_delay_existing_s=0.06, timing_delay_missing_s=0.0)
    try:
        settings = _settings(
            fx.base,
            auth_timing_url=fx.base + "/login",
            auth_test_username=fx.valid_user,
            auth_timing_samples=6,
            auth_timing_min_delta_ms=35.0,
        )
        result = AuthSessionScanner(_report(fx.base), settings).scan()
        hits = [f for f in result.findings if "Timing" in f.title]
        assert hits, f"Expected timing finding, got {[f.title for f in result.findings]}"
        f = hits[0]
        assert f.confidence == "VERIFIED"
        assert f.metadata["cwe"] == "CWE-208"
        assert f.metadata["timing_stats"]["delta_ms"] >= 35.0
        assert verify_receipt_evidence(f)[0]
    finally:
        fx.close()


def test_timing_enumeration_not_reported_when_equal_or_noisy_or_429():
    from app.scanners.auth_session import AuthSessionScanner

    # Equal timing -> no finding
    fx_eq = AuthSessionFixture(timing_delay_existing_s=0.0, timing_delay_missing_s=0.0)
    try:
        settings = _settings(
            fx_eq.base,
            auth_timing_url=fx_eq.base + "/login",
            auth_test_username=fx_eq.valid_user,
            auth_timing_samples=6,
            auth_timing_min_delta_ms=35.0,
        )
        result = AuthSessionScanner(_report(fx_eq.base), settings).scan()
        assert not [f for f in result.findings if "Timing" in f.title]
    finally:
        fx_eq.close()

    # Noisy negative control -> suppressed
    fx_noisy = AuthSessionFixture(timing_delay_existing_s=0.06, timing_noisy_control=True)
    try:
        settings = _settings(
            fx_noisy.base,
            auth_timing_url=fx_noisy.base + "/login",
            auth_test_username=fx_noisy.valid_user,
            auth_timing_samples=6,
            auth_timing_min_delta_ms=35.0,
        )
        result = AuthSessionScanner(_report(fx_noisy.base), settings).scan()
        assert not [f for f in result.findings if "Timing" in f.title]
    finally:
        fx_noisy.close()

    # Rate limit 429 -> aborted cleanly, no finding
    fx_rl = AuthSessionFixture(timing_delay_existing_s=0.06, timing_rate_limit_429=True)
    try:
        settings = _settings(
            fx_rl.base,
            auth_timing_url=fx_rl.base + "/login",
            auth_test_username=fx_rl.valid_user,
            auth_timing_samples=6,
            auth_timing_min_delta_ms=35.0,
        )
        result = AuthSessionScanner(_report(fx_rl.base), settings).scan()
        assert not [f for f in result.findings if "Timing" in f.title]
    finally:
        fx_rl.close()


# ---------------------------------------------------------------------------
# 6. AuthContext stale auth_token cleanup bug
# ---------------------------------------------------------------------------

def test_auth_context_apply_clears_stale_auth_token():
    settings = RipperSettings(url="http://127.0.0.1:8000", auth_token="stale-bearer-token")
    cookie_ctx = AuthContext(name="user", auth_type="cookie", cookies="sid=abc123")
    cookie_ctx.apply_to_settings(settings)
    assert settings.auth_cookie == "sid=abc123"
    assert settings.auth_token == ""

    settings2 = RipperSettings(url="http://127.0.0.1:8000", auth_token="stale-bearer-token")
    anon_ctx = AuthContext(name="anon", auth_type="none")
    anon_ctx.apply_to_settings(settings2)
    assert settings2.auth_token == ""


# ---------------------------------------------------------------------------
# 7. CLI, RipperSettings redaction, and scan_plan wiring
# ---------------------------------------------------------------------------

def test_auth_session_cli_redaction_and_wiring():
    assert "auth_session" in _VALID_SCANNERS
    assert get_scanner_family("auth_session") == "authz"

    parser = build_parser()
    args = parser.parse_args([
        "http://127.0.0.1:8000",
        "--auth-session",
        "--authorized",
        "--auth-login-url", "http://127.0.0.1:8000/login",
        "--auth-logout-url", "http://127.0.0.1:8000/logout",
        "--auth-reset-url", "http://127.0.0.1:8000/api/password-reset",
        "--auth-mfa-url", "http://127.0.0.1:8000/api/mfa/verify",
        "--auth-test-user", "alice@example.local",
        "--auth-test-password", "SuperSecret!99",
    ])
    assert args.scan_auth_session is True

    settings = RipperSettings(
        url="http://127.0.0.1:8000",
        scan_auth_session=True,
        auth_test_username="alice@example.local",
        auth_test_password="SuperSecret!99",
        auth_mfa_pending_cookie="sid=pending-secret",
        auth_mfa_pending_token="pending-bearer-secret",
    )
    serialized = json.dumps(settings.to_dict())
    assert "SuperSecret!99" not in serialized
    assert "pending-secret" not in serialized
    assert "pending-bearer-secret" not in serialized
