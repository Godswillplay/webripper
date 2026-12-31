"""Wave11 VAmPI lane: missing rate limiting + RegexDoS (last 2 of 9).

Generic checks in api_security, synthetic clean-room fixture only
(127.0.0.1 ephemeral port):
  * Login / auth-sensitive GET rate-limit absence: bounded burst,
    synthetic nonexistent account only, stops on first throttling
    signal (429 / headers / lockout / progressive delay). Runs under
    --authorized OR the supplied-identity-pair rails (seeded parity);
    a lone identity authorizes nothing. Rate-limited control silent.
  * RegexDoS: timing differential on regex-validated fields (email
    update derived from the login collection, discovered fields).
    Invalid-input controls (short + same-length prefix-invalid) must
    stay fast while evil-input latency grows superlinearly over a
    capped length ladder; escalation stops once proof is reached so
    the target is never hung. Linear-regex control silent.
"""
from __future__ import annotations

import http.server
import json
import re
import threading
import urllib.parse

import pytest

from app.models import Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity
from app.scanners.api_security import APISecurityScanner

# Classic nested-quantifier email pattern shape (catastrophic on
# "aaaa...!") vs a linear control pattern.
_VULN_EMAIL_RE = re.compile(
    r"^([0-9a-zA-Z]([-.\w]*[0-9a-zA-Z])*@{1}"
    r"([0-9a-zA-Z][-\w]*[0-9a-zA-Z]\.)+[a-zA-Z]{2,9})$")
_LINEAR_EMAIL_RE = re.compile(r"^[a-z0-9]+[\._]?[a-z0-9]+[@]\w+[.]\w{2,3}$")


class _State:
    def __init__(self, *, login_limited=False, email_vuln=True,
                 otp_limited=False):
        self.users = {
            "seed_a": {"password": "BenchPass1", "email": "seed_a@x.local"},
            "seed_b": {"password": "BenchPass1", "email": "seed_b@x.local"},
        }
        self.login_limited = login_limited
        self.email_vuln = email_vuln
        self.otp_limited = otp_limited
        self.counts = {}
        self.failed_logins = 0
        self.lock = threading.Lock()

    def hit(self, key):
        with self.lock:
            self.counts[key] = self.counts.get(key, 0) + 1
            return self.counts[key]


def _handler(state: _State):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, obj, headers=None):
            body = json.dumps(obj).encode() if obj is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                return json.loads(raw or b"{}")
            except Exception:
                return {}

        def _user(self):
            auth = self.headers.get("Authorization", "")
            return auth[len("Bearer tok-"):] if auth.startswith("Bearer tok-") else ""

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/me":
                u = self._user()
                if u not in state.users:
                    return self._send(401, {"detail": "no token"})
                return self._send(200, {"data": {"username": u,
                                                 "email": state.users[u]["email"]}})
            if path == "/auth/otp/status":
                n = state.hit("otp")
                if state.otp_limited and n >= 4:
                    return self._send(429, {"error": "too many"},
                                      {"Retry-After": "60"})
                return self._send(200, {"ok": True})
            return self._send(404, {"status": "fail"})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            data = self._body()
            if path == "/users/v1/login":
                state.hit("login")
                name = str(data.get("username") or "")
                rec = state.users.get(name)
                if rec and rec["password"] == str(data.get("password") or ""):
                    return self._send(200, {"status": "success",
                                            "auth_token": f"tok-{name}"})
                with state.lock:
                    state.failed_logins += 1
                    failed = state.failed_logins
                if state.login_limited and failed >= 4:
                    return self._send(429, {"error": "too many attempts"},
                                      {"Retry-After": "60"})
                return self._send(200, {"status": "fail",
                                        "message": "Username or Password Incorrect!"})
            return self._send(404, {"status": "fail"})

        def do_PUT(self):
            path = urllib.parse.urlparse(self.path).path
            seg = [s for s in path.split("/") if s]
            data = self._body()
            if len(seg) == 4 and seg[:2] == ["users", "v1"] and seg[3] == "email":
                state.hit("email")
                u = self._user()
                if u not in state.users:
                    return self._send(401, {"detail": "no token"})
                email = str(data.get("email") or "")
                pat = _VULN_EMAIL_RE if state.email_vuln else _LINEAR_EMAIL_RE
                if pat.search(email):
                    state.users[u]["email"] = email
                    return self._send(204, None)
                return self._send(400, {"status": "fail",
                                        "message": "Please Provide a valid email address."})
            return self._send(404, {"status": "fail"})

    return H


def _serve(state):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture()
def make_api():
    servers = []

    def _make(**kw):
        state = _State(**kw)
        srv, base = _serve(state)
        servers.append(srv)
        return state, base

    yield _make
    for srv in servers:
        srv.shutdown()


def _recon(base: str) -> ReconReport:
    eps = [
        ("POST", "/users/v1/login", ["username", "password"]),
        ("GET", "/me", []),
        ("PUT", "/users/v1/{username}/email", ["username", "email"]),
    ]
    findings = [
        Finding(severity=Severity.INFO, category="endpoints", title=path,
                description=f"Method: {method}", evidence=f"{method} {path}",
                url=base + path,
                metadata={"method": method, "full_url": base + path,
                          "params": params,
                          "param_sources": {p: "openapi" for p in params},
                          "content_type": "json" if method in ("POST", "PUT") else "query"})
        for method, path, params in eps
    ]
    recon = ReconReport(url=base)
    recon.scan_results.append(ScanResult(scanner_name="endpoints", findings=findings))
    return recon


def _seeded(base: str, **kw) -> RipperSettings:
    s = RipperSettings(
        url=base, authorized=False, scan_bola=True,
        scan_api_security=True, scan_business_logic=True,
        auth_token="tok-seed_a",
        identity_a_token="tok-seed_a", identity_b_token="tok-seed_b",
        timeout=10)
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def _scan(base, settings):
    return APISecurityScanner(RipReport(url=base), settings,
                              recon=_recon(base)).scan()


def test_seeded_rate_limit_and_regexdos_proven_bounded(make_api):
    state, base = make_api()
    result = _scan(base, _seeded(base))
    titles = [f.title for f in result.findings]
    rate = [f for f in result.findings if "Rate Limit Absent on Login" in f.title]
    assert rate, titles
    assert rate[0].metadata["burst_size"] <= 12
    redos = [f for f in result.findings if "RegexDoS" in f.title
             or "Regular Expression Denial" in f.title]
    assert redos, titles
    assert redos[0].confidence == "VERIFIED"
    assert "{user}" in redos[0].title  # no disposable username in title
    meta = redos[0].metadata
    assert meta["field"] == "email"
    assert meta["max_payload_len"] <= 24
    assert meta["evil_ms"] >= 10 * max(meta["control_ms"], 1.0)
    assert meta["health_ok"] is True
    # Bounded: enumeration (3) + login burst (<=12); email probes capped.
    assert state.counts.get("login", 0) <= 15
    assert state.counts.get("email", 0) <= 10
    # No state changed: invalid payloads never stored, passwords intact.
    assert state.users["seed_a"]["email"] == "seed_a@x.local"
    assert state.users["seed_b"]["email"] == "seed_b@x.local"


def test_rate_limited_and_linear_regex_controls_silent(make_api):
    state, base = make_api(login_limited=True, email_vuln=False)
    result = _scan(base, _seeded(base))
    titles = [f.title for f in result.findings]
    assert not any("Rate Limit Absent" in t for t in titles), titles
    assert not any("RegexDoS" in t for t in titles), titles
    # Burst stopped at the throttling signal, not the full cap.
    assert state.failed_logins <= 6


def test_lone_identity_authorizes_neither_burst_nor_regexdos(make_api):
    state, base = make_api()
    result = _scan(base, _seeded(base, identity_b_token=""))
    titles = [f.title for f in result.findings]
    assert not any("Rate Limit Absent" in t or "RegexDoS" in t
                   for t in titles), titles
    assert state.counts.get("login", 0) == 0
    assert state.counts.get("email", 0) == 0


def test_authorized_single_identity_also_proves_both(make_api):
    """Cold --authorized shape: auth_flow bootstrapped one identity +
    disposable test account before api_security runs."""
    state, base = make_api()
    s = _seeded(base, authorized=True, identity_b_token="",
                auth_test_username="seed_a", auth_test_password="BenchPass1")
    result = _scan(base, s)
    titles = [f.title for f in result.findings]
    assert any("Rate Limit Absent on Login" in t for t in titles), titles
    assert any("RegexDoS" in t for t in titles), titles


def test_get_rate_limit_sensitive_endpoint_and_429_control(make_api):
    for limited, expect in ((False, True), (True, False)):
        state, base = make_api(otp_limited=limited)
        report = RipReport(url=base)
        report.captured_requests = [
            {"method": "GET", "url": f"{base}/auth/otp/status"}]
        result = APISecurityScanner(report, _seeded(base),
                                    recon=_recon(base)).scan()
        hits = [f for f in result.findings
                if "Rate Limit Absent on API Endpoint" in f.title]
        assert bool(hits) is expect, [f.title for f in result.findings]
        # 1 exposure GET + <=10 burst requests.
        assert state.counts.get("otp", 0) <= 11
