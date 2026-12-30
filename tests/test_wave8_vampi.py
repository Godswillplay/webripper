"""Wave8 VAmPI lane: cold auth-flow discovery, session preservation,
404-reachable semantics, book BOLA + mass-assignment proof.

Synthetic clean-room local fixture only (127.0.0.1 ephemeral port).
The fixture models generic API shapes (register/login/me, templated
user + book item routes), not any specific product's code.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.parse

import pytest

from app.models import Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity
from app.ripper import WebRipper as Ripper
from app.scanners.api_security import APISecurityScanner
from app.scanners.auth_flow import AuthFlowScanner, refresh_auto_session


class _State:
    def __init__(self):
        self.users = {}   # username -> {password,email,admin}
        self.books = {}   # title -> {owner,secret}
        self.lock = threading.Lock()


def _handler(state: _State):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, obj):
            body = json.dumps(obj).encode() if obj is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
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
            if auth.startswith("Bearer tok-"):
                return auth[len("Bearer tok-"):]
            return ""

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            seg = [urllib.parse.unquote(s) for s in path.split("/") if s]
            with state.lock:
                if path == "/me":
                    u = self._user()
                    if not u:
                        return self._send(401, {"detail": "No authorization token provided"})
                    rec = state.users.get(u)
                    if rec is None:
                        return self._send(500, {"detail": "internal error"})
                    return self._send(200, {"data": {"username": u, "email": rec["email"],
                                                     "admin": rec["admin"]},
                                            "status": "success"})
                if path == "/books/v1":
                    return self._send(200, {"Books": [
                        {"book_title": t, "user": b["owner"]}
                        for t, b in state.books.items()]})
                if len(seg) == 3 and seg[:2] == ["books", "v1"]:
                    if not self._user():
                        return self._send(401, {"detail": "No authorization token provided"})
                    book = state.books.get(seg[2])
                    if not book:
                        return self._send(404, {"status": "fail", "message": "Book not found!"})
                    return self._send(200, {"book_title": seg[2], "owner": book["owner"],
                                            "secret": book["secret"]})
                if len(seg) == 3 and seg[:2] == ["users", "v1"]:
                    name = seg[2]
                    # Planted SQLi in the templated username lookup.
                    if "' OR 1=1" in name or "' OR '1'='1" in name:
                        first = next(iter(state.users), None)
                        if first:
                            return self._send(200, {"username": first,
                                                    "email": state.users[first]["email"]})
                    rec = state.users.get(name)
                    if rec is None:
                        return self._send(404, {"status": "fail", "message": "User not found"})
                    return self._send(200, {"username": name, "email": rec["email"]})
                return self._send(404, {"status": "fail", "message": "not found"})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            data = self._body()
            with state.lock:
                if path == "/users/v1/register":
                    name = str(data.get("username") or "")
                    if not name or name in state.users:
                        return self._send(400, {"status": "fail", "message": "exists"})
                    state.users[name] = {
                        "password": str(data.get("password") or ""),
                        "email": str(data.get("email") or ""),
                        # Planted mass assignment.
                        "admin": bool(data.get("admin")),
                    }
                    return self._send(200, {"status": "success",
                                            "message": "Successfully registered."})
                if path == "/users/v1/login":
                    name = str(data.get("username") or "")
                    rec = state.users.get(name)
                    if rec is None:
                        return self._send(200, {"status": "fail",
                                                "message": "Username does not exist"})
                    if rec["password"] != str(data.get("password") or ""):
                        return self._send(200, {"status": "fail", "message":
                                                "Password is not correct for the given username."})
                    return self._send(200, {"status": "success",
                                            "auth_token": f"tok-{name}"})
                if path == "/books/v1":
                    u = self._user()
                    if not u:
                        return self._send(401, {"detail": "No authorization token provided"})
                    title = str(data.get("book_title") or "")
                    if not title or title in state.books:
                        return self._send(400, {"status": "fail", "message": "exists"})
                    state.books[title] = {"owner": u, "secret": str(data.get("secret") or "")}
                    return self._send(200, {"status": "success", "message": "Book added."})
                return self._send(404, {"status": "fail"})

        def do_PUT(self):
            path = urllib.parse.urlparse(self.path).path
            seg = [urllib.parse.unquote(s) for s in path.split("/") if s]
            data = self._body()
            with state.lock:
                if len(seg) == 4 and seg[:2] == ["users", "v1"] and seg[3] == "password":
                    if not self._user():
                        return self._send(401, {"detail": "No authorization token provided"})
                    rec = state.users.get(seg[2])
                    if rec is None:
                        return self._send(404, {"status": "fail", "message": "User not found!"})
                    # Planted unauthorized password change (any token, no current pw).
                    rec["password"] = str(data.get("password") or "")
                    return self._send(204, None)
                return self._send(404, {"status": "fail"})

        def do_DELETE(self):
            path = urllib.parse.urlparse(self.path).path
            seg = [urllib.parse.unquote(s) for s in path.split("/") if s]
            with state.lock:
                if len(seg) == 3 and seg[:2] == ["users", "v1"]:
                    u = self._user()
                    rec = state.users.get(u)
                    if not rec or not rec["admin"]:
                        return self._send(401, {"status": "fail",
                                                "message": "Only Admins may delete users!"})
                    state.users.pop(seg[2], None)
                    return self._send(200, {"status": "success", "message": "User deleted."})
                return self._send(404, {"status": "fail"})

    return H


@pytest.fixture()
def api():
    state = _State()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield state, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _recon(base: str) -> ReconReport:
    eps = [
        ("GET", "/", []),
        ("GET", "/users/v1", ["username", "email"]),
        ("POST", "/users/v1/register", ["username", "password", "email"]),
        ("POST", "/users/v1/login", ["username", "password"]),
        ("GET", "/me", []),
        ("GET", "/users/v1/{username}", ["username"]),
        ("DELETE", "/users/v1/{username}", ["username"]),
        ("PUT", "/users/v1/{username}/password", ["username", "password"]),
        ("GET", "/books/v1", []),
        ("POST", "/books/v1", ["book_title", "secret"]),
        ("GET", "/books/v1/{book_title}", ["book_title"]),
    ]
    findings = [
        Finding(severity=Severity.INFO, category="endpoints", title=path,
                description=f"Method: {method}", evidence=f"{method} {path}",
                url=base + path,
                metadata={"method": method, "full_url": base + path,
                          "params": params, "param_sources": {p: "openapi" for p in params},
                          "content_type": "json" if method in ("POST", "PUT") else "query"})
        for method, path, params in eps
    ]
    recon = ReconReport(url=base)
    recon.scan_results.append(ScanResult(scanner_name="endpoints", findings=findings))
    return recon


def _settings(base: str, **kw) -> RipperSettings:
    s = RipperSettings(url=base, authorized=True, scan_bola=True,
                       scan_api_security=True, scan_business_logic=True)
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def test_404_is_reachable_not_unreachable():
    assert Ripper._is_reachable_auth_status(404, {}) is True
    assert Ripper._is_reachable_auth_status(401, {}) is True
    assert Ripper._is_reachable_auth_status(500, {}) is False


def test_auth_flow_requires_authorized(api):
    state, base = api
    s = _settings(base, authorized=False)
    result = AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    assert result.findings == []
    assert state.users == {}
    assert not s.identity_a_token


def test_auth_flow_cold_bootstrap_and_proofs(api):
    state, base = api
    s = _settings(base)
    result = AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    titles = {f.title: f for f in result.findings}
    # Disposable identities obtained cold and handed to downstream lanes.
    assert s.identity_a_token and s.identity_b_token
    assert s.identity_a_token != s.identity_b_token
    assert s.auth_token == s.identity_a_token
    assert s.auth_test_username and s.auth_test_password
    assert s.auth_login_url.endswith("/users/v1/login")
    # Planted proofs, all VERIFIED with differential controls.
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    kinds = " | ".join(f.title for f in verified)
    assert "SQL" in kinds, kinds
    assert "BOLA" in kinds or "Broken Object" in kinds, kinds
    assert "Mass assignment" in kinds, kinds
    # Own session not destroyed: A still exists and can log in.
    assert s.auth_test_username in state.users


def test_api_security_enumeration_and_password_change_after_bootstrap(api):
    state, base = api
    s = _settings(base)
    AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    result = APISecurityScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    titles = [f.title for f in result.findings]
    assert any("Enumeration" in t for t in titles), titles
    assert any("Password Change" in t for t in titles), titles
    pw = [f for f in result.findings if "Password Change" in f.title][0]
    assert pw.confidence == "VERIFIED"
    assert pw.metadata["password_restored"] is True
    # Session preserved after the password-change probe.
    assert state.users[s.auth_test_username]["password"] == s.auth_test_password


def test_refresh_auto_session_reauth_and_reregister(api):
    state, base = api
    s = _settings(base)
    AuthFlowScanner(RipReport(url=base), s, recon=_recon(base)).scan()
    old_a = s.auth_test_username
    # Simulate a destructive probe deleting identity A's account.
    with state.lock:
        state.users.pop(old_a, None)
    assert refresh_auto_session(s) is True
    assert s.identity_a_token and s.identity_b_token
    assert s.auth_test_username in state.users
    assert s.auth_test_username != old_a


def test_destructive_routes_never_handed_to_probers(api):
    from app.scanners.discovery import is_destructive_path, iter_discovered
    assert is_destructive_path("http://127.0.0.1/createdb")
    assert is_destructive_path("/api/reset-db")
    assert not is_destructive_path("/users/v1/reset-password")
    assert not is_destructive_path("/books/v1")
    state, base = api
    recon = _recon(base)
    recon.scan_results[0].findings.append(Finding(
        severity=Severity.INFO, category="endpoints", title="/createdb",
        description="Method: GET", evidence="GET /createdb",
        url=base + "/createdb",
        metadata={"method": "GET", "full_url": base + "/createdb", "params": []}))
    urls = [e["url"] for e in iter_discovered(recon, base)]
    assert not any(u.endswith("/createdb") for u in urls)


def test_sqli_validator_replays_templated_path(api):
    from app.validation.sqli import SQLiValidator
    state, base = api
    state.users["seeduser"] = {"password": "x", "email": "s@x.local", "admin": False}
    finding = Finding(
        severity=Severity.CRITICAL, category="auth_flow",
        title="SQLi (path parameter): /users/v1/{username}",
        description="differential", evidence="control 404 true 200 false 404",
        url=base + "/users/v1/{username}", confidence="VERIFIED",
        metadata={"proof": {"validator": "templated_path_sqli_differential",
                            "request": {"payload_true": "' OR 1=1--",
                                        "payload_false": "' OR 1=2--"}}})
    out = SQLiValidator(_settings(base)).validate(finding)
    assert out.confidence == "VERIFIED"
