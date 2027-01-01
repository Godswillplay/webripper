"""Wave50: form-login auth-bypass differential + session capture.

Classic form apps (uid/passw fields, 302 + session cookie) got no
login-SQLi differential from auth_flow: _check_login_sqli only spoke
JSON token APIs, and _auth_payload did not map uid-style identity
fields. Fixture: concatenated-query form login vs parameterized twin.
"""
from __future__ import annotations

import asyncio
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.models import ReconReport, RipperSettings, RipReport
from app.scanners.auth_flow import AuthFlowScanner, _Endpoint, _auth_payload

LOGIN = ("<html><body>{err}<form action='{a}' method='post'>"
         "<input name='uid'><input type='password' name='passw'>"
         "</form></body></html>")


class _H(BaseHTTPRequestHandler):
    conn = None

    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=None):
        data = body.encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, LOGIN.format(err="", a=self.path))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="ignore")
        p = {k: v[0] for k, v in parse_qs(raw).items()}
        uid, passw = p.get("uid", ""), p.get("passw", "")
        path = urlparse(self.path).path
        ok = False
        if uid and passw:
            try:
                if path == "/doLogin":
                    cur = self.conn.execute(
                        "SELECT name FROM users WHERE name='%s' "
                        "AND pass='%s'" % (uid, passw))
                else:
                    cur = self.conn.execute(
                        "SELECT name FROM users WHERE name=? AND pass=?",
                        (uid, passw))
                ok = cur.fetchone() is not None
            except sqlite3.Error:
                ok = False
        if ok:
            return self._send(302, "", {
                "Location": "/bank/home",
                "Set-Cookie": "JSESSIONID=abc123; Path=/"})
        err = "<p>Login Failed</p>" if uid else ""
        return self._send(302, "", {
            "Location": "/login.jsp?error=1"}) if uid else \
            self._send(200, LOGIN.format(err=err, a=path))


@pytest.fixture()
def server():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (name TEXT, pass TEXT)")
    conn.execute("INSERT INTO users VALUES ('alice', 'wonderland1')")
    conn.commit()
    _H.conn = conn
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_auth_payload_maps_uid_identity():
    payload = _auth_payload(["uid", "passw"], "bob", "secret1", "b@x.io")
    assert payload["uid"] == "bob"
    assert payload["passw"] == "secret1"


def _run(server, path):
    settings = RipperSettings(url=server, authorized=True)
    scanner = AuthFlowScanner(RipReport(url=server), settings)
    scanner._recon = ReconReport(url=server)
    login = _Endpoint("POST", f"{server}{path}", ["uid", "passw"], "form")

    async def go():
        import aiohttp
        async with aiohttp.ClientSession() as session:
            await scanner._check_login_sqli(session, login, [], "")

    asyncio.run(go())
    return scanner, settings


def test_form_login_bypass_verified_and_session_captured(server):
    scanner, settings = _run(server, "/doLogin")
    hits = [f for f in scanner._findings
            if "login auth bypass" in f.title.lower()]
    assert hits, [f.title for f in scanner._findings]
    assert hits[0].confidence == "VERIFIED"
    # Captured session feeds downstream authenticated lanes.
    assert settings.auth_cookie == "JSESSIONID=abc123"
    assert hits[0].metadata.get("session_captured") is True
    # Cookie value itself never lands in finding metadata/evidence.
    assert "abc123" not in str(hits[0].metadata)
    assert "abc123" not in (hits[0].evidence or "")


def test_form_login_patched_twin_clean(server):
    scanner, settings = _run(server, "/doLoginSafe")
    assert not [f for f in scanner._findings
                if "login auth bypass" in f.title.lower()]
    assert not settings.auth_cookie
