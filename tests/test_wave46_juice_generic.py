"""Wave46 lane A2: remaining generic-safe Juice classes.

Classes (generic shapes, disposable own account/state only):
  * forwarding-header stored reflection: a login carrying script
    markup in client-IP forwarding headers must not store/reflect
    that markup unescaped on identity endpoints afterwards; a
    clean login afterwards overwrites the stored value.
  * SVG script upload: an image upload that accepts an SVG with an
    embedded script canary and serves it back intact as active
    content (stored XSS), distinct from the HTML-type check.

Vuln twin converts + cleans up; hardened twin silent on both.
Fake in-memory sessions: no network.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from urllib.parse import urlparse

from app.models import RipReport, RipperSettings
from app.scanners.auth_flow import AuthFlowScanner, _Endpoint

BASE = "http://127.0.0.1:3999"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(claims) -> str:
    return (f"{_b64u(json.dumps({'alg': 'HS256'}).encode())}."
            f"{_b64u(json.dumps(claims).encode())}.sig")


class _Headers(dict):
    def get(self, key, default=None):
        return super().get(key.lower(), default)


class _Resp:
    def __init__(self, status, body, ctype="application/json"):
        self.status = status
        self.headers = _Headers({"content-type": ctype})
        self._raw = body.encode() if isinstance(body, str) else body
        outer = self

        class _Content:
            async def iter_chunked(self, n):
                yield outer._raw

            async def read(self, n=-1):
                return outer._raw
        self.content = _Content()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _App:
    def __init__(self, hardened=False):
        self.hardened = hardened
        self.last_ip = "127.0.0.1"
        self.files = {}
        self.logins = 0

    def handle(self, method, url, headers, body, data):
        path = urlparse(url).path
        headers = headers or {}
        if method == "POST" and path == "/rest/user/login":
            self.logins += 1
            claimed = (headers.get("True-Client-IP")
                       or headers.get("X-Forwarded-For") or "")
            if claimed and not self.hardened:
                self.last_ip = claimed
            elif claimed and self.hardened:
                # Validated: non-IP forwarding values are ignored.
                self.last_ip = "127.0.0.1"
            else:
                self.last_ip = "127.0.0.1"
            return 200, json.dumps({"authentication": {
                "token": _jwt({"id": 101})}}), "application/json"
        if method == "GET" and path == "/rest/user/whoami":
            return 200, json.dumps({"user": {
                "id": 101, "email": "a@example.invalid",
                "lastLoginIp": self.last_ip}}), "application/json"
        if method == "POST" and path == "/file-upload":
            raw = data or b""
            m = re.search(rb'filename="([^"]+)"', raw)
            name = m.group(1).decode() if m else ""
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext == "html":
                return 415, "file type not allowed", "text/plain"
            if ext == "svg" and self.hardened:
                return 415, "file type not allowed", "text/plain"
            if ext == "xml":
                return 415, "file type not allowed", "text/plain"
            self.files[name] = raw
            return 204, "", "text/plain"
        if method == "GET" and path.startswith("/uploads/"):
            name = path.rsplit("/", 1)[-1]
            if name in self.files:
                ctype = ("image/svg+xml" if name.endswith(".svg")
                         else "text/plain")
                return 200, self.files[name], ctype
            return 404, "nope", "text/plain"
        return 404, json.dumps({"error": "not found"}), \
            "application/json"


class _Session:
    def __init__(self, app):
        self.app = app

    def request(self, method, url, headers=None, json=None, data=None,
                proxy=None, allow_redirects=True):
        status, body, ctype = self.app.handle(
            method, url, headers, json, data)
        return _Resp(status, body, ctype)


def _run(app):
    settings = RipperSettings(url=BASE)
    settings.delay = 0
    scanner = AuthFlowScanner(RipReport(url=BASE), settings)
    endpoints = [
        _Endpoint("POST", BASE + "/rest/user/login",
                  ["email", "password"]),
        _Endpoint("GET", BASE + "/rest/user/whoami", []),
        _Endpoint("POST", BASE + "/file-upload", []),
    ]
    login = endpoints[0]
    ident_a = {"token": _jwt({"id": 101}), "user_id": 101,
               "username": "a", "password": "Wr-test-pass-1!",
               "email": "a@example.invalid", "claims": {}}

    async def go():
        session = _Session(app)
        await scanner._check_header_reflection(
            session, endpoints, login, ident_a)
        await scanner._check_upload(session, endpoints, ident_a)

    asyncio.run(go())
    return scanner


def test_vuln_twin_header_and_svg_convert_and_clean_up():
    app = _App(hardened=False)
    scanner = _run(app)
    titles = [f.title for f in scanner._findings]
    assert any("forwarding-header" in t.lower() for t in titles), titles
    assert any("svg" in t.lower() for t in titles), titles
    svg = [f for f in scanner._findings if "svg" in f.title.lower()]
    assert svg and svg[0].confidence == "VERIFIED"
    # Stored header value overwritten by the clean re-login.
    assert app.last_ip == "127.0.0.1"
    assert app.logins >= 2


def test_hardened_twin_silent_on_both():
    app = _App(hardened=True)
    scanner = _run(app)
    titles = [f.title for f in scanner._findings]
    assert not any("forwarding-header" in t.lower() for t in titles), \
        titles
    assert not any("svg" in t.lower() for t in titles), titles
    assert app.last_ip == "127.0.0.1"
