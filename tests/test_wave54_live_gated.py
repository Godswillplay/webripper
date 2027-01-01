"""Wave54: gated live runs (Juice/DVGA/wheel) exposed two gaps.

1. Forwarding-header stored reflection: some apps store the login
   IP only via a dedicated writer endpoint the frontend calls
   after login (save-login-ip shape). Poisoning the login POST
   alone stored nothing live on Juice (0 writer hits). The check
   now also posts poisoned headers to discovered/synthesized
   writer endpoints, and cleans up through them too.
2. State-flip GET routes (/difficulty/<mode>, /start_over) mutate
   global server state on a bare GET; the crawler followed both
   difficulty links on DVGA and could silently harden the target
   mid-scan. They join the destructive-path guard.
"""
from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import urlparse

from app.models import RipReport, RipperSettings
from app.ripper import _RE_DESTRUCTIVE_PATH
from app.scanners.auth_flow import AuthFlowScanner, _Endpoint
from app.scanners.discovery import is_destructive_path
from tests.test_wave46_juice_generic import _Headers, _Resp, _jwt

BASE = "http://127.0.0.1:3999"


class _WriterApp:
    """Login does NOT store IP; only the writer endpoint does."""

    def __init__(self, hardened=False):
        self.hardened = hardened
        self.last_ip = "127.0.0.1"
        self.token_ip = "127.0.0.1"  # cached at login, like Juice
        self.writer_hits = 0

    def handle(self, method, url, headers, body, data):
        path = urlparse(url).path
        headers = headers or {}
        if method == "POST" and path == "/rest/user/login":
            self.token_ip = self.last_ip
            return 200, json.dumps({"authentication": {
                "token": _jwt({"id": 101})}}), "application/json"
        if method == "GET" and path == "/rest/saveLoginIp":
            self.writer_hits += 1
            claimed = headers.get("True-Client-IP") or ""
            if claimed and not self.hardened:
                self.last_ip = claimed
            else:
                self.last_ip = "127.0.0.1"
            return 200, "{}", "application/json"
        if method == "GET" and path == "/rest/user/whoami":
            return 200, json.dumps({"user": {
                "id": 101, "lastLoginIp": self.token_ip}}), \
                "application/json"
        return 404, "{}", "application/json"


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
    ]
    ident_a = {"token": _jwt({"id": 101}), "user_id": 101,
               "username": "a", "password": "Wr-test-pass-1!",
               "email": "a@example.invalid", "claims": {}}
    asyncio.run(scanner._check_header_reflection(
        _Session(app), endpoints, endpoints[0], ident_a))
    return scanner


def test_writer_endpoint_shape_converts_and_cleans_up():
    app = _WriterApp()
    scanner = _run(app)
    titles = [f.title for f in scanner._findings]
    assert any("forwarding-header" in t.lower() for t in titles), titles
    assert app.writer_hits >= 2  # poison + clean overwrite
    assert app.last_ip == "127.0.0.1"


def test_writer_endpoint_hardened_silent():
    app = _WriterApp(hardened=True)
    scanner = _run(app)
    titles = [f.title for f in scanner._findings]
    assert not any("forwarding-header" in t.lower() for t in titles)


def test_state_flip_paths_are_destructive():
    for path in ("/difficulty/easy", "/difficulty/hard",
                 "/start_over", "/start-over", "/logout.jsp"):
        assert is_destructive_path(path), path
        assert _RE_DESTRUCTIVE_PATH.search(path), path
    for path in ("/difficulty-guide", "/start_overview",
                 "/products", "/rest/user/whoami"):
        assert not is_destructive_path(path), path
