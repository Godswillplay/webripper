"""Wave55 lane B: generic forwarding-header family sweep + SVG retrieval.

Live Juice (Wave54/55 probe, authorized local): only True-Client-IP
is trusted; most generic markup families survive verbatim in the
stored login-IP field, but quoted shapes (iframe/a href) are only
visible after JSON decoding -- a raw substring check misses them,
and a sanitizer that strips <svg> alone defeats a single-shape
check. Cleanup was issued but never verified by re-read.

SVG: acceptance alone stayed LIKELY live (no retrieval). Generic
retrieval gaps: part Content-Type validation (octet-stream SVG
rejected, image/svg+xml accepted), auth-only retrieval, and
script-only canaries (onload handlers survive some sanitizers).

Vuln twins convert; hardened twins silent. Fake sessions, no network.
"""
from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import urlparse

from app.models import RipReport, RipperSettings
from app.scanners.auth_flow import AuthFlowScanner, _Endpoint
from tests.test_wave46_juice_generic import _Resp, _jwt

BASE = "http://127.0.0.1:3999"
_STRIPPED = ("<svg", "<img", "<details", "<math", "<input")


class _HeaderApp:
    """Writer-only storage, token-cached whoami, svg-family sanitizer.

    Only True-Client-IP is read. Shapes in _STRIPPED are dropped
    (stored value reset); other markup is stored verbatim and
    returned in the writer's JSON user record (quotes JSON-escaped).
    """

    def __init__(self, hardened=False, sticky=False):
        self.hardened = hardened
        self.sticky = sticky
        self.last_ip = "127.0.0.1"
        self.token_ip = "127.0.0.1"

    def handle(self, method, url, headers, body, data):
        path = urlparse(url).path
        headers = headers or {}
        if method == "POST" and path == "/rest/user/login":
            self.token_ip = self.last_ip
            return 200, json.dumps({"authentication": {
                "token": _jwt({"id": 101})}}), "application/json"
        if method == "GET" and path == "/rest/saveLoginIp":
            claimed = headers.get("True-Client-IP") or ""
            if claimed and not self.hardened and not any(
                    s in claimed for s in _STRIPPED):
                self.last_ip = claimed
            elif claimed:
                self.last_ip = "127.0.0.1"
            elif not self.sticky:
                self.last_ip = "127.0.0.1"
            return 200, json.dumps(
                {"id": 101, "lastLoginIp": self.last_ip}), \
                "application/json"
        if method == "GET" and path == "/rest/user/whoami":
            return 200, json.dumps({"user": {
                "id": 101, "lastLoginIp": self.token_ip}}), \
                "application/json"
        return 404, "{}", "application/json"


class _SvgApp:
    """SVG accepted only with an image/svg+xml part, served auth-only."""

    def __init__(self, hardened=False):
        self.hardened = hardened
        self.files = {}

    def handle(self, method, url, headers, body, data):
        path = urlparse(url).path
        headers = headers or {}
        if method == "POST" and path == "/file-upload":
            raw = data or b""
            m = re.search(rb'filename="([^"]+)"', raw)
            name = m.group(1).decode() if m else ""
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext in ("html", "xml") or b"A" * 1000 in raw:
                return 415, "file type not allowed", "text/plain"
            if ext == "svg":
                if self.hardened:
                    return 415, "file type not allowed", "text/plain"
                if b"Content-Type: image/svg+xml" not in raw:
                    return 415, "file type not allowed", "text/plain"
            self.files[name] = raw
            return 204, "", "text/plain"
        if method == "GET" and path.startswith("/uploads/"):
            name = path.rsplit("/", 1)[-1]
            if name not in self.files:
                return 404, "nope", "text/plain"
            if not headers.get("Authorization"):
                return 401, "login required", "text/plain"
            ctype = ("image/svg+xml" if name.endswith(".svg")
                     else "text/plain")
            return 200, self.files[name], ctype
        return 404, "{}", "application/json"


class _Session:
    def __init__(self, app):
        self.app = app

    def request(self, method, url, headers=None, json=None, data=None,
                proxy=None, allow_redirects=True):
        status, body, ctype = self.app.handle(
            method, url, headers, json, data)
        return _Resp(status, body, ctype)


def _scanner():
    settings = RipperSettings(url=BASE)
    settings.delay = 0
    return AuthFlowScanner(RipReport(url=BASE), settings)


_IDENT = {"token": _jwt({"id": 101}), "user_id": 101,
          "username": "a", "password": "Wr-test-pass-1!",
          "email": "a@example.invalid", "claims": {}}


def _run_header(app):
    scanner = _scanner()
    endpoints = [
        _Endpoint("POST", BASE + "/rest/user/login",
                  ["email", "password"]),
        _Endpoint("GET", BASE + "/rest/user/whoami", []),
    ]
    asyncio.run(scanner._check_header_reflection(
        _Session(app), endpoints, endpoints[0], dict(_IDENT)))
    return scanner


def _run_upload(app):
    scanner = _scanner()
    endpoints = [_Endpoint("POST", BASE + "/file-upload", [])]
    asyncio.run(scanner._check_upload(
        _Session(app), endpoints, dict(_IDENT)))
    return scanner


def test_family_sweep_json_decoded_and_cleanup_verified():
    app = _HeaderApp()
    scanner = _run_header(app)
    hits = [f for f in scanner._findings
            if "forwarding-header" in f.title.lower()]
    assert hits, [f.title for f in scanner._findings]
    hit = hits[0]
    # JSON identity record, no HTML rendering proof: honest LIKELY.
    assert hit.confidence == "LIKELY"
    proof = hit.metadata["proof"]["response"]
    assert "iframe-javascript" in proof["families_survived"], proof
    assert proof["trusted_headers"] == ["True-Client-IP"], proof
    assert proof["cleanup_verified"] is True, proof
    assert app.last_ip == "127.0.0.1"
    assert not scanner._residue_ledger


def test_header_hardened_silent():
    app = _HeaderApp(hardened=True)
    scanner = _run_header(app)
    assert not [f for f in scanner._findings
                if "forwarding-header" in f.title.lower()]
    assert app.last_ip == "127.0.0.1"


def test_header_sticky_cleanup_reported_as_residue():
    app = _HeaderApp(sticky=True)
    scanner = _run_header(app)
    hits = [f for f in scanner._findings
            if "forwarding-header" in f.title.lower()]
    assert hits
    proof = hits[0].metadata["proof"]["response"]
    assert proof["cleanup_verified"] is False, proof
    assert scanner._residue_ledger, "unverified cleanup must ledger"
    assert "wrhdr" in app.last_ip  # canary really did persist


def test_svg_part_ctype_and_auth_retrieval_verified():
    app = _SvgApp()
    scanner = _run_upload(app)
    hits = [f for f in scanner._findings if "svg" in f.title.lower()]
    assert hits, [f.title for f in scanner._findings]
    assert hits[0].confidence == "VERIFIED", hits[0].title
    proof = hits[0].metadata["proof"]["response"]
    assert proof["retrieved_content_type"] == "image/svg+xml"
    assert proof["retrieval_auth"] is True, proof


def test_svg_hardened_silent():
    app = _SvgApp(hardened=True)
    scanner = _run_upload(app)
    assert not [f for f in scanner._findings
                if "svg" in f.title.lower()]
