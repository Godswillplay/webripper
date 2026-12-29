"""
Tests for Slice 2c access checks against local fixtures only.

Covers:
  - Forwarding-header trust: 403 -> 200 with differing body = VERIFIED
  - Stays 403 / 200 login page / baseline 200 = no finding
  - SSRF url-param: server fetches local canary = VERIFIED
  - Param that does not fetch / non-URL param = no finding
  - Scope guard excludes external candidates
"""

from __future__ import annotations

import http.server
import socketserver
import threading
import urllib.parse
import urllib.request

import pytest

from app.models import RipReport, RipperSettings, Severity
from app.scanners.access import AccessScanner, _body_clearly_differs


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _FixtureHandler(http.server.BaseHTTPRequestHandler):
    hits: list = []
    lock = threading.Lock()

    def log_message(self, format, *args):
        pass

    def _send(self, status, body: bytes, content_type="text/html"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        with _FixtureHandler.lock:
            _FixtureHandler.hits.append((path, dict(self.headers)))

        if path == "/admin-xff":
            if self.headers.get("X-Forwarded-For") == "127.0.0.1":
                self._send(200, b"<html>Admin panel: user management, audit logs, system settings</html>")
            else:
                self._send(403, b"<html>Forbidden</html>")
            return
        if path == "/admin-original":
            if self.headers.get("X-Original-URL") == "/admin-original":
                self._send(200, b"<html>Internal dashboard: billing records and tenant list</html>")
            else:
                self._send(401, b"<html>Unauthorized</html>")
            return
        if path == "/admin-hard":
            self._send(403, b"<html>Forbidden</html>")
            return
        if path == "/login-wall":
            if any(self.headers.get(h) for h in
                   ("X-Forwarded-For", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL")):
                self._send(200, b'<html>Please log in<form><input type="password" name="password"></form></html>')
            else:
                self._send(403, b"<html>Forbidden</html>")
            return
        if path == "/open":
            self._send(200, b"<html>Public page</html>")
            return
        if path == "/fetch":
            qs = urllib.parse.parse_qs(parsed.query)
            target = (qs.get("url") or [""])[0]
            if target:
                try:
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(target, timeout=5) as resp:
                        resp.read()
                except Exception:
                    pass
            self._send(200, b'{"fetched":true}', "application/json")
            return
        if path == "/fetch-safe":
            self._send(200, b'{"fetched":false}', "application/json")
            return
        if path == "/search":
            # Would fetch q= if asked; scanner must ignore non-URL params.
            qs = urllib.parse.parse_qs(parsed.query)
            target = (qs.get("q") or [""])[0]
            if target.startswith("http"):
                try:
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(target, timeout=5) as resp:
                        resp.read()
                except Exception:
                    pass
            self._send(200, b'{"results":[]}', "application/json")
            return
        self._send(200, b"<html>Home</html>")


@pytest.fixture(scope="module")
def server():
    srv = _ThreadedServer(("127.0.0.1", 0), _FixtureHandler)
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield base
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=2.0)


def _scan(server, pages):
    settings = RipperSettings(url=server, delay=0.0, timeout=10)
    report = RipReport(url=server)
    report.pages = pages
    return AccessScanner(report, settings).scan()


def test_forwarding_header_trust_verified_and_negatives(server):
    with _FixtureHandler.lock:
        _FixtureHandler.hits = []
    result = _scan(server, [
        f"{server}/admin-xff",
        f"{server}/admin-original",
        f"{server}/admin-hard",
        f"{server}/login-wall",
        f"{server}/open",
    ])
    by_path = {}
    for f in result.findings:
        by_path.setdefault(f.url.replace(server, ""), []).append(f)

    xff = by_path.get("/admin-xff", [])
    assert len(xff) == 1
    assert xff[0].confidence == "VERIFIED"
    assert xff[0].severity == Severity.HIGH
    assert xff[0].metadata["header"] == "X-Forwarded-For"
    assert xff[0].metadata["proof"]["response"]["baseline_status"] == 403

    orig = by_path.get("/admin-original", [])
    assert len(orig) == 1
    assert orig[0].confidence == "VERIFIED"
    assert orig[0].metadata["header"] == "X-Original-URL"

    # Negatives: stays 403, login-200, baseline 200
    assert "/admin-hard" not in by_path
    assert "/login-wall" not in by_path
    assert "/open" not in by_path

    # Baseline-200 endpoint must not receive header retries
    with _FixtureHandler.lock:
        open_hits = [h for p, h in _FixtureHandler.hits if p == "/open"]
    assert len(open_hits) == 1
    assert "X-Forwarded-For" not in open_hits[0]


def test_ssrf_canary_verified_and_negatives(server):
    result = _scan(server, [
        f"{server}/fetch?url=https://example.com/page",
        f"{server}/fetch-safe?url=https://example.com/page",
        f"{server}/search?q=hello",
    ])
    ssrf = [f for f in result.findings if "SSRF" in f.title]
    assert len(ssrf) == 1
    assert ssrf[0].url == f"{server}/fetch?url=https://example.com/page"
    assert ssrf[0].confidence == "VERIFIED"
    assert ssrf[0].metadata["parameter"] == "url"
    assert ssrf[0].metadata["proof"]["response"]["canary_hit"].startswith("/wrcanary/")
    # Probe pointed only at the local canary, never external/metadata
    assert "127.0.0.1" in ssrf[0].evidence
    assert "169.254" not in ssrf[0].evidence


def test_scope_guard_excludes_external(server):
    settings = RipperSettings(url=server, delay=0.0, timeout=10)
    report = RipReport(url=server)
    report.pages = [
        "https://example.com/admin-xff",
        f"{server}/admin-hard",
    ]
    scanner = AccessScanner(report, settings)
    candidates = scanner._collect_candidate_urls()
    assert all("example.com" not in u for u in candidates)
    assert f"{server}/admin-hard" in candidates


def test_body_differential_rules():
    assert _body_clearly_differs("Forbidden", "Admin panel with user list") is True
    assert _body_clearly_differs("Forbidden", "Forbidden") is False
    assert _body_clearly_differs("Forbidden", "") is False
    assert _body_clearly_differs(
        "Forbidden", 'Please log in <input type="password">'
    ) is False


def test_scan_access_setting_roundtrip():
    settings = RipperSettings(url="http://127.0.0.1")
    assert settings.scan_access is True
    assert settings.to_dict()["scan_access"] is True
