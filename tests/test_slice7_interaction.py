"""Slice 7: interaction scanners consume discovery metadata.

Reproduces the four ground-truth misses from RETEST3.md with local
fixtures: SSRF /fetch (inferred url param), header bypass /api/admin
(discovered 403, cap flooded by pages), negative qty /checkout
(discovered endpoint, no form), mass assignment /profile (allowed
methods / form method), plus vulns not fuzzing response JSON keys.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse
import urllib.request

import pytest

from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)
from app.scanners.access import AccessScanner
from app.scanners.business import BusinessLogicScanner
from app.scanners.vulns import VulnScanner


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Handler(http.server.BaseHTTPRequestHandler):
    hits: list = []
    lock = threading.Lock()
    profile_role = "user"

    def log_message(self, format, *args):
        pass

    def _send(self, status, body, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b)

    def _handle(self):
        parsed = urllib.parse.urlparse(self.path)
        path, q = parsed.path, urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="ignore") if length else ""
        form = urllib.parse.parse_qs(raw)
        with _Handler.lock:
            _Handler.hits.append((self.command, path, raw))
        if path == "/api/admin":
            if self.headers.get("X-Forwarded-For") == "127.0.0.1":
                self._send(200, '{"admin": true, "users": 2}')
            else:
                self._send(403, '{"error": "forbidden"}')
        elif path == "/fetch":
            dest = (q.get("url") or form.get("url") or [""])[0]
            if dest.startswith("http://127.0.0.1"):
                try:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(dest, timeout=3) as r:
                        self._send(200, r.read()[:500], "text/plain")
                except Exception as e:
                    self._send(502, f"fetch error {e}", "text/plain")
            else:
                self._send(400, "blocked", "text/plain")
        elif path == "/checkout":
            coupon = (form.get("coupon") or q.get("coupon") or [""])[0]
            qty = int((form.get("qty") or q.get("qty") or ["1"])[0] or 1)
            total = 10 * qty - (10 if coupon == "SAVE10" else 0)
            self._send(200, json.dumps({"total": total, "coupon_reused_ok": bool(coupon)}))
        elif path == "/profile":
            if self.command in ("POST", "PUT", "PATCH"):
                role = (form.get("role") or ["user"])[0]
                if role == "admin":
                    _Handler.profile_role = "admin"
                self._send(200, json.dumps({"updated": True, "role": role}))
            else:
                self._send(200, json.dumps({"name": "tester", "role": _Handler.profile_role}))
        else:
            self._send(200, "<html>page</html>", "text/html")

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle


@pytest.fixture(scope="module")
def server():
    srv = _ThreadedServer(("127.0.0.1", 0), _Handler)
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield base
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=2.0)


def _recon(server, findings):
    recon = ReconReport(url=server)
    recon.scan_results = [ScanResult(scanner_name="endpoints", findings=findings)]
    return recon


def _finding(server, path, category="endpoints", **meta):
    return Finding(severity=Severity.INFO, category=category, title=path,
                   description="", url=f"{server}{path}", metadata=meta)


def test_access_consumes_discovery_metadata(server):
    settings = RipperSettings(url=server, delay=0.0, timeout=10)
    report = RipReport(url=server)
    # Flood pages so the old first-20 cap would never reach /api/admin.
    report.pages = [f"{server}/page{i}" for i in range(30)]
    scanner = AccessScanner(report, settings)
    scanner._recon = _recon(server, [
        _finding(server, "/fetch", params=["url"], inferred_params=["url"],
                 param_sources={"url": "inferred"}),
        _finding(server, "/api/admin", category="paths", status_code=403,
                 json_keys=["error"]),
    ])
    result = scanner.scan()
    titles = [f.title for f in result.findings]
    assert any("SSRF" in t and "/fetch" in t for t in titles), titles
    assert any("Forwarding-header" in t and "/api/admin" in t for t in titles), titles
    assert all(f.confidence == "VERIFIED" for f in result.findings)


def test_business_consumes_discovery_metadata(server):
    _Handler.profile_role = "user"
    with _Handler.lock:
        _Handler.hits = []
    settings = RipperSettings(url=server, delay=0.0, timeout=10,
                              auth_cookie="session=abc123")
    report = RipReport(url=server)
    report.pages = [f"{server}/user{i}" for i in range(30)]
    scanner = BusinessLogicScanner(report, settings)
    scanner._recon = _recon(server, [
        # Discovered checkout, only response JSON keys known: qty is
        # hypothesized, coupon code is never guessed.
        _finding(server, "/checkout", category="paths", status_code=200,
                 params=["total", "coupon_reused_ok"],
                 param_sources={"total": "json_response",
                                "coupon_reused_ok": "json_response"},
                 json_keys=["total", "coupon_reused_ok"]),
        _finding(server, "/profile", allowed_methods=["GET", "POST"],
                 json_keys=["updated", "role"]),
    ])
    result = scanner.scan()
    by_path = {}
    for f in result.findings:
        by_path.setdefault(f.url.replace(server, ""), []).append(f)
    neg = [f for f in by_path.get("/checkout", []) if "qty" in f.title]
    assert neg and neg[0].confidence == "VERIFIED", by_path
    assert not any("Coupon" in f.title for f in result.findings)
    mass = by_path.get("/profile", [])
    assert mass and mass[0].confidence == "VERIFIED", by_path
    with _Handler.lock:
        methods = {(m, p) for m, p, _ in _Handler.hits}
    assert ("POST", "/checkout") in methods
    assert ("POST", "/profile") in methods  # allowed_methods verb, not PATCH


def test_business_form_metadata_empty_coupon_still_negative_qty(server):
    settings = RipperSettings(url=server, delay=0.0, timeout=10)
    report = RipReport(url=server)
    scanner = BusinessLogicScanner(report, settings)
    scanner._recon = _recon(server, [
        _finding(server, "/checkout", forms=[{
            "action": f"{server}/checkout", "path": "/checkout",
            "method": "POST",
            "fields": [
                {"name": "coupon", "type": "text", "value": ""},
                {"name": "qty", "type": "number", "value": "1"},
            ],
        }]),
    ])
    result = scanner.scan()
    assert any("qty" in f.title and f.confidence == "VERIFIED"
               for f in result.findings), [f.title for f in result.findings]
    assert not any("Coupon" in f.title for f in result.findings)


def test_vulns_does_not_fuzz_response_json_keys(server):
    settings = RipperSettings(url=server, delay=0.0, timeout=10)
    report = RipReport(url=server)
    scanner = VulnScanner(report, settings)
    scanner._recon = _recon(server, [
        _finding(server, "/checkout", category="paths",
                 params=["total", "coupon_reused_ok", "qty"],
                 param_sources={"total": "json_response",
                                "coupon_reused_ok": "json_response",
                                "qty": "form"},
                 json_keys=["total", "coupon_reused_ok"]),
    ])
    targets = scanner._collect_targets()
    params = {t["param"] for t in targets if t["base_url"].endswith("/checkout")}
    assert params == {"qty"}, targets
