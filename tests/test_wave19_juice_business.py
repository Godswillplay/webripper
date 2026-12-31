"""Wave19: client-supplied price/total tampering differential (local fixture).

Baseline + repeat-baseline control + tampered probe + restore control.
VERIFIED only when the tampered total collapses while both controls hold
the baseline; unstable controls suppress the finding entirely.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse
import uuid

import pytest

from app.models import RipReport, RipperSettings
from app.scanners.business import BusinessLogicScanner


class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _H(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    state: dict = {}

    def log_message(self, *a):
        pass

    def _send(self, status, payload, sid=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if sid:
            self.send_header("Set-Cookie", f"sid={sid}; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
        try:
            params = json.loads(raw) if raw.strip().startswith("{") else {}
        except ValueError:
            params = {}
        path = urllib.parse.urlparse(self.path).path
        cookie = self.headers.get("Cookie") or ""
        sid = next((p.strip()[4:] for p in cookie.split(";")
                    if p.strip().startswith("sid=")), None)
        new = None
        if not sid:
            sid, new = uuid.uuid4().hex, None
            new = sid
        with _H.lock:
            st = _H.state.setdefault(sid, {"n": 0, "latched": False})
            st["n"] += 1
            qty = float(params.get("quantity", 1) or 1)
            if path == "/api/cart/price-trust":      # bug: trusts client price
                total = float(params.get("price", 50)) * qty
            elif path == "/api/cart/price-server":   # safe: catalogue price
                total = 50.0 * qty
            elif path == "/api/cart/total-trust":    # bug: trusts client total
                total = float(params.get("total", 100))
            elif path == "/api/cart/price-drift":    # total falls every call
                total = 100.0 - 10.0 * (st["n"] - 1)
            elif path == "/api/cart/price-latch":    # drop never restores
                if float(params.get("price", 50)) < 50:
                    st["latched"] = True
                total = 1.0 if st["latched"] else 100.0
            elif path == "/api/products/search":     # price is a filter, not a charge
                total = float(params.get("price", 50))
            else:
                self._send(404, {"error": "nf"}, new)
                return
            self._send(200, {"total": total}, new)


@pytest.fixture(scope="module")
def server():
    srv = _Srv(("127.0.0.1", 0), _H)
    host, port = srv.server_address
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://{host}:{port}"
    srv.shutdown(); srv.server_close(); t.join(timeout=2.0)


def _scan(server, captured):
    settings = RipperSettings(url=server, delay=0.0, timeout=10)
    report = RipReport(url=server)
    report.captured_requests = captured
    return BusinessLogicScanner(report, settings).scan()


def _req(server, path, body):
    return {"method": "POST", "url": f"{server}{path}",
            "post_data": json.dumps(body)}


def _tamper_findings(result, server):
    return {f.url.replace(server, ""): f for f in result.findings
            if (f.metadata.get("proof") or {}).get("validator")
            == "business_price_tamper"}


def test_price_and_total_tamper_verified_server_priced_clean(server):
    result = _scan(server, [
        _req(server, "/api/cart/price-trust", {"price": 50, "quantity": 2}),
        _req(server, "/api/cart/price-server", {"price": 50, "quantity": 2}),
        _req(server, "/api/cart/total-trust", {"total": 100, "quantity": 1}),
        _req(server, "/api/products/search", {"price": 50}),
    ])
    assert "/api/products/search" not in _tamper_findings(result, server)
    by = _tamper_findings(result, server)
    assert "/api/cart/price-server" not in by
    f = by["/api/cart/price-trust"]
    assert f.confidence == "VERIFIED"
    resp = f.metadata["proof"]["response"]
    assert resp["baseline_total"] == 100.0
    assert resp["control_total"] == 100.0
    assert resp["restore_total"] == 100.0
    assert resp["probe_total"] <= 2.0
    assert by["/api/cart/total-trust"].confidence == "VERIFIED"


def test_unstable_control_suppresses_and_latch_downgrades(server):
    result = _scan(server, [
        _req(server, "/api/cart/price-drift", {"price": 50, "quantity": 1}),
        _req(server, "/api/cart/price-latch", {"price": 50, "quantity": 1}),
    ])
    by = _tamper_findings(result, server)
    assert "/api/cart/price-drift" not in by
    assert by["/api/cart/price-latch"].confidence == "POSSIBLE"
