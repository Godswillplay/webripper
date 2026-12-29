"""
Tests for Slice 3 business-logic checks against local fixtures only.

Covers:
  - Coupon reuse stacking (equal drops) = VERIFIED; single-use = none
  - Negative quantity -> negative total = VERIFIED; validated qty = none
  - Mass assignment persisted = VERIFIED; echo-only = POSSIBLE;
    no configured session = skipped entirely
  - Order-completion endpoints are never submitted to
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
from app.scanners.business import BusinessLogicScanner, _extract_total


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Handler(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    carts: dict = {}       # session id -> {"discount": float}
    profiles: dict = {}    # session id -> dict
    completion_hits: list = []

    def log_message(self, format, *args):
        pass

    def _session(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("sid="):
                return part[4:], False
        return uuid.uuid4().hex, True

    def _send(self, status, payload, new_sid=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if new_sid:
            self.send_header("Set-Cookie", f"sid={new_sid}; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def _params(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
        if raw.strip().startswith("{"):
            try:
                return json.loads(raw)
            except ValueError:
                return {}
        return dict(urllib.parse.parse_qsl(raw, keep_blank_values=True))

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        self._handle(self._params())

    def do_PATCH(self):
        self._handle(self._params())

    def do_PUT(self):
        self._handle(self._params())

    def _handle(self, params):
        path = urllib.parse.urlparse(self.path).path
        sid, is_new = self._session()
        new_sid = sid if is_new else None
        with _Handler.lock:
            cart = _Handler.carts.setdefault(sid, {"discount": 0.0, "used": set()})
            profile = _Handler.profiles.setdefault(
                sid, {"role": "user", "is_admin": False, "verified": False})

            if "complete" in path or "place-order" in path:
                _Handler.completion_hits.append(path)
                self._send(200, {"total": 0}, new_sid)
                return

            if path == "/api/cart/coupon-stack":
                code = params.get("coupon_code")
                if code == "SAVE10":
                    cart["discount"] += 10.0  # bug: stacks every time
                self._send(200, {"total": 100.0 - cart["discount"]}, new_sid)
                return
            if path == "/api/cart/coupon-once":
                code = params.get("coupon_code")
                if code == "SAVE10" and code not in cart["used"]:
                    cart["used"].add(code)
                    cart["discount"] += 10.0
                self._send(200, {"total": 100.0 - cart["discount"]}, new_sid)
                return
            if path == "/api/cart/update":
                try:
                    qty = float(params.get("quantity", 1))
                except (TypeError, ValueError):
                    qty = 1
                self._send(200, {"total": 50.0 * qty}, new_sid)  # bug: no validation
                return
            if path == "/api/cart/update-safe":
                try:
                    qty = float(params.get("quantity", 1))
                except (TypeError, ValueError):
                    qty = 1
                if qty <= 0:
                    self._send(400, {"error": "invalid quantity"}, new_sid)
                    return
                self._send(200, {"total": 50.0 * qty}, new_sid)
                return
            if path == "/api/profile":
                if self.command == "GET":
                    self._send(200, dict(profile), new_sid)
                    return
                for k in ("role", "is_admin", "verified"):
                    if k in params:  # bug: mass assignment persists
                        v = params[k]
                        profile[k] = (v is True or str(v).lower() == "true") \
                            if k != "role" else v
                self._send(200, dict(profile), new_sid)
                return
            if path == "/api/account":
                if self.command == "GET":
                    self._send(200, {"role": "user", "is_admin": False}, new_sid)
                    return
                # Echoes input but does not persist.
                self._send(200, {"role": params.get("role", "user"),
                                 "is_admin": params.get("is_admin", False)}, new_sid)
                return
            if path == "/api/settings":
                if self.command == "GET":
                    self._send(200, {"role": "user", "is_admin": False}, new_sid)
                    return
                self._send(200, {"role": "user", "is_admin": False}, new_sid)
                return
            self._send(404, {"error": "not found"}, new_sid)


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


def _scan(server, captured, **settings_kw):
    settings = RipperSettings(url=server, delay=0.0, timeout=10, **settings_kw)
    report = RipReport(url=server)
    report.captured_requests = captured
    return BusinessLogicScanner(report, settings).scan()


def _req(server, path, body):
    return {"method": "POST", "url": f"{server}{path}",
            "post_data": json.dumps(body)}


def test_coupon_reuse_verified_and_single_use_clean(server):
    result = _scan(server, [
        _req(server, "/api/cart/coupon-stack", {"coupon_code": "SAVE10"}),
        _req(server, "/api/cart/coupon-once", {"coupon_code": "SAVE10"}),
    ])
    by_path = {f.url.replace(server, ""): f for f in result.findings}
    assert "/api/cart/coupon-once" not in by_path
    f = by_path["/api/cart/coupon-stack"]
    assert f.confidence == "VERIFIED"
    assert f.metadata["proof"]["response"]["totals"] == [100.0, 90.0, 80.0]


def test_negative_quantity_verified_and_validated_clean(server):
    result = _scan(server, [
        _req(server, "/api/cart/update", {"quantity": 2}),
        _req(server, "/api/cart/update-safe", {"quantity": 2}),
    ])
    by_path = {f.url.replace(server, ""): f for f in result.findings}
    assert "/api/cart/update-safe" not in by_path
    f = by_path["/api/cart/update"]
    assert f.confidence == "VERIFIED"
    assert f.metadata["proof"]["response"]["probe_total"] == -50.0


def test_mass_assignment_persisted_echo_and_clean(server):
    result = _scan(server, [
        {"method": "PATCH", "url": f"{server}/api/profile",
         "post_data": json.dumps({"name": "tester"})},
        {"method": "PATCH", "url": f"{server}/api/account",
         "post_data": json.dumps({"name": "tester"})},
        {"method": "PATCH", "url": f"{server}/api/settings",
         "post_data": json.dumps({"name": "tester"})},
    ], auth_cookie="session=tester")
    by_path = {f.url.replace(server, ""): f for f in result.findings}
    assert by_path["/api/profile"].confidence == "VERIFIED"
    assert by_path["/api/account"].confidence == "POSSIBLE"
    assert "/api/settings" not in by_path


def test_mass_assignment_skipped_without_session(server):
    result = _scan(server, [
        {"method": "PATCH", "url": f"{server}/api/profile",
         "post_data": json.dumps({"name": "tester"})},
    ])
    assert result.findings == []


def test_completion_endpoints_never_touched(server):
    with _Handler.lock:
        _Handler.completion_hits = []
    result = _scan(server, [
        _req(server, "/api/checkout/complete",
             {"coupon_code": "SAVE10", "quantity": 1}),
        _req(server, "/api/cart/place-order", {"quantity": 1}),
    ])
    assert result.findings == []
    with _Handler.lock:
        assert _Handler.completion_hits == []


def test_extract_total_variants():
    assert _extract_total('{"grand_total": 42.5, "total": 50}') == 42.5
    assert _extract_total('{"cart": {"total": 12}}') == 12.0
    assert _extract_total("<div>Total: $1,234.50</div>") == 1234.50
    assert _extract_total("<div>no numbers</div>") is None
