"""Wave21 slice 2: stateful cart differential, twin fixture.

Vulnerable cart persists negative/zero/huge quantity and a tampered
price field; patched twin validates quantity and ignores price
(0 findings). Echo-only twin downgrades to POSSIBLE. Local only;
checkout/order/payment paths must never be touched and the own item
must be deleted afterwards.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse

import pytest

from app.models import Finding, RipReport, RipperSettings, ScanResult, Severity
from app.scanners.business import BusinessLogicScanner
from app.scanners.cart_stateful import derive_surface


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Handler(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    mode = "vuln"          # vuln | patched | echo
    item = None
    forbidden_hits: list = []
    adds = 0

    def log_message(self, *args):
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _params(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "ignore") if n else ""
        try:
            return json.loads(raw) if raw.strip() else {}
        except ValueError:
            return {}

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        self._handle(self._params())

    def do_PUT(self):
        self._handle(self._params())

    def do_DELETE(self):
        self._handle({})

    def _handle(self, params):
        path = urllib.parse.urlparse(self.path).path
        with _Handler.lock:
            if any(x in path for x in ("checkout", "order", "payment", "coupon")):
                _Handler.forbidden_hits.append(path)
                return self._send(200, {"ok": True})
            if path == "/rest/user/login":
                return self._send(200, {"authentication": {
                    "bid": 7, "token": "fixture-token"}})
            if path == "/api/Products":
                return self._send(200, {"data": [
                    {"id": 1, "name": "Widget", "price": 10.0}]})
            if path == "/api/BasketItems" and self.command == "POST":
                _Handler.adds += 1
                _Handler.item = {"id": 101, "ProductId": params.get("ProductId"),
                                 "BasketId": params.get("BasketId"),
                                 "quantity": params.get("quantity", 1),
                                 "price": 10.0}
                return self._send(201, {"data": dict(_Handler.item)})
            if path.startswith("/api/BasketItems/"):
                item = _Handler.item
                if item is None or path.rsplit("/", 1)[-1] != str(item["id"]):
                    return self._send(404, {"error": "not found"})
                if self.command == "GET":
                    return self._send(200, {"data": dict(item)})
                if self.command == "DELETE":
                    _Handler.item = None
                    return self._send(200, {"ok": True})
                qty = params.get("quantity", item["quantity"])
                if _Handler.mode == "patched" and not (
                        isinstance(qty, int) and 1 <= qty <= 10):
                    return self._send(400, {"error": "invalid quantity"})
                if _Handler.mode == "echo" and qty < 0:
                    echo = dict(item, quantity=qty)
                    return self._send(200, {"data": echo})  # not persisted
                item["quantity"] = qty
                if _Handler.mode == "vuln" and "price" in params:
                    item["price"] = params["price"]
                return self._send(200, {"data": dict(item)})
            if path == "/rest/basket/7":
                products = []
                if _Handler.item is not None:
                    products = [{"id": 1, "price": 10.0,
                                 "BasketItem": dict(_Handler.item)}]
                return self._send(200, {"data": {"id": 7, "Products": products}})
            return self._send(404, {"error": "not found"})


@pytest.fixture()
def server():
    srv = _Server(("127.0.0.1", 0), _Handler)
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    with _Handler.lock:
        _Handler.item, _Handler.forbidden_hits, _Handler.adds = None, [], 0
    yield base
    srv.shutdown(); srv.server_close(); t.join(timeout=2.0)


def _scan(base, mode, **kw):
    with _Handler.lock:
        _Handler.mode = mode
    urls = [f"{base}/api/BasketItems", f"{base}/api/BasketItems/{{id}}",
            f"{base}/rest/basket/{{id}}", f"{base}/api/Products",
            f"{base}/rest/basket/{{id}}/checkout",
            f"{base}/rest/basket/{{id}}/coupon/{{id}}"]
    report = RipReport(url=base)
    report.scan_results = [ScanResult(scanner_name="endpoints", findings=[
        Finding(severity=Severity.INFO, category="endpoints", title=u,
                description="", url=u, metadata={"method": "GET"})
        for u in urls])]
    cfg = dict(authorized=True, auto_auth_flow=True)
    cfg.update(kw)
    settings = RipperSettings(
        url=base, delay=0.0, timeout=10,
        auth_token="fixture-token",
        auth_login_url=f"{base}/rest/user/login",
        auth_test_username="disp@example.test",
        auth_test_password="fixture-password",
        auto_auth_login_params=["email", "password"], **cfg)
    scanner = BusinessLogicScanner(report, settings)
    scanner._recon = report
    return scanner.scan()


def _cart_findings(result):
    return [f for f in result.findings if f.category == "business_logic"]


def test_vulnerable_cart_verified_and_cleaned_up(server):
    result = _scan(server, "vuln")
    findings = _cart_findings(result)
    by_probe = {f.metadata.get("probe_value"): f for f in findings
                if f.metadata.get("check_id") == "cart_quantity_persisted"}
    assert set(by_probe) == {-1, 0, 1.5, 999999}
    assert all(f.confidence == "VERIFIED" for f in by_probe.values())
    price = [f for f in findings
             if f.metadata.get("check_id") == "cart_price_field_persisted"]
    assert len(price) == 1 and price[0].confidence == "VERIFIED"
    with _Handler.lock:
        assert _Handler.item is None          # own item deleted
        assert _Handler.forbidden_hits == []  # checkout never touched
    blob = json.dumps([f.evidence + f.description for f in findings])
    assert "fixture-password" not in blob and "fixture-token" not in blob


def test_patched_cart_zero_false_positives(server):
    result = _scan(server, "patched")
    assert _cart_findings(result) == []
    with _Handler.lock:
        assert _Handler.item is None
        assert _Handler.forbidden_hits == []


def test_echo_only_is_possible_not_verified(server):
    result = _scan(server, "echo")
    findings = _cart_findings(result)
    neg = [f for f in findings if f.metadata.get("probe_value") == -1]
    assert len(neg) == 1 and neg[0].confidence == "POSSIBLE"


def test_gate_requires_authorized_and_disposable(server):
    _scan(server, "vuln", authorized=False)
    with _Handler.lock:
        assert _Handler.adds == 0
    _scan(server, "vuln", auto_auth_flow=False)
    with _Handler.lock:
        assert _Handler.adds == 0


def test_derive_surface_rejects_checkout_and_coupon_templates():
    class C:
        def __init__(self, url):
            self.url, self.params = url, {}
    surf = derive_surface([
        C("http://x/rest/basket/{id}/checkout"),
        C("http://x/rest/basket/{id}/coupon/{id}"),
        C("http://x/api/BasketItems"),
        C("http://x/rest/basket/{id}"),
    ])
    assert surf.item_collection == "http://x/api/BasketItems"
    assert surf.item_template == "http://x/api/BasketItems/{id}"
    assert surf.basket_template == "http://x/rest/basket/{id}"
