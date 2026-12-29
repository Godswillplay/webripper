"""
Tests for Slice 5: endpoint discovery, soft-404 SPA baseline filtering,
downstream scanner wiring, and report-quality fixes (local fixtures only).
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import time
import uuid
from unittest.mock import patch

import pytest

from app.models import (
    Confidence,
    FileResult,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.scanners.bola import (
    BOLAScanner,
    ReplayResponse,
    evaluate_differential_response,
)
from app.scanners.cors import CORSScanner
from app.scanners.endpoints import EndpointScanner
from app.scanners.forms import FormScanner
from app.scanners.paths import PathScanner
from app.scanners.secrets import SecretScanner
from app.scanners.vulns import VulnScanner
from app.wordlists.paths import BUILTIN_PATHS, COMMON_ENDPOINT_PATHS


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_server(handler_cls):
    server = _ThreadedServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _stop_server(server):
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# 1. JS route extraction (fetch / axios / XHR / path literals)
# ---------------------------------------------------------------------------

def test_endpoint_scanner_extracts_js_fetch_axios_xhr_and_literals(tmp_path):
    js_file = tmp_path / "app.js"
    js_file.write_text(
        """
        fetch('/api/data');
        fetch('/fetch', { headers: { 'X-Custom': '1' }, method: 'POST' });
        fetch('/api/no-method', { headers: { 'Accept': 'application/json' } });
        axios.post('/checkout', { items: [] });
        axios({ url: '/profile', method: 'PUT' });
        axios.get('account/me');
        const xhr = new XMLHttpRequest();
        xhr.open('DELETE', '/api/users/42', true);
        req.open('GET', '/backup');
        const settingsPath = "/settings";
        const exportRoute = "/internal/export";
        const img = "/assets/img/logo.png";
        const bundle = "/static/js/vendor.js";
        const style = "/theme/main.css";
        const dateStr = "/2026/01/15";
        """,
        encoding="utf-8",
    )
    report = RipReport(url="https://example.test")
    report.files.append(
        FileResult(
            url="https://example.test/app.js",
            local_path=str(js_file),
            content_type="application/javascript",
        )
    )
    res = EndpointScanner(report, RipperSettings(url="https://example.test")).scan()

    by_title_methods = {}
    for f in res.findings:
        by_title_methods.setdefault(f.title, set()).add(f.metadata.get("method"))

    assert "GET" in by_title_methods.get("/api/data", set())
    assert by_title_methods.get("/fetch") == {"POST"}
    assert by_title_methods.get("/api/no-method") == {"GET"}
    assert "POST" in by_title_methods.get("/checkout", set())
    assert "PUT" in by_title_methods.get("/profile", set())
    assert "GET" in by_title_methods.get("/account/me", set())
    assert "DELETE" in by_title_methods.get("/api/users/42", set())
    assert "GET" in by_title_methods.get("/backup", set())
    assert "/settings" in by_title_methods
    assert "/internal/export" in by_title_methods

    # Static assets and date strings must not be emitted as routes
    assert "/assets/img/logo.png" not in by_title_methods
    assert "/static/js/vendor.js" not in by_title_methods
    assert "/theme/main.css" not in by_title_methods
    assert "/2026/01/15" not in by_title_methods


# ---------------------------------------------------------------------------
# 2. HTML form actions + inline scripts
# ---------------------------------------------------------------------------

def test_endpoint_scanner_extracts_html_forms_and_inline_scripts(tmp_path):
    html_file = tmp_path / "index.html"
    html_file.write_text(
        """<!doctype html>
        <html>
          <head>
            <link rel="stylesheet" href="/static/site.css">
            <script>fetch('/api/data');</script>
          </head>
          <body>
            <img src="/img/banner.png">
            <form action="/checkout" method="POST">
              <input type="text" name="item_id">
              <input type="hidden" name="total" value="10">
              <button type="submit">Pay</button>
              <button type="submit" formaction="/checkout/express" formmethod="POST">Express</button>
            </form>
            <form action="/search" method="GET">
              <input type="search" name="q">
            </form>
            <form action="https://external.evil.test/steal" method="POST">
              <input name="secret">
            </form>
          </body>
        </html>""",
        encoding="utf-8",
    )
    report = RipReport(url="https://example.test")
    report.files.append(
        FileResult(
            url="https://example.test/",
            local_path=str(html_file),
            content_type="text/html",
        )
    )
    res = EndpointScanner(
        report, RipperSettings(url="https://example.test", same_origin_only=True)
    ).scan()

    by_title = {f.title: f for f in res.findings}
    assert "/api/data" in by_title
    assert "/checkout" in by_title
    assert by_title["/checkout"].metadata["method"] == "POST"
    assert set(by_title["/checkout"].metadata["params"]) >= {"item_id", "total"}

    assert "/checkout/express" in by_title
    assert by_title["/checkout/express"].metadata["method"] == "POST"

    assert "/search" in by_title
    assert by_title["/search"].metadata["method"] == "GET"
    assert "q" in by_title["/search"].metadata["params"]

    # Static assets and out-of-scope form action excluded
    assert "/static/site.css" not in by_title
    assert "/img/banner.png" not in by_title
    assert not any("external.evil.test" in t for t in by_title)


# ---------------------------------------------------------------------------
# 3. OpenAPI JSON & YAML route extraction
# ---------------------------------------------------------------------------

def test_endpoint_scanner_extracts_openapi_json_and_yaml(tmp_path):
    openapi_json = tmp_path / "openapi.json"
    openapi_json.write_text(
        json.dumps({
            "openapi": "3.0.3",
            "servers": [{"url": "/v1"}],
            "paths": {
                "/users": {
                    "get": {
                        "parameters": [{"name": "limit", "in": "query"}],
                    },
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/NewUser"}
                                }
                            }
                        }
                    },
                },
                "/orders/{id}": {
                    "get": {
                        "parameters": [{"name": "id", "in": "path"}],
                    }
                },
            },
            "components": {
                "schemas": {
                    "NewUser": {
                        "type": "object",
                        "properties": {
                            "email": {"type": "string"},
                            "role": {"type": "string"},
                        },
                    }
                }
            },
        }),
        encoding="utf-8",
    )

    openapi_yaml = tmp_path / "openapi.yaml"
    openapi_yaml.write_text(
        """
openapi: 3.0.1
info:
  title: Fixture API
  version: "1.0"
paths:
  /fetch:
    get:
      parameters:
        - name: url
          in: query
  /profile:
    patch:
      parameters:
        - name: display_name
          in: query
""",
        encoding="utf-8",
    )

    report = RipReport(url="https://example.test")
    report.files.extend([
        FileResult(url="https://example.test/openapi.json", local_path=str(openapi_json), content_type="application/json"),
        FileResult(url="https://example.test/openapi.yaml", local_path=str(openapi_yaml), content_type="application/yaml"),
    ])
    res = EndpointScanner(report, RipperSettings(url="https://example.test")).scan()

    found = {}
    for f in res.findings:
        found.setdefault(f.title, []).append(f)

    assert "/v1/users" in found
    assert {f.metadata["method"] for f in found["/v1/users"]} == {"GET", "POST"}
    user_params = set()
    for f in found["/v1/users"]:
        user_params.update(f.metadata.get("params", []))
    assert {"limit", "email", "role"} <= user_params

    assert "/v1/orders/{id}" in found
    assert "/fetch" in found and found["/fetch"][0].metadata["method"] == "GET"
    assert "url" in found["/fetch"][0].metadata["params"]
    assert "/profile" in found and found["/profile"][0].metadata["method"] == "PATCH"


# ---------------------------------------------------------------------------
# 4. Common-path probe list + soft-404 SPA catch-all filtering
# ---------------------------------------------------------------------------

def test_common_endpoint_paths_present_in_builtin_wordlist():
    expected = {
        "/api", "/api/data", "/api/users", "/api/admin", "/api/admin/users",
        "/api/v1/admin", "/api/internal", "/fetch", "/checkout",
        "/profile", "/account", "/admin", "/backup", "/upload",
        "/search", "/login", "/register", "/settings", "/dashboard",
    }
    assert set(COMMON_ENDPOINT_PATHS) == expected
    assert expected <= set(BUILTIN_PATHS)


def test_path_scanner_and_endpoint_probe_filter_spa_soft_404():
    class _SPAHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send(self, body: bytes, content_type: str = "text/html", status: int = 200):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/api/data":
                self._send(b'{"items":[{"id":1,"name":"alpha"}]}', "application/json")
                return
            if path == "/api/users":
                self._send(b'[{"id":1,"email":"a@example.test"}]', "application/json")
                return
            if path == "/fetch":
                self._send(b'{"fetched":true,"status":"ok"}', "application/json")
                return
            if path == "/admin":
                self._send(b'{"admin":true,"users":3}', "application/json")
                return
            if path == "/checkout":
                self._send(
                    b"<!doctype html><html><head><title>Checkout</title></head>"
                    b"<body><h1>Complete Your Order</h1>"
                    b'<form action="/checkout" method="POST">'
                    b'<input name="item_id" value="1"><input name="total" value="50">'
                    b"<button>Submit Order</button></form></body></html>",
                    "text/html",
                )
                return
            if path == "/profile":
                self._send(
                    b"<!doctype html><html><head><title>User Profile</title></head>"
                    b"<body><h1>Account Profile Settings</h1>"
                    b"<section><p>Member since 2024</p><p>Plan: Standard</p></section></body></html>",
                    "text/html",
                )
                return
            # Short SPA catch-all shell (< 200 bytes) echoing path + random request id!
            req_id = uuid.uuid4().hex[:8]
            shell = (
                f'<!doctype html><html><head><title>MySPA</title></head>'
                f'<body data-req="{req_id}" data-path="{path}"><div id="root"></div></body></html>'
            ).encode("utf-8")
            self._send(shell, "text/html", status=200)

    server, base_url = _start_server(_SPAHandler)
    try:
        settings = RipperSettings(url=base_url, timeout=5, delay=0.0)
        with patch("app.scanners.paths.load_wordlist", return_value=list(COMMON_ENDPOINT_PATHS)):
            res = PathScanner(RipReport(url=base_url), settings).scan()

        found_paths = {f.title for f in res.findings}
        assert {"/api/data", "/api/users", "/fetch", "/admin", "/checkout", "/profile"} <= found_paths
        # Fake SPA catch-all routes must be filtered out
        for fake in ("/api", "/account", "/backup", "/upload", "/search", "/login", "/register", "/settings", "/dashboard"):
            assert fake not in found_paths, f"SPA soft-404 catch-all falsely reported {fake}"

        # Also verify EndpointScanner opt-in common-path probe reuses soft-404 detection
        ep_res = EndpointScanner(RipReport(url=base_url), settings, probe_common_paths=True).scan()
        ep_titles = {f.title for f in ep_res.findings}
        assert {"/api/data", "/api/users", "/fetch", "/admin", "/checkout", "/profile"} <= ep_titles
        assert "/backup" not in ep_titles
        assert "/register" not in ep_titles
    finally:
        _stop_server(server)


def test_path_scanner_respects_scope_and_rate_limit_delay():
    requests_ts = []

    class _PacingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            requests_ts.append(time.monotonic())
            body = b'{"ok":true}' if self.path == "/api/data" else b"Not found"
            status = 200 if self.path == "/api/data" else 404
            self.send_response(status)
            self.send_header("Content-Type", "application/json" if status == 200 else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base_url = _start_server(_PacingHandler)
    try:
        settings = RipperSettings(url=base_url, timeout=5, same_origin_only=True)
        # Mutate rate_limit_delay after construction to verify fallback works
        settings.delay = 0.0
        settings.rate_limit_delay = 0.05

        ps = PathScanner(RipReport(url=base_url), settings)
        assert ps._is_url_in_scope(f"{base_url}/api/data") is True
        assert ps._is_url_in_scope("http://evil.other.test/api/data") is False

        with patch("app.scanners.paths.load_wordlist", return_value=["/api/data", "/missing"]):
            res = ps.scan()

        assert any(f.title == "/api/data" for f in res.findings)
        assert len(requests_ts) >= 4  # baseline + home + 2 probes
        elapsed = requests_ts[-1] - requests_ts[0]
        assert elapsed >= 0.12
    finally:
        _stop_server(server)


# ---------------------------------------------------------------------------
# 5. Downstream scanner wiring (CORS, BOLA, VulnScanner, FormScanner)
# ---------------------------------------------------------------------------

def test_downstream_scanners_consume_endpoints_paths_js_forms_and_openapi(tmp_path):
    base_url = "http://127.0.0.1:9999"
    js_file = tmp_path / "client.js"
    js_file.write_text('fetch("/fetch"); axios.post("/checkout"); xhr.open("GET", "/profile");', encoding="utf-8")

    report = RipReport(
        url=base_url,
        files=[FileResult(url=f"{base_url}/client.js", local_path=str(js_file), content_type="application/javascript")],
        captured_requests=[
            {"url": f"{base_url}/api/cart", "method": "POST", "post_data": '{"unit_price": 10}'},
        ],
    )
    settings = RipperSettings(url=base_url, same_origin_only=True)

    path_sr = ScanResult(
        scanner_name="paths",
        findings=[
            Finding(
                severity=Severity.LOW,
                category="paths",
                title="/api/data",
                description="Discovered path",
                url=f"{base_url}/api/data",
                metadata={"status_code": 200, "content_type": "application/json"},
            ),
            Finding(
                severity=Severity.LOW,
                category="paths",
                title="/search?q=hello",
                description="Discovered path",
                url=f"{base_url}/search?q=hello",
                metadata={"status_code": 200, "content_type": "text/html"},
            ),
            Finding(
                severity=Severity.HIGH,
                category="paths",
                title="/admin",
                description="Admin endpoint",
                url=f"{base_url}/admin",
                metadata={"status_code": 200, "content_type": "application/json"},
            ),
        ],
    )
    ep_sr = ScanResult(
        scanner_name="endpoints",
        findings=[
            Finding(
                severity=Severity.INFO,
                category="endpoints",
                title="/checkout",
                description="Form action",
                url=f"{base_url}/checkout",
                metadata={"method": "POST", "full_url": f"{base_url}/checkout", "params": ["item_id", "price"]},
            ),
        ],
    )
    recon = ReconReport(url=base_url, scan_results=[path_sr, ep_sr])

    # CORS consumes both endpoints and paths (and standalone JS extraction)
    cors_urls = CORSScanner(report, settings, recon=recon)._collect_urls_to_test(base_url, base_url)
    assert f"{base_url}/api/data" in cors_urls
    assert f"{base_url}/checkout" in cors_urls
    assert f"{base_url}/admin" in cors_urls
    assert f"{base_url}/fetch" in cors_urls
    assert f"{base_url}/profile" in cors_urls

    # VulnScanner consumes both paths query params and endpoint metadata params
    vuln_targets = VulnScanner(report, settings, recon=recon)._collect_targets()
    vuln_keys = {(t["base_url"], t["param"], t["method"]) for t in vuln_targets}
    assert (f"{base_url}/search", "q", "GET") in vuln_keys
    assert (f"{base_url}/checkout", "price", "POST") in vuln_keys

    # FormScanner consumes sensitive client-supplied fields from captured_requests and recon metadata
    form_res = FormScanner(report, settings, recon=recon).scan()
    form_fields = {f.metadata.get("field_name") for f in form_res.findings}
    assert "unit_price" in form_fields
    assert "price" in form_fields


def test_bola_scanner_consumes_paths_findings():
    hit_paths = []

    class _BOLAHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            hit_paths.append(self.path)
            auth = self.headers.get("Authorization", "")
            if self.path == "/admin":
                if "tok_a" in auth or "tok_b" in auth:
                    body = b'{"admin_panel":true,"users":["alice","bob"]}'
                    self.send_response(200)
                else:
                    body = b'{"error":"auth required"}'
                    self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server, base_url = _start_server(_BOLAHandler)
    try:
        settings = RipperSettings(
            url=base_url,
            identity_a_token="tok_a",
            identity_b_token="tok_b",
            timeout=5,
            delay=0.0,
        )
        recon = ReconReport(
            url=base_url,
            scan_results=[
                ScanResult(
                    scanner_name="paths",
                    findings=[
                        Finding(
                            severity=Severity.HIGH,
                            category="paths",
                            title="/admin",
                            description="Discovered admin endpoint",
                            url=f"{base_url}/admin",
                            metadata={"status_code": 200},
                        )
                    ],
                )
            ],
        )
        res = BOLAScanner(RipReport(url=base_url), settings, recon=recon).scan()
        assert "/admin" in hit_paths
        assert any(f.category == "bfla" and f.confidence == "VERIFIED" for f in res.findings)
    finally:
        _stop_server(server)


# ---------------------------------------------------------------------------
# 6. Report-quality fixes: Missing Authentication & Hardcoded API Key
# ---------------------------------------------------------------------------

def test_public_page_not_flagged_missing_authentication_verified():
    # Public HTML page returning identical 200 to Identity A and Anonymous
    resp_html = ReplayResponse(
        status=200,
        headers={"content-type": "text/html"},
        body="<html><body><h1>Widget Catalog</h1><p>Buy widgets online</p></body></html>",
    )
    is_vuln, cls, conf, _sev = evaluate_differential_response(
        resp_a=resp_html,
        resp_b=ReplayResponse(),
        resp_anon=resp_html,
        marker_a="",
        has_identity_b=False,
        url="http://127.0.0.1/products/1",
    )
    assert is_vuln is False
    assert cls == "PUBLIC_RESOURCE_NO_AUTH_EVIDENCE"
    assert conf == Confidence.INFO

    # Public JSON catalog item with no PII or auth headers
    resp_pub_json = ReplayResponse(
        status=200,
        headers={"content-type": "application/json"},
        body='{"id": 1, "name": "Widget", "price": 9.99}',
    )
    is_vuln, cls, conf, _sev = evaluate_differential_response(
        resp_a=resp_pub_json,
        resp_b=ReplayResponse(),
        resp_anon=resp_pub_json,
        marker_a="",
        has_identity_b=False,
        url="http://127.0.0.1/api/items/1",
    )
    assert is_vuln is False
    assert cls == "PUBLIC_RESOURCE_NO_AUTH_EVIDENCE"

    # Sensitive JSON without leaked tenant marker -> LIKELY, not VERIFIED
    resp_pii = ReplayResponse(
        status=200,
        headers={"content-type": "application/json"},
        body='{"id": 1, "email": "alice@example.test", "role": "user"}',
    )
    is_vuln, cls, conf, sev = evaluate_differential_response(
        resp_a=resp_pii,
        resp_b=ReplayResponse(),
        resp_anon=resp_pii,
        marker_a="",
        has_identity_b=False,
        url="http://127.0.0.1/api/users/1",
    )
    assert is_vuln is True
    assert conf == Confidence.LIKELY
    assert sev == Severity.HIGH

    # Private tenant marker leaked to Anonymous -> STILL VERIFIED CRITICAL
    resp_marker = ReplayResponse(
        status=200,
        headers={"content-type": "application/json"},
        body='{"id": 1, "owner": "tenant_alice_secret_marker"}',
    )
    is_vuln, cls, conf, sev = evaluate_differential_response(
        resp_a=resp_marker,
        resp_b=ReplayResponse(),
        resp_anon=resp_marker,
        marker_a="tenant_alice_secret_marker",
        has_identity_b=False,
        url="http://127.0.0.1/api/documents/1",
    )
    assert is_vuln is True
    assert cls == "MISSING_AUTHENTICATION_WITH_MARKER"
    assert conf == Confidence.VERIFIED
    assert sev == Severity.CRITICAL


def test_hardcoded_api_key_in_js_not_labelled_hardcoded_password(tmp_path):
    js_file = tmp_path / "config.js"
    js_file.write_text(
        "\n".join([
            'const apiKey = "k9f8e7d6c5b4a3928170z";',
            'const api_key = "ak_live_9876543210abcdef";',
            'const headers = { "api-key": "custom-header-key-9911" };',
            'const auth_token = "tok_9f8a7b6c5d4e3f2a1b0c";',
            'const placeholder_cfg = { api_key: "placeholder" };',
            'const password = "SuperRealPassword99!";',
        ]),
        encoding="utf-8",
    )
    report = RipReport(url="https://example.test")
    report.files.append(
        FileResult(
            url="https://example.test/config.js",
            local_path=str(js_file),
            content_type="application/javascript",
        )
    )
    res = SecretScanner(report, RipperSettings(url="https://example.test")).scan()

    api_key_findings = [f for f in res.findings if f.title == "Hardcoded API Key"]
    token_findings = [f for f in res.findings if f.title == "Hardcoded Auth Token"]
    password_findings = [f for f in res.findings if f.title == "Hardcoded Password"]

    assert len(api_key_findings) == 3
    assert all(f.metadata.get("secret") for f in api_key_findings)
    assert not any("placeholder" in f.evidence.lower() for f in api_key_findings)

    assert len(token_findings) == 1
    assert token_findings[0].metadata.get("secret") == "tok_9f8a7b6c5d4e3f2a1b0c"

    assert len(password_findings) == 1
    assert "SuperRealPassword99!" in password_findings[0].evidence
