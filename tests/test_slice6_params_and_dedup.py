"""
Tests for Slice 6: parameter/form/JSON discovery, update-verb discovery,
admin API common-path probing, inferred parameter candidates, and cross-scanner
security-header/cookie deduplication (local fixtures only).
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import time
from unittest.mock import patch

from app.dedup import (
    deduplicate_header_cookie_findings,
    deduplicate_scan_results,
)
from app.models import (
    FileResult,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.scanners.bola import BOLAScanner, extract_admin_route_candidates, extract_object_id_candidates
from app.scanners.cookies import CookieScanner
from app.scanners.cors import CORSScanner
from app.scanners.endpoints import (
    EndpointScanner,
    extract_allowed_methods,
    extract_forms_from_html,
    extract_json_keys,
    extract_link_query_params,
    infer_params_for_path,
)
from app.scanners.forms import FormScanner
from app.scanners.headers import HeaderScanner
from app.scanners.paths import PathScanner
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
# 1. Form field extraction (name, type, action, method) & link query params
# ---------------------------------------------------------------------------

def test_extract_forms_and_link_query_params_with_scope_guard():
    html = """<!doctype html>
    <html>
      <body>
        <form action="/checkout" method="post">
          <input type="text" name="item_id" value="42">
          <input type="hidden" name="price" value="19.99" readonly>
          <input type="email" name="customer_email">
          <input type="text" name="disabled_note" disabled>
          <select name="shipping"><option value="std" selected>Standard</option></select>
          <textarea name="notes">hi</textarea>
          <button type="submit">Pay</button>
          <button type="submit" formaction="/checkout/express" formmethod="PATCH">Express</button>
        </form>
        <form action="https://external.evil.test/steal" method="POST">
          <input type="password" name="pw">
        </form>
        <a href="/product?id=7&ref=home">View Product</a>
        <a href="https://external.evil.test/track?uid=99">External Link</a>
      </body>
    </html>"""

    page_url = "http://127.0.0.1:8888/shop"
    same_origin = lambda u: u.startswith("http://127.0.0.1:8888")

    forms = extract_forms_from_html(html, page_url=page_url, is_in_scope_fn=same_origin)
    assert len(forms) == 2

    checkout_form = next(f for f in forms if f["path"] == "/checkout")
    assert checkout_form["action"] == "http://127.0.0.1:8888/checkout"
    assert checkout_form["method"] == "POST"
    fields_by_name = {fl["name"]: fl for fl in checkout_form["fields"]}
    assert fields_by_name["item_id"]["type"] == "text"
    assert fields_by_name["item_id"]["value"] == "42"
    assert fields_by_name["price"]["type"] == "hidden"
    assert fields_by_name["price"]["readonly"] is True
    assert fields_by_name["customer_email"]["type"] == "email"
    assert fields_by_name["disabled_note"]["disabled"] is True
    assert fields_by_name["shipping"]["type"] == "select"
    assert fields_by_name["shipping"]["value"] == "std"
    assert fields_by_name["notes"]["type"] == "textarea"

    express_form = next(f for f in forms if f["path"] == "/checkout/express")
    assert express_form["method"] == "PATCH"

    # Out-of-scope form action excluded
    assert not any("external.evil.test" in f["action"] for f in forms)

    # Link query parameters extracted & scoped
    links = extract_link_query_params(html, page_url=page_url, is_in_scope_fn=same_origin)
    assert len(links) == 1
    assert links[0]["path"] == "/product?id=7&ref=home"
    assert links[0]["params"] == {"id": "7", "ref": "home"}


# ---------------------------------------------------------------------------
# 2. JSON key extraction (bounded depth & count)
# ---------------------------------------------------------------------------

def test_extract_json_keys_nested_and_bounded():
    payload = {
        "order": {
            "id": 101,
            "total": 49.50,
            "items": [{"sku": "A1", "unit_price": 24.75}],
        },
        "user": {"email": "alice@example.test", "role": "user"},
    }
    keys = extract_json_keys(payload)
    assert {"order", "id", "total", "items", "sku", "unit_price", "user", "email", "role"} <= set(keys)

    # Bytes / string input also supported
    assert "api_key" in extract_json_keys(json.dumps([{"api_key": "x", "balance": 100}]).encode("utf-8"))

    # Max depth & max keys strictly enforced
    deep = {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}
    deep_keys = extract_json_keys(deep, max_depth=2)
    assert set(deep_keys) == {"a", "b", "c"}

    wide = {f"k{i}": i for i in range(100)}
    assert len(extract_json_keys(wide, max_keys=15)) == 15

    # Invalid JSON returns empty list
    assert extract_json_keys("<html>not json</html>") == []


def test_extract_allowed_methods_from_headers():
    verbs = extract_allowed_methods({
        "Allow": "GET, PUT, PATCH, OPTIONS",
        "Access-Control-Allow-Methods": "DELETE, *, BOGUS",
    })
    assert verbs == ["GET", "PUT", "PATCH", "OPTIONS", "DELETE"]


# ---------------------------------------------------------------------------
# 3. Parameter inference rules & marking as inferred
# ---------------------------------------------------------------------------

def test_infer_params_for_path_and_endpoint_marking(tmp_path):
    assert infer_params_for_path("/fetch") == ["url"]
    assert infer_params_for_path("/api/proxy") == ["url"]
    assert infer_params_for_path("/auth/redirect") == ["url"]
    assert infer_params_for_path("/oauth/callback") == ["url"]
    assert infer_params_for_path("/search") == ["q"]
    assert infer_params_for_path("/api/v1/search") == ["q"]
    assert infer_params_for_path("/item") == ["id"]
    assert infer_params_for_path("/products") == ["id"]
    assert infer_params_for_path("/about") == []

    js_file = tmp_path / "routes.js"
    js_file.write_text(
        """
        fetch('/fetch');
        fetch('/proxy');
        fetch('/redirect');
        fetch('/callback');
        fetch('/search');
        fetch('/search?q=existing');
        fetch('/product');
        fetch('/item');
        """,
        encoding="utf-8",
    )
    report = RipReport(url="http://127.0.0.1:9000")
    report.files.append(
        FileResult(
            url="http://127.0.0.1:9000/routes.js",
            local_path=str(js_file),
            content_type="application/javascript",
        )
    )
    res = EndpointScanner(report, RipperSettings(url="http://127.0.0.1:9000")).scan()
    by_title = {f.title: f for f in res.findings}

    for ep in ("/fetch", "/proxy", "/redirect", "/callback"):
        meta = by_title[ep].metadata
        assert "url" in meta["params"]
        assert "url" in meta["inferred_params"]
        assert meta["param_sources"]["url"] == "inferred"
        assert "Inferred Parameters: url" in by_title[ep].description

    assert "q" in by_title["/search"].metadata["inferred_params"]
    # Explicit query param must NOT be marked as inferred
    assert "q" in by_title["/search?q=existing"].metadata["params"]
    assert "inferred_params" not in by_title["/search?q=existing"].metadata
    assert by_title["/search?q=existing"].metadata["param_sources"]["q"] == "url_query"

    for ep in ("/product", "/item"):
        assert "id" in by_title[ep].metadata["inferred_params"]
        assert by_title[ep].metadata["param_sources"]["id"] == "inferred"

    # VulnScanner includes inferred params and marks them inferred=True
    recon = ReconReport(url="http://127.0.0.1:9000", scan_results=[res])
    vuln_targets = VulnScanner(report, RipperSettings(url="http://127.0.0.1:9000"), recon=recon)._collect_targets()
    vt_map = {(t["base_url"], t["param"]): t for t in vuln_targets}
    assert vt_map[("http://127.0.0.1:9000/fetch", "url")]["inferred"] is True
    assert vt_map[("http://127.0.0.1:9000/search", "q")]["inferred"] is False
    assert vt_map[("http://127.0.0.1:9000/product", "id")]["inferred"] is True


# ---------------------------------------------------------------------------
# 4. Bounded admin API paths in common-path probe list
# ---------------------------------------------------------------------------

def test_admin_api_paths_in_common_probe_list():
    expected_admin_paths = {"/api/admin", "/api/admin/users", "/api/v1/admin", "/api/internal"}
    assert expected_admin_paths <= set(COMMON_ENDPOINT_PATHS)
    assert expected_admin_paths <= set(BUILTIN_PATHS)


# ---------------------------------------------------------------------------
# 5. Live local fixture: fetch/parse forms, links, JSON keys, OPTIONS verbs,
#    /api/admin probing, and downstream wiring
# ---------------------------------------------------------------------------

def test_live_local_fixture_discovery_and_downstream_wiring(tmp_path):
    request_log = []

    class _FixtureHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send(self, body: bytes, content_type: str, status: int = 200, extra_headers=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            path = self.path.split("?", 1)[0]
            request_log.append(("OPTIONS", path))
            if path == "/profile":
                self._send(b"", "text/plain", status=204, extra_headers={"Allow": "GET, PUT, PATCH, OPTIONS"})
                return
            self._send(b"", "text/plain", status=204, extra_headers={"Allow": "GET, OPTIONS"})

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            request_log.append(("GET", path))
            if path == "/checkout":
                html = (
                    b"<!doctype html><html><head><title>Checkout</title></head><body>"
                    b'<form action="/checkout" method="POST">'
                    b'<input type="text" name="item_id" value="1">'
                    b'<input type="hidden" name="total" value="99">'
                    b'<input type="text" name="coupon">'
                    b'<button type="submit">Buy</button></form>'
                    b'<a href="/product?id=55">Product 55</a>'
                    b"</body></html>"
                )
                self._send(html, "text/html")
                return
            if path == "/profile":
                html = (
                    b"<!doctype html><html><head><title>Profile</title></head><body>"
                    b"<h1>User Profile</h1><p>Edit via PUT/PATCH API</p></body></html>"
                )
                self._send(html, "text/html")
                return
            if path == "/fetch":
                self._send(b'{"status":"ok","target_url":"https://example.test"}', "application/json")
                return
            if path == "/api/admin":
                self._send(b'{"admin":true,"role":"superadmin","users":[]}', "application/json")
                return
            if path == "/api/data":
                self._send(b'{"items":[{"id":1,"unit_price":12.5,"name":"Widget"}]}', "application/json")
                return
            self._send(b"Not Found", "text/plain", status=404)

    server, base_url = _start_server(_FixtureHandler)
    try:
        js_file = tmp_path / "app.js"
        js_file.write_text(
            "fetch('/fetch'); fetch('/checkout'); fetch('/profile'); fetch('/api/data');",
            encoding="utf-8",
        )
        report = RipReport(
            url=base_url,
            files=[
                FileResult(
                    url=f"{base_url}/app.js",
                    local_path=str(js_file),
                    content_type="application/javascript",
                )
            ],
        )
        settings = RipperSettings(url=base_url, timeout=5, delay=0.0, same_origin_only=True)

        # EndpointScanner fetches & parses discovered endpoints (+ OPTIONS verb check on /profile)
        ep_res = EndpointScanner(report, settings, fetch_discovered=True).scan()
        ep_by_key = {}
        for f in ep_res.findings:
            ep_by_key.setdefault(f.title, []).append(f)

        # /fetch gets inferred url param + JSON key extraction
        fetch_f = ep_by_key["/fetch"][0]
        assert "url" in fetch_f.metadata["params"]
        assert "url" in fetch_f.metadata["inferred_params"]
        assert "target_url" in fetch_f.metadata["json_keys"]

        # /checkout gets POST form fields + link query param /product?id=55
        checkout_post = next(f for f in ep_by_key["/checkout"] if f.metadata["method"] == "POST")
        assert {"item_id", "total", "coupon"} <= set(checkout_post.metadata["params"])
        assert checkout_post.metadata["forms"][0]["method"] == "POST"
        field_names = {fl["name"]: fl["type"] for fl in checkout_post.metadata["forms"][0]["fields"]}
        assert field_names == {"item_id": "text", "total": "hidden", "coupon": "text"}
        assert "/product?id=55" in ep_by_key

        # /profile gets PUT/PATCH verbs discovered via OPTIONS Allow header
        profile_methods = {f.metadata["method"] for f in ep_by_key["/profile"]}
        assert {"GET", "PUT", "PATCH"} <= profile_methods
        assert ("OPTIONS", "/profile") in request_log

        # /api/data JSON keys extracted
        data_f = ep_by_key["/api/data"][0]
        assert {"items", "id", "unit_price", "name"} <= set(data_f.metadata["json_keys"])

        # PathScanner probes bounded COMMON_ENDPOINT_PATHS and discovers /api/admin with JSON keys
        with patch("app.scanners.paths.load_wordlist", return_value=list(COMMON_ENDPOINT_PATHS)):
            path_res = PathScanner(report, settings).scan()
        paths_by_title = {f.title: f for f in path_res.findings}
        assert "/api/admin" in paths_by_title
        assert {"admin", "role", "users"} <= set(paths_by_title["/api/admin"].metadata["json_keys"])
        assert {"item_id", "total", "coupon"} <= set(paths_by_title["/checkout"].metadata["params"])

        recon = ReconReport(url=base_url, scan_results=[ep_res, path_res])

        # VulnScanner consumes form fields, link query params, and inferred params;
        # response JSON keys are not inputs and must not be fuzzed (slice 7)
        vuln_targets = VulnScanner(report, settings, recon=recon)._collect_targets()
        vuln_keys = {(t["base_url"], t["param"], t["method"]) for t in vuln_targets}
        assert (f"{base_url}/checkout", "item_id", "POST") in vuln_keys
        assert (f"{base_url}/checkout", "total", "POST") in vuln_keys
        assert (f"{base_url}/product", "id", "GET") in vuln_keys
        assert (f"{base_url}/api/data", "unit_price", "GET") not in vuln_keys
        assert any(
            t["base_url"] == f"{base_url}/fetch" and t["param"] == "url" and t["inferred"] is True
            for t in vuln_targets
        )

        # FormScanner flags sensitive fields from forms & JSON keys, but NOT inferred params
        form_res = FormScanner(report, settings, recon=recon).scan()
        flagged_fields = {
            f.metadata.get("field_name")
            for f in form_res.findings
            if f.metadata.get("field_name")
        }
        assert {"total", "unit_price", "role"} <= flagged_fields
        assert not any(f.metadata.get("field_name") == "url" for f in form_res.findings)

        # CORSScanner sees /api/admin and /product link
        cors_urls = CORSScanner(report, settings, recon=recon)._collect_urls_to_test(base_url, base_url)
        assert f"{base_url}/api/admin" in cors_urls

        # BOLAScanner admin candidate extractor picks up /api/admin and object ID extractor picks up /product?id=55
        admin_cands = extract_admin_route_candidates([
            {"url": f.url, "method": f.metadata.get("method", "GET"), "allowed_methods": f.metadata.get("allowed_methods")}
            for f in path_res.findings
            if f.url
        ])
        assert any(c["url"] == f"{base_url}/api/admin" for c in admin_cands)

        obj_cands = extract_object_id_candidates([
            {"url": lp["url"], "method": "GET"}
            for f in ep_res.findings
            for lp in (f.metadata.get("link_params") or [])
        ])
        assert any(c["url"] == f"{base_url}/product?id=55" and c["object_id"] == "55" for c in obj_cands)
    finally:
        _stop_server(server)


# ---------------------------------------------------------------------------
# 6. EndpointScanner fetch respects scope and rate_limit_delay
# ---------------------------------------------------------------------------

def test_endpoint_fetch_respects_scope_and_delay():
    timestamps = []

    class _SlowHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            timestamps.append(time.monotonic())
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base_url = _start_server(_SlowHandler)
    try:
        settings = RipperSettings(url=base_url, timeout=5, same_origin_only=True)
        settings.delay = 0.0
        settings.rate_limit_delay = 0.05

        scanner = EndpointScanner(RipReport(url=base_url), settings)
        res = scanner.fetch_and_parse_endpoints([
            f"{base_url}/a",
            "http://evil.other.test/b",
            f"{base_url}/c",
        ])
        assert f"{base_url}/a" in res
        assert f"{base_url}/c" in res
        assert "http://evil.other.test/b" not in res
        assert len(timestamps) == 2
        assert (timestamps[1] - timestamps[0]) >= 0.04
    finally:
        _stop_server(server)


# ---------------------------------------------------------------------------
# 7. Cross-scanner security-header & cookie deduplication
# ---------------------------------------------------------------------------

def test_deduplicate_header_and_cookie_findings_across_scanners():
    target_url = "https://example.test/login"
    other_url = "https://example.test/account"

    report = RipReport(
        url=target_url,
        files=[
            FileResult(
                url=target_url,
                local_path="login.html",
                content_type="text/html",
                response_headers={
                    "Set-Cookie": [
                        "sid=abc123; Path=/",
                        "csrf=xyz789; Path=/; HttpOnly; SameSite=Lax",
                    ],
                },
            )
        ],
    )
    settings = RipperSettings(url=target_url)

    header_res = HeaderScanner(report, settings).scan()
    cookie_res = CookieScanner(report, settings).scan()

    # Add synthetic cross-scanner duplicates from ZAP and CORS on same URL,
    # plus a separate cookie finding on a different URL that must NOT merge.
    zap_res = ScanResult(
        scanner_name="zap",
        findings=[
            Finding(
                severity=Severity.HIGH,
                category="zap",
                title="Strict-Transport-Security Header Not Set",
                description="HSTS header missing",
                evidence="GET /login -> no Strict-Transport-Security header",
                url=target_url,
            ),
            Finding(
                severity=Severity.MEDIUM,
                category="zap",
                title="Missing Anti-clickjacking Header",
                description="No X-Frame-Options header",
                evidence="X-Frame-Options absent on /login",
                url=target_url,
            ),
        ],
    )
    cors_res = ScanResult(
        scanner_name="cors",
        findings=[
            Finding(
                severity=Severity.MEDIUM,
                category="cors",
                title="CORS wildcard (*) allows any origin: /login",
                description="Wildcard CORS",
                evidence="Origin: https://evil.test -> ACAO: *",
                url=target_url,
            ),
        ],
    )
    header_res.findings.append(
        Finding(
            severity=Severity.MEDIUM,
            category="headers",
            title="Wildcard CORS policy",
            description="ACAO: *",
            evidence="*",
            url=target_url,
        )
    )
    other_cookie_res = ScanResult(
        scanner_name="cookies_other",
        findings=[
            Finding(
                severity=Severity.HIGH,
                category="cookies",
                title="Cookie 'sid' missing Secure flag",
                description="Missing Secure on /account",
                evidence="sid=abc123; Path=/",
                url=other_url,
            ),
        ],
    )
    # Unrelated finding must pass through untouched
    vuln_res = ScanResult(
        scanner_name="vulns",
        findings=[
            Finding(
                severity=Severity.HIGH,
                category="vulns",
                title="XSS: q @ /search",
                description="Reflected XSS",
                evidence="canary reflected",
                url=target_url,
            ),
        ],
    )

    scan_results = [header_res, cookie_res, zap_res, cors_res, other_cookie_res, vuln_res]
    removed = deduplicate_scan_results(scan_results)
    assert removed >= 6  # sid(Secure,HttpOnly,SameSite) + csrf(Secure) + HSTS + XFO + CORS

    all_after = [f for sr in scan_results for f in sr.findings]

    # sid missing Secure on /login -> exactly 1 merged finding with combined evidence
    sid_secure_login = [
        f for f in all_after
        if f.url == target_url
        and "sid" in f.title.lower()
        and "missing secure" in f.title.lower()
    ]
    assert len(sid_secure_login) == 1
    assert set(sid_secure_login[0].metadata["dedup_sources"]) == {"cookies", "headers"}
    assert sid_secure_login[0].metadata["dedup_count"] == 2
    assert "headers" in sid_secure_login[0].evidence
    assert "cookies" in sid_secure_login[0].evidence
    assert "sid=abc123; Path=/" in sid_secure_login[0].evidence

    # Different cookie (csrf) on same URL stays separate
    csrf_secure_login = [
        f for f in all_after
        if f.url == target_url
        and "csrf" in f.title.lower()
        and "missing secure" in f.title.lower()
    ]
    assert len(csrf_secure_login) == 1

    # Same cookie (sid) on DIFFERENT URL (/account) stays separate
    sid_secure_account = [
        f for f in all_after
        if f.url == other_url and "missing secure" in f.title.lower()
    ]
    assert len(sid_secure_account) == 1

    # HSTS & X-Frame-Options deduplicated between headers and zap
    hsts_login = [f for f in all_after if f.url == target_url and f.metadata.get("canonical_issue") == "header_missing_hsts"]
    assert len(hsts_login) == 1
    assert set(hsts_login[0].metadata["dedup_sources"]) == {"headers", "zap"}
    assert "Strict-Transport-Security" in hsts_login[0].evidence

    xfo_login = [f for f in all_after if f.url == target_url and f.metadata.get("canonical_issue") == "header_missing_xfo"]
    assert len(xfo_login) == 1
    assert set(xfo_login[0].metadata["dedup_sources"]) == {"headers", "zap"}

    # Wildcard CORS deduplicated between headers and cors
    cors_wc = [f for f in all_after if f.url == target_url and f.metadata.get("canonical_issue") == "header_wildcard_cors"]
    assert len(cors_wc) == 1
    assert set(cors_wc[0].metadata["dedup_sources"]) == {"cors", "headers"}

    # Flat helper deduplicate_header_cookie_findings works identically
    flat = [
        Finding(Severity.HIGH, "headers", "Cookie missing Secure flag", "d", "sid=1; Path=/", url=target_url),
        Finding(Severity.HIGH, "cookies", "Cookie 'sid' missing Secure flag", "d", "sid=1; Path=/", url=target_url),
        Finding(Severity.HIGH, "vulns", "SQLi: id @ /item", "d", "sql error", url=target_url),
    ]
    deduped = deduplicate_header_cookie_findings(flat)
    assert len(deduped) == 2
    assert deduped[0].metadata["dedup_count"] == 2
    assert deduped[1].title == "SQLi: id @ /item"
