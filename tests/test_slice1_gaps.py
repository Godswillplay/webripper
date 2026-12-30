"""
Regression tests for Slice 1 fixes:
  - Numeric-context SQLi detection (error patterns, AND 1=1/1=2, arithmetic 2-1/2-2) and boolean differential validation
  - CISA KEV product-name matching (no vendor-only false positives such as Apache Roller/Axis)
  - Adjacent-ID IDOR check (unauthenticated & session, not-found baseline, distinct record fields, scope & rate-limit guards)
  - Differential canary XSS verification (script, event-handler, javascript: URI vs encoded/non-executable)
"""

from __future__ import annotations

import html
import http.server
import json
import re
import socketserver
import sqlite3
import threading
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest

from app.intelligence.engine import ScenarioEngine
from app.models import Finding, RipReport, RipperSettings, Severity
from app.scanners.bola import BOLAScanner, extract_adjacent_id_candidates
from app.scanners.vulns import VulnScanner, _SQLI_ERROR_PATTERNS
from app.validation.sqli import SQLiValidator
from app.validation.xss import XSSValidator, _find_executable_xss_context


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _Slice1Handler(http.server.BaseHTTPRequestHandler):
    """Offline deterministic fixture server for Slice 1 tests."""

    def log_message(self, format, *args):
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)
        cookie = self.headers.get("Cookie", "")

        # ------------------------------------------------------------------
        # SQLi endpoints
        # ------------------------------------------------------------------
        if path == "/sqli/numeric-bool":
            raw_id = qs.get("id", [""])[0]
            if "'" in raw_id:
                self._send(500, b'sqlite3.OperationalError: unrecognized token: "1\'"', "text/plain")
                return
            if "AND 1=2" in raw_id.upper():
                self._send(200, b'{"rows": []}', "application/json")
                return
            if raw_id == "1" or "AND 1=1" in raw_id.upper():
                self._send(
                    200,
                    b'{"rows": [{"id": 1, "name": "Alice Smith", "email": "alice@example.com"}]}',
                    "application/json",
                )
                return
            self._send(404, b'{"error": "not found"}', "application/json")
            return

        if path == "/sqli/numeric-arith":
            raw_id = qs.get("id", [""])[0].strip()
            if raw_id == "1" or raw_id == "2-1":
                self._send(
                    200,
                    b'{"id": 1, "name": "Widget Alpha", "description": "Primary catalog item"}',
                    "application/json",
                )
                return
            self._send(404, b'{"error": "Item not found"}', "application/json")
            return

        if path == "/sqli/error-only-sqlite":
            raw_id = qs.get("id", [""])[0]
            if "'" in raw_id:
                self._send(500, b'sqlite3.OperationalError: unrecognized token: "1\'"', "text/plain")
                return
            self._send(200, b'{"id": 1, "name": "Constant Record"}', "application/json")
            return

        if path == "/sqli/error-only-pg":
            raw_id = qs.get("id", [""])[0]
            if "'" in raw_id:
                self._send(500, b'ERROR: invalid input syntax for type integer: "1\'"', "text/plain")
                return
            self._send(200, b'{"id": 1, "name": "Constant Record"}', "application/json")
            return

        if path == "/sqli/ambient-changed":
            # Error template for ANY changed value (benign control too):
            # ambient text, not an injection oracle.
            raw_id = qs.get("id", [""])[0]
            if raw_id != "1":
                self._send(500, b'sqlite3.OperationalError: unrecognized token', "text/plain")
                return
            self._send(200, b'{"id": 1, "name": "Constant Record"}', "application/json")
            return

        if path == "/sqli/ambient-quote":
            # String-context endpoint whose error template fires on any
            # quote, including the escaped-quote control (apple'').
            q = qs.get("q", [""])[0]
            if "'" in q:
                self._send(500, b'sqlite3.OperationalError: unrecognized token', "text/plain")
                return
            self._send(200, b'{"name": "Constant Record"}', "application/json")
            return

        # ------------------------------------------------------------------
        # Adjacent-ID IDOR endpoints
        # ------------------------------------------------------------------
        users = {
            "1": {"id": 1, "username": "alice", "email": "alice@example.com", "role": "user"},
            "2": {"id": 2, "username": "bob", "email": "bob@example.com", "role": "user"},
            "3": {"id": 3, "username": "carol", "email": "carol@example.com", "role": "admin"},
        }
        if path.startswith("/api/users/"):
            uid = path.split("/api/users/", 1)[1]
            if uid in users:
                self._send(200, json.dumps(users[uid]).encode("utf-8"), "application/json")
            else:
                self._send(404, b'{"error": "User not found"}', "application/json")
            return

        if path.startswith("/api/orders/"):
            oid = path.split("/api/orders/", 1)[1]
            if "session=alice" not in cookie:
                self._send(401, b'{"error": "Unauthorized"}', "application/json")
                return
            orders = {
                "10": {"id": 10, "owner": "carol", "total": 120.00, "item": "Laptop"},
                "11": {"id": 11, "owner": "alice", "total": 45.00, "item": "Mouse"},
                "12": {"id": 12, "owner": "bob", "total": 99.00, "item": "Keyboard"},
            }
            if oid in orders:
                self._send(200, json.dumps(orders[oid]).encode("utf-8"), "application/json")
            else:
                self._send(404, b'{"error": "Order not found"}', "application/json")
            return

        if path.startswith("/api/soft404/"):
            self._send(200, b'{"error": "Resource not found"}', "application/json")
            return

        if path.startswith("/api/static/"):
            sid = path.split("/api/static/", 1)[1]
            if sid in ("1", "2", "3"):
                self._send(200, b'{"theme": "dark", "lang": "en"}', "application/json")
            else:
                self._send(404, b'{"error": "Not found"}', "application/json")
            return

        if path.startswith("/api/protected/"):
            pid = path.split("/api/protected/", 1)[1]
            if pid == "2" and "session=alice" in cookie:
                self._send(200, b'{"id": 2, "owner": "alice"}', "application/json")
            else:
                self._send(403, b'{"error": "Forbidden"}', "application/json")
            return

        # ------------------------------------------------------------------
        # XSS endpoints
        # ------------------------------------------------------------------
        if path == "/xss/script":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body><div>{q}</div></body></html>".encode("utf-8"))
            return

        if path == "/xss/event-handler":
            q = qs.get("q", [""])[0]
            # Strip <script> tags but leave other tags (e.g. <img>/<svg> onerror/onload) unencoded
            cleaned = re.sub(r"</?script[^>]*>", "", q, flags=re.IGNORECASE)
            self._send(200, f"<html><body><div class='out'>{cleaned}</div></body></html>".encode("utf-8"))
            return

        if path == "/xss/js-uri":
            nxt = qs.get("next", [""])[0]
            escaped = html.escape(nxt, quote=True)
            self._send(200, f'<html><body><a href="{escaped}">Continue</a></body></html>'.encode("utf-8"))
            return

        if path == "/xss/encoded":
            q = qs.get("q", [""])[0]
            escaped = html.escape(q, quote=True)
            self._send(200, f"<html><body><div>{escaped}</div></body></html>".encode("utf-8"))
            return

        if path == "/xss/plain-text-js-uri":
            q = qs.get("q", [""])[0]
            escaped = html.escape(q, quote=True)
            self._send(200, f"<html><body><p>{escaped}</p></body></html>".encode("utf-8"))
            return

        if path == "/xss/comment":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body><!-- {q} --></body></html>".encode("utf-8"))
            return

        if path == "/xss/textarea":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body><textarea>{q}</textarea></body></html>".encode("utf-8"))
            return

        if path == "/xss/escaped-in-script":
            q = qs.get("q", [""])[0]
            escaped = html.escape(q, quote=True)
            self._send(200, f"<html><body><script>var x = '{escaped}';</script></body></html>".encode("utf-8"))
            return

        if path == "/xss/json":
            q = qs.get("q", [""])[0]
            self._send(200, json.dumps({"echo": q}).encode("utf-8"), "application/json")
            return

        self._send(404, b"Not Found", "text/plain")


@pytest.fixture(scope="module")
def slice1_server():
    server = _ThreadedServer(("127.0.0.1", 0), _Slice1Handler)
    host, port = server.server_address
    base = f"http://{host}:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield base
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


# ===========================================================================
# 2. Numeric-context SQLi detection & boolean differential validation
# ===========================================================================

def test_sqli_error_patterns_sqlite_mysql_postgres():
    samples = [
        'sqlite3.OperationalError: unrecognized token: "1\'"',
        'near "AND": syntax error',
        'SQLite3::SQLException: no such column: foo',
        "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
        "Unknown column 'abc' in 'where clause'",
        'ERROR: invalid input syntax for type integer: "1\'"',
        "ERROR: operator does not exist: integer = text",
        "SQLSTATE[22P02]: Invalid text representation",
    ]
    for sample in samples:
        assert _SQLI_ERROR_PATTERNS.search(sample) is not None, f"Pattern missed: {sample}"


def test_sqli_numeric_boolean_differential_detected_and_verified(slice1_server):
    url = f"{slice1_server}/sqli/numeric-bool?id=1"
    settings = RipperSettings(url=slice1_server, authorized=True, timeout=5)
    report = RipReport(url=slice1_server, captured_requests=[{"url": url, "method": "GET"}])

    scan_res = VulnScanner(report, settings).scan()
    sqli_findings = [f for f in scan_res.findings if "SQLi" in f.title]
    assert len(sqli_findings) == 1
    assert sqli_findings[0].confidence == "LIKELY"

    # Validator must confirm via boolean differential, NOT error text alone
    validated = SQLiValidator(settings).validate(sqli_findings[0])
    assert validated.confidence == "VERIFIED"
    assert validated.metadata["proof_attached"] is True
    assert validated.metadata["proof"]["request"]["verification_type"] == "differential_boolean"


def test_sqli_numeric_arithmetic_differential_detected_and_verified(slice1_server):
    url = f"{slice1_server}/sqli/numeric-arith?id=1"
    settings = RipperSettings(url=slice1_server, authorized=True, timeout=5)
    report = RipReport(url=slice1_server, captured_requests=[{"url": url, "method": "GET"}])

    scan_res = VulnScanner(report, settings).scan()
    sqli_findings = [f for f in scan_res.findings if "SQLi" in f.title]
    assert len(sqli_findings) == 1
    assert "2-1" in sqli_findings[0].metadata.get("payload_true", "")

    validated = SQLiValidator(settings).validate(sqli_findings[0])
    assert validated.confidence == "VERIFIED"
    assert validated.metadata["proof"]["request"]["verification_type"] == "differential_boolean"
    assert validated.metadata["proof"]["request"]["payload_true"] == "2-1"
    assert validated.metadata["proof"]["request"]["payload_false"] == "2-2"


@pytest.mark.parametrize("path", ["/sqli/error-only-sqlite", "/sqli/error-only-pg"])
def test_sqli_validator_does_not_verify_numeric_error_text_alone(slice1_server, path):
    url = f"{slice1_server}{path}?id=1"
    settings = RipperSettings(url=slice1_server, authorized=True, timeout=5)
    report = RipReport(url=slice1_server, captured_requests=[{"url": url, "method": "GET"}])

    # Scanner still flags the error as a LIKELY candidate
    scan_res = VulnScanner(report, settings).scan()
    sqli_findings = [f for f in scan_res.findings if "SQLi" in f.title]
    assert len(sqli_findings) == 1

    # Validator must NOT verify on error text alone when no boolean differential exists
    validated = SQLiValidator(settings).validate(sqli_findings[0])
    assert validated.confidence == "POSSIBLE"
    assert "proof" not in validated.metadata
    assert validated.metadata.get("observed_sql_error")


@pytest.mark.parametrize("path,query", [
    ("/sqli/ambient-changed", "id=1"),   # benign control errors too
    ("/sqli/ambient-quote", "q=apple"),  # escaped-quote control errors
])
def test_sqli_ambient_error_suppressed_by_negative_controls(
        slice1_server, path, query):
    url = f"{slice1_server}{path}?{query}"
    settings = RipperSettings(url=slice1_server, authorized=True, timeout=5)
    report = RipReport(url=slice1_server,
                       captured_requests=[{"url": url, "method": "GET"}])
    scan_res = VulnScanner(report, settings).scan()
    assert [f for f in scan_res.findings if "SQLi" in f.title] == []


# ===========================================================================
# 3. CISA KEV product-name matching (no vendor-only false positives)
# ===========================================================================

def test_cisa_kev_apache_no_vendor_only_false_positives():
    engine = ScenarioEngine()
    results = engine.search_cisa_kev("Apache", limit=20)
    assert len(results) >= 1
    for r in results:
        assert "apache" in r["product"].lower(), f"Vendor-only false positive returned: {r}"
    products = {r["product"].lower() for r in results}
    assert "roller" not in products
    assert "axis" not in products
    assert "struts" not in products
    assert "tomcat" not in products


def test_cisa_kev_requires_product_match_synthetic_db(tmp_path):
    db_file = tmp_path / "kev_product_only.db"
    engine = ScenarioEngine(db_path=str(db_file))
    conn = sqlite3.connect(str(db_file))
    conn.executemany(
        "INSERT INTO cisa_kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            ("CVE-2026-1001", "Apache", "Roller", "Apache Roller RCE", "Desc", "Patch", "", "CWE-94", "2026-01-03", '["apache"]'),
            ("CVE-2026-1002", "Apache", "Axis", "Apache Axis SSRF", "Desc", "Patch", "", "CWE-918", "2026-01-02", '["apache"]'),
            ("CVE-2021-40438", "Apache", "HTTP Server", "Apache HTTP Server SSRF", "Desc", "Patch", "", "CWE-918", "2021-12-01", '["apache"]'),
            ("CVE-2025-1003", "Apache", "Apache HTTP Server", "SSRF", "Desc", "Patch", "", "CWE-918", "2025-01-01", '["apache"]'),
        ],
    )
    conn.commit()
    conn.close()

    apache_res = engine.search_cisa_kev("Apache", limit=10)
    assert [r["cve_id"] for r in apache_res] == ["CVE-2025-1003"]

    roller_res = engine.search_cisa_kev("Roller", limit=10)
    assert [r["cve_id"] for r in roller_res] == ["CVE-2026-1001"]


# ===========================================================================
# 4. Adjacent-ID IDOR check
# ===========================================================================

def test_extract_adjacent_id_candidates():
    cands = extract_adjacent_id_candidates([
        {"url": "http://example.com/api/users/2", "method": "GET"},
        {"url": "http://example.com/api/users/5", "method": "GET"},  # duplicate shape
        {"url": "http://example.com/api/v2/items", "method": "GET"},  # version token only
        {"url": "http://example.com/api/orders/10/detail", "method": "GET"},
        {"url": "http://example.com/api/users/2", "method": "DELETE"},  # unsafe method
    ])
    shapes = [(c["prefix"], c["object_id"], c["suffix"]) for c in cands]
    assert ("/api/users/", 2, "") in shapes
    assert ("/api/orders/", 10, "/detail") in shapes
    assert len(cands) == 2
    users_cand = next(c for c in cands if c["prefix"] == "/api/users/")
    assert [p[0] for p in users_cand["adjacent_probes"]] == [1, 3]


def test_adjacent_id_unauthenticated_idor_verified(slice1_server):
    settings = RipperSettings(url=slice1_server, authorized=True, timeout=5)
    report = RipReport(
        url=slice1_server,
        captured_requests=[{"url": f"{slice1_server}/api/users/2", "method": "GET"}],
    )
    res = BOLAScanner(report, settings).scan()
    idor = [f for f in res.findings if f.metadata.get("classification") == "ADJACENT_ID_IDOR_UNAUTHENTICATED"]
    assert len(idor) == 1
    assert idor[0].confidence == "VERIFIED"
    assert idor[0].severity == Severity.CRITICAL
    assert idor[0].metadata["proof_attached"] is True
    assert idor[0].metadata["proof"]["not_found_baseline"]["status"] == 404
    assert "email" in idor[0].metadata["differing_fields"]


def test_adjacent_id_session_idor_verified(slice1_server):
    settings = RipperSettings(
        url=slice1_server,
        auth_cookie="session=alice",
        authorized=True,
        timeout=5,
    )
    report = RipReport(
        url=slice1_server,
        captured_requests=[{"url": f"{slice1_server}/api/orders/11", "method": "GET"}],
    )
    res = BOLAScanner(report, settings).scan()
    idor = [f for f in res.findings if f.metadata.get("classification") == "ADJACENT_ID_IDOR_AUTHENTICATED"]
    assert len(idor) == 1
    assert idor[0].confidence == "VERIFIED"
    assert idor[0].severity == Severity.HIGH
    assert idor[0].metadata["proof"]["adjacent_id"] == 10
    assert "owner" in idor[0].metadata["differing_fields"]


def test_adjacent_id_rejects_soft404_static_and_protected(slice1_server):
    settings = RipperSettings(
        url=slice1_server,
        auth_cookie="session=alice",
        authorized=True,
        timeout=5,
    )
    report = RipReport(
        url=slice1_server,
        captured_requests=[
            {"url": f"{slice1_server}/api/soft404/2", "method": "GET"},
            {"url": f"{slice1_server}/api/static/2", "method": "GET"},
            {"url": f"{slice1_server}/api/protected/2", "method": "GET"},
        ],
    )
    res = BOLAScanner(report, settings).scan()
    adj = [f for f in res.findings if "ADJACENT_ID_IDOR" in str(f.metadata.get("classification", ""))]
    assert adj == []


def test_adjacent_id_respects_scope_and_rate_limit(slice1_server):
    # Scope guard: out-of-scope host must never be requested
    settings = RipperSettings(url=slice1_server, same_origin_only=True, delay=0.02, authorized=True, timeout=5)
    report = RipReport(
        url=slice1_server,
        captured_requests=[
            {"url": "http://out-of-scope.invalid/api/users/2", "method": "GET"},
            {"url": f"{slice1_server}/api/users/2", "method": "GET"},
        ],
    )
    scanner = BOLAScanner(report, settings)
    requested_urls = []
    orig_send = scanner._send_replay_request

    def _spy(url, *args, **kwargs):
        requested_urls.append(url)
        return orig_send(url, *args, **kwargs)

    with patch("app.scanners.bola.time.sleep") as mock_sleep:
        with patch.object(scanner, "_send_replay_request", side_effect=_spy):
            res = scanner.scan()

    assert not any("out-of-scope.invalid" in u for u in requested_urls)
    assert any(u.startswith(slice1_server) for u in requested_urls)
    assert mock_sleep.call_count >= 1
    assert mock_sleep.call_args_list[0].args[0] == 0.02
    assert len(res.findings) == 1


# ===========================================================================
# 5. Differential canary XSS verification
# ===========================================================================

@pytest.mark.parametrize(
    "path,param,expected_ctx",
    [
        ("/xss/script", "q", "script"),
        ("/xss/event-handler", "q", "event_handler"),
        ("/xss/js-uri", "next", "javascript_uri"),
    ],
)
def test_xss_verified_in_executable_contexts_without_browser(slice1_server, path, param, expected_ctx):
    validator = XSSValidator(RipperSettings(url=slice1_server, timeout=5))
    finding = Finding(
        severity=Severity.HIGH,
        confidence="LIKELY",
        category="vulns",
        title=f"XSS on {param}",
        description="Reflected XSS candidate",
        url=f"{slice1_server}{path}?{param}=hello",
        metadata={"vuln_type": "Reflected XSS", "parameter": param},
    )
    with patch.object(validator, "_launch_browser", return_value=None):
        validated = validator.validate(finding)

    assert validated.confidence == "VERIFIED"
    assert validated.metadata["proof_attached"] is True
    proof = validated.metadata["proof"]
    assert proof["response"]["context"] == expected_ctx
    assert proof["response"]["unencoded_reflection"] is True
    assert proof["request"]["verification_method"] == "differential_canary_reflection"


@pytest.mark.parametrize(
    "path",
    [
        "/xss/encoded",
        "/xss/plain-text-js-uri",
        "/xss/comment",
        "/xss/textarea",
        "/xss/escaped-in-script",
        "/xss/json",
    ],
)
def test_xss_encoded_or_non_executable_stays_possible(slice1_server, path):
    validator = XSSValidator(RipperSettings(url=slice1_server, timeout=5))
    finding = Finding(
        severity=Severity.MEDIUM,
        confidence="LIKELY",
        category="vulns",
        title="XSS candidate",
        description="Reflected XSS candidate",
        url=f"{slice1_server}{path}?q=hello",
        metadata={"vuln_type": "Reflected XSS", "parameter": "q"},
    )
    with patch.object(validator, "_launch_browser", return_value=None):
        validated = validator.validate(finding)

    assert validated.confidence == "POSSIBLE"
    assert "proof" not in validated.metadata


def test_find_executable_xss_context_unit():
    c = "wrxssdeadbeef"
    assert _find_executable_xss_context(f"<div><script>{c}</script></div>", c, f"<script>{c}</script>", "script") == "script"
    assert _find_executable_xss_context(f"<div>&lt;script&gt;{c}&lt;/script&gt;</div>", c, f"<script>{c}</script>", "script") is None
    assert _find_executable_xss_context(f'<img src=x onerror="{c}">', c, f'<img src=x onerror={c}>', "event_handler") == "event_handler"
    assert _find_executable_xss_context(f'<a href="javascript:{c}">go</a>', c, f"javascript:{c}", "javascript_uri") == "javascript_uri"
    assert _find_executable_xss_context(f"<p>javascript:{c}</p>", c, f"javascript:{c}", "javascript_uri") is None
