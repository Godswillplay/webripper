"""
Tests for Slice 2b CORS improvements against local fixtures only.

Covers:
  - Discovery of /api/* endpoints from recon EndpointScanner findings and downloaded JS/route files
  - Exact origin reflection + Access-Control-Allow-Credentials: true -> VERIFIED with proof
  - Wildcard (*) + credentials -> NOT verified (invalid CORS spec combo explicitly noted)
  - Wildcard (*) without credentials -> lower confidence with clear evidence
  - Exact origin reflection without credentials -> lower confidence with clear evidence
  - No CORS headers -> no scanner finding / lower confidence with clear validator note
  - Scope guards (same_origin_only, include_external, multi_targets, prefix bypass rejection)
  - Delay / rate_limit_delay pacing honored
  - Case/mismatch non-exact origin reflection rejected
"""

from __future__ import annotations

import asyncio
import http.server
import socketserver
import threading
from unittest.mock import AsyncMock, patch

import pytest

from app.models import (
    FileResult,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.scanners.cors import CORSScanner
from app.validation.cors import CORSValidator
from app.validation.engine import ValidationEngine


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _CORSFixtureHandler(http.server.BaseHTTPRequestHandler):
    """Offline local fixture server returning controlled CORS header combinations."""

    def log_message(self, format, *args):
        pass

    def _send(self, body: bytes, headers: dict[str, str] | None = None, content_type: str = "application/json"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        origin = self.headers.get("Origin", "")
        path = self.path.split("?", 1)[0]

        if path == "/":
            self._send(b"<html><body>Home</body></html>", content_type="text/html")
            return

        if path == "/api/refl-creds":
            hdrs = {}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            self._send(b'{"secret":"demo"}', headers=hdrs)
            return

        if path == "/api/wild-creds":
            self._send(
                b'{"status":"broken"}',
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
            return

        if path == "/api/wild-no-creds":
            self._send(
                b'{"public":true}',
                headers={"Access-Control-Allow-Origin": "*"},
            )
            return

        if path == "/api/refl-no-creds":
            hdrs = {}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
            self._send(b'{"data":"no-creds"}', headers=hdrs)
            return

        if path == "/api/mismatch-origin":
            hdrs = {}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin.upper()
                hdrs["Access-Control-Allow-Credentials"] = "true"
            self._send(b'{"data":"case-mismatch"}', headers=hdrs)
            return

        if path == "/api/static-same-origin":
            self._send(
                b'{"data":"static"}',
                headers={
                    "Access-Control-Allow-Origin": "https://evil-attacker.com",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
            return

        if path == "/api/no-cors":
            self._send(b'{"data":"clean"}')
            return

        if path == "/api/route-only":
            hdrs = {}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            self._send(b'{"route":true}', headers=hdrs)
            return

        self._send(b'{"ok":true}')


@pytest.fixture(scope="module")
def cors_server():
    server = _ThreadedServer(("127.0.0.1", 0), _CORSFixtureHandler)
    host, port = server.server_address
    base = f"http://{host}:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield base
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def _write_js_fixture(tmp_path, content: str, name: str = "app.js") -> str:
    js_file = tmp_path / name
    js_file.write_text(content, encoding="utf-8")
    return str(js_file)


# ---------------------------------------------------------------------------
# CORSScanner endpoint discovery & verification matrix
# ---------------------------------------------------------------------------


def test_cors_scanner_discovers_api_endpoints_from_js_and_verifies_matrix(cors_server, tmp_path):
    """JS/route API paths are discovered and classified accurately across all CORS modes."""
    js_path = _write_js_fixture(
        tmp_path,
        """
        fetch('/api/refl-creds');
        axios.get('/api/wild-creds');
        const u1 = "/api/refl-no-creds";
        const u2 = "/api/wild-no-creds";
        const u3 = "/api/no-cors";
        const tmpl = "/api/users/${userId}";
        const routes = [{ path: '/api/route-only', component: View }];
        """,
    )
    settings = RipperSettings(url=cors_server, delay=0.0, timeout=10)
    report = RipReport(url=cors_server)
    report.files = [
        FileResult(
            url=f"{cors_server}/static/app.js",
            local_path=js_path,
            content_type="application/javascript",
        )
    ]

    result = CORSScanner(report, settings).scan()
    by_path = {}
    for f in result.findings:
        path = f.url.replace(cors_server, "")
        by_path.setdefault(path, []).append(f)

    # 1. Exact reflection + credentials -> VERIFIED with machine-checkable proof
    refl_creds = by_path.get("/api/refl-creds", [])
    arb_verified = [f for f in refl_creds if "arbitrary" in f.title.lower()]
    assert len(arb_verified) == 1
    assert arb_verified[0].confidence == "VERIFIED"
    assert arb_verified[0].severity == Severity.CRITICAL
    assert arb_verified[0].metadata.get("proof_attached") is True
    assert arb_verified[0].metadata.get("credentials_allowed") is True
    assert "proof" in arb_verified[0].metadata
    assert arb_verified[0].metadata["proof"]["response"]["access_control_allow_credentials"] == "true"

    # Route-discovered endpoint was also checked and verified
    route_findings = by_path.get("/api/route-only", [])
    assert any(f.confidence == "VERIFIED" for f in route_findings)

    # 2. Wildcard + credentials -> invalid spec combo, NOT VERIFIED, single HIGH finding
    wild_creds = [f for f in by_path.get("/api/wild-creds", []) if "wildcard" in f.title.lower()]
    assert len(wild_creds) == 1
    assert wild_creds[0].confidence != "VERIFIED"
    assert wild_creds[0].confidence == "POSSIBLE"
    assert wild_creds[0].severity == Severity.HIGH
    assert wild_creds[0].metadata.get("invalid_spec_combo") is True
    assert wild_creds[0].metadata.get("credentials_allowed") is False
    assert "invalid" in wild_creds[0].evidence.lower()

    # 3. Wildcard without credentials -> lower confidence, MEDIUM
    wild_no_creds = [f for f in by_path.get("/api/wild-no-creds", []) if "wildcard" in f.title.lower()]
    assert len(wild_no_creds) == 1
    assert wild_no_creds[0].confidence == "POSSIBLE"
    assert wild_no_creds[0].severity == Severity.MEDIUM
    assert wild_no_creds[0].metadata.get("credentials_allowed") is False

    # 4. Exact reflection without credentials -> lower confidence with clear evidence
    refl_no_creds = [f for f in by_path.get("/api/refl-no-creds", []) if "arbitrary" in f.title.lower()]
    assert len(refl_no_creds) == 1
    assert refl_no_creds[0].confidence == "POSSIBLE"
    assert refl_no_creds[0].metadata.get("credentials_allowed") is False
    assert refl_no_creds[0].metadata.get("proof_attached") is not True
    assert "credentials not allowed" in refl_no_creds[0].evidence.lower()

    # 5. No CORS headers -> no finding
    assert "/api/no-cors" not in by_path

    # 6. Template path with ${userId} was skipped
    assert not any("${" in p for p in by_path)


def test_cors_scanner_discovers_recon_endpoint_findings(cors_server):
    """Endpoints emitted by EndpointScanner in self._recon.scan_results are probed."""
    settings = RipperSettings(url=cors_server, delay=0.0, timeout=10)
    report = RipReport(url=cors_server)
    recon = ReconReport(url=cors_server)
    recon.scan_results.append(
        ScanResult(
            scanner_name="endpoints",
            description="discovered endpoints",
            findings=[
                Finding(
                    severity=Severity.INFO,
                    category="endpoints",
                    title="/api/refl-creds",
                    description="Discovered endpoint",
                    url="",
                    metadata={"method": "GET", "full_url": "/api/refl-creds"},
                ),
                Finding(
                    severity=Severity.INFO,
                    category="endpoints",
                    title="/api/users/{id}",
                    description="Template endpoint",
                    url=f"{cors_server}/api/users/{{id}}",
                ),
                Finding(
                    severity=Severity.INFO,
                    category="endpoints",
                    title="https://out-of-scope.example/api/secret",
                    description="External endpoint",
                    url="https://out-of-scope.example/api/secret",
                ),
            ],
        )
    )

    scanner = CORSScanner(report, settings, recon=recon)
    res = scanner.scan()
    arb = [f for f in res.findings if f.url == f"{cors_server}/api/refl-creds" and "arbitrary" in f.title.lower()]
    assert len(arb) == 1
    assert arb[0].confidence == "VERIFIED"
    assert all("out-of-scope.example" not in f.url for f in res.findings)
    assert all("{id}" not in f.url for f in res.findings)


def test_cors_scanner_scope_guards_and_mismatch(cors_server):
    """Scope guards block out-of-scope/prefix bypasses and honor same_origin_only/include_external/multi_targets."""
    # same_origin_only=True (default): blocks subdomain & external & prefix bypass
    s_strict = RipperSettings(url="https://target.example", same_origin_only=True, include_external=False)
    r = RipReport(url=s_strict.url)
    r.captured_requests = [
        {"url": "https://target.example/api/ok"},
        {"url": "https://sub.target.example/api/sub"},
        {"url": "https://target.example.evil.com/api/prefix"},
        {"url": "https://other.example/api/ext"},
    ]
    urls_strict = CORSScanner(r, s_strict)._collect_urls_to_test("https://target.example", "https://target.example")
    assert "https://target.example/api/ok" in urls_strict
    assert "https://sub.target.example/api/sub" not in urls_strict
    assert "https://target.example.evil.com/api/prefix" not in urls_strict
    assert "https://other.example/api/ext" not in urls_strict

    # same_origin_only=False: allows subdomain, still blocks prefix bypass and unrelated host
    s_sub = RipperSettings(url="https://target.example", same_origin_only=False, include_external=False)
    urls_sub = CORSScanner(r, s_sub)._collect_urls_to_test("https://target.example", "https://target.example")
    assert "https://sub.target.example/api/sub" in urls_sub
    assert "https://target.example.evil.com/api/prefix" not in urls_sub
    assert "https://other.example/api/ext" not in urls_sub

    # multi_targets adds an allowed host even with same_origin_only=True
    s_multi = RipperSettings(
        url="https://target.example",
        same_origin_only=True,
        include_external=False,
        multi_targets=["https://other.example"],
    )
    urls_multi = CORSScanner(r, s_multi)._collect_urls_to_test("https://target.example", "https://target.example")
    assert "https://other.example/api/ext" in urls_multi

    # Case-mismatched reflection and static non-delta ACAO do not verify
    s_live = RipperSettings(url=f"{cors_server}/api/mismatch-origin", delay=0.0, timeout=10)
    res_mismatch = CORSScanner(RipReport(url=s_live.url), s_live).scan()
    assert all(f.confidence != "VERIFIED" for f in res_mismatch.findings)

    s_static = RipperSettings(url=f"{cors_server}/api/static-same-origin", delay=0.0, timeout=10)
    res_static = CORSScanner(RipReport(url=s_static.url), s_static).scan()
    arb_static = [f for f in res_static.findings if "arbitrary" in f.title.lower()]
    assert len(arb_static) == 1
    assert arb_static[0].confidence == "LIKELY"
    assert arb_static[0].metadata.get("proof_attached") is not True


def test_cors_scanner_honors_rate_limit_delay():
    """Configured delay/rate_limit_delay triggers asyncio.sleep between probes."""
    settings = RipperSettings(url="https://target.example/api/a", rate_limit_delay=0.25)
    report = RipReport(url=settings.url)
    scanner = CORSScanner(report, settings)

    async def fake_test_origin(session, url, origin, proxy, host, probe_type=""):
        return False

    sleep_mock = AsyncMock()
    with patch.object(scanner, "_test_origin", side_effect=fake_test_origin), \
         patch("app.scanners.cors.asyncio.sleep", sleep_mock):
        scanner.scan()

    assert sleep_mock.await_count >= 4
    assert all(call.args[0] == 0.25 for call in sleep_mock.await_args_list)


# ---------------------------------------------------------------------------
# CORSValidator fixture matrix & scope guard
# ---------------------------------------------------------------------------


def _make_cors_finding(url: str) -> Finding:
    return Finding(
        severity=Severity.HIGH,
        confidence="LIKELY",
        category="cors",
        title=f"CORS check {url}",
        description="Candidate CORS finding",
        url=url,
    )


def test_cors_validator_reflection_with_credentials_verified(cors_server):
    validator = CORSValidator(RipperSettings(url=cors_server))
    f = validator.validate(_make_cors_finding(f"{cors_server}/api/refl-creds"))
    assert f.confidence == "VERIFIED"
    assert f.metadata.get("proof_attached") is True
    assert f.metadata["proof"]["extra"]["credentials_allowed"] is True
    assert f.metadata["proof"]["response"]["access_control_allow_credentials"] == "true"


def test_cors_validator_wildcard_with_credentials_invalid_combo(cors_server):
    validator = CORSValidator(RipperSettings(url=cors_server))
    f = validator.validate(_make_cors_finding(f"{cors_server}/api/wild-creds"))
    assert f.confidence == "POSSIBLE"
    assert "proof" not in f.metadata
    assert f.metadata.get("invalid_spec_combo") is True
    assert f.metadata.get("credentials_allowed") is False
    note = f.metadata.get("validation_note", "").lower()
    assert "invalid" in note
    assert "wildcard" in note
    assert "credentials" in note


def test_cors_validator_reflection_without_credentials_not_verified(cors_server):
    validator = CORSValidator(RipperSettings(url=cors_server))
    f = validator.validate(_make_cors_finding(f"{cors_server}/api/refl-no-creds"))
    assert f.confidence == "POSSIBLE"
    assert "proof" not in f.metadata
    assert f.metadata.get("credentials_allowed") is False
    note = f.metadata.get("validation_note", "").lower()
    assert "reflected" in note
    assert "access-control-allow-credentials" in note


def test_cors_validator_no_cors_headers_not_verified(cors_server):
    validator = CORSValidator(RipperSettings(url=cors_server))
    f = validator.validate(_make_cors_finding(f"{cors_server}/api/no-cors"))
    assert f.confidence == "POSSIBLE"
    assert "proof" not in f.metadata
    assert f.metadata.get("observed_acao") == "<none>"
    assert "no access-control-allow-origin" in f.metadata.get("validation_note", "").lower()


def test_cors_validator_respects_scope_guard(cors_server):
    validator = CORSValidator(RipperSettings(url="https://in-scope.example", same_origin_only=True))
    with patch.object(validator, "send_request") as mock_send:
        f = validator.validate(_make_cors_finding(f"{cors_server}/api/refl-creds"))
    mock_send.assert_not_called()
    assert f.confidence == "POSSIBLE"
    assert "out of scope" in f.metadata.get("validation_note", "").lower()


def test_cors_validator_rejects_case_mismatched_reflection(cors_server):
    validator = CORSValidator(RipperSettings(url=cors_server))
    f = validator.validate(_make_cors_finding(f"{cors_server}/api/mismatch-origin"))
    assert f.confidence == "POSSIBLE"
    assert "proof" not in f.metadata


def test_cors_validation_engine_end_to_end(cors_server):
    """ValidationEngine validates scanner findings against the local fixture server."""
    settings = RipperSettings(url=cors_server, delay=0.0, timeout=10)
    recon = ReconReport(url=cors_server)
    recon.scan_results.append(
        ScanResult(
            scanner_name="cors",
            description="cors",
            findings=[
                _make_cors_finding(f"{cors_server}/api/refl-creds"),
                _make_cors_finding(f"{cors_server}/api/wild-creds"),
                _make_cors_finding(f"{cors_server}/api/refl-no-creds"),
                _make_cors_finding(f"{cors_server}/api/no-cors"),
            ],
        )
    )
    engine = ValidationEngine(settings)
    engine.validate_report(recon)
    confs = [f.confidence for f in recon.scan_results[0].findings]
    assert confs == ["VERIFIED", "POSSIBLE", "POSSIBLE", "POSSIBLE"]
