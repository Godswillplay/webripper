"""Wave10 JUICE: cold proof conversion + request economy.

Generic shapes only (no target-specific names): an SPA whose bundle
discovery floods candidate lists with client routes, a file-download
directory listed in robots.txt, Prometheus metrics, a LIKE-search
endpoint, an unauthenticated user collection, and stack-trace error
pages. All servers bind 127.0.0.1 on ephemeral ports.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from app.models import (
    FileResult, Finding, ReconReport, RipperSettings, RipReport,
    ScanResult, Severity,
)


# ---------------------------------------------------------------------------
# Synthetic fixture
# ---------------------------------------------------------------------------

LISTING = """<html><head><title>listing directory /files/</title></head><body>
<h1>listing directory /files/</h1><ul id="files">
<li><a href="files/legal.md">legal.md</a></li>
<li><a href="files/acquisitions.md">acquisitions.md</a></li>
<li><a href="files/coupons_2013.md.bak">coupons_2013.md.bak</a></li>
<li><a href="files/vault.kdbx">vault.kdbx</a></li>
</ul></body></html>"""

METRICS = """# HELP http_requests_total Total HTTP requests
# TYPE http_requests_total counter
http_requests_total{method="GET",status="200"} 1234
# HELP process_resident_memory_bytes Resident memory
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 98765432
"""

USERS = {"status": "success", "data": [
    {"id": i, "email": f"user{i}@example.test", "role": "admin" if i == 1 else "customer",
     "password": "5f4dcc3b5aa765d61d8327deb882cf99", "lastLoginIp": "10.0.0.9"}
    for i in range(1, 7)]}

STACK = """<html><head><title>Error: Unexpected path</title></head><body>
<pre>Error: Unexpected path: /api/nope
    at handler (/srv/app/build/routes/angular.js:18:18)
    at Layer.handle (/srv/app/node_modules/express/lib/router/layer.js:95:5)
</pre></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = None
    lock = threading.Lock()
    auth_seen = None

    def log_message(self, *a):
        pass

    def handle_error(self, request, client_address):
        pass

    def _send(self, status, body, ctype="text/html"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        with self.lock:
            self.hits.append(self.path)
            if self.headers.get("Authorization") or self.headers.get("Cookie"):
                self.auth_seen.append(self.path)
        if path == "/":
            return self._send(200, "<html><title>shop</title>app</html>")
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /files\n",
                              "text/plain")
        if path in ("/.well-known/security.txt", "/security.txt"):
            return self._send(
                200,
                "Contact: mailto:security@example.test\n"
                "Policy: /security-policy\nExpires: 2030-01-01T00:00:00Z\n",
                "text/plain")
        if path == "/security-policy":
            return self._send(200, "<html>security policy</html>")
        if path in ("/files", "/files/"):
            return self._send(200, LISTING)
        if path.startswith("/files/"):
            name = path[len("/files/"):]
            # Extension allowlist filter (generic): only .md/.pdf serve
            # directly; a NUL byte truncates the check in the handler.
            clean = name.split("\x00")[0].split("%00")[0]
            # vault requires the double-encoded form: the handler
            # decodes %2500 -> %00 after the extension check.
            if clean == "vault.kdbx" and "%00" not in name:
                self._send(403, "blocked")
                return
            if name.endswith((".md", ".pdf")) or "\x00" in name or "%00" in name:
                bodies = {
                    "legal.md": "# Legal\npublic terms\n",
                    "acquisitions.md": "# Confidential acquisitions\n"
                                       "target list and prices\n",
                    "coupons_2013.md.bak": "coupon codes archive\n",
                    "vault.kdbx": "KDBX-binary-vault",
                }
                if clean in bodies:
                    return self._send(200, bodies[clean], "text/plain")
            return self._send(403, "Only .md and .pdf files are allowed!",
                              "text/plain")
        if path == "/metrics":
            return self._send(200, METRICS, "text/plain; version=0.0.4")
        if path in ("/api/Users", "/api/Users/"):
            return self._send(200, json.dumps(USERS), "application/json")
        if path in ("/api/Feedbacks", "/api/Feedbacks/"):
            return self._send(200, json.dumps({"data": [
                {"id": 1, "comment": "hi", "rating": 5, "UserId": 2}]}),
                "application/json")
        if path == "/rest/products/search":
            q = parse_qs(p.query).get("q", [""])[0]
            if q == "undefined":
                q = ""
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE Products (id INTEGER, name TEXT, "
                       "description TEXT, deletedAt TEXT)")
            db.executemany("INSERT INTO Products VALUES (?,?,?,NULL)",
                           [(1, "apple juice", "tasty",),
                            (2, "banana bread", "baked",),
                            (3, "carrot cake", "sweet",)])
            try:
                rows = db.execute(
                    "SELECT * FROM Products WHERE ((name LIKE "
                    f"'%{q}%' OR description LIKE '%{q}%') "
                    "AND deletedAt IS NULL) ORDER BY name").fetchall()
            except sqlite3.Error as exc:
                return self._send(
                    500,
                    f"<html><pre>SequelizeDatabaseError: SQLITE_ERROR: "
                    f"{exc}\n    at Query.run (/srv/app/db.js:10:5)"
                    f"</pre></html>")
            return self._send(200, json.dumps({"data": [
                {"id": r[0], "name": r[1]} for r in rows]}),
                "application/json")
        if path.startswith("/api/") or path.startswith("/rest/"):
            return self._send(500, STACK)
        # SPA catch-all
        return self._send(200, "<html><title>shop</title>app</html>")


@pytest.fixture()
def server():
    _Handler.hits = []
    _Handler.auth_seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _recon_with_endpoints(base, paths):
    findings = []
    for path, meta in paths:
        findings.append(Finding(
            severity=Severity.INFO, category="endpoints", title=path,
            description="discovered", url=base + path,
            confidence="INFO", metadata=dict(meta or {})))
    recon = ReconReport(url=base)
    recon.scan_results = [ScanResult(scanner_name="endpoints",
                                     findings=findings)]
    return recon


def _spa_flood(n=60):
    return [(f"/route-{i}", {"method": "GET", "client_route": True})
            for i in range(n)]


# ---------------------------------------------------------------------------
# Candidate prioritization / dedup (request economy)
# ---------------------------------------------------------------------------

def test_api_security_candidates_prioritize_collections_over_spa_routes(server):
    from app.scanners.api_security import APISecurityScanner

    paths = _spa_flood() + [
        ("/api/Users", {"method": "GET"}),
        ("/api/Users/", {"method": "POST"}),
        ("/api/Feedbacks", {"method": "GET"}),
        ("/rest/products/search?q=:id", {"method": "GET", "params": ["q"]}),
        ("/rest/admin/application-configuration", {"method": "GET"}),
    ]
    recon = _recon_with_endpoints(server, paths)
    settings = RipperSettings(url=server)
    scanner = APISecurityScanner(RipReport(url=server), settings, recon=recon)
    scanner._recon = recon
    urls = scanner._collect_candidate_urls()
    top = urls[:6]
    assert any(u.endswith("/api/Users") for u in top), top
    assert any("search" in u for u in top), top
    # Trailing-slash duplicate of the same collection is one candidate.
    assert sum(1 for u in urls if u.rstrip("/").endswith("/api/Users")) == 1
    # SPA client routes never outrank API collections.
    assert not any("/route-" in u for u in urls[:4]), top


def test_vulns_targets_prioritize_search_and_dedup_shapes(server):
    from app.scanners.vulns import VulnScanner

    paths = []
    for i in range(60):
        paths.append((f"/route-{i}", {
            "method": "ROUTE", "client_route": True,
            "params": ["q"], "inferred_params": ["q"],
            "param_sources": {"q": "inferred"}}))
    paths += [
        ("/rest/products/search", {
            "method": "GET", "params": ["q"],
            "param_sources": {"q": "js_form"}}),
        ("/rest/products/search/", {
            "method": "GET", "params": ["q"],
            "param_sources": {"q": "js_form"}}),
    ]
    recon = _recon_with_endpoints(server, paths)
    settings = RipperSettings(url=server)
    scanner = VulnScanner(RipReport(url=server), settings)
    scanner._recon = recon
    targets = scanner._collect_targets()
    assert targets, "no targets collected"
    first = targets[0]
    assert first["base_url"].rstrip("/").endswith("/rest/products/search"), \
        [t["base_url"] for t in targets[:5]]
    search_targets = [t for t in targets
                      if t["base_url"].rstrip("/").endswith(
                          "/rest/products/search") and t["param"] == "q"]
    assert len(search_targets) == 1


def test_headers_wildcard_cors_one_finding_per_origin(server, tmp_path):
    from app.scanners.headers import HeaderScanner

    files = [FileResult(
        url=f"{server}/", local_path=str(tmp_path / "index.html"), status=200,
        content_type="text/html",
        response_headers={"Access-Control-Allow-Origin": "*",
                          "Content-Type": "text/html"})]
    (tmp_path / "index.html").write_text("<html></html>")
    for i in range(30):
        p = tmp_path / f"f{i}.js"
        p.write_text("x")
        files.append(FileResult(
            url=f"{server}/chunk-{i}.js", local_path=str(p), status=200,
            content_type="application/javascript",
            response_headers={"Access-Control-Allow-Origin": "*",
                              "Content-Type": "application/javascript"}))
    report = RipReport(url=server, files=files)
    scanner = HeaderScanner(report, RipperSettings(url=server))
    result = scanner.scan()
    cors = [f for f in result.findings if "Wildcard CORS" in f.title]
    assert len(cors) == 1, [f.url for f in cors]


def test_validation_engine_cors_duplicates_validate_once(server):
    from app.validation.engine import ValidationEngine

    recon = ReconReport(url=server)
    recon.scan_results = [ScanResult(scanner_name="headers", findings=[
        Finding(severity=Severity.MEDIUM, category="headers",
                title="Wildcard CORS policy", description="cors",
                evidence="*", url=f"{server}/chunk-{i}.js",
                confidence="POSSIBLE")
        for i in range(12)])]
    engine = ValidationEngine(RipperSettings(url=server, timeout=5))
    engine.validate_report(recon)
    cors_hits = [h for h in _Handler.hits if "chunk-" in h]
    # One origin-level verdict, not 12 x (baseline+2 probes).
    assert len(cors_hits) <= 5, cors_hits


# ---------------------------------------------------------------------------
# Exposed-file signatures: metrics + serve-index listing verify;
# intended-public files do not.
# ---------------------------------------------------------------------------

def _paths_finding(server, path):
    return Finding(severity=Severity.LOW, category="paths", title=path,
                   description="path", url=server + path,
                   confidence="LIKELY",
                   metadata={"status_code": 200})


def test_exposed_files_validator_verifies_prometheus_metrics(server):
    from app.validation.exposed_files import ExposedFilesValidator

    f = _paths_finding(server, "/metrics")
    ExposedFilesValidator(RipperSettings(url=server, timeout=5)).validate(f)
    assert f.confidence == "VERIFIED", f.metadata
    assert f.metadata.get("proof")


def test_exposed_files_validator_verifies_serve_index_listing(server):
    from app.validation.exposed_files import ExposedFilesValidator
    from app.scanners.paths import detect_directory_listing

    assert detect_directory_listing(LISTING)
    f = _paths_finding(server, "/files/")
    ExposedFilesValidator(RipperSettings(url=server, timeout=5)).validate(f)
    assert f.confidence == "VERIFIED", f.metadata


def test_exposed_files_validator_does_not_verify_public_security_txt(server):
    from app.validation.exposed_files import ExposedFilesValidator

    for path in ("/.well-known/security.txt", "/robots.txt"):
        f = _paths_finding(server, path)
        ExposedFilesValidator(
            RipperSettings(url=server, timeout=5)).validate(f)
        assert f.confidence != "VERIFIED", (path, f.metadata)


# ---------------------------------------------------------------------------
# SQLi validator: double-embedded LIKE search, non-matching original
# ---------------------------------------------------------------------------

def test_sqli_validator_verifies_like_search_with_nonmatching_original(server):
    from app.validation.sqli import SQLiValidator

    f = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="SQLi: q @ /rest/products/search",
        description="SQL injection candidate",
        url=f"{server}/rest/products/search?q=test%27",
        confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection (error-based)",
                  "parameter": "q", "payload": "'", "original": "test",
                  "method": "GET"})
    SQLiValidator(RipperSettings(url=server, timeout=5)).validate(f)
    assert f.confidence == "VERIFIED", f.metadata.get("validation_note")
    # Empty-base LIKE differential proves it without grinding every
    # boolean/error/timing family (was 18 requests on this fixture).
    assert len(_Handler.hits) <= 9, _Handler.hits


def test_analyze_exposure_bulk_email_role(server):
    from app.scanners.api_security import analyze_json_exposure

    payload = {"data": [{"id": i, "email": f"u{i}@x.test",
                         "role": "customer"} for i in range(6)]}
    analysis = analyze_json_exposure(payload)
    assert analysis["bulk_pii_fields"], analysis


# ---------------------------------------------------------------------------
# Cold proof scanner: robots chain, file dir, error disclosure,
# excessive data (api_security off), bounded + unauthenticated.
# ---------------------------------------------------------------------------

def test_cold_proof_scanner_chains_and_proofs(server):
    from app.scanners.cold_proof import ColdProofScanner

    paths = _spa_flood(30) + [
        ("/api/Users", {"method": "GET"}),
        ("/api/Feedbacks", {"method": "GET"}),
        ("/rest/products/search", {"method": "GET", "params": ["q"],
                                   "param_sources": {"q": "js_form"}}),
        ("/files/", {"method": "GET"}),
        ("/metrics", {"method": "GET"}),
    ]
    recon = _recon_with_endpoints(server, paths)
    settings = RipperSettings(url=server, timeout=5)
    settings.scan_api_security = False
    scanner = ColdProofScanner(RipReport(url=server), settings, recon=recon)
    scanner._recon = recon
    result = scanner.scan()
    titles = [f.title for f in result.findings]
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    assert "Excessive Data Exposure" in vtitles, titles
    assert "Directory Listing" in vtitles or "Exposed Files" in vtitles, titles
    assert "acquisitions.md" in vtitles or "Confidential" in vtitles, titles
    assert "vault.kdbx" in vtitles, titles  # double-encoded NUL bypass
    assert "Error Disclosure" in vtitles or "Stack Trace" in vtitles, titles
    # robots.txt chain is recorded as the discovery source.
    assert any("robots" in json.dumps(f.metadata).lower()
               for f in result.findings), titles
    # security.txt alone is not a verified vuln.
    assert not any("security.txt" in f.title and f.confidence == "VERIFIED"
                   for f in result.findings)
    # Bounded + unauthenticated.
    assert len(_Handler.hits) <= 45, _Handler.hits
    assert not _Handler.auth_seen
    # Every VERIFIED carries proof with a verbatim quote in a snippet.
    for f in verified:
        proof = f.metadata.get("proof") or {}
        assert proof, f.title
        quote = proof.get("evidence_quote")
        if quote:
            blob = (proof.get("response") or {}).get("body_snippet", "")
            assert quote in blob, f.title


def test_vulns_ignored_param_early_exit_economy(server):
    """A parameter the app ignores (identical response to every probe)
    must not burn the full XSS+SQLi+SSTI payload families."""
    from app.scanners.vulns import VulnScanner

    # /route-1 is the SPA catch-all: identical body for any q value.
    recon = _recon_with_endpoints(server, [
        ("/route-1", {"method": "GET", "client_route": True,
                      "params": ["q"],
                      "param_sources": {"q": "inferred"}})])
    scanner = VulnScanner(RipReport(url=server),
                          RipperSettings(url=server, timeout=5))
    scanner._recon = recon
    result = scanner.scan()
    assert result.metadata.get("tested") == 1
    # Was ~35 requests/target; identical-response early exits cut it.
    assert len(_Handler.hits) <= 14, _Handler.hits


def test_vulns_per_endpoint_target_cap(server):
    paths = [("/rest/products/search",
              {"method": "GET", "params": ["q"],
               "param_sources": {"q": "observed"}})]
    for i in range(12):
        paths.append(("/api/account",
                      {"method": "GET", "params": [f"p{i}"],
                       "param_sources": {f"p{i}": "inferred"}}))
    from app.scanners.vulns import VulnScanner
    recon = _recon_with_endpoints(server, paths)
    scanner = VulnScanner(RipReport(url=server),
                          RipperSettings(url=server))
    scanner._recon = recon
    targets = scanner._collect_targets()
    same = [t for t in targets if t["base_url"].endswith("/api/account")]
    assert len(same) <= 3, same
    assert any("search" in t["base_url"] for t in targets)
