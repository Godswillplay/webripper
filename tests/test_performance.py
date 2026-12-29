"""Performance regression tests proving redundant requests and hot loops are eliminated."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import pytest

from app.dedup.cluster import cluster_findings
from app.dedup.simhash import (
    compute_finding_simhash,
    extract_endpoint_shape,
    simhash_hamming_distance,
)
from app.models import (
    FileResult,
    Finding,
    ReconReport,
    RipperSettings,
    RipReport,
    ScanResult,
    Severity,
)
from app.ripper import WebRipper
from app.scanners.cors import CORSScanner
from app.scanners.endpoints import EndpointScanner
from app.scanners.vulns import VulnScanner


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _stop_server(server):
    server.shutdown()
    server.server_close()


def test_ripper_deep_scan_does_not_redownload_js_css(tmp_path):
    """Assets fetched during _deep_scan must be reused rather than re-GETted in _download_all."""
    counts: Counter = Counter()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body, ct="text/html"):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_HEAD(self):
            self._send(404, "", "text/plain")

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            with lock:
                counts[path] += 1
            if path == "/":
                self._send(
                    200,
                    "<html><head>"
                    "<link rel='stylesheet' href='/static/app.css'>"
                    "<script src='/static/bundle.js'></script>"
                    "</head><body>ok</body></html>",
                )
            elif path == "/static/bundle.js":
                self._send(200, "import '/static/extra.js';", "application/javascript")
            elif path == "/static/extra.js":
                self._send(200, "fetch('/api/data');", "application/javascript")
            elif path == "/static/app.css":
                self._send(200, "body { color: black; }", "text/css")
            elif path == "/api/data":
                self._send(200, '{"ok": true}', "application/json")
            else:
                self._send(404, "not found", "text/plain")

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(
            url=base + "/",
            output_dir=str(tmp_path / "out"),
            dynamic_capture=False,
            delay=0.0,
            workers=4,
            timeout=5,
        )
        ripper = WebRipper(settings, lambda e: None)
        report = asyncio.run(ripper.run())

        for asset in ("/static/bundle.js", "/static/extra.js", "/static/app.css"):
            assert counts[asset] == 1, f"Expected 1 GET for {asset}, got {counts[asset]}"

        saved_urls = {f.url for f in report.files if f.status == 200 and f.local_path and os.path.isfile(f.local_path)}
        assert f"{base}/static/bundle.js" in saved_urls
        assert f"{base}/static/extra.js" in saved_urls
        assert f"{base}/static/app.css" in saved_urls
        assert f"{base}/api/data" in saved_urls
    finally:
        _stop_server(server)


def test_ripper_robots_txt_not_triple_fetched(tmp_path):
    """robots.txt fetched in Phase 0 must not be re-HEADed or re-GETted in later phases."""
    requests_log = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body, ct="text/plain"):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_HEAD(self):
            with lock:
                requests_log.append(("HEAD", self.path))
            if self.path == "/robots.txt":
                self._send(200, "")
            else:
                self._send(404, "")

        def do_GET(self):
            with lock:
                requests_log.append(("GET", self.path))
            if self.path == "/":
                self._send(
                    200,
                    "<html><body><a href='/secret/a'>no</a></body></html>",
                    "text/html",
                )
            elif self.path == "/robots.txt":
                self._send(200, "User-agent: *\nDisallow: /secret/\n", "text/plain")
            else:
                self._send(404, "not found")

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(
            url=base + "/",
            output_dir=str(tmp_path / "rob"),
            respect_robots=True,
            dynamic_capture=False,
            delay=0.0,
            timeout=5,
        )
        ripper = WebRipper(settings, lambda e: None)
        report = asyncio.run(ripper.run())

        robots_reqs = [r for r in requests_log if r[1] == "/robots.txt"]
        assert len(robots_reqs) == 1, f"Expected 1 request for /robots.txt, got {robots_reqs}"
        assert any(
            f.url == f"{base}/robots.txt" and f.local_path and os.path.isfile(f.local_path)
            for f in report.files
        )
        assert not ripper._is_robot_allowed(f"{base}/secret/a")
    finally:
        _stop_server(server)


def test_ripper_well_known_probed_concurrently(tmp_path):
    """Well-known path probing should run concurrently when delay is 0."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            time.sleep(0.03)
            self.send_response(404)
            self.send_header("Connection", "close")
            self.end_headers()

        def do_GET(self):
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(
            url=base + "/",
            output_dir=str(tmp_path / "wk"),
            dynamic_capture=False,
            respect_robots=False,
            delay=0.0,
            workers=6,
            timeout=5,
        )
        ripper = WebRipper(settings, lambda e: None)
        t0 = time.perf_counter()
        asyncio.run(ripper.run())
        elapsed = time.perf_counter() - t0
        # 10 well-known paths * 30ms serial = 300ms+; concurrent with 6 workers should finish well under 220ms
        assert elapsed < 0.22, f"Well-known probe appears serial: {elapsed:.3f}s"
    finally:
        _stop_server(server)


def test_cors_scanner_skips_redundant_endpoint_scan_when_recon_has_endpoints(tmp_path):
    """CORSScanner must not re-run EndpointScanner when recon already contains endpoint results."""
    js_path = tmp_path / "app.js"
    js_path.write_text("fetch('/api/from-js');", encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(url=base + "/", delay=0.0, timeout=5)
        report = RipReport(
            url=base + "/",
            files=[
                FileResult(
                    url=f"{base}/app.js",
                    status=200,
                    content_type="application/javascript",
                    local_path=str(js_path),
                )
            ],
        )
        recon = ReconReport(
            url=base + "/",
            rip_report=report,
            scan_results=[
                ScanResult(
                    scanner_name="endpoints",
                    description="precomputed",
                    metadata={"total_unique_endpoints": 1},
                    findings=[
                        Finding(
                            severity=Severity.INFO,
                            category="endpoints",
                            title="/api/from-js",
                            description="GET /api/from-js",
                            url=f"{base}/api/from-js",
                        )
                    ],
                )
            ],
        )
        scanner = CORSScanner(report, settings, recon=recon)
        with patch.object(EndpointScanner, "scan", wraps=EndpointScanner.scan) as spy:
            scanner.scan()
            assert spy.call_count == 0, f"CORSScanner redundantly ran EndpointScanner.scan() {spy.call_count} time(s)"
    finally:
        _stop_server(server)


def test_cors_scanner_probes_urls_concurrently_when_no_delay():
    """CORSScanner should probe multiple URLs concurrently when delay is 0."""
    hit_urls = set()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            time.sleep(0.02)
            with lock:
                hit_urls.add(self.path)
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(url=base + "/", delay=0.0, timeout=5)
        report = RipReport(url=base + "/")
        recon = ReconReport(
            url=base + "/",
            rip_report=report,
            scan_results=[
                ScanResult(
                    scanner_name="endpoints",
                    description="precomputed",
                    findings=[
                        Finding(
                            severity=Severity.INFO,
                            category="endpoints",
                            title=f"/api/r{i}",
                            description="ep",
                            url=f"{base}/api/r{i}",
                        )
                        for i in range(8)
                    ],
                )
            ],
        )
        scanner = CORSScanner(report, settings, recon=recon)
        t0 = time.perf_counter()
        scanner.scan()
        elapsed = time.perf_counter() - t0
        # 9 URLs * 4 probes * 20ms serial = 720ms+; concurrent should finish well under 450ms
        assert elapsed < 0.45, f"CORSScanner probing appears serial: {elapsed:.3f}s"
        for i in range(8):
            assert f"/api/r{i}" in hit_urls
    finally:
        _stop_server(server)


def test_vuln_scanner_caches_baseline_across_sqli_and_ssrf():
    """VulnScanner must reuse the target baseline request across _test_sqli and _test_ssrf."""
    baseline_hits = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/api/fetch?url=baseline_val":
                with lock:
                    baseline_hits.append(self.path)
            body = b"<html><body>normal response</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(url=base + "/", delay=0.0, timeout=5)
        report = RipReport(
            url=base + "/",
            files=[FileResult(url=f"{base}/api/fetch?url=baseline_val", status=200, content_type="text/html")],
        )
        VulnScanner(report, settings).scan()
        assert len(baseline_hits) == 1, f"Expected 1 baseline request, got {len(baseline_hits)}"
    finally:
        _stop_server(server)


def test_vuln_scanner_runs_targets_concurrently_when_no_delay():
    """VulnScanner must actually run targets concurrently using its semaphore when delay is 0."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            time.sleep(0.012)
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    server, base = _start_server(Handler)
    try:
        settings = RipperSettings(url=base + "/", delay=0.0, timeout=5)
        report = RipReport(
            url=base + "/",
            files=[
                FileResult(url=f"{base}/p{i}?q=val{i}", status=200, content_type="text/html")
                for i in range(5)
            ],
        )
        t0 = time.perf_counter()
        VulnScanner(report, settings).scan()
        elapsed = time.perf_counter() - t0
        # 5 targets * 23 requests * 12ms serial = ~1.38s; with sem=5 concurrent ~0.35s
        assert elapsed < 0.85, f"VulnScanner appears serial: {elapsed:.3f}s"
    finally:
        _stop_server(server)


def test_endpoint_scanner_reuses_downloaded_files_instead_of_refetching(tmp_path):
    """EndpointScanner(fetch_discovered=True) must not re-GET URLs already downloaded locally."""
    hits: Counter = Counter()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            with lock:
                hits[path] += 1
            if path == "/api/new":
                body = b'{"created": true}'
                ct = "application/json"
            else:
                body = b"<html><body>downloaded already</body></html>"
                ct = "text/html"
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Allow", "GET, OPTIONS")
            self.send_header("Connection", "close")
            self.end_headers()

    server, base = _start_server(Handler)
    try:
        about_file = tmp_path / "about.html"
        about_file.write_text(
            "<html><body><a href='/api/new'>new</a>"
            "<form action='/submit' method='POST'><input name='item'></form></body></html>",
            encoding="utf-8",
        )
        js_file = tmp_path / "app.js"
        js_file.write_text("fetch('/api/new'); fetch('/about');", encoding="utf-8")

        downloaded_file = tmp_path / "users.json"
        downloaded_file.write_text(json.dumps({"username": "alice"}), encoding="utf-8")

        report = RipReport(
            url=base + "/",
            files=[
                FileResult(
                    url=f"{base}/about",
                    status=200,
                    content_type="text/html",
                    local_path=str(about_file),
                ),
                FileResult(
                    url=f"{base}/app.js",
                    status=200,
                    content_type="application/javascript",
                    local_path=str(js_file),
                ),
                FileResult(
                    url=f"{base}/api/users",
                    status=200,
                    content_type="application/json",
                    local_path=str(downloaded_file),
                ),
            ],
        )
        settings = RipperSettings(url=base + "/", delay=0.0, timeout=5)
        res = EndpointScanner(report, settings, fetch_discovered=True).scan()

        assert hits["/about"] == 0, f"Redundantly re-fetched /about ({hits['/about']} times)"
        assert hits["/api/users"] == 0, f"Redundantly re-fetched /api/users ({hits['/api/users']} times)"
        assert hits["/api/new"] == 1, f"Expected /api/new to be fetched once, got {hits['/api/new']}"
        titles = {f.title for f in res.findings}
        assert "/api/new" in titles
        assert "/submit" in titles
        assert "/api/users" in titles
    finally:
        _stop_server(server)


def test_cluster_findings_large_diverse_exact_and_fast():
    """cluster_findings must be exact (same clusters as Hamming<=4) and fast on 2000+ findings."""
    findings = [
        Finding(
            severity=Severity.LOW,
            category="endpoints",
            title=f"Unique alpha beta gamma delta endpoint number {i}",
            description="test",
            evidence=f"GET /api/v1/resource{i}/detail response body sample text ok {i}",
            url=f"http://127.0.0.1:8000/api/v1/resource{i}/detail",
        )
        for i in range(2000)
    ]
    # Add two near-duplicate findings that must merge into one cluster
    dup_a = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="SQLi: id @ /api/users/10",
        description="sqli",
        evidence="Payload ' OR 1=1-- caused error in query for user 10",
        url="http://127.0.0.1:8000/api/users/10",
    )
    dup_b = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="SQLi: id @ /api/users/25",
        description="sqli",
        evidence="Payload ' OR 1=1-- caused error in query for user 25",
        url="http://127.0.0.1:8000/api/users/25",
    )
    findings.extend([dup_a, dup_b])

    # Sanity check their hashes are within Hamming <= 4
    ha = compute_finding_simhash(dup_a.category, dup_a.title, extract_endpoint_shape(dup_a.url), dup_a.evidence)
    hb = compute_finding_simhash(dup_b.category, dup_b.title, extract_endpoint_shape(dup_b.url), dup_b.evidence)
    assert simhash_hamming_distance(ha, hb) <= 4

    t0 = time.perf_counter()
    clustered = cluster_findings(findings, max_distance=4)
    elapsed = time.perf_counter() - t0

    vuln_clusters = [f for f in clustered if f.category == "vulns"]
    assert len(vuln_clusters) == 1
    assert vuln_clusters[0].metadata.get("cluster_size") == 2
    assert elapsed < 0.5, f"cluster_findings too slow for 2002 findings: {elapsed:.3f}s"
