"""White-box lane, candidate reconciliation, template clustering/calibration."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

from app.candidates import build_candidate_queue, queue_is_incomplete
from app.cli import build_parser, run_cli, _scan_target
from app.hypothesis import generate_hypotheses
from app.models import (
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.report import generate_html_report, generate_json_report
from app.templates import TemplateRunner, TemplateScanner, parse_template_text, path_shape
from app.whitebox import WhiteBoxScanner, analyse_source_tree
from app.worker import RipperWorker


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start(handler):
    server = _ThreadedServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _stop(server):
    server.shutdown()
    server.server_close()


def _write_source(root: Path) -> None:
    (root / "app.py").write_text(
        """
from flask import Flask, request
import os, pickle, requests
app = Flask(__name__)

@app.route('/admin/users/<int:user_id>', methods=['POST'])
def update_user(user_id):
    q = "SELECT * FROM users WHERE id=" + str(user_id)
    cursor.execute(q)
    os.system("ping " + request.args.get("host", ""))
    pickle.loads(request.data)
    return requests.get(request.args.get("url")).text

@app.get('/profile')
@login_required
def profile():
    return open(os.path.join('/srv/files', request.args.get('name', ''))).read()

@app.get('/safe')
def safe():
    cursor.execute("SELECT * FROM users WHERE id=%s", (1,))
    return requests.get("https://example.invalid/health").text
""",
        encoding="utf-8",
    )
    (root / "server.js").write_text(
        """
const app = require('express')();
app.get('/api/orders/:id', requireAuth, (req, res) => {
  db.query(`SELECT * FROM orders WHERE id=${req.params.id}`);
});
app.post('/api/fetch', (req, res) => fetch(req.body.url));
""",
        encoding="utf-8",
    )
    (root / "routes.go").write_text(
        """
package main
func main() {
  r.GET("/api/items/:id", authMiddleware, getItem)
  http.HandleFunc("/download", download)
}
""",
        encoding="utf-8",
    )
    (root / "node_modules").mkdir()
    (root / "node_modules" / "ignored.js").write_text(
        "app.get('/ignored', (req,res)=>eval(req.query.x));", encoding="utf-8")


def test_whitebox_routes_guards_sinks_and_confidence_ceiling(tmp_path):
    _write_source(tmp_path)
    analysis = analyse_source_tree(str(tmp_path))

    routes = {(r.method, r.path): r for r in analysis.routes}
    assert routes[("POST", "/admin/users/{user_id}")].auth_guard == "unguarded"
    assert routes[("GET", "/profile")].auth_guard == "guarded"
    assert routes[("GET", "/api/orders/{id}")].auth_guard == "guarded"
    assert routes[("POST", "/api/fetch")].auth_guard == "unguarded"
    assert routes[("GET", "/api/items/{id}")].framework == "go"
    assert ("ANY", "/download") in routes
    assert all("ignored" not in r.path for r in analysis.routes)

    kinds = {c.kind for c in analysis.candidates}
    assert {
        "unguarded-route", "sql-concat", "shell-exec",
        "unsafe-deserialization", "ssrf-fetch", "file-path-join",
    } <= kinds
    assert all(c.confidence == "POSSIBLE" for c in analysis.candidates)
    assert all(c.file_path and c.line_number > 0 for c in analysis.candidates)
    # Parameterized SQL and constant URL fetch in /safe are not candidates.
    assert not any(c.route and c.route.path == "/safe" for c in analysis.candidates)

    settings = RipperSettings(
        url="http://127.0.0.1:9999", whitebox_source_dir=str(tmp_path))
    result = WhiteBoxScanner(RipReport(url=settings.url), settings).scan()
    assert result.findings
    assert all(f.confidence == "POSSIBLE" for f in result.findings)
    assert all(f.metadata["static_only"] for f in result.findings)
    assert result.metadata["summary"]["static_confidence_ceiling"] == "POSSIBLE"


def test_whitebox_candidates_feed_hypotheses_and_queue(tmp_path):
    _write_source(tmp_path)
    settings = RipperSettings(
        url="http://127.0.0.1:9999", whitebox_source_dir=str(tmp_path))
    result = WhiteBoxScanner(RipReport(url=settings.url), settings).scan()
    recon = ReconReport(url=settings.url, scan_results=[result])

    hyps = generate_hypotheses(recon, None, settings.url, settings)
    whitebox_hyps = [h for h in hyps if h.source == "whitebox"]
    assert {h.check_family for h in whitebox_hyps} >= {
        "sqli", "command-injection", "deserialization", "ssrf", "path-traversal"}
    assert all(h.state == "pending" for h in whitebox_hyps)

    queue = build_candidate_queue(recon)
    assert queue["summary"]["incomplete"] > 0
    assert queue["summary"]["complete"] is False
    assert queue["summary"]["clean"] is False
    assert queue["summary"]["ci_exit_code"] == 6
    assert queue_is_incomplete(queue)


def test_candidate_queue_reconciles_all_states_and_report():
    recon = ReconReport(
        url="http://127.0.0.1:9999",
        scan_results=[
            ScanResult(scanner_name="vulns", findings=[
                Finding(Severity.HIGH, "sqli", "Verified SQLi", "proof",
                        url="http://127.0.0.1:9999/search?q=x",
                        confidence="VERIFIED",
                        metadata={"check_family": "sqli", "proof": {"x": 1}}),
                Finding(Severity.MEDIUM, "xss", "Possible XSS", "lead",
                        url="http://127.0.0.1:9999/comment",
                        confidence="POSSIBLE",
                        metadata={"check_family": "xss"}),
            ]),
            ScanResult(scanner_name="templates", findings=[], metadata={
                "skipped_templates": [{
                    "template_id": "code-check", "source_path": "code.yaml",
                    "reasons": ["unsupported code section"], "fully_skipped": True,
                }],
                "suppressed_matches": [{
                    "template_id": "catchall", "url": "http://127.0.0.1:9999/admin",
                    "reason": "calibration baseline matched", "severity": "high",
                }],
            }),
        ],
        hypothesis_ledger={"hypotheses": [
            {"id": "hyp-1", "check_family": "sqli", "scanner": "vulns",
             "title": "sqli check", "endpoint": "http://127.0.0.1:9999/search?q=x",
             "state": "confirmed", "outcome_reason": "matching finding"},
            {"id": "hyp-2", "check_family": "cors", "scanner": "cors",
             "title": "cors check", "endpoint": "http://127.0.0.1:9999/api",
             "state": "refuted", "outcome_reason": "check ran clean"},
            {"id": "hyp-3", "check_family": "idor", "scanner": "bola",
             "title": "idor check", "endpoint": "http://127.0.0.1:9999/api/users/1",
             "state": "inconclusive", "outcome_reason": "only 5xx"},
        ]},
    )
    recon.candidate_queue = build_candidate_queue(recon)
    counts = recon.candidate_queue["summary"]["counts"]
    assert counts["exploited-or-confirmed"] == 1
    assert counts["queued"] == 1
    assert counts["blocked"] == 2  # skipped template + inconclusive hypothesis
    assert counts["discarded"] == 2  # suppressed template + refuted hypothesis
    merged = [c for c in recon.candidate_queue["candidates"]
              if c["family"] == "sqli"][0]
    assert set(merged["sources"]) == {"scanner", "hypothesis"}
    assert merged["hypothesis_ids"] == ["hyp-1"]

    html = generate_html_report(recon)
    assert "Candidate Reconciliation Queue" in html
    assert "INCOMPLETE" in html
    data = json.loads(generate_json_report(recon))
    assert data["candidate_queue"]["summary"]["incomplete"] == 3


def test_cli_exit_6_for_incomplete_queue_and_clean_complete(tmp_path):
    incomplete = ReconReport(
        url="https://example.com",
        rip_report=RipReport(url="https://example.com"),
        scan_results=[ScanResult(scanner_name="vulns", findings=[
            Finding(Severity.MEDIUM, "xss", "Possible XSS", "lead",
                    url="https://example.com/comment", confidence="POSSIBLE",
                    metadata={"check_family": "xss"}),
        ])],
    )

    def mock_run(self):
        self.report = incomplete

    with patch("app.worker.RipperWorker.run", mock_run):
        opts = build_parser().parse_args(
            ["https://example.com", "-o", str(tmp_path / "rep.html"), "-q"])
        assert _scan_target("https://example.com", opts) == 6
        opts_allow = build_parser().parse_args([
            "https://example.com", "-o", str(tmp_path / "rep2.html"), "-q",
            "--allow-incomplete-candidates"])
        assert _scan_target("https://example.com", opts_allow) == 0

    clean = ReconReport(
        url="https://example.com",
        rip_report=RipReport(url="https://example.com"),
        scan_results=[],
        candidate_queue={"summary": {"incomplete": 0, "complete": True},
                         "candidates": []},
    )

    def mock_clean(self):
        self.report = clean

    with patch("app.worker.RipperWorker.run", mock_clean):
        opts = build_parser().parse_args(
            ["https://example.com", "-o", str(tmp_path / "clean.html"), "-q"])
        assert _scan_target("https://example.com", opts) == 0


def test_source_only_cli_exit_6_and_json(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    _write_source(source)
    out_json = tmp_path / "whitebox.json"
    code = run_cli([
        "--source-dir", str(source), "--json", str(out_json), "-q"])
    assert code == 6
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["whitebox"]["summary"]["candidates"] > 0
    assert data["candidate_queue"]["summary"]["complete"] is False
    assert data["candidate_queue"]["summary"]["clean"] is False

    assert run_cli([
        "--source-dir", str(source), "--allow-incomplete-candidates", "-q"]) == 0
    assert run_cli(["--source-dir", str(tmp_path / "missing"), "-q"]) == 1


class _TemplateHandler(http.server.BaseHTTPRequestHandler):
    counts = {}

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body):
        payload = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path = urlparse(self.path).path
        self.__class__.counts[path] = self.__class__.counts.get(path, 0) + 1
        if path == "/config":
            self._send(200, "environment=staging marker")
        elif path == "/real":
            self._send(200, "real endpoint marker")
        elif path == "/page":
            self._send(200, "unique account dashboard content alpha beta gamma")
        elif path.startswith("/.__webripper_calibration_"):
            if getattr(self.__class__, "soft404", False):
                self._send(200, "catchall marker")
            elif getattr(self.__class__, "soft404_page", False):
                self._send(200, "generic shell navigation footer")
            else:
                self._send(404, "not found")
        elif getattr(self.__class__, "soft404", False):
            self._send(200, "catchall marker")
        else:
            self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        self.rfile.read(length)
        path = urlparse(self.path).path
        self.__class__.counts[path] = self.__class__.counts.get(path, 0) + 1
        self._send(200, "posted marker")


def _template(template_id, method, path, word="marker"):
    return parse_template_text(f"""
id: {template_id}
info:
  name: {template_id}
  severity: high
http:
  - method: {method}
    path: ["{{{{BaseURL}}}}{path}"]
    matchers:
      - type: word
        words: ["{word}"]
""")


def test_template_clustering_dedupes_safe_requests_only():
    assert path_shape("http://x.test/users/123/orders/550e8400-e29b-41d4-a716-446655440000?q=1") == \
        "/users/{id}/orders/{id}?q"
    _TemplateHandler.counts = {}
    _TemplateHandler.soft404 = False
    _TemplateHandler.soft404_page = False
    server, base = _start(_TemplateHandler)
    try:
        settings = RipperSettings(url=base, timeout=5, template_budget=20)
        report = TemplateRunner(settings=settings).run(
            [_template("one", "GET", "/config"),
             _template("two", "GET", "/config")],
            target_url=base)
        assert len(report.findings) == 2
        assert _TemplateHandler.counts["/config"] == 1
        assert report.cluster_stats["deduped_requests"] == 1
        assert report.cluster_stats["calibration_requests"] == 1
        assert report.requests_sent == 2  # one probe + one calibration
        assert report.clusters[0]["key"] == "GET /config"

        _TemplateHandler.counts = {}
        report = TemplateRunner(settings=settings).run(
            [_template("post-one", "POST", "/echo"),
             _template("post-two", "POST", "/echo")],
            target_url=base)
        assert len(report.findings) == 2
        assert _TemplateHandler.counts["/echo"] == 2
        assert report.cluster_stats["deduped_requests"] == 0
    finally:
        _stop(server)


def test_template_calibration_suppresses_soft404_and_keeps_distinct():
    _TemplateHandler.counts = {}
    _TemplateHandler.soft404 = True
    _TemplateHandler.soft404_page = False
    server, base = _start(_TemplateHandler)
    try:
        settings = RipperSettings(url=base, timeout=5, template_budget=20)
        report = TemplateRunner(settings=settings).run(
            [_template("catchall-check", "GET", "/admin")], target_url=base)
        assert report.findings == []
        assert len(report.suppressed_matches) == 1
        assert "soft-404" in report.suppressed_matches[0]["reason"]
        assert report.calibrations[0]["catch_all_suspected"] is True

        _TemplateHandler.soft404 = False
        report = TemplateRunner(settings=settings).run(
            [_template("real-check", "GET", "/real")], target_url=base)
        assert len(report.findings) == 1
        assert report.findings[0].confidence == "POSSIBLE"
        assert report.findings[0].metadata["calibration_status"] == "baseline_distinct"

        # Negative matcher: baseline also lacks the header, but the page is
        # not the catch-all page, so the match must not be suppressed.
        _TemplateHandler.soft404_page = True
        tmpl = parse_template_text("""
id: missing-header
info:
  name: Missing Header
  severity: medium
http:
  - method: GET
    path: ["{{BaseURL}}/page"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: header
        words: ["X-Content-Type-Options"]
        negative: true
""")
        report = TemplateRunner(settings=settings).run([tmpl], target_url=base)
        assert len(report.findings) == 1
        assert report.suppressed_matches == []
    finally:
        _TemplateHandler.soft404 = False
        _TemplateHandler.soft404_page = False
        _stop(server)


def test_template_scanner_metadata_feeds_candidate_queue(tmp_path):
    (tmp_path / "catchall.yaml").write_text("""
id: catchall-check
info:
  name: Catchall Check
  severity: high
http:
  - method: GET
    path: ["{{BaseURL}}/admin"]
    matchers:
      - type: word
        words: ["catchall marker"]
""", encoding="utf-8")
    _TemplateHandler.counts = {}
    _TemplateHandler.soft404 = True
    server, base = _start(_TemplateHandler)
    try:
        settings = RipperSettings(
            url=base, timeout=5, template_dir=str(tmp_path), template_budget=10)
        result = TemplateScanner(RipReport(url=base), settings).scan()
        assert result.findings == []
        assert len(result.metadata["suppressed_matches"]) == 1
        assert result.metadata["cluster_stats"]["suppressed_matches"] == 1
        queue = build_candidate_queue(
            ReconReport(url=base, scan_results=[result]))
        assert queue["summary"]["counts"]["discarded"] == 1
        assert queue["summary"]["complete"] is True
    finally:
        _TemplateHandler.soft404 = False
        _stop(server)


def test_worker_whitebox_integration(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    _write_source(source)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            body = b"<html>home</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _start(Handler)
    try:
        settings = RipperSettings(
            url=base,
            output_dir=str(tmp_path / "out"),
            profile="quick",
            depth=1,
            timeout=5,
            dynamic_capture=False,
            use_external_tools=False,
            enable_zap=False,
            whitebox_source_dir=str(source),
            active_scanners=["whitebox"],
        )
        worker = RipperWorker(settings)
        worker.run()
        assert worker.report is not None
        assert worker.report.whitebox["summary"]["candidates"] > 0
        assert worker.report.candidate_queue["summary"]["incomplete"] > 0
        assert any(
            h.get("source") == "whitebox"
            for h in worker.report.hypothesis_ledger.get("hypotheses", []))
    finally:
        _stop(server)
