"""
Tests for Slice 12 (local fixtures only):
  1. Per-finding retest engine & CLI (retest subcommand + --retest flag)
  2. Permanent / Stored XSS rescan (verbatim canary check in later GET response)
  3. Scan plan estimate & actuals (pre-scan estimate, post-scan actuals, report storage)
"""

from __future__ import annotations

import html
import http.server
import json
import os
import socketserver
import threading
import time
from urllib.parse import parse_qs, urlparse

import pytest

from app.cli import build_parser, run_cli
from app.models import (
    EventType,
    FileResult,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.report import generate_html_report, generate_json_report
from app.retest import is_state_changing_finding, retest_report
from app.scan_plan import (
    estimate_scan_plan,
    finalize_scan_plan,
    format_scan_plan_actual,
    format_scan_plan_estimate,
)
from app.scanners.stored_xss import StoredXSSRescanner, rescan_stored_xss
from app.scanners.vulns import VulnScanner
from app.validation import ValidationEngine, XSSValidator
from app.worker import RipperWorker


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


def _write_json(path: str, payload: dict) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return path


# ===========================================================================
# 1. Per-finding Retest Tests
# ===========================================================================

def test_retest_classifies_still_present_fixed_inconclusive_and_skips_low_conf(tmp_path):
    received_headers = []
    secret_token = "api_key_fixture_" + "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh"

    class _FixtureHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            received_headers.append(dict(self.headers))
            parsed = urlparse(self.path)
            if parsed.path == "/cors-vuln":
                origin = self.headers.get("Origin")
                self.send_response(200)
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
            elif parsed.path == "/cors-fixed":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
            elif parsed.path == "/redirect-fixed":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Safe home</body></html>")
            elif parsed.path == "/.env":
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not Found")
            elif parsed.path == "/secret-live.js":
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(f"const k = '{secret_token}';".encode("utf-8"))
            elif parsed.path == "/secret-removed.js":
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(b"const k = '';")
            elif parsed.path == "/server-error":
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"Internal Server Error")
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"missing")

    server, base = _start_server(_FixtureHandler)
    try:
        report = {
            "url": base,
            "scans": [
                {
                    "scanner_name": "mixed",
                    "findings": [
                        {
                            "severity": "HIGH",
                            "category": "cors",
                            "title": "CORS Reflection Still Present",
                            "description": "Reflects origin with creds",
                            "url": f"{base}/cors-vuln",
                            "confidence": "VERIFIED",
                        },
                        {
                            "severity": "HIGH",
                            "category": "cors",
                            "title": "CORS Reflection Fixed",
                            "description": "Previously reflected origin",
                            "url": f"{base}/cors-fixed",
                            "confidence": "LIKELY",
                        },
                        {
                            "severity": "MEDIUM",
                            "category": "vulns",
                            "title": "Open Redirect Fixed",
                            "description": "Previously redirected externally",
                            "url": f"{base}/redirect-fixed?next=https://evil.example",
                            "confidence": "LIKELY",
                            "metadata": {"vuln_type": "Open Redirect", "parameter": "next"},
                        },
                        {
                            "severity": "CRITICAL",
                            "category": "paths",
                            "title": "Exposed .env Fixed",
                            "description": "Previously returned env vars",
                            "url": f"{base}/.env",
                            "confidence": "VERIFIED",
                            "metadata": {"status_code": 200},
                        },
                        {
                            "severity": "HIGH",
                            "category": "secrets",
                            "title": "Live Secret Still Present",
                            "description": "Exposed key",
                            "url": f"{base}/secret-live.js",
                            "evidence": f"api_key = '{secret_token}'",
                            "confidence": "VERIFIED",
                        },
                        {
                            "severity": "HIGH",
                            "category": "secrets",
                            "title": "Live Secret Removed",
                            "description": "Previously exposed key",
                            "url": f"{base}/secret-removed.js",
                            "evidence": f"api_key = '{secret_token}'",
                            "confidence": "LIKELY",
                        },
                        {
                            "severity": "HIGH",
                            "category": "cors",
                            "title": "CORS Server Error 500",
                            "description": "Returns 500 now",
                            "url": f"{base}/server-error",
                            "confidence": "VERIFIED",
                        },
                        {
                            "severity": "MEDIUM",
                            "category": "headers",
                            "title": "Missing Header No Validator",
                            "description": "No active validator",
                            "url": f"{base}/cors-fixed",
                            "confidence": "LIKELY",
                        },
                        {
                            "severity": "LOW",
                            "category": "cors",
                            "title": "Low Confidence Possible Skipped",
                            "description": "Should not be retested",
                            "url": f"{base}/cors-vuln",
                            "confidence": "POSSIBLE",
                        },
                        {
                            "severity": "INFO",
                            "category": "tech",
                            "title": "Info Finding Skipped",
                            "description": "Should not be retested",
                            "url": f"{base}/cors-vuln",
                            "confidence": "INFO",
                        },
                    ],
                }
            ],
        }
        report_file = _write_json(str(tmp_path / "prev_report.json"), report)
        cfg = RipperSettings(
            url=base,
            timeout=5,
            custom_headers={"X-Retest-Marker": "slice12"},
            auth_token="test-tok-123",
        )
        res = retest_report(report_file, settings=cfg)

        by_title = {r["title"]: r for r in res["results"]}
        assert res["summary"]["total_in_report"] == 10
        assert res["summary"]["skipped_low_confidence"] == 2
        assert res["summary"]["eligible"] == 8
        assert "Low Confidence Possible Skipped" not in by_title
        assert "Info Finding Skipped" not in by_title

        assert by_title["CORS Reflection Still Present"]["status"] == "still-present"
        assert by_title["CORS Reflection Still Present"]["fresh_evidence"]["proof"]
        assert by_title["CORS Reflection Fixed"]["status"] == "fixed"
        assert by_title["Open Redirect Fixed"]["status"] == "fixed"
        assert by_title["Exposed .env Fixed"]["status"] == "fixed"
        assert by_title["Live Secret Still Present"]["status"] == "still-present"
        assert by_title["Live Secret Still Present"]["fresh_evidence"]["token_present"] is True
        assert by_title["Live Secret Removed"]["status"] == "fixed"
        assert by_title["CORS Server Error 500"]["status"] == "inconclusive"
        assert by_title["CORS Server Error 500"]["reason"] == "server_error_5xx"
        assert by_title["Missing Header No Validator"]["status"] == "inconclusive"
        assert by_title["Missing Header No Validator"]["reason"] == "no_matching_validator"

        # Current config headers were honored
        assert any(h.get("X-Retest-Marker") == "slice12" for h in received_headers)
        assert any(h.get("Authorization") == "Bearer test-tok-123" for h in received_headers)
        assert res["summary"]["total_requests"] > 0
    finally:
        _stop_server(server)


def test_retest_blocks_state_changing_findings_by_default_and_allows_opt_in(tmp_path):
    hit_paths = []

    class _StateHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            hit_paths.append(("GET", self.path))
            origin = self.headers.get("Origin")
            self.send_response(200)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"ok")

        def do_POST(self):
            hit_paths.append(("POST", self.path))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"transferred")

    server, base = _start_server(_StateHandler)
    try:
        report = {
            "target": base,
            "findings": [
                {
                    "severity": "HIGH",
                    "category": "business_logic",
                    "title": "Negative Quantity Checkout",
                    "url": f"{base}/checkout",
                    "confidence": "VERIFIED",
                },
                {
                    "severity": "HIGH",
                    "category": "cors",
                    "title": "Flagged State-Changing Endpoint",
                    "url": f"{base}/transfer",
                    "confidence": "LIKELY",
                    "metadata": {"state_changing": True},
                },
                {
                    "severity": "HIGH",
                    "category": "vulns",
                    "title": "POST Transfer SQLi",
                    "url": f"{base}/api/transfer",
                    "confidence": "LIKELY",
                    "metadata": {"method": "POST", "parameter": "amount", "vuln_type": "SQL Injection"},
                },
                {
                    "severity": "HIGH",
                    "category": "vulns",
                    "title": "Stored XSS Comment",
                    "url": f"{base}/comments",
                    "confidence": "LIKELY",
                    "metadata": {"vuln_type": "Stored XSS", "stored_xss": True},
                },
            ],
        }
        report_file = _write_json(str(tmp_path / "sc_report.json"), report)

        # Default: ZERO requests sent to any state-changing finding
        res_safe = retest_report(report_file, settings=RipperSettings(url=base, timeout=5))
        assert hit_paths == []
        assert res_safe["summary"]["skipped_state_changing"] == 4
        assert res_safe["summary"]["total_requests"] == 0
        assert all(r["status"] == "inconclusive" and r["skipped"] is True for r in res_safe["results"])
        assert all(r["reason"] == "state_changing_requires_opt_in" for r in res_safe["results"])

        # Explicit opt-in: runs matching validators
        res_opt_in = retest_report(
            report_file,
            settings=RipperSettings(url=base, timeout=5),
            allow_state_changing=True,
        )
        assert res_opt_in["summary"]["skipped_state_changing"] == 0
        assert any(p == "/transfer" for _, p in hit_paths)
        by_title = {r["title"]: r for r in res_opt_in["results"]}
        assert by_title["Flagged State-Changing Endpoint"]["status"] == "still-present"
        assert by_title["Flagged State-Changing Endpoint"]["skipped"] is False
    finally:
        _stop_server(server)


def test_retest_scope_enforcement_and_rate_limit_delay(tmp_path):
    hit_times = []

    class _ScopeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            hit_times.append(time.monotonic())
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    server, base = _start_server(_ScopeHandler)
    try:
        report = {
            "url": base,
            "scans": [
                {
                    "scanner_name": "cors",
                    "findings": [
                        {
                            "severity": "HIGH",
                            "category": "cors",
                            "title": "In-Scope CORS",
                            "url": f"{base}/ok",
                            "confidence": "LIKELY",
                        },
                        {
                            "severity": "HIGH",
                            "category": "cors",
                            "title": "Out-of-Scope CORS",
                            "url": "http://127.0.0.1:1/never-hit",
                            "confidence": "VERIFIED",
                        },
                    ],
                }
            ],
        }
        report_file = _write_json(str(tmp_path / "scope_report.json"), report)

        # Cross-origin override rejected when include_external=False
        with pytest.raises(ValueError, match="Target mismatch"):
            retest_report(report_file, settings=RipperSettings(url="http://127.0.0.1:1", timeout=2))

        # Rate limit delay honored and out-of-scope finding skipped with 0 requests
        res = retest_report(
            report_file,
            settings=RipperSettings(url=base, timeout=5, delay=0.05),
        )
        by_title = {r["title"]: r for r in res["results"]}
        assert by_title["Out-of-Scope CORS"]["status"] == "inconclusive"
        assert by_title["Out-of-Scope CORS"]["reason"] == "out_of_scope"
        assert res["summary"]["skipped_out_of_scope"] == 1
        assert by_title["In-Scope CORS"]["status"] == "fixed"
        assert len(hit_times) >= 2
        assert (hit_times[1] - hit_times[0]) >= 0.04
    finally:
        _stop_server(server)


def test_retest_cli_subcommand_and_flag(tmp_path):
    class _CliHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/vuln":
                origin = self.headers.get("Origin")
                self.send_response(200)
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(b"ok")
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"clean")

    server, base = _start_server(_CliHandler)
    try:
        # Report with still-present -> exit code 2
        r_present = _write_json(str(tmp_path / "present.json"), {
            "url": base,
            "findings": [{
                "severity": "HIGH",
                "category": "cors",
                "title": "Still Vulnerable",
                "url": f"{base}/vuln",
                "confidence": "VERIFIED",
            }],
        })
        out1 = str(tmp_path / "retest1.json")
        rc1 = run_cli(["retest", r_present, "-o", out1, "-q"])
        assert rc1 == 2
        data1 = json.loads(open(out1, encoding="utf-8").read())
        assert data1["summary"]["still_present"] == 1

        # Report with fixed -> exit code 0 via --retest flag
        r_fixed = _write_json(str(tmp_path / "fixed.json"), {
            "url": base,
            "findings": [{
                "severity": "HIGH",
                "category": "cors",
                "title": "Now Fixed",
                "url": f"{base}/clean",
                "confidence": "LIKELY",
            }],
        })
        out2 = str(tmp_path / "retest2.json")
        rc2 = run_cli(["--retest", r_fixed, "--json", out2, "-q"])
        assert rc2 == 0
        data2 = json.loads(open(out2, encoding="utf-8").read())
        assert data2["summary"]["fixed"] == 1

        # Missing report file -> exit code 1
        assert run_cli(["retest", str(tmp_path / "nope.json"), "-q"]) == 1

        # Ensure parser exposes flags
        opts = build_parser().parse_args(["--retest", r_fixed, "--allow-state-changing"])
        assert opts.retest_report == r_fixed
        assert opts.allow_state_changing is True
    finally:
        _stop_server(server)


# ===========================================================================
# 2. Permanent / Stored XSS Rescan Tests
# ===========================================================================

def test_stored_xss_rescan_detects_verbatim_and_rejects_escaped_or_altered(tmp_path):
    stored_raw: list[str] = []
    stored_escaped: list[str] = []
    stored_altered: list[str] = []

    class _StoredHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            p = urlparse(self.path).path
            if p == "/submit-form":
                body = (
                    "<html><body>"
                    "<form method='POST' action='/api/comment'>"
                    "<input type='text' name='body' value='hello'>"
                    "<input type='submit' value='Send'>"
                    "</form></body></html>"
                )
            elif p == "/comments":
                body = "<html><body>" + "".join(f"<div>{item}</div>" for item in stored_raw) + "</body></html>"
            elif p == "/comments-escaped":
                body = "<html><body>" + "".join(f"<div>{html.escape(item)}</div>" for item in stored_escaped) + "</body></html>"
            elif p == "/comments-altered":
                body = "<html><body>" + "".join(f"<div>{item.upper()}</div>" for item in stored_altered) + "</body></html>"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            form = parse_qs(raw, keep_blank_values=True)
            val = (form.get("body") or [""])[0]
            p = urlparse(self.path).path
            if p == "/api/comment":
                stored_raw.append(val)
                # Return 201 JSON without echoing canary so reflected XSS cannot trigger
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Location", "/comments")
                self.end_headers()
                self.wfile.write(b'{"saved":true}')
            else:
                self.send_response(404)
                self.end_headers()

    server, base = _start_server(_StoredHandler)
    try:
        form_file = tmp_path / "form.html"
        form_file.write_text(
            "<html><body><form method='POST' action='/api/comment'>"
            "<input type='text' name='body' value='hi'></form></body></html>",
            encoding="utf-8",
        )
        rip_report = RipReport(
            url=f"{base}/submit-form",
            pages_crawled=2,
            pages=[f"{base}/submit-form", f"{base}/comments"],
            files=[
                FileResult(
                    url=f"{base}/submit-form",
                    status=200,
                    content_type="text/html",
                    local_path=str(form_file),
                )
            ],
        )
        cfg = RipperSettings(url=base, timeout=5, same_origin_only=True)

        # 1. Run VulnScanner — should submit stored POST probe and record canary
        vuln_scanner = VulnScanner(rip_report, cfg)
        vuln_result = vuln_scanner.scan()
        probes = vuln_result.metadata.get("stored_probes") or []
        assert len(probes) >= 1
        assert probes[0]["method"] == "POST"
        assert probes[0]["submit_url"] == f"{base}/api/comment"
        assert probes[0]["submit_body_had_canary"] is False
        assert vuln_result.metadata["requests_sent"] > 0

        # Reflected XSS should NOT have fired (submission returned JSON 201)
        assert not [f for f in vuln_result.findings if "XSS" in f.title]

        # 2. Run StoredXSSRescanner — revisits /comments and finds verbatim canary
        rescan_result = rescan_stored_xss(probes, rip_report, cfg)
        assert rescan_result.metadata["pages_revisited"] >= 1
        assert rescan_result.metadata["requests_sent"] >= 1
        assert len(rescan_result.findings) == 1
        sf = rescan_result.findings[0]
        assert sf.metadata["stored_xss"] is True
        assert sf.metadata["vuln_type"] == "Stored XSS"
        assert sf.metadata["canary"] in sf.evidence
        assert sf.metadata["render_url"] == f"{base}/comments"

        # 3. XSSValidator must NOT hijack/clobber stored XSS findings;
        # the dedicated StoredXSSValidator proves it instead with a
        # fresh-canary differential (wave12).
        assert XSSValidator(cfg).can_validate(sf) is False
        ve = ValidationEngine(settings=cfg)
        selected = ve._select_validator(sf)
        assert selected is not None and selected.name == "stored_xss"
        ve.validate_finding(sf)
        assert sf.confidence == "VERIFIED"

        # 4. Escaped, altered (case-changed), or absent canary must NOT report stored XSS
        canary_esc = "wrsxss_esc_1234"
        payload_esc = f"<img src=x onerror={canary_esc}>"
        stored_escaped.append(payload_esc)

        canary_alt = "wrsxss_alt_5678"
        stored_altered.append(canary_alt)  # server uppercases it on render

        canary_missing = "wrsxss_missing_9999"

        neg_result = rescan_stored_xss(
            [
                {"canary": canary_esc, "payload": payload_esc, "submit_url": f"{base}/api/e", "method": "POST", "parameter": "body"},
                {"canary": canary_alt, "payload": canary_alt, "submit_url": f"{base}/api/a", "method": "POST", "parameter": "body"},
                {"canary": canary_missing, "payload": canary_missing, "submit_url": f"{base}/api/m", "method": "POST", "parameter": "body"},
            ],
            RipReport(url=base, pages=[f"{base}/comments-escaped", f"{base}/comments-altered"]),
            cfg,
            render_pages=[f"{base}/comments-escaped", f"{base}/comments-altered"],
        )
        assert neg_result.findings == []
    finally:
        _stop_server(server)


def test_stored_xss_rescan_never_reports_from_submit_only_or_out_of_scope():
    hit_urls = []

    class _OnlyPostEchoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            hit_urls.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Empty page, no canary here</body></html>")

    server, base = _start_server(_OnlyPostEchoHandler)
    try:
        cfg = RipperSettings(url=base, timeout=5, same_origin_only=True)
        scanner = StoredXSSRescanner(
            RipReport(url=base, pages=[f"{base}/feed"]),
            cfg,
            probes=[{
                "canary": "wrsxss_submit_only_abc",
                "payload": "<script>wrsxss_submit_only_abc</script>",
                "submit_url": f"{base}/post",
                "method": "POST",
                "parameter": "msg",
                "submit_body_had_canary": True,
                "redirect_url": "http://127.0.0.1:1/external-never-visit",
            }],
        )
        res = scanner.scan()
        assert res.findings == []
        assert "/feed" in hit_urls
        assert not any("external-never-visit" in u for u in hit_urls)
    finally:
        _stop_server(server)


# ===========================================================================
# 3. Scan Plan Estimate & Actuals Tests
# ===========================================================================

def test_scan_plan_estimate_scales_with_surface_and_profile(tmp_path):
    form_html = tmp_path / "page.html"
    form_html.write_text(
        "<html><body><form method='POST' action='/x'><input name='a'></form>"
        "<form method='POST' action='/y'><input name='b'></form></body></html>",
        encoding="utf-8",
    )
    js_file = tmp_path / "app.js"
    js_file.write_text("fetch('/api/items')", encoding="utf-8")

    small_rip = RipReport(url="http://127.0.0.1:8080/", pages_crawled=1, pages=["http://127.0.0.1:8080/"])
    large_rip = RipReport(
        url="http://127.0.0.1:8080/",
        pages_crawled=5,
        pages=[f"http://127.0.0.1:8080/p{i}" for i in range(5)],
        files=[
            FileResult(url="http://127.0.0.1:8080/p0?q=1&sort=asc", status=200, content_type="text/html", local_path=str(form_html)),
            FileResult(url="http://127.0.0.1:8080/app.js", status=200, content_type="application/javascript", local_path=str(js_file)),
        ],
        captured_requests=[{"url": "http://127.0.0.1:8080/api/submit", "method": "POST", "post_data": {"x": "1"}}],
    )

    scanners = ["secrets", "headers", "paths", "endpoints", "vulns", "cors", "scenarios", "portscan", "subdomains"]
    est_quick = estimate_scan_plan(small_rip, RipperSettings(url="http://127.0.0.1:8080/", profile="quick"), scanners)
    est_std_small = estimate_scan_plan(small_rip, RipperSettings(url="http://127.0.0.1:8080/", profile="standard"), scanners)
    est_std_large = estimate_scan_plan(large_rip, RipperSettings(url="http://127.0.0.1:8080/", profile="standard"), scanners)
    est_agg_large = estimate_scan_plan(large_rip, RipperSettings(url="http://127.0.0.1:8080/", profile="aggressive"), scanners)

    assert est_quick["estimate"]["total_requests"] < est_std_small["estimate"]["total_requests"]
    assert est_std_small["estimate"]["total_requests"] < est_std_large["estimate"]["total_requests"]
    assert est_std_large["estimate"]["total_requests"] < est_agg_large["estimate"]["total_requests"]
    assert "active_vulns" in est_std_large["estimate"]["by_family"]
    assert "passive" in est_std_large["estimate"]["by_family"]
    assert "stored_xss" in est_std_large["estimate"]["by_scanner"]
    assert est_std_large["estimate"]["by_family"]["passive"]["estimated_requests"] == 0

    # Delay increases estimated time
    est_slow = estimate_scan_plan(large_rip, RipperSettings(url="http://127.0.0.1:8080/", profile="standard", delay=0.5), scanners)
    assert est_slow["estimate"]["total_time_seconds"] > est_std_large["estimate"]["total_time_seconds"]

    # Finalize with actual ScanResults and verify report serialization
    final_plan = finalize_scan_plan(est_std_large, [
        ScanResult(scanner_name="secrets", scan_time=0.05, metadata={}),
        ScanResult(scanner_name="paths", scan_time=0.40, metadata={"paths_probed": 184}),
        ScanResult(scanner_name="vulns", scan_time=1.25, metadata={"requests_sent": 42}),
        ScanResult(scanner_name="stored_xss", scan_time=0.20, metadata={"requests_sent": 3}),
    ])
    assert final_plan["actual"]["total_requests"] == 229
    assert final_plan["actual"]["by_family"]["active_vulns"]["actual_requests"] == 45
    assert final_plan["actual"]["by_family"]["discovery"]["actual_requests"] == 184
    assert final_plan["actual"]["by_family"]["passive"]["actual_requests"] == 0

    est_text = format_scan_plan_estimate(final_plan)
    act_text = format_scan_plan_actual(final_plan)
    assert "Scan Plan Estimate" in est_text
    assert "active_vulns" in est_text
    assert "Scan Plan Actuals" in act_text
    assert "229 reqs" in act_text

    recon = ReconReport(url="http://127.0.0.1:8080/", rip_report=large_rip, scan_plan=final_plan)
    jdata = json.loads(generate_json_report(recon))
    assert jdata["scan_plan"]["estimate"]["total_requests"] == est_std_large["estimate"]["total_requests"]
    assert jdata["scan_plan"]["actual"]["total_requests"] == 229

    html_out = generate_html_report(recon)
    assert "Scan Plan (Estimated vs Actual)" in html_out
    assert "active_vulns" in html_out


def test_worker_emits_scan_plan_and_runs_stored_xss_rescan(tmp_path):
    stored_msgs: list[str] = []
    events = []

    class _MiniAppHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            p = urlparse(self.path).path
            if p in ("/", "/index.html"):
                body = (
                    "<html><body>"
                    "<form method='POST' action='/msg'><input name='text' value='ok'></form>"
                    "<div id='msgs'>" + "".join(stored_msgs) + "</div>"
                    "</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body.encode("utf-8"))
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            val = (parse_qs(raw, keep_blank_values=True).get("text") or [""])[0]
            stored_msgs.append(val)
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    server, base = _start_server(_MiniAppHandler)
    try:
        index_html = tmp_path / "index.html"
        index_html.write_text(
            "<html><body><form method='POST' action='/msg'><input name='text' value='ok'></form></body></html>",
            encoding="utf-8",
        )
        rip_report = RipReport(
            url=f"{base}/",
            pages_crawled=1,
            pages=[f"{base}/"],
            files=[FileResult(url=f"{base}/", status=200, content_type="text/html", local_path=str(index_html))],
        )
        cfg = RipperSettings(
            url=f"{base}/",
            output_dir=str(tmp_path / "out"),
            profile="standard",
            active_scanners=["vulns"],
            use_external_tools=False,
            dynamic_capture=False,
            scan_ports=False,
            scan_subdomains=False,
            scan_dns=False,
            scan_screenshots=False,
            scan_paths=False,
            scan_scenarios=False,
            timeout=5,
        )
        worker = RipperWorker(cfg)
        worker.progress.connect(lambda ev: events.append(ev))
        recon = ReconReport(url=f"{base}/", rip_report=rip_report)
        worker._run_scanners(recon, rip_report, cfg)

        # Estimate emitted before scanning, actuals after
        log_msgs = [e.message for e in events if e.event_type == EventType.LOG]
        est_idx = next(i for i, m in enumerate(log_msgs) if m.startswith("Scan Plan Estimate"))
        act_idx = next(i for i, m in enumerate(log_msgs) if m.startswith("Scan Plan Actuals"))
        assert est_idx < act_idx

        # Both estimate and actual stored in recon.scan_plan
        assert recon.scan_plan["estimate"]["total_requests"] > 0
        assert recon.scan_plan["actual"]["total_requests"] > 0

        # Stored XSS rescan ran automatically and caught the verbatim stored canary
        scanner_names = [sr.scanner_name for sr in recon.scan_results]
        assert "vulns" in scanner_names
        assert "stored_xss" in scanner_names
        stored_sr = next(sr for sr in recon.scan_results if sr.scanner_name == "stored_xss")
        assert len(stored_sr.findings) == 1
        assert stored_sr.findings[0].metadata["stored_xss"] is True
    finally:
        _stop_server(server)


def test_is_state_changing_finding_rules():
    assert is_state_changing_finding(Finding(Severity.HIGH, "business_logic", "Coupon reuse", ""))[0] is True
    assert is_state_changing_finding(Finding(Severity.HIGH, "vulns", "Price manipulation", ""))[0] is True
    assert is_state_changing_finding(Finding(Severity.HIGH, "vulns", "XSS", "", metadata={"method": "DELETE"}))[0] is True
    assert is_state_changing_finding(Finding(Severity.HIGH, "vulns", "XSS", "", metadata={"state_changing": True}))[0] is True
    assert is_state_changing_finding(Finding(Severity.HIGH, "bola", "Update role", "", metadata={"method": "POST"}))[0] is True
    assert is_state_changing_finding(Finding(Severity.HIGH, "cors", "CORS reflection", "", url="http://127.0.0.1/api/me"))[0] is False
    assert is_state_changing_finding(Finding(Severity.HIGH, "vulns", "Reflected XSS", "", url="http://127.0.0.1/search?q=1", metadata={"method": "GET"}))[0] is False
