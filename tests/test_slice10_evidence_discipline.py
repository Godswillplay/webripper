"""
Tests for Slice 10: evidence discipline features (local fixtures only).

Covers:
  1. Receipt-verbatim evidence gate (validation + HTML/JSON/SARIF/CLI consistency)
  2. Systemic finding collapse across multiple URLs (per-URL detail preserved)
  3. SARIF 2.1.0 export (severity/confidence mapping, VERIFIED+LIKELY default, --sarif-all)
  4. Anomaly channel (5xx & stack-trace bodies separate from findings, never counted as vulns)
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from urllib.parse import parse_qs, urlparse
from unittest.mock import MagicMock

from app.anomalies import (
    build_anomaly_summary,
    classify_response_anomaly,
    detect_stack_trace,
)
from app.cli import build_parser, run_cli
from app.dedup import (
    collapse_systemic_findings,
    collapse_systemic_scan_results,
)
from app.models import (
    Anomaly,
    FileResult,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.report import (
    build_findings_summary,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
)
from app.sarif import SARIF_SCHEMA, SARIF_VERSION, build_sarif_dict
from app.scanners.paths import PathScanner
from app.scanners.scenarios import ScenarioScanner
from app.scanners.vulns import VulnScanner
from app.validation import (
    CORSValidator,
    SQLiValidator,
    ValidationEngine,
    enforce_receipt_gate,
    verify_receipt_evidence,
)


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
# 1. Receipt-verbatim evidence gate
# ---------------------------------------------------------------------------

def test_receipt_gate_accepts_verbatim_body_and_header_quotes():
    f_body = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="SQL Error Leak",
        description="DB error leaked",
        evidence="You have an error in your SQL syntax",
        url="http://127.0.0.1/search?q=1",
        confidence="VERIFIED",
        metadata={
            "proof": {
                "validator": "sqli",
                "observed_delta": "SQL error appeared",
                "negative_control": {"kind": "baseline", "status": "silent", "signal_present": False},
                "response": {
                    "status": 500,
                    "body_snippet": "<html>Error: You have an error in your SQL syntax near ''</html>",
                },
            }
        },
    )
    ok, reason = verify_receipt_evidence(f_body)
    assert ok is True
    assert reason is None
    eff, dg_reason, receipt_ok = enforce_receipt_gate(f_body, mutate=True)
    assert eff == "VERIFIED"
    assert dg_reason is None
    assert receipt_ok is True
    assert f_body.metadata["receipt_verified"] is True

    f_hdr = Finding(
        severity=Severity.HIGH,
        category="cors",
        title="CORS Reflection",
        description="Origin reflected",
        evidence="Access-Control-Allow-Origin: https://evil.test",
        url="http://127.0.0.1/api/me",
        confidence="VERIFIED",
        metadata={
            "proof": {
                "validator": "cors",
                "observed_delta": "Origin reflected with credentials",
                "negative_control": {"kind": "baseline", "status": "silent", "signal_present": False},
                "response": {
                    "status": 200,
                    "headers": {
                        "Access-Control-Allow-Origin": "https://evil.test",
                        "Access-Control-Allow-Credentials": "true",
                    },
                },
            }
        },
    )
    ok_h, reason_h = verify_receipt_evidence(f_hdr)
    assert ok_h is True
    assert reason_h is None


def test_receipt_gate_downgrades_non_verbatim_case_mismatch_and_missing_capture():
    # Fabricated quote not in captured body
    f_fabricated = Finding(
        severity=Severity.CRITICAL,
        category="vulns",
        title="Fake Verified Finding",
        description="Paraphrased evidence",
        evidence="admin_password=hunter2",
        url="http://127.0.0.1/admin",
        confidence="VERIFIED",
        metadata={
            "response_body": "<html><body>Welcome guest user</body></html>",
            "proof": {
                "validator": "custom",
                "observed_delta": "claimed leak",
                "response": {"status": 200},
            },
        },
    )
    ok, reason = verify_receipt_evidence(f_fabricated)
    assert ok is False
    assert reason == "evidence_not_verbatim"

    # Case mismatch must NOT pass verbatim check
    f_case = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="Case Altered Quote",
        description="Case altered",
        evidence="sql syntax error",
        url="http://127.0.0.1/q",
        confidence="VERIFIED",
        metadata={
            "proof": {
                "validator": "custom",
                "observed_delta": "error",
                "response": {"status": 500, "body_snippet": "SQL Syntax Error"},
            }
        },
    )
    ok_c, reason_c = verify_receipt_evidence(f_case)
    assert ok_c is False
    assert reason_c == "evidence_not_verbatim"

    # Explicit evidence_quote with NO captured response material stored
    f_no_capture = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="Unbacked Quote",
        description="Quote without capture",
        evidence="root:x:0:0:",
        url="http://127.0.0.1/file",
        confidence="VERIFIED",
        metadata={
            "evidence_quote": "root:x:0:0:",
            "proof": {
                "validator": "custom",
                "observed_delta": "claimed LFI",
                "response": {"status": 200},
            },
        },
    )
    ok_n, reason_n = verify_receipt_evidence(f_no_capture)
    assert ok_n is False
    assert reason_n == "missing_captured_response"

    # Missing proof still uses missing_proof
    f_no_proof = Finding(
        severity=Severity.MEDIUM,
        category="vulns",
        title="No Proof",
        description="No proof dict",
        confidence="VERIFIED",
    )
    ok_p, reason_p = verify_receipt_evidence(f_no_proof)
    assert ok_p is False
    assert reason_p == "missing_proof"

    # Consistent report-time enforcement (non-mutating)
    recon = ReconReport(
        url="http://127.0.0.1",
        scan_results=[ScanResult(scanner_name="mixed", findings=[f_fabricated, f_case, f_no_capture, f_no_proof])],
    )
    summary = build_findings_summary(recon.all_findings)
    assert summary["counts_by_confidence"]["VERIFIED"] == 0
    assert summary["counts_by_confidence"]["POSSIBLE"] == 4
    assert summary["downgraded_count"] == 4
    reasons = {item["title"]: item["downgrade_reason"] for item in summary["groups"]["POSSIBLE"]}
    assert reasons == {
        "Fake Verified Finding": "evidence_not_verbatim",
        "Case Altered Quote": "evidence_not_verbatim",
        "Unbacked Quote": "missing_captured_response",
        "No Proof": "missing_proof",
    }

    # Source findings untouched by reporting
    assert f_fabricated.confidence == "VERIFIED"

    # JSON, HTML, and SARIF all reflect the exact same downgrade
    jdata = json.loads(generate_json_report(recon))
    j_by_title = {f["title"]: f for f in jdata["scans"][0]["findings"]}
    assert j_by_title["Fake Verified Finding"]["confidence"] == "POSSIBLE"
    assert j_by_title["Fake Verified Finding"]["downgrade_reason"] == "evidence_not_verbatim"
    assert j_by_title["Fake Verified Finding"]["receipt_verified"] is False

    html = generate_html_report(recon)
    assert "Downgraded from VERIFIED (evidence_not_verbatim)" in html
    assert "Downgraded from VERIFIED (missing_captured_response)" in html
    assert "verified-proofs" not in html

    sarif_default = json.loads(generate_sarif_report(recon, include_all=False))
    assert sarif_default["runs"][0]["results"] == []
    assert sarif_default["runs"][0]["properties"]["filteredOutCount"] == 4

    # ValidationEngine enforces receipt gate even when no validator matches
    engine = ValidationEngine(settings=RipperSettings(url="http://127.0.0.1"))
    engine.validate_report(recon)
    assert f_fabricated.confidence == "POSSIBLE"
    assert f_fabricated.metadata["downgrade_reason"] == "evidence_not_verbatim"
    assert f_no_capture.confidence == "POSSIBLE"
    assert f_no_capture.metadata["downgrade_reason"] == "missing_captured_response"


def test_live_fixture_validators_attach_verbatim_receipts():
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/api/profile":
                origin = self.headers.get("Origin")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(b'{"user":"alice"}')
                return
            if parsed.path == "/search":
                q = parse_qs(parsed.query).get("q", [""])[0]
                if "'" in q:
                    self.send_response(500)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html>You have an error in your SQL syntax; check manual</html>")
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html>Search results ok</html>")
                return
            self.send_response(404)
            self.end_headers()

    server, base = _start_server(_Handler)
    try:
        settings = RipperSettings(url=base)
        cors_f = Finding(
            severity=Severity.HIGH,
            category="cors",
            title="CORS Reflection",
            description="Candidate",
            evidence="Payload summary",
            url=f"{base}/api/profile",
            confidence="LIKELY",
        )
        CORSValidator(settings).validate(cors_f)
        assert cors_f.confidence == "VERIFIED"
        assert cors_f.metadata["receipt_verified"] is True
        assert verify_receipt_evidence(cors_f) == (True, None)
        assert "Access-Control-Allow-Origin:" in cors_f.metadata["proof"]["evidence_quote"]

        sqli_f = Finding(
            severity=Severity.CRITICAL,
            category="vulns",
            title="SQLi: q @ /search",
            description="SQLi candidate",
            evidence="Payload: '\nSQL Error: syntax",
            url=f"{base}/search?q=books",
            confidence="LIKELY",
            metadata={"vuln_type": "SQL Injection", "parameter": "q", "original": "books"},
        )
        sqli_val = SQLiValidator(settings)
        sqli_val.validate(sqli_f)
        assert sqli_f.confidence == "VERIFIED"
        assert sqli_f.metadata["receipt_verified"] is True
        assert verify_receipt_evidence(sqli_f) == (True, None)
        assert sqli_f.metadata["proof"]["evidence_quote"] == "You have an error in your SQL syntax"
        # SQLiValidator also saw a 500 during probing -> recorded in anomaly channel
        assert any(a.kind == "http_5xx" and a.status_code == 500 for a in sqli_val._anomalies)
    finally:
        _stop_server(server)


# ---------------------------------------------------------------------------
# 2. Systemic finding collapse
# ---------------------------------------------------------------------------

def test_collapse_systemic_findings_headers_and_cookies():
    urls = [
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/login",
        "http://127.0.0.1:8080/dashboard",
        "http://127.0.0.1:8080/settings",
    ]
    findings = [
        Finding(
            severity=Severity.HIGH,
            category="headers",
            title="Missing Content-Security-Policy header",
            description="CSP missing",
            evidence=f"Absent on {u}",
            url=u,
            confidence="LIKELY",
        )
        for u in urls
    ]
    # Cookie flag across 3 URLs for same cookie name
    findings.extend([
        Finding(
            severity=Severity.HIGH,
            category="cookies",
            title="Cookie 'session' missing HttpOnly flag",
            description="No HttpOnly",
            evidence=f"session=abc; Path={p}",
            url=f"http://127.0.0.1:8080{p}",
            confidence="LIKELY",
        )
        for p in ("/login", "/cart", "/profile")
    ])
    # Different cookie name stays separate
    findings.append(Finding(
        severity=Severity.HIGH,
        category="cookies",
        title="Cookie 'prefs' missing HttpOnly flag",
        description="No HttpOnly",
        evidence="prefs=dark; Path=/",
        url="http://127.0.0.1:8080/",
        confidence="LIKELY",
    ))
    # Different origin stays separate
    findings.append(Finding(
        severity=Severity.HIGH,
        category="headers",
        title="Missing Content-Security-Policy header",
        description="CSP missing on other host",
        evidence="Absent",
        url="http://other.local:9000/home",
        confidence="LIKELY",
    ))
    # Non-systemic findings pass through untouched
    findings.append(Finding(
        severity=Severity.CRITICAL,
        category="vulns",
        title="SQLi: id @ /a",
        description="SQLi",
        url="http://127.0.0.1:8080/a?id=1",
        confidence="LIKELY",
    ))
    findings.append(Finding(
        severity=Severity.CRITICAL,
        category="vulns",
        title="SQLi: id @ /b",
        description="SQLi",
        url="http://127.0.0.1:8080/b?id=1",
        confidence="LIKELY",
    ))

    collapsed = collapse_systemic_findings(findings)
    assert len(collapsed) == 6  # CSP(127) + session(127) + prefs(127) + CSP(other) + 2 SQLi

    csp_127 = next(f for f in collapsed if "Content-Security-Policy" in f.title and "127.0.0.1" in f.url)
    assert csp_127.metadata["systemic"] is True
    assert csp_127.metadata["affected_count"] == 4
    assert csp_127.metadata["affected_urls"] == sorted(urls)
    assert len(csp_127.metadata["per_url_details"]) == 4
    assert {d["url"] for d in csp_127.metadata["per_url_details"]} == set(urls)

    session_f = next(f for f in collapsed if "'session'" in f.title)
    assert session_f.metadata["systemic"] is True
    assert session_f.metadata["affected_count"] == 3

    prefs_f = next(f for f in collapsed if "'prefs'" in f.title)
    assert not prefs_f.metadata.get("systemic")

    csp_other = next(f for f in collapsed if "other.local" in f.url)
    assert not csp_other.metadata.get("systemic")

    # HTML renders Systemic badge and JSON carries per_url_details
    recon = ReconReport(url="http://127.0.0.1:8080", scan_results=[ScanResult(scanner_name="headers", findings=collapsed)])
    html = generate_html_report(recon)
    assert "Systemic (4 URLs)" in html
    assert "Systemic (3 URLs)" in html
    jdata = json.loads(generate_json_report(recon))
    jcsp = next(f for f in jdata["scans"][0]["findings"] if "Content-Security-Policy" in f["title"] and "127.0.0.1" in f["url"])
    assert len(jcsp["metadata"]["affected_urls"]) == 4
    assert len(jcsp["metadata"]["per_url_details"]) == 4


def test_collapse_systemic_scan_results_across_scanners():
    sr_headers = ScanResult(
        scanner_name="headers",
        findings=[
            Finding(
                severity=Severity.MEDIUM,
                category="headers",
                title="Missing X-Content-Type-Options header",
                description="Missing nosniff",
                evidence="no header",
                url="http://127.0.0.1:8080/a",
            ),
            Finding(
                severity=Severity.MEDIUM,
                category="headers",
                title="Missing X-Content-Type-Options header",
                description="Missing nosniff",
                evidence="no header",
                url="http://127.0.0.1:8080/b",
            ),
        ],
    )
    sr_zap = ScanResult(
        scanner_name="zap",
        findings=[
            Finding(
                severity=Severity.LOW,
                category="zap",
                title="X-Content-Type-Options Header Missing",
                description="ZAP alert",
                evidence="missing on /c",
                url="http://127.0.0.1:8080/c",
            ),
        ],
    )
    removed = collapse_systemic_scan_results([sr_headers, sr_zap])
    assert removed == 2
    remaining = sr_headers.findings + sr_zap.findings
    assert len(remaining) == 1
    rep = remaining[0]
    assert rep.metadata["systemic"] is True
    assert rep.metadata["affected_count"] == 3
    assert rep.metadata["affected_urls"] == [
        "http://127.0.0.1:8080/a",
        "http://127.0.0.1:8080/b",
        "http://127.0.0.1:8080/c",
    ]
    assert sorted(rep.metadata["dedup_sources"]) == ["headers", "zap"]


# ---------------------------------------------------------------------------
# 3. SARIF 2.1.0 export
# ---------------------------------------------------------------------------

def test_sarif_export_filtering_mapping_and_cli(tmp_path, monkeypatch):
    verified_f = Finding(
        severity=Severity.CRITICAL,
        category="vulns",
        title="SQLi in q",
        description="Error SQLi",
        evidence="You have an error in your SQL syntax",
        url="http://127.0.0.1:8080/search?q=1",
        confidence="VERIFIED",
        remediation="Use parameterized queries.",
        metadata={
            "cwe": "CWE-89",
            "owasp": "A03:2021 Injection",
            "proof": {
                "validator": "sqli",
                "observed_delta": "SQL error emerged",
                "negative_control": {"kind": "baseline", "status": "silent", "signal_present": False},
                "response": {"status": 500, "body_snippet": "DB: You have an error in your SQL syntax"},
            },
        },
    )
    likely_sys = Finding(
        severity=Severity.MEDIUM,
        category="headers",
        title="Missing Content-Security-Policy header",
        description="CSP absent",
        url="http://127.0.0.1:8080/",
        confidence="LIKELY",
        metadata={
            "systemic": True,
            "systemic_issue": "header_missing_csp",
            "affected_urls": ["http://127.0.0.1:8080/", "http://127.0.0.1:8080/login"],
            "affected_count": 2,
        },
    )
    possible_f = Finding(
        severity=Severity.LOW,
        category="endpoints",
        title="Possible debug endpoint",
        description="Heuristic match",
        url="http://127.0.0.1:8080/debug",
        confidence="POSSIBLE",
    )
    info_f = Finding(
        severity=Severity.INFO,
        category="tech",
        title="Server Nginx",
        description="Banner",
        url="http://127.0.0.1:8080/",
        confidence="INFO",
    )
    bogus_verified = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="Bad Receipt Verified",
        description="Should be downgraded and excluded by default",
        evidence="not in body",
        url="http://127.0.0.1:8080/x",
        confidence="VERIFIED",
        metadata={
            "proof": {
                "validator": "custom",
                "observed_delta": "claim",
                "response": {"status": 200, "body_snippet": "actual body content"},
            }
        },
    )
    anom = Anomaly(
        kind="http_5xx",
        url="http://127.0.0.1:8080/boom",
        status_code=500,
        scanner="paths",
        signature="HTTP 500",
        snippet="Internal Server Error",
    )
    recon = ReconReport(
        url="http://127.0.0.1:8080",
        scan_results=[ScanResult(scanner_name="mixed", findings=[verified_f, likely_sys, possible_f, info_f, bogus_verified], anomalies=[anom])],
    )

    # Default: VERIFIED + LIKELY only
    sarif = build_sarif_dict(recon, include_all=False)
    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == SARIF_VERSION
    run = sarif["runs"][0]
    assert run["properties"]["includeAll"] is False
    assert run["properties"]["filteredOutCount"] == 3
    assert run["properties"]["anomalySummary"]["total"] == 1
    assert run["properties"]["anomalySummary"]["counted_as_vulnerabilities"] is False
    assert len(run["results"]) == 2

    res_by_rule = {r["ruleId"]: r for r in run["results"]}
    sqli_r = next(r for r in run["results"] if r["properties"]["confidence"] == "VERIFIED")
    assert sqli_r["level"] == "error"
    assert sqli_r["properties"]["precision"] == "very-high"
    assert sqli_r["properties"]["receiptVerified"] is True
    assert float(sqli_r["properties"]["security-severity"]) >= 7.0

    csp_r = res_by_rule["webripper/headers/header-missing-csp"]
    assert csp_r["level"] == "warning"
    assert csp_r["properties"]["confidence"] == "LIKELY"
    assert csp_r["properties"]["precision"] == "high"
    assert csp_r["properties"]["systemic"] is True
    assert len(csp_r["locations"]) == 2

    # With include_all=True, all 5 findings exported (anomalies still excluded)
    sarif_all = build_sarif_dict(recon, include_all=True)
    assert len(sarif_all["runs"][0]["results"]) == 5
    assert sarif_all["runs"][0]["properties"]["filteredOutCount"] == 0
    downgraded_r = next(r for r in sarif_all["runs"][0]["results"] if "Bad Receipt Verified" in r["message"]["text"])
    assert downgraded_r["properties"]["confidence"] == "POSSIBLE"
    assert downgraded_r["properties"]["downgradeReason"] == "evidence_not_verbatim"

    # CLI flags: --sarif and --sarif-all
    parser = build_parser()
    parsed = parser.parse_args(["http://127.0.0.1:8080", "--sarif", "out.sarif", "--sarif-all"])
    assert parsed.sarif_output == "out.sarif"
    assert parsed.sarif_all is True

    def fake_worker(settings):
        w = MagicMock()
        w.report = recon
        return w

    monkeypatch.setattr("app.worker.RipperWorker", fake_worker)
    sarif_default_path = tmp_path / "default.sarif"
    sarif_all_path = tmp_path / "all.sarif"
    json_path = tmp_path / "out.json"
    code1 = run_cli(["http://127.0.0.1:8080", "--sarif", str(sarif_default_path), "--json", str(json_path), "-q"])
    assert code1 == 2
    assert len(json.loads(sarif_default_path.read_text(encoding="utf-8"))["runs"][0]["results"]) == 2
    jout = json.loads(json_path.read_text(encoding="utf-8"))
    assert jout["anomaly_summary"]["total"] == 1
    assert jout["anomaly_summary"]["counted_as_vulnerabilities"] is False

    code2 = run_cli(["http://127.0.0.1:8080", "--sarif", str(sarif_all_path), "--sarif-all", "-q"])
    assert code2 == 2
    assert len(json.loads(sarif_all_path.read_text(encoding="utf-8"))["runs"][0]["results"]) == 5


# ---------------------------------------------------------------------------
# 4. Anomaly channel (5xx & stack traces)
# ---------------------------------------------------------------------------

def test_stack_trace_detection_and_classification():
    py_trace = "Traceback (most recent call last):\n  File \"app.py\", line 10, in index\nZeroDivisionError: division by zero"
    java_trace = "java.lang.NullPointerException: boom\n\tat com.example.App.handle(App.java:42)"
    node_trace = "TypeError: Cannot read properties of undefined\n    at Object.handler (/app/server.js:12:5)"
    php_trace = "Fatal error: Uncaught Error: Call to undefined function foo() in /var/www/index.php on line 9"
    dotnet_trace = "System.InvalidOperationException: bad state\n   at MyApp.Controller.Index() in C:\\app\\Controller.cs:line 18"
    ruby_trace = "app/controllers/home_controller.rb:14:in `index'"
    go_trace = "panic: runtime error: invalid memory address\ngoroutine 1 [running]:"

    assert detect_stack_trace(py_trace)[0] == "python_traceback"
    assert detect_stack_trace(java_trace)[0] == "java_stack_trace"
    assert detect_stack_trace(node_trace)[0] == "nodejs_stack_trace"
    assert detect_stack_trace(php_trace)[0] == "php_stack_trace"
    assert detect_stack_trace(dotnet_trace)[0] == "dotnet_stack_trace"
    assert detect_stack_trace(ruby_trace)[0] == "ruby_stack_trace"
    assert detect_stack_trace(go_trace)[0] == "go_stack_trace"
    assert detect_stack_trace("<html><body>Normal page content</body></html>") is None

    anoms_500 = classify_response_anomaly(500, py_trace, url="http://127.0.0.1/err", scanner="vulns")
    assert {a.kind for a in anoms_500} == {"http_5xx", "stack_trace"}
    anoms_200 = classify_response_anomaly(200, node_trace, url="http://127.0.0.1/node", scanner="paths")
    assert [a.kind for a in anoms_200] == ["stack_trace"]

    summary = build_anomaly_summary(anoms_500 + anoms_200)
    assert summary["total"] == 3
    assert summary["counted_as_vulnerabilities"] is False
    assert summary["counts_by_kind"] == {"http_5xx": 1, "stack_trace": 2}
    assert summary["counts_by_status"] == {"500": 2, "200": 1}


def test_live_fixture_probing_records_anomalies_not_findings(tmp_path):
    class _AnomalyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body><a href='/boom?id=1'>boom</a></body></html>")
                return
            if parsed.path == "/admin":
                self.send_response(503)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Service Unavailable\nTraceback (most recent call last):\n  File 'x.py', line 1")
                return
            if parsed.path == "/boom":
                self.send_response(500)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html>Traceback (most recent call last):\n  File 'app.py', line 7, in f\nRuntimeError: fail</html>")
                return
            self.send_response(404)
            self.end_headers()

    server, base = _start_server(_AnomalyHandler)
    try:
        settings = RipperSettings(url=base, output_dir=str(tmp_path), timeout=5)

        # PathScanner: /admin returns 503 + traceback -> anomaly only, no finding
        wl_file = tmp_path / "paths.txt"
        wl_file.write_text("/admin\n", encoding="utf-8")
        path_settings = RipperSettings(url=base, output_dir=str(tmp_path), timeout=5, wordlist_path=str(wl_file))
        rip = RipReport(url=base)
        path_scanner = PathScanner(rip, path_settings)
        path_res = path_scanner.scan()
        assert path_res.findings == []
        assert {a.kind for a in path_res.anomalies} == {"http_5xx", "stack_trace"}
        assert any(a.status_code == 503 and a.url.endswith("/admin") for a in path_res.anomalies)

        # VulnScanner: /boom?id=1 returns 500 + traceback -> anomaly only, no finding
        html_file = tmp_path / "index.html"
        html_file.write_text(f"<html><a href='{base}/boom?id=1'>boom</a></html>", encoding="utf-8")
        rip_v = RipReport(
            url=base,
            files=[FileResult(url=f"{base}/boom?id=1", local_path=str(html_file), status=200)],
        )
        vuln_res = VulnScanner(rip_v, settings).scan()
        assert vuln_res.findings == []
        assert any(a.kind == "http_5xx" and a.status_code == 500 for a in vuln_res.anomalies)
        assert any(a.kind == "stack_trace" and a.signature == "python_traceback" for a in vuln_res.anomalies)

        # Report keeps anomalies strictly separate from findings & risk grade
        recon = ReconReport(url=base, scan_results=[path_res, vuln_res])
        assert recon.all_findings == []
        assert recon.risk_score == "A"
        assert len(recon.all_anomalies) >= 2

        html = generate_html_report(recon)
        assert 'id="anomalies"' in html
        assert "never counted as vulnerabilities" in html
        assert "Anomalies (Non-Vuln)" in html

        jdata = json.loads(generate_json_report(recon))
        assert jdata["findings_summary"]["total"] == 0
        assert jdata["risk_score"] == "A"
        assert jdata["anomaly_summary"]["total"] >= 2
        assert jdata["anomaly_summary"]["counted_as_vulnerabilities"] is False
        assert len(jdata["anomalies"]) == jdata["anomaly_summary"]["total"]

        sarif = json.loads(generate_sarif_report(recon, include_all=True))
        assert sarif["runs"][0]["results"] == []
        assert sarif["runs"][0]["properties"]["anomalySummary"]["total"] >= 2
    finally:
        _stop_server(server)
