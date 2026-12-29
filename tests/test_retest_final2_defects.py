"""RETEST-FINAL2 defect regressions.

1. Injection lane objectives refuted despite VERIFIED SQLi/SSRF
   (late hypotheses never dispatched; SSRF tagged to auth lane).
2. Endpoint-existence findings carrying raw VERIFIED.
3. Scan-plan actuals / exchange ledger undercounting true requests.
4. Candidate queue incomplete on a completed scan.
"""
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.candidates import build_candidate_queue, queue_is_incomplete
from app.hypothesis import Hypothesis, IntentPlanner
from app.ledger import TrafficLedger, ledger_context, recorded_urlopen
from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)
from app.scan_plan import finalize_scan_plan
from app.specialists import SpecialistOrchestrator
from app.task_leases import TaskLeaseStore
from app.validation.exposed_files import ExposedFilesValidator

BASE = "http://127.0.0.1:8899"


def _hyp(hyp_id, family, scanner, endpoint, state="pending", param=""):
    return Hypothesis(
        hyp_id=hyp_id, endpoint=endpoint, method="GET",
        check_family=family, scanner=scanner,
        title=f"{family} check", priority=80.0,
        estimated_requests=5, state=state, param=param)


# -- 1. lane objectives reconcile with hypothesis confirmation -------------

def test_late_terminal_hypotheses_get_accounting_objectives():
    orch = SpecialistOrchestrator(
        settings=RipperSettings(), lease_store=TaskLeaseStore())
    early = _hyp("hyp-0001", "sqli", "vulns", BASE + "/search?q=x", param="q")
    orch.dispatch([early], target_url=BASE + "/")
    # Late hypotheses generated from findings, already terminal.
    late_sqli = _hyp("hyp-0042", "sqli", "vulns", BASE + "/item?id=%27",
                     state="confirmed", param="id")
    late_ssrf = _hyp("hyp-0041", "ssrf", "access", BASE + "/fetch",
                     state="confirmed")
    late_skip = _hyp("hyp-0050", "cors", "cors", BASE + "/api",
                     state="skipped")
    late_skip.outcome_reason = "request budget exhausted"
    early.state = "refuted"
    orch.dispatch([early, late_sqli, late_ssrf, late_skip],
                  target_url=BASE + "/")

    summary = orch.summary()
    assert summary["total_objectives"] == 4  # every hypothesis assigned
    injection = summary["lanes"]["injection"]
    assert injection["objectives"] == 3
    assert injection["outcomes"] == {"confirmed": 2, "refuted": 1}
    assert injection["accounting_only_objectives"] == 2
    # Accounting objectives never consumed planned budget.
    assert injection["planned_requests"] == 5
    # Leases settled to match outcomes, nothing phantom-unfinished
    # (worker cancels the never-claimed early objective at wrap-up).
    orch.cancel_unfinished("scan complete")
    leases = orch.lease_store.summary()
    assert leases["complete"] is True
    assert leases["counts"].get("completed") == 2
    assert leases["counts"].get("cancelled") == 2


def test_ssrf_finding_tags_injection_lane_not_auth():
    orch = SpecialistOrchestrator(settings=RipperSettings())
    ssrf = Finding(Severity.HIGH, "access",
                   "SSRF via 'url' parameter: /fetch", "canary hit",
                   url=BASE + "/fetch", confidence="VERIFIED",
                   metadata={"proof": {"validator": "ssrf_canary"}})
    header = Finding(Severity.HIGH, "access",
                     "Header trust bypass via X-Forwarded-For: /api/admin",
                     "200 vs 403", url=BASE + "/api/admin",
                     confidence="VERIFIED",
                     metadata={"proof": {"validator": "header_trust"}})
    result = ScanResult(scanner_name="access", findings=[ssrf, header])
    orch.merge_result("access", result)
    assert ssrf.metadata["specialist_lane"] == "injection"
    assert header.metadata["specialist_lane"] == "auth"


def test_retag_after_late_dispatch_links_objectives():
    orch = SpecialistOrchestrator(settings=RipperSettings())
    finding = Finding(Severity.HIGH, "vulns", "SQLi: id @ /item", "proof",
                      url=BASE + "/item?id=%27", confidence="VERIFIED",
                      metadata={"proof": {"validator": "sqli"}})
    recon = ReconReport(url=BASE + "/", scan_results=[
        ScanResult(scanner_name="vulns", findings=[finding])])
    orch.merge_result("vulns", recon.scan_results[0])
    assert "objective_ids" not in finding.metadata
    orch.dispatch([_hyp("hyp-0042", "sqli", "vulns", BASE + "/item?id=%27",
                        state="confirmed", param="id")],
                  target_url=BASE + "/")
    orch.retag_findings(recon)
    assert finding.metadata["specialist_lane"] == "injection"
    assert finding.metadata["objective_ids"] == ["hyp-0042"]
    assert orch.summary()["lanes"]["injection"]["findings"] == 1


# -- 2. endpoint existence is not VERIFIED ----------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        routes = {
            "/checkout": (200, "application/json",
                          b'{"total": 10, "coupon_reused_ok": false}'),
            "/profile": (200, "application/json",
                         b'{"role": "user", "updated": true}'),
            "/.env": (200, "text/plain", b"SECRET_KEY=abc123\nDB_PASS=hunter2\n"),
            "/backup/": (200, "text/html",
                         b"<html><head><title>Index of /backup</title></head>"
                         b"<body><h1>Index of /backup</h1>"
                         b"<a href='../'>Parent Directory</a></body></html>"),
        }
        status, ctype, body = routes.get(
            self.path, (404, "text/plain", b"not found here, move along"))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _paths_finding(url, title):
    return Finding(Severity.LOW, "paths", title, "desc", url=url,
                   confidence="LIKELY",
                   metadata={"status_code": 200, "verified": True})


def test_existence_only_endpoints_not_verified(server):
    validator = ExposedFilesValidator(settings=RipperSettings(url=server))
    for path in ("/checkout", "/profile"):
        finding = validator.validate(_paths_finding(server + path, path))
        assert finding.confidence == "POSSIBLE"
        assert finding.metadata["existence_only"] is True
        assert finding.metadata["verified"] is False
        assert "proof" not in finding.metadata


def test_sensitive_signatures_still_verified(server):
    validator = ExposedFilesValidator(settings=RipperSettings(url=server))
    env = validator.validate(_paths_finding(server + "/.env", "/.env"))
    assert env.confidence == "VERIFIED"
    listing = validator.validate(
        _paths_finding(server + "/backup/", "Directory Listing: /backup/"))
    assert listing.confidence == "VERIFIED"


# -- 3. request counting reconciles ------------------------------------------

def test_recorded_urlopen_counts_success_error_and_http_error(server):
    ledger = TrafficLedger()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with ledger_context(ledger, "scenarios"):
        with recorded_urlopen(urllib.request.Request(server + "/checkout"),
                              opener=opener) as resp:
            body = resp.read()
        assert b"total" in body
        with pytest.raises(urllib.error.HTTPError):
            recorded_urlopen(urllib.request.Request(server + "/nope"),
                             opener=opener)
    rows = ledger.rows
    assert [r.status for r in rows] == [200, 404]
    assert all(r.source == "scenarios" for r in rows)
    assert rows[0].response_bytes == len(body)
    assert rows[0].body_sha256


def test_scan_plan_actuals_reconcile_with_ledger():
    ledger = TrafficLedger()
    for source, count in (("crawler", 21), ("paths", 186), ("vulns", 104),
                          ("cors", 56), ("validator", 29), ("access", 21),
                          ("scenarios", 12), ("chains", 9), ("auth", 2)):
        for _ in range(count):
            ledger.record(method="GET", url=BASE + "/x", status=200,
                          source=source)
    results = [
        ScanResult(scanner_name="paths", findings=[],
                   metadata={"paths_probed": 184}),
        ScanResult(scanner_name="vulns", findings=[],
                   metadata={"requests_sent": 104}),
        ScanResult(scanner_name="cors", findings=[], metadata={}),
        ScanResult(scanner_name="scenarios", findings=[], metadata={}),
        ScanResult(scanner_name="access", findings=[], metadata={}),
        ScanResult(scanner_name="portscan", findings=[],
                   metadata={"ports_scanned": 20}),
    ]
    plan = finalize_scan_plan(None, results, traffic_rows=ledger.rows,
                              ledger_dropped=3)
    actual = plan["actual"]
    # Ledger floor per scanner + metadata-only portscan + dropped rows.
    assert actual["by_scanner"]["paths"]["actual_requests"] == 186
    assert actual["by_scanner"]["cors"]["actual_requests"] == 56
    assert actual["by_scanner"]["scenarios"]["actual_requests"] == 12
    assert actual["by_scanner"]["crawler"]["actual_requests"] == 21
    assert actual["by_scanner"]["validator"]["actual_requests"] == 29
    assert actual["by_scanner"]["chains"]["actual_requests"] == 9
    assert actual["by_scanner"]["portscan"]["actual_requests"] == 20
    assert actual["total_requests"] == 440 + 20 + 3
    rec = actual["reconciliation"]
    assert rec["ledger_requests"] == 440
    assert rec["ledger_dropped_over_cap"] == 3
    assert rec["reconciled_total_requests"] == actual["total_requests"]


# -- 4. candidate queue terminalises on completed scan -----------------------

def _completed_recon():
    return ReconReport(
        url=BASE + "/",
        scan_results=[
            ScanResult(scanner_name="forms", findings=[
                Finding(Severity.CRITICAL, "forms",
                        "Login form submits over HTTP", "d",
                        url=BASE + "/", confidence="POSSIBLE")]),
            ScanResult(scanner_name="javascript", findings=[
                Finding(Severity.HIGH, "javascript", "document.write() call",
                        "d", url=BASE + "/sinks", confidence="POSSIBLE")]),
            ScanResult(scanner_name="tls", findings=[
                Finding(Severity.HIGH, "tls", "Site uses HTTP (no encryption)",
                        "d", url=BASE + "/", confidence="POSSIBLE")]),
            ScanResult(scanner_name="vulns", findings=[
                Finding(Severity.HIGH, "vulns", "SQLi: id @ /item", "d",
                        url=BASE + "/item?id=1", confidence="VERIFIED",
                        metadata={"check_family": "sqli",
                                  "proof": {"x": 1}})]),
        ],
        hypothesis_ledger={"hypotheses": [
            {"id": "hyp-0045", "check_family": "stored-xss",
             "scanner": "forms", "title": "stored-xss check on /item",
             "endpoint": BASE + "/item", "state": "refuted",
             "outcome_reason": "check ran, no matching finding"},
        ]},
    )


def test_completed_scan_queue_is_terminal():
    queue = build_candidate_queue(_completed_recon(), scan_complete=True)
    summary = queue["summary"]
    assert summary["counts"]["reported-unconfirmed"] == 3
    assert summary["counts"]["exploited-or-confirmed"] == 1
    assert summary["counts"]["discarded"] == 1
    assert summary["incomplete"] == 0
    assert summary["complete"] is True
    assert summary["ci_exit_code"] == 0
    assert not queue_is_incomplete(queue)
    for cand in queue["candidates"]:
        assert cand["reason"]


def test_genuinely_incomplete_queue_still_exit_6():
    recon = _completed_recon()
    recon.scan_results.append(ScanResult(scanner_name="vulns", findings=[
        Finding(Severity.MEDIUM, "xss", "Possible XSS", "lead",
                url=BASE + "/comment", confidence="POSSIBLE",
                metadata={"check_family": "xss"})]))
    queue = build_candidate_queue(recon, scan_complete=True)
    assert queue["summary"]["counts"]["queued"] == 1
    assert queue["summary"]["ci_exit_code"] == 6
    # Without scan_complete, passive leads stay queued (mid-scan view).
    mid = build_candidate_queue(_completed_recon())
    assert mid["summary"]["counts"]["queued"] == 3


def test_other_scanner_anomaly_does_not_strand_hypothesis():
    recon = ReconReport(url=BASE + "/")
    recon.rip_report = RipReport(url=BASE + "/", pages=[BASE + "/item"])
    planner = IntentPlanner(settings=RipperSettings())
    hyp = _hyp("hyp-0045", "stored-xss", "forms", BASE + "/item",
               state="testing")
    planner.ledger.add(hyp)
    recon.scan_results = [ScanResult(scanner_name="forms", findings=[])]
    from app.models import Anomaly
    recon.scan_results[0].anomalies = [Anomaly(
        kind="http_5xx", url=BASE + "/item", status_code=500,
        scanner="vulns")]
    planner.resolve(recon, TrafficLedger(), final=True)
    assert hyp.state == "refuted"
