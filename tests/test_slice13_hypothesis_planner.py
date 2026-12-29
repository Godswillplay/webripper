"""Slice 13: hypothesis ledger + deterministic intent planner."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.hypothesis import (
    Hypothesis, HypothesisLedger, IntentPlanner, generate_hypotheses,
)
from app.ledger import OutcomeMatrix, TrafficLedger
from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)
from app.report import generate_html_report, generate_json_report

BASE = "http://127.0.0.1:9"


def _recon():
    recon = ReconReport(url=BASE + "/")
    recon.rip_report = RipReport(
        url=BASE + "/",
        pages=[
            BASE + "/",
            BASE + "/api/users?id=5",
            BASE + "/fetch?url=https://example.test/x",
            BASE + "/search?q=hello",
            BASE + "/admin/panel",
            BASE + "/checkout",
        ],
        captured_requests=[{
            "url": BASE + "/checkout", "method": "POST",
            "params": {"price": "10", "qty": "1", "coupon_code": "X"},
        }],
    )
    return recon


def _families(hyps, path_part):
    return {h.check_family for h in hyps if path_part in h.endpoint}


def test_generation_from_surface_signals():
    hyps = generate_hypotheses(_recon(), target_url=BASE + "/",
                               settings=RipperSettings())
    assert "idor" in _families(hyps, "/api/users")
    assert {"ssrf", "open-redirect"} <= _families(hyps, "/fetch")
    assert {"xss", "sqli"} <= _families(hyps, "/search")
    assert "header-trust" in _families(hyps, "/admin")
    assert "cors" in _families(hyps, "/api/users")
    assert "business-logic" in _families(hyps, "/checkout")
    # Ranked, priced, signalled, deterministic.
    assert hyps == sorted(hyps, key=lambda h: -h.priority) or \
        all(hyps[i].priority >= hyps[i + 1].priority
            for i in range(len(hyps) - 1))
    assert all(h.signals and h.estimated_requests >= 1 for h in hyps)
    assert all(h.state == "pending" for h in hyps)
    again = generate_hypotheses(_recon(), target_url=BASE + "/",
                                settings=RipperSettings())
    assert [(h.endpoint, h.check_family, h.priority) for h in hyps] == \
        [(h.endpoint, h.check_family, h.priority) for h in again]


def test_ledger_dedupe_cap_and_ids():
    ledger = HypothesisLedger(max_hypotheses=2)
    def hyp(family, prio, path="/a"):
        return Hypothesis(hyp_id="", endpoint=BASE + path, method="GET",
                          check_family=family, scanner="vulns", title="t",
                          signals=["s"], priority=prio)
    a = ledger.add(hyp("xss", 50))
    assert a.hyp_id == "hyp-0001"
    dup = ledger.add(hyp("xss", 60))
    assert dup is a and a.priority == 60 and len(ledger.hypotheses) == 1
    ledger.add(hyp("sqli", 40, "/b"))
    assert ledger.add(hyp("ssrf", 10, "/c")) is None  # weaker than cap set
    strong = ledger.add(hyp("ssrf", 90, "/c"))
    assert strong is not None and len(ledger.hypotheses) == 2
    assert ledger.summary()["dropped_over_cap"] == 2


def test_budgets_skip_lowest_priority():
    settings = RipperSettings(hypothesis_request_budget=10)
    planner = IntentPlanner(settings=settings)
    planner.ingest(_recon(), target_url=BASE + "/")
    hyps = planner.ledger.hypotheses
    selected = [h for h in hyps if h.state == "pending"]
    skipped = [h for h in hyps if h.state == "skipped"]
    assert selected and skipped
    assert sum(h.estimated_requests for h in selected) <= 10
    assert all(h.outcome_reason == "request budget exhausted" for h in skipped)
    assert min(h.priority for h in selected) >= \
        max(h.priority for h in skipped) - 30  # roughly priority-ordered
    assert planner.budget_exhausted(actual_requests=10)
    assert planner.budget_exhausted(actual_requests=3) is None

    timed = IntentPlanner(settings=RipperSettings(
        hypothesis_time_budget_seconds=0.01))
    timed.ingest(_recon(), target_url=BASE + "/")
    assert any(h.state == "skipped" and "time budget" in h.outcome_reason
               for h in timed.ledger.hypotheses)


class _FakeScanner:
    def __init__(self, name):
        self.name = name


def test_planner_orders_scanners_discovery_first_then_priority():
    planner = IntentPlanner(settings=RipperSettings())
    planner.ingest(_recon(), target_url=BASE + "/")
    scanners = [_FakeScanner(n) for n in
                ("vulns", "cors", "endpoints", "bola", "paths", "scenarios",
                 "access", "business_logic", "tech", "cves")]
    ordered = [s.name for s in planner.order_scanners(scanners)]
    assert ordered[:3] == ["endpoints", "paths", "tech"]
    assert ordered[-1] == "scenarios"
    # id-param/admin/checkout signals rank bola/access/business above cors.
    assert ordered.index("bola") < ordered.index("cors")
    assert ordered.index("access") < ordered.index("cors")


def test_resolution_confirmed_refuted_inconclusive_skipped_and_coverage():
    recon = _recon()
    planner = IntentPlanner(settings=RipperSettings())
    planner.ingest(recon, target_url=BASE + "/")
    finding = Finding(severity=Severity.HIGH, category="bola",
                      title="IDOR: adjacent object accessible",
                      description="d", url=BASE + "/api/users?id=6",
                      confidence="VERIFIED",
                      metadata={"exchange_ids": ["tx-000007"]})
    recon.scan_results = [
        ScanResult(scanner_name="bola", findings=[finding]),
        ScanResult(scanner_name="vulns", findings=[]),
        ScanResult(scanner_name="access", findings=[]),
    ]
    traffic = TrafficLedger()
    traffic.record(method="GET", url=BASE + "/fetch?url=x", status=500,
                   source="access", error="boom")
    summary = planner.resolve(recon, traffic, final=True)
    by_family = {}
    for h in planner.ledger.hypotheses:
        by_family.setdefault(h.check_family, set()).add(h.state)
    assert "confirmed" in by_family["idor"]
    confirmed = [h for h in planner.ledger.hypotheses
                 if h.state == "confirmed"][0]
    assert confirmed.evidence_refs == ["tx-000007"]
    assert "refuted" in by_family["xss"]          # vulns ran clean
    assert "inconclusive" in by_family["ssrf"]    # only 5xx from access
    assert "skipped" in by_family["business-logic"]  # never ran
    assert summary["wrap_up"]["confirmed"] >= 1

    matrix = OutcomeMatrix()
    written = planner.apply_to_coverage(matrix)
    assert written == len(planner.ledger.hypotheses)
    outcomes = {(r.family, r.outcome) for r in matrix.rows}
    assert ("idor", "finding") in outcomes
    assert ("xss", "tested-clean") in outcomes   # negative result recorded
    assert ("ssrf", "inconclusive") in outcomes


def test_model_proposer_gated_and_cannot_judge():
    class EvilProposer:
        def propose(self, summary):
            return [
                {"check_family": "idor", "endpoint": "/api/users?id=1",
                 "state": "confirmed", "evidence_refs": ["fake"],
                 "priority": 9999},
                {"check_family": "ssrf",
                 "endpoint": "http://evil.example.net/x"},   # scope widening
                {"check_family": "not-a-family", "endpoint": "/x"},
            ]

    off = IntentPlanner(settings=RipperSettings(), proposer=EvilProposer())
    off.ingest(_recon(), target_url=BASE + "/")
    assert all(h.source == "heuristic" for h in off.ledger.hypotheses)

    on = IntentPlanner(
        settings=RipperSettings(enable_llm_hypothesis_proposer=True),
        proposer=EvilProposer())
    on.ingest(_recon(), target_url=BASE + "/")
    proposals = [h for h in on.ledger.hypotheses
                 if h.source == "model-proposal"]
    assert len(proposals) == 1
    p = proposals[0]
    assert p.state == "pending" and p.evidence_refs == []
    assert p.priority <= 75.0
    assert "evil.example.net" not in json.dumps(on.ledger.to_dict())


def test_report_shows_hypothesis_ledger():
    recon = _recon()
    planner = IntentPlanner(settings=RipperSettings())
    planner.ingest(recon, target_url=BASE + "/")
    planner.resolve(recon, TrafficLedger(), ran_scanners=[], final=True)
    recon.hypothesis_ledger = planner.ledger.to_dict()
    html = generate_html_report(recon)
    assert 'id="hypotheses"' in html and "Hypothesis Ledger" in html
    data = json.loads(generate_json_report(recon))
    assert data["hypothesis_ledger"]["summary"]["total"] > 0
    assert data["hypothesis_ledger"]["hypotheses"][0]["signals"]


def test_worker_run_records_ledger_and_budget_wrapup():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = (b'<html><a href="/api/users?id=5">u</a>'
                    b'<a href="/search?q=x">s</a>'
                    b'<a href="/admin">a</a></html>')
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from app.worker import RipperWorker
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        settings = RipperSettings(
            url=url, profile="quick", depth=1, use_external_tools=False,
            enable_zap=False, scan_screenshots=False, scan_subdomains=False,
            scan_ports=False, scan_dns=False, scan_github_dork=False,
            hypothesis_request_budget=1,
        )
        worker = RipperWorker(settings)
        worker.run()
        assert worker.report is not None
        ledger = worker.report.hypothesis_ledger
        assert ledger["summary"]["total"] > 0
        assert ledger["summary"]["wrap_up"]
        states = {h["state"] for h in ledger["hypotheses"]}
        assert states <= {"confirmed", "refuted", "inconclusive", "skipped"}
        assert "skipped" in states  # budget of 1 planned request
        coverage = worker.report.coverage_ledger
        families = {o["check_family"] for o in coverage["outcomes"]}
        assert families & {"idor", "xss", "header-trust", "cors"}
    finally:
        srv.shutdown()
