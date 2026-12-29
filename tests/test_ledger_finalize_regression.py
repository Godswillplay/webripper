"""Regression: empty ledgers + non-terminal hypotheses in final report.

Root cause was redact_url() dropping IPv6 brackets, so re-redacting a
stored ``http://[::1]:8899/...`` exchange raised ValueError inside
build_outcome_matrix; the swallowed exception aborted _finalize_ledgers
before any ledger was assigned and before hypothesis wrap-up ran.
"""
from app.hypothesis import Hypothesis, IntentPlanner
from app.ledger import TrafficLedger, build_outcome_matrix, redact_url
from app.models import Finding, ReconReport, RipperSettings, ScanResult, Severity
from app.worker import RipperWorker

TERMINAL = {"confirmed", "refuted", "inconclusive", "skipped"}


def test_redact_url_ipv6_idempotent_and_never_raises():
    once = redact_url("http://user:pw@[::1]:8899/fetch?token=abc&q=hi")
    assert once == "http://[::1]:8899/fetch?token=%5Bredacted%5D&q=hi"
    assert redact_url(once) == once
    # Malformed / out-of-range ports must not raise.
    assert redact_url("http://127.0.0.1:notaport/x").startswith(
        "http://127.0.0.1/x")
    assert redact_url("http://127.0.0.1:99999/x").startswith(
        "http://127.0.0.1/x")
    assert redact_url("http://::1:8899/x")  # already-mangled form


def _recon_with_ipv6_exchange():
    finding = Finding(severity=Severity.HIGH, category="ssrf",
                      title="SSRF via fetch", description="d",
                      url="http://127.0.0.1:8899/fetch", confidence="LIKELY")
    recon = ReconReport(url="http://127.0.0.1:8899/")
    recon.scan_results = [ScanResult(scanner_name="access", findings=[finding])]
    ledger = TrafficLedger()
    ledger.record(method="GET", url="http://127.0.0.1:8899/fetch",
                  status=200, source="access", response_body=b"ok")
    # SSRF probe recorded against an IPv6 literal, as in the final run.
    ledger.record(method="GET", url="http://[::1]:8899/fetch?url=x",
                  status=200, source="vulns", response_body=b"ok")
    return recon, finding, ledger


def test_build_outcome_matrix_with_ipv6_exchange():
    recon, _finding, ledger = _recon_with_ipv6_exchange()
    matrix = build_outcome_matrix(recon, ledger)  # must not raise
    assert matrix.summary()["total_pairs"] >= 1
    assert any("[::1]" in r.endpoint for r in matrix.rows)


def _planner_with_open_hypotheses():
    planner = IntentPlanner(settings=RipperSettings())
    for state, family, scanner in [
            ("testing", "ssrf", "access"),
            ("pending", "idor", "bola"),
            ("pending", "cors", "cors")]:
        hyp = Hypothesis(hyp_id="", endpoint="http://127.0.0.1:8899/fetch",
                         method="GET", check_family=family, scanner=scanner,
                         title=f"{family} check", state=state)
        planner.ledger.add(hyp)
    return planner


def test_finalize_ledgers_populates_all_and_terminalises():
    recon, finding, ledger = _recon_with_ipv6_exchange()
    worker = RipperWorker(RipperSettings(url="http://127.0.0.1:8899/"))
    worker._traffic_ledger = ledger
    worker._planner = _planner_with_open_hypotheses()

    worker._finalize_ledgers(recon)

    assert recon.exchange_ledger["summary"]["total"] == 2
    assert recon.coverage_ledger["summary"]["total_pairs"] >= 1
    assert finding.metadata["exchange_ids"]
    hyps = recon.hypothesis_ledger["hypotheses"]
    assert hyps and all(h["state"] in TERMINAL for h in hyps)
    counts = recon.hypothesis_ledger["summary"]["counts"]
    assert counts["pending"] == 0 and counts["testing"] == 0
    assert recon.hypothesis_ledger["summary"]["wrap_up"]


def test_resolve_final_terminalises_despite_bad_row(monkeypatch):
    recon, _finding, ledger = _recon_with_ipv6_exchange()
    planner = _planner_with_open_hypotheses()

    def boom(hyp, findings):
        raise RuntimeError("bad row")

    monkeypatch.setattr(planner, "_matching_finding", boom)
    planner.resolve(recon, ledger, final=True, wrap_reason="scan complete")
    assert all(h.state in TERMINAL for h in planner.ledger.hypotheses)
    assert planner.ledger.wrap_up["reason"] == "scan complete"


def test_force_terminal_states():
    planner = _planner_with_open_hypotheses()
    assert planner.force_terminal("scan complete") == 3
    states = {h.check_family: h.state for h in planner.ledger.hypotheses}
    assert states == {"ssrf": "inconclusive", "idor": "skipped",
                      "cors": "skipped"}
    assert planner.force_terminal("again") == 0  # idempotent
