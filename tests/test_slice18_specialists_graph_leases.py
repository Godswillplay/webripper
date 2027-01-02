"""Slice 18: specialist lanes, asset/exploration graph, task leases."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.graphs import DualGraphStore
from app.hypothesis import FAMILIES, Hypothesis, IntentPlanner
from app.ledger import TrafficLedger
from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)
from app.report import generate_html_report, generate_json_report
from app.specialists import (
    LaneRegistry, SpecialistLane, SpecialistOrchestrator, default_registry,
    parse_lane_budgets,
)
from app.task_leases import TaskLeaseStore

BASE = "http://127.0.0.1:9"


def _recon():
    recon = ReconReport(url=BASE + "/")
    recon.settings = {"auth_context_name": "operator",
                      "identity_a_token": "SECRET-TOKEN-VALUE"}
    recon.rip_report = RipReport(
        url=BASE + "/",
        pages=[BASE + "/", BASE + "/api/users?id=5&token=SECRET-TOKEN-VALUE",
               BASE + "/search?q=hello", BASE + "/admin/panel",
               BASE + "/checkout"],
        captured_requests=[{
            "url": BASE + "/checkout", "method": "POST",
            "params": {"price": "10", "qty": "1"},
        }],
    )
    return recon


def _planned(settings=None):
    planner = IntentPlanner(settings=settings or RipperSettings())
    planner.ingest(_recon(), target_url=BASE + "/")
    return planner


# -- specialist registry -----------------------------------------------------

def test_registry_covers_every_family_exactly_once():
    registry = default_registry()
    assert [lane.name for lane in registry.lanes] == [
        "api", "auth", "business", "client", "infra", "injection"]
    assert registry.unowned_families() == []
    owned = [f for lane in registry.lanes for f in lane.families]
    assert sorted(owned) == sorted(FAMILIES)
    assert registry.lane_for_family("idor").name == "auth"
    assert registry.lane_for_family("sqli").name == "injection"
    assert registry.lane_for_family("business-logic").name == "business"


def test_registry_extensible_but_refuses_double_ownership():
    registry = default_registry()
    registry.register(SpecialistLane(
        "mobile", "Mobile app checks", frozenset({"mobile-tls"}),
        frozenset({"mobile"})))
    assert registry.lane_for_family("mobile-tls").name == "mobile"
    with pytest.raises(ValueError):
        registry.register(SpecialistLane(
            "other", "x", frozenset({"sqli"})))  # injection owns sqli
    with pytest.raises(ValueError):
        registry.register(SpecialistLane(
            "mobile", "dup", frozenset({"mobile-other"})))


def test_parse_lane_budgets():
    assert parse_lane_budgets("auth=100, api=50,bad,injection=x") == {
        "auth": 100, "api": 50}
    assert parse_lane_budgets({"auth": 5}) == {"auth": 5}
    assert parse_lane_budgets("") == {}


# -- dispatch ------------------------------------------------------------------

def test_dispatch_deterministic_budgeted_and_idempotent():
    planner = _planned()
    leases = TaskLeaseStore()
    settings = RipperSettings(specialist_lane_budgets="injection=1")
    orch = SpecialistOrchestrator(settings=settings, lease_store=leases)
    first = orch.dispatch(planner.ledger.hypotheses, target_url=BASE + "/")
    assert first["assigned"] > 0 and first["skipped"] > 0
    # Injection lane budget of 1 planned request: its objectives that do
    # not fit are skipped with the lane reason on the hypothesis itself.
    skipped = [h for h in planner.ledger.hypotheses if h.state == "skipped"]
    assert skipped and all("injection lane" in h.outcome_reason
                           for h in skipped)
    assert leases.summary()["total"] == first["assigned"] + first["skipped"]
    # Re-dispatch (planner re-ingest) never double-spends budgets.
    again = orch.dispatch(planner.ledger.hypotheses, target_url=BASE + "/")
    assert again == {"assigned": 0, "skipped": 0,
                     "total_assigned": first["total_assigned"],
                     "total_skipped": first["total_skipped"]}
    # Deterministic: a fresh orchestrator assigns identically.
    planner2 = _planned()
    orch2 = SpecialistOrchestrator(settings=settings)
    orch2.dispatch(planner2.ledger.hypotheses, target_url=BASE + "/")
    assert [a["objective_id"] for a in orch.to_dict()["assignments"]] == \
        [a["objective_id"] for a in orch2.to_dict()["assignments"]]


def test_fresh_scoped_context_per_objective():
    planner = _planned()
    orch = SpecialistOrchestrator(settings=RipperSettings(),
                                  lease_store=TaskLeaseStore())
    orch.dispatch(planner.ledger.hypotheses, target_url=BASE + "/")
    contexts = orch.claim_scanner_objectives("vulns")
    assert contexts
    contexts[0].scratch["note"] = "private"
    assert all("note" not in c.scratch for c in contexts[1:])
    # Re-claim rebuilds contexts: no scratch survives.
    fresh = orch.claim_scanner_objectives("vulns")
    assert all(c.scratch == {} for c in fresh)
    assert all(c.scope_host == "127.0.0.1:9" for c in fresh)
    assert all("SECRET" not in c.endpoint for c in fresh)


def test_scanner_blocked_only_when_all_objectives_over_budget():
    planner = _planned()
    orch = SpecialistOrchestrator(
        settings=RipperSettings(specialist_lane_budgets="business=1"))
    orch.dispatch(planner.ledger.hypotheses, target_url=BASE + "/")
    assert orch.scanner_blocked("business_logic")
    assert orch.scanner_blocked("endpoints") is None  # discovery, no objectives
    assert orch.scanner_blocked("vulns") is None      # affordable objectives


def test_merge_result_tags_lane_and_proof_gate():
    planner = _planned()
    orch = SpecialistOrchestrator(settings=RipperSettings())
    orch.dispatch(planner.ledger.hypotheses, target_url=BASE + "/")
    result = ScanResult(scanner_name="vulns", findings=[
        Finding(title="SQL injection", description="d", severity=Severity.HIGH,
                category="vulns", url=BASE + "/search?q=hello",
                confidence="VERIFIED", evidence=""),  # no proof artifact
        Finding(title="Reflected XSS", description="d", severity=Severity.MEDIUM,
                category="vulns", url=BASE + "/search?q=hello",
                confidence="POSSIBLE"),
    ])
    merged = orch.merge_result("vulns", result)
    assert merged["proof_gate_downgrades"] == 1
    first = result.findings[0]
    assert first.metadata["specialist_lane"] in ("injection", "client")
    assert first.metadata["proof_gate"]["effective_confidence"] == "POSSIBLE"
    assert first.metadata["proof_gate"]["downgrade_reason"] == "missing_proof"
    assert first.metadata.get("objective_ids")


# -- task leases -----------------------------------------------------------------

def test_lease_lifecycle_expiry_reclaim_and_idempotent_completion():
    clock = [1000.0]
    store = TaskLeaseStore(clock=lambda: clock[0])
    store.enqueue("obj-1", "objective", lane="auth", priority=10)
    store.enqueue("obj-2", "objective", lane="auth", priority=20)
    store.enqueue("obj-1", "objective", lane="auth", priority=10)  # idempotent
    assert store.summary()["total"] == 2

    claimed = store.claim("auth:bola", lease_seconds=60, lane="auth")
    assert claimed.item_id == "obj-2"  # highest priority first
    assert claimed.attempts == 1
    # Heartbeat extends; zombie completion after expiry is refused.
    clock[0] += 30
    assert store.heartbeat("obj-2", "auth:bola", lease_seconds=60)
    clock[0] += 61  # past extended expiry (1000+30+60=1090 < 1091)
    assert not store.heartbeat("obj-2", "auth:bola")
    assert not store.complete("obj-2", "auth:bola", result={"x": 1})
    # Next claim reclaims the expired lease.
    reclaimed = store.claim("auth:bola-2", lease_seconds=60, lane="auth")
    assert reclaimed.item_id == "obj-2" and reclaimed.reclaims == 1
    assert reclaimed.attempts == 2
    assert store.complete("obj-2", "auth:bola-2", result={"findings": 1})
    # Idempotent completion keeps the first result; re-enqueue no resurrect.
    assert store.complete("obj-2", "auth:bola-2", result={"findings": 99})
    assert store.get("obj-2").result == {"findings": 1}
    store.enqueue("obj-2", "objective", lane="auth")
    assert store.get("obj-2").state == "completed"


def test_lease_fail_retry_cancel_and_resume(tmp_path):
    path = str(tmp_path / "leases.db")
    store = TaskLeaseStore(path)
    store.enqueue("a", "objective", lane="api")
    store.enqueue("b", "objective", lane="api")
    item = store.claim_item("a", "api:cors")
    assert item.state == "leased"
    assert store.claim_item("a", "api:other") is None  # live lease held
    assert store.fail("a", "api:cors", error="boom", retry=True)
    assert store.get("a").state == "queued"
    assert store.cancel("b", reason="budget")
    assert store.cancel("b", reason="again")  # idempotent terminal
    assert store.get("b").error == "budget"
    store.close()
    # Resumable: reopening the file sees the same queue.
    reopened = TaskLeaseStore(path)
    assert reopened.get("a").state == "queued"
    assert reopened.summary()["persisted"] is True
    assert reopened.claim("api:cors", lane="api").item_id == "a"


def test_lease_fail_refuses_zombie_and_unleased():
    now = [1000.0]
    store = TaskLeaseStore(clock=lambda: now[0])
    store.enqueue("x", "objective", lane="api")
    # Cannot fail a queued item nobody holds.
    assert store.fail("x", "worker-1", error="nope") is False
    item = store.claim_item("x", "worker-1", lease_seconds=10)
    assert item is not None
    now[0] += 15  # lease expired
    # Zombie worker cannot fail after lease expiration.
    assert store.fail("x", "worker-1", error="late") is False
    assert store.get("x").state == "leased"
    # Fresh claim reclaims it and can legitimately fail it.
    reclaimed = store.claim_item("x", "worker-2", lease_seconds=10)
    assert reclaimed is not None and reclaimed.reclaims == 1
    assert store.fail("x", "worker-2", error="real", retry=False) is True
    assert store.get("x").state == "failed"


# -- dual graph --------------------------------------------------------------------

def test_graph_ingest_anchors_coverage_export_and_redaction(tmp_path):
    planner = _planned()
    # Settle outcomes deterministically for coverage computation.
    for hyp in planner.ledger.hypotheses:
        if hyp.check_family == "idor":
            hyp.state = "confirmed"
        elif hyp.state == "pending":
            hyp.state = "refuted"
    recon = _recon()
    recon.scan_results.append(ScanResult(scanner_name="bola", findings=[
        Finding(title="IDOR on user record", description="d", severity=Severity.HIGH,
                category="bola", url=BASE + "/api/users?id=5",
                confidence="VERIFIED")]))
    ledger = TrafficLedger()
    ledger.record(method="GET", url=BASE + "/search?q=hello", status=200,
                  source="vulns")
    path = str(tmp_path / "graph.db")
    graph = DualGraphStore(path)
    summary = graph.ingest_recon(recon, traffic_ledger=ledger,
                                 hypotheses=planner.ledger.hypotheses)
    # Idempotent re-ingest.
    again = graph.ingest_recon(recon, traffic_ledger=ledger,
                               hypotheses=planner.ledger.hypotheses)
    assert again["total_nodes"] == summary["total_nodes"]
    assert again["total_edges"] == summary["total_edges"]

    kinds = summary["nodes"]
    assert kinds["asset:host"] == 1
    assert kinds["asset:endpoint"] >= 5
    assert kinds["asset:param"] >= 3
    assert kinds["asset:identity"] >= 1
    assert kinds["asset:object"] >= 1
    assert kinds["asset:finding"] == 1
    assert kinds["exploration:objective"] == len(planner.ledger.hypotheses)
    assert summary["edges"]["exploration:anchored"] == \
        len(planner.ledger.hypotheses)
    assert summary["edges"].get("exploration:confirmed", 0) >= 1
    assert summary["edges"].get("exploration:refuted", 0) >= 1

    coverage = summary["coverage"]
    assert coverage["asset_endpoints"] >= 5
    assert coverage["anchors"] == len(planner.ledger.hypotheses)
    assert 0 < coverage["coverage_percent"] <= 100

    exported = graph.export_json()
    assert "SECRET-TOKEN-VALUE" not in exported  # names/labels only
    assert json.loads(exported)["summary"]["total_nodes"] == \
        summary["total_nodes"]
    graphml = graph.export_graphml()
    assert graphml.startswith('<?xml version="1.0"')
    assert "anchored" in graphml and "SECRET" not in graphml
    written = graph.save_exports(str(tmp_path / "g.json"),
                                 str(tmp_path / "g.graphml"))
    assert set(written) == {"json", "graphml"}
    graph.close()
    # Persisted graph survives reopen.
    assert DualGraphStore(path).summary()["total_nodes"] == \
        summary["total_nodes"]


def test_report_sections_render_orchestration_graph_leases():
    recon = _recon()
    planner = _planned()
    leases = TaskLeaseStore()
    orch = SpecialistOrchestrator(settings=RipperSettings(),
                                  lease_store=leases)
    orch.dispatch(planner.ledger.hypotheses, target_url=BASE + "/")
    orch.cancel_unfinished("test")
    recon.specialist_orchestration = orch.to_dict()
    recon.task_leases = leases.to_dict()
    graph = DualGraphStore()
    graph.ingest_recon(recon, hypotheses=planner.ledger.hypotheses)
    recon.asset_graph = graph.to_dict()
    html = generate_html_report(recon)
    assert 'id="orchestration"' in html
    assert "Specialist Orchestration" in html
    assert "Asset &amp; Exploration Graphs" in html
    assert "Leased Objective Queue" in html
    data = json.loads(generate_json_report(recon))
    assert data["specialist_orchestration"]["summary"]["lanes"]
    assert data["asset_graph"]["summary"]["coverage"]["anchors"] > 0
    assert data["task_leases"]["summary"]["total"] > 0


# -- worker integration (local fixture) ---------------------------------------------

class _Origin(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"<html><body><a href='/api/users?id=5'>users</a>" \
               b"<a href='/search?q=x'>search</a></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: D102
        pass


def test_worker_runs_lanes_graph_and_leases(tmp_path):
    origin = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    try:
        from app.worker import RipperWorker
        base = f"http://127.0.0.1:{origin.server_address[1]}"
        settings = RipperSettings(
            url=base + "/", profile="quick", depth=1,
            use_external_tools=False, enable_zap=False,
            active_scanners=["endpoints", "headers"],
            graph_db_path=str(tmp_path / "graph.db"),
            lease_db_path=str(tmp_path / "leases.db"),
            engagement_memory=False,
        )
        worker = RipperWorker(settings)
        worker.run()
        report = worker.report
        assert report is not None
        orch = report.specialist_orchestration.get("summary") or {}
        assert orch.get("lanes"), report.specialist_orchestration
        graph_summary = (report.asset_graph.get("summary") or {})
        assert graph_summary.get("total_nodes", 0) > 0
        assert graph_summary.get("coverage", {}).get("asset_endpoints", 0) >= 1
        lease_summary = (report.task_leases.get("summary") or {})
        assert lease_summary.get("persisted") is True
        # Queue reaches a terminal state: nothing left queued/leased.
        counts = lease_summary.get("counts") or {}
        assert counts.get("queued", 0) == 0 and counts.get("leased", 0) == 0
        # Persisted stores reopen with the same contents (resumable).
        assert DualGraphStore(str(tmp_path / "graph.db")).summary()[
            "total_nodes"] == graph_summary["total_nodes"]
        assert TaskLeaseStore(str(tmp_path / "leases.db")).summary()[
            "total"] == lease_summary["total"]
    finally:
        origin.shutdown()
        origin.server_close()
