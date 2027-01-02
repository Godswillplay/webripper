"""Wave 44: counterfactual orchestration order vs state poisoning.

Live diagnosis (Wave 43, fresh WebGoat): the first identity to
complete a seeded-profile assignment poisons shared tracker state
for every later identity, so the counterfactual experiment --
running in Phase 2.95, after every stateful assignment/lesson
lane -- could only abstain (proven, 20/44 requests), while the
same experiment run first on a fresh DB confirmed VERIFIED.
Generic policy, no target names: an executing counterfactual
experiment is state-sensitive manufactured ground truth, so it
runs after discovery + auth bootstrap (the surface/identities it
consumes) and before stateful active lanes that can complete
shared assignments and poison the state it calibrates against.
Dry-run/corpus counterfactual stays in its late phase (no state
to protect, richer surface).  Rails/budgets unchanged.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from app.hypothesis import IntentPlanner, orchestration_order
from app.models import ReconReport, RipperSettings
from tests.test_wave7_flagship_counterfactual import spec_dict


def _names(scanners):
    return [s.name for s in scanners]


def _fake(name):
    return SimpleNamespace(name=name)


def test_ordering_policy_cf_after_discovery_before_stateful():
    scanners = [_fake(n) for n in (
        "vulns", "access", "business_logic", "bola", "api_security",
        "scenarios", "counterfactual", "spa_catalog", "auth_flow",
        "endpoints", "paths", "client_discovery", "forms",
        "javascript", "cold_proof", "tech")]
    for ordered in (orchestration_order(scanners),
                    IntentPlanner(settings=RipperSettings(
                        url="http://127.0.0.1:9")).order_scanners(
                            scanners)):
        names = _names(ordered)
        cf = names.index("counterfactual")
        for discovery in ("endpoints", "paths", "client_discovery",
                          "tech", "auth_flow", "spa_catalog", "forms",
                          "javascript", "cold_proof"):
            assert names.index(discovery) < cf, (discovery, names)
        for stateful in ("vulns", "access", "business_logic", "bola",
                         "api_security", "scenarios"):
            assert cf < names.index(stateful), (stateful, names)


def test_worker_twin_poisoning_lane_runs_after_cf_confirms(
        tmp_path, monkeypatch):
    """Twin: a stateful assignment lane poisons shared tracker
    state (item route 500s for every later identity).  CF must
    confirm before it runs, and the assignment lane must still
    run afterwards and keep its VERIFIED finding."""
    import http.server
    import threading

    from app.models import Finding, ScanResult, Severity
    from tests.test_wave7_flagship_counterfactual import FakeUniverse

    state = {"poisoned": False}
    order = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parts = [p for p in self.path.split("/") if p]
            cookie = self.headers.get("Cookie", "")
            actor = ("owner" if "owner-secret" in cookie else
                     "stranger" if "stranger-secret" in cookie
                     else "anon")
            if parts and parts[0] == "api":
                if state["poisoned"]:
                    status, body = 500, '{"error":"tracker conflict"}'
                else:
                    fake = FakeUniverse("vulnerable")
                    status, body, _ = fake(
                        {"actor": actor,
                         "url": f"http://x/{parts[-1]}"}, {})
            else:
                status, body = 200, "<html><title>lab</title>home</html>"
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"

        class FakeEndpoints:
            name = "endpoints"

            def __init__(self, rip_report, cfg, progress=None, **kw):
                pass

            def scan(self):
                order.append("endpoints")
                return ScanResult(
                    scanner_name="endpoints", description="fake",
                    findings=[Finding(
                        severity=Severity.INFO, category="endpoints",
                        title="discovered", description="fake",
                        url=base + "/api/docs/101",
                        confidence="INFO")])

        class FakeVulns:
            """Stateful assignment lane: completing the assignment
            poisons shared tracker state for later identities."""
            name = "vulns"

            def __init__(self, rip_report, cfg, progress=None, **kw):
                pass

            def scan(self):
                order.append("vulns")
                state["poisoned"] = True
                # Exchange-bound evidence: a real lane's VERIFIED
                # claim binds to the ledger exchange that carried
                # its receipt, so the fake records + claims one.
                from app.ledger import record_exchange
                exchange_id = record_exchange(
                    method="GET", url=base + "/profile/202", status=200,
                    source="vulns", response_body=b"userId=202")
                return ScanResult(
                    scanner_name="vulns", description="fake",
                    findings=[Finding(
                        severity=Severity.HIGH, category="vulns",
                        title="IDOR: userId @ /profile/{userId}",
                        description="fake assignment proof",
                        url=base + "/profile/202",
                        confidence="VERIFIED", tier="proof-gated",
                        metadata={
                            "assignment_proof": True,
                            "exchange_ids": [exchange_id] if exchange_id else [],
                            "proof": {
                                "validator": "assignment_proof",
                                "negative_control": {
                                    "kind": "own_and_far_id",
                                    "status": "silent",
                                    "signal_present": False},
                                "evidence_quote": "userId=202",
                                "captured_response": {
                                    "body": "userId=202"}}})])

        monkeypatch.setattr(
            "app.scanners.endpoints.EndpointScanner", FakeEndpoints)
        monkeypatch.setattr(
            "app.scanners.vulns.VulnScanner", FakeVulns)

        cfg = RipperSettings(
            url=base, profile="standard", depth=1, authorized=True,
            identity_a_cookie="session=owner-secret",
            identity_b_cookie="session=stranger-secret",
            counterfactual=True, counterfactual_execute=True,
            counterfactual_spec_json=json.dumps(spec_dict(base)),
            counterfactual_severity_probe=False,
            counterfactual_budget=24, live_allowlist="127.0.0.1",
            engagement_memory=False, use_external_tools=False,
            output_dir=str(tmp_path), scan_scenarios=False,
            active_scanners=["endpoints", "vulns"])
        from app.worker import RipperWorker
        worker = RipperWorker(cfg)
        events = []
        worker.progress.connect(
            lambda e: events.append(getattr(e, "message", str(e))))
        worker.error.connect(lambda e: events.append(f"ERROR {e}"))
        worker.run()
        report = worker.report
        assert report is not None, events[-6:]
        # Ordering asserted: discovery, then CF, then poisoning lane.
        assert order == ["endpoints", "vulns"], order
        scanner_order = [sr.scanner_name
                         for sr in report.scan_results]
        assert {"endpoints", "counterfactual", "vulns"} <= \
            set(scanner_order), (scanner_order, events[-8:])
        assert scanner_order.index("endpoints") < \
            scanner_order.index("counterfactual") < \
            scanner_order.index("vulns"), scanner_order
        # CF confirmed before poisoning, within its unchanged budget.
        exp = report.counterfactual_experiments["experiments"][0]
        assert exp["outcome"] == "confirmed", exp
        assert report.counterfactual_experiments["summary"][
            "requests_sent"] <= 24
        cf_findings = [f for sr in report.scan_results
                       if sr.scanner_name == "counterfactual"
                       for f in sr.findings]
        assert cf_findings and all(
            f.confidence == "VERIFIED" for f in cf_findings), cf_findings
        # Assignment lane still ran after CF and kept its VERIFIED.
        assignment = [f for sr in report.scan_results
                      if sr.scanner_name == "vulns"
                      for f in sr.findings]
        assert assignment and assignment[0].confidence == "VERIFIED"
    finally:
        server.shutdown()
        server.server_close()


def test_assignment_template_groups_pinned_to_primary_identity():
    """Identity affinity: shared tracker state is keyed to the
    first identity that completes an assignment (live-proven:
    same identity repeats fine, every later identity 500s).  The
    counterfactual experiment calibrates as the primary/owner
    identity, so path-template (per-user profile) assignment
    groups must not be split onto the secondary identity lane,
    or their proof dies on the poisoned tracker.  When CF
    manufactured its owner, template groups ride that handed-off
    identity lane instead."""
    from app.scanners.vulns import assignment_lane_groups

    def group(page, template=False):
        target = {"page_url": page, "base_url": page, "param": "x"}
        if template:
            target["path_template"] = True
        return [target]

    groups = [group("a"), group("idor", template=True),
              group("b"), group("c"), group("d")]
    lanes = assignment_lane_groups(groups, two_lanes=True)
    assert groups[1] in lanes["primary"]
    assert groups[1] not in lanes["secondary"]
    placed = lanes["primary"] + lanes["secondary"] + \
        lanes["counterfactual"]
    assert sorted(id(g) for g in placed) == \
        sorted(id(g) for g in groups)
    lanes = assignment_lane_groups(groups, two_lanes=True,
                                   cf_lane=True)
    assert groups[1] in lanes["counterfactual"]
    lanes = assignment_lane_groups(groups, two_lanes=False)
    assert len(lanes["primary"]) == len(groups)


def test_auto_cf_without_lesson_shape_defers_to_late_phase():
    """Early scheduling is for modelled tracker-poisoning risk
    (lesson-profile shape) and operator specs.  Plain auto
    discovery keeps the late phase: its surface there is deduped
    and richer, and manufactured-object experiments have no
    proven shared-tracker poisoning to beat (live Juice: early
    surface selected a public catalog resource and abstained,
    late surface refutes 8/8 cells)."""
    from app.counterfactual import CounterfactualScanner

    cfg = RipperSettings(
        url="http://127.0.0.1:9", authorized=True,
        counterfactual=True, counterfactual_execute=True,
        live_allowlist="127.0.0.1")
    scanner = CounterfactualScanner(None, cfg)
    scanner._recon = ReconReport(url=cfg.url)
    result = scanner.scan()
    assert result.findings == []
    assert result.metadata.get("deferred_to_late_phase") is True
    # Operator spec: surface-independent, never deferred.
    cfg.counterfactual_spec_json = json.dumps(spec_dict())
    assert scanner._should_defer(scanner._recon) is False


def test_dry_run_cf_stays_late_phase(tmp_path, monkeypatch):
    """No execution -> no state to protect: CF must not be pulled
    into the scanner tranche (it keeps the richer late surface)."""
    from app.worker import RipperWorker

    cfg = RipperSettings(
        url="http://127.0.0.1:9", counterfactual=True,
        counterfactual_execute=False)
    worker = RipperWorker(cfg)
    assert worker._counterfactual_early(cfg) is False
    cfg.counterfactual_execute = True
    assert worker._counterfactual_early(cfg) is True
    # Corpus-only offline bundle never executes against the target.
    cfg.counterfactual = False
    cfg.counterfactual_corpus_paths = ["corpus.json"]
    assert worker._counterfactual_early(cfg) is False
