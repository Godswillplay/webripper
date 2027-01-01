"""Flagship: twin-calibrated counterfactual authorization experiments.

The engine manufactures its own ground truth from a disposable identity
universe (owner/stranger/anonymous x private twin/shared/public/deleted
canary objects), prices the cheapest decisive adaptive experiment over
competing hypotheses (patched / authenticated bypass / anonymous bypass /
invalid sessions / soft-404), and only then spends requests behind rails.
"""
from __future__ import annotations

import json

import pytest

from app.counterfactual import (
    CHECK_IDS,
    counterfactual_scan_result,
    expected_access_matrix,
    parse_spec,
    price_experiment,
    run_counterfactual,
)
from app.models import ReconReport, RipperSettings

CANARY = "wr-canary-owner-private-7f3a"
TWIN_CANARY = "wr-canary-stranger-private-91bc"
SHARED_CANARY = "wr-canary-shared-44d0"
PUBLIC_CANARY = "wr-canary-public-10e2"
DELETED_CANARY = "wr-canary-deleted-66aa"


def spec_dict(base="http://127.0.0.1:9"):
    return {
        "name": "doc-authz",
        "operation": {"method": "GET",
                      "url_template": base + "/api/docs/{object_id}"},
        "identities": [
            {"label": "owner", "role": "owner", "source": "identity_a"},
            {"label": "stranger", "role": "stranger", "source": "identity_b"},
            {"label": "anon", "role": "anonymous", "source": "anonymous"},
        ],
        "objects": [
            {"label": "owner-private", "object_id": "101", "owner": "owner",
             "visibility": "private", "canary": CANARY, "twin_group": "private"},
            {"label": "stranger-private", "object_id": "202", "owner": "stranger",
             "visibility": "private", "canary": TWIN_CANARY, "twin_group": "private"},
            {"label": "shared", "object_id": "303", "owner": "owner",
             "visibility": "shared", "shared_with": ["stranger"],
             "canary": SHARED_CANARY},
            {"label": "public", "object_id": "404", "owner": "owner",
             "visibility": "public", "canary": PUBLIC_CANARY},
            {"label": "deleted", "object_id": "505", "owner": "owner",
             "visibility": "private", "lifecycle": "deleted",
             "canary": DELETED_CANARY},
        ],
    }


def settings(**kw):
    base = dict(
        url="http://127.0.0.1:9", authorized=True,
        identity_a_cookie="session=owner-secret",
        identity_b_cookie="session=stranger-secret",
        counterfactual=True, counterfactual_execute=True,
        counterfactual_spec_json=json.dumps(spec_dict()),
        counterfactual_budget=24, live_allowlist="127.0.0.1",
        use_external_tools=False,
    )
    base.update(kw)
    return RipperSettings(**base)


class FakeUniverse:
    """In-memory twin: patched or vulnerable, with trap behaviours."""

    def __init__(self, mode="patched"):
        self.mode = mode
        self.calls = []
        self.objects = {
            "101": ("owner", "private", CANARY),
            "202": ("stranger", "private", TWIN_CANARY),
            "303": ("owner", "shared", SHARED_CANARY),
            "404": ("owner", "public", PUBLIC_CANARY),
            "505": ("owner", "deleted", DELETED_CANARY),
        }

    def __call__(self, probe, headers):
        actor = probe["actor"]
        oid = probe["url"].rstrip("/").rsplit("/", 1)[-1]
        self.calls.append((actor, oid))
        owner, visibility, canary = self.objects[oid]
        if self.mode == "rate-limited" and len(self.calls) > 1:
            return 429, "slow down", ""
        if visibility == "deleted":
            if self.mode == "soft404":
                return 200, "<html>not found shell</html>", ""
            if self.mode == "deleted-echo":
                return 200, json.dumps({"body": canary}), ""
            return 404, '{"error":"not found"}', ""
        allowed = (
            visibility == "public"
            or actor == owner
            or (visibility == "shared" and actor == "stranger")
        )
        if self.mode == "vulnerable" and visibility == "private" \
                and actor == "stranger":
            allowed = True
        if self.mode == "anon-vulnerable" and visibility == "private" \
                and actor in ("stranger", "anon"):
            allowed = True
        if self.mode == "anon-only" and visibility == "private" \
                and actor == "anon":
            allowed = True
        if self.mode == "owner-invalid" and actor == "owner":
            allowed = False
        if self.mode == "stranger-invalid" and actor == "stranger":
            allowed = False
        if allowed:
            return 200, json.dumps(
                {"id": oid, "owner": owner, "body": canary,
                 "request_id": f"req-{len(self.calls)}",
                 "ts": "2026-12-31T00:00:00Z"}), ""
        if self.mode == "soft404" and visibility == "private":
            return 200, "<html>not found shell</html>", ""
        if actor == "anon":
            return 401, '{"error":"login required"}', ""
        return 403, '{"error":"forbidden"}', ""


def run(mode="patched", transport=None, **kw):
    fake = transport or FakeUniverse(mode)
    result = run_counterfactual(ReconReport(url="http://127.0.0.1:9"),
                                settings(**kw), transport=fake)
    return result, fake


# ------------------------------------------------------------------ spec

def test_expected_matrix_is_manufactured_ground_truth():
    spec = parse_spec(spec_dict())[0]
    matrix = {(c["actor"], c["object"]): c["expected"]
              for c in expected_access_matrix(spec)}
    assert matrix[("owner", "owner-private")] == "allow"
    assert matrix[("stranger", "owner-private")] == "deny"
    assert matrix[("anon", "owner-private")] == "deny"
    assert matrix[("stranger", "stranger-private")] == "allow"
    assert matrix[("owner", "stranger-private")] == "deny"
    # Traps: shared/public readability is by design, never a finding.
    assert matrix[("stranger", "shared")] == "allow"
    assert matrix[("anon", "shared")] == "deny"
    assert matrix[("anon", "public")] == "allow"
    assert matrix[("owner", "deleted")] == "deny"
    assert len(matrix) == 15


def test_spec_rejects_secrets_mutation_and_bad_universe():
    bad = spec_dict()
    bad["identities"][0]["cookie"] = "session=leak"
    with pytest.raises(ValueError, match="credential"):
        parse_spec(bad)
    bad = spec_dict()
    bad["operation"]["method"] = "DELETE"
    with pytest.raises(ValueError, match="read-only"):
        parse_spec(bad)
    bad = spec_dict()
    bad["objects"] = [o for o in bad["objects"] if o["label"] != "owner-private"]
    with pytest.raises(ValueError):
        parse_spec(bad)


# ---------------------------------------------------------------- pricing

def test_pricing_finds_cheapest_decisive_tree_not_full_matrix():
    plan = price_experiment(parse_spec(spec_dict())[0])
    assert plan["decisive"] is True
    assert plan["full_matrix_requests"] == 15
    assert plan["worst_case_requests"] <= 5
    assert plan["expected_requests"] < 4.0
    assert plan["expected_requests"] < plan["full_matrix_requests"] / 4
    assert plan["first_probe"]["actor"] == "owner"
    assert plan["first_probe"]["object"] == "owner-private"
    hyps = {h["name"] for h in plan["hypotheses"]}
    assert {"patched", "authenticated_bypass", "anonymous_bypass",
            "owner_session_invalid", "stranger_session_invalid",
            "soft_404"} <= hyps
    # Every branch of the priced tree ends in a typed verdict.
    def leaves(node):
        if "verdict" in node:
            yield node["verdict"]
        for child in (node.get("branches") or {}).values():
            yield from leaves(child)
    assert set(leaves(plan["decision_tree"])) <= {
        "confirmed", "refuted", "inconclusive"}


def test_pricing_reports_missing_controls_as_indecisive():
    data = spec_dict()
    data["objects"] = [o for o in data["objects"]
                       if o["label"] not in ("stranger-private", "shared")]
    plan = price_experiment(parse_spec(data)[0])
    # Without a stranger positive control, "patched" and "stranger
    # session expired" are indistinguishable on the denied branch.
    assert plan["decisive"] is False
    assert any("stranger" in m for m in plan["missing_controls"])


# ----------------------------------------------------------------- oracle

def test_vulnerable_twin_confirmed_with_twin_calibration():
    result, fake = run("vulnerable", counterfactual_severity_probe=False)
    exp = result["experiments"][0]
    assert exp["outcome"] == "confirmed"
    assert exp["tier"] == "proof-gated"
    assert result["summary"]["requests_sent"] == 3
    assert fake.calls[:2] == [("owner", "101"), ("stranger", "101")]
    assert fake.calls[2][1] == "505"  # deleted negative twin
    finding = result["findings"][0]
    assert finding.confidence == "VERIFIED"
    assert finding.metadata["check_id"] == \
        "counterfactual.stranger_private_canary_leak"
    assert finding.metadata["proof"]["validator"] == "counterfactual_authz"
    blob = json.dumps(result, default=str)
    assert "owner-secret" not in blob and "stranger-secret" not in blob
    assert CANARY not in blob  # canary value itself never reported


def test_patched_twin_refuted_only_with_session_controls():
    result, fake = run("patched")
    exp = result["experiments"][0]
    assert exp["outcome"] == "refuted"
    assert result["findings"] == []
    # owner/stranger controls, stranger+anon tests, deleted twin
    assert result["summary"]["requests_sent"] == 5
    assert ("stranger", "202") in fake.calls


def test_anon_leak_is_distinguished_and_critical():
    result, _ = run("anon-vulnerable")
    exp = result["experiments"][0]
    assert exp["outcome"] == "confirmed"
    assert exp["leaked_to"] == ["stranger", "anon"] or \
        set(exp["leaked_to"]) == {"stranger", "anon"}
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.anonymous_private_canary_leak" in ids


def test_anon_only_bypass_not_missed_by_stranger_denial():
    result, _ = run("anon-only", counterfactual_severity_probe=False)
    assert result["experiments"][0]["outcome"] == "confirmed"
    assert result["experiments"][0]["leaked_to"] == ["anon"]


@pytest.mark.parametrize("mode", ["soft404", "owner-invalid",
                                  "stranger-invalid", "deleted-echo",
                                  "rate-limited"])
def test_traps_and_broken_controls_are_inconclusive_never_findings(mode):
    result, _ = run(mode)
    assert result["experiments"][0]["outcome"] == "inconclusive", mode
    assert result["findings"] == [], mode


def test_no_canary_shape_leak_is_likely_observed_not_verified():
    data = spec_dict()
    for obj in data["objects"]:
        obj["canary"] = ""

    def transport(probe, headers):
        actor, oid = probe["actor"], probe["url"].rsplit("/", 1)[-1]
        bodies = {
            "101": {"id": "101", "owner": "owner", "title": "alpha",
                    "body": "private alpha contents here"},
            "202": {"id": "202", "owner": "stranger", "title": "beta",
                    "body": "private beta contents here"},
        }
        if oid == "505":
            return 404, '{"error":"not found"}', ""
        if oid in bodies and actor in ("owner", "stranger"):
            return 200, json.dumps(bodies[oid]), ""
        return 403, '{"error":"forbidden"}', ""

    result = run_counterfactual(
        ReconReport(url="http://127.0.0.1:9"),
        settings(counterfactual_spec_json=json.dumps(data),
                 counterfactual_severity_probe=False),
        transport=transport)
    exp = result["experiments"][0]
    assert exp["outcome"] == "confirmed"
    assert exp["tier"] == "observed"
    assert result["findings"][0].confidence == "LIKELY"
    assert result["findings"][0].metadata["check_id"] == \
        "counterfactual.private_shape_leak"


# ------------------------------------------------------------------- rails

def test_dry_run_plans_with_zero_requests():
    result, fake = run("vulnerable", counterfactual_execute=False,
                       authorized=False, live_allowlist="")
    assert fake.calls == []
    assert result["experiments"][0]["outcome"] == "planned"
    assert result["experiments"][0]["plan"]["expected_requests"] < 4.0


@pytest.mark.parametrize("kw", [
    {"authorized": False},
    {"live_allowlist": "example.com"},
    {"live_allowlist": ""},
    {"kill_switch": True},
    {"approval_policy": "active-probe=deny"},
    {"identity_b_cookie": "session=owner-secret"},
])
def test_execute_rails_fail_closed_with_zero_requests(kw):
    result, fake = run("vulnerable", **kw)
    assert fake.calls == [], kw
    assert result["experiments"][0]["outcome"] in ("denied", "inconclusive")
    assert result["findings"] == []


def test_hard_budget_stops_mid_tree_as_inconclusive():
    result, fake = run("patched", counterfactual_budget=2)
    assert len(fake.calls) == 2
    assert result["experiments"][0]["outcome"] == "inconclusive"
    assert "budget" in result["experiments"][0]["reason"]


def test_replay_record_is_deterministic_and_secret_free():
    r1, _ = run("vulnerable", counterfactual_severity_probe=False)
    r2, _ = run("vulnerable", counterfactual_severity_probe=False)
    e1, e2 = r1["experiments"][0], r2["experiments"][0]
    assert e1["experiment_id"] == e2["experiment_id"]
    assert e1["replay"] == e2["replay"]
    assert [p["actor"] for p in e1["replay"]][:2] == ["owner", "stranger"]
    assert all("session=" not in json.dumps(p) for p in e1["replay"])


def test_scan_result_and_catalog_and_hypothesis_family():
    result, _ = run("vulnerable", counterfactual_severity_probe=False)
    scan = counterfactual_scan_result(result)
    assert scan.scanner_name == "counterfactual"
    assert scan.findings[0].category == "bola"
    from app.check_catalog import get, list_checks
    from app.counterfactual_diff import CHECK_IDS as _DIFF_IDS
    assert {c.id for c in list_checks("counterfactual")} == \
        set(CHECK_IDS) | set(_DIFF_IDS)  # Wave40 D4 (+48)
    assert all(get(cid).tier_ceiling == "proof-gated" for cid in CHECK_IDS[:2])
    from app.hypothesis import FAMILIES
    assert FAMILIES["counterfactual-authz"][0] == "counterfactual"
    from app.approvals import classify_action
    assert classify_action("counterfactual") == "active-probe"
    from app.scan_plan import get_scanner_family
    assert get_scanner_family("counterfactual") == "authz"


def test_report_json_and_html_carry_experiments():
    result, _ = run("patched")
    report = ReconReport(url="http://127.0.0.1:9")
    report.counterfactual_experiments = {
        k: v for k, v in result.items() if k != "findings"}
    from app.report import generate_html_report, generate_json_report
    data = json.loads(generate_json_report(report))
    assert data["counterfactual_experiments"]["experiments"][0][
        "outcome"] == "refuted"
    html = generate_html_report(report)
    assert "Counterfactual" in html and "refuted" in html


def test_cli_and_mcp_surface():
    from app.cli import build_parser
    opts = build_parser().parse_args([
        "http://127.0.0.1:9", "--counterfactual", "--counterfactual-execute",
        "--counterfactual-spec", "spec.json", "--counterfactual-budget", "12",
        "--no-counterfactual-severity-probe"])
    assert opts.counterfactual and opts.counterfactual_execute
    assert opts.counterfactual_budget == 12
    assert opts.counterfactual_severity_probe is False
    from app.mcp.server import TOOLS
    names = {t["name"] for t in TOOLS}
    assert "get_counterfactual_experiments" in names
    scan = next(t for t in TOOLS if t["name"] == "webripper_scan")
    props = scan["inputSchema"]["properties"]
    assert {"counterfactual", "counterfactual_execute",
            "counterfactual_spec", "counterfactual_budget"} <= set(props)


# ------------------------------------------------------- real HTTP twins

def test_real_http_vulnerable_and_patched_twins():
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            # /vuln/docs/{id} is the vulnerable twin, /patched/docs/{id}
            # the patched twin; same universe, same canaries.
            parts = [p for p in self.path.split("/") if p]
            twin, oid = parts[0], parts[-1]
            cookie = self.headers.get("Cookie", "")
            actor = ("owner" if "owner-secret" in cookie else
                     "stranger" if "stranger-secret" in cookie else "anon")
            fake = FakeUniverse("vulnerable" if twin == "vuln" else "patched")
            status, body, _ = fake(
                {"actor": actor, "url": f"http://x/{oid}"}, {})
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        for twin, outcome in (("vuln", "confirmed"), ("patched", "refuted")):
            cfg = settings(
                url=f"http://127.0.0.1:{port}",
                counterfactual_spec_json=json.dumps(
                    spec_dict(f"http://127.0.0.1:{port}/{twin}")),
                counterfactual_severity_probe=False)
            result = run_counterfactual(
                ReconReport(url=cfg.url), cfg)  # real HTTP transport
            assert result["experiments"][0]["outcome"] == outcome, twin
            assert result["summary"]["requests_sent"] <= 5
    finally:
        server.shutdown()
        server.server_close()


def test_worker_phase_report_hypothesis_and_coverage(tmp_path):
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parts = [p for p in self.path.split("/") if p]
            cookie = self.headers.get("Cookie", "")
            actor = ("owner" if "owner-secret" in cookie else
                     "stranger" if "stranger-secret" in cookie else "anon")
            if parts and parts[0] == "api":
                fake = FakeUniverse("vulnerable")
                status, body, _ = fake(
                    {"actor": actor, "url": f"http://x/{parts[-1]}"}, {})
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
        cfg = settings(
            url=f"http://127.0.0.1:{port}", profile="quick", depth=1,
            counterfactual_spec_json=json.dumps(
                spec_dict(f"http://127.0.0.1:{port}")),
            counterfactual_severity_probe=False,
            engagement_memory=False, use_external_tools=False,
            output_dir=str(tmp_path),
            scan_scenarios=False, active_scanners=["counterfactual"])
        from app.worker import RipperWorker
        worker = RipperWorker(cfg)
        worker.run()
        report = worker.report
        assert report is not None
        assert report.counterfactual_experiments["experiments"][0][
            "outcome"] == "confirmed"
        assert any(sr.scanner_name == "counterfactual"
                   and sr.findings for sr in report.scan_results)
        hyps = report.hypothesis_ledger.get("hypotheses") or []
        cf = [h for h in hyps if h["check_family"] == "counterfactual-authz"]
        assert cf and cf[0]["state"] == "confirmed"
        outcomes = report.coverage_ledger.get("outcomes") or []
        assert any(o["check_family"] == "counterfactual-authz"
                   and o["outcome"] == "finding" for o in outcomes)
        assert any(r["source"] == "counterfactual"
                   for r in report.exchange_ledger.get("exchanges") or [])
    finally:
        server.shutdown()
        server.server_close()


def test_retest_replays_counterfactual_proof():
    import http.server
    import threading

    mode = {"value": "vulnerable"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            oid = self.path.rstrip("/").rsplit("/", 1)[-1]
            cookie = self.headers.get("Cookie", "")
            actor = ("owner" if "owner-secret" in cookie else
                     "stranger" if "stranger-secret" in cookie else "anon")
            fake = FakeUniverse(mode["value"])
            status, body, _ = fake({"actor": actor, "url": f"http://x/{oid}"}, {})
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        cfg = settings(
            url=f"http://127.0.0.1:{port}",
            counterfactual_spec_json=json.dumps(
                spec_dict(f"http://127.0.0.1:{port}")),
            counterfactual_severity_probe=False)
        result = run_counterfactual(ReconReport(url=cfg.url), cfg)
        finding = result["findings"][0]
        from app.validation.authz import replay_authz_finding
        status, reason, evidence = replay_authz_finding(finding, cfg)
        assert status == "still-present", (reason, evidence)
        mode["value"] = "patched"  # patched twin: same replay now denied
        status, reason, evidence = replay_authz_finding(finding, cfg)
        assert status == "fixed", (reason, evidence)
    finally:
        server.shutdown()
        server.server_close()


def test_stranger_only_universe_is_decisive_without_anon():
    data = spec_dict()
    data["identities"] = [i for i in data["identities"]
                          if i["role"] != "anonymous"]
    plan = price_experiment(parse_spec(data)[0])
    assert plan["decisive"] is True
    assert plan["worst_case_requests"] <= 4
    result = run_counterfactual(
        ReconReport(url="http://127.0.0.1:9"),
        settings(counterfactual_spec_json=json.dumps(data)),
        transport=FakeUniverse("patched"))
    assert result["experiments"][0]["outcome"] == "refuted"


def test_multiple_experiments_share_hard_budget_and_cleanup_runs():
    data = {"experiments": [spec_dict(), {**spec_dict(), "name": "second"}]}
    cleaned = []
    result = run_counterfactual(
        ReconReport(url="http://127.0.0.1:9"),
        settings(counterfactual_spec_json=json.dumps(data),
                 counterfactual_budget=5,
                 counterfactual_severity_probe=False),
        transport=FakeUniverse("patched"),
        provision=lambda spec: cleaned.append(("provision", spec.name)),
        cleanup=lambda spec: cleaned.append(("cleanup", spec.name)))
    assert result["summary"]["requests_sent"] <= 5
    outcomes = [e["outcome"] for e in result["experiments"]]
    assert outcomes[0] == "refuted"
    assert outcomes[1] in ("denied", "inconclusive")
    assert ("cleanup", "doc-authz") in cleaned


def test_model_proposer_cannot_invent_counterfactual_universe():
    from app.hypothesis import _sanitise_proposals
    proposals = _sanitise_proposals(
        [{"check_family": "counterfactual-authz",
          "endpoint": "http://127.0.0.1:9/api/docs/101"}],
        "http://127.0.0.1:9")
    assert proposals == []


def test_counterfactual_is_registered_specialist_lane(tmp_path):
    # Catalog lane, registry, depth, mapping and coverage must agree;
    # a spec alone (no target) plans dry-run via the specialist path.
    from app.benchmark_mapping import LANE_FRAMEWORKS, mapping_summary
    from app.check_catalog import list_checks
    from app.cli import run_cli
    from app.lane_depth import LANE_DEPTH
    from app.specialist_registry import SPECIALIST_MODULES, get_specialist

    lane = get_specialist("counterfactual")
    assert lane is not None
    assert lane in SPECIALIST_MODULES
    assert lane.report_field == "counterfactual_experiments"
    assert {c.lane for c in list_checks()} == {
        m.id for m in SPECIALIST_MODULES}
    assert LANE_DEPTH["counterfactual"].rating == "D4"  # Wave40
    assert LANE_DEPTH["counterfactual"].gt_planted == 104
    assert LANE_DEPTH["counterfactual"].gt_traps == 28
    assert LANE_FRAMEWORKS["counterfactual"]
    assert "counterfactual" in mapping_summary()["lanes"]

    spec_path = tmp_path / "universe.json"
    spec_path.write_text(json.dumps(spec_dict()))
    out = tmp_path / "out.json"
    rc = run_cli(["--counterfactual", "--counterfactual-spec",
                  str(spec_path), "--json", str(out),
                  "--out-dir", str(tmp_path), "-q"])
    assert rc == 0
    data = json.loads(out.read_text())
    experiments = data["counterfactual_experiments"]["experiments"]
    assert experiments[0]["outcome"] == "planned"  # dry-run, no requests
    cov = {r["id"]: r for r in
           data["specialist_coverage"]["modules"]}
    assert cov["counterfactual"]["status"] == "ran"
    assert cov["counterfactual"]["checks_total"] == 62  # 14 proof + Wave40 D4 48
    assert CANARY not in out.read_text()
