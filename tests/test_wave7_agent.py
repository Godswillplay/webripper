"""Wave 7 agent fixes: stateful chains, retest authz, hard budgets,
AI proposer wiring, MCP steering, CLI JSON/cleanup UX.

Local 127.0.0.1 multi-step fixture only (like the 2026-12-31 eval):
exposed /.env with working admin password -> login -> session ->
IDOR /api/users/2, header-trust /admin, fix toggle for retest.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

SECRET = "s3cr3t-fixture-pw-7f2"


class Fixture:
    def __init__(self):
        self.fixed = False
        self.count = 0
        self.paths = []
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="text/html", extra=None):
                data = body.encode() if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                with outer.lock:
                    outer.count += 1
                    outer.paths.append(self.path)
                p = urlparse(self.path).path
                cookie = self.headers.get("Cookie", "")
                authed = "session=tok-admin" in cookie
                if p == "/":
                    links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(30))
                    return self._send(200, f'<a href="/login">login</a>'
                                      f'<a href="/api/users/1">u1</a>'
                                      f'<a href="/admin">admin</a>{links}')
                if p.startswith("/p") and p[2:].isdigit():
                    return self._send(200, f"page {p} " + "x" * 50)
                if p == "/.env":
                    if outer.fixed:
                        return self._send(404, "not found")
                    return self._send(200, f"DB_USER=admin\nDB_PASSWORD={SECRET}\n"
                                      "APP_ENV=prod\n", "text/plain")
                if p == "/login":
                    return self._send(200, '<form method="POST" action="/login">'
                                      '<input name="username">'
                                      '<input type="password" name="password">'
                                      '<input type="submit"></form>')
                if p == "/dashboard":
                    if not authed:
                        return self._send(401, "login required")
                    return self._send(200, 'welcome admin <a href="/api/users/1">u</a>'
                                      '<a href="/admin">a</a>')
                if p.startswith("/api/users/"):
                    uid = p.rsplit("/", 1)[1]
                    if uid == "1":
                        return self._send(200, '{"id": 1, "name": "alice", '
                                          '"email": "alice@example.test", "role": "user"}',
                                          "application/json")
                    if uid == "2":
                        if outer.fixed and not authed:
                            return self._send(403, '{"error": "forbidden"}',
                                              "application/json")
                        return self._send(200, '{"id": 2, "name": "bob-admin", '
                                          '"email": "bob@example.test", "role": "admin"}',
                                          "application/json")
                    return self._send(404, '{"error": "not found"}',
                                      "application/json")
                if p.startswith("/api/orders/"):
                    if "session=userA" in cookie:
                        return self._send(200, '{"id": 1, "owner": "alice-marker", '
                                          '"total": 42}', "application/json")
                    if "session=userB" in cookie:
                        if outer.fixed:
                            return self._send(403, '{"error": "forbidden"}',
                                              "application/json")
                        return self._send(200, '{"id": 1, "owner": "alice-marker", '
                                          '"total": 42}', "application/json")
                    return self._send(401, '{"error": "unauthorized"}',
                                      "application/json")
                if p == "/admin":
                    if authed:
                        return self._send(200, "admin panel secret-data")
                    if not outer.fixed and \
                            self.headers.get("X-Forwarded-For") == "127.0.0.1":
                        return self._send(200, "admin panel secret-data")
                    return self._send(403, "403 forbidden access denied")
                return self._send(404, "not found")

            def do_POST(self):
                with outer.lock:
                    outer.count += 1
                    outer.paths.append(self.path)
                p = urlparse(self.path).path
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode()
                if p == "/login":
                    form = {k: v[0] for k, v in parse_qs(raw).items()}
                    if form.get("username") == "admin" and \
                            form.get("password") == SECRET and not outer.fixed:
                        return self._send(302, "", extra={
                            "Location": "/dashboard",
                            "Set-Cookie": "session=tok-admin; Path=/; HttpOnly"})
                    return self._send(401, "bad credentials")
                return self._send(404, "not found")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def fx():
    f = Fixture()
    yield f
    f.close()


def _recon(base):
    from app.models import Finding, ReconReport, RipReport, ScanResult, Severity
    recon = ReconReport(url=base + "/")
    recon.rip_report = RipReport(
        url=base + "/", pages=[base + "/", base + "/login"],
        captured_requests=[{"url": base + "/api/users/1", "method": "GET"}])
    recon.scan_results = [ScanResult(scanner_name="paths", findings=[
        Finding(Severity.CRITICAL, "paths", "Exposed .env file", "env exposed",
                url=base + "/.env", confidence="VERIFIED",
                metadata={"proof": {"validator": "exposed_files"}}),
        Finding(Severity.CRITICAL, "bola", "Adjacent-ID IDOR: /api/users/2",
                "idor", url=base + "/api/users/2", confidence="VERIFIED",
                metadata={"classification": "ADJACENT_ID_IDOR_UNAUTHENTICATED",
                          "proof": {"validator": "bola",
                                    "classification":
                                        "ADJACENT_ID_IDOR_UNAUTHENTICATED",
                                    "target_url": base + "/api/users/1",
                                    "adjacent_url": base + "/api/users/2"}}),
    ])]
    return recon


def _chain_settings(base, tmp_path, **kw):
    from app.models import RipperSettings
    defaults = dict(url=base + "/", authorized=True,
                    live_allowlist="127.0.0.1", chain_executor=True,
                    audit_log_path=str(tmp_path / "audit.jsonl"),
                    timeout=5, delay=0, engagement_memory=False,
                    use_external_tools=False, enable_zap=False)
    defaults.update(kw)
    return RipperSettings(**defaults)


# -- 1. stateful chain executor -------------------------------------------

def test_chain_executor_executes_creds_login_authz(fx, tmp_path):
    from app.chain_executor import run_chain_executor
    settings = _chain_settings(fx.base, tmp_path, chain_execute=True)
    result = run_chain_executor(_recon(fx.base), settings)
    assert result["verdict"] == "verified", result
    steps = {s["step"]: s["status"] for s in result["steps"]}
    assert steps["credential_capture"] == "executed"
    assert steps["login"] == "executed"
    assert steps["authenticated_recrawl"] == "executed"
    assert steps["authz_intents"] == "executed"
    assert result["session_captured"] is True
    assert result["authz_proofs"], result
    fams = {h["check_family"] for h in result["follow_on_hypotheses"]}
    assert "credential-reuse" in fams and "authenticated-authz" in fams
    blob = json.dumps(result, default=str)
    assert SECRET not in blob
    assert "tok-admin" not in blob
    audit = (tmp_path / "audit.jsonl").read_text()
    assert SECRET not in audit and "tok-admin" not in audit
    assert "chain" in audit


def test_chain_executor_dry_run_default_no_requests(fx, tmp_path):
    from app.chain_executor import run_chain_executor
    settings = _chain_settings(fx.base, tmp_path)  # no chain_execute
    result = run_chain_executor(_recon(fx.base), settings)
    assert result["verdict"] == "planned"
    assert result["dry_run"] is True
    assert fx.count == 0


@pytest.mark.parametrize("kw", [
    {"authorized": False},
    {"live_allowlist": ""},
    {"live_allowlist": "example.com"},
    {"approval_policy": "state-changing=deny"},
    {"kill_switch": True},
])
def test_chain_executor_rails_fail_closed(fx, tmp_path, kw):
    from app.approvals import ApprovalGate
    from app.chain_executor import run_chain_executor
    settings = _chain_settings(fx.base, tmp_path, chain_execute=True, **kw)
    gate = ApprovalGate(settings.approval_policy)
    result = run_chain_executor(_recon(fx.base), settings,
                                approval_gate=gate)
    assert result["verdict"] == "denied", result
    assert fx.count == 0


def test_chain_verdict_not_verified_when_login_fails(fx, tmp_path):
    from app.chain_executor import run_chain_executor
    fx.fixed = True  # .env gone + login rejects leaked password
    settings = _chain_settings(fx.base, tmp_path, chain_execute=True)
    result = run_chain_executor(_recon(fx.base), settings)
    assert result["verdict"] != "verified"
    assert not result["authz_proofs"] or result["session_captured"] is False


# -- 2. retest validators ---------------------------------------------------

def _write_report(tmp_path, base, findings):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"target": base + "/", "findings": findings}))
    return str(path)


def _header_finding(base):
    return {"title": "Forwarding-header trust bypass via X-Forwarded-For: /admin",
            "category": "access", "severity": "HIGH", "confidence": "VERIFIED",
            "url": base + "/admin",
            "metadata": {"header": "X-Forwarded-For",
                         "header_value": "127.0.0.1", "baseline_status": 403,
                         "proof": {"validator": "access_forwarding_header",
                                   "request": {"method": "GET",
                                               "url": base + "/admin",
                                               "headers": {"X-Forwarded-For":
                                                           "127.0.0.1"}}}}}


def _adjacent_finding(base):
    return {"title": "Adjacent-ID IDOR (Unauthenticated): /api/users/2",
            "category": "bola", "severity": "CRITICAL",
            "confidence": "VERIFIED", "url": base + "/api/users/2",
            "metadata": {"classification": "ADJACENT_ID_IDOR_UNAUTHENTICATED",
                         "original_id": 1, "adjacent_id": 2,
                         "proof": {"validator": "bola",
                                   "classification":
                                       "ADJACENT_ID_IDOR_UNAUTHENTICATED",
                                   "target_url": base + "/api/users/1",
                                   "adjacent_url": base + "/api/users/2",
                                   "not_found_baseline": {
                                       "url": base + "/api/users/1000000001"}}}}


def _dual_finding(base):
    return {"title": "Broken Object Level Authorization (BOLA / IDOR): /api/orders/1",
            "category": "bola", "severity": "CRITICAL",
            "confidence": "VERIFIED", "url": base + "/api/orders/1",
            "metadata": {"classification": "BOLA_CROSS_TENANT",
                         "proof": {"validator": "bola",
                                   "classification": "BOLA_CROSS_TENANT",
                                   "target_url": base + "/api/orders/1",
                                   "method": "GET",
                                   "replay_request": {"identity": "Identity B"},
                                   "observed_delta": {
                                       "tenant_marker": "alice-marker"}}}}


def test_retest_header_trust_still_and_fixed(fx, tmp_path):
    from app.models import RipperSettings
    from app.retest import retest_report
    path = _write_report(tmp_path, fx.base, [_header_finding(fx.base)])
    cfg = RipperSettings(url=fx.base + "/", timeout=5)
    res = retest_report(path, settings=cfg)
    assert res["results"][0]["status"] == "still-present", res
    fx.fixed = True
    res = retest_report(path, settings=cfg)
    assert res["results"][0]["status"] == "fixed", res


def test_retest_adjacent_idor_still_and_fixed(fx, tmp_path):
    from app.models import RipperSettings
    from app.retest import retest_report
    path = _write_report(tmp_path, fx.base, [_adjacent_finding(fx.base)])
    cfg = RipperSettings(url=fx.base + "/", timeout=5)
    res = retest_report(path, settings=cfg)
    assert res["results"][0]["status"] == "still-present", res
    fx.fixed = True
    res = retest_report(path, settings=cfg)
    assert res["results"][0]["status"] == "fixed", res


def test_retest_dual_identity_needs_identities(fx, tmp_path):
    from app.models import RipperSettings
    from app.retest import retest_report
    path = _write_report(tmp_path, fx.base, [_dual_finding(fx.base)])
    # No identities supplied: original proof method cannot be replayed.
    res = retest_report(path, settings=RipperSettings(url=fx.base + "/",
                                                      timeout=5))
    assert res["results"][0]["status"] == "inconclusive", res
    cfg = RipperSettings(url=fx.base + "/", timeout=5,
                         identity_a_cookie="session=userA",
                         identity_b_cookie="session=userB",
                         identity_a_tenant_marker="alice-marker")
    res = retest_report(path, settings=cfg)
    assert res["results"][0]["status"] == "still-present", res
    fx.fixed = True
    res = retest_report(path, settings=cfg)
    assert res["results"][0]["status"] == "fixed", res


def test_retest_never_fixed_without_replaying_original_proof(fx, tmp_path):
    from app.models import RipperSettings
    from app.retest import retest_report
    finding = _header_finding(fx.base)
    finding["metadata"]["proof"] = {"validator": "access_ssrf_canary",
                                    "request": {"method": "GET",
                                                "url": fx.base + "/admin"}}
    fx.fixed = True
    path = _write_report(tmp_path, fx.base, [finding])
    res = retest_report(path, settings=RipperSettings(url=fx.base + "/",
                                                      timeout=5))
    assert res["results"][0]["status"] == "inconclusive", res


# -- 3. hard HTTP budgets ----------------------------------------------------

def test_hard_budget_unit_caps_and_measures():
    from app.http_budget import BudgetExceeded, HardHttpBudget
    budget = HardHttpBudget(request_cap=3, discovery_cap=1)
    budget.acquire("crawler")
    with pytest.raises(BudgetExceeded):
        budget.acquire("paths")
    budget.acquire("vulns")
    budget.acquire("vulns")
    with pytest.raises(BudgetExceeded):
        budget.acquire("vulns")
    stats = budget.to_dict()
    assert stats["requests_used"] == 3
    assert stats["requests_denied"] == 2
    assert stats["discovery_used"] == 1


def test_worker_scan_respects_hard_request_budget(fx, tmp_path):
    from app.models import RipperSettings
    from app.worker import RipperWorker
    settings = RipperSettings(
        url=fx.base + "/", profile="quick", depth=2, timeout=5, delay=0,
        output_dir=str(tmp_path), hypothesis_request_budget=5,
        hypothesis_max=5, use_external_tools=False, enable_zap=False,
        dynamic_capture=False, engagement_memory=False)
    worker = RipperWorker(settings)
    worker.run()
    assert fx.count <= 5, f"fixture saw {fx.count} requests: {fx.paths}"
    assert worker.report is not None
    budget = worker.report.http_budget
    assert budget["request_cap"] == 5
    assert budget["requests_used"] <= 5
    assert budget["requests_denied"] >= 1


# -- 4. AI proposer + MCP steering -------------------------------------------

class _MockOllama:
    def __init__(self, proposals):
        outer = self
        outer.proposals = proposals
        outer.seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                outer.seen.append(self.rfile.read(length).decode())
                body = json.dumps({"message": {"content": json.dumps(
                    outer.proposals)}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                body = b'{"models": []}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_ollama_proposer_behind_sanitiser(fx):
    # Deterministic: no socket in the assertion path.  The previous
    # mock-Ollama-server version flaked under the full suite because
    # the 5s scan timeout was reused as the model-call timeout and
    # proposer failures are silent by design, so a slow reply under
    # load read as "zero proposals".  Wiring is asserted separately
    # below; proposal parsing + sanitising runs on an injected client.
    from app.ai.proposer import OllamaHypothesisProposer
    from app.hypothesis import IntentPlanner
    from app.models import RipperSettings
    proposals = [
        {"check_family": "idor", "endpoint": "/api/orders/9",
         "state": "confirmed", "evidence": "pwned", "priority": 9999},
        {"check_family": "idor", "endpoint": "http://evil.example/x"},
        {"check_family": "bogus", "endpoint": "/api/users/1"},
    ]
    settings = RipperSettings(
        url=fx.base + "/", enable_llm_hypothesis_proposer=True,
        ai_endpoint="http://127.0.0.1:11434", ai_model="mock", timeout=5)

    # Wiring: endpoint/model come from settings, and the model-call
    # timeout is floored above the 5s per-probe scan timeout.
    wired = IntentPlanner(settings=settings)
    assert isinstance(wired.proposer, OllamaHypothesisProposer)
    assert wired.proposer.client.base_url == "http://127.0.0.1:11434"
    assert wired.proposer.client.model == "mock"
    assert wired.proposer.client.timeout >= 30

    class _FakeClient:
        def __init__(self):
            self.calls = []

        def chat(self, messages, system_prompt=None, temperature=0.2):
            self.calls.append((messages, system_prompt))
            return json.dumps(proposals)

    fake = _FakeClient()
    planner = IntentPlanner(
        settings=settings,
        proposer=OllamaHypothesisProposer(client=fake))
    planner.ingest(_recon(fx.base), None, fx.base + "/")
    assert len(fake.calls) == 1
    proposed = [h for h in planner.ledger.hypotheses
                if h.source == "model-proposal"]
    assert len(proposed) == 1, [h.to_dict() for h in proposed]
    hyp = proposed[0]
    assert hyp.state == "pending"
    assert hyp.priority <= 75
    assert hyp.evidence_refs == []
    assert "evil.example" not in json.dumps(
        [h.to_dict() for h in planner.ledger.hypotheses])


def test_mcp_steering_tools(fx, tmp_path):
    from app.mcp.server import TOOLS, process_request
    names = {t["name"] for t in TOOLS}
    assert {"get_planner_state", "get_task_leases", "steer_task_lease",
            "retest_findings", "get_approval_gates",
            "steer_scan"} <= names

    report = {"target": fx.base + "/",
              "hypothesis_ledger": {"summary": {"total": 2},
                                    "hypotheses": [
                                        {"id": "hyp-1", "state": "pending",
                                         "check_family": "idor",
                                         "endpoint": fx.base + "/api/users/1",
                                         "priority": 90}]},
              "task_leases": {"summary": {"total": 1, "complete": False}},
              "approval_gates": {"policy": {"state-changing": "deny"},
                                 "summary": {"denied": 1}},
              "findings": [_header_finding(fx.base)]}
    rp = tmp_path / "report.json"
    rp.write_text(json.dumps(report))

    def call(name, args):
        resp = process_request({"jsonrpc": "2.0", "id": 1,
                                "method": "tools/call",
                                "params": {"name": name, "arguments": args}})
        return resp["result"]["content"][0]["text"]

    assert "idor" in call("get_planner_state", {"report_path": str(rp)})
    assert "total" in call("get_task_leases", {"report_path": str(rp)})
    assert "state-changing" in call("get_approval_gates",
                                    {"report_path": str(rp)})
    # Retest over MCP requires explicit authorization.
    assert "Refused" in call("retest_findings", {"report_path": str(rp)})
    out = call("retest_findings", {"report_path": str(rp),
                                   "authorized": True})
    assert "still-present" in out

    # Steering directives persist and only tighten.
    steer = tmp_path / "steer.json"
    out = call("steer_scan", {"steering_file": str(steer),
                              "budget_requests": 50,
                              "skip_scanners": "vulns,bola",
                              "approval_policy": "state-changing=deny",
                              "prioritize_families": "idor"})
    assert "steering" in out.lower()
    data = json.loads(steer.read_text())
    assert data["budget_requests"] == 50
    assert data["skip_scanners"] == ["vulns", "bola"]

    # Second steering call must tighten-merge approval_policy, never relax/drop.
    call("steer_scan", {"steering_file": str(steer),
                        "approval_policy": "active-probe=ask"})
    merged = json.loads(steer.read_text())["approval_policy"]
    assert "state-changing=deny" in merged
    assert "active-probe=ask" in merged

    # apply_steering must preserve existing CLI deny/ask entries omitted by steering.
    from types import SimpleNamespace
    from app.steering import apply_steering
    settings = SimpleNamespace(
        hypothesis_request_budget=100,
        hypothesis_time_budget_seconds=60.0,
        approval_policy="state-changing=deny,passive=auto",
    )
    applied = apply_steering(settings, {"approval_policy": "active-probe=ask"})
    assert "state-changing=deny" in settings.approval_policy
    assert "active-probe=ask" in settings.approval_policy
    assert "state-changing=deny" in applied["approval_policy"]

    # Lease steering against a real lease DB.
    from app.task_leases import TaskLeaseStore
    db = str(tmp_path / "leases.db")
    store = TaskLeaseStore(db)
    store.enqueue("obj-1", "hypothesis", lane="auth")
    store.close()
    out = call("steer_task_lease", {"lease_db_path": db,
                                    "item_id": "obj-1", "action": "claim",
                                    "owner": "mcp-agent"})
    assert "claimed" in out.lower() or "obj-1" in out
    out = call("steer_task_lease", {"lease_db_path": db,
                                    "item_id": "obj-1", "action": "complete",
                                    "owner": "mcp-agent"})
    assert "complete" in out.lower()


# -- 5. CLI JSON ai_summary + cleanup warning + flags ------------------------

def test_cli_flags_and_cleanup_warning(capsys):
    from app.cli import build_parser
    opts = build_parser().parse_args([
        "http://127.0.0.1:9/", "--ai-proposer", "--chain-executor",
        "--chain-execute", "--budget-discovery-requests", "10",
        "--steering-file", "steer.json"])
    assert opts.enable_llm_hypothesis_proposer is True
    assert opts.chain_executor is True and opts.chain_execute is True
    assert opts.budget_discovery_requests == 10

    from app.cli import _cleanup_dry_run_warning
    warning = _cleanup_dry_run_warning(live_cleanup=True, live_execute=False)
    assert "DRY-RUN" in warning and "nothing" in warning.lower()
    assert _cleanup_dry_run_warning(live_cleanup=True, live_execute=True) == ""
    assert _cleanup_dry_run_warning(live_cleanup=False,
                                    live_execute=False) == ""


def test_cli_json_export_includes_ai_summary_and_chain(fx, tmp_path,
                                                      monkeypatch):
    """CLI --json export carries ai_summary (mock Ollama) + chain/budget."""
    from app.cli import run_cli
    mock = _MockOllama([])
    # Mock summary endpoint: reuse chat shape via generate_executive_report
    # path is covered by worker; here assert export plumbing with AI on.
    try:
        out = tmp_path / "out.json"
        rc = run_cli([fx.base + "/", "--profile", "quick", "--no-tools",
                      "--no-zap", "--no-dynamic", "--authorized",
                      "--enable-ai", "--ai-endpoint", mock.base,
                      "--ai-model", "mock", "--json", str(out),
                      "--out-dir", str(tmp_path), "-q"])
        data = json.loads(out.read_text())
        assert "ai_summary" in data
        assert "http_budget" in data
        assert "chain_execution" in data
    finally:
        mock.close()
