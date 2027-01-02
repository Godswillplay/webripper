"""Wave 56 lane C: OPPLAN DAG planner + execution sandbox.

Local fixtures only: harmless ``python -c`` commands in temp dirs.
"""
import json
import os
import sys

import pytest

from app.opplan import (
    OpBudget, OpPlan, OpPlanError, OpTask, replay_ledger,
    sandbox_command_handler, verify_ledger,
)
from app.sandbox import Sandbox, SandboxDenied, SandboxPolicy
from app.universal import KillSwitch

PY = sys.executable


def py_task(tid, code, **kw):
    return OpTask(tid, command=(PY, "-c", code), **kw)


def live_sandbox(tmp_path=None, **policy_kw):
    policy_kw.setdefault("allowlist", (PY,))
    if tmp_path is not None:
        policy_kw.setdefault("jail_root", str(tmp_path))
    return Sandbox(SandboxPolicy(**policy_kw), dry_run=False)


# --- sandbox: allowlist / dry-run -------------------------------------------

def test_sandbox_empty_allowlist_denies_everything():
    sb = Sandbox(SandboxPolicy(), dry_run=False)
    res = sb.run([PY, "-c", "print('x')"])
    assert res.decision == "denied" and "empty" in res.reason
    assert res.stdout == ""


def test_sandbox_dry_run_is_default_and_never_spawns(tmp_path):
    marker = tmp_path / "spawned.txt"
    sb = Sandbox(SandboxPolicy(allowlist=(PY,), jail_root=str(tmp_path)))
    res = sb.run([PY, "-c", f"open({str(marker)!r},'w').write('x')"])
    assert res.decision == "planned" and res.dry_run
    assert not marker.exists()
    # explicit execute=True overrides a dry-run sandbox
    res2 = sb.run([PY, "-c", "print('live')"], execute=True)
    assert res2.decision == "executed" and "live" in res2.stdout


def test_sandbox_allowlist_basename_and_exact_path(tmp_path):
    sb = live_sandbox(tmp_path)
    assert sb.run([PY, "-c", "print('ok')"]).ok
    denied = sb.run(["echo", "hi"])
    assert denied.decision == "denied" and "echo" in denied.reason
    # exact-path entry does not match a different binary of the same name
    fake = tmp_path / "python3"
    fake.write_text("#!/bin/sh\necho fake\n")
    fake.chmod(0o755)
    assert sb.check([str(fake)])[0] is False
    # basename entry matches by name
    sb2 = Sandbox(SandboxPolicy(allowlist=("echo",)), dry_run=False)
    assert sb2.check(["echo", "hi"])[0] is True
    with pytest.raises(SandboxDenied):
        sb2.check_or_raise(["rm", "-rf", "/"])


def test_sandbox_argv_is_never_a_shell(tmp_path):
    sb = live_sandbox(tmp_path)
    res = sb.run([PY, "-c", "import sys; print(sys.argv[1])", "; echo pwned"])
    assert res.ok and res.stdout.strip() == "; echo pwned"


# --- sandbox: env scrubbing / cwd jail ---------------------------------------

def test_sandbox_env_scrubbing(tmp_path, monkeypatch):
    monkeypatch.setenv("WR_TEST_SECRET_TOKEN", "s3cr3t-value")
    monkeypatch.setenv("WR_TEST_PLAIN", "plain-value")
    sb = live_sandbox(
        tmp_path,
        env_allowlist=("PATH", "WR_TEST_SECRET_TOKEN", "WR_TEST_PLAIN"))
    res = sb.run([PY, "-c",
                  "import os, json; print(json.dumps(sorted(os.environ)))"])
    assert res.ok
    keys = json.loads(res.stdout)
    assert "WR_TEST_PLAIN" in keys
    assert "WR_TEST_SECRET_TOKEN" not in keys  # secret-looking: dropped
    assert "s3cr3t-value" not in res.stdout
    assert "WR_TEST_SECRET_TOKEN" in res.env_dropped
    # caller env: undeclared keys dropped, declared extra_env kept
    sb2 = live_sandbox(tmp_path, extra_env={"WR_DECLARED": "1"})
    res2 = sb2.run([PY, "-c",
                    "import os; print(os.environ.get('WR_DECLARED'),"
                    " os.environ.get('WR_UNDECLARED'))"],
                   env={"WR_UNDECLARED": "x", "WR_DECLARED": "2"})
    assert res2.stdout.strip() == "2 None"


def test_sandbox_cwd_jail(tmp_path):
    jail = tmp_path / "jail"
    (jail / "sub").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    sb = Sandbox(SandboxPolicy(allowlist=(PY,), jail_root=str(jail)),
                 dry_run=False)
    assert sb.run([PY, "-c", "import os; print(os.getcwd())"]).stdout.strip() \
        == str(jail.resolve())
    assert sb.run([PY, "-c", "print(1)"], cwd="sub").ok  # relative to jail
    escaped = sb.run([PY, "-c", "print(1)"], cwd=str(outside))
    assert escaped.decision == "denied" and "jail" in escaped.reason
    # symlink escape is resolved before the check
    link = jail / "link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert sb.run([PY, "-c", "print(1)"], cwd=str(link)).decision == "denied"
    with pytest.raises(SandboxDenied):
        sb.popen_kwargs(str(outside))


# --- sandbox: timeout / output cap / audit / kill switch / rlimits -----------

def test_sandbox_timeout_kills_process(tmp_path):
    sb = live_sandbox(tmp_path, timeout_seconds=0.3)
    res = sb.run([PY, "-c", "import time; time.sleep(30)"])
    assert res.decision == "timeout" and res.exit_code is None
    assert res.duration < 10


def test_sandbox_output_cap(tmp_path):
    sb = live_sandbox(tmp_path, max_output_bytes=100)
    res = sb.run([PY, "-c", "print('x' * 10000)"])
    assert res.ok and len(res.stdout) == 100 and res.stdout_truncated


def test_sandbox_audit_log_redacts_secrets(tmp_path):
    audit = tmp_path / "audit.jsonl"
    sb = Sandbox(SandboxPolicy(allowlist=(PY,), jail_root=str(tmp_path)),
                 dry_run=False, audit_path=str(audit))
    sb.run([PY, "-c", "print(1)", "password=hunter2"])
    sb.run(["rm", "-rf", "/"])
    lines = [json.loads(x) for x in audit.read_text().splitlines()]
    assert [e["decision"] for e in lines] == ["executed", "denied"]
    assert "hunter2" not in audit.read_text()
    assert len(sb.audit) == 2


def test_sandbox_kill_switch(tmp_path):
    ks = KillSwitch(engaged=True)
    sb = Sandbox(SandboxPolicy(allowlist=(PY,)), dry_run=False,
                 kill_switch=ks)
    res = sb.run([PY, "-c", "print(1)"])
    assert res.decision == "denied" and "kill switch" in res.reason


@pytest.mark.skipif(os.name != "posix", reason="rlimits are POSIX-only")
def test_sandbox_rlimit_kwargs_and_cpu_cap(tmp_path):
    sb = live_sandbox(tmp_path, cpu_seconds=1)
    kwargs = sb.popen_kwargs(str(tmp_path))
    assert "preexec_fn" in kwargs and kwargs["start_new_session"] is True
    assert kwargs["cwd"] == str(tmp_path.resolve())
    res = sb.run([PY, "-c", "while True: pass"], timeout=20)
    assert res.decision == "executed" and res.exit_code not in (0, None)
    assert res.duration < 15  # CPU cap fired, not the 20s timeout


def test_sandbox_shell_command_gate():
    sb = Sandbox(SandboxPolicy(allowlist=("echo", "pwd", "id")))
    assert sb.check_shell_command("echo hi && pwd")[0] is True
    assert sb.check_shell_command("id | echo done")[0] is True
    assert sb.check_shell_command("echo hi; rm -rf /")[0] is False
    assert sb.check_shell_command("echo hi > /etc/passwd")[0] is False
    assert sb.check_shell_command("echo $(id)")[0] is False
    assert sb.check_shell_command("echo `id`")[0] is False
    assert sb.check_shell_command("")[0] is False


# --- opplan: validation / deterministic order ---------------------------------

def test_opplan_validation_errors():
    with pytest.raises(OpPlanError, match="duplicate"):
        OpPlan("p", [OpTask("a"), OpTask("a")])
    plan = OpPlan("p", [OpTask("a", deps=("ghost",)), OpTask("b", deps=("b",))])
    errors = plan.validate()
    assert any("unknown task ghost" in e for e in errors)
    assert any("depends on itself" in e for e in errors)
    cyclic = OpPlan("p", [OpTask("a", deps=("c",)), OpTask("b", deps=("a",)),
                          OpTask("c", deps=("b",))])
    assert any("cycle" in e for e in cyclic.validate())
    with pytest.raises(OpPlanError, match="cycle"):
        cyclic.order()


def test_opplan_deterministic_order_priority_then_id():
    tasks = [OpTask("z"), OpTask("a"), OpTask("m", priority=5),
             OpTask("b", deps=("a",)), OpTask("c", deps=("m", "a"))]
    forward = OpPlan("p", tasks).order()
    backward = OpPlan("p", list(reversed(tasks))).order()
    assert forward == backward
    assert forward[0] == "m"          # highest priority ready task first
    assert forward.index("a") < forward.index("b") < len(forward)
    assert forward.index("c") > forward.index("a")
    assert forward.index("c") > forward.index("m")


def test_opplan_dry_run_default_executes_nothing():
    calls = []
    plan = OpPlan("p", [OpTask("a"), OpTask("b", deps=("a",))])
    res = plan.run(lambda t, ctx: calls.append(t.id))
    assert res.dry_run and calls == [] and res.executed == []
    assert res.order == ["a", "b"]
    assert set(res.states.values()) == {"pending"}


# --- opplan: execution semantics ----------------------------------------------

def test_opplan_execution_deps_results_and_ledger_replay():
    plan = OpPlan("p", [OpTask("b", deps=("a",)), OpTask("a"),
                        OpTask("c", deps=("b",))])
    seen = []

    def handler(task, ctx):
        seen.append(task.id)
        return {"from_deps": sorted(ctx["results"]), "id": task.id}

    res = plan.run(handler, dry_run=False)
    assert res.ok and seen == ["a", "b", "c"] and res.executed == seen
    assert res.results["c"]["from_deps"] == ["b"]
    ok, reason = verify_ledger(res.ledger)
    assert ok, reason
    replayed = replay_ledger(res.ledger)
    assert replayed["states"] == res.states
    assert replayed["results"]["a"]["id"] == "a"
    # tampering breaks the chain
    forged = [dict(e) for e in res.ledger]
    forged[1] = dict(forged[1], detail={"forged": True})
    assert verify_ledger(forged)[0] is False


def test_opplan_failure_propagation_and_fail_fast():
    def handler(task, ctx):
        if task.id == "bad":
            raise RuntimeError("boom")
        return {}

    plan = OpPlan("p", [OpTask("bad"), OpTask("child", deps=("bad",)),
                        OpTask("grandchild", deps=("child",)),
                        OpTask("independent")])
    res = plan.run(handler, dry_run=False)
    assert res.states == {"bad": "failed", "child": "skipped",
                          "grandchild": "skipped", "independent": "completed"}
    assert "dependency bad failed" in plan.task_status("child")["reason"]

    fast = OpPlan("p", [OpTask("bad", priority=10), OpTask("later")],
                  fail_fast=True)
    res2 = fast.run(handler, dry_run=False)
    assert res2.states == {"bad": "failed", "later": "skipped"}


def test_opplan_retries_then_succeeds():
    attempts = {"n": 0}

    def flaky(task, ctx):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise RuntimeError("not yet")
        return {"attempts": attempts["n"]}

    plan = OpPlan("p", [OpTask("flaky", max_attempts=3)])
    res = plan.run(flaky, dry_run=False)
    assert res.ok and res.executed == ["flaky"] * 3
    assert plan.task_status("flaky")["attempts"] == 2


def test_opplan_budgets_cost_tasks_seconds():
    # cost: expensive task skipped, cheaper independent task still runs
    plan = OpPlan("p", [OpTask("pricey", cost=10, priority=5),
                        OpTask("cheap", cost=1)],
                  budget=OpBudget(max_cost=5))
    res = plan.run(lambda t, ctx: {}, dry_run=False)
    assert res.states == {"pricey": "skipped", "cheap": "completed"}
    assert res.spent_cost == 1

    # task count: halts and skips the remainder
    plan2 = OpPlan("p", [OpTask("a"), OpTask("b", deps=("a",)),
                         OpTask("c", deps=("b",))],
                   budget=OpBudget(max_tasks=2))
    res2 = plan2.run(lambda t, ctx: {}, dry_run=False)
    assert res2.halted_reason == "budget_tasks"
    assert res2.states["c"] == "skipped" and res2.executed == ["a", "b"]

    # wall clock via injected clock advanced by the handler
    now = [1000.0]
    plan3 = OpPlan("p", [OpTask("a"), OpTask("b", deps=("a",))],
                   budget=OpBudget(max_seconds=10),
                   clock=lambda: now[0])

    def slow(task, ctx):
        now[0] += 60
        return {}

    res3 = plan3.run(slow, dry_run=False)
    assert res3.halted_reason == "budget_seconds"
    assert res3.states == {"a": "completed", "b": "skipped"}


def test_opplan_kill_switch_cancels_remaining():
    ks = KillSwitch()

    def handler(task, ctx):
        ks.engage()
        return {}

    plan = OpPlan("p", [OpTask("a"), OpTask("b", deps=("a",))],
                  kill_switch=ks)
    res = plan.run(handler, dry_run=False)
    assert res.halted_reason == "kill_switch"
    assert res.states == {"a": "completed", "b": "cancelled"}
    assert replay_ledger(res.ledger)["halted_reason"] == "kill_switch"


def test_opplan_handler_timeout_and_no_handler_fail_closed():
    plan = OpPlan("p", [OpTask("slow", timeout_seconds=0.2)])
    res = plan.run(lambda t, ctx: __import__("time").sleep(5), dry_run=False)
    assert res.states["slow"] == "failed"
    assert "timeout" in res.errors["slow"]

    plan2 = OpPlan("p", [py_task("cmd", "print(1)")])
    res2 = plan2.run(dry_run=False)  # no handler: never guesses
    assert res2.states["cmd"] == "failed"
    assert "sandbox_command_handler" in res2.errors["cmd"]


# --- opplan: leases -------------------------------------------------------------

def test_opplan_leases_claim_heartbeat_expire_reclaim():
    now = [1000.0]
    plan = OpPlan("p", [OpTask("a"), OpTask("b", deps=("a",))],
                  lease_seconds=10, clock=lambda: now[0])
    task = plan.claim_next("worker-1")
    assert task.id == "a" and plan.state("a") == "leased"
    assert plan.claim_next("worker-2") is None  # b blocked, a leased
    assert plan.heartbeat("a", "worker-2") is False  # wrong owner
    assert plan.heartbeat("a", "worker-1") is True
    assert plan.complete("a", "worker-2") is False
    now[0] += 11  # lease expires -> reclaimable by another worker
    reclaimed = plan.claim_next("worker-2")
    assert reclaimed.id == "a"
    assert plan.task_status("a")["reclaims"] == 1
    assert plan.complete("a", "worker-2", {"done": True}) is True
    assert plan.complete("a", "worker-2") is True  # idempotent
    assert plan.claim_next("worker-1").id == "b"
    assert plan.fail("b", "worker-1", "nope") is True
    assert plan.state("b") == "failed"


# --- opplan + sandbox command tasks (live local proof shape) --------------------

def test_opplan_sandbox_command_chain_live(tmp_path):
    plan = OpPlan("chain", [
        py_task("third", "print('third')", deps=("second",)),
        py_task("first", "print('first')"),
        py_task("second", "print('second')", deps=("first",)),
    ])
    res = plan.run(sandbox_command_handler(live_sandbox(tmp_path)),
                   dry_run=False)
    assert res.ok and res.executed == ["first", "second", "third"]
    assert [res.results[t]["stdout"].strip() for t in res.executed] == \
        ["first", "second", "third"]
    assert verify_ledger(res.ledger)[0] is True


def test_opplan_sandbox_denial_and_dry_sandbox_fail_tasks(tmp_path):
    plan = OpPlan("p", [OpTask("evil", command=("rm", "-rf", "/")),
                        OpTask("after", deps=("evil",))])
    res = plan.run(sandbox_command_handler(live_sandbox(tmp_path)),
                   dry_run=False)
    assert res.states == {"evil": "failed", "after": "skipped"}
    assert "sandbox denied" in res.errors["evil"]

    # a dry-run sandbox must not let a plan report success
    plan2 = OpPlan("p", [py_task("a", "print(1)")])
    dry_sb = Sandbox(SandboxPolicy(allowlist=(PY,)))  # dry_run=True
    res2 = plan2.run(sandbox_command_handler(dry_sb), dry_run=False)
    assert res2.states["a"] == "failed" and "planned" in res2.errors["a"]


def test_opplan_from_dict_roundtrip():
    data = {"name": "demo", "budget": {"max_cost": 9}, "fail_fast": True,
            "tasks": [{"id": "a", "command": [PY, "-c", "print(1)"],
                       "cost": 2},
                      {"id": "b", "depends_on": ["a"], "priority": 3}]}
    plan = OpPlan.from_dict(data)
    assert plan.order() == ["a", "b"] and plan.budget.max_cost == 9
    assert plan.to_dict()["tasks"][0]["id"] == "a"


# --- live_redteam integration (opt-in sandbox on LocalSession) ------------------

def test_local_session_sandbox_gate(tmp_path):
    from app.live_redteam import LiveContext, LocalSession, TargetAllowlist

    ctx = LiveContext(redteam=True, authorized=True, dry_run=False,
                      allowlist=TargetAllowlist.parse([str(tmp_path)]))
    sb = Sandbox(SandboxPolicy(allowlist=("echo", "pwd"),
                               jail_root=str(tmp_path)), dry_run=False)
    session = LocalSession(ctx, cwd=str(tmp_path), sandbox=sb)
    try:
        ok = session.execute("echo sandboxed")
        assert ok.exit_code == 0 and "sandboxed" in ok.stdout
        denied = session.execute("echo hi; rm -rf /")
        assert denied.exit_code is None
        assert "sandbox denied" in denied.stderr
        assert session.execute("echo still-alive").exit_code == 0
    finally:
        session.close()
    assert any(e["decision"] == "denied" and "sandbox" in e["detail"]
               for e in ctx.audit.entries)
    # cwd outside the jail fails fast at construction
    with pytest.raises(SandboxDenied):
        LocalSession(ctx, cwd="/", sandbox=sb)


# --- CLI + MCP exposure -----------------------------------------------------------

def _write_plan(tmp_path):
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps({
        "name": "cli-demo",
        "sandbox": {"allowlist": [PY], "jail_root": str(tmp_path)},
        "tasks": [
            {"id": "one", "command": [PY, "-c", "print('one')"]},
            {"id": "two", "deps": ["one"],
             "command": [PY, "-c", "print('two')"]},
        ],
    }))
    return plan_file


def test_cli_opplan_validate_run_dry_and_execute(tmp_path, capsys):
    from app.cli import run_cli

    plan_file = _write_plan(tmp_path)
    assert run_cli(["opplan", "validate", str(plan_file)]) == 0
    out = capsys.readouterr().out
    assert "valid" in out and "one" in out and "two" in out

    assert run_cli(["opplan", "run", str(plan_file)]) == 0
    out = capsys.readouterr().out
    assert "DRY-RUN" in out and "pending" in out

    ledger = tmp_path / "ledger.jsonl"
    assert run_cli(["opplan", "run", str(plan_file), "--execute",
                    "--ledger-out", str(ledger)]) == 0
    out = capsys.readouterr().out
    assert "EXECUTED" in out and "completed" in out
    events = [json.loads(x) for x in ledger.read_text().splitlines()]
    assert verify_ledger(events)[0] is True
    assert replay_ledger(events)["states"] == {"one": "completed",
                                                "two": "completed"}


def test_cli_opplan_invalid_plan_and_missing_command(tmp_path, capsys):
    from app.cli import run_cli

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"tasks": [{"id": "a", "deps": ["a"]}]}))
    assert run_cli(["opplan", "validate", str(bad)]) == 1
    capsys.readouterr()
    nocmd = tmp_path / "nocmd.json"
    nocmd.write_text(json.dumps({"tasks": [{"id": "a"}]}))
    assert run_cli(["opplan", "run", str(nocmd), "--execute"]) == 1
    assert run_cli(["opplan", "validate", str(tmp_path / "nope.json")]) == 1


def test_mcp_opplan_and_sandbox_tools_are_dry_run():
    from app.mcp.server import TOOLS, process_request

    names = {t["name"] for t in TOOLS}
    assert {"opplan_validate", "sandbox_check"} <= names

    def call(name, args):
        resp = process_request({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}})
        return json.loads(resp["result"]["content"][0]["text"])

    out = call("opplan_validate", {"plan": {"name": "m", "tasks": [
        {"id": "b", "deps": ["a"]}, {"id": "a"}]}})
    assert out["valid"] is True and out["order"] == ["a", "b"]
    assert out["dry_run"] is True

    out = call("opplan_validate", {"plan": {"tasks": [
        {"id": "a", "deps": ["b"]}, {"id": "b", "deps": ["a"]}]}})
    assert out["valid"] is False and "cycle" in out["errors"][0]

    out = call("sandbox_check", {"argv": ["echo", "hi"],
                                 "allowlist": ["echo"]})
    assert out["allowed"] is True and out["decision"] == "planned"
    out = call("sandbox_check", {"argv": ["rm", "-rf", "/"],
                                 "allowlist": ["echo"]})
    assert out["allowed"] is False and out["decision"] == "denied"


# --- regression tests: shell gate bypass, large stdin, deduped deps -----------

def test_sandbox_shell_command_blocks_midline_bg_and_grouping():
    sb = Sandbox(SandboxPolicy(allowlist=("echo", "pwd", "id")))
    assert sb.check_shell_command("echo hi & evil")[0] is False
    assert sb.check_shell_command("echo hi &&& evil")[0] is False
    assert sb.check_shell_command("(id)")[0] is False
    assert sb.check_shell_command("{ id; }")[0] is False
    assert sb.check_shell_command("echo ok &")[0] is False
    # Legitimate chaining still passes.
    assert sb.check_shell_command("echo ok && pwd")[0] is True


def test_sandbox_large_stdin_does_not_deadlock(tmp_path):
    sb = live_sandbox(tmp_path, timeout_seconds=5.0)
    payload = b"a" * 200_000
    res = sb.run([PY, "-c", "import sys; print(len(sys.stdin.read()))"],
                 stdin_data=payload)
    assert res.ok and int(res.stdout.strip()) == 200_000


def test_opplan_deduplicates_deps():
    plan = OpPlan("dedup", [OpTask("a"), OpTask("b", deps=("a", "a", "a"))])
    assert plan.tasks["b"].deps == ("a",)
    assert plan.order() == ["a", "b"]


@pytest.mark.skipif(os.name != "nt", reason="Windows-only executable normalization")
def test_sandbox_windows_allowlist_basename_case_and_exe():
    sb = Sandbox(SandboxPolicy(allowlist=("PYTHON",)), dry_run=False)
    assert sb.check(["python.exe", "-c", "print(1)"])[0] is True
    assert sb.check(["PYTHON.EXE", "-c", "print(1)"])[0] is True
    sb2 = Sandbox(SandboxPolicy(allowlist=("python.exe",)), dry_run=False)
    assert sb2.check(["python", "-c", "print(1)"])[0] is True


def test_opplan_waves_critical_path_and_mcp_cli_surface(tmp_path, capsys):
    from app.cli import run_cli
    from app.mcp.server import process_request

    plan = OpPlan("dag", [
        OpTask("recon", cost=2),
        OpTask("headers", deps=("recon",), cost=1, priority=1),
        OpTask("deep", deps=("recon",), cost=10, priority=5),
        OpTask("report", deps=("headers", "deep"), cost=3),
    ])
    summary = plan.summary()
    assert summary["waves"] == [["recon"], ["deep", "headers"], ["report"]]
    assert summary["max_parallelism"] == 2
    assert summary["critical_path"] == ["recon", "deep", "report"]
    assert summary["critical_path_cost"] == 15.0

    # CLI opplan validate --json exposes waves and critical_path.
    pf = tmp_path / "dag.json"
    pf.write_text(json.dumps({
        "name": "dag",
        "tasks": [t.to_dict() for t in plan.tasks.values()],
    }))
    assert run_cli(["opplan", "validate", str(pf), "--json"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["valid"] is True
    assert cli_out["waves"] == summary["waves"]
    assert cli_out["critical_path"] == summary["critical_path"]

    # MCP opplan_validate exposes waves and critical_path.
    resp = process_request({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "opplan_validate", "arguments": {
            "plan": {"name": "dag", "tasks": [t.to_dict() for t in plan.tasks.values()]}
        }}})
    mcp_out = json.loads(resp["result"]["content"][0]["text"])
    assert mcp_out["waves"] == summary["waves"]
    assert mcp_out["critical_path"] == summary["critical_path"]
    assert mcp_out["max_parallelism"] == 2


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Objects are Windows-only")
def test_sandbox_windows_job_object_support(tmp_path):
    sb = live_sandbox(tmp_path, memory_bytes=256 * 1024 * 1024, max_processes=8)
    assert sb.policy.to_dict()["job_objects_supported"] is True
    res = sb.run([PY, "-c", "print('job-ok')"])
    assert res.ok and res.stdout.strip() == "job-ok"


def test_subfinder_refuses_flag_like_host():
    from app.tools.runner import run_subfinder

    msgs = []
    assert run_subfinder("-evil-flag", "", progress_cb=msgs.append) == []


# --- isolation backends: docker / podman / vm --------------------------------

def test_sandbox_docker_and_podman_hardened_commands(tmp_path):
    from app.sandbox import detect_isolation_backends

    avail = detect_isolation_backends()
    assert avail["host"]["available"] is True
    assert "docker" in avail and "podman" in avail and "vm" in avail

    policy = SandboxPolicy(
        allowlist=("python3", "/usr/bin/nmap"),
        jail_root=str(tmp_path),
        backend="docker",
        image="python:3.11-slim",
        memory_bytes=256 * 1024 * 1024,
        max_processes=32,
        cpus=1.5,
        extra_env={"APP_MODE": "audit"},
    )
    sb = Sandbox(policy, dry_run=True)
    res = sb.run(["python3", "-c", "print(1)"], env={"APP_MODE": "audit", "API_TOKEN": "s3cr3t"})
    assert res.decision == "planned" and res.backend == "docker"
    cmd = res.wrapped_argv
    assert cmd[:4] == ["docker", "run", "--rm", "-i"]
    assert "--network" in cmd and cmd[cmd.index("--network") + 1] == "none"
    assert "--cap-drop" in cmd and cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert "--security-opt" in cmd and "no-new-privileges" in cmd
    assert "--read-only" in cmd
    assert "--pids-limit" in cmd and cmd[cmd.index("--pids-limit") + 1] == "32"
    assert "--memory" in cmd and cmd[cmd.index("--memory") + 1] == str(256 * 1024 * 1024)
    assert "--cpus" in cmd and cmd[cmd.index("--cpus") + 1] == "1.5"
    assert "--user" in cmd and cmd[cmd.index("--user") + 1] == "65534:65534"
    # Bind mount is read-only by default.
    assert any(part.endswith(":/work:ro") for part in cmd)
    # Secret env dropped; non-host-OS extra_env passed; host PATH not leaked into Linux container.
    assert "-e" in cmd and "APP_MODE=audit" in cmd
    assert all("s3cr3t" not in part for part in cmd)
    assert all(not part.startswith("PATH=") for part in cmd)
    assert cmd[-3:] == ["python3", "-c", "print(1)"]

    # Podman uses exact same hardened posture with podman runtime.
    pod = Sandbox(SandboxPolicy(
        allowlist=("python3",), jail_root=str(tmp_path),
        backend="podman", image="python:3.11-slim", workspace_writable=True,
    ), dry_run=True)
    pres = pod.run(["python3", "-V"])
    assert pres.decision == "planned" and pres.wrapped_argv[0] == "podman"
    assert any(part.endswith(":/work:rw") for part in pres.wrapped_argv)

    # Linux exact-path allowlist entry works inside container backend even on Windows host.
    assert sb.check(["/usr/bin/nmap", "-sV", "127.0.0.1"])[0] is True
    assert sb.check(["/bin/rm", "-rf", "/"])[0] is False


def test_sandbox_isolation_backends_fail_closed(tmp_path):
    # Unknown backend rejected eagerly.
    with pytest.raises(ValueError, match="unknown sandbox backend"):
        SandboxPolicy(allowlist=("python3",), backend="invalid")

    # Missing image or flag-like image denied.
    sb_no_img = Sandbox(SandboxPolicy(allowlist=("python3",), backend="docker"))
    res = sb_no_img.run(["python3", "-V"])
    assert res.decision == "denied" and "image" in res.reason

    sb_flag_img = Sandbox(SandboxPolicy(
        allowlist=("python3",), backend="docker", image="--privileged"))
    assert sb_flag_img.run(["python3", "-V"]).decision == "denied"

    # network_mode='host' denied unless explicitly opted in.
    sb_hostnet = Sandbox(SandboxPolicy(
        allowlist=("python3",), backend="docker",
        image="python:3.11-slim", network_mode="host"))
    res_hn = sb_hostnet.run(["python3", "-V"])
    assert res_hn.decision == "denied" and "host" in res_hn.reason

    sb_hostnet_ok = Sandbox(SandboxPolicy(
        allowlist=("python3",), backend="docker",
        image="python:3.11-slim", network_mode="host", allow_host_network=True))
    assert sb_hostnet_ok.run(["python3", "-V"]).decision == "planned"

    # VM backend requires vm_command; missing runtime fails closed on execute.
    sb_vm_empty = Sandbox(SandboxPolicy(allowlist=("python3",), backend="vm"))
    assert sb_vm_empty.run(["python3", "-V"]).decision == "denied"

    sb_vm_missing = Sandbox(SandboxPolicy(
        allowlist=("python3",), backend="vm",
        vm_command=("nonexistent-vm-runner-wr", "--vm", "lab")),
        dry_run=False)
    res_vm = sb_vm_missing.run(["python3", "-V"])
    assert res_vm.decision == "denied" and "runtime not found" in res_vm.reason


def test_sandbox_vm_backend_executes_via_runner_and_mcp_check(tmp_path):
    from app.mcp.server import process_request

    # Exercise the real VM backend execution path using Python as the runner shim.
    sb = Sandbox(SandboxPolicy(
        allowlist=("hello",),
        jail_root=str(tmp_path),
        backend="vm",
        vm_command=(PY, "-c", "import sys; print('vm:' + ' '.join(sys.argv[1:]))"),
    ), dry_run=False)
    res = sb.run(["hello", "world"])
    assert res.ok and res.backend == "vm"
    assert res.stdout.strip() == "vm:-- hello world"

    # Audit redaction masks -e KEY=VALUE secrets cleanly.
    sb_red = Sandbox(SandboxPolicy(
        allowlist=("python3",), backend="docker", image="python:3.11-slim",
        env_allowlist=("MY_CUSTOM_FLAG",), allow_secret_env=True,
    ), dry_run=True)
    r = sb_red.run(["python3", "-V"], env={"MY_CUSTOM_FLAG": "top-secret-val"})
    assert "top-secret-val" not in " ".join(r.to_dict()["wrapped_argv"])
    assert "MY_CUSTOM_FLAG=[redacted]" in r.to_dict()["wrapped_argv"]

    # MCP sandbox_check supports dry-run docker/podman/vm validation.
    resp = process_request({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "sandbox_check", "arguments": {
            "argv": ["python3", "-c", "print(1)"],
            "allowlist": ["python3"],
            "backend": "docker",
            "image": "python:3.11-slim",
            "network_mode": "none",
        }}})
    out = json.loads(resp["result"]["content"][0]["text"])
    assert out["allowed"] is True and out["backend"] == "docker"
    assert out["dry_run"] is True and "--cap-drop" in out["wrapped_argv"]
    assert "backends_available" in out
