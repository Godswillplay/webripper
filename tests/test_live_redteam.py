"""Live-execution red-team core: rails, sessions, actions, C2, evasion.

Local fixtures only: temp dirs, loopback servers, fake SSH transport.
"""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.approvals import ApprovalGate, classify_action
from app.ledger import TrafficLedger
from app.live_redteam import (
    C2Agent, C2Listener, CleanupRegistry, LiveContext, LocalSession,
    SSHSession, TargetAllowlist, WinRMSession, _default_live_command,
    _default_shell, _privesc_commands_for, _shell_argv, _shell_kind,
    encoding_chains, install_persistence, parse_privesc_output,
    remove_persistence, run_credential_audit, run_lateral_ssh,
    run_live_evasion, run_live_redteam, run_privesc_checks,
)
from app.models import RipperSettings
from app.universal import KillSwitch, KillSwitchEngaged, run_universal_lanes


def live_ctx(tmp_path=None, **kw):
    kw.setdefault("redteam", True)
    kw.setdefault("authorized", True)
    kw.setdefault("dry_run", False)
    if "allowlist" not in kw:
        entries = ["127.0.0.1", "localhost", "lab.example.com",
                   "10.0.0.0/8"]
        if tmp_path is not None:
            entries.append(str(tmp_path))
        kw["allowlist"] = TargetAllowlist.parse(entries)
    return LiveContext(**kw)


# --- rails -----------------------------------------------------------------

def test_allowlist_matching(tmp_path):
    allow = TargetAllowlist.parse(
        f"*.example.com,10.0.0.0/8,127.0.0.1,{tmp_path}")
    assert allow.matches_host("https://app.example.com/x")
    assert allow.matches_host("10.1.2.3")
    assert allow.matches_host("localhost")
    assert not allow.matches_host("evil.test")
    assert not allow.matches_host("192.168.1.1")
    assert allow.matches_path(tmp_path / "sub" / "file")
    assert not allow.matches_path("/etc/passwd")
    assert not TargetAllowlist.parse("").matches_host("127.0.0.1")


def test_live_rails_denial_matrix(tmp_path):
    base = dict(allowlist=TargetAllowlist.parse("127.0.0.1"))
    with pytest.raises(PermissionError, match="--redteam"):
        LiveContext(authorized=True, **base).require("x", "127.0.0.1")
    with pytest.raises(PermissionError, match="--authorized"):
        LiveContext(redteam=True, **base).require("x", "127.0.0.1")
    with pytest.raises(PermissionError, match="allowlist required"):
        LiveContext(redteam=True, authorized=True).require("x", "127.0.0.1")
    with pytest.raises(PermissionError, match="not in allowlist"):
        live_ctx(tmp_path).require("x", "8.8.8.8")
    gate = ApprovalGate("state-changing=deny")
    ctx = live_ctx(tmp_path, approval_gate=gate)
    with pytest.raises(PermissionError, match="approval"):
        ctx.require("live_persistence_cron", str(tmp_path), kind="path")
    assert ctx.audit.entries[-1]["decision"] == "denied"
    ctx2 = live_ctx(tmp_path, kill_switch=KillSwitch(engaged=True))
    with pytest.raises(KillSwitchEngaged):
        ctx2.require("x", "127.0.0.1")
    assert classify_action("live_c2_listener") == "state-changing"
    assert classify_action("live_session_ssh") == "state-changing"


def test_dry_run_is_default_and_plans_only(tmp_path):
    ctx = live_ctx(tmp_path, dry_run=True)
    out = install_persistence(ctx, str(tmp_path), "shell-rc",
                              command="echo hi")
    assert out["status"] == "planned"
    assert not (tmp_path / ".bashrc").exists()
    assert ctx.actions[-1].status == "planned"
    assert ctx.cleanup.pending() == []


# --- sessions ---------------------------------------------------------------

def _shell_commands(session, target):
    """(cd, pwd, set-var, echo-var, sleep) in the session's dialect."""
    if session.shell_kind == "powershell":
        return (f"Set-Location '{target}'", "(Get-Location).Path",
                "$exit_code_check = 3", "echo $exit_code_check",
                "Start-Sleep -Seconds 5")
    if session.shell_kind == "cmd":
        return (f'cd /d "{target}"', "cd", "set exit_code_check=3",
                "echo %exit_code_check%", "timeout /t 5 /nobreak >nul")
    return (f"cd {target} && pwd", "pwd", "exit_code_check=3",
            "echo $exit_code_check", "sleep 5")


def test_local_session_persistent_recording_replay(tmp_path):
    ctx = live_ctx(tmp_path)
    ledger = TrafficLedger()
    recording = tmp_path / "rec.jsonl"
    session = LocalSession(ctx, cwd=str(tmp_path), ledger=ledger,
                           recording_path=str(recording))
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    cd_cmd, pwd_cmd, set_cmd, echo_cmd, _ = _shell_commands(
        session, subdir)
    try:
        session.execute(cd_cmd)
        # state persists across commands (tmux-like)
        out = session.execute(pwd_cmd).stdout.strip()
        assert os.path.normcase(out) == os.path.normcase(str(subdir))
        session.execute(set_cmd)
        result = session.execute("echo hello")
        assert "hello" in result.stdout and result.exit_code == 0
        assert session.execute(echo_cmd).stdout.strip() == "3"
        queued = session.submit("echo queued")
        assert "queued" in queued.get(timeout=10).stdout
        replayed = session.replay([{"command": "echo replayed"}])
        assert "replayed" in replayed[0].stdout
        # shell death is recovered transparently on the next command
        session.execute("exit")
        assert "back" in session.execute("echo back").stdout
    finally:
        session.close()
        session.close()  # close is idempotent, never raises
    assert recording.exists()
    lines = recording.read_text().strip().splitlines()
    assert len(lines) >= 4
    assert ledger.rows and ledger.rows[0].method == "EXEC"


def test_local_session_timeout_and_dry_run(tmp_path):
    ctx = live_ctx(tmp_path)
    session = LocalSession(ctx, cwd=str(tmp_path))
    try:
        sleep_cmd = _shell_commands(session, tmp_path)[4]
        result = session.execute(sleep_cmd, timeout=0.3)
        assert result.timed_out
        # session recovers after a timeout kill
        assert "alive" in session.execute("echo alive").stdout
    finally:
        session.close()
    dry = LocalSession(live_ctx(tmp_path, dry_run=True), cwd=str(tmp_path))
    result = dry.execute("echo never")
    assert result.dry_run and result.stdout == ""


def test_ssh_session_fake_transport_and_allowlist(tmp_path):
    calls = []

    def fake(argv, timeout):
        calls.append(argv)
        return 0, "uid=1000(lab)\n", ""

    ctx = live_ctx(tmp_path)
    session = SSHSession(ctx, "lab.example.com", user="lab",
                         key_path="/tmp/id_lab", transport_fn=fake)
    result = session.execute("id")
    assert result.exit_code == 0 and "uid=" in result.stdout
    assert calls[0][0] == "ssh" and "BatchMode=yes" in calls[0]
    assert "lab@lab.example.com" in calls[0]
    bad = SSHSession(ctx, "evil.test", transport_fn=fake)
    with pytest.raises(PermissionError, match="allowlist"):
        bad.execute("id")


def test_winrm_stub_refuses_without_transport(tmp_path):
    ctx = live_ctx(tmp_path)
    session = WinRMSession(ctx, "lab.example.com", user="lab")
    with pytest.raises(NotImplementedError):
        session.execute("whoami")
    live = WinRMSession(ctx, "lab.example.com", user="lab",
                        transport_fn=lambda argv, t: (0, "lab\\user", ""))
    assert live.execute("whoami").exit_code == 0


# --- persistence + cleanup ---------------------------------------------------

def test_persistence_install_and_rollback(tmp_path):
    registry = tmp_path / "cleanup.json"
    ctx = live_ctx(tmp_path, cleanup=CleanupRegistry(path=str(registry)))
    (tmp_path / ".bashrc").write_text("export KEEP=1\n")
    for kind in ("cron", "systemd-user", "shell-rc", "authorized-keys"):
        out = install_persistence(
            ctx, str(tmp_path), kind, command="echo lab",
            public_key="ssh-ed25519 AAAALABKEY lab")
        assert out["status"] == "installed", out
    assert "webripper-live" in (tmp_path / ".bashrc").read_text()
    assert "AAAALABKEY" in (tmp_path / ".ssh" / "authorized_keys").read_text()
    assert len(ctx.cleanup.pending()) == 4
    assert registry.exists()
    # idempotent
    again = install_persistence(ctx, str(tmp_path), "shell-rc",
                                command="echo lab")
    assert again["status"] == "already-present"
    results = ctx.rollback()
    assert all(r["status"] == "done" for r in results)
    assert (tmp_path / ".bashrc").read_text().strip() == "export KEEP=1"
    assert not (tmp_path / ".ssh" / "authorized_keys").exists()
    assert not (tmp_path / ".config" / "systemd" / "user" /
                "webripper-live.service").exists()
    assert ctx.cleanup.pending() == []
    assert any(a.status == "cleaned" for a in ctx.actions)


def test_persistence_remove_and_outside_root_refused(tmp_path):
    ctx = live_ctx(tmp_path)
    install_persistence(ctx, str(tmp_path), "cron", command="echo lab")
    out = remove_persistence(ctx, str(tmp_path), "cron")
    assert out["status"] == "removed"
    assert ctx.cleanup.pending() == []
    with pytest.raises(PermissionError, match="allowlist"):
        install_persistence(ctx, "/etc", "shell-rc")


def test_cleanup_registry_persistence_roundtrip(tmp_path):
    path = tmp_path / "reg.json"
    ctx = live_ctx(tmp_path, cleanup=CleanupRegistry(path=str(path)))
    install_persistence(ctx, str(tmp_path), "shell-rc", command="echo lab")
    # fresh context loads registry and rolls back (the --cleanup path)
    ctx2 = live_ctx(tmp_path, cleanup=CleanupRegistry(path=str(path)))
    assert len(ctx2.cleanup.pending()) == 1
    ctx2.rollback()
    assert not (tmp_path / ".bashrc").exists()


# --- privesc / credentials / lateral ----------------------------------------

def test_privesc_live_fake_session(tmp_path):
    outputs = {
        "id; hostname; uname -a": "uid=1000(lab) labhost Linux",
        "sudo -n -l 2>&1": "(root) NOPASSWD: /usr/bin/find",
    }

    def fake(argv, timeout):
        return 0, outputs.get(argv[-1], ""), ""

    ctx = live_ctx(tmp_path)
    session = SSHSession(ctx, "lab.example.com", transport_fn=fake)
    result = run_privesc_checks(ctx, session, checks=("identity", "sudo"))
    titles = [f.title for f in result.findings]
    assert any("Passwordless sudo" in t for t in titles)
    assert result.metadata["live"] is True
    assert parse_privesc_output("suid", "/usr/bin/find\n/usr/bin/passwd")
    assert parse_privesc_output("docker", "srw-rw---- docker.sock")


def test_credential_audit_redacted(tmp_path):
    (tmp_path / "app.conf").write_text("password = hunter2secret\n")
    (tmp_path / "id_rsa").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
    ctx = live_ctx(tmp_path)
    result = run_credential_audit(ctx, str(tmp_path))
    assert len(result.findings) >= 2
    blob = json.dumps(result.to_dict(), default=str)
    assert "hunter2secret" not in blob
    assert "sha256:" in blob


def test_lateral_ssh_live_and_denied(tmp_path):
    ctx = live_ctx(tmp_path)
    result = run_lateral_ssh(
        ctx, "lab.example.com", user="lab",
        transport_fn=lambda argv, t: (0, "uid=1000(lab) labhost", ""))
    assert any("Lateral movement succeeded" in f.title
               for f in result.findings)
    with pytest.raises(PermissionError, match="allowlist"):
        run_lateral_ssh(ctx, "evil.test",
                        transport_fn=lambda argv, t: (0, "", ""))


# --- C2 lab ------------------------------------------------------------------

def test_c2_listener_agent_tasking(tmp_path):
    ctx = live_ctx(tmp_path)
    events = []
    listener = C2Listener(ctx, host="127.0.0.1", token="lab-token",
                          detection_hooks=[events.append])
    url = listener.start()
    try:
        agent = C2Agent(ctx, url, agent_id="lab-1", token="lab-token",
                        interval=0.01, jitter=0.0)
        listener.queue_task("lab-1", "echo c2-task-done")
        out = agent.run(cycles=2)
        assert out["beacons"] == 2 and out["tasks_run"] == 1
        assert listener.results
        assert "c2-task-done" in listener.results[0]["stdout"]
        assert any(e["type"] == "beacon" for e in events)
        # wrong token refused
        bad = C2Agent(ctx, url, agent_id="lab-2", token="wrong")
        with pytest.raises(Exception):
            bad.beacon_once()
        assert any(e["type"] == "auth_failure" for e in events)
    finally:
        listener.stop()
        if agent.session is not None:
            agent.session.close()


def test_c2_refuses_non_allowlisted_and_public(tmp_path):
    ctx = live_ctx(tmp_path)
    with pytest.raises(PermissionError):
        C2Listener(ctx, host="8.8.8.8").start()
    agent = C2Agent(ctx, "http://8.8.8.8:8080", token="x")
    with pytest.raises(PermissionError):
        agent.beacon_once()
    # private but not allowlisted controller also refused
    agent2 = C2Agent(ctx, "http://192.168.9.9:8080", token="x")
    with pytest.raises(PermissionError, match="allowlist"):
        agent2.beacon_once()


def test_c2_dry_run_plans(tmp_path):
    ctx = live_ctx(tmp_path, dry_run=True)
    listener = C2Listener(ctx, host="127.0.0.1", token="t")
    assert listener.start().startswith("http://127.0.0.1")
    agent = C2Agent(ctx, "http://127.0.0.1:9", token="t")
    assert agent.beacon_once()["dry_run"] is True


# --- evasion live --------------------------------------------------------------

def test_live_evasion_against_fixture(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            blocked = "probe" in self.path and "%20" in self.path
            body = b"blocked" if blocked else b"ok"
            self.send_response(403 if blocked else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        ctx = live_ctx(tmp_path)
        result = run_live_evasion(
            ctx, f"http://127.0.0.1:{port}/search",
            payload="probe payload")
        assert result.metadata["pass_rate"] is not None
        assert 0 < result.metadata["pass_rate"] < 1
        names = {v["name"] for v in encoding_chains("a b?")}
        assert {"base64+url", "hex-entity", "case+comment"} <= names
        with pytest.raises(PermissionError, match="allowlist"):
            run_live_evasion(ctx, "http://evil.test/search")
    finally:
        server.shutdown()
        server.server_close()


# --- Windows compatibility ---------------------------------------------------

def test_default_shell_never_picks_wsl_bash_on_windows():
    found = {
        "bash": r"C:\Windows\System32\bash.exe",
        "powershell": r"C:\Windows\System32\WindowsPowerShell"
                      r"\v1.0\powershell.exe",
    }
    shell, kind = _default_shell("nt", which=found.get, environ={})
    assert kind == "powershell" and shell.endswith("powershell.exe")
    # pwsh preferred over Windows PowerShell
    shell, kind = _default_shell(
        "nt", which=lambda c: r"C:\Program Files\PowerShell\7\pwsh.exe"
        if c == "pwsh" else found.get(c), environ={})
    assert kind == "powershell" and shell.endswith("pwsh.exe")
    # no PowerShell -> cmd.exe via COMSPEC, still never bash
    shell, kind = _default_shell(
        "nt", which=lambda c: found.get("bash") if c == "bash" else None,
        environ={"COMSPEC": r"C:\Windows\System32\cmd.exe"})
    assert (shell, kind) == (r"C:\Windows\System32\cmd.exe", "cmd")
    # POSIX unchanged
    assert _default_shell("posix", which=lambda c: "/bin/" + c,
                          environ={}) == ("/bin/bash", "posix")
    assert _shell_kind(r"C:\Windows\System32\cmd.exe") == "cmd"
    assert _shell_kind("/usr/bin/pwsh") == "powershell"
    assert _shell_kind("/bin/bash") == "posix"
    argv = _shell_argv("powershell.exe", "powershell")
    assert "-EncodedCommand" in argv and "-NoProfile" in argv
    assert _shell_argv("cmd.exe", "cmd") == ["cmd.exe", "/Q"]
    assert _default_live_command("winrm") == "whoami; hostname"
    assert _default_live_command("ssh") == "id; hostname"


def test_windows_privesc_commands_and_parsers(tmp_path):
    ctx = live_ctx(tmp_path)
    for shell, kind in ((r"C:\Windows\System32\WindowsPowerShell"
                         r"\v1.0\powershell.exe", "powershell"),
                        (r"C:\Windows\System32\cmd.exe", "cmd")):
        session = LocalSession(ctx, cwd=str(tmp_path), shell=shell)
        assert session.shell_kind == kind
        assert session.platform == "windows"
        commands = _privesc_commands_for(session)
        assert "whoami /priv" in commands.values()
        assert not any("sudo" in c or "uname" in c
                       for c in commands.values())
        session.close()
    assert parse_privesc_output(
        "privileges",
        "SeImpersonatePrivilege  Impersonate a client  Enabled\n"
        "SeDebugPrivilege  Debug programs  Disabled")
    assert not parse_privesc_output(
        "privileges", "SeDebugPrivilege  Debug programs  Disabled")
    assert parse_privesc_output(
        "groups", r"BUILTIN\Administrators  Alias  S-1-5-32-544")
    assert parse_privesc_output(
        "writable",
        "C:\\Program Files BUILTIN\\Users:(I)(OI)(CI)(RX)\n"
        "                  Everyone:(OI)(CI)(M)")
    assert not parse_privesc_output(
        "writable",
        r"C:\Program Files BUILTIN\Users:(I)(OI)(CI)(RX)")
    assert parse_privesc_output(
        "alwaysinstallelevated",
        "    AlwaysInstallElevated    REG_DWORD    0x1")
    assert parse_privesc_output(
        "stored_credentials", "    Target: Domain:target=server")
    assert parse_privesc_output(
        "services", r"VulnSvc :: C:\Program Files\Vuln App\svc.exe")


def test_windows_privesc_live_fake_session(tmp_path):
    outputs = {
        "whoami /priv": "SeImpersonatePrivilege  Impersonate  Enabled",
        "whoami /groups": r"BUILTIN\Administrators  Alias  S-1-5-32-544",
    }
    seen = []

    def fake(argv, timeout):
        seen.append(argv[-1])
        return 0, outputs.get(argv[-1], ""), ""

    ctx = live_ctx(tmp_path)
    session = WinRMSession(ctx, "lab.example.com", transport_fn=fake)
    result = run_privesc_checks(
        ctx, session, checks=("privileges", "groups", "sudo"))
    titles = [f.title for f in result.findings]
    assert any("Dangerous token privileges" in t for t in titles)
    assert any("Administrators" in t for t in titles)
    assert result.metadata["platform"] == "windows"
    assert "sudo -n -l 2>&1" not in seen  # POSIX check skipped on Windows


# --- orchestration -------------------------------------------------------------

def test_run_live_redteam_settings_dry_and_execute(tmp_path):
    settings = RipperSettings(
        mode="redteam", redteam=True, authorized=True,
        live_redteam=True, live_execute=False,
        live_allowlist=f"127.0.0.1,{tmp_path}",
        live_root=str(tmp_path), live_actions="session,persistence",
        live_persistence_types="shell-rc",
        live_cleanup_registry=str(tmp_path / "reg.json"))
    out = run_live_redteam(settings)
    assert out["dry_run"] is True and not out["denied"]
    assert not (tmp_path / ".bashrc").exists()

    settings.live_execute = True
    out = run_live_redteam(settings)
    assert out["execute"] is True and not out["denied"]
    assert (tmp_path / ".bashrc").exists()
    assert out["cleanup"]["counts"].get("pending") == 1

    cleanup_settings = RipperSettings(
        mode="redteam", redteam=True, authorized=True,
        live_cleanup=True, live_execute=True,
        live_allowlist=f"127.0.0.1,{tmp_path}",
        live_cleanup_registry=str(tmp_path / "reg.json"))
    out = run_live_redteam(cleanup_settings)
    assert not (tmp_path / ".bashrc").exists()


def test_run_live_redteam_denied_without_allowlist(tmp_path):
    settings = RipperSettings(mode="redteam", redteam=True, authorized=True,
                              live_redteam=True, live_execute=True,
                              live_actions="session")
    out = run_live_redteam(settings)
    assert out["denied"] and "allowlist" in out["denied"][0]


def test_universal_lanes_include_live(tmp_path):
    settings = RipperSettings(
        mode="redteam", redteam=True, authorized=True,
        live_redteam=True, live_execute=True,
        live_allowlist=f"127.0.0.1,{tmp_path}",
        live_root=str(tmp_path), live_actions="credentials",
        beacon_count=2, beacon_interval=0.01)
    (tmp_path / "x.conf").write_text("api_key = 'abcdefgh12345678'\n")
    out = run_universal_lanes(settings)
    assert out["live_redteam"]["execute"] is True
    names = {r.scanner_name for r in out["scan_results"]}
    assert "live_credential_audit" in names
    # token never serialized
    settings.live_c2_token = "super-secret-token"
    assert "super-secret-token" not in json.dumps(settings.to_dict())


@pytest.mark.skipif(os.name == "nt",
                    reason="fake shell scripts use POSIX shebangs; "
                           "real PowerShell/cmd are exercised on Windows")
def test_windows_shell_protocols_via_fake_shells(tmp_path):
    """Python-side marker protocol for PowerShell wrapper + cmd.exe."""
    ctx = live_ctx(tmp_path)
    fake_ps = tmp_path / "powershell.exe"
    fake_ps.write_text(
        "#!/usr/bin/env python3\n"
        "import base64, subprocess, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if line == '__WR_EXIT__':\n"
        "        break\n"
        "    if line.startswith('__WR_EXEC__:'):\n"
        "        marker, payload = line[12:].split(':', 1)\n"
        "        cmd = base64.b64decode(payload).decode()\n"
        "        r = subprocess.run(['bash', '-c', cmd],\n"
        "                           capture_output=True, text=True)\n"
        "        sys.stdout.write(r.stdout)\n"
        "        sys.stdout.write(f'{marker}:{r.returncode}\\n')\n"
        "        sys.stdout.flush()\n")
    fake_ps.chmod(0o755)
    session = LocalSession(ctx, cwd=str(tmp_path), shell=str(fake_ps))
    try:
        assert session.shell_kind == "powershell"
        result = session.execute("echo ps-hello")
        assert "ps-hello" in result.stdout and result.exit_code == 0
        assert session.execute("false").exit_code == 1
    finally:
        session.close()

    fake_cmd = tmp_path / "cmd.exe"
    fake_cmd.write_text(
        "#!/usr/bin/env python3\n"
        "import os, subprocess, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if line == 'exit':\n"
        "        break\n"
        "    if line.startswith('echo __WR_DONE_'):\n"
        "        marker = line.split()[1].split(':')[0]\n"
        "        print(os.environ.get('PROMPT', '') + marker + ':0')\n"
        "        sys.stdout.flush()\n"
        "        continue\n"
        "    r = subprocess.run(['bash', '-c', line],\n"
        "                       capture_output=True, text=True)\n"
        "    sys.stdout.write(r.stdout)\n"
        "    sys.stdout.flush()\n")
    fake_cmd.chmod(0o755)
    session = LocalSession(ctx, cwd=str(tmp_path), shell=str(fake_cmd))
    try:
        assert session.shell_kind == "cmd"
        result = session.execute("echo cmd-hello")
        assert "cmd-hello" in result.stdout and result.exit_code == 0
        assert "__WRP__" not in result.stdout
    finally:
        session.close()
