"""Execution sandbox for live red-team / external-tool commands.

Clean-room design.  Everything that spawns a local process on behalf of
an engagement (external tools, OPPLAN command tasks, optionally the
live-redteam local shell) can be funnelled through one fence instead of
each call site inventing its own:

* **allowlist, fail closed** -- an empty allowlist denies everything.
  Entries are program basenames (``nmap``) or absolute paths
  (``/usr/bin/nmap``); a path entry only matches that exact resolved
  binary, a basename entry matches any binary of that name.
* **argv only, never a shell** -- commands are exec'd directly, so
  shell metacharacters in arguments are inert data.
* **dry-run by default** -- a sandbox plans and audits; nothing spawns
  until the caller explicitly passes ``execute=True`` (or constructs
  the sandbox with ``dry_run=False``).
* **timeout + process-group kill** -- on expiry the whole group is
  killed, not just the leader, so grandchildren do not outlive it.
* **resource caps** -- POSIX ``rlimit`` (CPU seconds, address space,
  file size, open files, process count) applied in the child where
  the platform supports it; silently absent on Windows.
* **env scrubbing** -- the child starts from an empty environment,
  inherits only allowlisted keys, and secret-looking keys
  (``*TOKEN*``, ``*SECRET*``, ...) are dropped even if allowlisted,
  unless the policy explicitly opts out.
* **cwd jail** -- with ``jail_root`` set, the working directory must
  resolve (symlinks included) inside it.
* **output cap** -- stdout/stderr are drained through capped readers;
  excess is discarded and flagged, never buffered unboundedly.
* **audit log** -- every decision (planned / executed / denied /
  timeout / failed) is recorded in memory and, optionally, appended
  as JSONL.  Env values are never logged, only key names; argv is
  redacted for secret-looking ``key=value`` pairs.
* **kill switch** -- an optional duck-typed switch (``engaged`` /
  ``check()``, e.g. :class:`app.universal.KillSwitch`) is consulted
  before every spawn.

Honest limits: this is a policy fence around ``subprocess``, not an
OS sandbox -- no namespaces, seccomp, or filesystem isolation beyond
the cwd jail.  An allowlisted binary can still do whatever that
binary can do; keep the allowlist narrow.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:  # POSIX only
    import resource
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]


def _win_job_objects_supported() -> bool:
    return os.name == "nt"


def _create_windows_job(policy: "SandboxPolicy") -> Optional[int]:
    """Create a Windows Job Object with kill-on-close and optional limits."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in (
                "ReadOperationCount", "WriteOperationCount",
                "OtherOperationCount", "ReadTransferCount",
                "WriteTransferCount", "OtherTransferCount",
            )]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _EXTENDED_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMIT),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x0100
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x0008
        JobObjectExtendedLimitInformation = 9

        info = _EXTENDED_LIMIT()
        flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if policy.memory_bytes is not None:
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY
            info.ProcessMemoryLimit = int(policy.memory_bytes)
        if policy.max_processes is not None:
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            info.BasicLimitInformation.ActiveProcessLimit = int(policy.max_processes)
        info.BasicLimitInformation.LimitFlags = flags

        ok = kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(job)
            return None
        return int(job)
    except Exception:
        return None


def _assign_windows_job(job: Optional[int], proc: "subprocess.Popen[bytes]") -> bool:
    if not job or os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        return bool(kernel32.AssignProcessToJobObject(
            wintypes.HANDLE(job), wintypes.HANDLE(int(proc._handle))))  # type: ignore[attr-defined]
    except Exception:
        return False


def _close_windows_job(job: Optional[int]) -> None:
    if not job or os.name != "nt":
        return
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle(wintypes.HANDLE(job))
    except Exception:
        pass

DECISIONS = ("planned", "executed", "denied", "timeout", "failed")
BACKENDS = ("host", "docker", "podman", "vm")
_HOST_OS_ENV_KEYS = frozenset({
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "HOME",
})
_DEFAULT_PIDS_LIMIT = 64


def detect_isolation_backends() -> Dict[str, Dict[str, Any]]:
    """Probe available isolation backends without spawning containers/VMs."""
    docker_bin = shutil.which("docker")
    podman_bin = shutil.which("podman")
    return {
        "host": {
            "available": True,
            "rlimits": resource is not None,
            "job_objects": _win_job_objects_supported(),
        },
        "docker": {"available": bool(docker_bin), "binary": docker_bin or ""},
        "podman": {"available": bool(podman_bin), "binary": podman_bin or ""},
        "vm": {"available": False, "configured_via": "policy.vm_command"},
    }

_DEFAULT_ENV_ALLOWLIST = (
    "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "HOME",
    "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT",
)
_SECRET_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|api[_-]?key|credential|"
    r"private[_-]?key|auth|session|cookie|bearer)")
_SECRET_ARG_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)"
    r"(\s*[:=]\s*)(\S+)")
# Shell constructs that would let a session command escape a per-program
# allowlist check (redirection, substitution, backgrounding, grouping).
_SHELL_ESCAPE_RE = re.compile(r"[<>`$\n\r(){}]|&&&|(?<!&)&(?!&)")


class SandboxDenied(PermissionError):
    """Raised by check_or_raise when the policy denies a command."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_argv(argv: Sequence[str]) -> List[str]:
    out: List[str] = []
    redact_next_env = False
    for raw in argv:
        text = str(raw)
        if redact_next_env:
            redact_next_env = False
            if "=" in text:
                key, _ = text.split("=", 1)
                out.append(f"{key}=[redacted]")
                continue
        if text in ("-e", "--env"):
            redact_next_env = True
            out.append(text)
            continue
        out.append(_SECRET_ARG_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)[:500])
    return out


@dataclass
class SandboxPolicy:
    """What may run, where, and with what caps.  Empty allowlist = deny all."""

    allowlist: Tuple[str, ...] = ()
    timeout_seconds: float = 30.0
    max_output_bytes: int = 65536
    jail_root: str = ""
    env_allowlist: Tuple[str, ...] = _DEFAULT_ENV_ALLOWLIST
    extra_env: Dict[str, str] = field(default_factory=dict)
    allow_secret_env: bool = False
    # POSIX rlimits; None = leave the inherited limit alone.
    cpu_seconds: Optional[int] = None
    memory_bytes: Optional[int] = None
    file_size_bytes: Optional[int] = None
    max_open_files: Optional[int] = None
    max_processes: Optional[int] = None
    # Isolation backend: "host" (default), "docker", "podman", or "vm".
    backend: str = "host"
    image: str = ""
    network_mode: str = "none"
    allow_host_network: bool = False
    container_user: str = "65534:65534"
    workspace_writable: bool = False
    tmpfs_size_mb: int = 64
    cpus: Optional[float] = None
    vm_command: Tuple[str, ...] = ()
    container_runtime_path: str = ""

    def __post_init__(self) -> None:
        self.allowlist = tuple(str(a).strip() for a in self.allowlist if str(a).strip())
        self.env_allowlist = tuple(str(k) for k in self.env_allowlist)
        self.backend = str(self.backend or "host").strip().lower()
        if self.backend not in BACKENDS:
            raise ValueError(
                f"unknown sandbox backend {self.backend!r}; expected one of {BACKENDS}")
        self.image = str(self.image or "").strip()
        self.network_mode = str(self.network_mode or "none").strip().lower()
        self.container_user = str(self.container_user or "").strip()
        self.container_runtime_path = str(self.container_runtime_path or "").strip()
        self.vm_command = tuple(str(x) for x in (self.vm_command or ()) if str(x))
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be positive")
        if int(self.tmpfs_size_mb) <= 0:
            raise ValueError("tmpfs_size_mb must be positive")
        if self.cpus is not None and float(self.cpus) <= 0:
            raise ValueError("cpus must be positive when set")
        for name in ("cpu_seconds", "memory_bytes", "file_size_bytes",
                     "max_open_files", "max_processes"):
            value = getattr(self, name)
            if value is not None and int(value) <= 0:
                raise ValueError(f"{name} must be positive when set")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SandboxPolicy":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        kw = {k: v for k, v in dict(data or {}).items() if k in known}
        if "allowlist" in kw:
            kw["allowlist"] = tuple(kw["allowlist"] or ())
        if "env_allowlist" in kw:
            kw["env_allowlist"] = tuple(kw["env_allowlist"] or ())
        if "vm_command" in kw:
            kw["vm_command"] = tuple(kw["vm_command"] or ())
        return cls(**kw)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowlist": list(self.allowlist),
            "timeout_seconds": self.timeout_seconds,
            "max_output_bytes": self.max_output_bytes,
            "jail_root": self.jail_root,
            "env_allowlist": list(self.env_allowlist),
            "extra_env_keys": sorted(self.extra_env),
            "allow_secret_env": self.allow_secret_env,
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "file_size_bytes": self.file_size_bytes,
            "max_open_files": self.max_open_files,
            "max_processes": self.max_processes,
            "backend": self.backend,
            "image": self.image,
            "network_mode": self.network_mode,
            "allow_host_network": self.allow_host_network,
            "container_user": self.container_user,
            "workspace_writable": self.workspace_writable,
            "tmpfs_size_mb": self.tmpfs_size_mb,
            "cpus": self.cpus,
            "vm_command": list(self.vm_command),
            "container_runtime_path": self.container_runtime_path,
            "rlimits_supported": resource is not None,
            "job_objects_supported": _win_job_objects_supported(),
            "backends_available": detect_isolation_backends(),
        }


@dataclass
class SandboxResult:
    argv: List[str]
    decision: str = "planned"  # one of DECISIONS
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    duration: float = 0.0
    cwd: str = ""
    reason: str = ""
    env_keys: List[str] = field(default_factory=list)
    env_dropped: List[str] = field(default_factory=list)
    backend: str = "host"
    wrapped_argv: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.decision == "executed" and self.exit_code == 0

    @property
    def dry_run(self) -> bool:
        return self.decision == "planned"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "argv": _redact_argv(self.argv), "decision": self.decision,
            "exit_code": self.exit_code, "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "duration": round(self.duration, 3), "cwd": self.cwd,
            "reason": self.reason, "env_keys": list(self.env_keys),
            "env_dropped": list(self.env_dropped),
            "backend": self.backend,
            "wrapped_argv": _redact_argv(self.wrapped_argv),
        }


class Sandbox:
    """Policy fence around local process execution.  Dry-run by default."""

    def __init__(self, policy: Optional[SandboxPolicy] = None, *,
                 dry_run: bool = True, audit_path: str = "",
                 kill_switch: Any = None,
                 clock: Optional[Callable[[], float]] = None) -> None:
        self.policy = policy or SandboxPolicy()
        self.dry_run = bool(dry_run)
        self.audit_path = str(audit_path or "")
        self.kill_switch = kill_switch
        self._clock = clock or time.time
        self.audit: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    # -- policy checks (pure, no spawn) ------------------------------------

    def _resolve_program(self, program: str) -> Optional[str]:
        if os.path.sep in program or (os.path.altsep and os.path.altsep in program):
            path = Path(program).expanduser()
            return str(path.resolve()) if path.exists() else None
        found = shutil.which(program)
        return str(Path(found).resolve()) if found else None

    def check_program(self, program: str) -> Tuple[bool, str]:
        """(allowed, reason) for one program name/path against the allowlist."""
        program = str(program or "").strip()
        if not program or "\x00" in program:
            return False, "empty or invalid program"
        if not self.policy.allowlist:
            return False, "sandbox allowlist is empty (deny all)"
        resolved = self._resolve_program(program) if self.policy.backend == "host" else None
        base = os.path.basename(program)
        is_nt = os.name == "nt" and self.policy.backend == "host"
        base_norm = base.lower() if is_nt else base
        base_stem = (base_norm[:-4] if (is_nt and base_norm.endswith(".exe"))
                     else base_norm)
        for entry in self.policy.allowlist:
            has_sep = os.path.sep in entry or (os.path.altsep and os.path.altsep in entry) or "/" in entry
            if has_sep:
                if self.policy.backend != "host":
                    if program == entry:
                        return True, ""
                    continue
                entry_resolved = str(Path(entry).expanduser().resolve())
                if resolved is not None:
                    if is_nt:
                        if resolved.lower() == entry_resolved.lower():
                            return True, ""
                    elif resolved == entry_resolved:
                        return True, ""
            elif is_nt:
                entry_norm = entry.lower()
                if entry_norm == base_norm or entry_norm == base_stem:
                    return True, ""
                if entry_norm.endswith(".exe") and entry_norm[:-4] == base_stem:
                    return True, ""
            elif entry == base:
                return True, ""
        return False, f"program not in sandbox allowlist: {base}"

    def resolve_cwd(self, cwd: str = "") -> Tuple[Optional[str], str]:
        """(resolved cwd or None, reason).  Enforces the jail when set."""
        jail = self.policy.jail_root
        jail_resolved = Path(jail).expanduser().resolve() if jail else None
        if cwd:
            target = Path(cwd).expanduser()
            if not target.is_absolute() and jail_resolved is not None:
                target = jail_resolved / target
            target = target.resolve()
        elif jail_resolved is not None:
            target = jail_resolved
        else:
            return None, ""  # inherit caller cwd
        if jail_resolved is not None:
            if target != jail_resolved and jail_resolved not in target.parents:
                return None, f"cwd escapes sandbox jail: {target}"
        if not target.is_dir():
            return None, f"cwd does not exist: {target}"
        return str(target), ""

    def scrub_env(self, env: Optional[Mapping[str, str]] = None
                  ) -> Tuple[Dict[str, str], List[str]]:
        """Build the child environment; returns (env, dropped key names).

        Inherits only allowlisted keys from ``os.environ``, then applies
        policy ``extra_env`` and caller ``env`` -- the latter two only
        for keys that are allowlisted or declared in ``extra_env``.
        Secret-looking keys are dropped unless ``allow_secret_env``.
        """
        allow = set(self.policy.env_allowlist) | set(self.policy.extra_env)
        dropped: List[str] = []

        def _accept(key: str) -> bool:
            if key not in allow:
                dropped.append(key)
                return False
            if not self.policy.allow_secret_env and _SECRET_KEY_RE.search(key):
                dropped.append(key)
                return False
            return True

        out: Dict[str, str] = {}
        for key in self.policy.env_allowlist:
            if key in os.environ and _accept(key):
                out[key] = os.environ[key]
        for source in (self.policy.extra_env, dict(env or {})):
            for key, value in source.items():
                if _accept(str(key)):
                    out[str(key)] = str(value)
        out.setdefault("PATH", os.defpath)
        return out, sorted(set(dropped))

    def check_backend(self) -> Tuple[bool, str]:
        """Validate isolation backend configuration (pure, never spawns)."""
        p = self.policy
        if p.backend == "host":
            return True, ""
        if p.backend in ("docker", "podman"):
            if not p.image or p.image.startswith("-") or any(
                    ch.isspace() or ch == "\x00" for ch in p.image):
                return False, f"{p.backend} backend requires a valid non-flag image name"
            if not p.network_mode or p.network_mode.startswith("-") or any(
                    ch.isspace() or ch == "\x00" for ch in p.network_mode):
                return False, f"invalid network_mode: {p.network_mode!r}"
            if p.network_mode == "host" and not p.allow_host_network:
                return False, "network_mode='host' denied unless allow_host_network=True"
            if p.container_user and (
                    p.container_user.startswith("-")
                    or any(ch.isspace() or ch == "\x00" for ch in p.container_user)):
                return False, f"invalid container_user: {p.container_user!r}"
            return True, ""
        if p.backend == "vm":
            if not p.vm_command or not p.vm_command[0].strip() or any(
                    "\x00" in part for part in p.vm_command):
                return False, "vm backend requires a non-empty vm_command runner prefix"
            return True, ""
        return False, f"unsupported sandbox backend: {p.backend}"

    def build_command(self, argv: Sequence[str], *, cwd: str = "",
                      env: Optional[Mapping[str, str]] = None
                      ) -> Tuple[Optional[List[str]], str]:
        """Build the final argv for the configured isolation backend."""
        argv = [str(a) for a in (argv or [])]
        ok, reason = self.check_backend()
        if not ok:
            return None, reason
        p = self.policy
        if p.backend == "host":
            return list(argv), ""
        if p.backend == "vm":
            return list(p.vm_command) + ["--"] + list(argv), ""

        # docker / podman hardened container command
        runtime = p.container_runtime_path or p.backend
        cmd: List[str] = [
            runtime, "run", "--rm", "-i",
            "--network", p.network_mode,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", f"/tmp:rw,noexec,nosuid,size={int(p.tmpfs_size_mb)}m",
            "--pids-limit", str(int(p.max_processes or _DEFAULT_PIDS_LIMIT)),
        ]
        if p.container_user:
            cmd.extend(["--user", p.container_user])
        if p.memory_bytes is not None:
            cmd.extend(["--memory", str(int(p.memory_bytes)),
                        "--memory-swap", str(int(p.memory_bytes))])
        if p.cpus is not None:
            cmd.extend(["--cpus", str(float(p.cpus))])
        resolved_cwd, cwd_reason = self.resolve_cwd(cwd)
        if cwd_reason:
            return None, cwd_reason
        if resolved_cwd:
            mode = "rw" if p.workspace_writable else "ro"
            cmd.extend(["-v", f"{resolved_cwd}:/work:{mode}", "-w", "/work"])
        # Forward only scrubbed non-host-OS env vars into the container so the
        # host's Windows/POSIX PATH never breaks the container's own PATH.
        for key in sorted(env or {}):
            if key.upper() in _HOST_OS_ENV_KEYS and key not in p.extra_env:
                continue
            cmd.extend(["-e", f"{key}={env[key]}"])  # type: ignore[index]
        cmd.append(p.image)
        cmd.extend(argv)
        return cmd, ""

    def check(self, argv: Sequence[str], cwd: str = "") -> Tuple[bool, str]:
        """Pure pre-flight: would this argv be allowed to spawn?"""
        argv = [str(a) for a in (argv or [])]
        if not argv:
            return False, "empty argv"
        if any("\x00" in a for a in argv):
            return False, "argv contains NUL byte"
        ok, reason = self.check_backend()
        if not ok:
            return False, reason
        ok, reason = self.check_program(argv[0])
        if not ok:
            return False, reason
        _, reason = self.resolve_cwd(cwd)
        if reason:
            return False, reason
        if self.kill_switch is not None and getattr(self.kill_switch, "engaged", False):
            return False, "kill switch engaged"
        return True, ""

    def check_or_raise(self, argv: Sequence[str], cwd: str = "") -> None:
        ok, reason = self.check(argv, cwd)
        if not ok:
            raise SandboxDenied(reason)

    def check_shell_command(self, command: str) -> Tuple[bool, str]:
        """Gate a shell-session command string against the allowlist.

        Every ``;``/``&&``/``||``/``|`` segment's program must be
        allowlisted, and constructs that defeat a per-program check
        (redirection, substitution, backgrounding) are denied outright.
        This is deliberately stricter than a real shell: it is a fence
        for an operator session, not a shell parser.
        """
        import shlex

        text = str(command or "").strip()
        if not text:
            return False, "empty command"
        if _SHELL_ESCAPE_RE.search(text):
            return False, "shell redirection/substitution/backgrounding denied by sandbox"
        segments = re.split(r"&&|\|\||;|\|", text)
        for segment in segments:
            segment = segment.strip()
            if not segment:
                continue
            try:
                tokens = shlex.split(segment)
            except ValueError as exc:
                return False, f"unparseable shell segment: {exc}"
            # Skip leading VAR=value assignments when finding the program.
            while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
                tokens = tokens[1:]
            if not tokens:
                continue
            ok, reason = self.check_program(tokens[0])
            if not ok:
                return False, reason
        return True, ""

    # -- audit --------------------------------------------------------------

    def _audit(self, result: SandboxResult) -> None:
        entry = {"at": _now(), **result.to_dict()}
        # stdout/stderr can be large; the audit keeps a bounded excerpt.
        entry["stdout"] = entry["stdout"][:2000]
        entry["stderr"] = entry["stderr"][:2000]
        with self._lock:
            self.audit.append(entry)
            if self.audit_path:
                try:
                    parent = os.path.dirname(os.path.abspath(self.audit_path))
                    os.makedirs(parent, exist_ok=True)
                    with open(self.audit_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, default=str) + "\n")
                except OSError:
                    pass

    # -- execution ------------------------------------------------------------

    def _preexec(self) -> Optional[Callable[[], None]]:
        """POSIX rlimit applier for the child, or None when unsupported."""
        if resource is None or os.name != "posix":
            return None
        caps: List[Tuple[int, int]] = []
        p = self.policy
        pairs = (
            ("RLIMIT_CPU", p.cpu_seconds),
            ("RLIMIT_AS", p.memory_bytes),
            ("RLIMIT_FSIZE", p.file_size_bytes),
            ("RLIMIT_NOFILE", p.max_open_files),
            ("RLIMIT_NPROC", p.max_processes),
        )
        for name, value in pairs:
            if value is not None and hasattr(resource, name):
                caps.append((getattr(resource, name), int(value)))
        if not caps:
            return None

        def _apply() -> None:  # runs in the child after fork
            for res, value in caps:
                try:
                    soft, hard = resource.getrlimit(res)
                    new_hard = value if hard == resource.RLIM_INFINITY else min(hard, value)
                    resource.setrlimit(res, (min(value, new_hard), new_hard))
                except (ValueError, OSError):
                    pass

        return _apply

    def popen_kwargs(self, cwd: str = "",
                     env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        """Subprocess kwargs (scrubbed env, jailed cwd, rlimits) for callers
        that manage their own process, e.g. the live-redteam local shell.
        Raises SandboxDenied when the cwd escapes the jail."""
        resolved, reason = self.resolve_cwd(cwd)
        if reason:
            raise SandboxDenied(reason)
        child_env, _ = self.scrub_env(env)
        kwargs: Dict[str, Any] = {"env": child_env}
        if resolved:
            kwargs["cwd"] = resolved
        preexec = self._preexec()
        if preexec is not None:
            kwargs["preexec_fn"] = preexec
        if os.name == "posix":
            kwargs["start_new_session"] = True
        return kwargs

    def run(self, argv: Sequence[str], *, cwd: str = "",
            env: Optional[Mapping[str, str]] = None,
            timeout: Optional[float] = None,
            execute: Optional[bool] = None,
            stdin_data: Optional[bytes] = None) -> SandboxResult:
        """Plan (dry-run default) or execute one argv command.

        ``execute=None`` follows the sandbox's ``dry_run`` flag; pass
        ``execute=True`` to spawn from a dry-run sandbox, or
        ``execute=False`` to force a plan from a live one.  Denials and
        timeouts are returned as results, not raised.
        """
        argv = [str(a) for a in (argv or [])]
        child_env, dropped = self.scrub_env(env)
        resolved_cwd, cwd_reason = self.resolve_cwd(cwd)
        result = SandboxResult(argv=argv, cwd=resolved_cwd or "",
                               env_keys=sorted(child_env),
                               env_dropped=dropped,
                               backend=self.policy.backend)
        ok, reason = self.check(argv, cwd)
        if not ok:
            result.decision, result.reason = "denied", reason or cwd_reason
            self._audit(result)
            return result
        wrapped_argv, build_reason = self.build_command(
            argv, cwd=cwd, env=child_env)
        if wrapped_argv is None:
            result.decision, result.reason = "denied", build_reason
            self._audit(result)
            return result
        result.wrapped_argv = list(wrapped_argv)
        should_execute = (not self.dry_run) if execute is None else bool(execute)
        if not should_execute:
            result.decision, result.reason = "planned", "dry-run (not executed)"
            self._audit(result)
            return result
        if self.policy.backend != "host":
            if self._resolve_program(wrapped_argv[0]) is None:
                result.decision = "denied"
                result.reason = (
                    f"isolation runtime not found for backend "
                    f"{self.policy.backend!r}: {wrapped_argv[0]}")
                self._audit(result)
                return result
        if self.kill_switch is not None:
            check = getattr(self.kill_switch, "check", None)
            try:
                if callable(check):
                    check("sandbox_run")
            except Exception as exc:  # KillSwitchEngaged or duck-typed twin
                result.decision, result.reason = "denied", f"kill switch: {exc}"
                self._audit(result)
                return result

        limit = float(timeout) if timeout is not None else self.policy.timeout_seconds
        if limit <= 0:
            result.decision, result.reason = "denied", "timeout must be positive"
            self._audit(result)
            return result
        started = self._clock()
        kwargs: Dict[str, Any] = {"env": child_env}
        if resolved_cwd:
            kwargs["cwd"] = resolved_cwd
        preexec = self._preexec()
        if preexec is not None:
            kwargs["preexec_fn"] = preexec
        if os.name == "posix":
            kwargs["start_new_session"] = True
        elif os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        job_handle: Optional[int] = _create_windows_job(self.policy) if os.name == "nt" else None
        try:
            proc = subprocess.Popen(
                wrapped_argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, **kwargs)
        except OSError as exc:
            _close_windows_job(job_handle)
            result.decision, result.reason = "failed", f"spawn failed: {exc}"
            result.duration = self._clock() - started
            self._audit(result)
            return result
        if job_handle is not None:
            _assign_windows_job(job_handle, proc)

        cap = self.policy.max_output_bytes
        buffers: Dict[str, Dict[str, Any]] = {
            "stdout": {"data": bytearray(), "truncated": False},
            "stderr": {"data": bytearray(), "truncated": False},
        }

        def _drain(stream: Any, slot: Dict[str, Any]) -> None:
            try:
                while True:
                    chunk = stream.read(8192)
                    if not chunk:
                        break
                    room = cap - len(slot["data"])
                    if room > 0:
                        slot["data"].extend(chunk[:room])
                    if len(chunk) > room:
                        slot["truncated"] = True
            except (OSError, ValueError):
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        def _feed_stdin() -> None:
            try:
                if stdin_data:
                    proc.stdin.write(stdin_data)  # type: ignore[union-attr]
            except (OSError, ValueError):
                pass
            finally:
                try:
                    proc.stdin.close()  # type: ignore[union-attr]
                except Exception:
                    pass

        readers = [
            threading.Thread(target=_drain, args=(proc.stdout, buffers["stdout"]),
                             daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, buffers["stderr"]),
                             daemon=True),
        ]
        for reader in readers:
            reader.start()
        stdin_thread: Optional[threading.Thread] = None
        if stdin_data:
            stdin_thread = threading.Thread(target=_feed_stdin, daemon=True)
            stdin_thread.start()
        else:
            try:
                proc.stdin.close()  # type: ignore[union-attr]
            except Exception:
                pass
        timed_out = False
        try:
            proc.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for reader in readers:
            reader.join(timeout=2)
        if stdin_thread is not None:
            stdin_thread.join(timeout=1)
        _close_windows_job(job_handle)
        result.duration = self._clock() - started
        result.stdout = bytes(buffers["stdout"]["data"]).decode("utf-8", "replace")
        result.stderr = bytes(buffers["stderr"]["data"]).decode("utf-8", "replace")
        result.stdout_truncated = bool(buffers["stdout"]["truncated"])
        result.stderr_truncated = bool(buffers["stderr"]["truncated"])
        if timed_out:
            result.decision = "timeout"
            result.exit_code = None
            result.reason = f"exceeded timeout {limit}s; process group killed"
        else:
            result.decision = "executed"
            result.exit_code = proc.returncode
        self._audit(result)
        return result

    @staticmethod
    def _kill_group(proc: "subprocess.Popen[bytes]") -> None:
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
        elif os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
                if proc.poll() is not None:
                    return
            except Exception:
                pass
        try:
            proc.kill()
        except Exception:
            pass
