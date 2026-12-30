"""Universal toolkit lanes: red-team simulation, audit, network posture.

Proof is a feature, not a limiter.  Findings carry a *tier* orthogonal to
confidence:

* ``proof-gated``       -- VERIFIED claims must pass the receipt gate
* ``observed``          -- seen in provided data / traffic, no proof claim
* ``simulated``         -- produced by a local simulation (beacon, evasion,
                           lateral path); never presented as live proof
* ``operator-confirmed``-- a human operator attests it; recorded with name

The proof gate applies only where a proof-gated VERIFIED claim is made.
Other tiers are reported as what they are and are never downgraded,
blocked, or hidden for lacking proof.

Safety rails for the opt-in lanes: explicit ``--redteam`` plus
``--authorized`` plus the state-changing approval gate, an audit log of
every action, and a kill switch (file or flag) checked before each step.
All analysis runs on operator-provided data (snapshots, graphs, logs,
fixtures) or loopback; nothing here reaches out to third parties.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import Finding, ScanResult, Severity

MODES = ("scanner", "redteam", "audit", "simulate")
TIERS = ("proof-gated", "observed", "simulated", "operator-confirmed")


def _direct_open(req: Any, timeout: float = 5.0) -> Any:
    """urlopen bypassing environment proxies (loopback/fixture traffic)."""
    from .http_budget import acquire_budget
    acquire_budget("universal")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(req, timeout=timeout)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_tier(value: Any, confidence: str = "") -> str:
    tier = str(getattr(value, "value", value) or "").strip().lower().replace("_", "-")
    aliases = {"proof": "proof-gated", "verified": "proof-gated",
               "operator": "operator-confirmed", "confirmed": "operator-confirmed",
               "simulation": "simulated", "observation": "observed"}
    tier = aliases.get(tier, tier)
    if tier in TIERS:
        return tier
    return "proof-gated" if str(confidence).upper() == "VERIFIED" else "observed"


# ---------------------------------------------------------------------------
# Audit log + kill switch
# ---------------------------------------------------------------------------

class KillSwitch:
    """Operator kill switch: flag, file, or environment variable."""

    def __init__(self, path: str = "", engaged: bool = False) -> None:
        self.path = str(path or "")
        self._engaged = bool(engaged)

    def engage(self) -> None:
        self._engaged = True

    @property
    def engaged(self) -> bool:
        if self._engaged:
            return True
        if os.environ.get("WEBRIPPER_KILL_SWITCH"):
            return True
        return bool(self.path and os.path.exists(self.path))

    def check(self, action: str = "") -> None:
        if self.engaged:
            raise KillSwitchEngaged(action or "action")


class KillSwitchEngaged(RuntimeError):
    pass


@dataclass
class AuditLog:
    """Append-only record of every universal-lane action."""
    entries: List[Dict[str, Any]] = field(default_factory=list)
    path: str = ""

    def record(self, action: str, *, mode: str = "", target: str = "",
               decision: str = "executed", detail: str = "",
               decider: str = "operator") -> Dict[str, Any]:
        entry = {"at": _now(), "action": action, "mode": mode,
                 "target": target, "decision": decision,
                 "detail": detail, "decider": decider}
        self.entries.append(entry)
        if self.path:
            try:
                parent = os.path.dirname(os.path.abspath(self.path))
                os.makedirs(parent, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, default=str) + "\n")
            except OSError:
                pass
        return entry

    def to_dict(self) -> Dict[str, Any]:
        return {"entries": list(self.entries), "count": len(self.entries)}


@dataclass
class UniversalContext:
    mode: str = "scanner"
    redteam: bool = False
    authorized: bool = False
    scope: List[str] = field(default_factory=list)
    audit: AuditLog = field(default_factory=AuditLog)
    kill_switch: KillSwitch = field(default_factory=KillSwitch)
    approval_gate: Any = None
    decider: str = "operator"

    def __post_init__(self) -> None:
        self.mode = str(self.mode or "scanner").lower()
        if self.mode not in MODES:
            raise ValueError(f"Unknown mode {self.mode!r}; expected {MODES}")
        if self.mode == "redteam":
            self.redteam = True

    def require_redteam(self, action: str) -> None:
        """Gate for red-team lanes: opt-in + authorized + approval + kill."""
        self.kill_switch.check(action)
        if not self.redteam:
            self.audit.record(action, mode=self.mode, decision="denied",
                              detail="--redteam not given", decider=self.decider)
            raise PermissionError(f"{action}: red-team lane requires --redteam")
        if not self.authorized:
            self.audit.record(action, mode=self.mode, decision="denied",
                              detail="--authorized not given", decider=self.decider)
            raise PermissionError(f"{action}: red-team lane requires --authorized")
        if self.approval_gate is not None:
            if not self.approval_gate.check(action, "state-changing"):
                self.audit.record(action, mode=self.mode, decision="denied",
                                  detail="state-changing approval denied",
                                  decider=self.decider)
                raise PermissionError(
                    f"{action}: state-changing approval gate denied")
        self.audit.record(action, mode=self.mode, decision="approved",
                          decider=self.decider)

    def in_scope(self, target: str) -> bool:
        if not self.scope:
            return True
        host = urllib.parse.urlparse(
            target if "://" in target else f"//{target}").hostname or target
        return any(host == s or host.endswith("." + s.lstrip("*."))
                   for s in self.scope)


def _finding(sev: Severity, category: str, title: str, description: str,
             *, tier: str, confidence: str = "POSSIBLE", evidence: str = "",
             url: str = "", file_path: str = "", remediation: str = "",
             **meta: Any) -> Finding:
    metadata = {"tier": tier, "mode_lane": category}
    metadata.update(meta)
    return Finding(severity=sev, category=category, title=title,
                   description=description, evidence=evidence, url=url,
                   file_path=file_path, remediation=remediation,
                   confidence=confidence, metadata=metadata, tier=tier)


def _redact(value: str) -> str:
    value = str(value or "")
    if len(value) <= 4:
        return "***"
    digest = hashlib.sha256(value.encode()).hexdigest()[:8]
    return f"{value[:2]}***[sha256:{digest} len={len(value)}]"


# ---------------------------------------------------------------------------
# 1. Post-exploitation simulation over provided data
# ---------------------------------------------------------------------------

_PERSISTENCE_PATTERNS = [
    (r"(^|/)\.bashrc$|(^|/)\.zshrc$|(^|/)\.profile$|(^|/)\.bash_profile$",
     "shell startup file"),
    (r"(^|/)crontab$|/cron\.(d|daily|hourly|weekly|monthly)/|/spool/cron/",
     "cron schedule"),
    (r"/\.config/systemd/user/|/etc/systemd/system/.*\.service$",
     "systemd service"),
    (r"/\.config/autostart/.*\.desktop$", "desktop autostart entry"),
    (r"(^|/)\.ssh/authorized_keys$", "SSH authorized_keys"),
    (r"CurrentVersion\\Run(Once)?\\|\\RunOnce\\|Startup\\",
     "Windows Run key / Startup folder"),
    (r"/Library/Launch(Agents|Daemons)/.*\.plist$", "macOS launch agent/daemon"),
    (r"(^|/)\.git/hooks/(?!.*\.sample$)", "git hook"),
]

_CREDENTIAL_PATTERNS = [
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "private key"),
    (r"(?i)\b(password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"]{4,})", "password assignment"),
    (r"(?i)\b(api[_-]?key|secret|token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", "api key / secret"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key id"),
    (r"\bASIA[0-9A-Z]{16}\b", "AWS temporary access key id"),
    (r"(?i)aws_secret_access_key\s*[:=]\s*(\S{20,})", "AWS secret access key"),
    (r"(?i)(?:[?&=\s]|^)sv=20\d{2}-\d{2}-\d{2}[^\s'\"<>]*sig=([A-Za-z0-9%+/=_-]{10,})", "Azure SAS token"),
    (r"gh[pousr]_[A-Za-z0-9_]{20,}", "GitHub token"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"(?i)(mongodb|postgres|mysql|redis|amqp)://[^:\s/]+:([^@\s/]+)@",
     "database URL with password"),
]

_PRIVESC_RULES = [
    ("sudo_nopasswd", r"(?i)NOPASSWD\s*:", Severity.HIGH,
     "Passwordless sudo rule"),
    ("sudo_all", r"(?m)^\s*\S+\s+ALL\s*=\s*\(ALL(?::ALL)?\)\s+ALL",
     Severity.HIGH, "Unrestricted sudo rule"),
    ("world_writable", r"world[-_ ]writable|mode\s*[:=]?\s*0?777|chmod\s+777",
     Severity.MEDIUM, "World-writable file or directory"),
    ("suid", r"\bsuid\b|setuid|mode\s*[:=]?\s*[42]755|-rwsr",
     Severity.MEDIUM, "SUID / setuid binary"),
    ("capabilities", r"cap_(setuid|sys_admin|dac_override|net_raw)",
     Severity.MEDIUM, "Dangerous Linux capability"),
    ("docker_socket", r"/var/run/docker\.sock|docker\.sock.*(666|777|world)",
     Severity.HIGH, "Accessible Docker socket"),
    ("unquoted_service_path", r"(?i)unquoted service path|ImagePath[^\"\n]*\s[^\"\n]*\.exe",
     Severity.MEDIUM, "Unquoted Windows service path"),
    ("always_install_elevated", r"(?i)AlwaysInstallElevated\s*[:=]\s*1",
     Severity.HIGH, "AlwaysInstallElevated enabled"),
]


def _walk_snapshot(root: str, max_files: int = 5000,
                   max_bytes: int = 262144) -> Iterable[Tuple[str, str]]:
    """Yield (relative path, text) from a provided filesystem snapshot."""
    base = Path(root)
    if base.is_file():
        try:
            yield base.name, base.read_text(errors="ignore")[:max_bytes]
        except OSError:
            return
        return
    count = 0
    for path in sorted(base.rglob("*")):
        if count >= max_files:
            return
        if not path.is_file() or path.is_symlink():
            continue
        count += 1
        try:
            if path.stat().st_size > max_bytes:
                yield str(path.relative_to(base)), ""
                continue
            yield str(path.relative_to(base)), \
                path.read_text(errors="ignore")[:max_bytes]
        except OSError:
            continue


def inventory_access_context(context_data: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize provided session/host inventory (no live collection)."""
    data = context_data or {}
    hosts = data.get("hosts") or data.get("sessions") or []
    if isinstance(hosts, dict):
        hosts = [dict(v, name=k) if isinstance(v, dict) else {"name": k}
                 for k, v in hosts.items()]
    normalized = []
    for host in hosts:
        if not isinstance(host, dict):
            host = {"name": str(host)}
        normalized.append({
            "name": str(host.get("name") or host.get("host") or "unknown"),
            "os": str(host.get("os") or ""),
            "user": str(host.get("user") or host.get("username") or ""),
            "privilege": str(host.get("privilege") or host.get("level") or ""),
            "ips": [str(i) for i in (host.get("ips") or host.get("ip") or [])]
                   if isinstance(host.get("ips") or host.get("ip"), list)
                   else [str(host.get("ip"))] if host.get("ip") else [],
            "services": [str(s) for s in (host.get("services") or [])],
        })
    return {"hosts": normalized, "host_count": len(normalized),
            "privileged": [h["name"] for h in normalized
                           if h["privilege"].lower() in
                           ("root", "admin", "administrator", "system", "high")]}


def analyze_post_exploitation(
    ctx: UniversalContext,
    *,
    snapshot_dir: str = "",
    access_context: Optional[Dict[str, Any]] = None,
    network_graph: Optional[Dict[str, Any]] = None,
) -> ScanResult:
    """Simulated post-exploitation analysis over provided data only."""
    ctx.require_redteam("post_exploitation_simulation")
    started = time.time()
    findings: List[Finding] = []
    inventory = inventory_access_context(access_context or {})
    if inventory["host_count"]:
        findings.append(_finding(
            Severity.INFO, "redteam", "Access-context inventory",
            f"{inventory['host_count']} host/session record(s) provided; "
            f"privileged: {', '.join(inventory['privileged']) or 'none'}.",
            tier="simulated", confidence="INFO",
            evidence=json.dumps(inventory, default=str)[:2000],
            inventory=inventory))

    files = list(_walk_snapshot(snapshot_dir)) if snapshot_dir else []
    for rel, text in files:
        ctx.kill_switch.check("post_exploitation_simulation")
        posix = rel.replace("\\", "/")
        for pattern, label in _PERSISTENCE_PATTERNS:
            if re.search(pattern, posix) or re.search(pattern, rel):
                findings.append(_finding(
                    Severity.MEDIUM, "redteam",
                    f"Persistence location present: {label}",
                    "Common persistence location exists in the provided "
                    "snapshot; review whether its contents are expected.",
                    tier="observed", confidence="LIKELY",
                    evidence=rel, file_path=rel,
                    persistence_type=label))
                break
        if not text:
            continue
        for rule_id, pattern, sev, label in _PRIVESC_RULES:
            match = re.search(pattern, text)
            if match:
                findings.append(_finding(
                    sev, "redteam", f"Privilege-escalation surface: {label}",
                    "Configuration in the provided snapshot grants a "
                    "privilege-escalation path if reachable by a lower-"
                    "privileged principal.",
                    tier="observed", confidence="LIKELY",
                    evidence=match.group(0)[:200], file_path=rel,
                    rule=rule_id))
        for pattern, label in _CREDENTIAL_PATTERNS:
            for match in re.finditer(pattern, text):
                secret = match.group(match.lastindex) if match.lastindex \
                    else match.group(0)
                findings.append(_finding(
                    Severity.HIGH, "redteam",
                    f"Credential material in provided files: {label}",
                    "Credential material found during credential-access "
                    "audit of provided files; value redacted.",
                    tier="observed", confidence="LIKELY",
                    evidence=f"{label}: {_redact(secret)}", file_path=rel,
                    credential_type=label))

    paths = lateral_movement_paths(network_graph or {})
    for path in paths:
        findings.append(_finding(
            Severity.MEDIUM, "redteam", "Lateral-movement path (simulated)",
            "Reachable path through the provided network graph from an "
            "entry node to a high-value node.",
            tier="simulated", confidence="POSSIBLE",
            evidence=" -> ".join(path), path=path))

    ctx.audit.record("post_exploitation_simulation", mode=ctx.mode,
                     detail=f"{len(findings)} finding(s), {len(files)} file(s)",
                     decider=ctx.decider)
    return ScanResult(
        scanner_name="redteam_post_exploitation",
        description="Post-exploitation simulation over provided data",
        scan_time=time.time() - started, findings=findings,
        metadata={"tier": "simulated", "inventory": inventory,
                  "files_examined": len(files),
                  "lateral_paths": paths})


def lateral_movement_paths(graph: Dict[str, Any],
                           max_paths: int = 25) -> List[List[str]]:
    """BFS paths entry -> high-value over a provided network graph."""
    nodes = graph.get("nodes") or {}
    edges = graph.get("edges") or []
    adjacency: Dict[str, List[str]] = {}
    for edge in edges:
        if isinstance(edge, dict):
            src, dst = str(edge.get("from", "")), str(edge.get("to", ""))
        elif isinstance(edge, (list, tuple)) and len(edge) >= 2:
            src, dst = str(edge[0]), str(edge[1])
        else:
            continue
        if src and dst:
            adjacency.setdefault(src, []).append(dst)
            if graph.get("undirected"):
                adjacency.setdefault(dst, []).append(src)
    entries = [str(n) for n in (graph.get("entries") or [])] or \
        [name for name, meta in nodes.items()
         if isinstance(meta, dict) and meta.get("entry")]
    targets = {str(n) for n in (graph.get("targets") or [])} or \
        {name for name, meta in nodes.items()
         if isinstance(meta, dict) and
         (meta.get("high_value") or meta.get("target"))}
    paths: List[List[str]] = []
    for entry in entries:
        queue: deque = deque([[entry]])
        seen = {entry}
        while queue and len(paths) < max_paths:
            path = queue.popleft()
            node = path[-1]
            if node in targets and len(path) > 1:
                paths.append(path)
                continue
            for nxt in adjacency.get(node, []):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(path + [nxt])
    return paths


# ---------------------------------------------------------------------------
# 2. C2 simulation: loopback beacon + detection validation
# ---------------------------------------------------------------------------

@dataclass
class BeaconSimulator:
    """Loopback-only beacon: emits periodic check-ins to a local listener
    so detection rules can be validated.  Refuses non-loopback binds
    unless the operator explicitly overrides in code (never via CLI)."""
    interval: float = 0.05
    jitter: float = 0.0
    count: int = 5
    host: str = "127.0.0.1"
    allow_non_loopback: bool = False
    user_agent: str = "WebRipper-BeaconSim/1.0"
    received: List[Dict[str, Any]] = field(default_factory=list)

    def _check_bind(self) -> None:
        try:
            ip = ipaddress.ip_address(self.host)
            loopback = ip.is_loopback
        except ValueError:
            loopback = self.host in ("localhost",)
        if not loopback and not self.allow_non_loopback:
            raise PermissionError(
                f"beacon simulator binds loopback only (got {self.host})")

    def run(self, ctx: Optional[UniversalContext] = None) -> Dict[str, Any]:
        self._check_bind()
        if ctx is not None:
            ctx.require_redteam("c2_beacon_simulation")
        received = self.received
        ua = self.user_agent

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                received.append({"at": time.time(), "path": self.path,
                                 "user_agent": self.headers.get("User-Agent", "")})
                body = b'{"task":"none"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silence
                pass

        server = ThreadingHTTPServer((self.host, 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sent = 0
        try:
            for i in range(max(1, self.count)):
                if ctx is not None:
                    ctx.kill_switch.check("c2_beacon_simulation")
                req = urllib.request.Request(
                    f"http://{self.host}:{port}/beacon?seq={i}",
                    headers={"User-Agent": ua})
                with _direct_open(req, timeout=5) as resp:
                    resp.read()
                sent += 1
                if i + 1 < self.count:
                    delay = self.interval
                    if self.jitter:
                        delay *= 1.0 + self.jitter * ((i % 3) - 1)
                    time.sleep(max(0.0, delay))
        finally:
            server.shutdown()
            server.server_close()
        result = {"sent": sent, "received": len(received),
                  "host": self.host, "port": port,
                  "interval": self.interval, "jitter": self.jitter,
                  "events": list(received)}
        if ctx is not None:
            ctx.audit.record("c2_beacon_simulation", mode=ctx.mode,
                             target=f"{self.host}:{port}",
                             detail=f"{sent} beacon(s)", decider=ctx.decider)
        return result


def evaluate_beacon_detection(events: Sequence[Dict[str, Any]],
                              logs: Sequence[Any]) -> Dict[str, Any]:
    """Would provided logs/alerts catch this beacon pattern?

    Checks periodicity, repeated path/UA, and whether any log line
    mentions the beacon path, user agent, or a beacon/C2 alert keyword.
    """
    timestamps = sorted(float(e.get("at", 0)) for e in events if e.get("at"))
    intervals = [b - a for a, b in zip(timestamps, timestamps[1:])]
    periodic = False
    if len(intervals) >= 2:
        mean = sum(intervals) / len(intervals)
        if mean > 0:
            variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
            periodic = (variance ** 0.5) / mean < 0.35
    log_text = "\n".join(
        json.dumps(line, default=str) if not isinstance(line, str) else line
        for line in logs)
    paths = {str(e.get("path", "")).split("?")[0] for e in events}
    agents = {str(e.get("user_agent", "")) for e in events}
    hits = []
    for token in sorted(paths | agents):
        if token and token in log_text:
            hits.append(token)
    keyword_hit = bool(re.search(
        r"(?i)\b(beacon|c2|command[- ]and[- ]control|implant)\b", log_text))
    detected = bool(hits or keyword_hit)
    return {"events": len(events), "periodic": periodic,
            "mean_interval": (sum(intervals) / len(intervals)) if intervals else None,
            "log_hits": hits, "keyword_alert": keyword_hit,
            "detected": detected,
            "verdict": "detected" if detected else
                       "would-not-detect" if periodic else "inconclusive"}


def run_c2_simulation(ctx: UniversalContext, *,
                      logs: Optional[Sequence[Any]] = None,
                      count: int = 5, interval: float = 0.05,
                      jitter: float = 0.0) -> ScanResult:
    started = time.time()
    sim = BeaconSimulator(interval=interval, jitter=jitter, count=count)
    result = sim.run(ctx)
    detection = evaluate_beacon_detection(result["events"], logs or [])
    findings = [_finding(
        Severity.INFO, "simulate", "Loopback beacon simulation",
        f"Sent {result['sent']} loopback beacon(s); detection verdict: "
        f"{detection['verdict']}.",
        tier="simulated", confidence="INFO",
        evidence=json.dumps(detection, default=str),
        detection=detection)]
    if detection["verdict"] == "would-not-detect":
        findings.append(_finding(
            Severity.MEDIUM, "simulate",
            "Periodic beacon would not be detected by provided logs",
            "Beacon pattern is periodic but no provided log/alert "
            "mentions its path, user agent, or a C2 keyword.",
            tier="simulated", confidence="LIKELY",
            evidence=json.dumps(detection, default=str),
            detection=detection))
    return ScanResult(scanner_name="c2_simulation",
                      description="Loopback beacon + detection validation",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"tier": "simulated", "beacon": result,
                                "detection": detection})


# ---------------------------------------------------------------------------
# 3. Evasion testing lane (own fixtures / filters)
# ---------------------------------------------------------------------------

def evasion_variants(payload: str) -> List[Dict[str, str]]:
    """Encoding/obfuscation variants of a benign test payload."""
    variants = [
        ("plain", payload),
        ("url-encode", urllib.parse.quote(payload, safe="")),
        ("double-url-encode",
         urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")),
        ("html-entity", "".join(f"&#{ord(c)};" for c in payload)),
        ("unicode-escape", payload.encode("unicode_escape").decode()),
        ("case-swap", payload.swapcase()),
        ("comment-split", payload.replace(" ", "/**/")),
        ("tab-separator", payload.replace(" ", "\t")),
        ("newline-separator", payload.replace(" ", "\n")),
        ("null-byte", payload.replace(" ", "%00")),
        ("base64", base64.b64encode(payload.encode()).decode()),
        ("utf7-ish", payload.replace("<", "+ADw-").replace(">", "+AD4-")),
    ]
    seen, out = set(), []
    for name, value in variants:
        if value not in seen:
            seen.add(value)
            out.append({"name": name, "value": value})
    return out


def run_evasion_testing(
    ctx: UniversalContext,
    *,
    payload: str = "webripper-evasion-probe",
    filter_fn: Optional[Callable[[str], bool]] = None,
    target_url: str = "",
    param: str = "q",
    timeout: float = 5.0,
) -> ScanResult:
    """Measure block/pass rates of a filter (callable or own fixture URL).

    ``filter_fn(value) -> True`` means blocked.  With ``target_url`` the
    variants are sent to the operator's own fixture; HTTP 403/406/429 or
    a block marker counts as blocked.  Scope-checked when scope is set.
    """
    ctx.require_redteam("evasion_testing")
    started = time.time()
    if target_url and not ctx.in_scope(target_url):
        raise PermissionError(f"evasion target out of scope: {target_url}")
    results = []
    for variant in evasion_variants(payload):
        ctx.kill_switch.check("evasion_testing")
        blocked: Optional[bool] = None
        detail = ""
        if filter_fn is not None:
            blocked = bool(filter_fn(variant["value"]))
        elif target_url:
            sep = "&" if "?" in target_url else "?"
            url = (f"{target_url}{sep}{param}="
                   f"{urllib.parse.quote(variant['value'], safe='')}")
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "WebRipper-EvasionTest/1.0"})
                with _direct_open(req, timeout=timeout) as resp:
                    body = resp.read(4096).decode(errors="ignore")
                    blocked = resp.status in (403, 406, 429) or \
                        "blocked" in body.lower()
                    detail = f"HTTP {resp.status}"
            except urllib.error.HTTPError as exc:
                blocked = exc.code in (403, 406, 429)
                detail = f"HTTP {exc.code}"
            except Exception as exc:  # transport error != pass
                blocked = None
                detail = f"error: {exc}"
        results.append({**variant, "blocked": blocked, "detail": detail})
    decided = [r for r in results if r["blocked"] is not None]
    passed = [r for r in decided if not r["blocked"]]
    rate = (len(passed) / len(decided)) if decided else None
    findings = [_finding(
        Severity.MEDIUM if passed and decided and len(passed) < len(decided)
        else Severity.INFO,
        "redteam", "Filter evasion variant results (simulated)",
        f"{len(passed)}/{len(decided)} variant(s) passed the filter; "
        f"pass rate {rate if rate is None else round(rate, 3)}.",
        tier="simulated", confidence="LIKELY" if decided else "INFO",
        evidence=", ".join(f"{r['name']}={'blocked' if r['blocked'] else 'passed'}"
                           for r in decided),
        variants=results, pass_rate=rate)]
    ctx.audit.record("evasion_testing", mode=ctx.mode, target=target_url,
                     detail=f"pass_rate={rate}", decider=ctx.decider)
    return ScanResult(scanner_name="evasion_testing",
                      description="WAF/filter evasion variant measurement",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"tier": "simulated", "variants": results,
                                "pass_rate": rate})


# ---------------------------------------------------------------------------
# 4. Network lane: provided scan data / bounded local probes + posture
# ---------------------------------------------------------------------------

_SERVICE_RISK = {
    21: ("FTP", Severity.MEDIUM), 23: ("Telnet", Severity.HIGH),
    445: ("SMB", Severity.MEDIUM), 389: ("LDAP", Severity.MEDIUM),
    636: ("LDAPS", Severity.LOW), 88: ("Kerberos", Severity.LOW),
    3389: ("RDP", Severity.MEDIUM), 5900: ("VNC", Severity.MEDIUM),
    6379: ("Redis", Severity.HIGH), 27017: ("MongoDB", Severity.HIGH),
    9200: ("Elasticsearch", Severity.MEDIUM), 2375: ("Docker API", Severity.CRITICAL),
}


def analyze_network_data(ctx: UniversalContext,
                         scan_data: Dict[str, Any]) -> ScanResult:
    """Posture analysis over provided port/service scan data."""
    ctx.kill_switch.check("network_posture")
    started = time.time()
    findings: List[Finding] = []
    hosts = scan_data.get("hosts") or []
    if isinstance(hosts, dict):
        hosts = [dict(v, host=k) if isinstance(v, dict) else {"host": k}
                 for k, v in hosts.items()]
    for host in hosts:
        if not isinstance(host, dict):
            continue
        name = str(host.get("host") or host.get("name") or host.get("ip") or "")
        for port_entry in host.get("ports") or host.get("services") or []:
            if isinstance(port_entry, dict):
                port = int(port_entry.get("port") or 0)
                service = str(port_entry.get("service") or "")
                banner = str(port_entry.get("banner") or "")
                state = str(port_entry.get("state") or "open").lower()
            else:
                port, service, banner, state = int(port_entry), "", "", "open"
            if state not in ("open", "open|filtered"):
                continue
            label, sev = _SERVICE_RISK.get(port, (service or f"port {port}",
                                                  Severity.INFO))
            findings.append(_finding(
                sev, "network", f"Open service {label} on {name}:{port}",
                "Service exposed in provided scan data"
                + (f"; banner: {banner[:160]}" if banner else "."),
                tier="observed",
                confidence="LIKELY" if sev != Severity.INFO else "INFO",
                evidence=f"{name}:{port} {service} {banner}".strip(),
                host=name, port=port, service=service or label,
                banner=banner[:300]))
        findings.extend(_directory_posture_findings(name, host))
    ctx.audit.record("network_posture", mode=ctx.mode,
                     detail=f"{len(findings)} finding(s)",
                     decider=ctx.decider)
    return ScanResult(scanner_name="network_posture",
                      description="Network service + SMB/LDAP/Kerberos posture",
                      scan_time=time.time() - started, findings=findings,
                      metadata={"tier": "observed",
                                "hosts": len(hosts)})


def _directory_posture_findings(host: str,
                                data: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    smb = data.get("smb") or {}
    if isinstance(smb, dict) and smb:
        if smb.get("signing_required") is False:
            out.append(_finding(
                Severity.MEDIUM, "network", f"SMB signing not required on {host}",
                "Relay attacks are possible where signing is not required.",
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(smb, default=str)[:500], host=host))
        if str(smb.get("dialect") or "").upper() in ("SMBV1", "NT LM 0.12", "1"):
            out.append(_finding(
                Severity.HIGH, "network", f"SMBv1 enabled on {host}",
                "SMBv1 is obsolete and remotely exploitable in old builds.",
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(smb, default=str)[:500], host=host))
        if smb.get("null_session"):
            out.append(_finding(
                Severity.MEDIUM, "network", f"SMB null session allowed on {host}",
                "Unauthenticated enumeration is possible.",
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(smb, default=str)[:500], host=host))
    ldap = data.get("ldap") or {}
    if isinstance(ldap, dict) and ldap:
        if ldap.get("anonymous_bind"):
            out.append(_finding(
                Severity.MEDIUM, "network",
                f"LDAP anonymous bind allowed on {host}",
                "Directory data may be enumerable without credentials.",
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(ldap, default=str)[:500], host=host))
        if ldap.get("signing_required") is False or \
                ldap.get("channel_binding") is False:
            out.append(_finding(
                Severity.MEDIUM, "network",
                f"LDAP signing/channel binding not required on {host}",
                "Relay to LDAP is possible without signing/channel binding.",
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(ldap, default=str)[:500], host=host))
    kerb = data.get("kerberos") or {}
    if isinstance(kerb, dict) and kerb:
        if kerb.get("preauth_disabled_accounts"):
            out.append(_finding(
                Severity.HIGH, "network",
                f"Kerberos pre-auth disabled accounts on {host}",
                "AS-REP roastable accounts present in provided data: "
                + ", ".join(str(a) for a in
                            kerb["preauth_disabled_accounts"][:10]),
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(kerb, default=str)[:500], host=host))
        if kerb.get("rc4_enabled"):
            out.append(_finding(
                Severity.LOW, "network", f"Kerberos RC4 enabled on {host}",
                "RC4 tickets are weaker and enable Kerberoasting offline "
                "cracking at lower cost.",
                tier="observed", confidence="LIKELY",
                evidence=json.dumps(kerb, default=str)[:500], host=host))
        if kerb.get("spn_accounts"):
            out.append(_finding(
                Severity.LOW, "network",
                f"Kerberoastable SPN accounts on {host}",
                "Service accounts with SPNs in provided data: "
                + ", ".join(str(a) for a in kerb["spn_accounts"][:10]),
                tier="observed", confidence="POSSIBLE",
                evidence=json.dumps(kerb, default=str)[:500], host=host))
    return out


def probe_local_ports(ctx: UniversalContext, host: str,
                      ports: Sequence[int], timeout: float = 0.5,
                      max_ports: int = 256) -> Dict[str, Any]:
    """Bounded TCP connect probe; loopback/private only unless scoped."""
    ctx.kill_switch.check("network_probe")
    if len(ports) > max_ports:
        raise ValueError(f"port probe bounded to {max_ports} ports")
    try:
        ip = ipaddress.ip_address(host)
        local = ip.is_loopback or ip.is_private
    except ValueError:
        local = host in ("localhost",)
    if not local and not (ctx.scope and ctx.in_scope(host)):
        raise PermissionError(
            f"network probe target {host} is not loopback/private or in scope")
    if not ctx.authorized:
        raise PermissionError("network probe requires --authorized")
    open_ports = []
    for port in ports:
        ctx.kill_switch.check("network_probe")
        banner = ""
        try:
            with socket.create_connection((host, int(port)),
                                          timeout=timeout) as sock:
                sock.settimeout(timeout)
                try:
                    banner = sock.recv(256).decode(errors="ignore").strip()
                except OSError:
                    banner = ""
            open_ports.append({"port": int(port), "state": "open",
                               "banner": banner[:300]})
        except OSError:
            continue
    ctx.audit.record("network_probe", mode=ctx.mode, target=host,
                     detail=f"{len(open_ports)} open of {len(ports)}",
                     decider=ctx.decider)
    return {"hosts": [{"host": host, "ports": open_ports}]}


# ---------------------------------------------------------------------------
# Orchestration from settings / provided input file
# ---------------------------------------------------------------------------

def load_universal_input(path: str) -> Dict[str, Any]:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {}


def run_universal_lanes(settings: Any,
                        approval_gate: Any = None) -> Dict[str, Any]:
    """Run enabled universal lanes; returns report-ready dict.

    Never raises for lane-level denial: denials are recorded in the audit
    log and surfaced in ``denied`` so the operator sees the rail that
    stopped the lane instead of a crash.
    """
    mode = str(getattr(settings, "mode", "scanner") or "scanner").lower()
    redteam = bool(getattr(settings, "redteam", False)) or mode == "redteam"
    if mode == "scanner" and not redteam and \
            not getattr(settings, "universal_input_file", "") and \
            not getattr(settings, "snapshot_dir", "") and \
            not getattr(settings, "live_redteam", False) and \
            not getattr(settings, "live_cleanup", False):
        return {}
    ctx = UniversalContext(
        mode=mode, redteam=redteam,
        authorized=bool(getattr(settings, "authorized", False)),
        scope=[s.strip() for s in
               str(getattr(settings, "scope_hosts", "") or "").split(",")
               if s.strip()],
        audit=AuditLog(path=getattr(settings, "audit_log_path", "") or ""),
        kill_switch=KillSwitch(
            path=getattr(settings, "kill_switch_file", "") or "",
            engaged=bool(getattr(settings, "kill_switch", False))),
        approval_gate=approval_gate,
        decider=getattr(settings, "approval_decider", "operator") or "operator",
    )
    try:
        data = load_universal_input(
            getattr(settings, "universal_input_file", "") or "")
    except Exception as exc:
        data = {}
        ctx.audit.record("load_universal_input", mode=mode,
                         decision="denied", detail=str(exc),
                         decider=ctx.decider)
    results: List[ScanResult] = []
    denied: List[str] = []

    def _run(name: str, fn: Callable[[], ScanResult]) -> None:
        try:
            results.append(fn())
        except (PermissionError, KillSwitchEngaged, ValueError) as exc:
            denied.append(f"{name}: {exc}")

    if mode in ("redteam", "audit") or redteam:
        _run("post_exploitation", lambda: analyze_post_exploitation(
            ctx,
            snapshot_dir=getattr(settings, "snapshot_dir", "") or
            str(data.get("snapshot_dir") or ""),
            access_context=data.get("access_context") or {},
            network_graph=data.get("network_graph") or {}))
    if mode in ("redteam", "simulate") or redteam:
        _run("c2_simulation", lambda: run_c2_simulation(
            ctx, logs=data.get("logs") or [],
            count=int(getattr(settings, "beacon_count", 5) or 5),
            interval=float(getattr(settings, "beacon_interval", 0.05) or 0.05),
            jitter=float(getattr(settings, "beacon_jitter", 0.0) or 0.0)))
        _run("evasion_testing", lambda: run_evasion_testing(
            ctx,
            payload=str(getattr(settings, "evasion_payload", "") or
                        "webripper-evasion-probe"),
            target_url=getattr(settings, "evasion_target_url", "") or ""))
    if data.get("forensics"):
        # Provided-path analysis runs as the worker/CLI forensics scanner;
        # the universal lane handles the inline bundle only (no duplicates).
        def _forensics_lane() -> ScanResult:
            from .forensics import analyze_forensics
            return analyze_forensics(data.get("forensics") or {}).to_scan_result()
        _run("forensics", _forensics_lane)
    if data.get("iot_ot"):
        # Provided-path analysis runs as the worker/CLI iot_ot scanner;
        # the universal lane handles the inline bundle only.
        def _iot_ot_lane() -> ScanResult:
            from .iot_ot import analyze_iot_ot
            return analyze_iot_ot(data.get("iot_ot") or {}).to_scan_result()
        _run("iot_ot", _iot_ot_lane)
    if data.get("wireless"):
        def _wireless_lane() -> ScanResult:
            from .wireless import analyze_wireless
            return analyze_wireless(data.get("wireless") or {}).to_scan_result()
        _run("wireless", _wireless_lane)
    if data.get("web3") or data.get("blockchain"):
        # Provided-path analysis runs as the worker/CLI web3 scanner;
        # the universal lane handles the inline bundle only.
        def _web3_lane() -> ScanResult:
            from .web3 import analyze_web3
            return analyze_web3(data.get("web3") or
                                data.get("blockchain") or {}
                                ).to_scan_result()
        _run("web3", _web3_lane)
    if data.get("physical"):
        # Provided-path analysis runs as the worker/CLI physical scanner;
        # the universal lane handles the inline bundle only.
        def _physical_lane() -> ScanResult:
            from .physical import analyze_physical
            return analyze_physical(data.get("physical") or {}).to_scan_result()
        _run("physical", _physical_lane)
    if data.get("privacy"):
        # Provided-path analysis runs as the worker/CLI privacy scanner;
        # the universal lane handles the inline bundle only.
        def _privacy_lane() -> ScanResult:
            from .privacy import analyze_privacy
            return analyze_privacy(data.get("privacy") or {}).to_scan_result()
        _run("privacy", _privacy_lane)
    if data.get("database"):
        # Provided-path analysis runs as the worker/CLI database scanner;
        # the universal lane handles the inline bundle only.
        def _database_lane() -> ScanResult:
            from .database import analyze_database
            return analyze_database(data.get("database") or {}).to_scan_result()
        _run("database", _database_lane)
    if data.get("email_security") or data.get("messaging_security"):
        # Provided-path analysis runs as the worker/CLI email_security
        # scanner; the universal lane handles the inline bundle only.
        def _email_security_lane() -> ScanResult:
            from .email_security import analyze_email_security
            bundle = data.get("email_security") or \
                data.get("messaging_security") or {}
            return analyze_email_security(bundle).to_scan_result()
        _run("email_security", _email_security_lane)
    if data.get("identity_sso") or data.get("sso"):
        def _identity_lane() -> ScanResult:
            from .identity_sso import analyze_identity_sso
            return analyze_identity_sso(
                data.get("identity_sso") or data.get("sso") or {}
            ).to_scan_result()
        _run("identity_sso", _identity_lane)
    if data.get("host_endpoint") or data.get("host"):
        def _host_lane() -> ScanResult:
            from .host_endpoint import analyze_host_endpoint
            return analyze_host_endpoint(
                data.get("host_endpoint") or data.get("host") or {}
            ).to_scan_result()
        _run("host_endpoint", _host_lane)
    if data.get("cicd_pipeline") or data.get("cicd"):
        def _cicd_lane() -> ScanResult:
            from .cicd_pipeline import analyze_cicd_pipeline
            return analyze_cicd_pipeline(
                data.get("cicd_pipeline") or data.get("cicd") or {}
            ).to_scan_result()
        _run("cicd_pipeline", _cicd_lane)
    if data.get("api_security"):
        def _api_lane() -> ScanResult:
            from .api_security_lane import analyze_api_security
            return analyze_api_security(
                data.get("api_security") or {}).to_scan_result()
        _run("api_security", _api_lane)
    if data.get("saas_posture") or data.get("saas"):
        def _saas_lane() -> ScanResult:
            from .saas_posture import analyze_saas_posture
            return analyze_saas_posture(
                data.get("saas_posture") or data.get("saas") or {}
            ).to_scan_result()
        _run("saas_posture", _saas_lane)
    if data.get("iac"):
        def _iac_lane() -> ScanResult:
            from .iac import analyze_iac
            return analyze_iac(data.get("iac") or "").to_scan_result()
        _run("iac", _iac_lane)
    if data.get("sast_whitebox") or data.get("sast"):
        def _sast_lane() -> ScanResult:
            from .sast_whitebox import analyze_sast
            return analyze_sast(
                data.get("sast_whitebox") or data.get("sast") or {}
            ).to_scan_result()
        _run("sast_whitebox", _sast_lane)
    if data.get("network_infra") or data.get("net_infra"):
        def _network_infra_lane() -> ScanResult:
            from .network_infra import analyze_network_infra
            return analyze_network_infra(
                data.get("network_infra") or data.get("net_infra") or {}
            ).to_scan_result()
        _run("network_infra", _network_infra_lane)
    if data.get("detection_soc") or data.get("soc"):
        def _detection_soc_lane() -> ScanResult:
            from .detection_soc import analyze_detection_soc
            return analyze_detection_soc(
                data.get("detection_soc") or data.get("soc") or {}
            ).to_scan_result()
        _run("detection_soc", _detection_soc_lane)
    if data.get("binary_malware") or data.get("binary_triage"):
        def _binary_malware_lane() -> ScanResult:
            from .binary_malware import analyze_binary_malware
            return analyze_binary_malware(
                data.get("binary_malware") or data.get("binary_triage") or {}
            ).to_scan_result()
        _run("binary_malware", _binary_malware_lane)
    if data.get("backup_resilience") or data.get("backup") or data.get("dr"):
        def _backup_lane() -> ScanResult:
            from .backup_resilience import analyze_backup_resilience
            payload = (data.get("backup_resilience")
                       or data.get("backup")
                       or data.get("dr") or {})
            return analyze_backup_resilience(payload)
        _run("backup_resilience", _backup_lane)
    if (data.get("ai_llm_mcp") or data.get("ai_security")
            or data.get("mcp_config")):
        def _ai_llm_mcp_lane() -> ScanResult:
            from .ai_llm_mcp import analyze_ai_llm_mcp
            payload = (data.get("ai_llm_mcp")
                       or data.get("ai_security")
                       or data.get("mcp_config") or {})
            return analyze_ai_llm_mcp(payload)
        _run("ai_llm_mcp", _ai_llm_mcp_lane)
    if data.get("voip_uc") or data.get("voip") or data.get("sip"):
        def _voip_lane() -> ScanResult:
            from .voip_uc import analyze_voip_uc
            payload = (data.get("voip_uc") or data.get("voip")
                       or data.get("sip") or {})
            return analyze_voip_uc(payload)
        _run("voip_uc", _voip_lane)
    if data.get("cloud_ciem"):
        def _ciem_lane() -> ScanResult:
            from .cloud_ciem import analyze_cloud_ciem
            return analyze_cloud_ciem(
                data.get("cloud_ciem") or {}).to_scan_result()
        _run("cloud_ciem", _ciem_lane)
    if data.get("network") or mode in ("redteam", "audit"):
        _run("network_posture", lambda: analyze_network_data(
            ctx, data.get("network") or {}))
    snap_dir = getattr(settings, "snapshot_dir", "") or str(data.get("snapshot_dir") or "")
    network_ad = data.get("network_ad")
    if not isinstance(network_ad, dict):
        # Also accept top-level ad_graph/dns keys in the input file.
        extra = {k: data[k] for k in ("ad_graph", "directory_graph", "dns")
                 if isinstance(data.get(k), dict)}
        network_ad = extra or None
    if network_ad:
        from .network_ad import analyze_network_ad_data
        _run("network_ad", lambda: analyze_network_ad_data(ctx, network_ad))
    if data.get("crypto_tls") or data.get("crypto"):
        def _crypto_lane() -> ScanResult:
            from .crypto_tls import analyze_crypto_tls
            bundle = data.get("crypto_tls") or data.get("crypto") or {}
            if not isinstance(bundle, dict):
                bundle = {}
            findings = analyze_crypto_tls(
                certificates=bundle.get("certificates") or None,
                hostname=str(bundle.get("hostname") or ""),
                tls=bundle.get("tls") or bundle,
                sources=bundle.get("sources") or None)
            return ScanResult(
                scanner_name="crypto_tls",
                description="Certificate/TLS/source-crypto analysis of "
                            "provided data (observed tier, offline)",
                findings=findings,
                metadata={"enabled": True, "tier": "observed",
                          "summary": {"findings": len(findings)},
                          "sources": ["universal-input"], "errors": []})
        _run("crypto_tls", _crypto_lane)
    if data.get("cloud"):
        from .cloud import analyze_cloud_data
        _run("cloud_posture", lambda: analyze_cloud_data(
            ctx, data.get("cloud") or {}))
    elif snap_dir and mode in ("redteam", "audit"):
        from .cloud import analyze_cloud_snapshot, has_cloud_snapshot_files
        if has_cloud_snapshot_files(snap_dir):
            _run("cloud_posture", lambda: analyze_cloud_snapshot(ctx, snap_dir))

    live: Dict[str, Any] = {}
    if getattr(settings, "live_redteam", False) or \
            getattr(settings, "live_cleanup", False):
        try:
            from .live_redteam import run_live_redteam
            live = run_live_redteam(settings, approval_gate=approval_gate)
            results.extend(live.pop("scan_results", []))
            denied.extend(f"live:{d}" for d in live.get("denied") or [])
        except Exception as exc:  # live lane must never crash the run
            denied.append(f"live_redteam: {exc}")
    tiers: Dict[str, int] = {t: 0 for t in TIERS}
    for result in results:
        for finding in result.findings:
            tiers[normalize_tier(getattr(finding, "tier", ""),
                                 finding.confidence)] += 1
    return {
        "mode": mode,
        "redteam": redteam,
        "authorized": ctx.authorized,
        "tiers": tiers,
        "denied": denied,
        "audit_log": ctx.audit.to_dict(),
        "kill_switch_engaged": ctx.kill_switch.engaged,
        "live_redteam": live,
        "scan_results": results,
    }
