"""Authorized live-check rails for the specialist lanes.

Those lanes historically analysed only operator-provided data.  This module
adds the bounded live counterpart shared by cloud / mobile / container /
identity-SSO / API-security (and the pattern email/OSINT/crypto-TLS follow): read-only ``GET``
checks against operator-named endpoints, fenced by the same rails as the
live red-team core, adapted to non-mutating probes:

* explicit target allowlist (``--live-allowlist``); empty means nothing runs;
* ``--authorized`` plus the ``active-probe`` approval gate (``ask`` without
  an interactive prompt fails closed, ``deny`` always denies);
* dry-run by default: the exact request plan is reported and audited, and
  nothing is sent until ``--live-execute``;
* kill switch checked before the lane and before every request;
* hard bounds on targets, requests, redirects, timeout and response bytes;
* no credentials are ever sent (no auth/cookie/custom headers), targets
  with userinfo or a query string are rejected (signed URLs are
  credentials), and cloud metadata endpoints are refused outright even
  when allowlisted -- anonymous-exposure checks never need them;
* redirects are followed manually, at most 3 hops, re-validating the
  allowlist on every hop and refusing https -> http downgrades;
* every decision and request is written to the audit log; response bodies
  are never stored in evidence (lanes record status/markers/counts only).

Nothing here mutates target state, so there is nothing to clean up; the
cleanup registry of the live red-team core does not apply.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .models import Finding, Severity
from .universal import AuditLog, KillSwitch, KillSwitchEngaged

MAX_TARGETS = 20
MAX_REQUESTS = 64
MAX_REDIRECTS = 3
MAX_TIMEOUT = 10.0
MAX_BYTES = 256 * 1024

# Cloud instance-metadata endpoints: never a legitimate target for an
# anonymous-exposure check, and the classic SSRF credential-theft sink.
_METADATA_HOSTS = {
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254",
    "100.100.100.200", "metadata.google.internal", "metadata",
    "instance-data",
}

_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|sig)"
    r"\b(\s*[:=]\s*)(\S+)")


def _redact(text: str, limit: int = 300) -> str:
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]",
                          str(text or ""))[:limit]


@dataclass
class LiveResponse:
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    url: str = ""

    def header(self, name: str) -> str:
        for key, value in (self.headers or {}).items():
            if key.lower() == name.lower():
                return str(value)
        return ""

    @property
    def text(self) -> str:
        return (self.body or b"").decode("utf-8", errors="ignore")


@dataclass
class LiveCheckContext:
    """Rails for one live specialist lane run."""

    authorized: bool = False
    allowlist: Any = ""            # str | sequence | TargetAllowlist
    execute: bool = False          # False = dry-run plan only (default)
    approval_gate: Any = None
    audit: AuditLog = field(default_factory=AuditLog)
    kill_switch: KillSwitch = field(default_factory=KillSwitch)
    decider: str = "operator"
    timeout: float = 5.0
    max_targets: int = MAX_TARGETS
    max_requests: int = MAX_REQUESTS
    max_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        from .live_redteam import TargetAllowlist
        self.allowlist = TargetAllowlist.parse(self.allowlist)
        self.timeout = min(max(float(self.timeout or 5.0), 0.1), MAX_TIMEOUT)
        self.max_targets = min(max(int(self.max_targets or MAX_TARGETS), 1),
                               MAX_TARGETS)
        self.max_requests = min(max(int(self.max_requests or MAX_REQUESTS), 1),
                                MAX_REQUESTS)
        self.max_bytes = min(max(int(self.max_bytes or 64 * 1024), 1024),
                             MAX_BYTES)

    @property
    def dry_run(self) -> bool:
        return not self.execute

    @classmethod
    def from_settings(cls, settings: Any,
                      approval_gate: Any = None) -> "LiveCheckContext":
        gate = approval_gate or getattr(settings, "_approval_gate", None)
        if gate is None:
            from .approvals import ApprovalGate
            gate = ApprovalGate(
                getattr(settings, "approval_policy", "") or None,
                prompt_fn=getattr(settings, "_approval_prompt", None),
                decider=getattr(settings, "approval_decider", "operator")
                or "operator")
        return cls(
            authorized=bool(getattr(settings, "authorized", False)),
            allowlist=getattr(settings, "live_allowlist", "") or "",
            execute=bool(getattr(settings, "live_execute", False)),
            approval_gate=gate,
            audit=AuditLog(path=getattr(settings, "audit_log_path", "") or ""),
            kill_switch=KillSwitch(
                path=getattr(settings, "kill_switch_file", "") or "",
                engaged=bool(getattr(settings, "kill_switch", False))),
            decider=getattr(settings, "approval_decider", "operator")
            or "operator",
        )


def normalize_live_target(raw: Any) -> str:
    """Validate one operator-named live target URL; return it sanitized.

    Rejects non-http(s), userinfo, query strings (signed URLs carry
    credentials and would make an "anonymous" check meaningless),
    fragments, and cloud metadata endpoints.
    """
    text = str(raw or "").strip()
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"live target must be http(s): {_redact(text)}")
    if parsed.username or parsed.password:
        raise ValueError("live target must not embed credentials (userinfo)")
    if parsed.query:
        raise ValueError(
            "live target must not carry a query string "
            "(signed URLs are credentials; anonymous checks need a bare URL)")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"live target has no host: {_redact(text)}")
    if host in _METADATA_HOSTS:
        raise ValueError(
            f"live target {host} is a cloud metadata endpoint; refused")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local:
            raise ValueError(
                f"live target {host} is link-local; refused")
    except ValueError as exc:
        if "refused" in str(exc):
            raise
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(f"live target has an invalid port: {_redact(text)}")
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    return urllib.parse.urlunparse(
        (parsed.scheme.lower(), netloc, path, "", "", ""))


def _default_transport(method: str, url: str, headers: Dict[str, str],
                       timeout: float, max_bytes: int) -> LiveResponse:
    """GET via urllib: no proxies, no auto-redirect, capped body read."""

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(url, method=method, headers=headers)
    from .http_budget import acquire_budget
    acquire_budget("live_specialists")
    try:
        with opener.open(req, timeout=timeout) as resp:
            return LiveResponse(
                status=int(resp.status),
                headers={k: v for k, v in resp.headers.items()},
                body=resp.read(max_bytes + 1)[:max_bytes], url=url)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(max_bytes + 1)[:max_bytes]
        except Exception:
            body = b""
        return LiveResponse(
            status=int(exc.code),
            headers={k: v for k, v in (exc.headers or {}).items()},
            body=body, url=url)


def _resolved_metadata_block(url: str) -> str:
    """Block hostnames resolving to metadata/link-local IPs.

    The allowlist names hosts; a hostile or rebound DNS answer must not
    turn an allowlisted name into the cloud metadata service.  (This is
    a pre-flight check, not IP pinning: a TOCTOU window remains, as with
    the rest of the toolkit's hostname allowlists.)
    """
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return f"live target has no host: {url}"
    try:
        ipaddress.ip_address(host)
        return ""  # literal IPs were validated in normalize_live_target
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or
                                   (443 if parsed.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except OSError:
        return ""  # resolution failure surfaces as a request error
    for info in infos:
        ip_text = str(info[4][0])
        if ip_text.lower() in _METADATA_HOSTS:
            return (f"{host} resolves to cloud metadata address "
                    f"{ip_text}; refused")
        try:
            if ipaddress.ip_address(ip_text).is_link_local:
                return (f"{host} resolves to link-local address "
                        f"{ip_text}; refused")
        except ValueError:
            continue
    return ""


class LiveChecker:
    """One lane's bounded, audited, read-only request executor."""

    def __init__(self, lane: str, action: str, ctx: LiveCheckContext,
                 transport: Optional[Callable] = None) -> None:
        self.lane = lane
        self.action = action
        self.ctx = ctx
        self.transport = transport or _default_transport
        self.targets: List[str] = []
        self.planned: List[str] = []
        self.checks: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        self.requests_made = 0
        self._budget_noted = False

    # -- rails ----------------------------------------------------------
    def prepare(self, targets: Sequence[Any],
                planned_urls: Sequence[str]) -> List[str]:
        """Validate targets + plan against every rail; raise on denial.

        Rails apply to dry-run too (mirroring the live red-team core):
        a plan for a target the operator may not touch is not produced.
        """
        ctx = self.ctx
        try:
            ctx.kill_switch.check(self.action)
        except KillSwitchEngaged:
            ctx.audit.record(self.action, mode="live-specialist",
                             decision="denied", detail="kill switch engaged",
                             decider=ctx.decider)
            raise
        raw = [t for t in (targets or []) if str(t or "").strip()]
        if not raw:
            raise ValueError(f"{self.action}: no live targets given")
        if len(raw) > ctx.max_targets:
            raise ValueError(
                f"{self.action}: bounded to {ctx.max_targets} live targets "
                f"({len(raw)} given)")
        normalized = [normalize_live_target(t) for t in raw]
        # Dedupe, preserving order.
        self.targets = list(dict.fromkeys(normalized))
        plan = [normalize_live_target(u) for u in planned_urls]
        self.planned = [f"GET {u}" for u in plan]

        def deny(reason: str) -> PermissionError:
            ctx.audit.record(self.action, mode="live-specialist",
                             target=", ".join(self.targets),
                             decision="denied", detail=reason,
                             decider=ctx.decider)
            return PermissionError(f"{self.action}: {reason}")

        if not ctx.authorized:
            raise deny("live checks require --authorized")
        if not ctx.allowlist:
            raise deny("explicit target allowlist required "
                       "(--live-allowlist)")
        for url in plan:
            if not ctx.allowlist.matches_host(url):
                raise deny(f"target not in allowlist: {url}")
        if ctx.approval_gate is not None and not ctx.approval_gate.check(
                self.action, "active-probe"):
            raise deny("active-probe approval gate denied")
        ctx.audit.record(
            self.action, mode="live-specialist",
            target=", ".join(self.targets),
            decision="approved" if ctx.execute else "approved-dry-run",
            detail=("execute" if ctx.execute else "dry-run plan only")
                   + f"; {len(self.planned)} planned request(s)",
            decider=ctx.decider)
        return self.targets

    # -- execution ------------------------------------------------------
    def get(self, url: str) -> Optional[LiveResponse]:
        """One bounded GET (manual redirects).  None in dry-run / on error."""
        if self.ctx.dry_run:
            return None
        current = normalize_live_target(url)
        for hop in range(MAX_REDIRECTS + 1):
            self.ctx.kill_switch.check(self.action)
            if not self.ctx.allowlist.matches_host(current):
                self.errors.append(
                    f"redirect target not in allowlist: {current}")
                self.ctx.audit.record(
                    self.action, mode="live-specialist", target=current,
                    decision="denied",
                    detail="redirect target not in allowlist",
                    decider=self.ctx.decider)
                return None
            if self.transport is _default_transport:
                blocked = _resolved_metadata_block(current)
                if blocked:
                    self.errors.append(blocked)
                    self.ctx.audit.record(
                        self.action, mode="live-specialist",
                        target=current, decision="denied", detail=blocked,
                        decider=self.ctx.decider)
                    return None
            if self.requests_made >= self.ctx.max_requests:
                if not self._budget_noted:
                    self._budget_noted = True
                    self.errors.append(
                        f"request budget exhausted "
                        f"({self.ctx.max_requests} requests); "
                        "remaining checks skipped")
                return None
            self.requests_made += 1
            started = time.time()
            try:
                resp = self.transport(
                    "GET", current,
                    {"Accept": "application/json, application/xml, */*",
                     "User-Agent": "WebRipper-live-specialist"},
                    self.ctx.timeout, self.ctx.max_bytes)
            except Exception as exc:  # one bad endpoint must not kill lane
                self.errors.append(f"GET {current}: {_redact(str(exc))}")
                self.ctx.audit.record(
                    self.action, mode="live-specialist", target=current,
                    decision="failed", detail=_redact(str(exc)),
                    decider=self.ctx.decider)
                self.checks.append({"url": current, "status": None,
                                    "error": _redact(str(exc))})
                return None
            if not isinstance(resp, LiveResponse):
                resp = LiveResponse(
                    status=int(getattr(resp, "status", 0) or 0),
                    headers=dict(getattr(resp, "headers", {}) or {}),
                    body=bytes(getattr(resp, "body", b"") or b"")
                    [:self.ctx.max_bytes],
                    url=current)
            resp.url = current
            resp.body = (resp.body or b"")[:self.ctx.max_bytes]
            self.ctx.audit.record(
                self.action, mode="live-specialist", target=current,
                decision="executed",
                detail=f"GET -> {resp.status} "
                       f"({len(resp.body)} bytes, "
                       f"{time.time() - started:.2f}s)",
                decider=self.ctx.decider)
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.header("Location")
                if not location:
                    break
                nxt = urllib.parse.urljoin(current, location)
                try:
                    nxt = normalize_live_target(nxt)
                except ValueError as exc:
                    self.errors.append(f"redirect refused: {exc}")
                    return None
                if current.startswith("https://") and \
                        nxt.startswith("http://"):
                    self.errors.append(
                        f"redirect downgrade https->http refused: {nxt}")
                    return None
                if hop == MAX_REDIRECTS:
                    self.errors.append(
                        f"redirect limit ({MAX_REDIRECTS}) reached at "
                        f"{current}")
                    return None
                current = nxt
                continue
            self.checks.append({
                "url": current, "status": resp.status,
                "content_type": resp.header("Content-Type")[:120],
                "bytes": len(resp.body),
            })
            return resp
        self.checks.append({"url": current, "status": resp.status,
                            "content_type": resp.header("Content-Type")[:120],
                            "bytes": len(resp.body)})
        return resp

    # -- reporting ------------------------------------------------------
    def metadata(self, denied: Optional[List[str]] = None) -> Dict[str, Any]:
        return {
            "enabled": True,
            "lane": self.lane,
            "dry_run": self.ctx.dry_run,
            "executed": bool(self.ctx.execute and self.requests_made),
            "targets": list(self.targets),
            "planned_requests": list(self.planned),
            "requests_made": self.requests_made,
            "checks": list(self.checks),
            "errors": list(self.errors),
            "denied": list(denied or []),
            "audit": [dict(e) for e in self.ctx.audit.entries
                      if e.get("action") == self.action],
        }

    def finding(self, severity: Severity, check_id: str, title: str,
                description: str, *, url: str, evidence: str = "",
                remediation: str = "", confidence: str = "LIKELY",
                category: str = "") -> Finding:
        return Finding(
            severity=severity, category=category or self.lane, title=title,
            description=description, evidence=_redact(evidence, 400),
            url=url, remediation=remediation, confidence=confidence,
            metadata={"tier": "observed", "mode_lane": self.lane,
                      "check_id": check_id, "live": True},
            tier="observed")


def live_denied_metadata(lane: str, action: str, targets: Sequence[Any],
                         exc: Exception,
                         ctx: Optional[LiveCheckContext] = None
                         ) -> Dict[str, Any]:
    """Metadata for a lane whose live checks were denied by the rails."""
    safe_targets = []
    for t in targets or []:
        try:
            safe_targets.append(normalize_live_target(t))
        except ValueError:
            safe_targets.append(_redact(str(t), 200))
    return {
        "enabled": True, "lane": lane,
        "dry_run": bool(ctx.dry_run) if ctx else True,
        "executed": False, "targets": safe_targets,
        "planned_requests": [], "requests_made": 0, "checks": [],
        "errors": [], "denied": [f"{action}: {_redact(str(exc))}"],
        "audit": [dict(e) for e in ctx.audit.entries
                  if e.get("action") == action] if ctx else [],
    }


def context_for(settings: Any, targets_field: str) -> Tuple[List[str],
                                                            LiveCheckContext]:
    targets = [str(t) for t in (getattr(settings, targets_field, None)
                                or []) if str(t or "").strip()]
    return targets, LiveCheckContext.from_settings(settings)
