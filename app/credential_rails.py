"""Authenticated read-only live rails (Wave 2 credential rails, plan 7.3).

Prerequisite for authenticated cloud / K8s / AD / DB read-only lanes.  The
anonymous lanes in :mod:`app.live_specialists` never send credentials; this
module is the fenced counterpart that may, under stricter rules:

Credential handling
-------------------
* Credentials are supplied per run by *reference only*: an environment
  variable NAME (:meth:`CredentialRef.from_env`) or a secret-store callable
  plus a non-secret reference (:meth:`CredentialRef.from_secret_store`).
  There is deliberately no constructor that accepts a credential value, so
  a value can never arrive via CLI args (process list), config files, or
  report data.  CLI integration, when a lane adds it, must accept only the
  env-var name (e.g. ``--credential-env NAME``), never the value.
* The value is resolved only after every rail has passed and only in
  execute mode (never for a dry-run plan), held in a bytearray-backed
  :class:`SecretValue` with a redacted ``repr``/``str``, no pickling, and
  best-effort zeroization on wipe / run end / failure.  It is never
  persisted, logged, reported, or audited: audit entries record the
  principal name only (plus method/host/status), never the env-var value,
  the secret-store reference, or the scope.
* Session tokens are preferred: given several refs for one provider the
  executor selects a ``session-token`` over an ``api-key`` over a
  ``long-lived-key``/``password`` (unselected refs are never resolved),
  and warns in the report when only a long-lived credential was supplied.
* A read-only scope declaration per provider is required on every ref
  (e.g. ``labcloud:ReadOnlyAccess``).  The executor validates the
  declaration's shape and refuses admin/write-flavoured scopes, but it
  cannot verify provider-side enforcement: the operator must actually
  mint a read-only principal.  The declaration is reported so reviewers
  can check it.

Executor rails (fail closed, mirroring ``live_specialists`` naming)
-------------------------------------------------------------------
* explicit allowlist, ``authorized`` flag, and an approval gate callback
  are all required; missing/denying/raising approval denies (deny is the
  default).  Dry-run is the default: plan only, zero transport calls, and
  the credential is not even resolved.
* kill switch checked before the plan and before every request (redirect
  hops included); every decision -- denials included -- is audited.
* bounds: max requests, per-response bytes, total bytes, timeout, rate,
  redirects, and overall duration, all clamped to hard ceilings.
* read-only methods only (GET/HEAD); there is no request-body field.
  Caller-supplied credential headers are refused; the credential header
  is injected by the executor, only to an allowlisted host, only over
  https (plain http is loopback-lab only).
* cloud metadata / link-local endpoints are refused even if allowlisted;
  redirects are followed manually with full re-validation, https->http
  downgrades are refused, and the credential is never forwarded to a
  different host:port (cross-host redirects are refused outright).
* response bodies are bounded and not stored by default
  (``store_bodies=True`` keeps them in memory only; bodies and response
  headers never enter the report/audit).  401/403/429 stop the run to
  avoid credential lockout / hammering.
* transport is an injected callable
  ``(method, url, headers, timeout, max_bytes) -> response``; there is no
  default network transport in this module, so a lane must supply one
  explicitly and tests always use fakes.

Limits: zeroization is best-effort (the env/store string and the header
string handed to the transport are immutable copies Python cannot wipe);
hostname allowlisting cannot see DNS answers, so a real transport must
additionally refuse resolved metadata/link-local addresses (as
``live_specialists`` does for its default transport) before this is wired
to a live lane.  One executor instance is single-threaded; its request
budget is cumulative across ``execute`` calls.
"""

from __future__ import annotations

import inspect
import ipaddress
import os
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .universal import AuditLog, KillSwitch, KillSwitchEngaged

MAX_REQUESTS = 64
MAX_PLANNED = 256
MAX_REDIRECTS = 3
MAX_TIMEOUT = 10.0
MAX_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_RATE_PER_SECOND = 10.0
MAX_DURATION = 300.0
MAX_SECRET_BYTES = 8192

READ_ONLY_METHODS = ("GET", "HEAD")
CREDENTIAL_KINDS = ("session-token", "api-key", "long-lived-key", "password")
_KIND_PREFERENCE = {kind: i for i, kind in enumerate(CREDENTIAL_KINDS)}

_METADATA_HOSTS = {
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254",
    "100.100.100.200", "metadata.google.internal", "metadata",
    "instance-data",
}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_STOP_STATUSES = (401, 403, 429)

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_SECRET_QUERY_KEYS = {
    "token", "access_token", "id_token", "refresh_token", "api_key",
    "apikey", "secret", "password", "passwd", "signature", "sig",
    "credential", "credentials", "auth", "authorization", "session",
    "x-amz-signature", "x-goog-signature",
}
_FORBIDDEN_CALLER_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "host",
    "content-length", "connection", "transfer-encoding",
}
_READ_ONLY_HINTS = ("read", "viewer", "get", "list", "describe", "auditor",
                    "readonly", "read-only")
_WRITE_HINTS = ("administrator", "admin", "fullaccess", "full-access",
                "readwrite", "read-write", "write", "delete", "owner",
                "poweruser", "power-user")


class CredentialRailsDenied(PermissionError):
    """A rail denied the run.  Messages never contain credential values."""


class CredentialUnavailable(CredentialRailsDenied):
    """The referenced credential could not be resolved (sanitized)."""


def _scrub(text: Any, limit: int = 300) -> str:
    """Redact credential-shaped substrings from free text."""
    out = str(text or "")
    out = re.sub(r"(?i)\bbearer\s+\S+", "Bearer [redacted]", out)
    out = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|"
        r"cookie|session|sig)\b(\s*[:=]\s*)\S+",
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]", out)
    return out[:limit]


def _display_url(url: str) -> str:
    """URL safe for plan/audit/report: query and fragment stripped."""
    try:
        parsed = urllib.parse.urlparse(str(url or ""))
    except ValueError:
        return _scrub(url, 200)
    return urllib.parse.urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))


# ---------------------------------------------------------------------------
# Secret value
# ---------------------------------------------------------------------------

class SecretValue:
    """Memory-only credential bytes with best-effort zeroization.

    ``repr``/``str`` are redacted, pickling/copying is refused, and
    :meth:`wipe` zeroes the backing bytearray (including a bytearray the
    caller handed in, which is copied then wiped at construction).
    """

    __slots__ = ("_buf", "_wiped")

    def __init__(self, raw: Any) -> None:
        if isinstance(raw, bytearray):
            buf = bytearray(raw)
            for i in range(len(raw)):
                raw[i] = 0
        elif isinstance(raw, bytes):
            buf = bytearray(raw)
        elif isinstance(raw, str):
            buf = bytearray(raw.encode("utf-8"))
        else:
            raise CredentialUnavailable(
                "credential source returned an unsupported type")
        self._buf = buf
        self._wiped = False
        try:
            self._validate()
        except CredentialRailsDenied:
            self.wipe()
            raise

    def _validate(self) -> None:
        buf = self._buf
        if not buf or len(buf) > MAX_SECRET_BYTES:
            raise CredentialUnavailable(
                "credential is empty or implausibly large; refused")
        if any(b in buf for b in (0x00, 0x0A, 0x0D)):
            raise CredentialUnavailable(
                "credential contains control characters; refused")
        if buf[0] in (0x20, 0x09) or buf[-1] in (0x20, 0x09):
            raise CredentialUnavailable(
                "credential has surrounding whitespace; refused")
        try:
            bytes(buf).decode("utf-8")
        except UnicodeDecodeError:
            raise CredentialUnavailable(
                "credential is not valid UTF-8; refused") from None

    def header_value(self, scheme: str = "") -> str:
        """The header string for the transport (an unwipeable str copy)."""
        if self._wiped:
            raise CredentialRailsDenied("credential already wiped")
        value = bytes(self._buf).decode("utf-8")
        return f"{scheme} {value}" if scheme else value

    def scrub(self, text: Any) -> str:
        """Remove this exact value (and credential shapes) from text."""
        out = str(text or "")
        if not self._wiped and self._buf:
            out = out.replace(bytes(self._buf).decode("utf-8", "ignore"),
                              "[redacted]")
        return _scrub(out)

    def wipe(self) -> None:
        for i in range(len(self._buf)):
            self._buf[i] = 0
        self._wiped = True

    @property
    def wiped(self) -> bool:
        return self._wiped

    def __bool__(self) -> bool:
        return not self._wiped and bool(self._buf)

    def __repr__(self) -> str:
        return "SecretValue([redacted])"

    __str__ = __repr__

    def __enter__(self) -> "SecretValue":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.wipe()

    def __del__(self) -> None:  # best effort only
        try:
            self.wipe()
        except Exception:
            pass

    def __reduce__(self) -> Any:
        raise TypeError("SecretValue must never be pickled or persisted")

    __reduce_ex__ = __reduce__

    def __copy__(self) -> Any:
        raise TypeError("SecretValue must not be copied")

    __deepcopy__ = __copy__


# ---------------------------------------------------------------------------
# Credential reference
# ---------------------------------------------------------------------------

class CredentialRef:
    """A per-run credential *reference*; never holds the value itself."""

    __slots__ = ("principal", "provider", "read_only_scope", "kind",
                 "header_name", "scheme", "_env_var", "_secret_store",
                 "_reference")

    def __init__(self, *, principal: str, provider: str,
                 read_only_scope: str, kind: str = "session-token",
                 header_name: str = "Authorization", scheme: str = "Bearer",
                 env_var: Optional[str] = None,
                 secret_store: Optional[Callable[[str], Any]] = None,
                 reference: str = "") -> None:
        self.principal = self._clean(principal, "principal")
        self.provider = self._clean(provider, "provider")
        self.read_only_scope = self._validate_scope(read_only_scope)
        kind_norm = str(kind or "").strip().lower().replace("_", "-")
        if kind_norm not in CREDENTIAL_KINDS:
            raise ValueError(
                f"credential kind must be one of {CREDENTIAL_KINDS}")
        self.kind = kind_norm
        header = str(header_name or "").strip()
        if not _HEADER_NAME_RE.match(header) or \
                header.lower() in ("host", "content-length", "connection"):
            raise ValueError(f"invalid credential header name: {header!r}")
        self.header_name = header
        scheme_norm = str(scheme or "").strip()
        if scheme_norm not in ("", "Bearer", "Token"):
            raise ValueError("credential scheme must be '', 'Bearer' or "
                             "'Token'")
        if header.lower() != "authorization" and scheme_norm:
            raise ValueError("a scheme only applies to the Authorization "
                             "header")
        self.scheme = scheme_norm
        if bool(env_var) == bool(secret_store):
            raise ValueError(
                "exactly one credential source is required: an env-var "
                "NAME or a secret-store callable reference")
        if env_var:
            name = str(env_var)
            if not _ENV_NAME_RE.match(name):
                raise ValueError(
                    "env_var must be an environment variable NAME "
                    "(letters/digits/underscore), never a credential value")
            self._env_var: Optional[str] = name
            self._secret_store = None
            self._reference = ""
        else:
            if not callable(secret_store):
                raise ValueError("secret_store must be callable")
            ref_text = str(reference or "")
            if not ref_text or len(ref_text) > 512 or \
                    any(c.isspace() or ord(c) < 0x20 for c in ref_text):
                raise ValueError(
                    "secret-store reference must be a non-empty, "
                    "whitespace-free name")
            self._env_var = None
            self._secret_store = secret_store
            self._reference = ref_text

    @staticmethod
    def _clean(value: Any, label: str) -> str:
        text = str(value or "").strip()
        if not text or len(text) > 200 or \
                any(c.isspace() or ord(c) < 0x20 for c in text):
            raise ValueError(f"{label} is required (non-secret identifier)")
        return text

    @staticmethod
    def _validate_scope(scope: Any) -> str:
        text = str(scope or "").strip()
        if not text or len(text) > 200 or \
                any(ord(c) < 0x20 for c in text):
            raise ValueError(
                "a read-only scope declaration per provider is required "
                "(e.g. 'provider:ReadOnlyAccess')")
        lowered = text.lower()
        if lowered == "*" or lowered.endswith((":*", "/*")) or \
                any(hint in lowered for hint in _WRITE_HINTS):
            raise ValueError(
                f"scope {text!r} is not read-only; refused")
        if not any(hint in lowered for hint in _READ_ONLY_HINTS):
            raise ValueError(
                f"scope {text!r} does not declare read-only access "
                "(expected e.g. ReadOnly/Viewer/read-only)")
        return text

    @classmethod
    def from_env(cls, *, env_var: str, **kw: Any) -> "CredentialRef":
        """Reference a credential by environment variable NAME only."""
        return cls(env_var=env_var, **kw)

    @classmethod
    def from_secret_store(cls, *, secret_store: Callable[[str], Any],
                          reference: str, **kw: Any) -> "CredentialRef":
        """Reference a credential via a secret-store callable + name."""
        return cls(secret_store=secret_store, reference=reference, **kw)

    @property
    def source(self) -> str:
        return "env" if self._env_var else "secret-store"

    def resolve(self) -> SecretValue:
        """Resolve the value in memory.  Call only after rails pass."""
        if self._env_var:
            raw = os.environ.get(self._env_var)
            if raw is None or raw == "":
                raise CredentialUnavailable(
                    f"environment variable {self._env_var} is not set; "
                    "credential unavailable")
            return SecretValue(raw)
        try:
            raw = self._secret_store(self._reference)  # type: ignore[misc]
        except Exception:
            # The store's error may echo the secret; never propagate it.
            raise CredentialUnavailable(
                "secret store failed to resolve the credential "
                f"for principal {self.principal}") from None
        if raw is None or raw == "" or raw == b"":
            raise CredentialUnavailable(
                "secret store returned no credential for principal "
                f"{self.principal}")
        if isinstance(raw, SecretValue):
            return raw
        return SecretValue(raw)

    def to_dict(self) -> Dict[str, Any]:
        """Report-safe metadata: no value, no store reference."""
        return {
            "principal": self.principal,
            "provider": self.provider,
            "credential_kind": self.kind,
            "read_only_scope": self.read_only_scope,
            "credential_source": self.source,
        }

    def __repr__(self) -> str:
        source = (f"env:{self._env_var}" if self._env_var
                  else "secret-store")
        return (f"CredentialRef(principal={self.principal!r}, "
                f"provider={self.provider!r}, kind={self.kind!r}, "
                f"source={source!r})")


def select_credential(refs: Sequence[CredentialRef]) -> CredentialRef:
    """Pick the most preferred ref: session token over long-lived keys."""
    if not refs:
        raise ValueError("at least one credential reference is required")
    providers = {r.provider for r in refs}
    if len(providers) != 1:
        raise ValueError(
            "credential references span multiple providers; refused")
    return min(refs, key=lambda r: _KIND_PREFERENCE[r.kind])


# ---------------------------------------------------------------------------
# Context / request / response / result
# ---------------------------------------------------------------------------

@dataclass
class AuthenticatedCheckContext:
    """Rails for one authenticated read-only lane run (dry-run default)."""

    authorized: bool = False
    allowlist: Any = ""            # str | sequence | TargetAllowlist
    execute: bool = False          # False = dry-run plan only (default)
    approval_gate: Any = None      # callable or ApprovalGate; required
    audit: AuditLog = field(default_factory=AuditLog)
    kill_switch: KillSwitch = field(default_factory=KillSwitch)
    decider: str = "operator"
    timeout: float = 5.0
    max_requests: int = MAX_REQUESTS
    max_bytes: int = 64 * 1024
    max_total_bytes: int = 1024 * 1024
    max_redirects: int = MAX_REDIRECTS
    max_rate_per_second: float = 2.0
    max_duration_seconds: float = 120.0
    store_bodies: bool = False
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep

    def __post_init__(self) -> None:
        from .live_redteam import TargetAllowlist
        self.allowlist = TargetAllowlist.parse(self.allowlist)
        if float(self.timeout or 0) <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = min(float(self.timeout), MAX_TIMEOUT)
        self.max_requests = min(max(int(self.max_requests), 0), MAX_REQUESTS)
        self.max_bytes = min(max(int(self.max_bytes), 0), MAX_BYTES)
        self.max_total_bytes = min(max(int(self.max_total_bytes), 0),
                                   MAX_TOTAL_BYTES)
        self.max_redirects = min(max(int(self.max_redirects), 0),
                                 MAX_REDIRECTS)
        if float(self.max_rate_per_second or 0) <= 0:
            raise ValueError("max_rate_per_second must be positive")
        self.max_rate_per_second = min(float(self.max_rate_per_second),
                                       MAX_RATE_PER_SECOND)
        if float(self.max_duration_seconds or 0) <= 0:
            raise ValueError("max_duration_seconds must be positive")
        self.max_duration_seconds = min(float(self.max_duration_seconds),
                                        MAX_DURATION)
        if not callable(self.clock) or not callable(self.sleep):
            raise ValueError("clock and sleep must be callable")

    @property
    def dry_run(self) -> bool:
        return not self.execute

    def __repr__(self) -> str:
        return (f"AuthenticatedCheckContext(authorized={self.authorized}, "
                f"execute={self.execute}, "
                f"allowlist={list(self.allowlist.entries)!r}, "
                f"decider={self.decider!r})")


@dataclass
class AuthenticatedRequest:
    """One read-only request.  There is deliberately no body field."""

    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.method = str(self.method or "").strip().upper()
        self.url = str(self.url or "").strip()
        self.headers = dict(self.headers or {})

    def __repr__(self) -> str:
        return (f"AuthenticatedRequest({self.method} "
                f"{_display_url(self.url)}, "
                f"headers={sorted(self.headers)!r})")


@dataclass
class CredentialResponse:
    status: int
    url: str                       # display URL (query stripped)
    body: bytes = b""              # empty unless store_bodies=True
    body_bytes: int = 0
    truncated: bool = False
    content_type: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"status": self.status, "url": self.url,
                "bytes": self.body_bytes, "truncated": self.truncated,
                "content_type": self.content_type}

    def __repr__(self) -> str:
        return (f"CredentialResponse(status={self.status}, "
                f"url={self.url!r}, bytes={self.body_bytes})")


@dataclass
class CredentialRunResult:
    action: str
    dry_run: bool
    planned_requests: List[str]
    responses: List[CredentialResponse]
    checks: List[Dict[str, Any]]
    errors: List[str]
    denied: List[str]
    warnings: List[str]
    requests_made: int
    credential: Dict[str, Any]
    audit: List[Dict[str, Any]]

    @property
    def executed(self) -> bool:
        return bool(self.requests_made)

    @property
    def ok(self) -> bool:
        return not self.denied and not self.errors

    def metadata(self) -> Dict[str, Any]:
        """Report-safe metadata: no bodies, headers, or credential data."""
        return {
            "enabled": True,
            "action": self.action,
            "dry_run": self.dry_run,
            "executed": self.executed,
            "principal": self.credential.get("principal", ""),
            "provider": self.credential.get("provider", ""),
            "credential_kind": self.credential.get("credential_kind", ""),
            "read_only_scope": self.credential.get("read_only_scope", ""),
            "credential_source": self.credential.get(
                "credential_source", ""),
            "planned_requests": list(self.planned_requests),
            "requests_made": self.requests_made,
            "checks": [dict(c) for c in self.checks],
            "errors": list(self.errors),
            "denied": list(self.denied),
            "warnings": list(self.warnings),
            "audit": [dict(e) for e in self.audit],
        }

    def __repr__(self) -> str:
        return (f"CredentialRunResult(action={self.action!r}, "
                f"dry_run={self.dry_run}, "
                f"requests_made={self.requests_made}, "
                f"denied={len(self.denied)}, errors={len(self.errors)})")


# ---------------------------------------------------------------------------
# URL / header validation
# ---------------------------------------------------------------------------

def _validate_url(raw: str) -> Tuple[str, str, str, int]:
    """Return (request_url, display_url, host, effective_port) or raise.

    The request URL keeps a benign query; the display URL (plan/audit/
    report) never carries one.  Secret-shaped query keys are refused:
    credentials travel in the injected header, never in a URL.
    """
    text = str(raw or "").strip()
    if not text or any(c.isspace() or ord(c) < 0x20 for c in text):
        raise CredentialRailsDenied("request URL is empty or malformed")
    parsed = urllib.parse.urlparse(text)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise CredentialRailsDenied(
            f"request URL must be http(s): {_display_url(text)}")
    if parsed.username or parsed.password:
        raise CredentialRailsDenied(
            "request URL must not embed credentials (userinfo)")
    if parsed.fragment:
        raise CredentialRailsDenied("request URL must not carry a fragment")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "%" in host:
        raise CredentialRailsDenied(
            f"request URL has no valid host: {_display_url(text)}")
    if host in _METADATA_HOSTS:
        raise CredentialRailsDenied(
            f"host {host} is a cloud metadata endpoint; refused")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_link_local or ip.is_unspecified):
        raise CredentialRailsDenied(
            f"host {host} is link-local/unspecified; refused")
    try:
        port = parsed.port
    except ValueError:
        raise CredentialRailsDenied(
            f"request URL has an invalid port: {_display_url(text)}")
    if scheme == "http" and host not in _LOOPBACK_HOSTS and \
            not (ip is not None and ip.is_loopback):
        raise CredentialRailsDenied(
            "credential must not travel over plain http "
            f"(loopback lab only): {_display_url(text)}")
    for key, _value in urllib.parse.parse_qsl(parsed.query,
                                              keep_blank_values=True):
        lowered = key.strip().lower()
        if lowered in _SECRET_QUERY_KEYS or \
                lowered.endswith(("_token", "_secret", "_password",
                                  "_api_key", "_signature")):
            raise CredentialRailsDenied(
                "request URL query must not carry credentials "
                f"(key {lowered!r}); refused")
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    request_url = urllib.parse.urlunparse(
        (scheme, netloc, path, "", parsed.query, ""))
    display = urllib.parse.urlunparse((scheme, netloc, path, "", "", ""))
    effective_port = port or (443 if scheme == "https" else 80)
    return request_url, display, host, effective_port


def _validate_caller_headers(headers: Dict[str, str]) -> Dict[str, str]:
    if len(headers) > 16:
        raise CredentialRailsDenied("too many caller headers; refused")
    clean: Dict[str, str] = {}
    for name, value in headers.items():
        key = str(name or "").strip()
        lowered = key.lower()
        if not _HEADER_NAME_RE.match(key) or \
                lowered in _FORBIDDEN_CALLER_HEADERS or \
                any(word in lowered for word in
                    ("token", "secret", "password", "cookie", "auth",
                     "api-key", "apikey", "session")):
            raise CredentialRailsDenied(
                f"caller header {key!r} refused: credential headers are "
                "injected by the executor only")
        text = str(value or "")
        if len(text) > 512 or any(c in text for c in "\r\n\x00"):
            raise CredentialRailsDenied(
                f"caller header {key!r} has an invalid value; refused")
        clean[key] = text
    return clean


# ---------------------------------------------------------------------------
# Executor
# ---------------------------------------------------------------------------

class CredentialExecutor:
    """Bounded, audited, authenticated read-only request executor."""

    def __init__(self, action: str, ctx: AuthenticatedCheckContext,
                 credentials: Any,
                 transport: Optional[Callable] = None) -> None:
        self.action = str(action or "").strip()
        if not self.action:
            raise ValueError("action name is required")
        self.ctx = ctx
        refs = ([credentials] if isinstance(credentials, CredentialRef)
                else list(credentials or []))
        self.credential = select_credential(refs)
        self.transport = transport
        self.planned: List[str] = []
        self.requests_made = 0
        self._total_bytes = 0
        self._active_secret: Optional[SecretValue] = None
        self.warnings: List[str] = []
        if self.credential.kind != "session-token":
            self.warnings.append(
                f"using a {self.credential.kind} for principal "
                f"{self.credential.principal}; prefer a short-lived "
                "session token")

    def __repr__(self) -> str:
        return (f"CredentialExecutor(action={self.action!r}, "
                f"credential={self.credential!r}, "
                f"requests_made={self.requests_made})")

    # -- audit -----------------------------------------------------------
    def _audit(self, decision: str, detail: str, target: str = "") -> None:
        if self._active_secret is not None:
            detail = self._active_secret.scrub(detail)
            target = self._active_secret.scrub(target)
        else:
            detail, target = _scrub(detail), _scrub(target)
        self.ctx.audit.record(
            self.action, mode="credential-rails", target=target,
            decision=decision,
            detail=f"principal={self.credential.principal}; {detail}",
            decider=self.ctx.decider)

    def _deny(self, reason: str, target: str = "") -> CredentialRailsDenied:
        self._audit("denied", reason, target)
        return CredentialRailsDenied(f"{self.action}: {reason}")

    # -- rails -----------------------------------------------------------
    def _approval_ok(self) -> bool:
        gate = self.ctx.approval_gate
        if gate is None:
            return False
        try:
            check = getattr(gate, "check", None)
            if callable(check):
                return bool(check(self.action, "active-probe"))
            if callable(gate):
                try:
                    arity = len(inspect.signature(gate).parameters)
                except (TypeError, ValueError):
                    arity = 2
                if arity >= 2:
                    return bool(gate(self.action, "active-probe"))
                if arity == 1:
                    return bool(gate(self.action))
                return bool(gate())
        except Exception:
            return False  # a failing approval path denies, never approves
        return False

    def prepare(self, requests: Sequence[AuthenticatedRequest]) -> List[str]:
        """Validate the plan against every rail; raise on denial (audited).

        Rails apply to dry-run too, but the credential is resolved only in
        :meth:`execute`, after this passes, and never for a dry-run.
        """
        ctx = self.ctx
        reqs = list(requests or [])
        try:
            ctx.kill_switch.check(self.action)
        except KillSwitchEngaged:
            raise self._deny("kill switch engaged") from None
        if not reqs:
            raise self._deny("no requests given")
        if len(reqs) > MAX_PLANNED:
            raise self._deny(
                f"bounded to {MAX_PLANNED} planned requests "
                f"({len(reqs)} given)")
        validated: List[Tuple[AuthenticatedRequest, str, str]] = []
        for req in reqs:
            if req.method not in READ_ONLY_METHODS:
                raise self._deny(
                    f"method {req.method or '?'} refused: authenticated "
                    "rails are read-only (GET/HEAD only)",
                    _display_url(req.url))
            try:
                request_url, display, _host, _port = _validate_url(req.url)
                _validate_caller_headers(req.headers)
            except CredentialRailsDenied as exc:
                raise self._deny(str(exc), _display_url(req.url)) from None
            validated.append((req, request_url, display))
        if not ctx.authorized:
            raise self._deny(
                "authenticated checks require authorized=True "
                "(--authorized)")
        if not ctx.allowlist:
            raise self._deny("explicit target allowlist required")
        for _req, request_url, display in validated:
            if not ctx.allowlist.matches_host(request_url):
                raise self._deny(f"target not in allowlist: {display}",
                                 display)
        if ctx.execute and self.transport is None:
            raise self._deny(
                "no transport injected; authenticated rails have no "
                "default network transport")
        if not self._approval_ok():
            raise self._deny(
                "approval gate denied (approval callback is required; "
                "deny is the default)")
        self.planned = [f"{req.method} {display}"
                        for req, _u, display in validated]
        self._audit(
            "approved" if ctx.execute else "approved-dry-run",
            ("execute" if ctx.execute else "dry-run plan only")
            + f"; {len(self.planned)} planned request(s); "
            f"kind={self.credential.kind}",
            ", ".join(sorted({d for _r, _u, d in validated}))[:500])
        return list(self.planned)

    # -- execution ---------------------------------------------------------
    def execute(self, requests: Sequence[AuthenticatedRequest]
                ) -> CredentialRunResult:
        reqs = list(requests or [])
        planned = self.prepare(reqs)
        ctx = self.ctx
        responses: List[CredentialResponse] = []
        checks: List[Dict[str, Any]] = []
        errors: List[str] = []
        denied: List[str] = []
        made_before = self.requests_made

        def result() -> CredentialRunResult:
            return CredentialRunResult(
                action=self.action, dry_run=ctx.dry_run,
                planned_requests=planned, responses=responses,
                checks=checks, errors=errors, denied=denied,
                warnings=list(self.warnings),
                requests_made=self.requests_made - made_before,
                credential=self.credential.to_dict(),
                audit=[dict(e) for e in ctx.audit.entries
                       if e.get("action") == self.action])

        if ctx.dry_run:
            return result()
        if self.requests_made >= ctx.max_requests or \
                self._total_bytes >= ctx.max_total_bytes:
            # Budget already exhausted: never touch the credential.
            denied.append(
                "request/byte budget exhausted; remaining checks skipped")
            self._audit("denied", denied[-1])
            return result()

        try:
            secret = self.credential.resolve()
        except CredentialRailsDenied as exc:
            raise self._deny(str(exc)) from None
        self._active_secret = secret
        started = ctx.clock()
        last_started: Optional[float] = None
        stop = False
        try:
            for req in reqs:
                if stop:
                    break
                current, display, host, port = _validate_url(req.url)
                caller_headers = _validate_caller_headers(req.headers)
                for hop in range(ctx.max_redirects + 1):
                    # Rails re-checked before every single request.
                    try:
                        ctx.kill_switch.check(self.action)
                    except KillSwitchEngaged:
                        denied.append("kill switch engaged; run stopped")
                        self._audit("denied", "kill switch engaged "
                                    "mid-run; remaining requests skipped",
                                    display)
                        stop = True
                        break
                    if ctx.clock() - started > ctx.max_duration_seconds:
                        denied.append(
                            "duration bound exceeded "
                            f"({ctx.max_duration_seconds}s); run stopped")
                        self._audit("denied", denied[-1], display)
                        stop = True
                        break
                    if self.requests_made >= ctx.max_requests:
                        denied.append(
                            "request budget exhausted "
                            f"({ctx.max_requests} requests); remaining "
                            "checks skipped")
                        self._audit("denied", denied[-1], display)
                        stop = True
                        break
                    remaining = ctx.max_total_bytes - self._total_bytes
                    if remaining <= 0:
                        denied.append(
                            "total byte budget exhausted "
                            f"({ctx.max_total_bytes} bytes); remaining "
                            "checks skipped")
                        self._audit("denied", denied[-1], display)
                        stop = True
                        break
                    if not ctx.allowlist.matches_host(current):
                        denied.append(
                            f"target not in allowlist: {display}")
                        self._audit("denied", denied[-1], display)
                        break
                    if last_started is not None:
                        wait = (1.0 / ctx.max_rate_per_second
                                - (ctx.clock() - last_started))
                        if wait > 0:
                            ctx.sleep(wait)
                    effective_max = min(ctx.max_bytes, remaining)
                    headers = {
                        "Accept": "application/json, application/xml, */*",
                        "User-Agent": "WebRipper-credential-rails",
                    }
                    headers.update(caller_headers)
                    # Injection point: host is allowlisted (checked above),
                    # scheme/host already validated; header dict is
                    # cleared as soon as the transport returns.
                    headers[self.credential.header_name] = \
                        secret.header_value(self.credential.scheme)
                    self.requests_made += 1
                    last_started = ctx.clock()
                    try:
                        raw = self.transport(  # type: ignore[misc]
                            req.method, current, headers, ctx.timeout,
                            effective_max)
                    except Exception as exc:
                        message = secret.scrub(
                            f"{req.method} {display}: {exc}")
                        errors.append(message)
                        self._audit("failed", message, display)
                        break
                    finally:
                        headers.clear()
                    status, resp_headers, body = self._normalize(raw)
                    if status <= 0 or status > 599:
                        message = (f"{req.method} {display}: transport "
                                   f"returned invalid status {status}")
                        errors.append(message)
                        self._audit("failed", message, display)
                        break
                    bounded = body[:effective_max]
                    truncated = len(body) > effective_max
                    self._total_bytes += len(bounded)
                    content_type = self._content_type(resp_headers)
                    self._audit(
                        "executed",
                        f"{req.method} -> {status} ({len(bounded)} bytes)",
                        display)
                    if status in _REDIRECT_STATUSES:
                        location = self._header(resp_headers, "Location")
                        if location:
                            nxt = self._redirect_target(
                                current, display, host, port, location,
                                denied)
                            if nxt is None:
                                break
                            if hop == ctx.max_redirects:
                                message = (
                                    f"redirect limit "
                                    f"({ctx.max_redirects}) reached at "
                                    f"{display}")
                                errors.append(message)
                                self._audit("denied", message, display)
                                break
                            current, display, host, port = nxt
                            continue
                    responses.append(CredentialResponse(
                        status=status, url=display,
                        body=bounded if ctx.store_bodies else b"",
                        body_bytes=len(bounded), truncated=truncated,
                        content_type=content_type))
                    checks.append({
                        "method": req.method, "url": display,
                        "status": status, "bytes": len(bounded),
                        "content_type": content_type,
                        "truncated": truncated,
                    })
                    if status in _STOP_STATUSES:
                        denied.append(
                            f"provider returned {status}; stopping run "
                            "to avoid credential lockout")
                        self._audit("denied", denied[-1], display)
                        stop = True
                    break
        finally:
            # A hostile/buggy endpoint may echo the credential back in a
            # redirect URL or error path; scrub every report-bound field
            # with the exact value before wiping it.
            planned[:] = [secret.scrub(p) for p in planned]
            errors[:] = [secret.scrub(e) for e in errors]
            denied[:] = [secret.scrub(d) for d in denied]
            for check in checks:
                check["url"] = secret.scrub(check["url"])
            for response in responses:
                response.url = secret.scrub(response.url)
            secret.wipe()
            self._active_secret = None
        return result()

    # -- helpers -----------------------------------------------------------
    def _redirect_target(self, current: str, display: str, host: str,
                         port: int, location: str,
                         denied: List[str]
                         ) -> Optional[Tuple[str, str, str, int]]:
        joined = urllib.parse.urljoin(current, location)
        try:
            nxt_url, nxt_display, nxt_host, nxt_port = _validate_url(joined)
        except CredentialRailsDenied as exc:
            denied.append(f"redirect refused: {exc}")
            self._audit("denied", denied[-1], display)
            return None
        if current.startswith("https://") and \
                nxt_url.startswith("http://"):
            denied.append(
                f"redirect downgrade https->http refused: {nxt_display}")
            self._audit("denied", denied[-1], display)
            return None
        if not self.ctx.allowlist.matches_host(nxt_url):
            denied.append(
                f"redirect target not in allowlist: {nxt_display}")
            self._audit("denied", denied[-1], display)
            return None
        if (nxt_host, nxt_port) != (host, port):
            denied.append(
                "redirect to a different host refused: credential is "
                f"never forwarded cross-host ({nxt_display})")
            self._audit("denied", denied[-1], display)
            return None
        return nxt_url, nxt_display, nxt_host, nxt_port

    @staticmethod
    def _normalize(raw: Any) -> Tuple[int, Dict[str, str], bytes]:
        if isinstance(raw, dict):
            status = raw.get("status", 0)
            headers = raw.get("headers", {}) or {}
            body = raw.get("body", b"") or b""
        else:
            status = getattr(raw, "status", 0)
            headers = getattr(raw, "headers", {}) or {}
            body = getattr(raw, "body", b"") or b""
        if not isinstance(headers, dict):
            try:
                headers = dict(headers)
            except (TypeError, ValueError):
                headers = {}
        if isinstance(body, str):
            body = body.encode("utf-8", "ignore")
        elif isinstance(body, (bytearray, memoryview)):
            body = bytes(body)
        elif not isinstance(body, bytes):
            body = b""
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            status_int = 0
        return status_int, {str(k): str(v) for k, v in headers.items()}, body

    @staticmethod
    def _header(headers: Dict[str, str], name: str) -> str:
        for key, value in headers.items():
            if key.lower() == name.lower():
                return value
        return ""

    @classmethod
    def _content_type(cls, headers: Dict[str, str]) -> str:
        raw = cls._header(headers, "Content-Type").split(";")[0].strip()
        if re.match(r"^[\w.+-]+/[\w.+-]+$", raw):
            return raw[:120]
        return ""


__all__ = [
    "AuthenticatedCheckContext", "AuthenticatedRequest",
    "CredentialExecutor", "CredentialRailsDenied", "CredentialRef",
    "CredentialResponse", "CredentialRunResult", "CredentialUnavailable",
    "SecretValue", "select_credential", "READ_ONLY_METHODS",
    "CREDENTIAL_KINDS", "MAX_REQUESTS", "MAX_BYTES", "MAX_TOTAL_BYTES",
    "MAX_TIMEOUT", "MAX_REDIRECTS", "MAX_RATE_PER_SECOND",
]
