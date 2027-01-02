"""Bounded traffic and outcome bookkeeping for a scan run.

Two small in-memory ledgers live here:

* :class:`TrafficLedger` keeps one compact row per HTTP exchange the
  scanner/validator layer makes (never full bodies, never credentials).
* :class:`OutcomeMatrix` keeps one row per (endpoint, check family) pair
  describing what that family concluded about that endpoint, including
  the negative results ("tested, nothing found") that reports usually drop.

Both are deliberately plain data structures with hard caps so a long scan
cannot grow them without bound.  A context variable carries the active
traffic ledger plus a source label (scanner name, "crawler", "validator")
so HTTP helpers can record without threading extra parameters through
every call site.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_TRAFFIC_ROWS = 5000
MAX_SNIPPET_CHARS = 512
MAX_OUTCOME_ROWS = 10000

# Normalized (lowercase, -/_/. removed) credential-bearing names.  Matching
# is by normalized form plus credential substrings, so accessToken,
# client_secret, X-Amz-Signature and friends cannot slip past an exact
# snake_case allowlist.
_SENSITIVE_NORMALIZED = {
    "token", "accesstoken", "refreshtoken", "idtoken", "authtoken",
    "sessiontoken", "csrftoken", "apikey", "appkey", "key", "password",
    "passwd", "pwd", "secret", "clientsecret", "session", "sessionid",
    "jsessionid", "phpsessid", "auth", "authorization", "signature",
    "sig", "code", "jwt", "privatekey", "credential", "credentials",
    "xamzsignature", "xamzcredential", "xamzsecuritytoken",
    "awsaccesskeyid", "googleaccessid", "cookie", "setcookie",
}
_SENSITIVE_SUBSTRINGS = (
    "token", "secret", "password", "passwd", "apikey", "signature",
    "authorization", "cookie", "privatekey",
)
# C0/C1 controls + DEL: target-controlled text must not carry ANSI escape
# sequences into terminals, reports or drafts.  Tab/newline survive in
# snippets; URLs and header names strip those too (see callers).
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CONTROL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_AUTH_LINE_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization)(\s*:\s*)[^\r\n]+")
_COOKIE_LINE_RE = re.compile(r"(?i)\b(cookie|set-cookie)(\s*:\s*)[^\r\n]+")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{4,}")
_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?(?:password|passwd|pwd|secret|client[_-]?secret|"
    r"api[_-]?key|app[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|auth[_-]?token|session[_-]?id|sessionid|jsessionid|"
    r"private[_-]?key|token)[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"
)
_USERINFO_FALLBACK_RE = re.compile(r"(://)[^/@\s]*@")


def strip_controls(text: Any, *, keep_whitespace: bool = True) -> str:
    """Remove ANSI/control characters from target-controlled text."""
    pattern = _CONTROL_RE if keep_whitespace else _CONTROL_ALL_RE
    return pattern.sub("", str(text or ""))


def _normalize_name(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").strip().lower())


def is_sensitive_name(name: Any) -> bool:
    """True if a query/header/setting name looks credential-bearing."""
    norm = _normalize_name(name)
    if not norm:
        return False
    return norm in _SENSITIVE_NORMALIZED or any(
        s in norm for s in _SENSITIVE_SUBSTRINGS)

OUTCOMES = ("tested-clean", "finding", "inconclusive", "skipped")
_OUTCOME_RANK = {"skipped": 0, "tested-clean": 1, "inconclusive": 2, "finding": 3}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_headers(headers: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Copy headers with credential-bearing values replaced."""
    out: Dict[str, str] = {}
    for key, value in (headers or {}).items():
        name = strip_controls(key, keep_whitespace=False).strip()
        if not name:
            continue
        out[name] = ("[redacted]" if is_sensitive_name(name)
                     else strip_controls(value)[:256])
    return out


def redact_url(url: str) -> str:
    """Strip userinfo and credential-looking query values from a URL.

    Never raises and is idempotent: ledger rows store the redacted form
    and later passes redact it again, so an IPv6 literal must keep its
    brackets (``http://[::1]:8899``) and a malformed port must not blow
    up finalization (that once emptied both ledgers in the report).
    """
    text = strip_controls(url, keep_whitespace=False)
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        try:
            port = parts.port
        except ValueError:
            port = None  # malformed/out-of-range port: drop it, keep host
    except ValueError:
        # Unparseable (e.g. invalid IPv6 literal): never echo the raw URL
        # back, it may carry userinfo credentials.  Strip userinfo and
        # any credential-looking query values textually.
        cleaned = _USERINFO_FALLBACK_RE.sub(r"\1", text)
        cleaned = _SECRET_KV_RE.sub(r"\1[redacted]", cleaned)
        return cleaned[:512]
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc = f"{netloc}:{port}"
    # ';' is a legacy query separator some servers honour; normalize it
    # so `?a=1;token=x` cannot hide the token inside another value.
    raw_query = parts.query.replace(";", "&")
    query = urlencode([
        (k, "[redacted]" if is_sensitive_name(k) else v)
        for k, v in parse_qsl(raw_query, keep_blank_values=True)
    ])
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))[:1024]


def _snippet(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        text = body[:MAX_SNIPPET_CHARS * 2].decode("utf-8", errors="ignore")
    else:
        # Cap before regex work: a hostile multi-MB body must not make
        # redaction itself the expensive step.
        text = str(body)[:MAX_SNIPPET_CHARS * 4]
    text = strip_controls(text)
    text = _AUTH_LINE_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _COOKIE_LINE_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", text)
    text = _BEARER_RE.sub(r"\1 [redacted]", text)
    text = _SECRET_KV_RE.sub(r"\1[redacted]", text)
    return text[:MAX_SNIPPET_CHARS]


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return out if out == out and abs(out) != float("inf") else default


def _body_bytes(body: Any) -> bytes:
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    return str(body).encode("utf-8", errors="ignore")


@dataclass
class TrafficRow:
    row_id: str
    at: str
    source: str
    method: str
    url: str
    status: int
    request_bytes: int
    response_bytes: int
    body_sha256: str
    elapsed_ms: float = 0.0
    error: str = ""
    request_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.row_id, "at": self.at, "source": self.source,
            "method": self.method, "url": self.url, "status": self.status,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "body_sha256": self.body_sha256,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "error": self.error,
            "request_headers": self.request_headers,
            "response_headers": self.response_headers,
            "body_snippet": self.body_snippet,
        }


class TrafficLedger:
    """Capped, thread-safe list of compact HTTP exchange rows."""

    def __init__(self, max_rows: int = MAX_TRAFFIC_ROWS) -> None:
        self.max_rows = max(1, int(max_rows))
        self._rows: List[TrafficRow] = []
        self._row_index: Dict[str, TrafficRow] = {}
        self._seq = 0
        self.dropped = 0
        self._lock = threading.Lock()

    def record(
        self,
        *,
        method: str,
        url: str,
        status: int = 0,
        source: str = "",
        request_body: Any = None,
        request_bytes: Optional[int] = None,
        response_body: Any = None,
        response_bytes: Optional[int] = None,
        body_sha256: str = "",
        elapsed_ms: float = 0.0,
        error: str = "",
        request_headers: Optional[Dict[str, Any]] = None,
        response_headers: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        resp = _body_bytes(response_body)
        digest = body_sha256 or (hashlib.sha256(resp).hexdigest() if resp else "")
        with self._lock:
            self._seq += 1
            row_id = f"tx-{self._seq:06d}"
            if len(self._rows) >= self.max_rows:
                self.dropped += 1
                return None
            row = TrafficRow(
                row_id=row_id, at=_now_iso(),
                source=strip_controls(source or current_source(), keep_whitespace=False)[:128],
                method=strip_controls(method or "GET", keep_whitespace=False).upper()[:16],
                url=redact_url(url),
                status=_safe_int(status),
                request_bytes=_safe_int(request_bytes if request_bytes is not None
                                        else len(_body_bytes(request_body))),
                response_bytes=_safe_int(response_bytes if response_bytes is not None else len(resp)),
                body_sha256=digest, elapsed_ms=_safe_float(elapsed_ms),
                error=strip_controls(error)[:256],
                request_headers=redact_headers(request_headers),
                response_headers=redact_headers(response_headers),
                body_snippet=_snippet(response_body),
            )
            self._rows.append(row)
            self._row_index[row_id] = row
            return row_id

    def amend_body(self, row_id: str, *, response_bytes: int,
                   body_sha256: str, snippet: bytes) -> None:
        """Fill in body facts learned after a row was first recorded (O(1) lookup)."""
        with self._lock:
            row = self._row_index.get(row_id)
            if row is not None:
                row.response_bytes = _safe_int(response_bytes)
                row.body_sha256 = body_sha256
                row.body_snippet = _snippet(snippet)

    @property
    def rows(self) -> List[TrafficRow]:
        with self._lock:
            return list(self._rows)

    def get(self, row_id: str) -> Optional[TrafficRow]:
        with self._lock:
            return self._row_index.get(str(row_id or ""))

    def __contains__(self, row_id: object) -> bool:
        with self._lock:
            return str(row_id or "") in self._row_index

    def ids_for_url(self, url: str, *, source: str = "", limit: int = 5) -> List[str]:
        """Most recent row ids whose URL matches ``url`` (fragment-insensitive)."""
        wanted = redact_url(url)
        if not wanted:
            return []
        hits = [r for r in self.rows if r.url == wanted]
        if source:
            same = [r for r in hits if r.source == source]
            if same:
                hits = same
        return [r.row_id for r in hits[-max(1, limit):]]

    def summary(self) -> Dict[str, Any]:
        rows = self.rows
        by_source: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        for row in rows:
            by_source[row.source or "unknown"] = by_source.get(row.source or "unknown", 0) + 1
            bucket = f"{row.status // 100}xx" if row.status else "error"
            by_status[bucket] = by_status.get(bucket, 0) + 1
        return {
            "total": len(rows), "dropped_over_cap": self.dropped,
            "cap": self.max_rows,
            "request_bytes": sum(r.request_bytes for r in rows),
            "response_bytes": sum(r.response_bytes for r in rows),
            "by_source": dict(sorted(by_source.items())),
            "by_status": dict(sorted(by_status.items())),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {"summary": self.summary(),
                "exchanges": [r.to_dict() for r in self.rows]}


@dataclass
class OutcomeRow:
    endpoint: str
    family: str
    outcome: str
    reason: str = ""
    exchange_ids: List[str] = field(default_factory=list)
    finding_titles: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint": self.endpoint, "check_family": self.family,
            "outcome": self.outcome, "reason": self.reason,
            "exchange_ids": list(self.exchange_ids),
            "finding_titles": list(self.finding_titles),
        }


class OutcomeMatrix:
    """Capped (endpoint, check family) -> outcome table.

    When a pair is recorded twice the stronger outcome wins
    (finding > inconclusive > tested-clean > skipped), so a later clean
    re-check never erases an earlier finding.
    """

    def __init__(self, max_rows: int = MAX_OUTCOME_ROWS) -> None:
        self.max_rows = max(1, int(max_rows))
        self._rows: Dict[Tuple[str, str], OutcomeRow] = {}
        self.dropped = 0
        self._lock = threading.Lock()

    def record(
        self, endpoint: str, family: str, outcome: str, *,
        reason: str = "", exchange_ids: Sequence[str] = (),
        finding_title: str = "",
    ) -> None:
        if outcome not in _OUTCOME_RANK or not endpoint or not family:
            return
        key = (redact_url(endpoint), str(family))
        with self._lock:
            row = self._rows.get(key)
            if row is None:
                if len(self._rows) >= self.max_rows:
                    self.dropped += 1
                    return
                row = OutcomeRow(endpoint=key[0], family=key[1], outcome=outcome)
                self._rows[key] = row
            if _OUTCOME_RANK[outcome] >= _OUTCOME_RANK[row.outcome]:
                row.outcome = outcome
                if reason:
                    row.reason = str(reason)[:256]
            for tx in exchange_ids:
                if tx and tx not in row.exchange_ids and len(row.exchange_ids) < 5:
                    row.exchange_ids.append(tx)
            if finding_title and finding_title not in row.finding_titles:
                row.finding_titles.append(str(finding_title)[:200])

    @property
    def rows(self) -> List[OutcomeRow]:
        with self._lock:
            return sorted(self._rows.values(), key=lambda r: (r.endpoint, r.family))

    def summary(self) -> Dict[str, Any]:
        rows = self.rows
        counts = {name: 0 for name in OUTCOMES}
        endpoints = set()
        families = set()
        for row in rows:
            counts[row.outcome] += 1
            endpoints.add(row.endpoint)
            families.add(row.family)
        tested = counts["tested-clean"] + counts["finding"] + counts["inconclusive"]
        return {
            "total_pairs": len(rows), "endpoints": len(endpoints),
            "check_families": sorted(families), "counts": counts,
            "tested_pairs": tested,
            "coverage_percent": round(100.0 * tested / len(rows), 1) if rows else 0.0,
            "dropped_over_cap": self.dropped, "cap": self.max_rows,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {"summary": self.summary(),
                "outcomes": [r.to_dict() for r in self.rows]}


# ---------------------------------------------------------------------------
# Active-ledger context
# ---------------------------------------------------------------------------

_active_ledger: ContextVar[Optional[TrafficLedger]] = ContextVar(
    "webripper_traffic_ledger", default=None)
_active_source: ContextVar[str] = ContextVar("webripper_traffic_source", default="")


def current_ledger() -> Optional[TrafficLedger]:
    return _active_ledger.get()


def current_source() -> str:
    return _active_source.get()


@contextmanager
def ledger_context(ledger: Optional[TrafficLedger], source: str = "") -> Iterator[None]:
    token_l = _active_ledger.set(ledger)
    token_s = _active_source.set(source or _active_source.get())
    try:
        yield
    finally:
        _active_ledger.reset(token_l)
        _active_source.reset(token_s)


@contextmanager
def source_context(source: str) -> Iterator[None]:
    token = _active_source.set(source)
    try:
        yield
    finally:
        _active_source.reset(token)


def record_exchange(**kwargs: Any) -> Optional[str]:
    """Record into the active ledger if one is installed; else no-op."""
    ledger = current_ledger()
    if ledger is None:
        return None
    try:
        return ledger.record(**kwargs)
    except Exception:
        return None


class _RecordingResponse:
    """urllib response wrapper that feeds the exchange ledger.

    The row is recorded as soon as response headers arrive (so the
    request is counted even if the caller never reads the body) and
    body facts are amended as the caller reads, mirroring the aiohttp
    trace behaviour.  All other attributes pass through untouched.
    """

    def __init__(self, resp: Any, row_id: Optional[str], started: float) -> None:
        object.__setattr__(self, "_resp", resp)
        object.__setattr__(self, "_row_id", row_id)
        object.__setattr__(self, "_started", started)
        object.__setattr__(self, "_hash", hashlib.sha256())
        object.__setattr__(self, "_snippet", bytearray())
        object.__setattr__(self, "_resp_bytes", 0)

    def __getattr__(self, name: str) -> Any:
        return getattr(object.__getattribute__(self, "_resp"), name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(object.__getattribute__(self, "_resp"), name, value)

    def __enter__(self) -> "_RecordingResponse":
        resp = object.__getattribute__(self, "_resp")
        if hasattr(resp, "__enter__"):
            resp.__enter__()
        return self

    def __exit__(self, *exc: Any) -> Any:
        self.close()
        return False

    def _amend(self) -> None:
        ledger = current_ledger()
        row_id = object.__getattribute__(self, "_row_id")
        if ledger is not None and row_id:
            ledger.amend_body(
                row_id,
                response_bytes=object.__getattribute__(self, "_resp_bytes"),
                body_sha256=object.__getattribute__(self, "_hash").hexdigest()
                if object.__getattribute__(self, "_resp_bytes") else "",
                snippet=bytes(object.__getattribute__(self, "_snippet")),
            )

    def read(self, *args: Any, **kwargs: Any) -> Any:
        data = object.__getattribute__(self, "_resp").read(*args, **kwargs)
        if isinstance(data, (bytes, bytearray)) and data:
            object.__setattr__(self, "_resp_bytes",
                               object.__getattribute__(self, "_resp_bytes") + len(data))
            object.__getattribute__(self, "_hash").update(bytes(data))
            snippet = object.__getattribute__(self, "_snippet")
            if len(snippet) < MAX_SNIPPET_CHARS:
                snippet += bytes(data)[: MAX_SNIPPET_CHARS - len(snippet)]
            self._amend()
        return data

    def close(self) -> None:
        self._amend()
        resp = object.__getattribute__(self, "_resp")
        if hasattr(resp, "close"):
            resp.close()


def recorded_urlopen(req: Any, *, opener: Any = None, timeout: Any = None,
                     context: Any = None, source: str = "",
                     urlopen_fn: Any = None) -> Any:
    """``urlopen``/``opener.open`` that records the exchange in the ledger.

    Drop-in replacement for the urllib call sites (scanners, templates,
    chain verifier, auth probe) that previously bypassed the ledger and
    made request totals undercount true target traffic.  HTTPError /
    URLError semantics are preserved exactly: the exchange is recorded
    and the exception re-raised.
    """
    import urllib.error
    import urllib.request

    from .http_budget import acquire_budget
    acquire_budget(source or current_source() or "urllib")
    url = str(getattr(req, "full_url", "") or req or "")
    method = "GET"
    req_headers: Dict[str, Any] = {}
    req_body = None
    try:
        method = str(req.get_method() or "GET")
    except Exception:
        pass
    try:
        req_headers = dict(req.header_items())
    except Exception:
        pass
    req_body = getattr(req, "data", None)
    started = time.perf_counter()

    def _record(status: int, resp_headers: Any, error: str = "") -> Optional[str]:
        headers: Dict[str, Any] = {}
        try:
            headers = dict(resp_headers.items()) if resp_headers is not None else {}
        except Exception:
            headers = {}
        return record_exchange(
            method=method, url=url, status=status, source=source,
            request_body=req_body, request_headers=req_headers,
            response_headers=headers,
            elapsed_ms=(time.perf_counter() - started) * 1000.0,
            error=error,
        )

    try:
        if opener is not None:
            resp = opener.open(req, timeout=timeout)
        elif context is not None:
            resp = (urlopen_fn or urllib.request.urlopen)(
                req, timeout=timeout, context=context)
        else:
            resp = (urlopen_fn or urllib.request.urlopen)(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        _record(int(getattr(exc, "code", 0) or 0), getattr(exc, "headers", None))
        raise
    except Exception as exc:
        _record(0, None, error=str(getattr(exc, "reason", exc))[:256])
        raise
    row_id = _record(int(getattr(resp, "status", 0) or 0),
                     getattr(resp, "headers", None))
    if current_ledger() is None:
        return resp
    return _RecordingResponse(resp, row_id, started)


def aiohttp_trace_configs() -> list:
    """Trace configs that feed every aiohttp exchange into the ledger.

    Response bytes are hashed/snippeted from the chunk callback so the
    body is never re-read or consumed by bookkeeping.
    """
    try:
        import aiohttp
    except Exception:
        return []

    async def _start(session, ctx, params):  # noqa: ANN001
        # Hard budget: raise before the request is sent when spent.
        from .http_budget import acquire_budget
        acquire_budget(current_source() or "aiohttp")
        ctx.wr_started = time.perf_counter()
        ctx.wr_hash = hashlib.sha256()
        ctx.wr_snippet = bytearray()
        ctx.wr_resp_bytes = 0

    async def _chunk(session, ctx, params):  # noqa: ANN001
        # aiohttp fires this after on_request_end, so amend the row then.
        chunk = params.chunk or b""
        ctx.wr_hash.update(chunk)
        ctx.wr_resp_bytes += len(chunk)
        if len(ctx.wr_snippet) < MAX_SNIPPET_CHARS:
            ctx.wr_snippet += chunk[: MAX_SNIPPET_CHARS - len(ctx.wr_snippet)]
        ledger = current_ledger()
        row_id = getattr(ctx, "wr_row_id", None)
        if ledger is not None and row_id:
            ledger.amend_body(row_id, response_bytes=ctx.wr_resp_bytes,
                              body_sha256=ctx.wr_hash.hexdigest(),
                              snippet=bytes(ctx.wr_snippet))

    def _finish(ctx, method, url, status, req_headers, resp_headers, error=""):
        ctx.wr_row_id = record_exchange(
            method=method, url=str(url), status=status,
            request_headers=dict(req_headers or {}),
            response_headers=dict(resp_headers or {}),
            response_body=bytes(getattr(ctx, "wr_snippet", b"")),
            response_bytes=int(getattr(ctx, "wr_resp_bytes", 0)),
            body_sha256=ctx.wr_hash.hexdigest() if getattr(ctx, "wr_resp_bytes", 0) else "",
            elapsed_ms=(time.perf_counter() - getattr(ctx, "wr_started", time.perf_counter())) * 1000.0,
            error=error,
        )

    async def _end(session, ctx, params):  # noqa: ANN001
        _finish(ctx, params.method, params.url, params.response.status,
                params.headers, params.response.headers)

    async def _exc(session, ctx, params):  # noqa: ANN001
        _finish(ctx, params.method, params.url, 0,
                params.headers, {}, error=str(params.exception)[:256])

    cfg = aiohttp.TraceConfig()
    cfg.on_request_start.append(_start)
    cfg.on_response_chunk_received.append(_chunk)
    cfg.on_request_end.append(_end)
    cfg.on_request_exception.append(_exc)
    return [cfg]


# ---------------------------------------------------------------------------
# Deriving coverage + finding references from a finished report
# ---------------------------------------------------------------------------

def bind_finding_exchanges(recon: Any, ledger: TrafficLedger) -> int:
    """Bind findings to recorded exchanges; enforce VERIFIED binding.

    Proof-gated VERIFIED HTTP findings must bind by receipt (quote
    verbatim in a bound exchange, or captured-response hash identical
    to it) or by an explicitly claimed, corroborating exchange --
    a same-URL exchange alone never binds them, and unbound claims
    downgrade to POSSIBLE here, at ledger finalization.  Other
    findings keep URL association.  Claimed IDs that are not in the
    ledger are dropped as bindings and preserved under
    ``invalid_exchange_ids``.  Returns how many findings carry valid
    ``exchange_ids`` afterwards.
    """
    from .validation.receipt import (
        claimed_exchange_ids, enforce_exchange_binding,
        exchange_binding_required)

    bound = 0
    for result in getattr(recon, "scan_results", []) or []:
        source = getattr(result, "scanner_name", "") or ""
        for finding in getattr(result, "findings", []) or []:
            if not isinstance(getattr(finding, "metadata", None), dict):
                finding.metadata = {}
            meta = finding.metadata
            claimed = claimed_exchange_ids(finding)
            valid_claimed = [c for c in claimed if c in ledger]
            invalid = [c for c in claimed if c not in ledger]
            if invalid:
                meta["invalid_exchange_ids"] = invalid
            url_ids = ledger.ids_for_url(
                getattr(finding, "url", "") or "", source=source)

            if exchange_binding_required(finding):
                is_bound, _reason, _ids, _kind = enforce_exchange_binding(
                    finding, ledger, mutate=True)
                if not is_bound and url_ids:
                    # Same-URL traffic exists but does not carry the
                    # receipt: keep it as a debug trail, never as IDs
                    # that would imply the claim is exchange-bound.
                    meta["associated_exchange_ids"] = url_ids
            else:
                conf = str(getattr(finding, "confidence", "") or "").upper()
                if conf == "VERIFIED":
                    # Exempt tier / non-HTTP: stamp not-applicable.
                    enforce_exchange_binding(finding, ledger, mutate=True)
                ids = valid_claimed or url_ids
                if ids:
                    meta["exchange_ids"] = ids
                    if conf != "VERIFIED":
                        meta["exchange_bound"] = True
                        meta["exchange_binding"] = (
                            "claimed" if valid_claimed else "url")
                else:
                    meta.pop("exchange_ids", None)
                    if conf != "VERIFIED":
                        meta["exchange_bound"] = False
                        meta["exchange_binding"] = "unbound"
            if meta.get("exchange_ids"):
                bound += 1
    return bound


def build_outcome_matrix(recon: Any, ledger: TrafficLedger,
                         matrix: Optional[OutcomeMatrix] = None) -> OutcomeMatrix:
    """Derive per-endpoint outcomes from scan results + recorded traffic.

    For each check family (scanner) and each known endpoint:
    a finding on that endpoint wins; else traffic from that family to the
    endpoint means tested-clean (or inconclusive on 5xx/transport error);
    else the pair is recorded as skipped with the reason, which is what
    makes the coverage denominator honest.
    """
    matrix = matrix or OutcomeMatrix()
    endpoints: List[str] = []
    seen = set()

    def _add(url: Any) -> None:
        clean = redact_url(str(url or ""))
        if clean.startswith(("http://", "https://")) and clean not in seen:
            seen.add(clean)
            endpoints.append(clean)

    rip = getattr(recon, "rip_report", None)
    if rip is not None:
        for page in getattr(rip, "pages", []) or []:
            _add(page)
        for f in getattr(rip, "files", []) or []:
            _add(getattr(f, "url", ""))
        for req in getattr(rip, "captured_requests", []) or []:
            if isinstance(req, dict):
                _add(req.get("url", ""))
    _add(getattr(recon, "url", ""))
    for row in ledger.rows:
        _add(row.url)
    for result in getattr(recon, "scan_results", []) or []:
        for finding in getattr(result, "findings", []) or []:
            _add(getattr(finding, "url", ""))
    endpoints = endpoints[:1000]

    traffic_by_source: Dict[str, Dict[str, List[TrafficRow]]] = {}
    for row in ledger.rows:
        traffic_by_source.setdefault(row.source, {}).setdefault(row.url, []).append(row)

    for result in getattr(recon, "scan_results", []) or []:
        family = getattr(result, "scanner_name", "") or "unknown"
        finding_urls: Dict[str, List[str]] = {}
        for finding in getattr(result, "findings", []) or []:
            clean = redact_url(getattr(finding, "url", "") or "")
            if clean:
                finding_urls.setdefault(clean, []).append(getattr(finding, "title", ""))
        family_traffic = traffic_by_source.get(family, {})
        for endpoint in endpoints:
            rows = family_traffic.get(endpoint, [])
            ids = [r.row_id for r in rows[-5:]]
            if endpoint in finding_urls:
                matrix.record(endpoint, family, "finding",
                              reason="check produced a finding on this endpoint",
                              exchange_ids=ids,
                              finding_title=finding_urls[endpoint][0])
            elif rows:
                bad = [r for r in rows if r.status >= 500 or r.error]
                if bad and len(bad) == len(rows):
                    matrix.record(endpoint, family, "inconclusive",
                                  reason="only server/transport errors observed",
                                  exchange_ids=ids)
                else:
                    matrix.record(endpoint, family, "tested-clean",
                                  reason="check ran, no finding on this endpoint",
                                  exchange_ids=ids)
            else:
                matrix.record(endpoint, family, "skipped",
                              reason="no request from this check family to this endpoint")
    return matrix
