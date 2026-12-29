"""Import recorded traffic (HAR / raw HTTP) as scan surface.

Imported material is treated as untrusted and secret-bearing: credential
header values, cookie values, token-like query values and body values are
never retained.  What survives is the *shape* of the traffic -- methods,
redacted URLs, parameter and form-field names, header names, auth-header
presence, status codes, body sizes/hashes and a redacted snippet -- which
is exactly what discovery and the exchange ledger consume.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import parse_qsl, urlsplit

from .ledger import TrafficLedger, redact_headers, redact_url, strip_controls

MAX_ENTRIES = 5000
MAX_BODY_BYTES = 1_000_000

_AUTH_HEADERS = {"authorization", "cookie", "x-api-key", "api-key",
                 "x-auth-token", "auth-token", "proxy-authorization"}
_FORM_CONTENT_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")


def _clean_name(name: Any) -> str:
    """Header/cookie/param name with ANSI/control characters removed."""
    return strip_controls(name, keep_whitespace=False).strip()[:256]


def _header_dict(raw: Any) -> Dict[str, str]:
    """HAR header list / dict -> plain dict (values kept only in memory)."""
    out: Dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            name = _clean_name(k)
            if name:
                out[name] = str(v)
    elif isinstance(raw, list):
        for item in raw[:500]:
            if isinstance(item, dict) and item.get("name"):
                name = _clean_name(item["name"])
                if name:
                    out[name] = str(item.get("value") or "")
    return out


def _body_keys(body: Any, content_type: str = "") -> List[str]:
    """Field names from a JSON or form body; values are discarded."""
    keys: List[str] = []
    if isinstance(body, dict):
        keys.extend(str(k) for k in body.keys())
    elif isinstance(body, str) and body.strip():
        text = body.strip()[:MAX_BODY_BYTES]
        if text[:1] in "{[":
            try:
                doc = json.loads(text)
            except (ValueError, TypeError, RecursionError):
                doc = None
            if isinstance(doc, dict):
                keys.extend(str(k) for k in doc.keys())
            elif isinstance(doc, list) and doc and isinstance(doc[0], dict):
                keys.extend(str(k) for k in doc[0].keys())
        if not keys and ("=" in text or "form" in content_type):
            keys.extend(k for k, _ in parse_qsl(text, keep_blank_values=True))
        if not keys and "multipart" in content_type:
            keys.extend(re.findall(r'name="([^"]+)"', text))
    seen: List[str] = []
    for k in keys[:1000]:
        k = _clean_name(k)
        if k and k not in seen:
            seen.append(k)
    return seen[:100]


@dataclass
class ImportedExchange:
    method: str
    url: str                       # redacted
    status: int = 0
    request_header_names: List[str] = field(default_factory=list)
    response_header_names: List[str] = field(default_factory=list)
    auth_headers_present: List[str] = field(default_factory=list)
    query_params: List[str] = field(default_factory=list)
    body_params: List[str] = field(default_factory=list)
    form_fields: List[str] = field(default_factory=list)
    cookie_names: List[str] = field(default_factory=list)
    request_bytes: int = 0
    response_bytes: int = 0
    response_sha256: str = ""
    content_type: str = ""
    source: str = "import"

    @property
    def params(self) -> List[str]:
        out: List[str] = []
        for name in self.query_params + self.body_params + self.form_fields:
            if name not in out:
                out.append(name)
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method, "url": self.url, "status": self.status,
            "request_header_names": list(self.request_header_names),
            "response_header_names": list(self.response_header_names),
            "auth_headers_present": list(self.auth_headers_present),
            "query_params": list(self.query_params),
            "body_params": list(self.body_params),
            "form_fields": list(self.form_fields),
            "cookie_names": list(self.cookie_names),
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "response_sha256": self.response_sha256,
            "content_type": self.content_type,
            "source": self.source,
        }

    def to_captured_request(self) -> Dict[str, Any]:
        """Shape consumed by endpoint discovery (names only, no values)."""
        captured: Dict[str, Any] = {
            "url": self.url,
            "method": self.method,
            "resource_type": "imported",
            "headers": {name: "[redacted]" if name.lower() in _AUTH_HEADERS else ""
                        for name in self.request_header_names},
            "response_headers": {name: "" for name in self.response_header_names},
            "status": self.status,
        }
        body_keys = self.body_params or self.form_fields
        if body_keys:
            captured["post_data"] = {k: "" for k in body_keys}
        return captured


@dataclass
class ImportedSurface:
    source: str = "import"
    exchanges: List[ImportedExchange] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def endpoints(self) -> List[Dict[str, Any]]:
        seen: Dict[str, Dict[str, Any]] = {}
        for ex in self.exchanges:
            key = f"{ex.method} {ex.url}"
            entry = seen.setdefault(key, {
                "method": ex.method, "url": ex.url, "params": [],
                "auth_headers_present": [], "statuses": [],
            })
            for p in ex.params:
                if p not in entry["params"]:
                    entry["params"].append(p)
            for h in ex.auth_headers_present:
                if h not in entry["auth_headers_present"]:
                    entry["auth_headers_present"].append(h)
            if ex.status and ex.status not in entry["statuses"]:
                entry["statuses"].append(ex.status)
        return sorted(seen.values(), key=lambda e: (e["url"], e["method"]))

    @property
    def forms(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen = set()
        for ex in self.exchanges:
            if not ex.form_fields:
                continue
            sig = (ex.method, ex.url, tuple(ex.form_fields))
            if sig in seen:
                continue
            seen.add(sig)
            out.append({
                "action": ex.url, "method": ex.method,
                "path": urlsplit(ex.url).path or "/",
                "fields": [{"name": n, "type": "text"} for n in ex.form_fields],
            })
        return out

    def summary(self) -> Dict[str, Any]:
        hosts = sorted({urlsplit(e.url).netloc for e in self.exchanges
                        if urlsplit(e.url).netloc})
        return {
            "source": self.source,
            "exchanges": len(self.exchanges),
            "endpoints": len(self.endpoints),
            "forms": len(self.forms),
            "hosts": hosts,
            "auth_bearing_exchanges": sum(
                1 for e in self.exchanges if e.auth_headers_present),
            "truncated": self.truncated,
            "errors": list(self.errors),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "endpoints": self.endpoints,
            "forms": self.forms,
            "exchanges": [e.to_dict() for e in self.exchanges],
        }

    def record_into_ledger(self, ledger: TrafficLedger) -> int:
        """Seed the exchange ledger with redacted imported rows."""
        recorded = 0
        for ex in self.exchanges:
            row_id = ledger.record(
                method=ex.method, url=ex.url, status=ex.status,
                source=ex.source,
                request_bytes=ex.request_bytes,
                response_bytes=ex.response_bytes,
                body_sha256=ex.response_sha256,
                request_headers={n: "[redacted]" for n in ex.request_header_names},
                response_headers={n: "" for n in ex.response_header_names},
            )
            if row_id:
                recorded += 1
        return recorded

    def merge_into_rip_report(self, rip_report: Any) -> int:
        """Feed discovery: captured requests + page URLs, deduplicated."""
        if rip_report is None:
            return 0
        existing = {(str(r.get("method", "GET")).upper(), str(r.get("url", "")))
                    for r in (getattr(rip_report, "captured_requests", None) or [])
                    if isinstance(r, dict)}
        added = 0
        for ex in self.exchanges:
            key = (ex.method, ex.url)
            if key in existing:
                continue
            existing.add(key)
            rip_report.captured_requests.append(ex.to_captured_request())
            added += 1
            if ex.method == "GET" and ex.url not in rip_report.pages:
                rip_report.pages.append(ex.url)
        return added


def _exchange_from_parts(*, method: str, url: str, status: int,
                         request_headers: Dict[str, str],
                         response_headers: Dict[str, str],
                         request_body: Any, response_body: bytes,
                         content_type: str, source: str,
                         cookie_names: Optional[Sequence[str]] = None,
                         ) -> Optional[ImportedExchange]:
    clean_url = redact_url(url)
    if not clean_url.startswith(("http://", "https://")):
        return None
    req_ct = ""
    for k, v in request_headers.items():
        if k.lower() == "content-type":
            req_ct = v.lower()
    body_params = _body_keys(request_body, req_ct)
    form_fields = body_params if any(t in req_ct for t in _FORM_CONTENT_TYPES) else []
    if form_fields:
        body_params = []
    try:
        split_url = urlsplit(url)
        _ = split_url.port
    except ValueError:
        return None
    query = [_clean_name(k) for k, _ in parse_qsl(
        split_url.query.replace(";", "&"), keep_blank_values=True)][:200]
    cookies = list(cookie_names or [])
    if not cookies:
        for k, v in request_headers.items():
            if k.lower() == "cookie":
                cookies = [_clean_name(p.split("=", 1)[0])
                           for p in v.split(";") if p.strip()]
    resp = (response_body or b"")[:MAX_BODY_BYTES]
    if isinstance(request_body, str):
        request_len = len(request_body.encode("utf-8", "ignore"))
    elif isinstance(request_body, (bytes, bytearray)):
        request_len = len(request_body)
    elif isinstance(request_body, dict):
        request_len = len(request_body)
    else:
        request_len = 0
    return ImportedExchange(
        method=strip_controls(method or "GET", keep_whitespace=False).upper()[:16] or "GET",
        url=clean_url,
        status=int(status or 0),
        request_header_names=sorted(request_headers.keys()),
        response_header_names=sorted(response_headers.keys()),
        auth_headers_present=sorted(
            k for k in request_headers if k.lower() in _AUTH_HEADERS),
        query_params=list(dict.fromkeys(query)),
        body_params=body_params,
        form_fields=form_fields,
        cookie_names=[c for c in (_clean_name(c) for c in cookies) if c][:50],
        request_bytes=request_len,
        response_bytes=len(resp),
        response_sha256=hashlib.sha256(resp).hexdigest() if resp else "",
        content_type=strip_controls(content_type or "", keep_whitespace=False)[:128],
        source=source,
    )


def import_har(data: Any, *, source: str = "import:har") -> ImportedSurface:
    """Parse a HAR document (dict or JSON text) into redacted surface."""
    surface = ImportedSurface(source=source)
    if isinstance(data, (str, bytes)):
        try:
            data = json.loads(data)
        except (ValueError, TypeError, RecursionError) as exc:
            surface.errors.append(f"invalid HAR JSON: {exc}")
            return surface
    entries = []
    if isinstance(data, dict):
        log = data.get("log") if isinstance(data.get("log"), dict) else data
        entries = log.get("entries") or []
    if not isinstance(entries, list):
        surface.errors.append("HAR log.entries is not a list")
        return surface
    for entry in entries[:MAX_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        if not isinstance(req, dict) or not req.get("url"):
            continue
        post = req.get("postData") or {}
        req_body = post.get("text") if isinstance(post, dict) else ""
        if not isinstance(req_body, (str, dict)):
            req_body = ""
        if isinstance(post, dict) and post.get("params"):
            req_body = {str(p.get("name")): ""
                        for p in post["params"]
                        if isinstance(p, dict) and p.get("name")}
            req_headers = _header_dict(req.get("headers"))
            req_headers.setdefault(
                "Content-Type",
                str(post.get("mimeType") or "application/x-www-form-urlencoded"))
        else:
            req_headers = _header_dict(req.get("headers"))
        content = resp.get("content") or {} if isinstance(resp, dict) else {}
        resp_text = content.get("text") or "" if isinstance(content, dict) else ""
        if isinstance(content, dict) and content.get("encoding") == "base64":
            try:
                # Decode only enough base64 to fill the body cap; a
                # hostile HAR must not materialise an unbounded blob.
                raw_b64 = resp_text if isinstance(resp_text, str) else ""
                keep = ((MAX_BODY_BYTES + 2) // 3) * 4
                resp_body = base64.b64decode(raw_b64[:keep], validate=False)
            except (ValueError, TypeError):
                resp_body = b""
        else:
            resp_body = str(resp_text).encode("utf-8", "ignore")
        raw_cookies = req.get("cookies")
        cookie_names = (
            [str(c.get("name")) for c in raw_cookies if isinstance(c, dict) and c.get("name")]
            if isinstance(raw_cookies, list)
            else []
        )
        raw_status = resp.get("status") if isinstance(resp, dict) else 0
        try:
            status_int = int(raw_status) if not isinstance(raw_status, bool) and raw_status not in (None, "") else 0
        except (TypeError, ValueError, OverflowError):
            status_int = 0
        ex = _exchange_from_parts(
            method=str(req.get("method") or "GET"),
            url=str(req.get("url") or ""),
            status=status_int,
            request_headers=req_headers,
            response_headers=_header_dict(resp.get("headers"))
            if isinstance(resp, dict) else {},
            request_body=req_body or "",
            response_body=resp_body,
            content_type=str(content.get("mimeType") or "")
            if isinstance(content, dict) else "",
            source=source,
            cookie_names=cookie_names,
        )
        if ex:
            surface.exchanges.append(ex)
    surface.truncated = len(entries) > MAX_ENTRIES
    return surface


_REQUEST_LINE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$",
    re.IGNORECASE)
_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")


def import_raw_http(text: str, *, source: str = "import:raw",
                    default_scheme: str = "https") -> ImportedSurface:
    """Parse one or more raw HTTP requests (optionally each followed by a
    raw response).  Requests are split on request lines; a ``Host`` header
    supplies the authority for origin-form targets."""
    surface = ImportedSurface(source=source)
    lines = str(text or "").replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines) and len(surface.exchanges) < MAX_ENTRIES:
        m = _REQUEST_LINE.match(lines[i].strip())
        if not m:
            i += 1
            continue
        method, target = m.group(1).upper(), m.group(2)
        i += 1
        headers: Dict[str, str] = {}
        while i < len(lines) and lines[i].strip():
            if ":" in lines[i]:
                name, _, value = lines[i].partition(":")
                headers[name.strip()] = value.strip()
            i += 1
        i += 1  # blank line
        body_lines: List[str] = []
        length = 0
        for k, v in headers.items():
            if k.lower() == "content-length":
                try:
                    length = max(0, int(v))
                except ValueError:
                    length = 0
        if length:
            remaining = length
            while i < len(lines) and remaining > 0:
                chunk = lines[i]
                body_lines.append(chunk)
                remaining -= len(chunk.encode("utf-8", "ignore")) + 1
                i += 1
        else:
            while i < len(lines) and not _REQUEST_LINE.match(lines[i].strip()) \
                    and not _STATUS_LINE.match(lines[i].strip()):
                body_lines.append(lines[i])
                i += 1
        body = "\n".join(body_lines).strip("\n")
        # Optional paired response.
        status = 0
        resp_headers: Dict[str, str] = {}
        resp_body = b""
        if i < len(lines):
            sm = _STATUS_LINE.match(lines[i].strip())
            if sm:
                status = int(sm.group(1))
                i += 1
                while i < len(lines) and lines[i].strip():
                    if ":" in lines[i]:
                        name, _, value = lines[i].partition(":")
                        resp_headers[name.strip()] = value.strip()
                    i += 1
                i += 1
                resp_lines = []
                while i < len(lines) and not _REQUEST_LINE.match(lines[i].strip()):
                    resp_lines.append(lines[i])
                    i += 1
                resp_body = "\n".join(resp_lines).encode("utf-8", "ignore")
        if target.startswith(("http://", "https://")):
            url = target
        else:
            host = ""
            for k, v in headers.items():
                if k.lower() == "host":
                    host = v.strip()
            if not host:
                surface.errors.append(
                    f"raw request {method} {target} has no Host header; skipped")
                continue
            url = f"{default_scheme}://{host}{target if target.startswith('/') else '/' + target}"
        ex = _exchange_from_parts(
            method=method, url=url, status=status,
            request_headers=headers, response_headers=resp_headers,
            request_body=body, response_body=resp_body,
            content_type=resp_headers.get("Content-Type", ""),
            source=source,
        )
        if ex:
            surface.exchanges.append(ex)
    if not surface.exchanges and not surface.errors:
        surface.errors.append("no raw HTTP requests found")
    return surface


def import_traffic_file(path: str) -> ImportedSurface:
    """Import a .har/.json (HAR) or raw-request file by content sniffing."""
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        text = fh.read(20_000_000)
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return import_har(text, source=f"import:{path}")
    return import_raw_http(text, source=f"import:{path}")


def import_traffic_files(paths: Sequence[str]) -> ImportedSurface:
    merged = ImportedSurface(source="import")
    for path in paths or []:
        try:
            part = import_traffic_file(str(path))
        except OSError as exc:
            merged.errors.append(f"{path}: {exc}")
            continue
        merged.exchanges.extend(part.exchanges[:MAX_ENTRIES])
        merged.errors.extend(part.errors)
        merged.truncated = merged.truncated or part.truncated
    merged.exchanges = merged.exchanges[:MAX_ENTRIES]
    return merged
