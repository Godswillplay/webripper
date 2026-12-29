"""Template request clustering and host calibration helpers.

Clustering groups requests by method + path shape for reporting, while the
runner deduplicates only byte-identical safe requests (same method, URL,
headers and body).  Calibration gives the runner a random-path baseline for
a host so catch-all / soft-404 responses do not manufacture findings.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from .models import Template


_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def path_shape(url_or_path: str) -> str:
    """Normalise a URL/path to its route shape.

    Concrete object identifiers collapse to ``{id}``; query *names* are kept
    (values are not part of the shape).
    """
    text = str(url_or_path or "")
    # Template placeholders are shape, not concrete values.
    text = re.sub(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", r"{\1}", text)
    text = re.sub(r"^\{(?:BaseURL|RootURL)\}", "", text)
    try:
        parts = urlsplit(text)
        path = parts.path or text
        query = parts.query
    except ValueError:
        path, query = text, ""
    segments: List[str] = []
    for segment in path.split("/"):
        if not segment:
            continue
        if segment.isdigit() or _UUID_RE.match(segment) or _HEX_RE.match(segment):
            segments.append("{id}")
        elif _TOKEN_RE.match(segment) and any(ch.isdigit() for ch in segment):
            segments.append("{id}")
        else:
            segments.append(segment)
    shape = "/" + "/".join(segments)
    names = sorted({name for name, _ in parse_qsl(query, keep_blank_values=True)})
    if names:
        shape += "?" + "&".join(names)
    return shape


def cluster_key(method: str, url_or_path: str) -> str:
    return f"{(method or 'GET').upper()} {path_shape(url_or_path)}"


def request_signature(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: str,
    follow_redirects: bool = False,
) -> Tuple[Any, ...]:
    """Exact identity used for safe request deduplication."""
    header_items = tuple(sorted(
        (str(k).lower(), str(v)) for k, v in (headers or {}).items()
    ))
    body_hash = hashlib.sha256((body or "").encode("utf-8")).hexdigest()
    return ((method or "GET").upper(), url, header_items, body_hash, bool(follow_redirects))


def is_dedupable(method: str) -> bool:
    """Only safe/idempotent methods are ever deduplicated."""
    return (method or "GET").upper() in _SAFE_METHODS


def cluster_template_requests(templates: Sequence[Template]) -> List[Dict[str, Any]]:
    """Static cluster plan for a template set (no requests are sent)."""
    clusters: Dict[str, Dict[str, Any]] = {}
    for template in templates:
        if template.skipped:
            continue
        for request in template.requests:
            for raw_path in request.paths:
                key = cluster_key(request.method, raw_path)
                cluster = clusters.setdefault(key, {
                    "key": key,
                    "method": request.method.upper(),
                    "path_shape": path_shape(raw_path),
                    "requests": 0,
                    "templates": [],
                    "paths": [],
                })
                cluster["requests"] += 1
                if template.id not in cluster["templates"]:
                    cluster["templates"].append(template.id)
                if raw_path not in cluster["paths"]:
                    cluster["paths"].append(raw_path)
    return sorted(clusters.values(), key=lambda c: (-c["requests"], c["key"]))


@dataclass
class HostCalibration:
    """Random-path baseline for one origin."""

    origin: str
    url: str
    status: int = 0
    body_hash: str = ""
    body_size: int = 0
    error: str = ""
    # Response object is retained for matcher evaluation by the runner; it
    # is intentionally excluded from the serialised summary.
    response: Any = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return not self.error and self.status > 0

    @property
    def looks_like_catch_all(self) -> bool:
        """A random path answering 2xx/3xx suggests soft-404 behaviour."""
        return self.ok and 200 <= self.status < 400

    def to_dict(self) -> Dict[str, Any]:
        return {
            "origin": self.origin,
            "url": self.url,
            "status": self.status,
            "body_hash": self.body_hash,
            "body_size": self.body_size,
            "error": self.error,
            "catch_all_suspected": self.looks_like_catch_all,
        }


def calibration_url(target_url: str) -> str:
    """Random, unguessable path on the target origin."""
    parts = urlsplit(target_url)
    token = secrets.token_hex(12)
    return f"{parts.scheme}://{parts.netloc}/.__webripper_calibration_{token}"


def body_similarity(left: str, right: str) -> float:
    """Cheap token-set similarity in [0, 1] for calibration comparisons."""
    def tokens(text: str) -> set:
        return set(re.findall(r"[A-Za-z0-9_./:-]{2,}", (text or "").lower()))

    a, b = tokens(left), tokens(right)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)
