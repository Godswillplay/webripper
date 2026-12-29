"""Client-side surface extraction from JS bundles and source maps.

Static, bounded, and secret-safe: hardcoded key *values* are never kept,
only a short hash fingerprint, length, and the variable name they were
assigned to.  Everything extracted here is a lead for discovery, graded
downstream by the proof gate like any other candidate.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlsplit

MAX_TEXT_BYTES = 2_000_000
MAX_ITEMS = 500

_ROUTE_PATTERNS = (
    re.compile(r"""\bpath\s*:\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""<Route\b[^>]*\bpath\s*=\s*[{]?\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""\b(?:navigate|push|replace|redirect)\s*\(\s*['"`](/(?:[^'"`\s]{0,200}))['"`]"""),
    re.compile(r"""<Link\b[^>]*\bto\s*=\s*[{]?\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""\bhref\s*[:=]\s*['"`](/[^'"`\s]{0,200})['"`]"""),
    re.compile(r"""\broute\s*\(\s*['"`]([^'"`]{1,200})['"`]"""),
)
_API_CALL = re.compile(
    r"""\b(?:fetch|axios(?:\.(get|post|put|patch|delete|head|options))?|"""
    r"""(?:http|api|client|request)\.(get|post|put|patch|delete|head|options))"""
    r"""\s*\(\s*['"`]([^'"`]{1,300})['"`]""",
    re.IGNORECASE)
_XHR_OPEN = re.compile(
    r"""\.open\s*\(\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]\s*,\s*['"`]([^'"`]{1,300})['"`]""",
    re.IGNORECASE)
_METHOD_IN_OPTS = re.compile(
    r"""\bmethod\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""",
    re.IGNORECASE)
_BODY_KEYS = re.compile(
    r"""\b(?:body|data|payload|params)\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{([^}]{0,2000})\}""",
    re.IGNORECASE | re.DOTALL)
_OBJECT_KEY = re.compile(r"""(?:^|[,{\s])['"]?([A-Za-z_$][\w$-]*)['"]?\s*:""")
_GRAPHQL_OP = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][\w]*)""")
_GRAPHQL_INLINE = re.compile(
    r"""(?:gql|graphql)\s*(?:\(\s*)?`([^`]{0,4000})`""", re.DOTALL)
_FLAG_PATTERNS = (
    re.compile(r"""\b(?:feature[_-]?flags?|flags)\s*[:=]\s*\{([^}]{0,4000})\}""",
               re.IGNORECASE | re.DOTALL),
    re.compile(r"""\b(?:isEnabled|hasFlag|flagEnabled|useFeatureFlag|"""
               r"""getFlag|variation)\s*\(\s*['"`]([A-Za-z0-9_.\-]{2,80})['"`]"""),
    re.compile(r"""\b(?:FEATURE|FLAG)_([A-Z0-9_]{2,60})\b"""),
)
_FLAG_KEY = re.compile(r"""['"]([A-Za-z0-9_.\-]{2,80})['"]\s*:""")
_KEY_ASSIGN = re.compile(
    r"""\b([A-Za-z_$][\w$]*(?:api[_-]?key|apikey|secret|access[_-]?token|"""
    r"""auth[_-]?token|private[_-]?key|client[_-]?secret)[\w$]*)\s*[:=]\s*"""
    r"""['"`]([^'"`\s]{8,200})['"`]""",
    re.IGNORECASE)
_KNOWN_KEY_SHAPES = (
    ("aws-access-key-id", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b")),
    ("stripe-secret-key", re.compile(r"\b(sk_(?:live|test)_[0-9A-Za-z]{16,})\b")),
    ("jwt", re.compile(r"\b(eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{5,})\b")),
)
_SOURCE_MAP_REF = re.compile(r"sourceMappingURL=([^\s'\"]+)")
_PLACEHOLDER_VALUES = frozenset({
    "your-api-key", "your_api_key", "changeme", "example", "placeholder",
    "xxxxxxxx", "test", "development", "production", "localhost",
})


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()[:12]


def _clean_path(raw: str) -> str:
    val = (raw or "").strip()
    if not val or val.startswith(("//", "data:", "blob:", "javascript:",
                                   "mailto:", "#", "${")):
        return ""
    if any(ch in val for ch in (" ", "\t", "\n", "<", ">", '"', "'")):
        return ""
    if val.startswith(("http://", "https://")):
        return val
    if not val.startswith("/"):
        # Router paths are often relative ("settings/profile").
        if re.fullmatch(r"[A-Za-z0-9_\-./:{}*]+", val):
            val = "/" + val
        else:
            return ""
    return val[:300]


@dataclass
class ClientSurface:
    routes: List[str] = field(default_factory=list)
    api_calls: List[Dict[str, Any]] = field(default_factory=list)
    graphql_operations: List[Dict[str, str]] = field(default_factory=list)
    feature_flags: List[str] = field(default_factory=list)
    hardcoded_keys: List[Dict[str, Any]] = field(default_factory=list)
    source_map_refs: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def merge(self, other: "ClientSurface") -> None:
        for attr in ("routes", "feature_flags", "source_map_refs", "sources"):
            mine = getattr(self, attr)
            for item in getattr(other, attr):
                if item not in mine and len(mine) < MAX_ITEMS:
                    mine.append(item)
        seen_calls = {(c["method"], c["url"]) for c in self.api_calls}
        for call in other.api_calls:
            key = (call["method"], call["url"])
            if key not in seen_calls and len(self.api_calls) < MAX_ITEMS:
                seen_calls.add(key)
                self.api_calls.append(call)
        seen_ops = {(o["operation_type"], o["name"])
                    for o in self.graphql_operations}
        for op in other.graphql_operations:
            key = (op["operation_type"], op["name"])
            if key not in seen_ops and len(self.graphql_operations) < MAX_ITEMS:
                seen_ops.add(key)
                self.graphql_operations.append(op)
        seen_keys = {(k["kind"], k["fingerprint"]) for k in self.hardcoded_keys}
        for key_item in other.hardcoded_keys:
            sig = (key_item["kind"], key_item["fingerprint"])
            if sig not in seen_keys and len(self.hardcoded_keys) < MAX_ITEMS:
                seen_keys.add(sig)
                self.hardcoded_keys.append(key_item)

    def summary(self) -> Dict[str, Any]:
        return {
            "routes": len(self.routes),
            "api_calls": len(self.api_calls),
            "graphql_operations": len(self.graphql_operations),
            "feature_flags": len(self.feature_flags),
            "hardcoded_keys": len(self.hardcoded_keys),
            "source_map_refs": len(self.source_map_refs),
            "sources": list(self.sources),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "routes": list(self.routes),
            "api_calls": list(self.api_calls),
            "graphql_operations": list(self.graphql_operations),
            "feature_flags": list(self.feature_flags),
            "hardcoded_keys": list(self.hardcoded_keys),
            "source_map_refs": list(self.source_map_refs),
        }


def analyze_client_code(text: str, *, source: str = "") -> ClientSurface:
    """Extract routes/API/GraphQL/flags/keys from one JS/TS text blob."""
    surface = ClientSurface(sources=[source] if source else [])
    if not text:
        return surface
    content = text[:MAX_TEXT_BYTES]

    routes: Set[str] = set()
    for pattern in _ROUTE_PATTERNS:
        for m in pattern.finditer(content):
            path = _clean_path(m.group(1))
            # Skip asset paths; routes are navigation targets.
            if path and not re.search(
                    r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map)(?:\?|$)",
                    path, re.IGNORECASE):
                routes.add(path)
    surface.routes = sorted(routes)[:MAX_ITEMS]

    calls: Dict[Any, Dict[str, Any]] = {}

    def _add_call(method: str, raw_url: str, window: str = "") -> None:
        url = _clean_path(raw_url)
        if not url:
            return
        method = (method or "GET").upper()
        if method == "GET" and window:
            mm = _METHOD_IN_OPTS.search(window)
            if mm:
                method = mm.group(1).upper()
        params: List[str] = []
        if window:
            bm = _BODY_KEYS.search(window)
            if bm:
                params = [k for k in _OBJECT_KEY.findall(bm.group(1))
                          if k not in ("method", "headers", "body", "data")]
        query = [k for k in re.findall(r"[?&]([A-Za-z_][\w\-]*)=", url)]
        key = (method, url)
        entry = calls.setdefault(key, {
            "method": method, "url": url,
            "path": urlsplit(url).path if url.startswith("http") else url.split("?")[0],
            "params": [], "source": source,
        })
        for p in query + params:
            if p not in entry["params"]:
                entry["params"].append(p)

    for m in _API_CALL.finditer(content):
        method = m.group(1) or m.group(2) or "GET"
        _add_call(method, m.group(3), content[m.end():m.end() + 1500])
    for m in _XHR_OPEN.finditer(content):
        _add_call(m.group(1), m.group(2))
    surface.api_calls = sorted(calls.values(),
                               key=lambda c: (c["url"], c["method"]))[:MAX_ITEMS]

    ops: Dict[Any, Dict[str, str]] = {}
    for m in _GRAPHQL_OP.finditer(content):
        ops[(m.group(1), m.group(2))] = {
            "operation_type": m.group(1), "name": m.group(2), "source": source}
    for m in _GRAPHQL_INLINE.finditer(content):
        for om in _GRAPHQL_OP.finditer(m.group(1)):
            ops.setdefault((om.group(1), om.group(2)), {
                "operation_type": om.group(1), "name": om.group(2),
                "source": source})
    surface.graphql_operations = sorted(
        ops.values(), key=lambda o: (o["operation_type"], o["name"]))[:MAX_ITEMS]

    flags: Set[str] = set()
    for pattern in _FLAG_PATTERNS:
        for m in pattern.finditer(content):
            chunk = m.group(1)
            if "{" not in chunk and ":" not in chunk:
                flags.add(chunk)
            else:
                flags.update(_FLAG_KEY.findall(chunk))
                flags.update(_OBJECT_KEY.findall(chunk))
    surface.feature_flags = sorted(
        f for f in flags if 2 <= len(f) <= 80)[:MAX_ITEMS]

    keys: Dict[Any, Dict[str, Any]] = {}

    def _add_key(kind: str, name: str, value: str) -> None:
        if value.lower() in _PLACEHOLDER_VALUES or len(set(value)) <= 2:
            return
        sig = (kind, _fingerprint(value))
        keys.setdefault(sig, {
            "kind": kind, "name": name, "source": source,
            "fingerprint": _fingerprint(value), "length": len(value),
            "redacted": "[redacted]",
        })

    for m in _KEY_ASSIGN.finditer(content):
        _add_key("assigned-secret", m.group(1), m.group(2))
    for kind, pattern in _KNOWN_KEY_SHAPES:
        for m in pattern.finditer(content):
            _add_key(kind, kind, m.group(1))
    surface.hardcoded_keys = sorted(
        keys.values(), key=lambda k: (k["kind"], k["name"]))[:MAX_ITEMS]

    surface.source_map_refs = sorted(
        {m.group(1)[:300] for m in _SOURCE_MAP_REF.finditer(content)
         if not m.group(1).startswith("data:")})[:50]
    return surface


def analyze_source_map(data: Any, *, source: str = "") -> ClientSurface:
    """Parse a .map document; analyze embedded original sources."""
    surface = ClientSurface(sources=[source] if source else [])
    if isinstance(data, (str, bytes)):
        try:
            data = json.loads(data)
        except (ValueError, TypeError):
            return surface
    if not isinstance(data, dict):
        return surface
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    for idx, original in enumerate(contents[:200]):
        if not isinstance(original, str) or not original.strip():
            continue
        name = str(sources[idx]) if idx < len(sources) else f"{source}#{idx}"
        surface.merge(analyze_client_code(original, source=name))
    # Route-ish original file paths are surface too (pages/settings.tsx).
    for name in sources[:200]:
        text = str(name or "")
        m = re.search(r"(?:pages|routes|views)/(.+?)\.(?:tsx?|jsx?|vue|svelte)$",
                      text)
        if m:
            route = "/" + re.sub(r"/index$", "", m.group(1))
            route = re.sub(r"\[(\w+)\]", r":\1", route)
            if route not in surface.routes:
                surface.routes.append(route)
    surface.routes.sort()
    return surface
