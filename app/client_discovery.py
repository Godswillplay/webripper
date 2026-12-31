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
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

MAX_TEXT_BYTES = 4_000_000  # framework bundles carry routes past 1-2MB
MAX_ITEMS = 500

_ROUTE_PATTERNS = (
    re.compile(r"""\bpath\s*:\s*['"`]([^'"`]{0,200})['"`]"""),
    re.compile(r"""<Route\b[^>]*\bpath\s*=\s*[{]?\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""\b(?:navigate|push|replace|redirect|navigateByUrl)\s*\(\s*['"`]((?:#?!?/)?[^'"`\s]{0,200})['"`]"""),
    re.compile(r"""<(?:Link|NavLink|router-link|NuxtLink|a)\b[^>]*\bto\s*=\s*[{]?\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""\bhref\s*[:=]\s*['"`]((?:#?!?/)[^'"`\s]{0,200})['"`]"""),
    re.compile(r"""\broute\s*\(\s*['"`]([^'"`]{1,200})['"`]"""),
    # Angular template links and redirects
    re.compile(r"""\brouterLink\s*=\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""\bredirectTo\s*:\s*['"`]([^'"`]{1,200})['"`]"""),
    re.compile(r"""\blocation\.hash\s*=\s*['"`](#[^'"`\s]{1,200})['"`]"""),
)
# Array-form navigation: navigate(['/orders', orderId]),
# [routerLink]="['/books', bookId, 'secret']"
_ARRAY_ROUTE = re.compile(
    r"""(?:navigate|push|replace|routerLink\]?\s*=|to\s*=)\s*\(?\s*["'`]?\s*\[([^\]]{1,400})\]""")
_ARRAY_ELEMENT = re.compile(
    r"""['"`]([^'"`]*)['"`]|([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)""")
# Concatenated navigation / API URLs: '/api/users/' + userId
_CONCAT_ROUTE = re.compile(
    r"""(?:navigate|push|replace|location\.hash\s*=|href\s*[:=])\s*\(?\s*['"`]([^'"`]{1,200})['"`]\s*\+\s*([A-Za-z_$][\w$.]*)""")
_CONCAT_API = re.compile(
    r"""\b(?:fetch|axios(?:\.(get|post|put|patch|delete|head|options))?|"""
    r"""(?:http|api|client|request)\.(get|post|put|patch|delete|head|options))"""
    r"""\s*\(\s*['"`]([^'"`]{1,300})['"`]\s*\+\s*([A-Za-z_$][\w$.]*)"""
    # Optional literal suffix after the id: '/api/notes/' + id + '/delete'
    r"""(?:\s*\+\s*['"`]([^'"`]{1,100})['"`])?""",
    re.IGNORECASE)
# jQuery concatenated urls: $.post('/api/notes/' + id + '/delete', ...)
# and $.ajax({url: '/api/notes/' + id, type: 'DELETE'})
_CONCAT_JQUERY = re.compile(
    r"""\$\s*\.\s*(getJSON|get|post)\s*\(\s*['"`]([^'"`]{1,300})['"`]"""
    r"""\s*\+\s*([A-Za-z_$][\w$.]*)"""
    r"""(?:\s*\+\s*['"`]([^'"`]{1,100})['"`])?""",
    re.IGNORECASE)
_CONCAT_AJAX_URL = re.compile(
    r"""\burl\s*:\s*['"`]([^'"`]{1,300})['"`]\s*\+\s*"""
    r"""([A-Za-z_$][\w$.]*)"""
    r"""(?:\s*\+\s*['"`]([^'"`]{1,100})['"`])?""",
    re.IGNORECASE)
_PATH_KEY = re.compile(r"""\bpath\s*:\s*['"`]([^'"`]{0,200})['"`]""")
_CHILDREN_KEY = re.compile(r"""\bchildren\s*:\s*\[""")
_API_CALL = re.compile(
    r"""\b(?:fetch|axios(?:\.(get|post|put|patch|delete|head|options))?|"""
    r"""(?:http|api|client|request)\.(get|post|put|patch|delete|head|options))"""
    r"""\s*\(\s*['"`]([^'"`]{1,300})['"`]""",
    re.IGNORECASE)
_XHR_OPEN = re.compile(
    r"""\.open\s*\(\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]\s*,\s*['"`]([^'"`]{1,300})['"`]""",
    re.IGNORECASE)
_METHOD_IN_OPTS = re.compile(
    r"""\b(?:method|type)\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""",
    re.IGNORECASE)
# jQuery: $.getJSON('service/labels.mvc', ...), $.post(url, data),
# $.ajax({url: 'service/restart.mvc', type: 'POST', data: {...}})
_JQUERY_CALL = re.compile(
    r"""\$\s*\.\s*(getJSON|get|post)\s*\(\s*['"`]([^'"`]{1,300})['"`]""",
    re.IGNORECASE)
_JQUERY_AJAX = re.compile(
    r"""\$\s*\.\s*ajax\s*\(\s*(?:['"`]([^'"`]{1,300})['"`]|\{[^}]{0,2000}?\burl\s*:\s*['"`]([^'"`]{1,300})['"`])""",
    re.IGNORECASE | re.DOTALL)
# Backbone models/collections and service-constant tables:
#   url: 'service/lessonmenu.mvc', urlRoot: 'service/item.mvc',
#   menuService: 'service/menu.mvc'
_MODEL_URL = re.compile(
    r"""\b(?:url|urlRoot)\s*:\s*['"`]([^'"`\s]{1,300})['"`]""")
_SERVICE_CONST = re.compile(
    r"""\b\w*[Ss]ervice\w*\s*:\s*['"`]([^'"`\s]{1,300})['"`]""")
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


def _normalize_templates(val: str) -> str:
    """``/users/${user.id}`` / ``{{id}}`` / ``[id]`` / ``{id}`` -> ``:id``."""
    def _param(expr: str) -> str:
        idents = re.findall(r"[A-Za-z_$][\w$]*", expr or "")
        return ":" + (idents[-1] if idents else "param")
    val = re.sub(r"\$\{([^}]*)\}", lambda m: _param(m.group(1)), val)
    val = re.sub(r"\{\{\s*([^}]*)\}\}", lambda m: _param(m.group(1)), val)
    val = re.sub(r"\[([A-Za-z_]\w*)\]", r":\1", val)
    val = re.sub(r"\{([A-Za-z_]\w*)\}", r":\1", val)
    return val


def _clean_path(raw: str, keep_relative: bool = False) -> str:
    val = _normalize_templates((raw or "").strip())
    if not val or val in ("**", "*") or val.startswith(
            ("//", "data:", "blob:", "javascript:", "mailto:", "${")):
        return ""
    if any(ch in val for ch in (" ", "\t", "\n", "<", ">", '"', "'")):
        return ""
    # Hash-based SPA routes are real surface: #/admin, #!/legacy/reports
    if val.startswith(("#/", "#!/")):
        return val[:300]
    if val.startswith("#"):
        return ""
    if val.startswith(("http://", "https://")):
        return val
    if not val.startswith("/"):
        if not re.fullmatch(r"[A-Za-z0-9_\-./:{}*?=&%]+", val):
            return ""
        # Relative API references ("service/menu.mvc", "api/items",
        # "lesson/attack") resolve against the app context path, not
        # the origin root: keep them relative so consumers can join
        # them onto the context base instead of dropping it.
        first = val.split("/", 1)[0].lower()
        last = val.split("?")[0].rsplit("/", 1)[-1]
        if keep_relative or first in ("service", "services", "api", "rest") or \
                re.search(r"\.[a-z]{2,6}$", last, re.IGNORECASE):
            return val[:300]
        # Router paths are often relative ("settings/profile").
        val = "/" + val
    if val.endswith("/**"):
        val = val[:-3] or "/"
    return val[:300]


def _join_route(prefix: str, child: str) -> str:
    child = _normalize_templates((child or "").strip())
    if not child:
        return _clean_path(prefix)
    if child.startswith(("/", "#")):
        return _clean_path(child)
    base = _clean_path(prefix)
    if not base:
        return _clean_path(child)
    if base.startswith("#"):
        return base.rstrip("/") + "/" + child.strip("/")
    return base.rstrip("/") + "/" + child.strip("/")


def _balanced_span(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Index just past the balanced close for text[start] == open_ch."""
    depth = 0
    quote = ""
    i = start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _parse_route_array(array_text: str, prefix: str, routes: Set[str]) -> None:
    """Join nested ``children: [...]`` route tables (Angular/React/Vue)."""
    i = 0
    while i < len(array_text):
        brace = array_text.find("{", i)
        if brace < 0:
            return
        end = _balanced_span(array_text, brace, "{", "}")
        item = array_text[brace:end]
        pm = _PATH_KEY.search(item)
        if pm:
            full = _join_route(prefix, pm.group(1))
            if full:
                routes.add(full)
            cm = _CHILDREN_KEY.search(item)
            if cm:
                arr_start = cm.end() - 1
                arr_end = _balanced_span(item, arr_start, "[", "]")
                _parse_route_array(item[arr_start:arr_end], full or prefix,
                                   routes)
        i = end


def _extract_nested_routes(content: str) -> Tuple[Set[str], List[Tuple[int, int]]]:
    routes: Set[str] = set()
    consumed: List[Tuple[int, int]] = []
    for m in _PATH_KEY.finditer(content):
        if any(a <= m.start() < b for a, b in consumed):
            continue  # already handled via its parent's children array
        window = content[m.end():m.end() + 3000]
        cm = _CHILDREN_KEY.search(window)
        if not cm:
            continue
        if _PATH_KEY.search(window[:cm.start()]):
            continue  # children belong to a later sibling route object
        arr_start = m.end() + cm.end() - 1
        arr_end = _balanced_span(content, arr_start, "[", "]")
        consumed.append((arr_start, arr_end))
        parent = _clean_path(m.group(1)) or "/"
        _parse_route_array(content[arr_start:arr_end], parent, routes)
    return routes, consumed


def _extract_array_routes(content: str) -> Set[str]:
    routes: Set[str] = set()
    for m in _ARRAY_ROUTE.finditer(content):
        parts: List[str] = []
        for em in _ARRAY_ELEMENT.finditer(m.group(1)):
            if em.group(1) is not None:
                if em.group(1):
                    parts.append(em.group(1).strip("/"))
            elif em.group(2):
                parts.append(":" + em.group(2).rsplit(".", 1)[-1])
        if not parts:
            continue
        first = m.group(1).lstrip()
        hash_prefix = ""
        if first.startswith(("'#/", '"#/', "`#/")):
            hash_prefix = "#"
        elif first.startswith(("'#!/", '"#!/', "`#!/")):
            hash_prefix = "#!"
        elif not first.startswith(("'/", '"/', "`/")):
            continue  # relative array nav without a leading slash: skip
        route = hash_prefix + "/" + "/".join(p for p in parts if p)
        cleaned = _clean_path(route)
        if cleaned:
            routes.add(cleaned)
    for m in _CONCAT_ROUTE.finditer(content):
        base = m.group(1)
        param = ":" + m.group(2).rsplit(".", 1)[-1]
        route = base.rstrip("/") + "/" + param if not base.endswith("/") \
            else base + param
        cleaned = _clean_path(route)
        if cleaned:
            routes.add(cleaned)
    return routes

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


_CLIENT_CACHE = None


def client_cache_stats() -> Dict[str, int]:
    return _client_cache().stats()


def _client_cache():
    global _CLIENT_CACHE
    if _CLIENT_CACHE is None:
        from .perf_cache import ContentCache
        _CLIENT_CACHE = ContentCache(max_entries=64)
    return _CLIENT_CACHE


def analyze_client_code(text: str, *, source: str = "") -> ClientSurface:
    """Extract routes/API/GraphQL/flags/keys from one JS/TS text blob.

    Memoized by content hash (client_discovery + spa_catalog analyze
    the same bundles in one scan); ``source`` labels are re-stamped
    on the cached copy.
    """
    if not text:
        return ClientSurface(sources=[source] if source else [])
    cache = _client_cache()
    key = cache.key_for(text[:MAX_TEXT_BYTES])
    cached = cache.get(key)
    if cached is not None:
        cached.sources = [source] if source else []
        for group in (cached.api_calls, cached.graphql_operations,
                      cached.hardcoded_keys):
            for entry in group:
                if isinstance(entry, dict) and "source" in entry:
                    entry["source"] = source
        return cached
    surface = _analyze_client_code_uncached(text, source=source)
    cache.put(key, surface)
    return surface


def _analyze_client_code_uncached(text: str, *,
                                  source: str = "") -> ClientSurface:
    surface = ClientSurface(sources=[source] if source else [])
    if not text:
        return surface
    content = text[:MAX_TEXT_BYTES]

    nested_routes, nested_spans = _extract_nested_routes(content)
    routes: Set[str] = set(nested_routes)
    for pattern in _ROUTE_PATTERNS:
        for m in pattern.finditer(content):
            # Child paths inside a nested route table were already joined
            # to their parent; do not also emit them as top-level routes.
            if pattern is _ROUTE_PATTERNS[0] and any(
                    a <= m.start() < b for a, b in nested_spans):
                continue
            path = _clean_path(m.group(1))
            # Skip asset paths; routes are navigation targets.
            if path and not re.search(
                    r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map)(?:\?|$)",
                    path, re.IGNORECASE):
                routes.add(path)
    routes.update(_extract_array_routes(content))
    routes = {r for r in routes
              if not re.search(
                  r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map)(?:\?|$)",
                  r, re.IGNORECASE)}
    surface.routes = sorted(routes)[:MAX_ITEMS]

    calls: Dict[Any, Dict[str, Any]] = {}

    def _add_call(method: str, raw_url: str, window: str = "") -> None:
        url = _clean_path(raw_url, keep_relative=True)
        # Model/service constants can hold non-URL strings; require a
        # path shape (slash, extension, or leading slash/hash).
        if url and not url.startswith(("/", "#", "http")) and \
                "/" not in url and "." not in url:
            return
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
    def _concat_url(base: str, var: str, suffix: str) -> str:
        param = ":" + var.rsplit(".", 1)[-1]
        url = base + param if base.endswith("/") else \
            base.rstrip("/") + "/" + param
        if suffix:
            url += suffix if suffix.startswith("/") else "/" + suffix
        return url

    for m in _CONCAT_API.finditer(content):
        method = m.group(1) or m.group(2) or "GET"
        _add_call(method,
                  _concat_url(m.group(3), m.group(4), m.group(5) or ""),
                  content[m.end():m.end() + 1500])
    for m in _CONCAT_JQUERY.finditer(content):
        method = "POST" if m.group(1).lower() == "post" else "GET"
        _add_call(method,
                  _concat_url(m.group(2), m.group(3), m.group(4) or ""),
                  content[m.end():m.end() + 1000])
    if "$.ajax" in content.replace(" ", ""):
        for m in _CONCAT_AJAX_URL.finditer(content):
            _add_call("GET",
                      _concat_url(m.group(1), m.group(2),
                                  m.group(3) or ""),
                      content[m.start():m.start() + 2000])
    for m in _XHR_OPEN.finditer(content):
        _add_call(m.group(1), m.group(2))
    for m in _JQUERY_CALL.finditer(content):
        method = "POST" if m.group(1).lower() == "post" else "GET"
        window = content[m.end():m.end() + 1000].split("});")[0]
        _add_call(method, m.group(2), window)
    for m in _JQUERY_AJAX.finditer(content):
        _add_call("GET", m.group(1) or m.group(2),
                  content[m.start():m.start() + 2000].split("});")[0])
    for pattern in (_MODEL_URL, _SERVICE_CONST):
        for m in pattern.finditer(content):
            # url: inside a $.ajax({...}) call was handled above with
            # its real method; do not re-emit it as a GET model URL.
            before = content[max(0, m.start() - 300):m.start()]
            if "$.ajax" in before.replace(" ", "") and \
                    "});" not in before.rsplit("$.ajax", 1)[-1]:
                continue
            _add_call("GET", m.group(1))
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

    # Real-bundle shapes the regexes above miss: relative route tables
    # with nested children, and API bases held in variables/properties
    # (this.host = this.hostServer + "/api/...") used bare at call
    # sites.  Bundle placeholders {id} become this module's :id style.
    try:
        from .bundle_discovery import analyze_bundle
        bundle = analyze_bundle(content, source=source)
    except Exception:
        bundle = None
    if bundle is not None:
        merged_routes = set(surface.routes) | set(bundle.routes)
        surface.routes = sorted(
            r for r in merged_routes
            if not re.search(
                r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map)(?:\?|$)",
                r, re.IGNORECASE))[:MAX_ITEMS]
        seen = {(c["method"], c["url"]) for c in surface.api_calls}
        for call in bundle.api_calls:
            url = re.sub(r"\{([A-Za-z_$][\w$]*)\}", r":\1", call["url"])
            path = re.sub(r"\{([A-Za-z_$][\w$]*)\}", r":\1", call["path"])
            key = (call["method"], url)
            if key in seen or len(surface.api_calls) >= MAX_ITEMS:
                continue
            seen.add(key)
            surface.api_calls.append({
                "method": call["method"], "url": url, "path": path,
                "params": list(call.get("params") or []),
                "source": source,
            })
        surface.api_calls.sort(key=lambda c: (c["url"], c["method"]))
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
