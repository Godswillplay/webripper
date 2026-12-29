"""
API endpoint and route mapper for WebRipper Recon.

Extracts REST endpoints, GraphQL operations, WebSocket URLs, and route
definitions from JavaScript files.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from .base import BaseScanner
from ..models import Finding, ScanResult, Severity


# ---------------------------------------------------------------------------
# Regex patterns for endpoint extraction
# ---------------------------------------------------------------------------

# REST API paths in string literals
_RE_API_PATH = re.compile(
    r"""['"`]\s*(/(?:api|v[0-9]|auth|admin|user|users|account|profile|settings"""
    r"""|dashboard|upload|download|webhook|webhooks|callback|search|health|status|metrics"""
    r"""|login|logout|register|signup|signin|verify|reset|confirm|graphql|gql"""
    r"""|ws|socket|notification|message|messages|chat|feed|posts?|comments?|orders?"""
    r"""|products?|items?|cart|checkout|payment|payments|billing|subscription"""
    r"""|config|token|session|oauth|sso|saml|fetch|backup|proxy|export|import"""
    r"""|data|docs|openapi|swagger|debug|internal|manage|panel|console"""
    r"""|invoices?|documents?|tenants?|projects?|members?|clients?|records?"""
    r"""|reports?|files?|coupons?|discounts?|roles?|permissions?|transfer|refund)"""
    r"""[/a-zA-Z0-9_\-{}:.?=&+$]*)['"`]""",
    re.IGNORECASE,
)

# General path-like string literals in JS code (filtered heavily by _looks_like_route_path)
_RE_PATH_LITERAL = re.compile(
    r"""['"`](/[a-zA-Z0-9][a-zA-Z0-9_\-]{1,}(?:/[a-zA-Z0-9_\-{}:.$]+)*(?:\?[a-zA-Z0-9_\-=&%.{}$]+)?)['"`]"""
)

_STATIC_ASSET_EXTS = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".scss", ".less", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".wav", ".ogg", ".webm", ".avi", ".mov",
    ".pdf", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z",
)

_IGNORED_PATH_PREFIXES = (
    "/node_modules/", "/__webpack", "/_next/static/", "/static/js/", "/static/css/",
    "/static/img/", "/static/images/", "/static/fonts/", "/images/", "/img/", "/fonts/",
    "/css/", "/assets/img/", "/assets/images/", "/assets/fonts/",
)

_OPENAPI_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

_RE_DATE_ONLY_PATH = re.compile(r"^/\d{4}/\d{1,2}(?:/\d{1,2})?$")
_RE_HTML_EXTS = (".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".xhtml")
_RE_JS_EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
_RE_OPENAPI_EXTS = (".json", ".yaml", ".yml")

_THIRD_PARTY_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "sentry.io",
    "facebook.com", "twitter.com", "linkedin.com", "cloudflare.com",
    "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "bootstrapcdn.com",
    "w3.org", "schema.org", "github.com",
}

# Axios/fetch with method
_RE_AXIOS_METHOD = re.compile(
    r"""(?:axios|fetch|http|api|request|client)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)

# XMLHttpRequest.open("METHOD", "/path", ...)
_RE_XHR_OPEN = re.compile(
    r"""\.\s*open\s*\(\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]\s*,\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)

# axios({ url: '/path', method: 'POST' }) / axios.request({ url: '/path', ... })
_RE_AXIOS_CONFIG = re.compile(
    r"""\b(?:axios|http|api|client|request)\s*(?:\.\s*request)?\s*\(\s*\{((?:[^{}]|\{[^{}]*\})*?)\}""",
    re.IGNORECASE | re.DOTALL,
)
_RE_OPT_URL = re.compile(r"""\burl\s*:\s*['"`]([^'"`]+)['"`]""", re.IGNORECASE)

# Single-argument fetch('/path') or axios('/path'), or with non-object options arg fetch('/path', opts)
_RE_SINGLE_ARG_CALL = re.compile(
    r"""\b(?:fetch|axios)\s*\(\s*['"`]([^'"`]+)['"`](?:\s*,\s*[^\s{)][^)]*)?\s*\)""",
    re.IGNORECASE,
)
_RE_JS_TEMPLATE_IDENT = re.compile(r"\$\{([a-zA-Z_][a-zA-Z0-9_.]*)\}")

# fetch() with method in options (supports one level of nested objects like headers: {...})
_RE_FETCH_METHOD = re.compile(
    r"""fetch\s*\(\s*['"`]([^'"`]+)['"`]\s*,\s*\{(?:[^{}]|\{[^{}]*\})*?method\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""",
    re.IGNORECASE | re.DOTALL,
)
_RE_FETCH_START = re.compile(r"""\b(?:fetch|axios)\s*\(\s*['"`]([^'"`]+)['"`]\s*,\s*\{""", re.IGNORECASE)
_RE_OPT_METHOD = re.compile(r"""\bmethod\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""", re.IGNORECASE)

# Full API URLs
_RE_FULL_API_URL = re.compile(
    r"""['"`](https?://[^\s'"`]+/(?:api|v[0-9]|graphql|rest|rpc)[^\s'"`]*)['"`]""",
    re.IGNORECASE,
)

# GraphQL operations
_RE_GRAPHQL_OP = re.compile(
    r"""(?:query|mutation|subscription)\s+([A-Z][a-zA-Z0-9_]+)""",
)

# WebSocket URLs
_RE_WEBSOCKET = re.compile(
    r"""['"`](wss?://[^\s'"`]+)['"`]""",
    re.IGNORECASE,
)

# Base URL config
_RE_BASE_URL = re.compile(
    r"""(?:API_(?:BASE_)?URL|BASE_URL|BACKEND_URL|API_HOST|SERVER_URL|API_ENDPOINT|REACT_APP_API)\s*[:=]\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)

# Route definitions (React Router, Vue Router, etc.)
_RE_ROUTE_PATH = re.compile(
    r"""path\s*:\s*['"`](/[^'"`]*)['"`]""",
)
_RE_ROUTE_COMPONENT = re.compile(
    r"""Route[^>]*path\s*=\s*['"`](/[^'"`]*)['"`]""",
)

# URL template parameters
_RE_URL_PARAMS = re.compile(r":([a-zA-Z_][a-zA-Z0-9_]*)|{([a-zA-Z_][a-zA-Z0-9_]*)}")


def _looks_like_route_path(path: str) -> bool:
    """Return True if a JS string literal looks like an HTTP route/API path rather than an asset or noise."""
    if not path or not path.startswith("/") or path.startswith("//"):
        return False
    if len(path) < 3 or len(path) > 200:
        return False
    if any(ch in path for ch in (" ", "\t", "\n", "\r", "<", ">", "\\", "\"", "'")):
        return False
    path_only = path.split("?", 1)[0].split("#", 1)[0]
    path_lower = path_only.lower()
    if any(path_lower.startswith(pref) for pref in _IGNORED_PATH_PREFIXES):
        return False
    if any(path_lower.endswith(ext) for ext in _STATIC_ASSET_EXTS):
        return False
    if _RE_DATE_ONLY_PATH.match(path_only):
        return False
    first_seg = path_only.lstrip("/").split("/", 1)[0]
    if len(first_seg) < 2 and first_seg.lower() not in ("v",):
        return False
    return True


def _resolve_local_ref(doc: Dict[str, Any], ref: str) -> Any:
    """Resolve a local JSON Pointer reference (e.g. '#/components/schemas/Order')."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node: Any = doc
    for part in ref[2:].split("/"):
        unescaped = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and unescaped in node:
            node = node[unescaped]
        else:
            return None
    return node


def _extract_openapi_endpoints_from_doc(doc: Dict[str, Any], target_netloc: str = "") -> List[Tuple[str, str, List[str]]]:
    """Extract (path, method, params) tuples from a parsed OpenAPI 3.x / Swagger 2.x dict."""
    if not isinstance(doc, dict):
        return []
    is_openapi = isinstance(doc.get("openapi"), str)
    is_swagger = isinstance(doc.get("swagger"), str)
    paths = doc.get("paths")
    if not (is_openapi or is_swagger) or not isinstance(paths, dict):
        return []

    base_prefix = ""
    if is_swagger and isinstance(doc.get("basePath"), str):
        base_prefix = doc["basePath"].rstrip("/")
    elif is_openapi and isinstance(doc.get("servers"), list) and doc["servers"]:
        first_srv = doc["servers"][0]
        if isinstance(first_srv, dict) and isinstance(first_srv.get("url"), str):
            srv_url = first_srv["url"].strip()
            if srv_url.startswith("/"):
                base_prefix = srv_url.rstrip("/")
            elif srv_url.startswith(("http://", "https://")):
                sp = urlparse(srv_url)
                if not target_netloc or sp.netloc.lower() == target_netloc.lower():
                    base_prefix = (sp.path or "").rstrip("/")

    if base_prefix == "/":
        base_prefix = ""

    def _collect_schema_props(schema_node: Any, depth: int = 0, seen_refs: Optional[Set[str]] = None) -> List[str]:
        if not isinstance(schema_node, dict) or depth > 4:
            return []
        refs = seen_refs if seen_refs is not None else set()
        ref = schema_node.get("$ref")
        if isinstance(ref, str):
            if ref in refs:
                return []
            target = _resolve_local_ref(doc, ref)
            return _collect_schema_props(target, depth + 1, refs | {ref}) if isinstance(target, dict) else []
        names: List[str] = []
        props = schema_node.get("properties")
        if isinstance(props, dict):
            for k in props.keys():
                if isinstance(k, str) and k:
                    names.append(k)
        for comb in ("allOf", "oneOf", "anyOf"):
            entries = schema_node.get(comb)
            if isinstance(entries, list):
                for entry in entries:
                    names.extend(_collect_schema_props(entry, depth + 1, refs))
        return names

    results: List[Tuple[str, str, List[str]]] = []
    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not raw_path.startswith("/") or not isinstance(path_item, dict):
            continue
        full_path = f"{base_prefix}{raw_path}" if base_prefix and not raw_path.startswith(base_prefix + "/") and raw_path != base_prefix else raw_path
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []

        for m in _OPENAPI_HTTP_METHODS:
            op = path_item.get(m)
            if not isinstance(op, dict):
                continue
            param_names: List[str] = []
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            for p in list(path_params) + list(op_params):
                if not isinstance(p, dict):
                    continue
                if isinstance(p.get("$ref"), str):
                    p = _resolve_local_ref(doc, p["$ref"])
                if not isinstance(p, dict):
                    continue
                pname = p.get("name")
                if isinstance(pname, str) and pname and pname not in param_names:
                    param_names.append(pname)
                if str(p.get("in", "")).lower() == "body" and isinstance(p.get("schema"), dict):
                    for sp_name in _collect_schema_props(p["schema"]):
                        if sp_name not in param_names:
                            param_names.append(sp_name)
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                if isinstance(req_body.get("$ref"), str):
                    req_body = _resolve_local_ref(doc, req_body["$ref"])
                content = req_body.get("content") if isinstance(req_body, dict) else None
                if isinstance(content, dict):
                    for media_obj in content.values():
                        if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                            for sp_name in _collect_schema_props(media_obj["schema"]):
                                if sp_name not in param_names:
                                    param_names.append(sp_name)
            results.append((full_path, m.upper(), param_names))
    return results


def _extract_openapi_endpoints_from_yaml(raw: str, target_netloc: str = "") -> List[Tuple[str, str, List[str]]]:
    """Minimal stdlib-only YAML OpenAPI/Swagger path extractor (no external PyYAML dependency)."""
    if not re.search(r"^(?:openapi|swagger)\s*:", raw, re.MULTILINE | re.IGNORECASE):
        return []
    if not re.search(r"^paths\s*:", raw, re.MULTILINE):
        return []

    base_prefix = ""
    bp_match = re.search(r"^basePath\s*:\s*['\"]?([^\s'\"#]+)", raw, re.MULTILINE)
    if bp_match:
        base_prefix = bp_match.group(1).rstrip("/")
    else:
        srv_match = re.search(r"^servers\s*:\s*\n(?:\s*-\s*url\s*:\s*['\"]?([^\s'\"#]+))", raw, re.MULTILINE)
        if srv_match:
            srv_url = srv_match.group(1).strip()
            if srv_url.startswith("/"):
                base_prefix = srv_url.rstrip("/")
            elif srv_url.startswith(("http://", "https://")):
                sp = urlparse(srv_url)
                if not target_netloc or sp.netloc.lower() == target_netloc.lower():
                    base_prefix = (sp.path or "").rstrip("/")
    if base_prefix == "/":
        base_prefix = ""

    results: List[Tuple[str, str, List[str]]] = []
    in_paths = False
    paths_indent = 0
    current_path = ""
    path_indent: Optional[int] = None
    current_method = ""
    method_indent: Optional[int] = None
    current_params: List[str] = []

    def _flush() -> None:
        nonlocal current_method, current_params
        if current_path and current_method:
            results.append((current_path, current_method, list(current_params)))
        current_method = ""
        current_params = []

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if not in_paths:
            if re.match(r"^paths\s*:\s*$", line):
                in_paths = True
                paths_indent = indent
            continue
        if indent <= paths_indent:
            _flush()
            break

        m_path = re.match(r"""^\s*['"]?(/[^'":\s]+)['"]?\s*:\s*(?:#.*)?$""", line)
        if m_path and (path_indent is None or indent == path_indent):
            _flush()
            path_indent = indent
            method_indent = None
            raw_p = m_path.group(1)
            current_path = f"{base_prefix}{raw_p}" if base_prefix and not raw_p.startswith(base_prefix + "/") and raw_p != base_prefix else raw_p
            continue

        if current_path and path_indent is not None and indent > path_indent:
            m_method = re.match(r"^\s*(get|post|put|patch|delete|head|options)\s*:\s*(?:#.*)?$", line, re.IGNORECASE)
            if m_method and (method_indent is None or indent == method_indent):
                _flush()
                method_indent = indent
                current_method = m_method.group(1).upper()
                continue
            if current_method and method_indent is not None and indent > method_indent:
                m_param = re.match(r"""^\s*-?\s*name\s*:\s*['"]?([a-zA-Z0-9_\-]+)['"]?""", line)
                if m_param:
                    pname = m_param.group(1)
                    if pname not in current_params:
                        current_params.append(pname)

    _flush()
    return results


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class EndpointScanner(BaseScanner):
    """Extracts API endpoints, routes, and service URLs from JS, HTML forms, and OpenAPI documents."""

    def __init__(
        self,
        rip_report,
        settings,
        progress_callback=None,
        recon=None,
        probe_common_paths: bool = False,
    ) -> None:
        super().__init__(rip_report, settings, progress_callback=progress_callback, recon=recon)
        self._probe_common_paths_enabled = bool(probe_common_paths)

    @property
    def name(self) -> str:
        return "endpoints"

    @property
    def description(self) -> str:
        return "Extracts API endpoints, routes, and service URLs from JS, HTML forms, and OpenAPI documents"

    @staticmethod
    def _extract_fetch_calls(content: str) -> List[tuple]:
        """Extract (url, method) from fetch/axios(url, {...}) even with arbitrarily nested options.

        Defaults to GET when no explicit method option is present in the options block.
        """
        results = []
        for m in _RE_FETCH_START.finditer(content):
            url = m.group(1).strip()
            idx = m.end() - 1  # position of '{'
            depth = 0
            in_str = ""
            escaped = False
            end_idx = min(len(content), idx + 8192)
            pos = idx
            found_method: Optional[str] = None
            closed = False
            while pos < end_idx:
                ch = content[pos]
                if escaped:
                    escaped = False
                elif in_str:
                    if ch == "\\":
                        escaped = True
                    elif ch == in_str:
                        in_str = ""
                else:
                    if ch in ("'", '"', "`"):
                        in_str = ch
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            opts_block = content[idx:pos + 1]
                            mm = _RE_OPT_METHOD.search(opts_block)
                            if mm:
                                found_method = mm.group(1).upper()
                            closed = True
                            break
                pos += 1
            if url:
                results.append((url, found_method or ("GET" if closed else "UNKNOWN")))
        return results

    @staticmethod
    def _normalize_network_url(raw: str) -> str:
        """Normalize an explicit network call target (fetch/axios/XHR) like 'api/data' -> '/api/data'."""
        val = (raw or "").strip()
        if not val or val.startswith(("//", "data:", "blob:", "javascript:", "mailto:", "#", "${")):
            return ""
        if val.startswith(("http://", "https://", "ws://", "wss://", "/")):
            return val
        # Relative path without leading slash (e.g. fetch('api/data') or xhr.open('GET', 'checkout'))
        if any(ch in val for ch in (" ", "\t", "\n", "\r", "<", ">")):
            return ""
        if re.match(r"^[a-zA-Z][a-zA-Z0-9_\-]*(?:/[a-zA-Z0-9_\-{}:.?=&+$]*)*$", val):
            return "/" + val
        return ""

    def _is_in_scope_url(self, url: str) -> bool:
        """Check whether an absolute HTTP(S) URL is in scope under current settings."""
        if not url.startswith(("http://", "https://")):
            return True
        parsed_u = urlparse(url)
        netloc = (parsed_u.netloc or "").lower()
        if any(tp in netloc for tp in _THIRD_PARTY_DOMAINS):
            return False
        if getattr(self._settings, "include_external", False):
            return True
        target = getattr(self._settings, "url", "") or ""
        if not target:
            return True
        allowed = [target] + list(getattr(self._settings, "multi_targets", []) or [])
        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        req_host = (parsed_u.hostname or "").lower()
        for base in allowed:
            if not base:
                continue
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if netloc == bp.netloc.lower():
                    return True
            else:
                bh = (bp.hostname or "").lower()
                if bh and (req_host == bh or req_host.endswith("." + bh)):
                    return True
        return False

    def _get_scannable_files(self) -> list:
        """Collect JS, HTML, server-rendered text/html, and OpenAPI JSON/YAML files safely."""
        if not self._report:
            return []
        files = getattr(self._report, "files", None) or getattr(self._report, "downloaded_files", None) or []
        valid_exts = _RE_JS_EXTS + _RE_HTML_EXTS + _RE_OPENAPI_EXTS
        selected = []
        for f in files:
            if getattr(f, "error", "") or not getattr(f, "local_path", ""):
                continue
            lower = f.local_path.lower()
            ct = (getattr(f, "content_type", "") or "").lower()
            if (
                lower.endswith(valid_exts)
                or "text/html" in ct
                or "javascript" in ct
                or "ecmascript" in ct
                or "json" in ct
                or "yaml" in ct
            ):
                selected.append(f)
        return selected

    def _resolve_full_url(self, path_or_url: str, base_override: str = "") -> str:
        """Resolve a relative path against target URL while keeping full URLs intact."""
        if path_or_url.startswith(("http://", "https://", "ws://", "wss://")):
            return path_or_url
        base = base_override or getattr(self._settings, "url", "") or ""
        if base:
            return urljoin(base, path_or_url)
        return path_or_url

    @staticmethod
    def _classify_file_kind(file_result: Any) -> str:
        """Classify a FileResult as 'js', 'html', 'openapi_json', 'openapi_yaml', or 'other'."""
        lower = (getattr(file_result, "local_path", "") or "").lower()
        ct = (getattr(file_result, "content_type", "") or "").lower()
        url_path = urlparse(getattr(file_result, "url", "") or "").path.lower()
        if lower.endswith(_RE_JS_EXTS) or "javascript" in ct or "ecmascript" in ct:
            return "js"
        if lower.endswith(_RE_HTML_EXTS) or "text/html" in ct or url_path.endswith(_RE_HTML_EXTS):
            return "html"
        if lower.endswith(".json") or "json" in ct or url_path.endswith(".json"):
            return "openapi_json"
        if lower.endswith((".yaml", ".yml")) or "yaml" in ct or url_path.endswith((".yaml", ".yml")):
            return "openapi_yaml"
        return "other"

    def _extract_from_js_text(
        self,
        content: str,
        source: str,
        record_fn,
        graphql_ops: Set[str],
        base_urls: Set[str],
    ) -> None:
        """Extract API routes, fetch/axios/XHR calls, literals, WS, and router paths from JS code."""
        # Extract API paths (allow short paths like /ws and /v1)
        for m in _RE_API_PATH.finditer(content):
            path = m.group(1).strip()
            if len(path) >= 3 and not path.startswith("//"):
                record_fn(path, source)

        # Extract method + URL from axios/fetch.get(...)
        for m in _RE_AXIOS_METHOD.finditer(content):
            method = m.group(1).upper()
            path = self._normalize_network_url(m.group(2))
            if path and self._is_in_scope_url(path):
                record_fn(path, source, method=method)

        # Extract XMLHttpRequest .open("METHOD", "/path")
        for m in _RE_XHR_OPEN.finditer(content):
            method = m.group(1).upper()
            path = self._normalize_network_url(m.group(2))
            if path and self._is_in_scope_url(path):
                record_fn(path, source, method=method)

        # Extract axios({ url: '/path', method: 'POST' })
        for m in _RE_AXIOS_CONFIG.finditer(content):
            block = m.group(1)
            um = _RE_OPT_URL.search(block)
            if not um:
                continue
            path = self._normalize_network_url(um.group(1))
            if not path or not self._is_in_scope_url(path):
                continue
            mm = _RE_OPT_METHOD.search(block)
            method = mm.group(1).upper() if mm else "GET"
            record_fn(path, source, method=method)

        # Extract single-argument fetch('/path') / axios('/path') (default GET)
        for m in _RE_SINGLE_ARG_CALL.finditer(content):
            path = self._normalize_network_url(m.group(1))
            if not path:
                continue
            if path.startswith(("http://", "https://")):
                parsed_u = urlparse(path)
                if any(tp in parsed_u.netloc.lower() for tp in _THIRD_PARTY_DOMAINS):
                    continue
                record_fn(path, source, method="GET", full_url=path)
            else:
                record_fn(path, source, method="GET")

        # Extract fetch/axios with options object (handles nested option objects)
        for path_raw, method in self._extract_fetch_calls(content):
            path = self._normalize_network_url(path_raw)
            if path:
                if path.startswith(("http://", "https://")):
                    parsed_u = urlparse(path)
                    if any(tp in parsed_u.netloc.lower() for tp in _THIRD_PARTY_DOMAINS):
                        continue
                    record_fn(path, source, method=method, full_url=path)
                else:
                    record_fn(path, source, method=method)

        # Extract full API URLs
        for m in _RE_FULL_API_URL.finditer(content):
            url = m.group(1).strip()
            if url:
                parsed_u = urlparse(url)
                if any(tp in parsed_u.netloc.lower() for tp in _THIRD_PARTY_DOMAINS):
                    continue
                record_fn(url, source, full_url=url)

        # Extract GraphQL operations
        for m in _RE_GRAPHQL_OP.finditer(content):
            graphql_ops.add(m.group(1))

        # Extract WebSocket URLs
        for m in _RE_WEBSOCKET.finditer(content):
            ws_url = m.group(1).strip()
            record_fn(ws_url, source, method="WS", full_url=ws_url)

        # Extract base URLs
        for m in _RE_BASE_URL.finditer(content):
            base_urls.add(m.group(1).strip())

        # Extract route definitions (React Router, Vue Router, etc.)
        for pattern in (_RE_ROUTE_PATH, _RE_ROUTE_COMPONENT):
            for m in pattern.finditer(content):
                path = m.group(1).strip()
                if path:
                    record_fn(path, source, method="ROUTE")

        # Extract general path-like string literals (e.g. "/fetch", "/checkout", "/backup")
        for m in _RE_PATH_LITERAL.finditer(content):
            path = m.group(1).strip()
            if _looks_like_route_path(path):
                record_fn(path, source)

    def _extract_from_html_content(
        self,
        html_content: str,
        page_url: str,
        source: str,
        target_netloc: str,
        record_fn,
        graphql_ops: Set[str],
        base_urls: Set[str],
    ) -> None:
        """Extract routes from HTML forms/actions/formactions and inline <script> JS bodies."""
        effective_base = page_url or getattr(self._settings, "url", "") or ""
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html_content, "html.parser")
        except Exception:
            soup = None

        if soup is not None:
            # 1. Inline <script> blocks (JS route extraction without HTML markup noise)
            for script in soup.find_all("script"):
                if script.get("src"):
                    continue
                stype = (script.get("type") or "").lower()
                if any(t in stype for t in ("json", "ld+json", "importmap")):
                    continue
                body = script.get_text() or ""
                if body.strip():
                    self._extract_from_js_text(body, source, record_fn, graphql_ops, base_urls)

            # 2. <form action="..." method="..."> and submit button formaction="..."
            for form_tag in soup.find_all("form"):
                raw_action = str(form_tag.get("action") or "").strip()
                if raw_action.lower().startswith(("javascript:", "mailto:", "data:", "#")):
                    raw_action = ""
                method = str(form_tag.get("method") or "GET").strip().upper() or "GET"

                params: List[str] = []
                for inp in form_tag.find_all(["input", "select", "textarea"]):
                    fname = str(inp.get("name") or "").strip()
                    if not fname:
                        continue
                    if inp.name == "input":
                        itype = str(inp.get("type") or "text").lower()
                        if itype in ("submit", "button", "reset", "image"):
                            continue
                    if fname not in params:
                        params.append(fname)

                def _emit_form_action(act_str: str, act_method: str) -> None:
                    resolved = urljoin(effective_base, act_str) if (act_str and effective_base) else act_str
                    if not resolved:
                        return
                    if resolved.startswith(("http://", "https://")) and not self._is_in_scope_url(resolved):
                        return
                    parsed_act = urlparse(resolved)
                    if resolved.startswith(("http://", "https://")):
                        if target_netloc and parsed_act.netloc.lower() != target_netloc:
                            path_key = resolved
                        else:
                            path_key = parsed_act.path or "/"
                            if parsed_act.query:
                                path_key = f"{path_key}?{parsed_act.query}"
                        record_fn(path_key, source, method=act_method, full_url=resolved, params=params)
                    else:
                        record_fn(resolved, source, method=act_method, params=params)

                if raw_action:
                    _emit_form_action(raw_action, method)
                elif effective_base:
                    _emit_form_action(urlparse(effective_base).path or "/", method)

                for btn in form_tag.find_all(["button", "input"], attrs={"formaction": True}):
                    fa = str(btn.get("formaction") or "").strip()
                    if fa and not fa.lower().startswith(("javascript:", "mailto:", "data:", "#")):
                        fm = str(btn.get("formmethod") or method).strip().upper() or method
                        _emit_form_action(fa, fm)
        else:
            # Regex fallback when BeautifulSoup is unavailable
            for sm in re.finditer(r"<script\b[^>]*>(.*?)</script>", html_content, re.IGNORECASE | re.DOTALL):
                body = sm.group(1) or ""
                if body.strip():
                    self._extract_from_js_text(body, source, record_fn, graphql_ops, base_urls)
            for fm in re.finditer(r"<form\b([^>]*)>", html_content, re.IGNORECASE):
                attrs = fm.group(1)
                am = re.search(r"""action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", attrs, re.IGNORECASE)
                mm = re.search(r"""method\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", attrs, re.IGNORECASE)
                raw_action = next((g for g in am.groups() if g is not None), "") if am else ""
                method = (next((g for g in mm.groups() if g is not None), "GET") if mm else "GET").upper()
                resolved = urljoin(effective_base, raw_action) if (raw_action and effective_base) else raw_action
                if resolved and self._is_in_scope_url(resolved):
                    pk = urlparse(resolved).path if resolved.startswith(("http://", "https://")) else resolved
                    record_fn(pk or "/", source, method=method, full_url=resolved if resolved.startswith(("http://", "https://")) else None)

    def probe_common_paths(self, base_url: str = "") -> List[Finding]:
        """Actively probe the bounded COMMON_ENDPOINT_PATHS list with soft-404, scope, and rate-limit guards."""
        import copy
        from .paths import PathScanner
        from ..wordlists.paths import COMMON_ENDPOINT_PATHS

        effective_url = base_url or getattr(self._settings, "url", "") or ""
        if not effective_url:
            return []
        parsed = urlparse(effective_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return []

        subpath = (parsed.path or "").rstrip("/")
        probe_base = f"{parsed.scheme}://{parsed.netloc}{subpath}"
        probe_settings = copy.copy(self._settings)
        probe_settings.url = effective_url

        path_scanner = PathScanner(self._report, probe_settings, progress_callback=self._callback)
        raw_found: List[Dict[str, Any]] = []
        try:
            raw_found = self._run_coro_sync(
                path_scanner._probe_all(probe_base, list(COMMON_ENDPOINT_PATHS))
            )
        except Exception as exc:
            self._log(f"Common-path probe error: {exc}")
            return []

        emitted: List[Finding] = []
        for item in raw_found:
            status_code = int(item.get("status", 0) or 0)
            p = str(item.get("path", "") or "")
            u = str(item.get("url", "") or "")
            if not p or not u or status_code == 403:
                continue
            f = Finding(
                severity=Severity.INFO,
                category="endpoints",
                title=p,
                description=f"Common endpoint path discovered via bounded probe (HTTP {status_code})",
                evidence=f"GET {p} -> HTTP {status_code}",
                url=u,
                metadata={
                    "method": "GET",
                    "full_url": u,
                    "status_code": status_code,
                    "source_files": ["probe:common_paths"],
                    "content_type": item.get("content_type", ""),
                },
            )
            emitted.append(f)
        return emitted

    def scan(self) -> ScanResult:
        start = time.time()

        all_files = self._get_scannable_files()
        target_netloc = (urlparse(getattr(self._settings, "url", "") or "").netloc or "").lower()

        self._log(f"Scanning {len(all_files)} files for API endpoints...")

        endpoints: Dict[str, Dict] = {}  # key -> {methods: set, sources: set, params: list, full_url: str}
        base_urls: Set[str] = set()
        graphql_ops: Set[str] = set()

        def _sanitize_endpoint_path(raw: str) -> str:
            val = (raw or "").strip()
            if not val or val.startswith(("//", "data:", "blob:", "javascript:", "#", "${")):
                return ""
            if "${" in val:
                val = _RE_JS_TEMPLATE_IDENT.sub(r"{\1}", val)
                if "${" in val:
                    return ""
            return val

        def _record_endpoint(
            key: str,
            source: str,
            method: Optional[str] = None,
            full_url: Optional[str] = None,
            params: Optional[List[str]] = None,
        ) -> None:
            key = _sanitize_endpoint_path(key)
            if not key:
                return
            if full_url and "${" in full_url:
                full_url = _sanitize_endpoint_path(full_url) or None
            if key not in endpoints:
                endpoints[key] = {
                    "methods": set(),
                    "sources": set(),
                    "params": [],
                    "params_set": set(),
                    "full_url": full_url or self._resolve_full_url(key),
                }
            elif full_url and (not endpoints[key]["full_url"].startswith(("http://", "https://", "ws://", "wss://"))):
                endpoints[key]["full_url"] = full_url
            if method and method != "UNKNOWN":
                endpoints[key]["methods"].add(method)
            if source:
                endpoints[key]["sources"].add(source)
            if params:
                for p in params:
                    if isinstance(p, str) and p and p not in endpoints[key]["params_set"]:
                        endpoints[key]["params_set"].add(p)

        for file_result in all_files:
            try:
                with open(file_result.local_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1_000_000)  # 1 MB max per file
            except (OSError, IOError):
                continue

            source = os.path.basename(file_result.local_path)
            kind = self._classify_file_kind(file_result)
            file_url = getattr(file_result, "url", "") or ""

            if kind == "openapi_json":
                stripped = content.lstrip()
                if stripped.startswith("{"):
                    try:
                        doc = json.loads(content)
                    except (json.JSONDecodeError, ValueError):
                        doc = None
                    if isinstance(doc, dict):
                        for o_path, o_method, o_params in _extract_openapi_endpoints_from_doc(doc, target_netloc):
                            _record_endpoint(o_path, source, method=o_method, params=o_params)
                continue

            if kind == "openapi_yaml":
                for o_path, o_method, o_params in _extract_openapi_endpoints_from_yaml(content, target_netloc):
                    _record_endpoint(o_path, source, method=o_method, params=o_params)
                continue

            if kind == "html":
                self._extract_from_html_content(
                    content,
                    file_url,
                    source,
                    target_netloc,
                    _record_endpoint,
                    graphql_ops,
                    base_urls,
                )
                continue

            # JS / unknown text fallback
            self._extract_from_js_text(content, source, _record_endpoint, graphql_ops, base_urls)

        # Ingest dynamic network requests recorded during stealth crawl
        captured = (getattr(self._report, "captured_requests", None) or []) if self._report else []
        for req in captured:
            if not isinstance(req, dict):
                continue
            req_url = req.get("url", "").strip() if isinstance(req.get("url"), str) else ""
            if not req_url:
                continue
            req_method = str(req.get("method", "GET")).upper()
            req_type = str(req.get("resource_type", "api"))
            src_tag = f"runtime:network ({req_type})"

            parsed_req = urlparse(req_url)
            req_netloc = (parsed_req.netloc or "").lower()
            if target_netloc and req_netloc and req_netloc != target_netloc:
                # Preserve full URL with subdomain/host so different API hosts aren't collapsed
                path_key = req_url
            else:
                path_key = parsed_req.path if parsed_req.path else req_url
                if parsed_req.query:
                    path_key = f"{path_key}?{parsed_req.query}"

            _record_endpoint(path_key, src_tag, method=req_method, full_url=req_url)

        # Optional bounded common-path probe (disabled by default so offline callers never hit the network)
        if self._probe_common_paths_enabled:
            for pf in self.probe_common_paths():
                _record_endpoint(
                    pf.title,
                    "probe:common_paths",
                    method="GET",
                    full_url=pf.url,
                )

        # Extract URL parameters (preserving any form/OpenAPI params already collected)
        for path, info in endpoints.items():
            params = list(sorted(info.get("params_set", set())))
            for m in _RE_URL_PARAMS.finditer(path):
                pname = m.group(1) or m.group(2)
                if pname and pname not in params:
                    params.append(pname)
            info["params"] = params

        # Create findings (preserving distinct HTTP methods on the same path)
        by_method: Dict[str, List[str]] = {}
        for path, info in sorted(endpoints.items()):
            methods_set: Set[str] = info["methods"]
            http_methods = sorted(m for m in methods_set if m not in ("ROUTE", "WS", "UNKNOWN"))
            if http_methods:
                emit_methods = http_methods
            elif "WS" in methods_set:
                emit_methods = ["WS"]
            elif "ROUTE" in methods_set:
                emit_methods = ["ROUTE"]
            else:
                emit_methods = ["UNKNOWN"]

            sources = sorted(info["sources"])
            params = info["params"]
            full_url = info["full_url"]
            finding_url = full_url if full_url.startswith(("http://", "https://", "ws://", "wss://")) else ""

            for method in emit_methods:
                by_method.setdefault(method, []).append(path)

                desc = f"Method: {method}"
                if params:
                    desc += f", Parameters: {', '.join(params)}"
                desc += f", Found in: {', '.join(sources[:3])}"

                # Determine exploit intel based on endpoint characteristics
                ei_exploit = "Attacker tests this endpoint for: authentication bypass (access without token), IDOR (change IDs to access other users' data), injection (SQLi/NoSQLi in parameters), and rate limiting."
                ei_impact = "Unauthorized data access, injection attacks"
                ei_cwe = "CWE-200"
                ei_owasp = "A01:2021 Broken Access Control"
                ei_time = "~5-15 minutes per endpoint"
                path_lower = path.lower()

                if any(kw in path_lower for kw in ("/admin", "/dashboard", "/manage", "/internal")):
                    ei_exploit = "Admin/internal endpoint exposed in client-side code. Attacker accesses directly — test for missing auth, default credentials, or privilege escalation."
                    ei_impact = "Potential admin access, privilege escalation"
                    ei_cwe = "CWE-284"
                elif any(kw in path_lower for kw in ("/upload", "/file", "/import")):
                    ei_exploit = "File upload endpoint — attacker uploads webshell (.php, .jsp), path traversal filenames (../../etc/passwd), or oversized files for DoS."
                    ei_impact = "Remote code execution via webshell, DoS"
                    ei_cwe = "CWE-434"
                    ei_owasp = "A04:2021 Insecure Design"
                elif any(kw in path_lower for kw in ("/auth", "/login", "/token", "/oauth", "/session")):
                    ei_exploit = "Authentication endpoint — attacker tests for: credential stuffing, brute force, JWT manipulation, OAuth misconfiguration, session fixation."
                    ei_impact = "Authentication bypass, account takeover"
                    ei_cwe = "CWE-287"
                    ei_owasp = "A07:2021 Identification and Authentication Failures"
                elif any(kw in path_lower for kw in ("/search", "/query", "/filter")):
                    ei_exploit = "Search/query endpoint — high injection risk. Test: /search?q=' OR 1=1-- and /search?q=<script>alert(1)</script> for SQLi and reflected XSS."
                    ei_impact = "SQL injection, XSS"
                    ei_cwe = "CWE-89"
                    ei_owasp = "A03:2021 Injection"
                elif method == "WS":
                    ei_exploit = "WebSocket endpoint — often lacks same authentication as REST. Attacker connects directly with wscat and sends crafted messages to test for injection and auth bypass."
                    ei_impact = "Real-time data interception, injection via WebSocket"
                    ei_cwe = "CWE-345"

                self._add_finding(Finding(
                    severity=Severity.INFO,
                    category="endpoints",
                    title=path,
                    description=desc,
                    evidence=f"{method} {path}",
                    url=finding_url,
                    metadata={
                        "method": method,
                        "full_url": full_url,
                        "source_files": sources,
                        "params": params,
                        "exploit": ei_exploit,
                        "impact": ei_impact,
                        "cwe": ei_cwe,
                        "owasp": ei_owasp,
                        "time_to_exploit": ei_time,
                    },
                ))

        # GraphQL operation findings
        for op_name in sorted(graphql_ops):
            self._add_finding(Finding(
                severity=Severity.INFO,
                category="endpoints",
                title=f"GraphQL: {op_name}",
                description=f"GraphQL operation '{op_name}' found in source code",
                evidence=op_name,
                url=getattr(self._settings, "url", "") or "",
                metadata={
                    "type": "graphql_operation",
                    "exploit": "Attacker uses introspection query to map entire GraphQL schema: {__schema{types{name,fields{name,args{name}}}}}, then crafts targeted queries to extract all data, test for injection in arguments, and bypass field-level authorization.",
                    "impact": "Full API schema disclosure, targeted data extraction, potential injection",
                    "cwe": "CWE-200",
                    "owasp": "A01:2021 Broken Access Control",
                    "time_to_exploit": "~10 minutes",
                },
            ))

        self._log(f"Found {len(endpoints)} endpoints, {len(graphql_ops)} GraphQL operations")
        return self._build_result(
            start,
            total_unique_endpoints=len(endpoints),
            endpoints_by_method={k: len(v) for k, v in by_method.items()},
            base_urls=sorted(base_urls),
            graphql_operations=sorted(graphql_ops),
        )
