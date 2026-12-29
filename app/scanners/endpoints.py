"""
API endpoint and route mapper for WebRipper Recon.

Extracts REST endpoints, GraphQL operations, WebSocket URLs, and route
definitions from JavaScript files.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

from .base import BaseScanner
from ..ledger import aiohttp_trace_configs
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
_RE_PROTO_EXTS = (".proto",)

# gRPC / gRPC-Web / Connect / Twirp surface patterns
_RE_PROTO_PACKAGE = re.compile(r"^\s*package\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s*;", re.MULTILINE)
_RE_PROTO_SERVICE = re.compile(r"\bservice\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\{([^}]*)\}", re.DOTALL)
_RE_PROTO_RPC = re.compile(
    r"\brpc\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*(?:stream\s+)?([a-zA-Z_][a-zA-Z0-9_.]*)\s*\)\s*"
    r"returns\s*\(\s*(?:stream\s+)?([a-zA-Z_][a-zA-Z0-9_.]*)\s*\)",
)
_RE_GRPC_PATH = re.compile(
    r"""['"`](/(?:twirp/)?[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+/[A-Z][a-zA-Z0-9_]*)['"`]""",
)
_GRPC_CONTENT_TYPES = (
    "application/grpc",
    "application/grpc-web",
    "application/connect+json",
    "application/connect+proto",
)
_RE_GRPC_ROUTE_PATH = re.compile(
    r"^/(?:twirp/)?([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+)/([a-zA-Z_][a-zA-Z0-9_]*)$"
)


def _extract_grpc_from_proto(content: str) -> List[Tuple[str, str, str, str, str]]:
    """Extract (path, full_service, rpc_name, req_type, resp_type) from a .proto file."""
    if not content or "service " not in content or "rpc " not in content:
        return []
    pkg_match = _RE_PROTO_PACKAGE.search(content)
    pkg = pkg_match.group(1).strip() if pkg_match else ""
    results: List[Tuple[str, str, str, str, str]] = []
    for svc_m in _RE_PROTO_SERVICE.finditer(content):
        svc_name = svc_m.group(1).strip()
        body = svc_m.group(2)
        full_svc = f"{pkg}.{svc_name}" if pkg else svc_name
        for rpc_m in _RE_PROTO_RPC.finditer(body):
            rpc_name, req_type, resp_type = rpc_m.group(1), rpc_m.group(2), rpc_m.group(3)
            results.append((f"/{full_svc}/{rpc_name}", full_svc, rpc_name, req_type, resp_type))
    return results


def _has_grpc_headers(headers: Optional[Dict[str, Any]]) -> bool:
    """Return True if request/response headers indicate gRPC / gRPC-Web / Connect traffic."""
    if not isinstance(headers, dict):
        return False
    for k, v in headers.items():
        kl = str(k).lower()
        vl = str(v).lower()
        if kl in ("grpc-status", "grpc-message", "grpc-accept-encoding", "connect-protocol-version"):
            return True
        if kl == "content-type" and any(ct in vl for ct in _GRPC_CONTENT_TYPES):
            return True
    return False


def _classify_endpoint_protocol(
    path: str,
    methods_set: Set[str],
    extra_protocol: str = "",
) -> str:
    """Classify an endpoint as 'grpc', 'graphql', 'websocket', or 'rest'."""
    if extra_protocol:
        return extra_protocol
    if "GRPC" in methods_set:
        return "grpc"
    if "WS" in methods_set or path.lower().startswith(("ws://", "wss://")):
        return "websocket"
    p_only = urlparse(path).path if "://" in path else path.split("?", 1)[0]
    p_low = (p_only or "").lower()
    if (
        p_low.endswith(("/graphql", "/gql"))
        or "/graphql/" in p_low
        or p_low == "/graphql"
        or p_low == "/gql"
    ):
        return "graphql"
    if _RE_GRPC_ROUTE_PATH.match(p_only or "") or p_low.startswith("/twirp/"):
        return "grpc"
    return "rest"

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

# Standard HTTP verbs recognized in Allow / Access-Control-Allow-Methods headers
_VALID_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_WRITE_HTTP_VERBS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Endpoint-name -> strongly implied parameter inference rules
_INFERRED_PARAM_RULES: Tuple[Tuple[frozenset, Tuple[str, ...]], ...] = (
    (frozenset({"fetch", "proxy", "redirect", "callback"}), ("url",)),
    (frozenset({"search"}), ("q",)),
    (frozenset({"item", "items", "product", "products"}), ("id",)),
)

_RE_SEGMENT_SPLIT = re.compile(r"[/_\-]+")
_RE_VALID_PARAM_KEY = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_\-.]{0,63}$")
_NO_VALUE_INPUT_TYPES = frozenset({"submit", "button", "reset", "image"})
_MAX_DISCOVERED_FETCH_BYTES = 262_144  # 256 KB per fetched endpoint response

_UPDATE_VERB_PROBE_HINTS = (
    "profile", "account", "settings", "user", "users", "member", "order", "item", "product",
)


def infer_params_for_path(path: str) -> List[str]:
    """Infer strongly implied parameter names from an endpoint path.

    Examples:
        /fetch, /api/proxy, /redirect, /oauth/callback -> ['url']
        /search, /api/search -> ['q']
        /item, /items, /product, /products -> ['id']
    """
    if not path:
        return []
    path_only = urlparse(path).path if "://" in path else path.split("?", 1)[0].split("#", 1)[0]
    raw_segments = [s.strip().lower() for s in path_only.split("/") if s.strip()]
    if not raw_segments:
        return []
    tokens: List[str] = []
    for seg in raw_segments:
        if seg.startswith(("{", ":")) or seg.isdigit():
            continue
        for tok in _RE_SEGMENT_SPLIT.split(seg):
            if tok:
                tokens.append(tok)
    tok_set = set(tokens)
    inferred: List[str] = []
    for keywords, params in _INFERRED_PARAM_RULES:
        if tok_set & keywords:
            for p in params:
                if p not in inferred:
                    inferred.append(p)
    return inferred


def extract_allowed_methods(headers: Optional[Dict[str, Any]]) -> List[str]:
    """Extract normalized HTTP verbs from Allow / Access-Control-Allow-Methods headers."""
    if not headers or not isinstance(headers, dict):
        return []
    found: List[str] = []
    for k, v in headers.items():
        kl = str(k).lower()
        if kl not in ("allow", "access-control-allow-methods"):
            continue
        raw_vals = v if isinstance(v, list) else [v]
        for rv in raw_vals:
            if not isinstance(rv, str):
                continue
            for part in rv.split(","):
                verb = part.strip().upper()
                if verb in _VALID_HTTP_VERBS and verb not in found:
                    found.append(verb)
    return found


def extract_json_keys(
    payload: Any,
    max_depth: int = 4,
    max_keys: int = 60,
) -> List[str]:
    """Extract unique object key names from a JSON API response (bounded depth/count)."""
    data = payload
    if isinstance(payload, (bytes, bytearray)):
        try:
            data = json.loads(payload[:_MAX_DISCOVERED_FETCH_BYTES].decode("utf-8", errors="ignore"))
        except (ValueError, json.JSONDecodeError):
            return []
    elif isinstance(payload, str):
        stripped = payload.lstrip()
        if not stripped.startswith(("{", "[")):
            return []
        try:
            data = json.loads(stripped)
        except (ValueError, json.JSONDecodeError):
            return []

    keys: List[str] = []
    seen: Set[str] = set()

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth or len(keys) >= max_keys:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if len(keys) >= max_keys:
                    return
                if isinstance(k, str):
                    ks = k.strip()
                    if ks and _RE_VALID_PARAM_KEY.match(ks) and ks not in seen:
                        seen.add(ks)
                        keys.append(ks)
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:10]:
                if len(keys) >= max_keys:
                    return
                if isinstance(item, (dict, list)):
                    _walk(item, depth + 1)

    _walk(data, 0)
    return keys


def extract_forms_from_html(
    html_content: str,
    page_url: str = "",
    is_in_scope_fn: Optional[Callable[[str], bool]] = None,
) -> List[Dict[str, Any]]:
    """Extract structured form metadata (action, method, fields) from HTML.

    Each returned dict has:
        {
            "action": str,          # resolved absolute URL when page_url is provided, else raw
            "path": str,            # normalized path (+ query if present)
            "method": str,          # uppercase HTTP verb (GET/POST/PUT/PATCH/DELETE)
            "fields": [
                {"name": str, "type": str, "value": str, "readonly": bool, "disabled": bool},
                ...
            ],
        }
    """
    if not html_content or "<form" not in html_content.lower():
        return []

    def _in_scope(url: str) -> bool:
        if not url:
            return False
        if url.startswith(("http://", "https://")) and is_in_scope_fn is not None:
            return bool(is_in_scope_fn(url))
        return True

    def _build_entry(raw_action: str, method: str, fields: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        act = (raw_action or "").strip()
        if act.lower().startswith(("javascript:", "mailto:", "data:", "#")):
            act = ""
        resolved = urljoin(page_url, act) if (act and page_url) else (act or page_url)
        if not resolved or not _in_scope(resolved):
            return None
        parsed_act = urlparse(resolved)
        if parsed_act.scheme in ("http", "https"):
            path_key = parsed_act.path or "/"
            if parsed_act.query:
                path_key = f"{path_key}?{parsed_act.query}"
        else:
            path_key = resolved
        m_upper = (method or "GET").strip().upper() or "GET"
        return {
            "action": resolved,
            "path": path_key,
            "method": m_upper,
            "fields": list(fields),
        }

    forms: List[Dict[str, Any]] = []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content, "html.parser")
    except Exception:
        soup = None

    if soup is not None:
        for form_tag in soup.find_all("form"):
            raw_action = str(form_tag.get("action") or "").strip()
            method = str(form_tag.get("method") or "GET").strip().upper() or "GET"

            fields: List[Dict[str, Any]] = []
            seen_fields: Set[Tuple[str, str]] = set()
            for inp in form_tag.find_all(["input", "select", "textarea"]):
                fname = str(inp.get("name") or "").strip()
                if not fname:
                    continue
                if inp.name == "input":
                    itype = str(inp.get("type") or "text").strip().lower() or "text"
                    if itype in _NO_VALUE_INPUT_TYPES:
                        continue
                    fval = str(inp.get("value") or "")
                elif inp.name == "textarea":
                    itype = "textarea"
                    fval = inp.get_text() or ""
                else:
                    itype = "select"
                    sel_opt = inp.find("option", selected=True) or inp.find("option")
                    if sel_opt is not None:
                        raw_ov = sel_opt.get("value")
                        fval = str(raw_ov if raw_ov is not None else (sel_opt.get_text() or ""))
                    else:
                        fval = ""
                readonly = inp.has_attr("readonly")
                disabled = inp.has_attr("disabled")
                fkey = (fname, itype)
                if fkey not in seen_fields:
                    seen_fields.add(fkey)
                    fields.append({
                        "name": fname,
                        "type": itype,
                        "value": fval,
                        "readonly": readonly,
                        "disabled": disabled,
                    })

            entry = _build_entry(raw_action, method, fields)
            if entry is not None:
                forms.append(entry)

            for btn in form_tag.find_all(["button", "input"], attrs={"formaction": True}):
                fa = str(btn.get("formaction") or "").strip()
                if not fa or fa.lower().startswith(("javascript:", "mailto:", "data:", "#")):
                    continue
                fm = str(btn.get("formmethod") or method).strip().upper() or method
                btn_entry = _build_entry(fa, fm, fields)
                if btn_entry is not None:
                    forms.append(btn_entry)
        return forms

    # Regex fallback when BeautifulSoup is unavailable
    _attr = lambda pat, s, d="": (next((g for g in m.groups() if g is not None), d) if (m := pat.search(s)) else d)
    re_action = re.compile(r"""(?<![\w-])action\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
    re_method = re.compile(r"""(?<![\w-])method\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
    re_name = re.compile(r"""(?<![\w-])name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
    re_type = re.compile(r"""(?<![\w-])type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
    re_value = re.compile(r"""(?<![\w-])value\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
    re_ro = re.compile(r"""(?<![\w-])readonly(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=[\s/>]|$)""", re.IGNORECASE)
    re_dis = re.compile(r"""(?<![\w-])disabled(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?(?=[\s/>]|$)""", re.IGNORECASE)

    for fm in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html_content, re.IGNORECASE | re.DOTALL):
        f_attrs, f_body = fm.group(1), fm.group(2)
        raw_action = _attr(re_action, f_attrs, "")
        method = (_attr(re_method, f_attrs, "GET") or "GET").upper()
        fields = []
        for tag_m in re.finditer(r"<(input|select|textarea)\b([^>]*)>", f_body, re.IGNORECASE):
            tag_name = tag_m.group(1).lower()
            t_attrs = tag_m.group(2)
            fname = _attr(re_name, t_attrs, "").strip()
            if not fname:
                continue
            itype = _attr(re_type, t_attrs, "text").lower() if tag_name == "input" else tag_name
            if tag_name == "input" and itype in _NO_VALUE_INPUT_TYPES:
                continue
            fields.append({
                "name": fname,
                "type": itype,
                "value": _attr(re_value, t_attrs, ""),
                "readonly": re_ro.search(t_attrs) is not None,
                "disabled": re_dis.search(t_attrs) is not None,
            })
        entry = _build_entry(raw_action, method, fields)
        if entry is not None:
            forms.append(entry)
    return forms


def extract_link_query_params(
    html_content: str,
    page_url: str = "",
    is_in_scope_fn: Optional[Callable[[str], bool]] = None,
) -> List[Dict[str, Any]]:
    """Extract same-origin HTML link URLs carrying query parameters."""
    if not html_content or "?" not in html_content:
        return []

    raw_hrefs: List[str] = []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content, "html.parser")
        for tag in soup.find_all(["a", "area"], href=True):
            href = str(tag.get("href") or "").strip()
            if href and "?" in href:
                raw_hrefs.append(href)
    except Exception:
        for m in re.finditer(r"""<(?:a|area)\b[^>]*\bhref\s*=\s*(?:"([^"]*\?[^"]*)"|'([^']*\?[^']*)'|([^\s>]*\?[^\s>]*))""", html_content, re.IGNORECASE):
            href = next((g for g in m.groups() if g is not None), "").strip()
            if href:
                raw_hrefs.append(href)

    results: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for href in raw_hrefs:
        if href.lower().startswith(("javascript:", "mailto:", "data:", "#")):
            continue
        resolved = urljoin(page_url, href) if page_url else href
        if resolved.startswith(("http://", "https://")) and is_in_scope_fn is not None and not is_in_scope_fn(resolved):
            continue
        parsed = urlparse(resolved)
        if not parsed.query:
            continue
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if not qs:
            continue
        param_map = {k: (v[0] if v else "") for k, v in qs.items() if k}
        if not param_map:
            continue
        base_path = parsed.path or "/"
        path_with_query = f"{base_path}?{parsed.query}"
        dedup_key = f"{parsed.netloc.lower()}{path_with_query}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        results.append({
            "url": resolved,
            "path": path_with_query,
            "base_path": base_path,
            "params": param_map,
        })
    return results


def parse_endpoint_response(
    body: bytes | str,
    url: str,
    content_type: str = "",
    headers: Optional[Dict[str, Any]] = None,
    is_in_scope_fn: Optional[Callable[[str], bool]] = None,
) -> Dict[str, Any]:
    """Parse an HTTP response body/headers for forms, link query params, JSON keys, and allowed methods."""
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body[:_MAX_DISCOVERED_FETCH_BYTES]).decode("utf-8", errors="ignore")
    else:
        text = (body or "")[:_MAX_DISCOVERED_FETCH_BYTES]

    ct_lower = (content_type or "").lower()
    if not ct_lower and headers and isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == "content-type" and v:
                ct_lower = str(v).lower()
                break

    stripped = text.lstrip()
    is_json = ("json" in ct_lower) or stripped.startswith(("{", "["))
    is_html = ("html" in ct_lower) or ("<form" in text.lower()) or ("<a " in text.lower()) or stripped.lower().startswith(("<!doctype", "<html"))

    forms: List[Dict[str, Any]] = []
    link_params: List[Dict[str, Any]] = []
    json_keys: List[str] = []
    allowed_methods = extract_allowed_methods(headers)

    if is_json and stripped.startswith(("{", "[")):
        json_keys = extract_json_keys(stripped)
    if is_html and not is_json:
        forms = extract_forms_from_html(text, page_url=url, is_in_scope_fn=is_in_scope_fn)
        link_params = extract_link_query_params(text, page_url=url, is_in_scope_fn=is_in_scope_fn)

    params: List[str] = []
    param_sources: Dict[str, str] = {}
    url_base_path = urlparse(url).path or "/"

    for form in forms:
        for fld in form.get("fields", []):
            fname = fld.get("name", "")
            if fname and fname not in param_sources:
                params.append(fname)
                param_sources[fname] = "form"

    for lp in link_params:
        if lp.get("base_path") == url_base_path:
            for pname in (lp.get("params") or {}).keys():
                if pname and pname not in param_sources:
                    params.append(pname)
                    param_sources[pname] = "link_query"

    for jk in json_keys[:25]:
        if jk and jk not in param_sources:
            params.append(jk)
            param_sources[jk] = "json_response"

    return {
        "forms": forms,
        "link_params": link_params,
        "json_keys": json_keys,
        "allowed_methods": allowed_methods,
        "params": params,
        "param_sources": param_sources,
    }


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
    if path_lower.startswith(_IGNORED_PATH_PREFIXES):
        return False
    if path_lower.endswith(_STATIC_ASSET_EXTS):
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
        fetch_discovered: bool = False,
    ) -> None:
        super().__init__(rip_report, settings, progress_callback=progress_callback, recon=recon)
        self._probe_common_paths_enabled = bool(probe_common_paths)
        self._fetch_discovered_enabled = bool(fetch_discovered)

    def _effective_delay(self) -> float:
        """Return configured delay or rate_limit_delay in seconds."""
        raw_delay = getattr(self._settings, "delay", 0.0)
        if not raw_delay:
            raw_delay = getattr(self._settings, "rate_limit_delay", 0.0)
        try:
            delay = float(raw_delay or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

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
        parsed_u = urlparse(url or "")
        # Relative paths resolve against the target origin. Anything with
        # a scheme or authority (any case, or protocol-relative //host)
        # must pass the scope check below -- a case-sensitive prefix test
        # would wave "HTTP://evil/" and "//evil/" through as "relative".
        if not parsed_u.scheme and not parsed_u.netloc:
            return True
        if parsed_u.scheme.lower() not in ("http", "https", ""):
            return False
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
        valid_exts = _RE_JS_EXTS + _RE_HTML_EXTS + _RE_OPENAPI_EXTS + _RE_PROTO_EXTS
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
                or "protobuf" in ct
                or "grpc" in ct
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
        if lower.endswith(_RE_PROTO_EXTS) or url_path.endswith(_RE_PROTO_EXTS) or "protobuf" in ct:
            return "proto"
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

        # Extract gRPC / gRPC-Web / Connect / Twirp RPC paths
        for m in _RE_GRPC_PATH.finditer(content):
            rpc_path = m.group(1).strip()
            rm = _RE_GRPC_ROUTE_PATH.match(rpc_path)
            if rm:
                record_fn(
                    rpc_path,
                    source,
                    method="GRPC",
                    protocol="grpc",
                    grpc_service=rm.group(1),
                    grpc_method=rm.group(2),
                )
            else:
                record_fn(rpc_path, source, method="GRPC", protocol="grpc")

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
            parsed_forms = extract_forms_from_html(
                html_content,
                page_url=effective_base,
                is_in_scope_fn=self._is_in_scope_url,
            )
            for form_entry in parsed_forms:
                resolved = form_entry["action"]
                act_method = form_entry["method"]
                f_fields = form_entry["fields"]
                f_params = [fld["name"] for fld in f_fields if fld.get("name")]
                parsed_act = urlparse(resolved)
                if resolved.startswith(("http://", "https://")):
                    if target_netloc and parsed_act.netloc.lower() != target_netloc:
                        path_key = resolved
                    else:
                        path_key = form_entry["path"]
                    record_fn(
                        path_key,
                        source,
                        method=act_method,
                        full_url=resolved,
                        params=f_params,
                        param_source="form",
                        forms=[form_entry],
                    )
                else:
                    record_fn(
                        form_entry["path"],
                        source,
                        method=act_method,
                        params=f_params,
                        param_source="form",
                        forms=[form_entry],
                    )

            # 3. Same-origin <a href="...?k=v"> link query parameters
            link_entries = extract_link_query_params(
                html_content,
                page_url=effective_base,
                is_in_scope_fn=self._is_in_scope_url,
            )
            for lp in link_entries:
                lp_url = lp["url"]
                lp_params = list((lp.get("params") or {}).keys())
                parsed_lp = urlparse(lp_url)
                if lp_url.startswith(("http://", "https://")):
                    if target_netloc and parsed_lp.netloc.lower() != target_netloc:
                        lp_key = lp_url
                    else:
                        lp_key = lp["path"]
                    record_fn(
                        lp_key,
                        source,
                        method="GET",
                        full_url=lp_url,
                        params=lp_params,
                        param_source="link_query",
                        link_params=[lp],
                    )
                else:
                    record_fn(
                        lp["path"],
                        source,
                        method="GET",
                        params=lp_params,
                        param_source="link_query",
                        link_params=[lp],
                    )
        else:
            # Regex fallback when BeautifulSoup is unavailable
            for sm in re.finditer(r"<script\b[^>]*>(.*?)</script>", html_content, re.IGNORECASE | re.DOTALL):
                body = sm.group(1) or ""
                if body.strip():
                    self._extract_from_js_text(body, source, record_fn, graphql_ops, base_urls)
            for form_entry in extract_forms_from_html(
                html_content,
                page_url=effective_base,
                is_in_scope_fn=self._is_in_scope_url,
            ):
                resolved = form_entry["action"]
                f_params = [fld["name"] for fld in form_entry["fields"] if fld.get("name")]
                record_fn(
                    form_entry["path"],
                    source,
                    method=form_entry["method"],
                    full_url=resolved if resolved.startswith(("http://", "https://")) else None,
                    params=f_params,
                    param_source="form",
                    forms=[form_entry],
                )
            for lp in extract_link_query_params(
                html_content,
                page_url=effective_base,
                is_in_scope_fn=self._is_in_scope_url,
            ):
                lp_url = lp["url"]
                record_fn(
                    lp["path"],
                    source,
                    method="GET",
                    full_url=lp_url if lp_url.startswith(("http://", "https://")) else None,
                    params=list((lp.get("params") or {}).keys()),
                    param_source="link_query",
                    link_params=[lp],
                )

    def fetch_and_parse_endpoints(
        self,
        urls: Optional[List[str]] = None,
        max_endpoints: int = 30,
        options_only_urls: Optional[Set[str]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """Boundedly fetch discovered in-scope endpoints and parse forms, links, JSON keys, and Allow verbs."""
        target_urls: List[str] = []
        seen_norm: Set[str] = set()
        for raw_u in (urls or []):
            if not raw_u or "${" in raw_u or "{" in raw_u or "}" in raw_u:
                continue
            full_u = self._resolve_full_url(raw_u)
            if not full_u.startswith(("http://", "https://")):
                continue
            if not self._is_in_scope_url(full_u):
                continue
            norm = full_u.split("#", 1)[0]
            if norm in seen_norm:
                continue
            path_l = (urlparse(norm).path or "").lower()
            if any(path_l.endswith(ext) for ext in _STATIC_ASSET_EXTS):
                continue
            seen_norm.add(norm)
            target_urls.append(norm)
            if len(target_urls) >= max_endpoints:
                break

        if not target_urls:
            return {}

        try:
            return self._run_coro_sync(
                self._fetch_and_parse_async(target_urls, options_only_urls=options_only_urls)
            )
        except Exception as exc:
            self._log(f"Discovered-endpoint fetch error: {exc}")
            return {}

    async def _fetch_and_parse_async(
        self,
        urls: List[str],
        options_only_urls: Optional[Set[str]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """Async implementation of bounded endpoint fetching and response parsing."""
        import aiohttp

        opt_only = options_only_urls or set()
        results: Dict[str, Dict[str, Any]] = {}
        timeout_val = min(float(getattr(self._settings, "timeout", 10) or 10), 10.0)
        timeout = aiohttp.ClientTimeout(total=timeout_val)
        connector = aiohttp.TCPConnector(ssl=False)
        headers = self._build_headers()
        proxy = self._get_proxy()
        delay = self._effective_delay()

        async with aiohttp.ClientSession(
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            async def _fetch_one(url: str) -> None:
                if not self._is_in_scope_url(url):
                    return
                parsed_resp: Dict[str, Any] = {
                    "forms": [],
                    "link_params": [],
                    "json_keys": [],
                    "allowed_methods": [],
                    "params": [],
                    "param_sources": {},
                    "status_code": 0,
                    "content_type": "",
                }
                if url in opt_only or url.rstrip("/") in opt_only:
                    # Already downloaded locally: skip redundant GET and only probe OPTIONS Allow header
                    try:
                        async with session.options(url, allow_redirects=False, proxy=proxy) as opt_resp:
                            parsed_resp["status_code"] = opt_resp.status
                            opt_hdrs = {k: v for k, v in opt_resp.headers.items()}
                            for verb in extract_allowed_methods(opt_hdrs):
                                if verb not in parsed_resp["allowed_methods"]:
                                    parsed_resp["allowed_methods"].append(verb)
                    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                        return
                    if parsed_resp["allowed_methods"]:
                        results[url] = parsed_resp
                    return

                try:
                    async with session.get(url, allow_redirects=True, proxy=proxy) as resp:
                        parsed_resp["status_code"] = resp.status
                        final_url = str(resp.url)
                        if not self._is_in_scope_url(final_url):
                            return
                        resp_hdrs = {k: v for k, v in resp.headers.items()}
                        ct = resp.headers.get("Content-Type", "") or ""
                        parsed_resp["content_type"] = ct
                        if 200 <= resp.status < 300:
                            raw_body = await resp.content.read(_MAX_DISCOVERED_FETCH_BYTES)
                            parsed_resp.update(
                                parse_endpoint_response(
                                    raw_body,
                                    final_url,
                                    content_type=ct,
                                    headers=resp_hdrs,
                                    is_in_scope_fn=self._is_in_scope_url,
                                )
                            )
                        else:
                            parsed_resp["allowed_methods"] = extract_allowed_methods(resp_hdrs)
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                    return

                # Optional safe OPTIONS verb probe for resource/profile-like endpoints
                # when no write verb was discovered yet.
                path_lower = (urlparse(url).path or "").lower()
                has_write_verb = bool(set(parsed_resp["allowed_methods"]) & _WRITE_HTTP_VERBS) or any(
                    str(f.get("method", "")).upper() in _WRITE_HTTP_VERBS for f in parsed_resp["forms"]
                )
                wants_options = any(tok in path_lower for tok in _UPDATE_VERB_PROBE_HINTS)
                if wants_options and not has_write_verb and parsed_resp["status_code"] not in (0, 404):
                    if delay > 0:
                        await asyncio.sleep(delay)
                    try:
                        async with session.options(url, allow_redirects=False, proxy=proxy) as opt_resp:
                            opt_hdrs = {k: v for k, v in opt_resp.headers.items()}
                            for verb in extract_allowed_methods(opt_hdrs):
                                if verb not in parsed_resp["allowed_methods"]:
                                    parsed_resp["allowed_methods"].append(verb)
                    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                        pass

                results[url] = parsed_resp

            if delay > 0 or len(urls) <= 1:
                for idx, url in enumerate(urls):
                    if idx > 0 and delay > 0:
                        await asyncio.sleep(delay)
                    await _fetch_one(url)
            else:
                sem = asyncio.Semaphore(min(6, len(urls)))

                async def _bounded_fetch(url: str) -> None:
                    async with sem:
                        await _fetch_one(url)

                await asyncio.gather(*(_bounded_fetch(u) for u in urls), return_exceptions=True)

        return results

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
            param_source: str = "",
            forms: Optional[List[Dict[str, Any]]] = None,
            link_params: Optional[List[Dict[str, Any]]] = None,
            json_keys: Optional[List[str]] = None,
            allowed_methods: Optional[List[str]] = None,
            protocol: str = "",
            grpc_service: str = "",
            grpc_method: str = "",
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
                    "param_sources": {},
                    "forms": [],
                    "forms_seen": set(),
                    "link_params": [],
                    "link_params_seen": set(),
                    "json_keys": [],
                    "json_keys_seen": set(),
                    "allowed_methods": set(),
                    "full_url": full_url or self._resolve_full_url(key),
                    "protocol": "",
                    "grpc_service": "",
                    "grpc_method": "",
                }
            elif full_url and (not endpoints[key]["full_url"].startswith(("http://", "https://", "ws://", "wss://"))):
                endpoints[key]["full_url"] = full_url
            entry = endpoints[key]
            if protocol and not entry["protocol"]:
                entry["protocol"] = protocol
            if grpc_service and not entry["grpc_service"]:
                entry["grpc_service"] = grpc_service
            if grpc_method and not entry["grpc_method"]:
                entry["grpc_method"] = grpc_method
            if method and method != "UNKNOWN":
                entry["methods"].add(method)
            if source:
                entry["sources"].add(source)
            if params:
                for p in params:
                    if isinstance(p, str) and p:
                        entry["params_set"].add(p)
                        if param_source and p not in entry["param_sources"]:
                            entry["param_sources"][p] = param_source
            if forms:
                for frm in forms:
                    sig = (
                        str(frm.get("action", "")),
                        str(frm.get("method", "GET")).upper(),
                        tuple(
                            (str(fl.get("name", "")), str(fl.get("type", "text")))
                            for fl in frm.get("fields", [])
                        ),
                    )
                    if sig not in entry["forms_seen"]:
                        entry["forms_seen"].add(sig)
                        entry["forms"].append(frm)
            if link_params:
                for lp in link_params:
                    sig = str(lp.get("url", "") or lp.get("path", ""))
                    if sig and sig not in entry["link_params_seen"]:
                        entry["link_params_seen"].add(sig)
                        entry["link_params"].append(lp)
            if json_keys:
                for jk in json_keys:
                    if isinstance(jk, str) and jk and jk not in entry["json_keys_seen"]:
                        entry["json_keys_seen"].add(jk)
                        entry["json_keys"].append(jk)
            if allowed_methods:
                for am in allowed_methods:
                    if isinstance(am, str) and am.upper() in _VALID_HTTP_VERBS:
                        entry["allowed_methods"].add(am.upper())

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
                if stripped.startswith(("{", "[")):
                    try:
                        doc = json.loads(content)
                    except (json.JSONDecodeError, ValueError):
                        doc = None
                    if isinstance(doc, dict):
                        oa_eps = _extract_openapi_endpoints_from_doc(doc, target_netloc)
                        if oa_eps:
                            for o_path, o_method, o_params in oa_eps:
                                _record_endpoint(
                                    o_path,
                                    source,
                                    method=o_method,
                                    params=o_params,
                                    param_source="openapi",
                                )
                            continue
                    # Non-OpenAPI JSON API response: extract JSON keys for this endpoint URL
                    if doc is not None and file_url:
                        jkeys = extract_json_keys(doc)
                        if jkeys:
                            pf_u = urlparse(file_url)
                            pk = pf_u.path or "/"
                            if target_netloc and pf_u.netloc and pf_u.netloc.lower() != target_netloc:
                                pk = file_url
                            _record_endpoint(
                                pk,
                                source,
                                method="GET",
                                full_url=file_url,
                                params=jkeys[:25],
                                param_source="json_response",
                                json_keys=jkeys,
                            )
                continue

            if kind == "openapi_yaml":
                for o_path, o_method, o_params in _extract_openapi_endpoints_from_yaml(content, target_netloc):
                    _record_endpoint(
                        o_path,
                        source,
                        method=o_method,
                        params=o_params,
                        param_source="openapi",
                    )
                continue

            if kind == "proto":
                for g_path, g_svc, g_rpc, _g_req, _g_resp in _extract_grpc_from_proto(content):
                    _record_endpoint(
                        g_path,
                        source,
                        method="GRPC",
                        protocol="grpc",
                        grpc_service=g_svc,
                        grpc_method=g_rpc,
                    )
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

            cap_params: List[str] = []
            cap_src = "captured_query"
            if parsed_req.query:
                cap_params.extend(k for k in parse_qs(parsed_req.query, keep_blank_values=True).keys() if k)
            raw_body = req.get("post_data") or req.get("body")
            if raw_body:
                if isinstance(raw_body, dict):
                    bkeys = extract_json_keys(raw_body, max_depth=2, max_keys=25)
                    cap_params.extend(bkeys)
                    cap_src = "captured_body"
                elif isinstance(raw_body, str):
                    bs = raw_body.strip()
                    if bs.startswith(("{", "[")):
                        cap_params.extend(extract_json_keys(bs, max_depth=2, max_keys=25))
                        cap_src = "captured_body"
                    elif "=" in bs:
                        cap_params.extend(k for k in parse_qs(bs, keep_blank_values=True).keys() if k)
                        cap_src = "captured_body"

            req_hdrs = req.get("response_headers") or req.get("headers")
            allow_verbs = extract_allowed_methods(req_hdrs) if isinstance(req_hdrs, dict) else []
            is_grpc_req = (
                _has_grpc_headers(req.get("headers"))
                or _has_grpc_headers(req.get("response_headers"))
            )
            grpc_match = _RE_GRPC_ROUTE_PATH.match(parsed_req.path or "")
            if is_grpc_req or grpc_match:
                _record_endpoint(
                    path_key,
                    src_tag,
                    method=req_method,
                    full_url=req_url,
                    params=cap_params or None,
                    param_source=cap_src if cap_params else "",
                    allowed_methods=allow_verbs or None,
                    protocol="grpc",
                    grpc_service=grpc_match.group(1) if grpc_match else "",
                    grpc_method=grpc_match.group(2) if grpc_match else "",
                )
            else:
                _record_endpoint(
                    path_key,
                    src_tag,
                    method=req_method,
                    full_url=req_url,
                    params=cap_params or None,
                    param_source=cap_src if cap_params else "",
                    allowed_methods=allow_verbs or None,
                )

        # Optional bounded common-path probe (disabled by default so offline callers never hit the network)
        if self._probe_common_paths_enabled:
            for pf in self.probe_common_paths():
                pf_meta = pf.metadata if isinstance(getattr(pf, "metadata", None), dict) else {}
                _record_endpoint(
                    pf.title,
                    "probe:common_paths",
                    method="GET",
                    full_url=pf.url,
                    params=pf_meta.get("params") or None,
                    forms=pf_meta.get("forms") or None,
                    link_params=pf_meta.get("link_params") or None,
                    json_keys=pf_meta.get("json_keys") or None,
                    allowed_methods=pf_meta.get("allowed_methods") or None,
                )

        # Optional bounded fetch & parse of discovered endpoints (disabled by default for offline callers)
        if self._fetch_discovered_enabled and endpoints:
            downloaded_urls: Set[str] = set()
            for fr in all_files:
                fr_url = (getattr(fr, "url", "") or "").split("#", 1)[0]
                if not fr_url:
                    continue
                fr_status = int(getattr(fr, "status", 0) or 0)
                fr_lp = getattr(fr, "local_path", "") or ""
                if (fr_status == 0 or 200 <= fr_status < 300) and fr_lp and os.path.isfile(fr_lp):
                    downloaded_urls.add(fr_url)
                    downloaded_urls.add(fr_url.rstrip("/"))
            candidate_urls: List[str] = []
            options_only_urls: Set[str] = set()
            for info in endpoints.values():
                full_u = info.get("full_url", "")
                if not full_u.startswith(("http://", "https://")):
                    continue
                norm_u = full_u.split("#", 1)[0]
                if norm_u in downloaded_urls or norm_u.rstrip("/") in downloaded_urls:
                    # Preserve safe OPTIONS verb discovery without re-GETting already-downloaded content
                    has_write = bool(
                        (info.get("methods", set()) | info.get("allowed_methods", set())) & _WRITE_HTTP_VERBS
                    )
                    path_lower = (urlparse(norm_u).path or "").lower()
                    if not has_write and any(tok in path_lower for tok in _UPDATE_VERB_PROBE_HINTS):
                        options_only_urls.add(norm_u)
                        options_only_urls.add(norm_u.rstrip("/"))
                        candidate_urls.append(full_u)
                    continue
                candidate_urls.append(full_u)
            fetched_map = (
                self.fetch_and_parse_endpoints(candidate_urls, options_only_urls=options_only_urls)
                if candidate_urls
                else {}
            )
            for fetched_url, parsed_info in fetched_map.items():
                pf_u = urlparse(fetched_url)
                fk = pf_u.path or "/"
                if pf_u.query:
                    fk = f"{fk}?{pf_u.query}"
                if target_netloc and pf_u.netloc and pf_u.netloc.lower() != target_netloc:
                    fk = fetched_url
                allow_verbs = parsed_info.get("allowed_methods") or []
                f_forms = parsed_info.get("forms") or []
                f_links = parsed_info.get("link_params") or []
                f_jkeys = parsed_info.get("json_keys") or []
                f_psources = parsed_info.get("param_sources") or {}

                # Record extracted data back on the fetched endpoint
                _record_endpoint(
                    fk,
                    "fetch:endpoint_parse",
                    full_url=fetched_url,
                    forms=f_forms or None,
                    link_params=f_links or None,
                    json_keys=f_jkeys or None,
                    allowed_methods=allow_verbs or None,
                )
                for pname in (parsed_info.get("params") or []):
                    _record_endpoint(
                        fk,
                        "fetch:endpoint_parse",
                        full_url=fetched_url,
                        params=[pname],
                        param_source=f_psources.get(pname, "fetched"),
                    )
                for verb in allow_verbs:
                    if verb not in ("OPTIONS", "HEAD"):
                        _record_endpoint(fk, "fetch:allow_header", method=verb, full_url=fetched_url)

                # Also register any distinct form actions and link query targets found inside the page
                for frm in f_forms:
                    fa = frm.get("action", "")
                    fp = frm.get("path", "")
                    if fp:
                        _record_endpoint(
                            fp,
                            "fetch:form",
                            method=frm.get("method", "GET"),
                            full_url=fa if fa.startswith(("http://", "https://")) else None,
                            params=[fl["name"] for fl in frm.get("fields", []) if fl.get("name")],
                            param_source="form",
                            forms=[frm],
                        )
                for lp in f_links:
                    lp_u = lp.get("url", "")
                    lp_p = lp.get("path", "")
                    if lp_p:
                        _record_endpoint(
                            lp_p,
                            "fetch:link",
                            method="GET",
                            full_url=lp_u if lp_u.startswith(("http://", "https://")) else None,
                            params=list((lp.get("params") or {}).keys()),
                            param_source="link_query",
                            link_params=[lp],
                        )

        # Extract URL template/query parameters + apply parameter-name inference
        for path, info in endpoints.items():
            params = list(sorted(info.get("params_set", set())))
            param_sources: Dict[str, str] = dict(info.get("param_sources", {}))
            for m in _RE_URL_PARAMS.finditer(path):
                pname = m.group(1) or m.group(2)
                if pname and pname not in params:
                    params.append(pname)
                    param_sources.setdefault(pname, "url_template")
            if "?" in path:
                qs_part = path.split("?", 1)[1].split("#", 1)[0]
                for qname in parse_qs(qs_part, keep_blank_values=True).keys():
                    if qname and qname not in params:
                        params.append(qname)
                        param_sources.setdefault(qname, "url_query")

            inferred_params: List[str] = []
            for inf_p in infer_params_for_path(path):
                if inf_p not in params:
                    params.append(inf_p)
                    inferred_params.append(inf_p)
                    param_sources[inf_p] = "inferred"

            info["params"] = params
            info["inferred_params"] = inferred_params
            info["param_sources"] = param_sources

        # Create findings (preserving distinct HTTP methods on the same path)
        by_method: Dict[str, List[str]] = {}
        by_protocol: Dict[str, int] = {}
        for path, info in sorted(endpoints.items()):
            methods_set: Set[str] = info["methods"]
            allow_set: Set[str] = info.get("allowed_methods", set())
            endpoint_protocol = _classify_endpoint_protocol(path, methods_set, info.get("protocol", ""))
            by_protocol[endpoint_protocol] = by_protocol.get(endpoint_protocol, 0) + 1
            http_methods = sorted(
                m for m in (methods_set | {v for v in allow_set if v not in ("OPTIONS", "HEAD")})
                if m not in ("ROUTE", "WS", "UNKNOWN")
            )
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
            inferred_params = info.get("inferred_params", [])
            param_sources = info.get("param_sources", {})
            forms_list = info.get("forms", [])
            link_params_list = info.get("link_params", [])
            json_keys_list = info.get("json_keys", [])
            allowed_methods_list = sorted(allow_set)
            full_url = info["full_url"]
            finding_url = full_url if full_url.startswith(("http://", "https://", "ws://", "wss://")) else ""

            for method in emit_methods:
                by_method.setdefault(method, []).append(path)

                desc = f"Method: {method}"
                observed_params = [p for p in params if p not in inferred_params]
                if observed_params:
                    desc += f", Parameters: {', '.join(observed_params)}"
                if inferred_params:
                    desc += f", Inferred Parameters: {', '.join(inferred_params)}"
                if allowed_methods_list:
                    desc += f", Allow: {', '.join(allowed_methods_list)}"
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

                ep_meta: Dict[str, Any] = {
                    "method": method,
                    "protocol": endpoint_protocol,
                    "full_url": full_url,
                    "source_files": sources,
                    "params": params,
                    "exploit": ei_exploit,
                    "impact": ei_impact,
                    "cwe": ei_cwe,
                    "owasp": ei_owasp,
                    "time_to_exploit": ei_time,
                }
                if info.get("grpc_service"):
                    ep_meta["grpc_service"] = info["grpc_service"]
                if info.get("grpc_method"):
                    ep_meta["grpc_method"] = info["grpc_method"]
                if inferred_params:
                    ep_meta["inferred_params"] = inferred_params
                if param_sources:
                    ep_meta["param_sources"] = param_sources
                if forms_list:
                    ep_meta["forms"] = forms_list
                if link_params_list:
                    ep_meta["link_params"] = link_params_list
                if json_keys_list:
                    ep_meta["json_keys"] = json_keys_list
                if allowed_methods_list:
                    ep_meta["allowed_methods"] = allowed_methods_list

                self._add_finding(Finding(
                    severity=Severity.INFO,
                    category="endpoints",
                    title=path,
                    description=desc,
                    evidence=f"{method} {path}",
                    url=finding_url,
                    metadata=ep_meta,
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
            endpoints_by_protocol=by_protocol,
            base_urls=sorted(base_urls),
            graphql_operations=sorted(graphql_ops),
        )
