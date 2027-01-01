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

from .base import BaseScanner, read_body_capped
from ..bundle_discovery import (
    analyze_bundle, extract_chunk_refs, extract_source_map_refs,
    well_known_candidates)
from ..ledger import aiohttp_trace_configs
from ..localhost_resolver import lab_connector
from ..models import Finding, ScanResult, Severity
from ..urlutil import clean_extracted_url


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
    (frozenset({"login", "signin"}), ("username", "password")),
)

# Bounded OpenAPI/Swagger spec discovery (cold scans of API targets whose
# root page links nothing): common spec locations probed same-origin, plus
# spec URLs already surfaced by path/template findings. A response only
# counts when it actually parses as a spec, so SPA soft-404 shells and
# login bounces contribute nothing.
_SPEC_COMMON_PATHS: Tuple[str, ...] = (
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/api/openapi.json",
    "/api/swagger.json", "/swagger/v1/swagger.json", "/openapi.yaml",
    "/openapi.yml", "/swagger.yaml", "/api-docs", "/api/docs/openapi.json",
    "/.well-known/openapi.json",
)
_SPEC_PATH_HINT = re.compile(
    r"(?:openapi|swagger|api-docs)(?:\.(?:json|ya?ml))?$|/v3/api-docs$",
    re.IGNORECASE,
)
_MAX_SPEC_URLS = 16
_MAX_SPEC_BYTES = 1_048_576
_MAX_SPEC_ENDPOINTS = 200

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
        # JSON-escaped hrefs (\"https://...\") recover to the real
        # (usually external) URL; quote/scheme-in-path garbage drops.
        href = clean_extracted_url(href)
        if not href:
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


_RE_REQUIRED_PARAM = re.compile(
    r"(?:required\s+(?:request\s+)?parameter|missing\s+(?:required\s+)?parameter"
    r"|parameter\s+is\s+required|param\s+is\s+missing)"
    r"\s*[:'\"]?\s*'?\"?([A-Za-z_][A-Za-z0-9_.\-]{0,63})",
    re.IGNORECASE,
)
_RE_REQUIRED_PARAM_QUOTED = re.compile(
    r"(?:required|missing)[^'\"]{0,40}['\"]([A-Za-z_][A-Za-z0-9_.\-]{0,63})['\"]",
    re.IGNORECASE,
)


def extract_required_params(text: str) -> List[str]:
    """Mine required-parameter names from framework error bodies.

    Spring/Django/Rails-style 400s name the missing input
    ("Required parameter 'ipaddress' is not present") — that is real
    attack-surface data a scanner should not throw away with the
    error response.
    """
    found: List[str] = []
    for pat in (_RE_REQUIRED_PARAM_QUOTED, _RE_REQUIRED_PARAM):
        for m in pat.finditer(text or ""):
            name = m.group(1).strip()
            if name and name.lower() not in (
                "parameter", "request", "is", "not", "present",
            ) and name not in found:
                found.append(name)
    return found[:10]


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

    # Inline scripts build requests against a dynamic base
    # (fetch(base + "?fileName=" + el.value)): the query names are
    # inputs of this page's endpoint even though no form/link shows
    # them. Mine them instead of discarding the script bodies.
    if is_html and not is_json and "<script" in text.lower():
        for sm in re.finditer(
                r"<script\b[^>]*>(.*?)</script>", text,
                re.IGNORECASE | re.DOTALL):
            body_js = sm.group(1) or ""
            if not body_js.strip():
                continue
            for req in extract_js_template_requests(body_js, {}):
                for pname in req.get("params") or []:
                    if pname and pname not in param_sources:
                        params.append(pname)
                        param_sources[pname] = "js_template"

    # Framework error bodies name required inputs; those outrank
    # response-JSON keys (which are outputs, not inputs).
    for pname in extract_required_params(text):
        if param_sources.get(pname) == "json_response":
            param_sources[pname] = "error_message"
        elif pname not in param_sources:
            params.append(pname)
            param_sources[pname] = "error_message"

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


def _spec_path_ok(path: str) -> bool:
    """Reject spec paths that escape the target origin or are not plain paths."""
    if not path or not path.startswith("/") or path.startswith("//"):
        return False
    if any(ch in path for ch in ("\\", " ", "\t", "\n", "\r")) or "://" in path:
        return False
    return ".." not in path.split("/")


def _extract_openapi_endpoints_from_doc(doc: Dict[str, Any], target_netloc: str = "") -> List[Tuple[str, str, List[str], str]]:
    """Extract (path, method, params, content_type) from an OpenAPI 3.x / Swagger 2.x dict.

    content_type is "json"/"form" when the operation declares a request
    body media type, "query" for bodyless operations, "" when unknown --
    downstream scanners must replay JSON-body operations as JSON, not
    form data (a form-encoded login probe never reaches a JSON handler).
    """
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

    # Swagger 2.x top-level consumes applies to body operations.
    doc_consumes = [str(c).lower() for c in (doc.get("consumes") or [])
                    if isinstance(c, str)] if is_swagger else []
    results: List[Tuple[str, str, List[str], str]] = []
    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not _spec_path_ok(raw_path) or not isinstance(path_item, dict):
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
            media_types: List[str] = []
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                if isinstance(req_body.get("$ref"), str):
                    req_body = _resolve_local_ref(doc, req_body["$ref"])
                content = req_body.get("content") if isinstance(req_body, dict) else None
                if isinstance(content, dict):
                    media_types = [str(mt).lower() for mt in content.keys()]
                    for media_obj in content.values():
                        if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                            for sp_name in _collect_schema_props(media_obj["schema"]):
                                if sp_name not in param_names:
                                    param_names.append(sp_name)
            if not media_types and isinstance(op.get("consumes"), list):
                media_types = [str(c).lower() for c in op["consumes"]
                               if isinstance(c, str)]
            if not media_types:
                media_types = list(doc_consumes)
            if any("json" in mt for mt in media_types):
                ctype = "json"
            elif any("form" in mt or "multipart" in mt for mt in media_types):
                ctype = "form"
            elif media_types:
                ctype = ""
            elif m.upper() in ("GET", "HEAD", "DELETE"):
                ctype = "query"
            else:
                ctype = ""
            results.append((full_path, m.upper(), param_names, ctype))
    return results


def _extract_openapi_endpoints_from_yaml(raw: str, target_netloc: str = "") -> List[Tuple[str, str, List[str], str]]:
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

    results: List[Tuple[str, str, List[str], str]] = []
    in_paths = False
    paths_indent = 0
    current_path = ""
    path_indent: Optional[int] = None
    current_method = ""
    method_indent: Optional[int] = None
    current_params: List[str] = []

    def _flush() -> None:
        nonlocal current_method, current_params
        if current_path and current_method and _spec_path_ok(current_path):
            ctype = "query" if current_method in ("GET", "HEAD", "DELETE") else ""
            results.append((current_path, current_method, list(current_params), ctype))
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
# JS-constructed request extraction (fetch/axios/XHR/jQuery/Angular http)
#
# Bundles and lab pages build requests in code: template literals,
# string concatenation, JSON.stringify bodies, FormData appends,
# URLSearchParams. Plain string-literal extraction misses the method,
# the parameter names, and the body encoding -- exactly what downstream
# scanners need to replay the request. This parser is deliberately
# bounded (call-site count, object keys, block size) and never executes JS.
# ---------------------------------------------------------------------------

_JS_CALL_START = re.compile(
    r"(?P<callee>\$\s*\.\s*(?:ajax|getJSON|get|post)"
    r"|jQuery\s*\.\s*(?:ajax|getJSON|get|post)"
    r"|(?:this\s*\.\s*)?(?:http|api|client|request)\s*\.\s*(?:get|post|put|patch|delete|head|options)"
    r"|axios\s*\.\s*(?:get|post|put|patch|delete|head|options|request)"
    r"|fetch|axios)"
    r"\s*(?:<[^<>()]{0,80}>)?\s*\(",
    re.IGNORECASE,
)
_JS_XHR_OPEN = re.compile(r"\.\s*open\s*\(", re.IGNORECASE)
_JS_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*$")
_JS_RESERVED_KEYS = frozenset({
    "method", "headers", "body", "data", "url", "params", "contenttype",
    "datatype", "type", "cache", "async", "credentials", "mode", "signal",
    "redirect", "referrer", "integrity", "keepalive",
})


def _js_balanced(content: str, start: int, limit: int = 8192) -> Tuple[str, int]:
    """Return (inner_text, end_index) for the bracket at content[start]."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    open_ch = content[start]
    close_ch = pairs.get(open_ch, ")")
    depth = 0
    in_str = ""
    escaped = False
    end = min(len(content), start + limit)
    pos = start
    while pos < end:
        ch = content[pos]
        if escaped:
            escaped = False
        elif in_str:
            if ch == "\\":
                escaped = True
            elif in_str == "`" and ch == "$" and pos + 1 < end and content[pos + 1] == "{":
                # Template interpolation: consume balanced ${...}
                _inner, pos = _js_balanced(content, pos + 1, limit)
                continue
            elif ch == in_str:
                in_str = ""
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return content[start + 1:pos], pos
            elif ch in pairs and ch != open_ch:
                _inner, pos = _js_balanced(content, pos, limit)
                continue
        pos += 1
    return content[start + 1:end], end


def _js_split_top(expr: str, sep: str = ",") -> List[str]:
    """Split an expression on top-level separators (string/bracket aware)."""
    parts: List[str] = []
    depth = 0
    in_str = ""
    escaped = False
    cur: List[str] = []
    for i, ch in enumerate(expr):
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_str:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = ""
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            cur.append(ch)
        elif ch in "({[":
            depth += 1
            cur.append(ch)
        elif ch in ")}]":
            depth -= 1
            cur.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur or expr.strip():
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _js_object_entries(block: str) -> List[Tuple[str, str]]:
    """Top-level (key, value_expr) entries of a JS object literal body."""
    entries: List[Tuple[str, str]] = []
    for part in _js_split_top(block):
        m = re.match(
            r"""^\s*(?:['"]([A-Za-z_][A-Za-z0-9_\-.]*)['"]|([A-Za-z_$][A-Za-z0-9_$]*))\s*:\s*(.*)$""",
            part, re.DOTALL,
        )
        if m:
            entries.append((m.group(1) or m.group(2), m.group(3).strip()))
            continue
        m2 = re.match(r"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*$", part)
        if m2:  # shorthand {username, password}
            entries.append((m2.group(1), m2.group(1)))
    return entries[:40]


def _js_param_keys(block: str) -> List[str]:
    keys: List[str] = []
    for key, _val in _js_object_entries(block):
        if _RE_VALID_PARAM_KEY.match(key) and key.lower() not in _JS_RESERVED_KEYS \
                and key not in keys:
            keys.append(key)
    return keys[:25]


def _js_placeholder(expr: str) -> str:
    """Map a JS value expression to a {name} path placeholder."""
    expr = expr.strip()
    m = re.match(r"encodeURIComponent\s*\(\s*(.+?)\s*\)$", expr, re.DOTALL)
    if m:
        expr = m.group(1).strip()
    m = re.match(r"String\s*\(\s*(.+?)\s*\)$", expr, re.DOTALL)
    if m:
        expr = m.group(1).strip()
    if _JS_IDENT.match(expr):
        return "{" + expr.split(".")[-1].strip() + "}"
    return "{id}"


def _js_url_from_expr(expr: str) -> str:
    """Resolve a JS URL expression (literal/template/concat) to a path.

    ``fetch(`/rest/basket/${id}`)`` -> ``/rest/basket/{id}``;
    ``'/search?q=' + term`` -> ``/search?q={term}``;
    ``${apiBase}/api/login`` -> ``/api/login`` (leading base variable).
    Returns "" when the expression is not recognizably a URL path.
    """
    expr = (expr or "").strip()
    if not expr:
        return ""
    parts = _js_split_top(expr, "+")
    out: List[str] = []
    for part in parts:
        part = part.strip()
        if len(part) >= 2 and part[0] in ("'", '"') and part[-1] == part[0]:
            out.append(part[1:-1])
        elif len(part) >= 2 and part[0] == "`" and part[-1] == "`":
            inner = part[1:-1]
            inner = re.sub(
                r"\$\{([^{}]+)\}",
                lambda m: _js_placeholder(m.group(1)),
                inner,
            )
            if "${" in inner:
                return ""
            out.append(inner)
        elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*toString\s*\(\s*\)$", part):
            out.append("{params}")
        elif _JS_IDENT.match(part) or re.match(
                r"encodeURIComponent\s*\(.+\)$", part, re.DOTALL):
            out.append(_js_placeholder(part))
        else:
            return ""
    url = "".join(out)
    # Leading base-url variable: {apiBase}/api/login -> /api/login.
    # But {host}/application-version is a fragment of a path-valued
    # base (this.host = ".../rest/admin"): only strip when the
    # variable names an origin/base or the suffix is a full API path,
    # otherwise the joined path is unknowable here (bundle constant
    # propagation resolves it) and the fragment would be a phantom.
    m = re.match(r"^\{([A-Za-z_$][A-Za-z0-9_$]*)\}(/.*)$", url, re.DOTALL)
    if m:
        key, suffix = m.group(1), m.group(2)
        base_like = re.search(
            r"base|origin|server|backend|gateway|api_?url|api_?host",
            key, re.IGNORECASE)
        api_head = re.match(
            r"/(?:api|rest|auth|graphql|oauth2?|ftp|v[0-9]+)(?:/|$|\?)",
            suffix, re.IGNORECASE)
        if not base_like and not api_head:
            return ""
        url = suffix
    if url.startswith("{"):
        return ""
    return url


def _js_body_params(
    expr: str,
    formdata_vars: Dict[str, List[str]],
    urlparams_vars: Dict[str, List[str]],
) -> Tuple[List[str], str]:
    """(param names, content_type) from a JS request-body expression."""
    expr = (expr or "").strip()
    if not expr:
        return [], ""
    m = re.match(r"JSON\s*\.\s*stringify\s*\(", expr)
    if m:
        inner, _ = _js_balanced(expr, expr.index("(", m.start()))
        inner = inner.strip()
        if inner.startswith("{"):
            block, _ = _js_balanced(inner, 0)
            return _js_param_keys(block), "json"
        return [], "json"
    if expr.startswith("{"):
        block, _ = _js_balanced(expr, 0)
        return _js_param_keys(block), "json"
    m = re.match(r"new\s+FormData\s*\(", expr)
    if m:
        return [], "form"
    m = re.match(r"new\s+URLSearchParams\s*\(", expr)
    if m:
        inner, _ = _js_balanced(expr, expr.index("(", m.start()))
        inner = inner.strip()
        if inner.startswith("{"):
            block, _ = _js_balanced(inner, 0)
            return _js_param_keys(block), "form"
        return [], "form"
    if _JS_IDENT.match(expr):
        name = expr.split(".")[-1].strip()
        if name in formdata_vars:
            return list(formdata_vars[name]), "form"
        if name in urlparams_vars:
            return list(urlparams_vars[name]), "form"
    return [], ""


_JS_CSRF_HEADER = re.compile(
    r"['\"](X-CSRFToken|X-CSRF-Token|X-XSRF-TOKEN|X-XSRFToken|CSRF-Token)['\"]",
    re.IGNORECASE)


def _js_csrf_header(entries: Dict[str, str]) -> str:
    """CSRF header name declared in a JS options/headers object."""
    headers_expr = entries.get("headers", "") or ""
    if headers_expr.strip().startswith("{"):
        block, _ = _js_balanced(headers_expr.strip(), 0)
        for key, val in _js_object_entries(block):
            if "csrf" in key.lower() or "xsrf" in key.lower():
                return key
            if re.search(r"csrf|xsrf|getCookie", val, re.IGNORECASE) \
                    and key.lower().startswith("x-"):
                return key
    m = _JS_CSRF_HEADER.search(headers_expr)
    return m.group(1) if m else ""


def _js_literal_values(block: str) -> Dict[str, str]:
    """String-literal values from a JS object literal body."""
    values: Dict[str, str] = {}
    for key, val in _js_object_entries(block):
        m = re.match(r"^(['\"`])((?:(?!\1).)*)\1$", val.strip(), re.DOTALL)
        if m and "${" not in m.group(2):
            values[key] = m.group(2)
    return values


def extract_js_requests(content: str) -> List[Dict[str, Any]]:
    """Memoized wrapper: fetched bundles can duplicate downloaded
    files, and inline scripts repeat across SPA-fallback pages."""
    if not content:
        return []
    cache = _js_extract_cache()
    key = "requests:" + cache.key_for(content)
    cached = cache.get(key)
    if cached is not None:
        return cached
    result = _extract_js_requests_uncached(content)
    cache.put(key, result)
    return result


def _extract_js_requests_uncached(content: str) -> List[Dict[str, Any]]:
    """Extract JS-constructed requests: [{url, method, params, content_type}].

    Covers fetch/axios/Angular-http/jQuery call sites and XHR open+send,
    with template-literal/concatenated URLs and JSON/FormData/
    URLSearchParams bodies. Bounded; static analysis only.
    """
    if not content:
        return []
    formdata_vars: Dict[str, List[str]] = {}
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*append\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_\-.]*)['\"]",
            content):
        formdata_vars.setdefault(m.group(1), [])
        if m.group(2) not in formdata_vars[m.group(1)]:
            formdata_vars[m.group(1)].append(m.group(2))
    urlparams_vars: Dict[str, List[str]] = {}
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+URLSearchParams\s*\(", content):
        inner, _ = _js_balanced(content, content.index("(", m.start()))
        inner = inner.strip()
        if inner.startswith("{"):
            block, _ = _js_balanced(inner, 0)
            urlparams_vars[m.group(1)] = _js_param_keys(block)

    results: List[Dict[str, Any]] = []

    def _emit(url_expr: str, method: str, params: List[str], ctype: str,
              csrf_header: str = "",
              param_values: Optional[Dict[str, str]] = None) -> None:
        url = _js_url_from_expr(url_expr)
        if url.endswith("?{params}") or url.endswith("&{params}"):
            url = ""  # params ride in a URLSearchParams variable; resolve below
        if not url:
            # '/lab/list?' + params.toString() -- params ride in the var
            m = re.search(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*toString\s*\(",
                          url_expr)
            if m and m.group(1) in urlparams_vars:
                url = _js_url_from_expr(
                    re.sub(r"\+\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*toString\s*\(\s*\)\s*$",
                           "", url_expr.strip()))
                params = list(urlparams_vars[m.group(1)]) + [
                    p for p in params if p not in urlparams_vars[m.group(1)]]
                ctype = ctype or "query"
            if not url:
                return
        results.append({
            "url": url, "method": (method or "GET").upper(),
            "params": list(params)[:25], "content_type": ctype,
            "csrf_header": csrf_header,
            "param_values": dict(param_values or {}),
        })

    for m in list(_JS_CALL_START.finditer(content))[:400]:
        callee = re.sub(r"\s+", "", m.group("callee")).lower()
        open_idx = m.end() - 1
        args_text, _end = _js_balanced(content, open_idx)
        args = _js_split_top(args_text)
        if not args:
            continue
        verb_m = re.search(r"\.(get|post|put|patch|delete|head|options)$", callee)
        method = verb_m.group(1).upper() if verb_m else "GET"
        params: List[str] = []
        ctype = ""
        csrf_header = ""
        param_values: Dict[str, str] = {}

        if callee.endswith(".ajax"):
            # $.ajax({url, method/type, data, contentType})
            if not args[0].startswith("{"):
                continue
            block, _ = _js_balanced(args[0], 0)
            entries = dict(_js_object_entries(block))
            url_expr = entries.get("url", "")
            raw_method = entries.get("method") or entries.get("type") or ""
            mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                           raw_method, re.IGNORECASE)
            if mm:
                method = mm.group(1).upper()
            if "data" in entries:
                params, ctype = _js_body_params(
                    entries["data"], formdata_vars, urlparams_vars)
                if ctype == "json":
                    ctype = "form"  # jQuery serializes objects urlencoded
            ct_val = entries.get("contentType", "")
            if "json" in ct_val.lower():
                ctype = "json"
            _emit(url_expr, method, params,
                  ctype or ("query" if method == "GET" else "form"),
                  csrf_header=_js_csrf_header(entries))
            continue

        url_expr = args[0]
        second = args[1] if len(args) > 1 else ""
        if callee in ("fetch", "axios") or callee.endswith(".request"):
            if second.startswith("{"):
                block, _ = _js_balanced(second, 0)
                entries = dict(_js_object_entries(block))
                raw_method = entries.get("method", "")
                mm = re.search(
                    r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                    raw_method, re.IGNORECASE)
                if mm:
                    method = mm.group(1).upper()
                if "body" in entries:
                    params, ctype = _js_body_params(
                        entries["body"], formdata_vars, urlparams_vars)
                if "data" in entries and not params:
                    params, ctype = _js_body_params(
                        entries["data"], formdata_vars, urlparams_vars)
                if "params" in entries:
                    p_params, _ = _js_body_params(
                        entries["params"], formdata_vars, urlparams_vars)
                    params = p_params + [p for p in params if p not in p_params]
                    ctype = ctype or "query"
                headers_expr = entries.get("headers", "")
                if "application/json" in headers_expr.lower() and params:
                    ctype = "json"
                csrf_header = _js_csrf_header(entries)
                body_expr = entries.get("body", "") or entries.get("data", "")
                bm = re.search(r"JSON\s*\.\s*stringify\s*\(\s*\{",
                               body_expr)
                if bm:
                    bblock, _ = _js_balanced(
                        body_expr, body_expr.index("{", bm.start()))
                    param_values = _js_literal_values(bblock)
                if "url" in entries and not _js_url_from_expr(url_expr):
                    url_expr = entries["url"]
            elif second:
                params, ctype = _js_body_params(
                    second, formdata_vars, urlparams_vars)
        elif callee.endswith((".getjson", ".get")):
            method = "GET"
            if second.startswith("{"):
                block, _ = _js_balanced(second, 0)
                params = _js_param_keys(block)
            ctype = "query"
        elif callee.endswith(".post") and callee.startswith(("$", "jquery")):
            method = "POST"
            params, ctype = _js_body_params(second, formdata_vars, urlparams_vars)
            ctype = "form" if ctype == "json" else (ctype or "form")
        else:
            # axios.post(url, {...}) / http.post(url, {...}) / api.get(url, {params})
            if second.startswith("{"):
                block, _ = _js_balanced(second, 0)
                entries = dict(_js_object_entries(block))
                if method == "GET" and "params" in entries:
                    params, _ = _js_body_params(
                        entries["params"], formdata_vars, urlparams_vars)
                    ctype = "query"
                elif method != "GET":
                    params = _js_param_keys(block)
                    ctype = "json"
                    param_values = _js_literal_values(block)
            elif second:
                params, ctype = _js_body_params(
                    second, formdata_vars, urlparams_vars)
        if method == "GET" and not ctype:
            ctype = "query"
        _emit(url_expr, method, params, ctype, csrf_header=csrf_header,
              param_values=param_values)

    # XHR: open(method, url) ... send(body)
    for m in list(_JS_XHR_OPEN.finditer(content))[:100]:
        args_text, end = _js_balanced(content, m.end() - 1)
        args = _js_split_top(args_text)
        if len(args) < 2:
            continue
        mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                       args[0], re.IGNORECASE)
        if not mm:
            continue
        method = mm.group(1).upper()
        params, ctype = [], ("query" if method == "GET" else "")
        send_m = re.search(r"\.\s*send\s*\(", content[end:end + 1200])
        if send_m:
            s_args, _ = _js_balanced(content, end + send_m.end() - 1)
            if s_args.strip():
                params, ctype = _js_body_params(
                    s_args.strip(), formdata_vars, urlparams_vars)
        csrf_m = _JS_CSRF_HEADER.search(content[end:end + 1600])
        _emit(args[1], method, params, ctype,
              csrf_header=csrf_m.group(1) if csrf_m else "")

    return results[:400]


# ---------------------------------------------------------------------------
# Generic JS request wrappers (lab-manager style)
#
# Lab/SPA pages often build requests through a generic helper defined
# in an external script:  function submitLab(url, data) { fetch(url,
# {method:'POST', body: JSON.stringify(data)}) }  and the literal
# endpoint + parameter names only appear at call sites, frequently in
# inline onclick handlers. Neither side alone yields a replayable
# target; joining wrapper definition (method/encoding) with call site
# (URL/params) does. Static, bounded, never executes JS.
# ---------------------------------------------------------------------------

# Same-origin script bundles per scan, index scripts + lazy chunks
# combined.  A real Angular index references ~7 scripts/modulepreloads
# and its main bundle lazy-loads ~8 more component chunks (plus
# chunk-of-chunk refs); 12 starved the lazy chunks that carry API
# surface, so the budget covers both with headroom.
_MAX_SCRIPT_FETCH = 24
_MAX_SCRIPT_BYTES = 4_000_000   # per fetched bundle
_MAX_MAP_FETCH = 6              # source maps followed per scan
_MAX_MAP_BYTES = 8_000_000      # per fetched source map
_MAX_CHUNK_ROUNDS = 2           # lazy chunks of lazy chunks
_MAX_HINT_PROBES = 24           # bundle-hinted well-known candidates
_MAX_JS_READ_BYTES = 4_000_000  # downloaded bundle read cap (routes
                                # in framework bundles sit past 1MB)

# Identifier length caps keep this linear on minified bundles with
# very long tokens (unbounded * backtracks quadratically). The
# leading non-identifier lookbehind stops the alternation being
# tried mid-identifier at every position (wave12 profile: 5.0s ->
# 1.2s over a real 27-file bundle corpus, identical matches; it
# also stops 'const' matching inside e.g. 'xconst').
_JS_WRAPPER_DEF = re.compile(
    r"(?<![A-Za-z0-9_$])"
    r"(?:function\s+(?P<fname>[A-Za-z_$][A-Za-z0-9_$]{0,63})"
    r"|(?:const|let|var)\s+(?P<vname>[A-Za-z_$][A-Za-z0-9_$]{0,63})\s*=\s*"
    r"(?:async\s*)?(?:function\s*)?"
    r"|(?P<oname>[A-Za-z_$][A-Za-z0-9_$]{0,63}"
    r"(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]{0,63})+)"
    r"\s*=\s*(?:async\s*)?(?:function\s*)?)"
    r"\(\s*(?P<params>[^)]{0,200})\)\s*(?:=>\s*)?\{",
)


def _wrapper_request_shape(body: str, params: List[str]) -> Optional[Dict[str, Any]]:
    """Method/encoding/url-template/data-arg of a wrapper body, or None."""
    # fetch(urlExpr, {method, body}) / axios(urlExpr, {...})
    for m in re.finditer(r"\b(?:fetch|axios)\s*\(", body):
        args_text, _ = _js_balanced(body, m.end() - 1)
        args = _js_split_top(args_text)
        if not args:
            continue
        url_expr = args[0].strip()
        method, ctype, data_idx, body_params = "GET", "", -1, []
        if len(args) > 1 and args[1].strip().startswith("{"):
            block, _ = _js_balanced(args[1].strip(), 0)
            entries = dict(_js_object_entries(block))
            mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                           entries.get("method", ""), re.IGNORECASE)
            if mm:
                method = mm.group(1).upper()
            body_expr = entries.get("body", "") or entries.get("data", "")
            if body_expr:
                if method == "GET":
                    method = "POST"
                bp, bc = _js_body_params(body_expr, {}, {})
                body_params, ctype = bp, bc
                for i, p in enumerate(params):
                    if re.search(rf"\b{re.escape(p)}\b", body_expr):
                        data_idx = i
                        break
            if "application/json" in entries.get("headers", "").lower():
                ctype = "json"
            csrf_header = _js_csrf_header(entries)
        shape = _wrapper_shape(url_expr, params, method, ctype,
                               data_idx, body_params,
                               csrf_header=locals().get("csrf_header", ""))
        if shape:
            return shape
    # $.ajax({url: expr, type/method, data: expr, contentType})
    for m in re.finditer(r"(?:\$|jQuery)\s*\.\s*ajax\s*\(", body):
        args_text, _ = _js_balanced(body, m.end() - 1)
        args = _js_split_top(args_text)
        if not args or not args[0].strip().startswith("{"):
            continue
        block, _ = _js_balanced(args[0].strip(), 0)
        entries = dict(_js_object_entries(block))
        if "url" not in entries:
            continue
        method = "GET"
        mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                       entries.get("method", "") or entries.get("type", ""),
                       re.IGNORECASE)
        if mm:
            method = mm.group(1).upper()
        data_expr = entries.get("data", "")
        body_params, ctype = ([], "")
        data_idx = -1
        if data_expr:
            body_params, ctype = _js_body_params(data_expr, {}, {})
            if ctype == "json":
                ctype = "form"  # jQuery serializes objects urlencoded
            for i, p in enumerate(params):
                if re.search(rf"\b{re.escape(p)}\b", data_expr):
                    data_idx = i
                    break
        if "json" in entries.get("contentType", "").lower():
            ctype = "json"
        shape = _wrapper_shape(entries["url"], params, method, ctype,
                               data_idx, body_params)
        if shape:
            return shape
    # axios.post(urlExpr, dataExpr) / http.post / api.get ...
    for m in re.finditer(
            r"\b(?:axios|http|api|client|request)\s*\.\s*"
            r"(get|post|put|patch|delete)\s*\(", body, re.IGNORECASE):
        args_text, _ = _js_balanced(body, m.end() - 1)
        args = _js_split_top(args_text)
        if not args:
            continue
        method = m.group(1).upper()
        data_idx, body_params = -1, []
        if len(args) > 1:
            body_params, _bc = _js_body_params(args[1], {}, {})
            for i, p in enumerate(params):
                if re.search(rf"\b{re.escape(p)}\b", args[1]):
                    data_idx = i
                    break
        shape = _wrapper_shape(args[0].strip(), params, method,
                               "json" if method != "GET" else "query",
                               data_idx, body_params)
        if shape:
            return shape
    # xhr.open('POST', urlExpr); xhr.send(bodyExpr)
    for m in re.finditer(r"\.\s*open\s*\(", body):
        args_text, end = _js_balanced(body, m.end() - 1)
        args = _js_split_top(args_text)
        if len(args) < 2:
            continue
        mm = re.search(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]",
                       args[0], re.IGNORECASE)
        if not mm:
            continue
        method = mm.group(1).upper()
        data_idx, body_params, ctype = -1, [], ""
        send_m = re.search(r"\.\s*send\s*\(", body[end:end + 1200])
        if send_m:
            s_args, _ = _js_balanced(body, end + send_m.end() - 1)
            if s_args.strip():
                body_params, ctype = _js_body_params(s_args.strip(), {}, {})
                for i, p in enumerate(params):
                    if re.search(rf"\b{re.escape(p)}\b", s_args):
                        data_idx = i
                        break
        shape = _wrapper_shape(args[1].strip(), params, method, ctype,
                               data_idx, body_params)
        if shape:
            return shape
    return None


def _wrapper_shape(url_expr: str, params: List[str], method: str,
                   ctype: str, data_idx: int,
                   body_params: List[str],
                   csrf_header: str = "") -> Optional[Dict[str, Any]]:
    """Classify a wrapper's URL expression; None if not a wrapper."""
    url_expr = (url_expr or "").strip()
    url_template = _js_url_from_expr(url_expr)
    if not url_template and url_expr in params:
        # fetch(url, ...) where url is the wrapper's own parameter:
        # the call site supplies the literal endpoint.
        url_template = "{" + url_expr + "}"
    url_from_dataset = bool(re.search(
        r"\.dataset\.(?:endpoint|url|action)\b|getAttribute\(\s*['\"]data-",
        url_expr))
    if not url_template and not url_from_dataset:
        return None
    # A bare {param} template means the call site supplies the URL.
    # A literal/template path means the wrapper owns the URL and the
    # call site supplies only data (or a path segment).
    if url_template and not url_template.startswith(("/", "http")) \
            and not re.fullmatch(r"\{[A-Za-z_$][A-Za-z0-9_$]*\}",
                                 url_template) \
            and not url_from_dataset:
        return None
    if method != "GET" and not ctype:
        ctype = "form"
    if method == "GET" and not ctype:
        ctype = "query"
    # Which call-site argument carries the URL? Generic ajax helpers
    # are not always url-first: doGetAjaxCall(callback, url, isJson)
    # puts it second, and assuming args[0] silently drops every
    # call site of such wrappers.
    url_idx = -1
    if url_expr in params:
        url_idx = params.index(url_expr)
    else:
        m_ph = re.fullmatch(
            r"\{([A-Za-z_$][A-Za-z0-9_$]*)\}", url_template or "")
        if m_ph and m_ph.group(1) in params:
            url_idx = params.index(m_ph.group(1))
    return {
        "method": method, "content_type": ctype,
        "url_template": url_template,
        "url_from_dataset": url_from_dataset,
        "url_idx": url_idx,
        "data_idx": data_idx, "body_params": list(body_params),
        "params": list(params), "csrf_header": csrf_header,
    }


_JS_EXTRACT_CACHE = None


def js_extract_cache_stats() -> Dict[str, int]:
    return _js_extract_cache().stats()


def _js_extract_cache():
    global _JS_EXTRACT_CACHE
    if _JS_EXTRACT_CACHE is None:
        from ..perf_cache import ContentCache
        _JS_EXTRACT_CACHE = ContentCache(max_entries=128)
    return _JS_EXTRACT_CACHE


def extract_js_wrappers(content: str) -> Dict[str, Dict[str, Any]]:
    """Generic request-wrapper definitions: name -> request shape.

    Memoized by content hash (wrapper discovery + per-file
    extraction analyze the same bundles twice in a cold scan).
    """
    if not content:
        return {}
    cache = _js_extract_cache()
    key = "wrappers:" + cache.key_for(content)
    cached = cache.get(key)
    if cached is not None:
        return cached
    result = _extract_js_wrappers_uncached(content)
    cache.put(key, result)
    return result


def _extract_js_wrappers_uncached(content: str) -> Dict[str, Dict[str, Any]]:
    wrappers: Dict[str, Dict[str, Any]] = {}
    if not content:
        return wrappers
    for m in list(_JS_WRAPPER_DEF.finditer(content))[:200]:
        name = m.group("fname") or m.group("vname") or m.group("oname") or ""
        name = re.sub(r"\s+", "", name)
        if not name or len(name.split(".")[-1]) < 3 or name in ("fetch", "axios"):
            continue
        params = [p.strip().split("=")[0].strip()
                  for p in _js_split_top(m.group("params") or "")]
        params = [p for p in params
                  if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", p or "")]
        body, _ = _js_balanced(content, m.end() - 1, limit=16384)
        shape = _wrapper_request_shape(body, params)
        if shape:
            wrappers[name] = shape
            wrappers.setdefault(name.split(".")[-1], shape)
    # Arrow wrappers with an expression body (no braces):
    # const postForm = (endpoint, payload) => $.ajax({url: endpoint, ...});
    for m in list(re.finditer(
            r"(?<![A-Za-z0-9_$])(?:const|let|var)\s+"
            r"([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
            r"(?:async\s*)?\(\s*([^)]{0,200})\)\s*=>\s*(?!\{)",
            content))[:100]:
        name = m.group(1)
        if name in wrappers:
            continue
        params = [p.strip().split("=")[0].strip()
                  for p in _js_split_top(m.group(2) or "")]
        params = [p for p in params
                  if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", p or "")]
        body = content[m.end():m.end() + 4096]
        shape = _wrapper_request_shape(body, params)
        if shape:
            wrappers[name] = shape
    return wrappers


# ---------------------------------------------------------------------------
# JS template requests: parameters built against a dynamic base URL
#
# Template-driven apps load per-module scripts that build requests
# against a helper-supplied base:  let url = getUrlForLevel();
# doGetAjaxCall(cb, url + "?id=" + el.value, true). The concrete
# endpoint is unknowable from the template alone, but the parameter
# names, method, body encoding and literal value prefixes are real
# attack surface. Extract them as template requests; the scanner
# associates them with discovered endpoints by path-segment affinity
# (template URL shares the module segment with its endpoints).
# ---------------------------------------------------------------------------

_JS_QUERY_LITERAL = re.compile(
    r"[?&]([A-Za-z_][A-Za-z0-9_.\-]{0,63})=([^&\"'`$\s]*)")


def _js_var_assignments(content: str) -> Dict[str, List[str]]:
    """var name -> assigned expressions (``=`` and ``+=``), in order."""
    assigns: Dict[str, List[str]] = {}
    for m in re.finditer(
            r"(?:^|[;{}\n])\s*(?:let|var|const)?\s*"
            r"([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+?=)\s*([^;]{1,600});",
            content or ""):
        name, op, expr = m.group(1), m.group(2), m.group(3).strip()
        if op == "+=" and name in assigns:
            assigns[name].append(expr)
        elif op == "=":
            assigns.setdefault(name, []).append(expr)
    return assigns


def _js_push_params(content: str) -> Dict[str, List[str]]:
    """Array vars collecting ``"name=" + value`` fragments for join("&")."""
    out: Dict[str, List[str]] = {}
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*push\s*\(\s*"
            r"['\"]([A-Za-z_][A-Za-z0-9_.\-]{0,63})=",
            content or ""):
        out.setdefault(m.group(1), [])
        if m.group(2) not in out[m.group(1)]:
            out[m.group(1)].append(m.group(2))
    return out


def _js_append_params(content: str) -> Dict[str, List[str]]:
    """FormData/URLSearchParams vars: var -> appended field names."""
    out: Dict[str, List[str]] = {}
    for m in re.finditer(
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*append\s*\(\s*"
            r"['\"]([A-Za-z_][A-Za-z0-9_.\-]{0,63})['\"]",
            content or ""):
        out.setdefault(m.group(1), [])
        if m.group(2) not in out[m.group(1)]:
            out[m.group(1)].append(m.group(2))
    return out


def _js_string_literals(expr: str) -> List[str]:
    lits: List[str] = []
    for m in re.finditer(r"'([^'\\]{0,300})'|\"([^\"\\]{0,300})\"|`([^`]{0,300})`",
                         expr or ""):
        lits.append(next(g for g in m.groups() if g is not None))
    return lits


def _js_ternary_branches(expr: str) -> List[str]:
    """Split a top-level ternary into its value branches (else [expr])."""
    depth = 0
    in_str = ""
    qpos = -1
    for i, ch in enumerate(expr):
        if in_str:
            if ch == in_str:
                in_str = ""
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
        elif ch == "?" and depth == 0 and expr[i + 1:i + 2] not in (".", "?"):
            qpos = i
            break
    if qpos < 0:
        return [expr]
    depth = 0
    in_str = ""
    nested = 0
    for i in range(qpos + 1, len(expr)):
        ch = expr[i]
        if in_str:
            if ch == in_str:
                in_str = ""
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
        elif ch == "?" and depth == 0:
            nested += 1
        elif ch == ":" and depth == 0:
            if nested:
                nested -= 1
                continue
            return [expr[qpos + 1:i].strip(), expr[i + 1:].strip()]
    return [expr]


def _js_expand_expr(expr: str, assigns: Dict[str, List[str]],
                    depth: int = 0) -> List[str]:
    """Expand an expression through local var assignments/ternaries.

    Returns candidate expression texts (ternary branches, assigned
    values). Bounded; unknown identifiers stay as-is (dynamic base).
    """
    expr = (expr or "").strip()
    if depth > 3 or not expr:
        return [expr] if expr else []
    branches = _js_ternary_branches(expr)
    if len(branches) > 1:
        out: List[str] = []
        for b in branches:
            out.extend(_js_expand_expr(b, assigns, depth + 1))
        return out
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", expr) and expr in assigns:
        out = []
        for assigned in assigns[expr][-3:]:
            out.extend(_js_expand_expr(assigned, assigns, depth + 1))
        # ``url += "?x=" + ...`` appends ride on the base assignment:
        # also offer the concatenation of all assigned fragments.
        if len(assigns[expr]) > 1:
            out.append(" + ".join(f"({a})" for a in assigns[expr][-4:]))
        return out
    return [expr]


def _js_query_mine(expr: str, push_vars: Dict[str, List[str]],
                   append_vars: Dict[str, List[str]]
                   ) -> Tuple[List[str], Dict[str, str]]:
    """Query parameter names + literal value prefixes from a URL expr."""
    params: List[str] = []
    values: Dict[str, str] = {}
    for lit in _js_string_literals(expr):
        for m in _JS_QUERY_LITERAL.finditer(lit):
            name, prefix = m.group(1), m.group(2)
            if name not in params:
                params.append(name)
            if prefix and "{" not in prefix and name not in values:
                values[name] = prefix
    # params.join("&") / q.toString() carry names collected elsewhere
    for var, names in list(push_vars.items()) + list(append_vars.items()):
        if re.search(rf"\b{re.escape(var)}\s*\.\s*(?:join|toString)\s*\(",
                     expr):
            for name in names:
                if name not in params:
                    params.append(name)
    return params[:25], values


def _js_xml_builders(content: str) -> Dict[str, List[str]]:
    """Functions building an XML document via createElement: name -> tags."""
    builders: Dict[str, List[str]] = {}
    for m in _JS_WRAPPER_DEF.finditer(content or ""):
        name = (m.group("fname") or m.group("vname")
                or m.group("oname") or "")
        name = re.sub(r"\s+", "", name).split(".")[-1]
        if not name:
            continue
        body, _ = _js_balanced(content, m.end() - 1, limit=16384)
        if "createElement" not in body:
            continue
        tags: List[str] = []
        for tm in re.finditer(
                r"createElement\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_.\-]*)['\"]",
                body):
            if tm.group(1) not in tags:
                tags.append(tm.group(1))
        if tags:
            builders[name] = tags[:20]
    return builders


def extract_js_template_requests(
        content: str,
        wrappers: Optional[Dict[str, Dict[str, Any]]] = None
) -> List[Dict[str, Any]]:
    """Requests built in JS against a dynamic/helper base URL.

    Returns [{url, method, params, content_type, param_values,
    dynamic_base, xml_elements}] covering wrapper call sites (URL
    argument at the learned index), direct fetch/XHR, var-assigned
    and ternary URL expressions, ``params.push("k=" + v)`` joins,
    FormData/URLSearchParams bodies and DOM XML builders.
    """
    if not content:
        return []
    wrappers = wrappers or {}
    assigns = _js_var_assignments(content)
    push_vars = _js_push_params(content)
    append_vars = _js_append_params(content)
    xml_builders = _js_xml_builders(content)
    results: List[Dict[str, Any]] = []
    seen: Set[Tuple] = set()

    def _emit(url_expr: str, method: str, data_expr: str = "",
              shape: Optional[Dict[str, Any]] = None) -> None:
        shape = shape or {}
        for expanded in _js_expand_expr(url_expr, assigns):
            concrete = _js_url_from_expr(expanded)
            params, values = _js_query_mine(
                expanded, push_vars, append_vars)
            if concrete and "?" in concrete:
                for qname in parse_qs(
                        concrete.split("?", 1)[1],
                        keep_blank_values=True):
                    if qname and qname not in params:
                        params.append(qname)
            ctype = shape.get("content_type", "") or (
                "query" if method == "GET" else "form")
            xml_elements: List[str] = []
            body_params: List[str] = list(shape.get("body_params") or [])
            data = (data_expr or "").strip()
            if data:
                if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", data) \
                        and data in append_vars:
                    for p in append_vars[data]:
                        if p not in body_params:
                            body_params.append(p)
                for dexp in _js_expand_expr(data, assigns):
                    bp, bc = _js_body_params(
                        dexp, append_vars, append_vars)
                    for p in bp:
                        if p not in body_params:
                            body_params.append(p)
                    if bc:
                        ctype = bc
                    call_m = re.match(
                        r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", dexp)
                    if call_m and call_m.group(1) in xml_builders:
                        xml_elements = list(xml_builders[call_m.group(1)])
                        ctype = "xml"
                    if "createElement" in dexp:
                        ctype = "xml"
            if xml_elements:
                params = ["__xml__"]
            elif body_params:
                params = body_params + [p for p in params
                                        if p not in body_params]
            if not params and not concrete:
                continue
            if not params and concrete and "{" in concrete:
                continue
            key = (method, concrete, tuple(params), ctype)
            if key in seen:
                continue
            seen.add(key)
            results.append({
                "url": concrete,
                "method": method,
                "params": params[:25],
                "content_type": ctype,
                "param_values": values,
                "dynamic_base": not bool(concrete),
                "xml_elements": xml_elements,
            })

    for name, shape in wrappers.items():
        if "." in name:
            pat = re.compile(rf"\b{re.escape(name)}\s*\(")
        else:
            pat = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*\(")
        for m in list(pat.finditer(content))[:100]:
            prefix = content[max(0, m.start() - 40):m.start()]
            if re.search(r"(?:function|const|let|var)\s*$", prefix):
                continue
            args_text, _ = _js_balanced(content, m.end() - 1)
            args = _js_split_top(args_text)
            url_idx = int(shape.get("url_idx", -1))
            if url_idx < 0:
                url_idx = 0
            if url_idx >= len(args):
                continue
            data_idx = int(shape.get("data_idx", -1))
            data_expr = args[data_idx] if 0 <= data_idx < len(args) else ""
            _emit(args[url_idx], shape.get("method", "GET"),
                  data_expr, shape)

    # Direct fetch/axios with a dynamic base: fetch(base + "?k=" + v)
    for m in list(re.finditer(r"\b(?:fetch|axios)\s*\(", content))[:100]:
        args_text, _ = _js_balanced(content, m.end() - 1)
        args = _js_split_top(args_text)
        if not args:
            continue
        method = "GET"
        data_expr = ""
        if len(args) > 1 and args[1].strip().startswith("{"):
            block, _ = _js_balanced(args[1].strip(), 0)
            entries = dict(_js_object_entries(block))
            mm = re.search(
                r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]",
                entries.get("method", ""), re.IGNORECASE)
            if mm:
                method = mm.group(1).upper()
            data_expr = entries.get("body", "") or entries.get("data", "")
        _emit(args[0], method, data_expr)
    return results[:200]


def extract_wrapper_calls(
        content: str,
        wrappers: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Call sites of known wrappers: [{url, method, params, content_type}]."""
    results: List[Dict[str, Any]] = []
    if not content or not wrappers:
        return results
    for name, shape in wrappers.items():
        if "." in name:
            pat = re.compile(rf"\b{re.escape(name)}\s*\(")
        else:
            pat = re.compile(rf"(?<![\w$.]){re.escape(name)}\s*\(")
        for m in list(pat.finditer(content))[:100]:
            # Skip the definition itself.
            prefix = content[max(0, m.start() - 40):m.start()]
            if re.search(r"(?:function|const|let|var)\s*$", prefix):
                continue
            args_text, _ = _js_balanced(content, m.end() - 1)
            args = _js_split_top(args_text)
            if not args:
                continue
            template = shape.get("url_template", "")
            url = ""
            data_idx = int(shape.get("data_idx", -1))
            url_arg_expr = ""
            if re.fullmatch(r"\{[A-Za-z_$][A-Za-z0-9_$]*\}", template or ""):
                # Call site supplies the whole URL — at the learned
                # argument index, not necessarily first
                # (doGetAjaxCall(callback, url, isJson)).
                url_idx = int(shape.get("url_idx", -1))
                if url_idx < 0 or url_idx >= len(args):
                    url_idx = 0
                url_arg_expr = args[url_idx]
                url = _js_url_from_expr(url_arg_expr)
                if data_idx < 0 and len(args) > url_idx + 1:
                    data_idx = url_idx + 1
            elif template:
                url = template
                # Substitute literal segment arguments: {kind} <- 'sql'
                for i, arg in enumerate(args):
                    pname = (shape.get("params") or [None] * (i + 1))[i] \
                        if i < len(shape.get("params") or []) else None
                    lit = _js_url_from_expr(arg)
                    if pname and lit and "{" + pname + "}" in url \
                            and not lit.startswith("/"):
                        url = url.replace("{" + pname + "}", lit.strip("/"))
                if "{" in url and url.count("{") > 0 and \
                        re.search(r"\{[A-Za-z_$][A-Za-z0-9_$]*\}", url) and \
                        data_idx == 0:
                    pass  # path placeholder stays; params still recorded
            if not url or url.startswith("{"):
                continue
            params: List[str] = list(shape.get("body_params") or [])
            param_values: Dict[str, str] = {}
            # Query names built into the URL expression itself:
            # '/app/item?id=' + x, url + "?src=/img/" + y.
            if url_arg_expr:
                qparams, qvalues = _js_query_mine(url_arg_expr, {}, {})
                for qp in qparams:
                    if qp not in params:
                        params.append(qp)
                param_values.update(qvalues)
            if "?" in url:
                for qname in parse_qs(url.split("?", 1)[1],
                                      keep_blank_values=True):
                    if qname and qname not in params:
                        params.append(qname)
            if 0 <= data_idx < len(args):
                arg = args[data_idx].strip()
                if arg.startswith("{"):
                    block, _ = _js_balanced(arg, 0)
                    for k in _js_param_keys(block):
                        if k not in params:
                            params.append(k)
                    param_values = _js_literal_values(block)
                else:
                    bp, _bc = _js_body_params(arg, {}, {})
                    for k in bp:
                        if k not in params:
                            params.append(k)
                    lit = re.match(
                        r"^(['\"`])((?:(?!\1).)*)\1$", arg, re.DOTALL)
                    if lit and len(params) == 1:
                        # launchLabPost('echo_lab') -> {lab: 'echo_lab'}
                        param_values = {params[0]: lit.group(2)}
            results.append({
                "url": url, "method": shape.get("method", "GET"),
                "params": params[:25],
                "content_type": shape.get("content_type", ""),
                "csrf_header": shape.get("csrf_header", ""),
                "param_values": param_values,
            })
    return results[:200]



# ---------------------------------------------------------------------------
# Lab-manager start flows
#
# Theory/lab pages launch a separate lab origin through JS:
# onclick launchLab('xss_lab') -> external manager script
# fetch(`/challenge/start-lab/${name}/`) -> JSON {status, url} ->
# window.open(url). The vulnerable inputs live on that returned
# origin (often a subdomain or another loopback port), so recording
# the start endpoint is not enough: the flow must be executed with
# the operator's auth/CSRF and the lab surface crawled bounded.
# ---------------------------------------------------------------------------

_LAB_START_PATH_RE = re.compile(
    r"(?:start|launch|provision|create|open)[\-_/]?"
    r"(?:lab|labs|session|workspace|instance|environment|challenge)"
    r"|(?:lab|labs|session|workspace|instance|environment)"
    r"[\-_/](?:start|launch|provision|create|open)",
    re.IGNORECASE)
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?:stop|delete|destroy|remove|terminate|logout|signout|sign-out|log-out|shutdown)"
    r"(?:[\-_/.]|$)|[\-_/](?:stop|delete|destroy|remove|terminate)"
    r"(?:[\-_/.]|$)",
    re.IGNORECASE)
_MAX_LAB_STARTS = 8
_MAX_LAB_PAGES = 16
_LAB_URL_FIELDS = ("url", "lab_url", "labUrl", "redirect_url",
                   "redirect", "location", "href", "open_url")


def _lab_url_allowed(url: str, target_url: str) -> bool:
    """Scope guard for a server-returned lab URL.

    Only loopback, the target host itself (any port), or a subdomain
    of the target host may be followed. A start endpoint returning
    an unrelated public host or a cloud-metadata address is not a
    lab flow we execute -- following it would turn discovery into
    an SSRF/open-redirect amplifier.
    """
    parsed = urlparse(url or "")
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in ("169.254.169.254", "metadata.google.internal") or \
            host.startswith("169.254."):
        return False
    if host == "localhost" or host.endswith(".localhost") or \
            host == "::1" or host.startswith("127."):
        return True
    target_host = (urlparse(target_url or "").hostname or "").lower()
    if not target_host:
        return False
    return host == target_host or host.endswith("." + target_host)


def _extract_lab_url(payload: Any) -> str:
    """Lab URL from a start-flow JSON payload (shallow, bounded)."""
    if isinstance(payload, dict):
        for field in _LAB_URL_FIELDS:
            val = payload.get(field)
            if isinstance(val, str) and val.startswith(("http://", "https://", "/")):
                return val
        for val in payload.values():
            if isinstance(val, dict):
                found = _extract_lab_url(val)
                if found:
                    return found
    return ""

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
        # Origins returned by an in-scope lab-start flow and validated
        # by _lab_url_allowed; exact netlocs only.
        self._lab_origins: Set[str] = set()
        self._script_texts: List[str] = []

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

    def _scope_prefixes(self) -> list:
        cached = getattr(self, "_scope_prefixes_cache", None)
        if cached is None:
            from ..scope_path import scope_prefixes
            cached = scope_prefixes(self._settings)
            self._scope_prefixes_cache = cached
        return cached

    def _is_in_scope_url(self, url: str) -> bool:
        """Check whether an absolute HTTP(S) URL is in scope under current settings."""
        parsed_u = urlparse(url or "")
        # Relative paths resolve against the target origin. Anything with
        # a scheme or authority (any case, or protocol-relative //host)
        # must pass the scope check below -- a case-sensitive prefix test
        # would wave "HTTP://evil/" and "//evil/" through as "relative".
        if not parsed_u.scheme and not parsed_u.netloc:
            # Root-relative paths still leave a base-path mount:
            # /api/x extracted from a bundle under /app/ is outside
            # the declared /app scope.
            prefixes = self._scope_prefixes()
            if prefixes and (parsed_u.path or "").startswith("/"):
                from ..scope_path import path_in_scope
                return path_in_scope(parsed_u.path, prefixes)
            return True
        if parsed_u.scheme.lower() not in ("http", "https", ""):
            return False
        netloc = (parsed_u.netloc or "").lower()
        if any(tp in netloc for tp in _THIRD_PARTY_DOMAINS):
            return False
        if getattr(self._settings, "include_external", False):
            return True
        if netloc in getattr(self, "_lab_origins", set()):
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
                    # Same origin is not enough under base-path
                    # containment: the path must stay in the mount.
                    prefixes = self._scope_prefixes()
                    if prefixes:
                        from ..scope_path import path_in_scope
                        return path_in_scope(parsed_u.path or "/", prefixes)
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
        valid_exts = (_RE_JS_EXTS + _RE_HTML_EXTS + _RE_OPENAPI_EXTS
                      + _RE_PROTO_EXTS + (".map",))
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
        if lower.endswith(".map") or url_path.endswith(".map"):
            return "sourcemap"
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
        wrappers: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        """Extract API routes, fetch/axios/XHR calls, literals, WS, and router paths from JS code."""
        def _is_concat_fragment(m) -> bool:
            # A literal that is an operand of "+" is a fragment of a
            # larger expression ("/checkout" in "/rest/basket/"+id+
            # "/checkout", "/search?q=" in host+"/search?q="+term);
            # the joined form is recovered by call/bundle resolution.
            before = content[max(0, m.start() - 8):m.start()].rstrip()
            after = content[m.end():m.end() + 8].lstrip()
            return before.endswith("+") or after.startswith("+")

        # Extract API paths (allow short paths like /ws and /v1)
        for m in _RE_API_PATH.finditer(content):
            path = m.group(1).strip()
            if _is_concat_fragment(m) or path.endswith(("=", "?", "&")):
                continue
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
                if not self._is_in_scope_url(path):
                    continue
                record_fn(path, source, method="GET", full_url=path)
            else:
                record_fn(path, source, method="GET")

        # Extract fetch/axios with options object (handles nested option objects)
        for path_raw, method in self._extract_fetch_calls(content):
            path = self._normalize_network_url(path_raw)
            if path:
                if path.startswith(("http://", "https://")):
                    if not self._is_in_scope_url(path):
                        continue
                    record_fn(path, source, method=method, full_url=path)
                else:
                    record_fn(path, source, method=method)

        # Extract full API URLs
        for m in _RE_FULL_API_URL.finditer(content):
            url = m.group(1).strip()
            if url and self._is_in_scope_url(url):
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
            if _is_concat_fragment(m):
                continue
            if _looks_like_route_path(path):
                record_fn(path, source)

        # JS-constructed requests: method + parameter names + body encoding
        # from fetch/axios/XHR/jQuery/Angular-http call sites (template
        # literals, concatenation, JSON.stringify/FormData/URLSearchParams),
        # plus call sites of generic lab-manager wrappers whose method/
        # encoding were learned from their definitions.
        js_reqs = extract_js_requests(content)
        if wrappers:
            js_reqs = js_reqs + extract_wrapper_calls(content, wrappers)
        for req in js_reqs:
            raw_url = req["url"]
            if raw_url.startswith(("http://", "https://")):
                if not self._is_in_scope_url(raw_url):
                    continue
                parsed_r = urlparse(raw_url)
                path_key = parsed_r.path or "/"
                if parsed_r.query and "{" not in parsed_r.query:
                    path_key = f"{path_key}?{parsed_r.query}"
                full_url: Optional[str] = raw_url
            else:
                path_key = self._normalize_network_url(raw_url)
                full_url = None
                if not path_key:
                    continue
            params = list(req["params"])
            # Placeholder query values (?q={term}) become named params on
            # the bare path so scanners fuzz q, not a literal "{term}".
            if "?" in path_key:
                base_path, _, query = path_key.partition("?")
                if "{" in query:
                    for qname in parse_qs(query, keep_blank_values=True):
                        if qname and qname not in params:
                            params.append(qname)
                    path_key = base_path
                    full_url = None
            record_fn(
                path_key,
                source,
                method=req["method"],
                full_url=full_url,
                params=params or None,
                param_source="js_request" if params else "",
                content_type=req["content_type"],
                csrf_header=req.get("csrf_header", ""),
                param_values=req.get("param_values") or None,
            )

        # Real-bundle shapes: relative route tables with nested
        # children, API bases held in variables/properties
        # (this.host = this.hostServer + "/api/...") used bare at
        # call sites, split/concatenated/template URL construction.
        try:
            bundle = analyze_bundle(content, source=source)
        except Exception:
            bundle = None
        if bundle is not None:
            for route in bundle.routes:
                record_fn(route, source, method="ROUTE")
            for call in bundle.api_calls:
                params = list(call.get("params") or [])
                # Concrete query strings stay on the key (like
                # js_request extraction); placeholder queries become
                # named params on the bare path.
                call_url = call.get("url") or call["path"]
                _p, _, query = call_url.partition("?")
                key = call["path"]
                concrete_query = bool(query) and "{" not in query
                if concrete_query:
                    key = f"{key}?{query}"
                record_fn(
                    key, source, method=call["method"],
                    params=params or None,
                    param_source="" if concrete_query
                    else "bundle_call" if params else "",
                )
            for path in bundle.paths:
                record_fn(path, source)

    def _extract_from_source_map(
        self, content: str, source: str, record_fn,
        graphql_ops: Set[str], base_urls: Set[str],
        wrappers: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        """Routes/API calls from a source map's original sources."""
        try:
            from ..client_discovery import analyze_source_map
            surface = analyze_source_map(content, source=source)
        except Exception:
            surface = None
        if surface is not None:
            for route in surface.routes:
                record_fn(route, source, method="ROUTE")
            for call in surface.api_calls:
                params = list(call.get("params") or [])
                record_fn(
                    call["path"], source, method=call["method"],
                    params=params or None,
                    param_source="source_map" if params else "",
                )
        # Original sources also go through full JS extraction (forms,
        # wrappers, literals the surface summary does not carry).
        try:
            doc = json.loads(content)
        except (json.JSONDecodeError, ValueError):
            doc = None
        if isinstance(doc, dict):
            originals = [c for c in (doc.get("sourcesContent") or [])[:200]
                         if isinstance(c, str) and c.strip()]
            if originals:
                self._extract_from_js_text(
                    "\n".join(originals), source, record_fn,
                    graphql_ops, base_urls, wrappers)

    def _extract_from_html_content(
        self,
        html_content: str,
        page_url: str,
        source: str,
        target_netloc: str,
        record_fn,
        graphql_ops: Set[str],
        base_urls: Set[str],
        wrappers: Optional[Dict[str, Dict[str, Any]]] = None,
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
                    self._extract_from_js_text(body, source, record_fn, graphql_ops, base_urls, wrappers)

            # 1b. Inline event handlers (onclick=...) and data-endpoint
            # elements: lab pages wire JS-constructed requests here,
            # with no <form> and no inline <script> call site.
            handler_count = 0
            for tag in soup.find_all(True):
                if handler_count >= 200:
                    break
                attrs = tag.attrs or {}
                for attr, val in list(attrs.items()):
                    if attr.lower().startswith('on') and isinstance(val, str) and val.strip():
                        handler_count += 1
                        self._extract_from_js_text(
                            val, source, record_fn, graphql_ops, base_urls, wrappers)
                data_url = ''
                for attr in ('data-endpoint', 'data-url', 'data-action'):
                    if isinstance(attrs.get(attr), str) and attrs[attr].strip():
                        data_url = attrs[attr].strip()
                        break
                if data_url:
                    resolved = urljoin(effective_base, data_url)
                    if self._is_in_scope_url(resolved):
                        method = str(attrs.get('data-method') or '').upper()
                        ctype = ''
                        params = [p for p in re.split(r'[,\s]+', str(
                            attrs.get('data-params') or attrs.get('data-param') or '')) if p]
                        handler_js = ' '.join(
                            str(v) for k, v in attrs.items()
                            if k.lower().startswith('on') and isinstance(v, str))
                        for wname, shape in (wrappers or {}).items():
                            if re.search(rf'\b{re.escape(wname)}\s*\(', handler_js):
                                method = method or shape.get('method', '')
                                ctype = shape.get('content_type', '')
                                for p in shape.get('body_params') or []:
                                    if p not in params:
                                        params.append(p)
                                break
                        parsed_d = urlparse(resolved)
                        path_key = parsed_d.path or '/'
                        if parsed_d.query:
                            for qn in parse_qs(parsed_d.query, keep_blank_values=True):
                                if qn not in params:
                                    params.append(qn)
                        record_fn(
                            path_key, source,
                            method=method or 'GET',
                            full_url=resolved,
                            params=params or None,
                            param_source='data_endpoint' if params else '',
                            content_type=ctype or ('query' if (method or 'GET') == 'GET' else 'form'),
                        )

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

            # 2b. JS-driven forms: onsubmit/onclick handlers building
            # bodies from input ids / FormData(form) / mutated objects,
            # with CSRF headers read from cookies. Plain form
            # extraction sees none of these parameters.
            try:
                from .js_forms import extract_js_form_requests
                js_reqs = extract_js_form_requests(
                    html_content,
                    list(getattr(self, "_script_texts", []) or []),
                    effective_base)
            except Exception:
                js_reqs = []
            for req in js_reqs:
                resolved = urljoin(effective_base, req["url"]) \
                    if effective_base else req["url"]
                if not self._is_in_scope_url(resolved):
                    continue
                parsed_r = urlparse(resolved)
                target_netloc_local = (
                    urlparse(getattr(self._settings, "url", "") or "")
                    .netloc or "").lower()
                if parsed_r.netloc and target_netloc_local and \
                        parsed_r.netloc.lower() != target_netloc_local:
                    path_key = resolved
                else:
                    path_key = parsed_r.path or "/"
                record_fn(
                    path_key, source,
                    method=req["method"],
                    full_url=resolved,
                    params=req["params"] or None,
                    param_source="js_form" if req["params"] else "",
                    content_type=req["content_type"],
                    csrf_header=req.get("csrf_header", ""),
                    param_values=req.get("param_values") or None,
                    page_url=effective_base,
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
                    self._extract_from_js_text(body, source, record_fn, graphql_ops, base_urls, wrappers)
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
        max_endpoints: int = 160,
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
            if len(target_urls) >= max_endpoints * 8:
                break

        if not target_urls:
            return {}
        if len(target_urls) > max_endpoints:
            # Round-robin by module segment: first-come selection
            # starves whole modules when discovery order clusters
            # (one module's levels fill the cap, later modules are
            # never fetched). Interleaving keeps every module
            # represented within the same budget.
            def _module_key(u: str) -> str:
                segs = [s for s in urlparse(u).path.split("/") if s]
                return segs[1] if len(segs) > 2 else (segs[0] if segs else "")
            buckets: Dict[str, List[str]] = {}
            for u in target_urls:
                buckets.setdefault(_module_key(u), []).append(u)
            interleaved: List[str] = []
            while len(interleaved) < max_endpoints and buckets:
                for key in list(buckets):
                    if buckets[key]:
                        interleaved.append(buckets[key].pop(0))
                        if len(interleaved) >= max_endpoints:
                            break
                    if not buckets[key]:
                        del buckets[key]
            target_urls = interleaved

        # Seeded mode: parsed discovery responses are shared across
        # seeded URLs (same origin+auth), not re-fetched per target.
        cache = getattr(self, "_perf_cache", None)
        cached_results: Dict[str, Dict[str, Any]] = {}
        to_fetch = target_urls
        auth_fp = ""
        if cache is not None:
            from ..perf_cache import auth_fingerprint
            auth_fp = auth_fingerprint(self._settings)
            to_fetch = []
            for u in target_urls:
                hit = cache.fetch_get("endpoint_parse", u, auth_fp)
                if hit is None:
                    to_fetch.append(u)
                elif hit:
                    cached_results[u] = hit
        if not to_fetch:
            return cached_results
        try:
            fetched = self._run_coro_sync(
                self._fetch_and_parse_async(to_fetch, options_only_urls=options_only_urls)
            )
        except Exception as exc:
            self._log(f"Discovered-endpoint fetch error: {exc}")
            return cached_results
        if cache is not None:
            for u in to_fetch:
                cache.fetch_put("endpoint_parse", u, auth_fp,
                                fetched.get(u) or {})
        cached_results.update(fetched)
        return cached_results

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
        connector = lab_connector()
        headers = self._build_headers()
        proxy = self._get_proxy()
        delay = self._effective_delay()

        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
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
                            raw_body = await read_body_capped(resp, _MAX_DISCOVERED_FETCH_BYTES)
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
                            # Error bodies name required parameters
                            # (Spring 400 "Required parameter 'x' ...");
                            # mine them instead of discarding the body.
                            try:
                                raw_body = await read_body_capped(
                                    resp,                                     _MAX_DISCOVERED_FETCH_BYTES)
                                err_parsed = parse_endpoint_response(
                                    raw_body,
                                    final_url,
                                    content_type=ct,
                                    headers=resp_hdrs,
                                    is_in_scope_fn=self._is_in_scope_url,
                                )
                                for pname in err_parsed.get("params") or []:
                                    if (err_parsed.get("param_sources") or {}).get(
                                            pname) == "error_message" \
                                            and pname not in parsed_resp["params"]:
                                        parsed_resp["params"].append(pname)
                                        parsed_resp["param_sources"][pname] = (
                                            "error_message")
                            except Exception:
                                pass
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

    def _spec_candidate_urls(self) -> List[str]:
        """Bounded, scope-checked spec URLs: recon hints first, then common paths."""
        target = getattr(self._settings, "url", "") or ""
        parsed_t = urlparse(target)
        if parsed_t.scheme.lower() not in ("http", "https") or not parsed_t.netloc:
            return []
        candidates: List[str] = []
        seen: Set[str] = set()

        def _add(raw: str) -> None:
            if not raw or len(candidates) >= _MAX_SPEC_URLS:
                return
            full = urljoin(target, raw) if raw.startswith("/") else raw
            if not full.startswith(("http://", "https://")):
                return
            if not self._is_in_scope_url(full):
                return
            norm = full.split("#", 1)[0]
            if norm not in seen:
                seen.add(norm)
                candidates.append(norm)

        # Specs already surfaced by path/template/endpoint findings.
        recon = getattr(self, "_recon", None)
        if recon is not None and hasattr(recon, "scan_results"):
            for sr in recon.scan_results or []:
                for f in getattr(sr, "findings", []) or []:
                    if getattr(f, "category", "") not in (
                            "paths", "templates", "endpoints"):
                        continue
                    meta = f.metadata if isinstance(
                        getattr(f, "metadata", None), dict) else {}
                    for cand in (getattr(f, "url", "") or "",
                                 str(meta.get("full_url", "") or ""),
                                 getattr(f, "title", "") or ""):
                        if cand and _SPEC_PATH_HINT.search(
                                urlparse(cand).path or cand):
                            _add(cand)
        # Common spec locations, including under a target subpath prefix.
        prefix = (parsed_t.path or "").rstrip("/")
        for spec_path in _SPEC_COMMON_PATHS:
            _add(spec_path)
        if prefix and prefix != "/":
            for spec_path in _SPEC_COMMON_PATHS[:6]:
                _add(prefix + spec_path)
        return candidates

    async def _fetch_specs_async(
        self, urls: List[str],
    ) -> List[Tuple[str, List[Tuple[str, str, List[str], str]]]]:
        """Fetch candidate specs; keep only bodies that parse as OpenAPI/Swagger."""
        import aiohttp

        found: List[Tuple[str, List[Tuple[str, str, List[str], str]]]] = []
        target_netloc = (urlparse(
            getattr(self._settings, "url", "") or "").netloc or "").lower()
        timeout_val = min(float(getattr(self._settings, "timeout", 10) or 10), 10.0)
        timeout = aiohttp.ClientTimeout(total=timeout_val)
        connector = lab_connector()
        headers = self._build_headers()
        proxy = self._get_proxy()
        delay = self._effective_delay()

        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            for idx, url in enumerate(urls):
                if idx > 0 and delay > 0:
                    await asyncio.sleep(delay)
                if not self._is_in_scope_url(url):
                    continue
                try:
                    async with session.get(
                            url, allow_redirects=True, proxy=proxy) as resp:
                        if resp.status != 200:
                            continue
                        if not self._is_in_scope_url(str(resp.url)):
                            continue
                        raw = await read_body_capped(resp, _MAX_SPEC_BYTES + 1)
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                    continue
                if len(raw) > _MAX_SPEC_BYTES:
                    continue
                text = raw.decode("utf-8", errors="ignore")
                ops: List[Tuple[str, str, List[str], str]] = []
                stripped = text.lstrip()
                if stripped.startswith("{"):
                    try:
                        doc = json.loads(text)
                    except (json.JSONDecodeError, ValueError):
                        doc = None
                    if isinstance(doc, dict):
                        ops = _extract_openapi_endpoints_from_doc(
                            doc, target_netloc)
                elif "openapi:" in text[:4096] or "swagger:" in text[:4096]:
                    ops = _extract_openapi_endpoints_from_yaml(
                        text, target_netloc)
                if ops:
                    found.append((url, ops[:_MAX_SPEC_ENDPOINTS]))
        return found

    def ingest_discovered_specs(
        self, already_downloaded: Optional[Set[str]] = None,
    ) -> List[Tuple[str, List[Tuple[str, str, List[str], str]]]]:
        """Probe bounded spec locations and return parsed spec operations.

        Cold API scans otherwise never see the API surface: the root page
        links nothing and the spec that maps every route is only flagged
        as an exposure finding. Soft-404 shells parse as nothing and are
        ignored; every URL is scope-checked before and after redirects.
        """
        urls = [u for u in self._spec_candidate_urls()
                if u not in (already_downloaded or set())
                and u.rstrip("/") not in (already_downloaded or set())]
        if not urls:
            return []
        cache = getattr(self, "_perf_cache", None)
        found: List[Tuple[str, List[Tuple[str, str, List[str], str]]]] = []
        to_fetch = urls
        auth_fp = ""
        if cache is not None:
            from ..perf_cache import auth_fingerprint
            auth_fp = auth_fingerprint(self._settings)
            to_fetch = []
            for u in urls:
                hit = cache.fetch_get("spec", u, auth_fp)
                if hit is None:
                    to_fetch.append(u)
                elif hit:
                    found.append((u, hit))
        if to_fetch:
            try:
                fetched = self._run_coro_sync(
                    self._fetch_specs_async(to_fetch))
            except Exception as exc:
                self._log(f"OpenAPI spec ingestion error: {exc}")
                return found
            if cache is not None:
                by_url = dict(fetched)
                for u in to_fetch:
                    cache.fetch_put("spec", u, auth_fp,
                                    by_url.get(u) or [])
            found.extend(fetched)
        return found

    def _collect_script_srcs(self, html_content: str, page_url: str) -> List[str]:
        """Same-origin script bundle URLs referenced by a page."""
        srcs: List[str] = []
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html_content, "html.parser")
        except Exception:
            return srcs
        base = page_url or getattr(self._settings, "url", "") or ""
        base_tag = soup.find("base", href=True)
        if base_tag and base_tag.get("href"):
            base = urljoin(base, str(base_tag["href"]).strip())
        candidates: List[str] = []
        seen_paths: Set[str] = set()
        for tag in soup.find_all("script", src=True):
            candidates.append(str(tag["src"]))
        for tag in soup.find_all("link", href=True):
            rel = " ".join(tag.get("rel") or []).lower()
            if "modulepreload" in rel or (
                    "preload" in rel
                    and str(tag.get("as") or "").lower() == "script"):
                candidates.append(str(tag["href"]))
        for raw in candidates:
            raw = raw.strip()
            if not raw or raw.startswith(("data:", "blob:", "javascript:")):
                continue
            resolved = urljoin(base, raw) if base else raw
            if not resolved.startswith(("http://", "https://")):
                continue
            if not self._is_in_scope_url(resolved):
                continue
            parsed = urlparse(resolved)
            path = parsed.path.lower()
            if not path.endswith((".js", ".mjs", ".cjs")):
                continue
            # Cache-busting query variants (?v=1, ?v=2, ...) are the
            # same bundle: dedupe by path so they cannot eat the
            # whole fetch budget.
            key = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if key not in seen_paths:
                seen_paths.add(key)
                srcs.append(resolved.split("#", 1)[0])
        return srcs

    async def _fetch_scripts_async(
            self, urls: List[str], *,
            max_count: int = _MAX_SCRIPT_FETCH,
            max_bytes: int = _MAX_SCRIPT_BYTES,
            content_types: Tuple[str, ...] = (
                "javascript", "ecmascript", "text/plain",
                "application/octet-stream"),
    ) -> List[Tuple[str, str]]:
        """Boundedly fetch script bundles; only 200 JS-ish bodies count."""
        import aiohttp

        found: List[Tuple[str, str]] = []
        # Seeded mode: bundle bodies are shared across seeded URLs.
        cache = getattr(self, "_perf_cache", None)
        auth_fp = ""
        to_fetch = list(urls[:max_count])
        if cache is not None:
            from ..perf_cache import auth_fingerprint
            auth_fp = auth_fingerprint(self._settings)
            to_fetch = []
            for u in urls[:max_count]:
                hit = cache.fetch_get("script", u, auth_fp)
                if hit is None:
                    to_fetch.append(u)
                elif hit:
                    found.append((u, hit))
            if not to_fetch:
                return found
        timeout_val = min(float(getattr(self._settings, "timeout", 10) or 10), 10.0)
        timeout = aiohttp.ClientTimeout(total=timeout_val)
        connector = lab_connector()
        headers = self._build_headers()
        proxy = self._get_proxy()
        delay = self._effective_delay()
        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            async def _fetch_one(url: str):
                if not self._is_in_scope_url(url):
                    return None
                try:
                    async with session.get(
                            url, allow_redirects=True, proxy=proxy) as resp:
                        if resp.status != 200:
                            return None
                        if not self._is_in_scope_url(str(resp.url)):
                            return None
                        ct = (resp.headers.get("Content-Type", "") or "").lower()
                        if ct and not any(t in ct for t in content_types):
                            return None
                        # content.read(n) returns one chunk, not n bytes.
                        chunks = []
                        total = 0
                        async for chunk in resp.content.iter_chunked(65536):
                            chunks.append(chunk)
                            total += len(chunk)
                            if total > max_bytes:
                                break
                        raw = b"".join(chunks)
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                    return None
                if len(raw) > max_bytes:
                    return None
                return (url, raw.decode("utf-8", errors="ignore"))

            from ..perf_cache import active_probe_concurrency
            workers = active_probe_concurrency(
                self._settings,
                getattr(self._settings, "url", "") or "", default=5)
            if delay > 0 or workers == 1 or len(to_fetch) <= 1:
                results = []
                for idx, url in enumerate(to_fetch):
                    if idx > 0 and delay > 0:
                        await asyncio.sleep(delay)
                    results.append(await _fetch_one(url))
            else:
                sem = asyncio.Semaphore(workers)

                async def _bounded(u: str):
                    async with sem:
                        return await _fetch_one(u)

                results = await asyncio.gather(
                    *(_bounded(u) for u in to_fetch),
                    return_exceptions=True)
            fetched_by_url = {}
            for item in results:
                if isinstance(item, tuple):
                    found.append(item)
                    fetched_by_url[item[0]] = item[1]
            if cache is not None:
                for u in to_fetch:
                    cache.fetch_put("script", u, auth_fp,
                                    fetched_by_url.get(u) or "")
        return found

    async def _probe_hint_candidates_async(
            self, candidates: List[str]) -> List[str]:
        """Verify bundle-hinted well-known paths against the origin.

        A candidate counts only when its response differs from a
        known-nonexistent baseline (SPA soft-404 shells answer every
        path with the index page, so status alone proves nothing).
        """
        import hashlib

        import aiohttp

        target = getattr(self._settings, "url", "") or ""
        parsed = urlparse(target)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return []
        origin = f"{parsed.scheme}://{parsed.netloc}"
        timeout_val = min(float(getattr(self._settings, "timeout", 10) or 10), 10.0)
        timeout = aiohttp.ClientTimeout(total=timeout_val)
        connector = lab_connector()
        headers = self._build_headers()
        proxy = self._get_proxy()
        delay = self._effective_delay()

        async def _fetch(session, url):
            try:
                async with session.get(
                        url, allow_redirects=True, proxy=proxy) as resp:
                    if not self._is_in_scope_url(str(resp.url)):
                        return None
                    raw = await read_body_capped(resp, 65536)
                    return (resp.status,
                            hashlib.sha256(raw).hexdigest())
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                return None

        verified: List[str] = []
        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=connector,
            headers=headers,
            max_line_size=131072,
            max_field_size=131072,
        ) as session:
            baseline = await _fetch(
                session, origin + "/.wellripper-probe-nonexistent-404")
            for idx, path in enumerate(candidates[:_MAX_HINT_PROBES]):
                if idx > 0 and delay > 0:
                    await asyncio.sleep(delay)
                if not path.startswith("/") or path.startswith("//"):
                    continue
                url = origin + path
                if not self._is_in_scope_url(url):
                    continue
                got = await _fetch(session, url)
                if got is None:
                    continue
                status, digest = got
                if status not in (200, 401, 403):
                    continue
                if baseline is not None and got == baseline:
                    continue  # SPA shell / soft-404: not real surface
                verified.append(path)
        return verified

    def _discover_wrappers_and_scripts(
            self, all_files: list,
    ) -> Tuple[Dict[str, Dict[str, Any]], List[Tuple[str, str, str]],
               List[str]]:
        """Pre-pass: wrapper definitions + bounded bundle discovery.

        Cold SPA/lab discovery fails when bundles are referenced by
        the index/lab page but never entered the downloaded surface
        (crawl filtering, depth, seeded page only), and when the
        request shape lives in a generic external script while the
        literal endpoint lives in an inline handler. Fetching
        same-origin script srcs (bounded count/size, scope-checked)
        and joining wrapper definitions with call sites closes both.
        Lazy chunks named by fetched/downloaded bundles -- dynamic
        import(), webpack runtime chunk-filename maps, Vite
        mapDeps -- get the remaining fetch budget over bounded
        rounds; referenced source maps are followed (their original
        sources carry renamed-away surface); bundle-hinted
        well-known paths are probe-verified against a soft-404
        baseline. Returns (wrappers, fetched, verified_hints) where
        fetched entries ending in .map are source-map documents.
        """
        wrappers: Dict[str, Dict[str, Any]] = {}
        fetched: List[Tuple[str, str, str]] = []
        downloaded_urls = {
            (getattr(fr, "url", "") or "").split("#", 1)[0]
            for fr in all_files if getattr(fr, "url", "")
        }
        script_srcs: List[str] = []
        js_texts: List[Tuple[str, str]] = []  # (url, text) for chunk scan
        for file_result in all_files[:64]:
            kind = self._classify_file_kind(file_result)
            if kind not in ("html", "js"):
                continue
            try:
                with open(file_result.local_path, "r",
                          encoding="utf-8", errors="ignore") as f:
                    content = f.read(
                        _MAX_JS_READ_BYTES if kind == "js" else 1_000_000)
            except (OSError, IOError):
                continue
            file_url = getattr(file_result, "url", "") or ""
            if kind == "html":
                for src in self._collect_script_srcs(content, file_url):
                    if src not in downloaded_urls and src not in script_srcs:
                        script_srcs.append(src)
                # Inline scripts may define wrappers too.
                for sm in re.finditer(
                        r"<script\b[^>]*>(.*?)</script>", content,
                        re.IGNORECASE | re.DOTALL):
                    if sm.group(1).strip():
                        wrappers.update(extract_js_wrappers(sm.group(1)))
            else:
                wrappers.update(extract_js_wrappers(content))
                js_texts.append((file_url, content))

        def _script_priority(url: str) -> int:
            # App bundles carry routes; polyfills/vendor/runtime do not.
            name = os.path.basename(urlparse(url).path).lower()
            if any(t in name for t in ("polyfill", "vendor", "runtime",
                                       "framework", "styles")):
                return 2
            if any(t in name for t in ("main", "app", "index", "bundle")):
                return 0
            return 1

        script_srcs.sort(key=_script_priority)
        scripts_fetched = 0
        if self._fetch_discovered_enabled and script_srcs:
            try:
                got = self._run_coro_sync(
                    self._fetch_scripts_async(script_srcs[:_MAX_SCRIPT_FETCH]))
            except Exception as exc:
                self._log(f"Script bundle fetch error: {exc}")
                got = []
            for url, text in got:
                fetched.append((url, text, os.path.basename(urlparse(url).path)))
                wrappers.update(extract_js_wrappers(text))
                js_texts.append((url, text))
            scripts_fetched = len(got)
            if fetched:
                self._log(
                    f"Fetched {len(fetched)} same-origin script bundle(s) "
                    "for route extraction")

        # Lazy chunks: dynamic import / webpack chunk map / Vite
        # mapDeps inside known bundles, bounded rounds so chunks of
        # chunks are reached without unbounded crawling.
        if self._fetch_discovered_enabled:
            chunk_scanned = 0  # js_texts already mined for chunk refs
            for _round in range(_MAX_CHUNK_ROUNDS):
                remaining = _MAX_SCRIPT_FETCH - scripts_fetched
                if remaining <= 0:
                    break
                chunk_srcs: List[str] = []
                known = downloaded_urls | {u for u, _t, _s in fetched}
                new_texts = js_texts[chunk_scanned:]
                chunk_scanned = len(js_texts)
                for base_url, text in new_texts:
                    if not base_url:
                        continue
                    for ref in extract_chunk_refs(text):
                        resolved = urljoin(base_url, ref)
                        norm = resolved.split("#", 1)[0]
                        if norm in known or norm in chunk_srcs:
                            continue
                        if not self._is_in_scope_url(norm):
                            continue
                        chunk_srcs.append(norm)
                        if len(chunk_srcs) >= remaining:
                            break
                    if len(chunk_srcs) >= remaining:
                        break
                if not chunk_srcs:
                    break
                try:
                    got = self._run_coro_sync(
                        self._fetch_scripts_async(
                            chunk_srcs, max_count=remaining))
                except Exception as exc:
                    self._log(f"Lazy chunk fetch error: {exc}")
                    break
                if not got:
                    break
                scripts_fetched += len(got)
                for url, text in got:
                    fetched.append(
                        (url, text, os.path.basename(urlparse(url).path)))
                    wrappers.update(extract_js_wrappers(text))
                    js_texts.append((url, text))
                self._log(
                    f"Fetched {len(got)} lazy chunk(s) for route extraction")

        # Source maps referenced by known bundles (external + inline):
        # original sources carry routes/API calls minification renamed.
        if self._fetch_discovered_enabled:
            map_srcs: List[str] = []
            known = downloaded_urls | {u for u, _t, _s in fetched}
            for base_url, text in js_texts:
                refs, inline = extract_source_map_refs(text)
                for doc in inline:
                    fetched.append((base_url, doc, "inline.js.map"))
                if not base_url:
                    continue
                for ref in refs:
                    resolved = urljoin(base_url, ref)
                    norm = resolved.split("#", 1)[0]
                    if norm in known or norm in map_srcs:
                        continue
                    if not self._is_in_scope_url(norm):
                        continue
                    map_srcs.append(norm)
                    if len(map_srcs) >= _MAX_MAP_FETCH:
                        break
                if len(map_srcs) >= _MAX_MAP_FETCH:
                    break
            if map_srcs:
                try:
                    got = self._run_coro_sync(
                        self._fetch_scripts_async(
                            map_srcs, max_count=_MAX_MAP_FETCH,
                            max_bytes=_MAX_MAP_BYTES,
                            content_types=(
                                "json", "javascript", "ecmascript",
                                "text/plain", "application/octet-stream")))
                except Exception as exc:
                    self._log(f"Source map fetch error: {exc}")
                    got = []
                for url, text in got:
                    source = os.path.basename(urlparse(url).path)
                    if not source.endswith(".map"):
                        source += ".map"
                    fetched.append((url, text, source))
                if got:
                    self._log(
                        f"Fetched {len(got)} source map(s) "
                        "for route extraction")

        # Well-known paths hinted by bundles, probe-verified so SPA
        # soft-404 shells do not become phantom endpoints.
        verified_hints: List[str] = []
        if self._fetch_discovered_enabled and js_texts:
            candidates: List[str] = []
            for _url, text in js_texts:
                for cand in well_known_candidates(text):
                    if cand not in candidates:
                        candidates.append(cand)
            candidates = candidates[:_MAX_HINT_PROBES]
            if candidates:
                try:
                    verified_hints = self._run_coro_sync(
                        self._probe_hint_candidates_async(candidates))
                except Exception as exc:
                    self._log(f"Well-known hint probe error: {exc}")
                    verified_hints = []
                if verified_hints:
                    self._log(
                        f"Verified {len(verified_hints)} bundle-hinted "
                        "well-known path(s)")
        return wrappers, fetched, verified_hints


    def _discover_dynamic_templates(self, endpoints, record_fn, wrappers,
                                    html_texts, js_texts) -> int:
        """Fetch data-driven JS templates and attach their parameters.

        Template-driven apps build template URLs by concatenation
        (``"/app/templates/" + module + "/" + tpl + ".js"``) where
        the fragments come from a JSON feed the page loads. Neither
        the templates nor the parameters inside them
        (``url + "?id=" + el.value``) are reachable by link crawling.
        Generic recovery: learn the literal prefix + suffix shape
        from JS, fetch same-origin JSON feeds referenced by page
        handlers/fetch literals, pair path fragments structurally
        (a fragment value nested under an object that also carries a
        single-segment value), probe the bounded candidate set, and
        attach extracted template parameters to discovered endpoints
        sharing a distinctive path segment with the template URL.
        Feed values are used only as URL fragments, never as
        semantic labels. Returns templates fetched.
        """
        prefixes: List[str] = []
        for _url, text in js_texts:
            if ".html" not in text and ".js" not in text:
                continue
            for m in re.finditer(
                    r"""['"`](/(?:[A-Za-z0-9_.\-]+/)+)['"`]\s*\+""", text):
                prefix = m.group(1)
                if prefix not in prefixes and (
                        "template" in prefix.lower()
                        or prefix.count("/") >= 3):
                    prefixes.append(prefix)
        prefixes = prefixes[:4]
        if not prefixes or not endpoints:
            return 0

        target_url = getattr(self._settings, "url", "") or ""
        feed_urls: List[str] = []
        for page_url, text in list(html_texts) + list(js_texts):
            for m in re.finditer(
                    r"""(?:\(|,)\s*['"]([A-Za-z][A-Za-z0-9_.\-/]{1,60})['"]""",
                    text):
                token = m.group(1)
                low = token.lower()
                if low.endswith((".js", ".css", ".html", ".png", ".svg",
                                 ".ico", ".woff", ".woff2")):
                    continue
                if not any(k in low for k in
                           ("json", "feed", "data", "endpoint")) \
                        and "/" in token:
                    continue
                resolved = urljoin(page_url or target_url, token)
                if resolved.startswith(("http://", "https://")) \
                        and self._is_in_scope_url(resolved) \
                        and resolved not in feed_urls:
                    feed_urls.append(resolved)
            if len(feed_urls) >= 6:
                break
        if not feed_urls:
            return 0
        try:
            feeds = self._run_coro_sync(self._fetch_scripts_async(
                feed_urls[:6], max_count=6, max_bytes=2_000_000,
                content_types=("json", "text/plain", "text/html")))
        except Exception as exc:
            self._log(f"Template feed fetch error: {exc}")
            return 0

        seg_re = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]{2,60}$")
        frag_re = re.compile(
            r"^[A-Za-z][A-Za-z0-9_\-]*(?:/[A-Za-z][A-Za-z0-9_\-]*)+$")
        pairs: Set[Tuple[str, str]] = set()
        frags: Set[str] = set()

        def _walk(node, inherited_segs, depth=0):
            if depth > 6 or len(pairs) > 400:
                return
            if isinstance(node, dict):
                own_segs = [v for v in node.values()
                            if isinstance(v, str) and seg_re.match(v)]
                # Inherited (parent) segments name the module that
                # owns the template; the child dict's own short
                # values (LEVEL_1, GET, HTTP) must not crowd them
                # out of the pairing cap. Longest first.
                segs = sorted(inherited_segs + own_segs,
                              key=len, reverse=True)
                for v in node.values():
                    if isinstance(v, str) and frag_re.match(v):
                        frags.add(v)
                        for seg in segs[:6]:
                            pairs.add((seg, v))
                    else:
                        _walk(v, segs, depth + 1)
            elif isinstance(node, list):
                for item in node[:300]:
                    _walk(item, inherited_segs, depth + 1)

        feed_docs = []
        for _feed_url, feed_text in feeds:
            try:
                doc = json.loads(feed_text)
            except (json.JSONDecodeError, ValueError):
                continue
            feed_docs.append(doc)
            _walk(doc, [])

        # Level endpoints built in JS as prefix + module + "/" +
        # level, with (module, level, protocol) triples in the
        # feed, are invisible to link crawling and sitemaps (the
        # WebSocket variant especially: its prefix carries a /ws/
        # segment and the URL is never linked). Recover them
        # structurally: JS string-concat builders with two variable
        # slots, feed dicts carrying a level token + transport
        # token under a named parent. Feed labels beyond transport
        # are never used.
        builder_prefixes: List[str] = []
        for _url, text in js_texts:
            for m in re.finditer(
                    r"""['"`](/(?:[A-Za-z0-9_.\-]+/)+)['"`]\s*\+"""
                    r"""\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\+"""
                    r"""\s*['"`]/['"`]\s*\+""", text):
                prefix = m.group(1)
                if "template" in prefix.lower():
                    continue
                if prefix not in builder_prefixes:
                    builder_prefixes.append(prefix)
        if builder_prefixes and feed_docs:
            ws_prefixes = [p for p in builder_prefixes
                           if "/ws/" in p.lower()]
            http_prefixes = sorted(
                (p for p in builder_prefixes if p not in ws_prefixes),
                key=len)
            triples: Set[Tuple[str, str, str]] = set()

            def _walk_triples(node, inherited_name, depth=0):
                if depth > 6 or len(triples) > 400:
                    return
                if isinstance(node, dict):
                    values = [v for v in node.values()
                              if isinstance(v, str)]
                    level = next(
                        (v for v in values
                         if re.fullmatch(r"LEVEL_\d+", v)), "")
                    proto = next(
                        (v.upper() for v in values
                         if v.upper() in ("WS", "WSS", "HTTP",
                                          "HTTPS")), "")
                    if level and proto and inherited_name:
                        triples.add((inherited_name, level, proto))
                    own_name = inherited_name
                    for v in values:
                        if seg_re.match(v) and len(v) >= 5 and not \
                                re.fullmatch(
                                    r"LEVEL_\d+|UNSECURE|SECURE|GET|"
                                    r"POST|PUT|DELETE|PATCH|HTTP|"
                                    r"HTTPS|WS|WSS", v):
                            if not own_name or len(v) > len(own_name):
                                own_name = v
                    for v in node.values():
                        _walk_triples(v, own_name, depth + 1)
                elif isinstance(node, list):
                    for item in node[:300]:
                        _walk_triples(item, inherited_name, depth + 1)

            for doc in feed_docs:
                _walk_triples(doc, "")
            synthesized = 0
            for module, level, proto in sorted(triples):
                if proto in ("WS", "WSS") and ws_prefixes:
                    prefix = ws_prefixes[0]
                elif http_prefixes:
                    prefix = http_prefixes[0]
                elif ws_prefixes:
                    prefix = ws_prefixes[0]
                else:
                    continue
                record_fn(
                    f"{prefix}{module}/{level}",
                    "feed_js_url_builder",
                    method="GET",
                    protocol=("websocket" if proto in ("WS", "WSS")
                              else ""),
                )
                synthesized += 1
            if synthesized:
                self._log(
                    f"Feed+JS-builder level endpoints synthesized: "
                    f"{synthesized}")
        if not frags:
            return 0

        origin = ""
        parsed_target = urlparse(target_url)
        if parsed_target.scheme and parsed_target.netloc:
            origin = f"{parsed_target.scheme}://{parsed_target.netloc}"
        candidates: List[str] = []
        for prefix in prefixes:
            # Longest segment first: module names outrank level /
            # variant / method tokens under the probe cap.
            for seg, frag in sorted(
                    pairs, key=lambda p: (-len(p[0]), p[0], p[1])):
                for ext in (".js", ".html"):
                    cand = f"{origin}{prefix}{seg}/{frag}{ext}"
                    if cand not in candidates:
                        candidates.append(cand)
            for frag in sorted(frags):
                for ext in (".js", ".html"):
                    cand = f"{origin}{prefix}{frag}{ext}"
                    if cand not in candidates:
                        candidates.append(cand)
        candidates = [c for c in candidates
                      if self._is_in_scope_url(c)][:220]
        if not candidates:
            return 0
        try:
            fetched = self._run_coro_sync(self._fetch_scripts_async(
                candidates, max_count=len(candidates),
                max_bytes=512_000,
                content_types=("javascript", "ecmascript", "text/plain",
                               "text/html", "application/octet-stream")))
        except Exception as exc:
            self._log(f"Dynamic template fetch error: {exc}")
            return 0

        # Distinctive endpoint path segments for association. A
        # segment present on most endpoints is the context path
        # (/VulnerableApp/...), not a module name: associating on
        # it would attach every template to every endpoint.
        endpoint_segments: Dict[str, List[str]] = {}
        for path in endpoints:
            for seg in urlparse(path).path.split("/"):
                if len(seg) >= 5 and not re.fullmatch(
                        r"LEVEL_\d+|templates?|common|static", seg,
                        re.IGNORECASE):
                    endpoint_segments.setdefault(seg, []).append(path)
        freq_cap = max(20, len(endpoints) // 4)
        endpoint_segments = {
            seg: paths for seg, paths in endpoint_segments.items()
            if len(paths) <= freq_cap}

        defaults_by_template: Dict[str, Dict[str, str]] = {}
        requests_by_template: Dict[str, List[Dict[str, Any]]] = {}
        fetched_count = 0
        for tpl_url, tpl_text in fetched:
            path = urlparse(tpl_url).path
            if path.endswith(".html"):
                if "<" not in tpl_text:
                    continue
                defaults: Dict[str, str] = {}
                for sm in re.finditer(
                        r"<(?:select|input)\b[^>]*\bname\s*=\s*"
                        r"['\"]([A-Za-z_][A-Za-z0-9_.\-]*)['\"][^>]*>"
                        r"(?:\s*<option\b[^>]*\bvalue\s*=\s*"
                        r"['\"]([^'\"]*)['\"])?",
                        tpl_text, re.IGNORECASE):
                    if sm.group(2):
                        defaults[sm.group(1)] = sm.group(2)
                base = path.rsplit(".", 1)[0]
                defaults_by_template[base] = defaults
                fetched_count += 1
            elif path.endswith(".js"):
                reqs = extract_js_template_requests(tpl_text, wrappers)
                if reqs:
                    requests_by_template[path] = reqs
                    fetched_count += 1

        attached = 0
        for tpl_path, reqs in requests_by_template.items():
            tpl_segs = [s for s in tpl_path.split("/")
                        if s in endpoint_segments]
            if not tpl_segs:
                continue
            defaults = defaults_by_template.get(
                tpl_path.rsplit(".", 1)[0], {})
            for seg in tpl_segs:
                for ep_path in endpoint_segments[seg]:
                    for req in reqs:
                        values = dict(req.get("param_values") or {})
                        for pname in req.get("params") or []:
                            if pname in defaults:
                                values.setdefault(pname, defaults[pname])
                        record_fn(
                            ep_path, "js_template",
                            method=req.get("method", "GET"),
                            params=list(req.get("params") or []) or None,
                            param_source="js_template",
                            content_type=req.get("content_type", ""),
                            param_values=values or None,
                            xml_elements=req.get("xml_elements") or None,
                        )
                        attached += 1
        if fetched_count:
            self._log(
                f"Dynamic templates: {fetched_count} fetched, "
                f"template parameters attached to {attached} "
                f"endpoint record(s)")
        return fetched_count

    def _execute_lab_starts(self, endpoints, record_fn, graphql_ops,
                            base_urls, wrappers) -> Set[str]:
        """Execute discovered lab-start flows; crawl returned lab origins."""
        candidates = []
        for key, info in endpoints.items():
            full_u = info.get("full_url", "") or ""
            if not full_u.startswith(("http://", "https://")):
                continue
            path = urlparse(full_u).path or ""
            if not _LAB_START_PATH_RE.search(path):
                continue
            if _DESTRUCTIVE_PATH_RE.search(path):
                continue
            if "{" in path or "}" in path:
                continue  # unsubstituted template, no concrete lab name
            methods = [m for m in sorted(info.get("methods") or [])
                       if m in ("GET", "POST")]
            if not methods:
                methods = ["GET"]
            # Prefer the method the JS actually used; POST starts carry
            # literal params (lab name) + CSRF header from the wrapper.
            method = "POST" if "POST" in methods and (
                info.get("param_values") or info.get("csrf_header")) \
                else methods[0]
            if any(c[1] == full_u and c[2] == method for c in candidates):
                continue
            candidates.append((key, full_u, method, info))
            if len(candidates) >= _MAX_LAB_STARTS:
                break
        if not candidates:
            return set()
        return self._run_coro_sync(self._execute_lab_starts_async(
            candidates, record_fn, graphql_ops, base_urls, wrappers))

    def _csrf_headers_for(self, info) -> Dict[str, str]:
        """CSRF header from the csrftoken cookie, as the JS would send."""
        headers = self._build_headers()
        cookie = headers.get("Cookie", "") or ""
        token = ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith(("csrftoken=", "csrf_token=", "_csrf=")):
                token = part.split("=", 1)[1]
                break
        if not token:
            return {}
        return {info.get("csrf_header") or "X-CSRFToken": token}

    async def _execute_lab_starts_async(self, candidates, record_fn,
                                        graphql_ops, base_urls,
                                        wrappers) -> Set[str]:
        import aiohttp

        executed: Set[str] = set()
        target_url = getattr(self._settings, "url", "") or ""
        timeout_val = min(
            float(getattr(self._settings, "timeout", 10) or 10), 15.0)
        timeout = aiohttp.ClientTimeout(total=timeout_val)
        # Lab URLs are per-lab *.localhost hostnames (Host routing);
        # pin localhost names to loopback -- system DNS may wildcard
        # them off-box, leaking the manager session cookie.
        connector = lab_connector()
        base_headers = self._build_headers()
        proxy = self._get_proxy()
        delay = self._effective_delay()

        async with aiohttp.ClientSession(trust_env=True, 
            cookie_jar=aiohttp.CookieJar(unsafe=True),
                trace_configs=aiohttp_trace_configs(),
                timeout=timeout, connector=connector,
                headers=base_headers,
                max_line_size=131072, max_field_size=131072) as session:
            for key, full_u, method, info in candidates:
                executed.add(full_u.split("#", 1)[0])
                if delay > 0:
                    await asyncio.sleep(delay)
                req_headers = dict(self._csrf_headers_for(info))
                params = list(info.get("params") or [])
                values = dict(info.get("param_values") or {})
                body = {p: values.get(p, "test") for p in params}
                ctype = (info.get("content_types") or {}).get(method, "")
                lab_url = ""
                status = 0
                try:
                    if method == "POST":
                        if ctype == "json" or values:
                            cm = session.post(
                                full_u, json=body, headers=req_headers,
                                allow_redirects=False, proxy=proxy)
                        else:
                            cm = session.post(
                                full_u, data=body, headers=req_headers,
                                allow_redirects=False, proxy=proxy)
                    else:
                        cm = session.get(
                            full_u, headers=req_headers,
                            allow_redirects=False, proxy=proxy)
                    async with cm as resp:
                        status = resp.status
                        raw = await read_body_capped(resp, 262_144)
                        location = resp.headers.get("Location", "") or ""
                        if location:
                            lab_url = urljoin(full_u, location)
                        if not lab_url and raw:
                            try:
                                payload = json.loads(
                                    raw.decode("utf-8", errors="ignore"))
                            except (json.JSONDecodeError, ValueError):
                                payload = None
                            found = _extract_lab_url(payload)
                            if found:
                                lab_url = urljoin(full_u, found)
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                    continue
                if status:
                    info["lab_status"] = status
                if not lab_url or status >= 400:
                    if status:
                        self._log(
                            f"Lab start {method} {urlparse(full_u).path} "
                            f"-> HTTP {status} (no lab URL followed)")
                    continue
                if not _lab_url_allowed(lab_url, target_url):
                    self._log(
                        f"Lab start returned out-of-scope URL, not "
                        f"followed: {lab_url[:120]}")
                    continue
                parsed_lab = urlparse(lab_url)
                lab_origin = f"{parsed_lab.scheme}://{parsed_lab.netloc}"
                info["lab_url"] = lab_url
                info["lab_origin"] = lab_origin
                self._lab_origins.add(parsed_lab.netloc.lower())
                self._log(
                    f"Lab start {method} {urlparse(full_u).path} -> "
                    f"{lab_url} (crawling lab surface bounded)")
                await self._crawl_lab_origin(
                    session, lab_url, record_fn, graphql_ops, base_urls,
                    wrappers, proxy)
        return executed

    async def _crawl_lab_origin(self, session, lab_url, record_fn,
                                graphql_ops, base_urls, wrappers,
                                proxy) -> None:
        """Bounded BFS of a lab origin: pages, forms, JS requests."""
        import aiohttp

        parsed_root = urlparse(lab_url)
        lab_netloc = parsed_root.netloc.lower()
        target_netloc = (urlparse(
            getattr(self._settings, "url", "") or "").netloc or "").lower()
        delay = self._effective_delay()

        def lab_record(key, source, **kw):
            # Cross-origin lab endpoints keep their full URL as key so
            # they never collide with manager-origin paths.
            full = kw.get("full_url") or ""
            if not full and key.startswith("/"):
                full = f"{parsed_root.scheme}://{parsed_root.netloc}{key}"
                kw["full_url"] = full
            if full and urlparse(full).netloc.lower() == lab_netloc \
                    and lab_netloc != target_netloc \
                    and not key.startswith(("http://", "https://")):
                key = full
            kw["via_lab_start"] = True
            record_fn(key, source, **kw)

        queue: List[str] = [lab_url]
        seen: Set[str] = set()
        script_budget = 4
        while queue and len(seen) < _MAX_LAB_PAGES:
            page_url = queue.pop(0)
            norm = page_url.split("#", 1)[0]
            if norm in seen:
                continue
            seen.add(norm)
            if _DESTRUCTIVE_PATH_RE.search(urlparse(norm).path or ""):
                continue
            if delay > 0:
                await asyncio.sleep(delay)
            try:
                async with session.get(
                        norm, allow_redirects=True, proxy=proxy) as resp:
                    if resp.status != 200:
                        continue
                    final_url = str(resp.url)
                    if urlparse(final_url).netloc.lower() != lab_netloc:
                        continue
                    ct = (resp.headers.get("Content-Type", "") or "").lower()
                    raw = await read_body_capped(resp, 1_000_000)
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                continue
            text = raw.decode("utf-8", errors="ignore")
            if "javascript" in ct or norm.split("?")[0].endswith(
                    (".js", ".mjs")):
                self._extract_from_js_text(
                    text, "lab:start", lab_record, graphql_ops, base_urls,
                    wrappers)
                continue
            if "html" not in ct and "<html" not in text[:2000].lower() \
                    and "<form" not in text.lower():
                continue
            self._extract_from_html_content(
                text, final_url, "lab:start", lab_netloc, lab_record,
                graphql_ops, base_urls, wrappers)
            # Queue same-lab navigation: links, JS location assignments,
            # form actions (GET renders the form page), script bundles.
            next_urls: List[str] = []
            for m in re.finditer(
                    r"""(?:href|action)\s*=\s*['"]([^'"]+)['"]""", text):
                next_urls.append(m.group(1))
            for m in re.finditer(
                    r"""(?:window\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""",
                    text):
                next_urls.append(m.group(1))
            for raw_next in next_urls:
                if raw_next.startswith(("javascript:", "mailto:", "#",
                                        "data:")):
                    continue
                resolved = urljoin(final_url, raw_next).split("#", 1)[0]
                rp = urlparse(resolved)
                if rp.netloc.lower() != lab_netloc:
                    continue
                if _DESTRUCTIVE_PATH_RE.search(rp.path or ""):
                    continue
                path_l = (rp.path or "").lower()
                if path_l.endswith((".js", ".mjs")):
                    if script_budget <= 0:
                        continue
                    script_budget -= 1
                elif path_l.endswith(_STATIC_ASSET_EXTS):
                    continue
                if resolved not in seen and resolved not in queue:
                    queue.append(resolved)
            for src in self._collect_script_srcs(text, final_url):
                if urlparse(src).netloc.lower() != lab_netloc:
                    continue
                if script_budget <= 0:
                    break
                if src not in seen and src not in queue:
                    script_budget -= 1
                    queue.append(src)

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
            content_type: str = "",
            csrf_header: str = "",
            param_values: Optional[Dict[str, str]] = None,
            page_url: str = "",
            via_lab_start: bool = False,
            xml_elements: Optional[List[str]] = None,
        ) -> None:
            key = _sanitize_endpoint_path(key)
            if not key:
                return
            if full_url and "${" in full_url:
                full_url = _sanitize_endpoint_path(full_url) or None
            # Base-path containment at the single recording choke
            # point: JS/OpenAPI/route strings that resolve to the
            # origin root outside the declared mount are not target
            # surface (vendored-bundle noise like /pet/addPet under
            # an /app/ mount) and must not be probed or reported.
            # Lab-start origins are exempt: they were returned by an
            # in-scope flow.
            _prefixes = self._scope_prefixes()
            if _prefixes and not via_lab_start:
                _cand = full_url or self._resolve_full_url(key)
                _parsed_cand = urlparse(_cand or "")
                _target_netloc = urlparse(
                    getattr(self._settings, "url", "") or ""
                ).netloc.lower()
                if (_parsed_cand.scheme.lower() in ("http", "https")
                        and _parsed_cand.netloc.lower() == _target_netloc):
                    from ..scope_path import path_in_scope
                    if not path_in_scope(
                            _parsed_cand.path or "/", _prefixes):
                        return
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
                    "content_types": {},
                    "csrf_header": "",
                    "param_values": {},
                    "page_url": "",
                    "via_lab_start": False,
                    "lab_url": "",
                    "lab_origin": "",
                    "lab_status": 0,
                    "xml_elements": [],
                }
            elif full_url and (not endpoints[key]["full_url"].startswith(("http://", "https://", "ws://", "wss://"))):
                endpoints[key]["full_url"] = full_url
            entry = endpoints[key]
            if csrf_header and not entry.get("csrf_header"):
                entry["csrf_header"] = csrf_header
            if param_values:
                for pk, pv in param_values.items():
                    entry.setdefault("param_values", {}).setdefault(pk, pv)
            if page_url and not entry.get("page_url"):
                entry["page_url"] = page_url
            if via_lab_start:
                entry["via_lab_start"] = True
            if xml_elements and not entry.get("xml_elements"):
                entry["xml_elements"] = list(xml_elements)
            if protocol and not entry["protocol"]:
                entry["protocol"] = protocol
            if grpc_service and not entry["grpc_service"]:
                entry["grpc_service"] = grpc_service
            if grpc_method and not entry["grpc_method"]:
                entry["grpc_method"] = grpc_method
            if method and method != "UNKNOWN":
                entry["methods"].add(method)
            if content_type and method:
                # Explicit body encoding wins over a guessed/query one.
                prev = entry["content_types"].get(method, "")
                if not prev or prev == "query":
                    entry["content_types"][method] = content_type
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

        # Wrapper definitions + bounded same-origin script-bundle
        # fetch (cold SPA/lab surface), before extraction so inline
        # handlers can join with external lab-manager definitions.
        (js_wrappers, fetched_scripts,
         verified_hints) = self._discover_wrappers_and_scripts(all_files)
        self._script_texts = [text for _u, text, _s in fetched_scripts]
        for _fr in all_files:
            if self._classify_file_kind(_fr) == "js":
                try:
                    with open(_fr.local_path, "r", encoding="utf-8",
                              errors="ignore") as _fh:
                        self._script_texts.append(
                            _fh.read(_MAX_JS_READ_BYTES))
                except (OSError, IOError):
                    continue

        _scan_bytes = 0
        for file_result in all_files:
            if _scan_bytes >= 20_000_000:
                self._log("Endpoint scan byte budget reached — skipping remaining files")
                break
            kind = self._classify_file_kind(file_result)
            try:
                with open(file_result.local_path, "r", encoding="utf-8", errors="ignore") as f:
                    # Framework bundles carry routes past 1MB.
                    content = f.read(
                        _MAX_MAP_BYTES if kind == "sourcemap"
                        else _MAX_JS_READ_BYTES if kind == "js"
                        else 1_000_000)
            except (OSError, IOError):
                continue

            _scan_bytes += len(content)
            source = os.path.basename(file_result.local_path)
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
                            for o_path, o_method, o_params, o_ctype in oa_eps:
                                _record_endpoint(
                                    o_path,
                                    source,
                                    method=o_method,
                                    params=o_params,
                                    param_source="openapi",
                                    content_type=o_ctype,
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
                for o_path, o_method, o_params, o_ctype in _extract_openapi_endpoints_from_yaml(content, target_netloc):
                    _record_endpoint(
                        o_path,
                        source,
                        method=o_method,
                        params=o_params,
                        param_source="openapi",
                        content_type=o_ctype,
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
                    js_wrappers,
                )
                continue

            if kind == "sourcemap":
                self._extract_from_source_map(
                    content, source, _record_endpoint,
                    graphql_ops, base_urls, js_wrappers)
                continue

            # JS / unknown text fallback
            self._extract_from_js_text(
                content, source, _record_endpoint, graphql_ops, base_urls,
                js_wrappers)

        # Crawled URLs are endpoints themselves. Error-status crawls:
        # 400 = required parameter missing, 405 = wrong verb (POST-only),
        # 401/403 = auth-gated, 500 = handler reached. Success crawls
        # with empty/tiny bodies (a bare handler that only answers
        # once its query parameter arrives) extract nothing from
        # content, so without recording the URL itself the endpoint
        # is invisible and template parameters can never attach to
        # it. 404 stays noise; static assets are not endpoints. The
        # fetch-and-parse phase below re-fetches error endpoints to
        # mine required parameter names and Allow verbs.
        for fr in (getattr(self._report, "files", None) or []):
            fr_status = int(getattr(fr, "status", 0) or 0)
            fr_url = (getattr(fr, "url", "") or "").split("#", 1)[0]
            if not fr_url or not (
                    200 <= fr_status < 300
                    or fr_status in (400, 401, 403, 405, 500)):
                continue
            _fr_path = urlparse(fr_url).path.lower()
            if _fr_path.endswith(_STATIC_ASSET_EXTS) or \
                    _fr_path.rsplit("/", 1)[-1] in (
                        "robots.txt", "sitemap.xml", "sitemap.html",
                        "favicon.ico"):
                continue
            if not fr_url.startswith(("http://", "https://")):
                continue
            if not self._is_in_scope_url(fr_url):
                continue
            pf_u = urlparse(fr_url)
            pk = pf_u.path or "/"
            if pf_u.query:
                pk = f"{pk}?{pf_u.query}"
            if target_netloc and pf_u.netloc and pf_u.netloc.lower() != target_netloc:
                pk = fr_url
            _record_endpoint(
                pk,
                f"crawl:http_{fr_status}",
                method="GET",
                full_url=fr_url,
            )

        # Script bundles fetched cold (script src / modulepreload /
        # lazy chunks / source maps) that never entered the
        # downloaded surface.
        for _script_url, script_text, script_source in fetched_scripts:
            if script_source.endswith(".map"):
                self._extract_from_source_map(
                    script_text, script_source, _record_endpoint,
                    graphql_ops, base_urls, js_wrappers)
            else:
                self._extract_from_js_text(
                    script_text, script_source, _record_endpoint,
                    graphql_ops, base_urls, js_wrappers)

        # Bundle-hinted well-known paths, probe-verified against a
        # soft-404 baseline during discovery.
        for hint_path in verified_hints:
            _record_endpoint(
                hint_path, "bundle_hint:verified", method="GET")

        # Data-driven JS templates: per-module scripts loaded from a
        # JSON feed carry the request parameters (url + "?id=" + ...)
        # that link crawling never sees. Fetch them bounded and
        # attach their parameters to segment-matching endpoints.
        if self._fetch_discovered_enabled and endpoints:
            try:
                _html_texts: List[Tuple[str, str]] = []
                _js_texts: List[Tuple[str, str]] = [
                    (u, t) for u, t, _s in fetched_scripts]
                for _fr in all_files:
                    _kind = self._classify_file_kind(_fr)
                    if _kind not in ("html", "js"):
                        continue
                    try:
                        with open(_fr.local_path, "r", encoding="utf-8",
                                  errors="ignore") as _fh:
                            _text = _fh.read(1_000_000)
                    except (OSError, IOError):
                        continue
                    if _kind == "html":
                        _html_texts.append(
                            (getattr(_fr, "url", "") or "", _text))
                    else:
                        _js_texts.append(
                            (getattr(_fr, "url", "") or "", _text))
                self._discover_dynamic_templates(
                    endpoints, _record_endpoint, js_wrappers,
                    _html_texts, _js_texts)
            except Exception as exc:
                self._log(f"Dynamic template discovery error: {exc}")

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

        # Lab-manager start flows: theory pages launch a separate lab
        # origin via JS (launchLab('x') -> fetch start-lab -> JSON
        # {url} -> window.open). Discovery alone records the start
        # endpoint; the vulnerable lab inputs live on the returned
        # origin and are never reached unless the flow is executed
        # (auth + CSRF header) and the lab surface crawled bounded.
        executed_starts: Set[str] = set()
        if self._fetch_discovered_enabled and endpoints:
            try:
                executed_starts = self._execute_lab_starts(
                    endpoints, _record_endpoint, graphql_ops, base_urls,
                    js_wrappers)
            except Exception as exc:
                self._log(f"Lab start flow error: {exc}")
        self._executed_lab_starts = executed_starts

        # Ingest discovered OpenAPI/Swagger specs into the endpoint set so
        # downstream scanners see the API surface on cold scans (bounded,
        # scope-checked; only bodies that parse as specs count).
        discovered_specs: List[str] = []
        spec_endpoint_count = 0
        if self._fetch_discovered_enabled or self._probe_common_paths_enabled:
            downloaded = {
                (getattr(fr, "url", "") or "").split("#", 1)[0]
                for fr in all_files if getattr(fr, "url", "")
            }
            for spec_url, spec_ops in self.ingest_discovered_specs(downloaded):
                discovered_specs.append(spec_url)
                spec_source = f"openapi:discovered:{urlparse(spec_url).path}"
                for o_path, o_method, o_params, o_ctype in spec_ops:
                    if spec_endpoint_count >= _MAX_SPEC_ENDPOINTS:
                        break
                    spec_endpoint_count += 1
                    _record_endpoint(
                        o_path,
                        spec_source,
                        method=o_method,
                        params=o_params,
                        param_source="openapi",
                        content_type=o_ctype,
                    )
            if discovered_specs:
                self._log(
                    f"Ingested {spec_endpoint_count} endpoints from "
                    f"{len(discovered_specs)} discovered OpenAPI spec(s)")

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
                # Never blindly GET destructive manager actions
                # (stop/delete/logout), DB-init/reset routes, or
                # re-execute a lab start.
                from .discovery import is_destructive_path
                if _DESTRUCTIVE_PATH_RE.search(urlparse(full_u).path or ""):
                    continue
                if is_destructive_path(full_u):
                    continue
                if full_u.split("#", 1)[0] in executed_starts:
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
            # Bound fetch candidates: sitemap-heavy sites yield thousands of
            # slug variants of one pattern; fetching each at rate-limit delay
            # never terminates (KAYAK 2027). Cap per normalized pattern + total.
            _pat_counts = {}
            _bounded = []
            for _cu in candidate_urls:
                _pp = urlparse(_cu).path or "/"
                _pat = re.sub(r"[^/]*\d[^/]*", "*", _pp)
                _pat = re.sub(r"/[A-Za-z0-9_-]{24,}(?=/|$)", "/*", _pat)
                if _pat_counts.get(_pat, 0) >= 3:
                    continue
                _pat_counts[_pat] = _pat_counts.get(_pat, 0) + 1
                _bounded.append(_cu)
                if len(_bounded) >= 60:
                    break
            if len(_bounded) < len(candidate_urls):
                self._log(f"Endpoint fetch candidates bounded {len(candidate_urls)} -> {len(_bounded)} (pattern cap)")
            candidate_urls = _bounded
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
                via_lab = pf_u.netloc.lower() in self._lab_origins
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
                    via_lab_start=via_lab,
                )
                for pname in (parsed_info.get("params") or []):
                    _record_endpoint(
                        fk,
                        "fetch:endpoint_parse",
                        full_url=fetched_url,
                        params=[pname],
                        param_source=f_psources.get(pname, "fetched"),
                        via_lab_start=via_lab,
                    )
                for verb in allow_verbs:
                    if verb not in ("OPTIONS", "HEAD"):
                        _record_endpoint(fk, "fetch:allow_header", method=verb, full_url=fetched_url)

                # Also register any distinct form actions and link query targets found inside the page
                for frm in f_forms:
                    fa = frm.get("action", "")
                    fp = frm.get("path", "")
                    if fp:
                        fa_lab = urlparse(fa).netloc.lower() in self._lab_origins
                        _record_endpoint(
                            fa if fa_lab else fp,
                            "fetch:form",
                            method=frm.get("method", "GET"),
                            full_url=fa if fa.startswith(("http://", "https://")) else None,
                            params=[fl["name"] for fl in frm.get("fields", []) if fl.get("name")],
                            param_source="form",
                            forms=[frm],
                            via_lab_start=fa_lab,
                        )
                for lp in f_links:
                    lp_u = lp.get("url", "")
                    lp_p = lp.get("path", "")
                    if lp_p:
                        lp_lab = urlparse(lp_u).netloc.lower() in self._lab_origins
                        _record_endpoint(
                            lp_u if lp_lab else lp_p,
                            "fetch:link",
                            method="GET",
                            full_url=lp_u if lp_u.startswith(("http://", "https://")) else None,
                            params=list((lp.get("params") or {}).keys()),
                            param_source="link_query",
                            link_params=[lp],
                            via_lab_start=lp_lab,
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
                    if qname:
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
                method_ctype = (info.get("content_types") or {}).get(method, "")
                if method_ctype:
                    ep_meta["content_type"] = method_ctype
                if info.get("csrf_header"):
                    ep_meta["csrf_header"] = info["csrf_header"]
                if info.get("param_values"):
                    ep_meta["param_values"] = dict(info["param_values"])
                if info.get("page_url"):
                    ep_meta["page_url"] = info["page_url"]
                if info.get("via_lab_start"):
                    ep_meta["via_lab_start"] = True
                if info.get("lab_url"):
                    ep_meta["lab_url"] = info["lab_url"]
                    ep_meta["lab_origin"] = info.get("lab_origin", "")
                if info.get("lab_status"):
                    ep_meta["lab_status"] = info["lab_status"]
                if info.get("xml_elements"):
                    ep_meta["xml_elements"] = list(info["xml_elements"])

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
            discovered_specs=discovered_specs,
            spec_endpoints_ingested=spec_endpoint_count,
        )
