"""Shared consumption of slice-5/6 discovery metadata.

EndpointScanner and PathScanner findings carry structured metadata
(params, param_sources, inferred_params, forms, link_params, json_keys,
allowed_methods, status_code). Interaction scanners (access, business
logic) must consume that metadata instead of only looking at raw URLs,
otherwise discovered endpoints are never actually exercised.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import quote, urljoin, urlparse

# GET routes that mutate/reset server state by design (DB init/seed/
# reset). Probing them as if they were read-only endpoints destroys
# test accounts and data later scanners depend on -- never fetch or
# burst them during discovery/exposure/rate-limit checks.
DESTRUCTIVE_PATH_RE = re.compile(
    r"/(?:createdb|create[-_]db|db[-_]init|init[-_]db|seed[-_]db|"
    r"populate[-_]db|reset[-_]db|drop[-_]db|wipe[-_]db|truncate|"
    r"factory[-_]reset|start[-_]over)(?:/|$)",
    re.IGNORECASE,
)



# Param sources that describe real inputs. "json_response" keys are
# response fields, not inputs, and must not be fuzzed as parameters.
INPUT_PARAM_SOURCES = frozenset({
    "form", "link_query", "url_query", "url_template", "inferred",
    "captured", "captured_request", "network_capture", "openapi",
    "fetched", "probe", "js_request", "js_form",
})


# Session-ending / destructive actions are never replayed by
# interaction scanners: GETting /logout/ kills the operator session
# for every later target, and stop/delete are state-changing.
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|signout|sign-out|log-out|stop|delete|destroy|"
    r"remove|terminate|shutdown|start[-_]over)(?:[/_\-.]|$)|(?:^|/)difficulty(?:/|$)", re.IGNORECASE)


def is_destructive_path(url_or_path: str) -> bool:
    """True for logout/stop/delete actions and DB-init/reset routes.

    Both classes mutate server/session state on a bare GET and must
    never be replayed by discovery or interaction scanners.
    """
    path = urlparse(url_or_path or "").path or (url_or_path or "")
    return bool(DESTRUCTIVE_PATH_RE.search(path)
                or _DESTRUCTIVE_PATH_RE.search(path))

# Templated cart/basket endpoints (e.g. /rest/basket/{id},
# /api/BasketItems/{id}, /cart/items/:itemId) were dropped by every
# consumer because of the "{" skip, so stateful cart checks never saw
# the very endpoints they need. They are kept only on explicit opt-in
# (business lane): the template must be instantiated with the test
# account's OWN cart/item id before any request is sent -- never with
# a guessed id, which could touch another user's cart.
_TEMPLATE_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}|:([A-Za-z_][A-Za-z0-9_]*)")
_CART_SEGMENTS = frozenset({
    "cart", "carts", "basket", "baskets", "basketitems", "cartitems",
    "basketitem", "cartitem", "checkout",
})


def template_params(url_or_path: str) -> List[str]:
    """Path-template parameter names ({id} or :id segments), in order."""
    path = urlparse(url_or_path or "").path or (url_or_path or "")
    names: List[str] = []
    for seg in path.split("/"):
        m = _TEMPLATE_RE.fullmatch(seg)
        if m:
            names.append(m.group(1) or m.group(2))
    return names


def is_templated_cart_path(url_or_path: str) -> bool:
    """True for a templated path under a cart/basket/checkout segment."""
    path = urlparse(url_or_path or "").path or (url_or_path or "")
    if "${" in path or not template_params(path):
        return False
    segs = [seg.lower().replace("-", "").replace("_", "")
            for seg in path.split("/") if seg]
    return any(seg in _CART_SEGMENTS for seg in segs)


def instantiate_template(url: str, values) -> str:
    """Substitute template params with safely quoted scalar values.

    ``values`` is a dict by param name or a scalar for a single-param
    template. Raises ValueError on a missing value or a value that is
    not a plain id token (slashes, traversal, braces, whitespace) --
    instantiation must never change the path shape.
    """
    names = template_params(url)
    if not names:
        return url
    if not isinstance(values, dict):
        values = {names[0]: values} if len(names) == 1 else {}
    out = url
    for name in names:
        if name not in values or values[name] is None:
            raise ValueError(f"missing template value: {name}")
        raw = str(values[name]).strip()
        if not raw or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~-]*", raw) \
                or raw in (".", ".."):
            raise ValueError(f"unsafe template value for {name}: {raw!r}")
        quoted = quote(raw, safe="")
        out = out.replace("{" + name + "}", quoted)
        out = re.sub(r"(?<=/):" + re.escape(name) + r"(?=/|$)", quoted, out)
    if "{" in out or template_params(out):
        raise ValueError("unresolved template parameter")
    return out


def _clean_str_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(v) for v in value if isinstance(v, str) and v.strip()]


def iter_discovered(recon: Any, target_url: str = "",
                    include_templated_cart: bool = False) -> List[Dict[str, Any]]:
    """Yield normalized discovered-endpoint dicts from recon findings.

    Each dict: url, path, method, params, param_sources, inferred_params,
    forms, link_params, json_keys, allowed_methods, status_code, category.
    """
    out: List[Dict[str, Any]] = []
    if not recon or not hasattr(recon, "scan_results"):
        return out
    for sr in recon.scan_results or []:
        for f in getattr(sr, "findings", []) or []:
            category = getattr(f, "category", "")
            if category not in ("endpoints", "paths"):
                continue
            meta = f.metadata if isinstance(getattr(f, "metadata", None), dict) else {}
            if meta.get("type") == "graphql_operation":
                continue
            cand = (
                getattr(f, "url", "")
                or meta.get("full_url", "")
                or (f.title if isinstance(getattr(f, "title", ""), str)
                    and f.title.startswith(("http://", "https://", "/")) else "")
            )
            if not cand or "${" in cand:
                continue
            templated = bool(template_params(cand))
            # Brace templates were always dropped (consumers cannot
            # instantiate them); colon templates (:id) historically
            # pass through and consumers such as cold_proof probe
            # them, so only brace templates need the cart opt-in.
            if "{" in cand and not (include_templated_cart
                                    and is_templated_cart_path(cand)):
                continue
            if is_destructive_path(cand):
                continue  # never hand DB-init/reset routes to probers
            if cand.startswith("/") and target_url:
                cand = urljoin(target_url, cand)
            parsed = urlparse(cand)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                continue
            if _DESTRUCTIVE_PATH_RE.search(parsed.path or ""):
                continue
            param_sources = meta.get("param_sources")
            if not isinstance(param_sources, dict):
                param_sources = {}
            out.append({
                "url": cand,
                "path": parsed.path or "/",
                "method": str(meta.get("method", "GET") or "GET").upper(),
                "params": _clean_str_list(meta.get("params")),
                "param_sources": {str(k): str(v) for k, v in param_sources.items()},
                "inferred_params": _clean_str_list(meta.get("inferred_params")),
                "forms": [x for x in (meta.get("forms") or []) if isinstance(x, dict)],
                "link_params": [x for x in (meta.get("link_params") or []) if isinstance(x, dict)],
                "json_keys": _clean_str_list(meta.get("json_keys")),
                "allowed_methods": [m.upper() for m in _clean_str_list(meta.get("allowed_methods"))],
                "content_type": str(meta.get("content_type", "") or "").lower(),
                "status_code": meta.get("status_code"),
                "client_route": bool(meta.get("client_route")),
                "templated": templated,
                "template_params": template_params(cand),
                "url_template": cand if templated else "",
                "category": category,
            })
    return out


def input_params(entry: Dict[str, Any]) -> List[str]:
    """Param names that are real inputs (observed/inferred), not JSON keys."""
    sources = entry.get("param_sources") or {}
    names: List[str] = []
    for name in entry.get("params") or []:
        src = sources.get(name, "")
        if src and src not in INPUT_PARAM_SOURCES:
            continue
        if name not in names:
            names.append(name)
    for name in entry.get("inferred_params") or []:
        if name not in names:
            names.append(name)
    return names


# ---------------------------------------------------------------------------
# Candidate value scoring / shape dedup (request economy)
#
# Cold SPA discovery floods candidate lists with client routes and
# trailing-slash duplicates; capped active scanners that take candidates
# first-come-first-served then never reach the API collections/search
# endpoints where unauthenticated proof actually lives (measured:
# api_security exposure cap spent on SPA routes, vulns cap spent before
# the search endpoint). Score generically by surface shape so caps are
# spent on high-value endpoints first, and collapse shape duplicates.
# ---------------------------------------------------------------------------

_SENSITIVE_SEGMENTS = frozenset({
    "users", "user", "accounts", "account", "customers", "customer",
    "members", "orders", "order", "payments", "payment", "cards",
    "addresses", "address", "admin", "administration", "config",
    "configuration", "settings", "metrics", "ftp", "files", "file",
    "uploads", "upload", "backup", "backups", "wallet", "balance",
    "feedback", "feedbacks", "complaints", "security", "auth",
    "login", "register", "password", "token", "session", "profile",
    "basket", "baskets", "cart", "checkout", "coupon", "coupons",
    "quantity", "quantitys", "recycle", "recycles", "deliverys",
    "deliveries", "products", "product", "search", "graphql",
    "internal", "private", "debug", "actuator", "swagger", "openapi",
})

_SEARCH_PARAMS = frozenset({
    "q", "query", "search", "keyword", "keywords", "term", "name",
    "filter", "sort", "id", "user_id", "userid", "email", "username",
})

_STATIC_SUFFIXES = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".webp",
)


def normalized_shape(url: str) -> str:
    """Origin+path shape: trailing slash and query values collapsed."""
    parsed = urlparse(url or "")
    path = (parsed.path or "/").rstrip("/") or "/"
    # Placeholder / id-like segments collapse to one shape.
    segs = []
    for seg in path.split("/"):
        if seg.startswith(("{", ":")) or seg.isdigit():
            segs.append("{id}")
        else:
            segs.append(seg.lower())
    shape = "/".join(segs)
    if parsed.query:
        names = sorted({kv.split("=", 1)[0] for kv in
                        parsed.query.split("&") if kv})
        shape += "?" + "&".join(names)
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{shape}"


def endpoint_value_score(url: str, meta: Dict[str, Any] = None) -> float:
    """Generic proof-value score for a discovered endpoint.

    Higher = spend capped requests here first. Pure surface heuristics:
    API prefixes, sensitive collection names, search-like params,
    known-200/JSON responses; SPA client routes and static assets sink.
    """
    meta = meta or {}
    parsed = urlparse(url or "")
    path = (parsed.path or "/").lower()
    segments = [s for s in path.split("/") if s]
    score = 0.0
    if any(seg in ("api", "rest", "graphql", "v1", "v2", "v3")
           for seg in segments[:2]):
        score += 40
    score += 12 * sum(1 for seg in segments
                      if seg.strip("{}:") in _SENSITIVE_SEGMENTS)
    if "search" in segments:
        score += 25
    params = [str(p).lower() for p in (meta.get("params") or [])]
    if parsed.query:
        params += [kv.split("=", 1)[0].lower()
                   for kv in parsed.query.split("&") if kv]
    if any(p in _SEARCH_PARAMS for p in params):
        score += 20
    sources = meta.get("param_sources") or {}
    if sources and any(str(v) not in ("inferred", "json_response")
                       for v in sources.values()):
        score += 10  # observed input, not a guess
    if meta.get("inferred_params") and not sources:
        score -= 8
    json_keys = {str(k).lower() for k in (meta.get("json_keys") or [])}
    if json_keys & {"password", "email", "role", "token", "secret",
                    "userid", "price"}:
        score += 15
    status = meta.get("status_code")
    if status == 200:
        score += 10
    elif status in (401, 403):
        score -= 15  # unauthenticated proof unlikely; still testable
    if meta.get("client_route") or str(
            meta.get("method", "")).upper() == "ROUTE":
        score -= 45
    if path.endswith(_STATIC_SUFFIXES):
        score -= 60
    if "{" in path or ":" in path:
        score -= 10  # templated: needs a real id first
    if len(segments) <= 1 and not params:
        score -= 5
    return score


def prioritize_urls(urls: List[str],
                    meta_by_url: Dict[str, Dict[str, Any]] = None
                    ) -> List[str]:
    """Dedup by normalized shape (best-scored wins), sort by value."""
    meta_by_url = meta_by_url or {}
    best: Dict[str, Any] = {}
    for idx, url in enumerate(urls):
        if not url:
            continue
        shape = normalized_shape(url)
        score = endpoint_value_score(url, meta_by_url.get(url))
        cur = best.get(shape)
        if cur is None or score > cur[0]:
            best[shape] = (score, idx, url)
    ranked = sorted(best.values(), key=lambda t: (-t[0], t[1]))
    return [url for _score, _idx, url in ranked]
