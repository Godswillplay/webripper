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
from urllib.parse import urljoin, urlparse

# GET routes that mutate/reset server state by design (DB init/seed/
# reset). Probing them as if they were read-only endpoints destroys
# test accounts and data later scanners depend on -- never fetch or
# burst them during discovery/exposure/rate-limit checks.
DESTRUCTIVE_PATH_RE = re.compile(
    r"/(?:createdb|create[-_]db|db[-_]init|init[-_]db|seed[-_]db|"
    r"populate[-_]db|reset[-_]db|drop[-_]db|wipe[-_]db|truncate|"
    r"factory[-_]reset)(?:/|$)",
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
    r"remove|terminate|shutdown)(?:[/_\-]|$)", re.IGNORECASE)


def is_destructive_path(url_or_path: str) -> bool:
    """True for logout/stop/delete actions and DB-init/reset routes.

    Both classes mutate server/session state on a bare GET and must
    never be replayed by discovery or interaction scanners.
    """
    path = urlparse(url_or_path or "").path or (url_or_path or "")
    return bool(DESTRUCTIVE_PATH_RE.search(path)
                or _DESTRUCTIVE_PATH_RE.search(path))


def _clean_str_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(v) for v in value if isinstance(v, str) and v.strip()]


def iter_discovered(recon: Any, target_url: str = "") -> List[Dict[str, Any]]:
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
            if not cand or "${" in cand or "{" in cand:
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
