"""
Dual-Identity Differential Engine for BOLA/IDOR & BFLA Detection.

Phase 3 Core Security Engine:
- Replays recorded requests across Identity A (owner/admin), Identity B (cross-tenant),
  and Anonymous (unauthenticated) credentials.
- Performs non-destructive differential verification comparing HTTP status codes,
  body similarity (Levenshtein/difflib ratio & token Jaccard), and tenant ownership markers.
- Only elevates findings to confidence="VERIFIED" when unauthorized cross-tenant or
  privileged function access is machine-provable with attached proof artifacts.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, parse_qs, urlencode, urljoin, urlparse

from .. import DEFAULT_USER_AGENT
from .base import BaseScanner
from .discovery import is_destructive_path
from ..ledger import record_exchange
from ..models import (
    Confidence,
    EventType,
    Finding,
    ProgressEvent,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)


# ---------------------------------------------------------------------------
# Object ID & Admin Route Regex Patterns
# ---------------------------------------------------------------------------

_RE_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_RE_HASH = re.compile(r"^[0-9a-f]{16,64}$", re.IGNORECASE)
_RE_INT = re.compile(r"^\d+$")

_ID_PATH_PATTERN = re.compile(
    r"/(?:users|accounts|orders|invoices|orgs|organizations|documents|items|profiles|messages|files|projects|tenants|customers|records|data|reports|private|members|clients|baskets|carts|payments|transactions|wallets|subscriptions|tickets|bookings|reservations|shipments|notes|comments|posts|keys|secrets|tokens|notifications|alerts|webhooks|devices|vehicles|addresses|cards|payouts|refunds)/(?!v\d+(?:/|$))([a-zA-Z0-9_\-]+)",
    re.IGNORECASE,
)

# Generic collection/item shapes, including versioned APIs and slug ids:
# /books/v1/alpha-tales, /api/notes/2, /users/v1/admin. The collection is
# any plural segment (or a known singular collection like "private"); the
# item must not be an action/verb segment. Differential proof downstream
# is what separates a public catalog item from a BOLA finding.
_KNOWN_COLLECTIONS = frozenset({
    "users", "accounts", "orders", "invoices", "orgs", "organizations",
    "documents", "items", "profiles", "messages", "files", "projects",
    "tenants", "customers", "records", "data", "reports", "private",
    "members", "clients", "baskets", "carts", "payments", "transactions",
    "wallets", "subscriptions", "tickets", "bookings", "reservations",
    "shipments", "notes", "comments", "posts", "keys", "secrets",
    "tokens", "notifications", "alerts", "webhooks", "devices",
    "vehicles", "addresses", "cards", "payouts", "refunds", "books",
    "articles", "products", "teams", "groups", "roles",
})
_NON_COLLECTION_SEGMENTS = frozenset({
    "api", "static", "assets", "public", "css", "js", "img", "images",
    "fonts", "media", "uploads", "v1", "v2", "v3",
})
_ACTION_SEGMENTS = frozenset({
    "login", "logout", "register", "signup", "sign-up", "signin",
    "sign-in", "search", "debug", "_debug", "health", "healthz",
    "metrics", "status", "new", "create", "edit", "delete", "export",
    "import", "upload", "download", "callback", "verify", "reset",
    "forgot", "password", "change-password", "token", "refresh",
    "list", "all", "count", "stats", "settings", "profile", "account",
    "dashboard", "admin-panel", "openapi.json", "swagger", "docs",
    "graphql", "webhook", "auth", "oauth", "sso", "mfa", "otp",
})
_STATIC_ITEM_EXTS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".map", ".json", ".xml", ".txt", ".pdf",
)


def _collection_item_id(path: str) -> Optional[Tuple[str, str]]:
    """Return (object_id, id_location) for collection/item paths, or None.

    Handles an optional version segment between collection and item
    (``/books/v1/<slug>``) so the version is never mistaken for the id,
    and prefers the deepest collection/item pair in nested paths.
    """
    segments = [s for s in (path or "").split("/") if s]
    best: Optional[Tuple[str, str]] = None
    for i in range(len(segments) - 1):
        coll = segments[i].lower()
        if coll in _NON_COLLECTION_SEGMENTS or re.fullmatch(r"v\d+", coll):
            continue
        if coll not in _KNOWN_COLLECTIONS and not (
                len(coll) >= 3 and coll.endswith("s")
                and re.fullmatch(r"[a-z][a-z0-9_\-]*", coll)):
            continue
        item = segments[i + 1]
        versioned = False
        if re.fullmatch(r"v\d+", item.lower()):
            if i + 2 >= len(segments):
                continue
            item = segments[i + 2]
            versioned = True
        item_low = item.lower()
        if (item_low in _ACTION_SEGMENTS or item.startswith("_")
                or re.fullmatch(r"v\d+", item_low)
                or item_low.endswith(_STATIC_ITEM_EXTS)
                or len(item) < 1
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_\-.~]*", item)):
            continue
        best = (item, "path_versioned_collection" if versioned else "path_collection")
    return best

_RE_ADJACENT_ID_PATH = re.compile(
    r"^(.*?/(?!v\d+(?:/|$))[A-Za-z][A-Za-z0-9_\-]*/)(\d+)(/.*)?$"
)

_NON_RECORD_JSON_KEYS = frozenset({
    "error", "err", "message", "msg", "detail", "details",
    "status", "code", "ok", "success", "status_code", "statuscode",
})

_RECORD_FIELD_KEYS = frozenset({
    "id", "user_id", "userid", "account_id", "accountid",
    "order_id", "invoice_id", "doc_id", "document_id",
    "member_id", "record_id", "customer_id", "profile_id",
    "email", "username", "name", "full_name", "first_name", "last_name",
    "owner", "owner_id", "title", "book_title", "secret", "phone",
    "address", "role",
    "tenant", "tenant_id", "sub", "data",
})

_SOFT_NOT_FOUND_MARKERS = (
    "not found",
    "does not exist",
    "no such ",
    "cannot find",
    "unknown user",
    "unknown record",
    "record missing",
)

_ID_QUERY_KEYS = frozenset({
    "id", "user_id", "userid", "account_id", "accountid", "order_id",
    "invoice_id", "doc_id", "document_id", "tenant_id", "profile_id",
    "item_id", "file_id", "project_id", "record_id", "uuid", "member_id",
})

_ADMIN_ROUTE_PATTERNS = re.compile(
    r"/(?:admin|api/admin|management|internal|system|settings/users|roles|permissions|export|audit[_-]?logs?|staff|operator|superuser|console|impersonate|debug|config|metrics|actuator|backoffice|moderator)(?:/|$)",
    re.IGNORECASE,
)

# A privileged-sounding segment alone is not a privileged function:
# /users/v1/admin is the user record whose username is "admin", and a
# bare /metrics is an exposure observation owned by the template/path
# lanes. Treating either as CRITICAL BFLA inflates severity and
# duplicates the real exposure finding.
_USER_COLLECTION_SEGMENTS = frozenset({
    "user", "users", "account", "accounts", "member", "members",
    "profile", "profiles", "customer", "customers",
})
_EXPOSURE_ONLY_SEGMENTS = frozenset({
    "metrics", "health", "healthz", "status", "prometheus",
})
_STRONG_ADMIN_SEGMENTS = frozenset({
    "management", "internal", "system", "staff", "operator", "superuser",
    "console", "impersonate", "backoffice", "moderator", "actuator",
    "roles", "permissions",
})


def _bfla_segment_only_reason(path: str) -> str:
    """Return why a path's admin/metrics segment is not a function, or ''."""
    segments = [seg.lower() for seg in (path or "").split("/") if seg]
    if not segments:
        return ""
    # Username/identity segment: .../users[/vN]/admin as the final segment
    # with no stronger admin function segment elsewhere in the path.
    if segments[-1] == "admin" and not (set(segments[:-1]) & _STRONG_ADMIN_SEGMENTS):
        prior = [seg for seg in segments[:-1]
                 if not re.fullmatch(r"v\d+", seg)]
        if prior and prior[-1] in _USER_COLLECTION_SEGMENTS:
            return "username_segment"
    # Bare exposure endpoint: /metrics, /api/metrics, /actuator/metrics
    # without an admin-function segment (backoffice/metrics stays BFLA).
    if segments[-1] in _EXPOSURE_ONLY_SEGMENTS and not (
            set(segments[:-1]) & (_STRONG_ADMIN_SEGMENTS | {"admin"})):
        return "exposure_segment"
    return ""

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


# ---------------------------------------------------------------------------
# Data Models for Replay Responses
# ---------------------------------------------------------------------------

@dataclass
class ReplayResponse:
    """Standardized HTTP response representation for multi-identity replays."""
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    body_hash: str = ""
    url: str = ""
    elapsed_ms: float = 0.0
    error: str = ""

    def header(self, name: str, default: str = "") -> str:
        """Case-insensitive header lookup."""
        return self.headers.get(name.lower(), default)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "headers": self.headers,
            "body_hash": self.body_hash,
            "body_snippet": _redact_body_snippet(self.body),
            "elapsed_ms": round(self.elapsed_ms, 2),
            "url": self.url,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Redirect Handler (suppresses auto-redirects to capture 302 login bounces)
# ---------------------------------------------------------------------------

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents following redirects so 301/302 auth-redirects can be inspected."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ---------------------------------------------------------------------------
# Candidate Extraction & Safety Utilities
# ---------------------------------------------------------------------------

def is_safe_method_or_dry_run(method: str, candidate_meta: Optional[Dict[str, Any]] = None) -> bool:
    """
    Ensure non-destructive testing:
    Allows GET, HEAD, OPTIONS, or explicitly flagged safe/dry-run requests.
    """
    m = (method or "GET").upper()
    if m in _SAFE_METHODS:
        return True
    meta = candidate_meta or {}
    if meta.get("dry_run") or meta.get("is_safe") or meta.get("safe"):
        return True
    return False


def extract_object_id_candidates(captured_requests_or_urls: List[Any]) -> List[Dict[str, Any]]:
    """
    Identify requests referencing object identifiers (path segment, UUID, hash, query, or body).
    Returns deduplicated candidate definitions.
    """
    candidates = []
    seen = set()

    for item in captured_requests_or_urls:
        if isinstance(item, str):
            req = {"url": item, "method": "GET"}
        elif isinstance(item, dict):
            req = item
        elif hasattr(item, "url"):
            req = {"url": item.url, "method": getattr(item, "method", "GET")}
        else:
            continue

        url = req.get("url", "")
        if not url or not (url.startswith("http://") or url.startswith("https://")):
            continue

        method = (req.get("method") or "GET").upper()
        if method in ("UNKNOWN", "ROUTE"):
            method = "GET"
        if not is_safe_method_or_dry_run(method, req):
            continue

        parsed = urlparse(url)
        path = parsed.path
        # Unsubstituted route templates ({id}, :id) are not concrete
        # objects; replaying them literally proves nothing and can
        # crash fragile handlers that interpolate the id.
        if "{" in path or re.search(r"/:[A-Za-z_]\w*(?=/|$)", path):
            continue
        obj_id: Optional[str] = None
        id_location: Optional[str] = None

        # 1. Collection/item path, incl. versioned slug ids
        #    (e.g. /books/v1/alpha-tales, /documents/{doc_id})
        coll_item = _collection_item_id(path)
        path_match = None if coll_item else _ID_PATH_PATTERN.search(path)
        if coll_item:
            obj_id, id_location = coll_item
        elif path_match:
            obj_id = path_match.group(1)
            id_location = "path"
        else:
            # 2. Check path segments for numeric, UUID, or hash tokens
            segments = [s for s in path.split("/") if s]
            for seg in segments:
                if _RE_INT.match(seg):
                    obj_id = seg
                    id_location = "path_numeric"
                    break
                elif _RE_UUID.match(seg):
                    obj_id = seg
                    id_location = "path_uuid"
                    break
                elif _RE_HASH.match(seg):
                    obj_id = seg
                    id_location = "path_hash"
                    break

        # 3. Check query parameters
        if not obj_id and parsed.query:
            query_params = dict(parse_qsl(parsed.query))
            for k, val in query_params.items():
                if k.lower() in _ID_QUERY_KEYS and val:
                    obj_id = val
                    id_location = f"query:{k}"
                    break

        # 4. Check JSON/form body if provided (check both 'body' and NetworkRecorder 'post_data')
        raw_req_body = req.get("body") or req.get("post_data")
        if not obj_id and raw_req_body:
            body_dict = None
            if isinstance(raw_req_body, dict):
                body_dict = raw_req_body
            elif isinstance(raw_req_body, str):
                try:
                    parsed_json = json.loads(raw_req_body)
                    if isinstance(parsed_json, dict):
                        body_dict = parsed_json
                except Exception:
                    body_dict = None
            if body_dict:
                for k, val in body_dict.items():
                    if k.lower() in _ID_QUERY_KEYS and isinstance(val, (str, int)) and val:
                        obj_id = str(val)
                        id_location = f"body:{k}"
                        break

        if obj_id:
            dedup_key = f"{method}:{parsed.netloc}{parsed.path}"
            if dedup_key not in seen:
                seen.add(dedup_key)
                cand_entry: Dict[str, Any] = {
                    "url": url,
                    "method": method,
                    "object_id": obj_id,
                    "id_location": id_location,
                    "headers": req.get("headers", {}),
                    "body": raw_req_body,
                    "original_status": req.get("status", 200),
                }
                if req.get("inferred"):
                    cand_entry["inferred"] = True
                if req.get("allowed_methods"):
                    cand_entry["allowed_methods"] = list(req["allowed_methods"])
                candidates.append(cand_entry)

    return candidates


def extract_adjacent_id_candidates(captured_requests_or_urls: List[Any]) -> List[Dict[str, Any]]:
    """
    Identify safe requests shaped <resource>/<numeric id> (e.g. /api/users/42)
    suitable for adjacent-ID (id-1 / id+1) IDOR testing.
    Deduplicates by method + host + path shape so each resource template is probed once.
    """
    candidates: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for item in captured_requests_or_urls:
        if isinstance(item, str):
            req = {"url": item, "method": "GET"}
        elif isinstance(item, dict):
            req = item
        elif hasattr(item, "url"):
            req = {"url": item.url, "method": getattr(item, "method", "GET")}
        else:
            continue

        url = req.get("url", "")
        if not url or not (url.startswith("http://") or url.startswith("https://")):
            continue

        method = (req.get("method") or "GET").upper()
        if method in ("UNKNOWN", "ROUTE"):
            method = "GET"
        if not is_safe_method_or_dry_run(method, req):
            continue

        parsed = urlparse(url)
        match = _RE_ADJACENT_ID_PATH.match(parsed.path)
        if not match:
            continue

        prefix, num_str, suffix = match.group(1), match.group(2), match.group(3) or ""
        try:
            orig_id = int(num_str)
        except ValueError:
            continue
        if orig_id < 0:
            continue

        shape_key = f"{method}:{parsed.netloc.lower()}{prefix}{{id}}{suffix}"
        if shape_key in seen:
            continue
        seen.add(shape_key)

        def _build_url(target_id: int) -> str:
            new_path = f"{prefix}{target_id}{suffix}"
            return urllib.parse.urlunparse(parsed._replace(path=new_path))

        adjacent_probes: List[Tuple[int, str]] = []
        if orig_id - 1 >= 0:
            adjacent_probes.append((orig_id - 1, _build_url(orig_id - 1)))
        adjacent_probes.append((orig_id + 1, _build_url(orig_id + 1)))

        not_found_id = orig_id + 999999999
        candidates.append({
            "url": url,
            "method": method,
            "object_id": orig_id,
            "prefix": prefix,
            "suffix": suffix,
            "adjacent_probes": adjacent_probes,
            "not_found_url": _build_url(not_found_id),
            "headers": req.get("headers", {}),
            "original_status": req.get("status", 200),
        })

    return candidates


def _contains_another_record(
    orig_resp: ReplayResponse,
    adj_resp: ReplayResponse,
    not_found_resp: ReplayResponse,
    orig_id: int,
    adj_id: int,
) -> Tuple[bool, List[str]]:
    """
    Determine whether an adjacent-ID response differs from the not-found baseline
    and contains another record's fields (avoiding static/echo/soft-404 false positives).
    """
    if adj_resp.error or adj_resp.status < 200 or adj_resp.status >= 300:
        return False, []
    adj_body = (adj_resp.body or "").strip()
    if not adj_body:
        return False, []

    # 1. Must differ from not-found baseline
    if adj_resp.status == not_found_resp.status:
        if adj_resp.body_hash == not_found_resp.body_hash:
            return False, []
        if compute_body_similarity(adj_resp.body, not_found_resp.body) >= 0.70:
            return False, []

    adj_lower = adj_body.lower()
    if any(marker in adj_lower for marker in _SOFT_NOT_FOUND_MARKERS) and len(adj_body) < 200:
        return False, []

    # Reject HTML login bounces / generic error templates
    ct_ref = orig_resp.header("content-type") if orig_resp.status == 200 else ""
    if is_login_or_error_response(adj_resp, ct_ref):
        return False, []

    # 2. JSON record inspection
    adj_json: Any = None
    try:
        adj_json = json.loads(adj_body)
    except Exception:
        adj_json = None

    orig_json: Any = None
    if orig_resp.status == 200 and orig_resp.body:
        try:
            orig_json = json.loads(orig_resp.body)
        except Exception:
            orig_json = None

    if isinstance(adj_json, dict):
        meaningful_keys = [
            k for k, v in adj_json.items()
            if k.lower() not in _NON_RECORD_JSON_KEYS and v is not None and v != ""
        ]
        if not meaningful_keys:
            return False, []

        if isinstance(orig_json, dict):
            differing_fields: List[str] = []
            for k in meaningful_keys:
                if k in orig_json and adj_json[k] != orig_json[k]:
                    differing_fields.append(k)
            if differing_fields:
                return True, differing_fields
            return False, []

        # Original response wasn't available (e.g., unauthenticated baseline for orig_id returned 403/404)
        # Require at least 2 meaningful record fields, or an ID matching adj_id plus another field
        id_matches = any(
            k.lower() in _IDENTITY_JSON_KEYS and str(adj_json[k]) == str(adj_id)
            for k in meaningful_keys
        )
        known_record_keys = [k for k in meaningful_keys if k.lower() in _RECORD_FIELD_KEYS]
        if id_matches and len(meaningful_keys) >= 2:
            return True, meaningful_keys
        if len(known_record_keys) >= 2:
            return True, known_record_keys
        return False, []

    if isinstance(adj_json, list) and adj_json and isinstance(adj_json[0], dict):
        first = adj_json[0]
        meaningful_keys = [
            k for k, v in first.items()
            if k.lower() not in _NON_RECORD_JSON_KEYS and v is not None and v != ""
        ]
        if not meaningful_keys:
            return False, []
        if orig_resp.body and adj_resp.body == orig_resp.body:
            return False, []
        if len(meaningful_keys) >= 2:
            return True, meaningful_keys
        return False, []

    # 3. Non-JSON (e.g., HTML) record inspection: must differ from original and show record indicators
    if orig_resp.status == 200 and orig_resp.body:
        if adj_resp.body_hash == orig_resp.body_hash:
            return False, []
        if compute_body_similarity(adj_resp.body, orig_resp.body) >= 0.99:
            return False, []

    record_signals: List[str] = []
    if re.search(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", adj_body):
        record_signals.append("email")
    if re.search(rf"\b(?:id|user|account|order|invoice|member|record)\s*[:=#]\s*[\"']?{adj_id}\b", adj_body, re.IGNORECASE):
        record_signals.append("record_id")
    if re.search(r"\b(?:username|full[_\s]?name|first[_\s]?name|last[_\s]?name|owner|phone|address)\s*[:=]", adj_body, re.IGNORECASE):
        record_signals.append("record_field")

    if len(record_signals) >= 1 and (
        not orig_resp.body or adj_resp.body != orig_resp.body
    ):
        return True, record_signals
    return False, []


def extract_admin_route_candidates(captured_requests_or_urls: List[Any]) -> List[Dict[str, Any]]:
    """
    Identify administrative or privileged routes suitable for BFLA differential testing.
    """
    candidates = []
    seen = set()

    for item in captured_requests_or_urls:
        if isinstance(item, str):
            req = {"url": item, "method": "GET"}
        elif isinstance(item, dict):
            req = item
        elif hasattr(item, "url"):
            req = {"url": item.url, "method": getattr(item, "method", "GET")}
        else:
            continue

        url = req.get("url", "")
        if not url or not (url.startswith("http://") or url.startswith("https://")):
            continue

        method = (req.get("method") or "GET").upper()
        if method in ("UNKNOWN", "ROUTE"):
            method = "GET"
        if not is_safe_method_or_dry_run(method, req):
            continue

        parsed = urlparse(url)
        path = parsed.path.lower()

        is_admin = bool(_ADMIN_ROUTE_PATTERNS.search(path) or "/admin/" in path or path.endswith("/admin"))
        if is_admin and _bfla_segment_only_reason(path):
            is_admin = False
        if is_admin:
            dedup_key = f"{method}:{parsed.netloc}{parsed.path}"
            if dedup_key not in seen:
                seen.add(dedup_key)
                adm_entry: Dict[str, Any] = {
                    "url": url,
                    "method": method,
                    "headers": req.get("headers", {}),
                    "body": req.get("body", None),
                    "original_status": req.get("status", 200),
                }
                if req.get("allowed_methods"):
                    adm_entry["allowed_methods"] = list(req["allowed_methods"])
                candidates.append(adm_entry)

    return candidates


# ---------------------------------------------------------------------------
# Similarity & Response Analysis Helpers
# ---------------------------------------------------------------------------

def compute_body_similarity(body_a: str, body_b: str) -> float:
    """Compute structural similarity ratio between two response bodies."""
    if not body_a and not body_b:
        return 1.0
    if not body_a or not body_b:
        return 0.0
    if body_a == body_b:
        return 1.0
    matcher = difflib.SequenceMatcher(None, body_a[:2000], body_b[:2000])
    return matcher.ratio()


def compute_token_jaccard(body_a: str, body_b: str) -> float:
    """Compute token-level Jaccard similarity."""
    toks_a = set(re.findall(r"\w+", body_a.lower()))
    toks_b = set(re.findall(r"\w+", body_b.lower()))
    if not toks_a and not toks_b:
        return 1.0
    if not toks_a or not toks_b:
        return 0.0
    return len(toks_a & toks_b) / len(toks_a | toks_b)


def is_login_or_error_response(resp: ReplayResponse, baseline_content_type: str = "") -> bool:
    """
    Check if a 200 OK response is actually a soft-404, generic error, or login page bounce.
    """
    if resp.status != 200:
        return True
    if not resp.body or len(resp.body.strip()) == 0:
        return True

    body_lower = resp.body.lower()
    ct = resp.header("content-type").lower()

    # Baseline was JSON but response returned HTML login/error template
    if baseline_content_type and "application/json" in baseline_content_type.lower() and "text/html" in ct:
        if "<html" in body_lower or "<!doctype html" in body_lower:
            return True

    # HTTP-200 JSON auth/access-denial envelopes (e.g. {"ok": false, "error": "Not authorized"})
    stripped = resp.body.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                err_text = " ".join(
                    str(data.get(k, "") or "")
                    for k in ("error", "err", "message", "msg", "detail")
                ).lower()
                denial_tokens = (
                    "unauthorized", "not authorized", "unauthenticated",
                    "authentication required", "login required", "forbidden",
                    "access denied", "permission denied", "not found",
                )
                if any(tok in err_text for tok in denial_tokens) and (
                    data.get("ok") is False
                    or data.get("success") is False
                    or "error" in data
                    or "err" in data
                    or len(data) <= 3
                ):
                    return True
        except Exception:
            pass

    # Standard login forms and error signposts
    login_indicators = [
        'type="password"',
        "type='password'",
        'action="/login"',
        "action='/login'",
        'action="/signin"',
        "action='/signin'",
        "please log in",
        "please sign in",
        "sign in to continue",
        "session expired",
        "session has expired",
        "access denied",
        "unauthorized access",
        "404 not found",
        "page not found",
        "cannot get",
        "cannot post",
    ]
    for ind in login_indicators:
        if ind in body_lower:
            return True

    return False


def generate_poc_curl(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[str] = None,
) -> str:
    """Generate reproduction curl command for findings."""
    parts = ["curl", "-i", "-s", "-k", "-X", method.upper()]
    if headers:
        for k, v in headers.items():
            if k.lower() in ("user-agent", "accept") and "webripper" in v.lower():
                continue
            parts.append(f"-H '{k}: {v}'")
    if data:
        parts.append(f"-d '{data}'")
    parts.append(f"'{url}'")
    return " ".join(parts)


_SELF_SCOPED_TOKENS = frozenset({
    "me", "self", "current", "profile", "settings", "account", "whoami",
})

_IDENTITY_JSON_KEYS = frozenset({
    "id", "user_id", "userid", "account_id", "accountid",
    "email", "username", "owner", "owner_id", "tenant", "tenant_id", "sub",
})


def _is_auth_header_name(header_name: str) -> bool:
    """Return True if header name carries authentication/session/API key material."""
    hl = (header_name or "").strip().lower()
    if hl in (
        "cookie", "authorization", "proxy-authorization",
        "x-api-key", "api-key", "apikey", "x-auth-token",
        "x-access-token", "x-session-id", "x-csrf-token",
        "x-xsrf-token", "x-user-id", "x-tenant-id", "token",
    ):
        return True
    return any(kw in hl for kw in ("auth", "token", "secret", "session", "cookie", "apikey", "api-key"))


def _distinct_caller_records(body_a: str, body_b: str) -> bool:
    """Detect when Identity A and Identity B each received their own distinct user JSON record."""
    if body_a == body_b:
        return False
    try:
        data_a = json.loads(body_a)
        data_b = json.loads(body_b)
    except Exception:
        return False
    if not isinstance(data_a, dict) or not isinstance(data_b, dict):
        return False
    for k in _IDENTITY_JSON_KEYS:
        if k in data_a and k in data_b and data_a[k] is not None and data_b[k] is not None:
            if str(data_a[k]) != str(data_b[k]):
                return True
    return False


_AUTH_REQUIRED_PATH_RE = re.compile(
    r"/(?:private|admin|internal|account|profile|settings|billing|invoices?|orders?"
    r"|payments?|secrets?|keys?|tokens?|credentials?|messages?|me|self|whoami"
    r"|dashboard|wallet|bank|transactions?|payouts?|subscriptions?|audit[_-]?log)(?:/|$)",
    re.IGNORECASE,
)

_SENSITIVE_RESPONSE_KEYS = frozenset({
    "email", "phone", "address", "ssn", "password", "passwd", "api_key", "apikey",
    "token", "access_token", "refresh_token", "secret", "credit_card", "card_number",
    "iban", "balance", "salary", "billing", "invoice", "owner", "owner_id",
    "user_id", "userid", "account_id", "accountid", "tenant_id", "role", "roles",
    "permissions", "private", "notes", "dob", "birth_date",
})


def _has_auth_required_evidence(
    url: str,
    resp_a: ReplayResponse,
    resp_anon: ReplayResponse,
    requires_auth: bool = False,
) -> Tuple[bool, str]:
    """Check whether there is concrete evidence that an endpoint should require authentication.

    Returns (has_evidence, reason). A public HTML page or public JSON item with no
    auth-scoped headers, no sensitive/PII fields, and no private route semantics
    must NOT be reported as VERIFIED Missing Authentication.
    """
    if requires_auth:
        return True, "explicit_requires_auth"

    # Server header signals indicating auth-scoped/private response
    for resp in (resp_a, resp_anon):
        vary_val = resp.header("vary").lower()
        if "authorization" in vary_val or "cookie" in vary_val:
            return True, "vary_auth_header"
        if resp.header("www-authenticate"):
            return True, "www_authenticate_header"

    # Path semantics (e.g. /api/private/..., /profile, /account, /billing, /admin)
    parsed_path = urlparse(url).path if url else ""
    if parsed_path and _AUTH_REQUIRED_PATH_RE.search(parsed_path):
        return True, "sensitive_path"

    # Private/PII fields in JSON payload
    body_text = (resp_anon.body or resp_a.body or "").strip()
    if body_text.startswith(("{", "[")):
        try:
            parsed_json = json.loads(body_text)
        except Exception:
            parsed_json = None

        def _contains_sensitive_key(node: Any, depth: int = 0) -> bool:
            if depth > 4:
                return False
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(k, str) and k.lower() in _SENSITIVE_RESPONSE_KEYS and v not in (None, "", []):
                        return True
                    if _contains_sensitive_key(v, depth + 1):
                        return True
            elif isinstance(node, list):
                for item in node[:10]:
                    if _contains_sensitive_key(item, depth + 1):
                        return True
            return False

        if parsed_json is not None and _contains_sensitive_key(parsed_json):
            return True, "sensitive_json_fields"

    return False, ""


# ---------------------------------------------------------------------------
# Differential Evaluation Logic (BOLA & BFLA)
# ---------------------------------------------------------------------------

_BOPLA_PRIVATE_KEYS = frozenset({
    "email", "phone", "address", "ssn", "socialsecurity", "taxid",
    "password", "passwordhash", "passwd", "apikey", "accesstoken",
    "refreshtoken", "secret", "secretkey", "privatekey", "totpsecret",
    "mfasecret", "creditcard", "cardnumber", "iban", "bankaccount",
    "routingnumber", "balance", "salary", "dob", "birthdate", "nationalid",
    "billingaddress",
})


_SENSITIVE_KEY_SUBSTRINGS = (
    "secret", "password", "passwd", "apikey", "privatekey", "accesstoken",
    "refreshtoken", "sessiontoken", "totp", "mfasecret", "creditcard",
    "cardnumber", "socialsecurity", "bankaccount", "routingnumber",
    "private note", "privatenote", "owneronly", "internalnote",
)
_MASKED_VALUE_RE = re.compile(
    r"^(?:\*+|x+|<[^>]*>|\[?\s*(?:redacted|hidden|masked|omitted|none|null|n/a)\s*\]?)$",
    re.IGNORECASE,
)


def _is_sensitive_key(key: str) -> bool:
    norm = re.sub(r"[^a-z0-9]", "", (key or "").lower())
    if norm in _BOPLA_PRIVATE_KEYS:
        return True
    return any(sub.replace(" ", "") in norm for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _sensitive_leaf_values(body: str) -> Dict[str, Any]:
    """Map sensitive JSON leaf paths (nested included) to their values."""
    try:
        data = json.loads(body or "")
    except Exception:
        return {}
    out: Dict[str, Any] = {}

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    continue
                child = f"{path}.{k}" if path else k
                if _is_sensitive_key(k) and not isinstance(v, (dict, list)):
                    if v not in (None, "", True, False):
                        s = str(v).strip()
                        if len(s) >= 4 and not _MASKED_VALUE_RE.match(s):
                            out[child] = v
                _walk(v, child, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:10]):
                _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(data, "", 0)
    return out


def _leaked_sensitive_fields(body_a: str, body_b: str) -> List[str]:
    """Sensitive field paths whose exact non-empty values match across A and B.

    Nested objects are walked (``meta.book_secret``), and compound key
    names (``book_secret``, ``owner_secret``) count as sensitive. Values
    themselves are never returned — only field paths.
    """
    leaves_a = _sensitive_leaf_values(body_a)
    leaves_b = _sensitive_leaf_values(body_b)
    return sorted(p for p, v in leaves_a.items()
                  if p in leaves_b and leaves_b[p] == v)


def _owner_value(body: str) -> str:
    try:
        data = json.loads(body or "")
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    for key in ("owner", "owner_id", "owner_username", "user_id",
                "username", "tenant", "tenant_id"):
        val = data.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            return str(val).strip()
    return ""


def _redact_body_snippet(body: str, limit: int = 500) -> str:
    """Proof snippet with sensitive JSON values redacted (paths kept)."""
    if not body:
        return ""
    try:
        data = json.loads(body)
    except Exception:
        redacted = re.sub(
            r"(?i)\b(secret|password|passwd|api[_-]?key|access[_-]?token|"
            r"refresh[_-]?token|private[_-]?key)\b(\s*[:=]\s*)[^\s,;\"']+",
            r"\1\2<redacted>", body)
        return redacted[:limit]

    def _walk(node: Any, depth: int = 0) -> Any:
        if depth > 6:
            return "<truncated>"
        if isinstance(node, dict):
            return {
                k: (f"<redacted len={len(str(v))}>"
                    if isinstance(k, str) and _is_sensitive_key(k)
                    and not isinstance(v, (dict, list)) and v not in (None, "")
                    else _walk(v, depth + 1))
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [_walk(v, depth + 1) for v in node[:10]]
        return node

    return json.dumps(_walk(data))[:limit]


def _bfla_path_variants(url: str) -> List[Tuple[str, str]]:
    """Build safe path-normalization variants for a protected admin URL."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    variants: List[Tuple[str, str]] = []
    seen: Set[str] = {path}

    def _add(label: str, new_path: str) -> None:
        if new_path != path and new_path not in seen:
            seen.add(new_path)
            v_url = urllib.parse.urlunparse(parsed._replace(path=new_path))
            variants.append((label, v_url))

    if path.endswith("/") and len(path) > 1:
        _add("strip_trailing_slash", path.rstrip("/"))
    else:
        _add("trailing_slash", path + "/")

    for seg in ("admin", "internal", "management", "staff", "backoffice"):
        if f"/{seg}" in path.lower():
            upper_path = re.sub(rf"/{seg}(?=/|$)", f"/{seg.upper()}", path, count=1, flags=re.IGNORECASE)
            _add("uppercase_segment", upper_path)
            break

    return variants


def evaluate_differential_response(
    resp_a: ReplayResponse,
    resp_b: ReplayResponse,
    resp_anon: ReplayResponse,
    marker_a: str = "",
    marker_b: str = "",
    self_scoped: bool = False,
    has_identity_b: bool = True,
    url: str = "",
    requires_auth: bool = False,
) -> Tuple[bool, str, Confidence, Severity]:
    """
    Evaluate responses from Identity A (owner), Identity B (cross-tenant), and Anonymous.
    Returns: (is_vulnerable, classification, confidence, severity)
    """
    # 1. Baseline Identity A check: Must succeed with 2xx and non-empty body
    if resp_a.status < 200 or resp_a.status >= 300 or not resp_a.body:
        return False, "BASELINE_FAILED", Confidence.INFO, Severity.INFO

    ct_a = resp_a.header("content-type")

    b_ok = (has_identity_b and not resp_b.error and resp_b.status == 200
            and not is_login_or_error_response(resp_b, ct_a))

    # 2. Strongest cross-identity proof first: Identity B (non-owner)
    #    received Identity A's marker, the exact owner-only sensitive
    #    field values (e.g. a book's ``secret``), or a sensitive field on
    #    an object whose owner is someone other than B. This outranks an
    #    anonymous public subset of the same object.
    if b_ok and not self_scoped:
        if marker_a and marker_a.lower() in resp_b.body.lower():
            return True, "BOLA_VERIFIED_WITH_MARKER", Confidence.VERIFIED, Severity.CRITICAL
        leaked_priv = _leaked_sensitive_fields(resp_a.body, resp_b.body)
        if leaked_priv:
            return True, "BOLA_BOPLA_SENSITIVE_FIELDS_LEAKED", Confidence.VERIFIED, Severity.HIGH
        owner_b_view = _owner_value(resp_b.body)
        if (marker_b and owner_b_view
                and owner_b_view.lower() != marker_b.lower()
                and _sensitive_leaf_values(resp_b.body)):
            return True, "BOLA_OWNER_MISMATCH_SENSITIVE_FIELD", Confidence.VERIFIED, Severity.HIGH

    # 3. Anonymous access (Missing Authentication / Unauthenticated IDOR)
    anon_public = False
    if not resp_anon.error and resp_anon.status == 200 and not is_login_or_error_response(resp_anon, ct_a):
        marker_in_anon = bool(marker_a and marker_a.lower() in resp_anon.body.lower())
        sim_anon = compute_body_similarity(resp_a.body, resp_anon.body)
        if marker_in_anon:
            return True, "MISSING_AUTHENTICATION_WITH_MARKER", Confidence.VERIFIED, Severity.CRITICAL
        elif sim_anon >= 0.85 and not _distinct_caller_records(resp_a.body, resp_anon.body):
            has_evidence, reason = _has_auth_required_evidence(
                url=url,
                resp_a=resp_a,
                resp_anon=resp_anon,
                requires_auth=requires_auth,
            )
            if has_evidence:
                if reason in ("explicit_requires_auth", "www_authenticate_header"):
                    return True, "MISSING_AUTHENTICATION_HIGH_SIMILARITY", Confidence.VERIFIED, Severity.CRITICAL
                return True, f"MISSING_AUTHENTICATION_{reason.upper()}", Confidence.LIKELY, Severity.HIGH
            # No evidence this endpoint should require auth. Do not flag a
            # public page, but still let the Identity B similarity check
            # below run: B may receive more than the public subset.
            anon_public = True

    # 4. Identity B similarity (near-identical object payload)
    if b_ok and not self_scoped and not _distinct_caller_records(resp_a.body, resp_b.body):
        sim_b = compute_body_similarity(resp_a.body, resp_b.body)
        if sim_b >= 0.85 and not anon_public:
            return True, "BOLA_HIGH_SIMILARITY", Confidence.VERIFIED, Severity.HIGH
        if sim_b >= 0.60 and not anon_public:
            return True, "BOLA_SUSPECTED", Confidence.LIKELY, Severity.MEDIUM

    if anon_public:
        return False, "PUBLIC_RESOURCE_NO_AUTH_EVIDENCE", Confidence.INFO, Severity.INFO

    # 5. Access control enforced (401, 403, 404, or redirected to login)
    return False, "ACCESS_CONTROL_ENFORCED", Confidence.INFO, Severity.INFO

def evaluate_bfla_response(
    resp_a: ReplayResponse,
    resp_b: ReplayResponse,
    resp_anon: ReplayResponse,
    has_identity_b: bool = True,
    url: str = "",
) -> Tuple[bool, str, Confidence, Severity]:
    """
    Evaluate administrative endpoint responses across Identity A (Admin),
    Identity B (Standard user), and Anonymous.
    Returns: (is_vulnerable, classification, confidence, severity)
    """
    # 1. Baseline Identity A (Admin) check
    if resp_a.status < 200 or resp_a.status >= 300 or not resp_a.body:
        return False, "BASELINE_ADMIN_FAILED", Confidence.INFO, Severity.INFO

    ct_a = resp_a.header("content-type")
    if is_login_or_error_response(resp_a, ct_a):
        return False, "BASELINE_ADMIN_DENIAL_OR_ERROR", Confidence.INFO, Severity.INFO

    # Segment-only paths (username "admin", bare /metrics) cap at
    # MEDIUM/LIKELY: the observation is exposure/enumeration, not proof
    # of a broken function-level authorization boundary.
    segment_only = _bfla_segment_only_reason(urlparse(url).path if url else "")

    # 2. Check Anonymous access to admin endpoint
    if not resp_anon.error and resp_anon.status == 200 and not is_login_or_error_response(resp_anon, ct_a):
        sim_anon = compute_body_similarity(resp_a.body, resp_anon.body)
        if sim_anon >= 0.70:
            if segment_only:
                return True, f"BFLA_SEGMENT_ONLY_{segment_only.upper()}", Confidence.LIKELY, Severity.MEDIUM
            return True, "BFLA_UNAUTHENTICATED_ADMIN_ACCESS", Confidence.VERIFIED, Severity.CRITICAL

    # 3. Check Standard User (Identity B) access to admin endpoint
    if has_identity_b and not resp_b.error and resp_b.status == 200 and not is_login_or_error_response(resp_b, ct_a):
        sim_b = compute_body_similarity(resp_a.body, resp_b.body)
        if sim_b >= 0.70:
            if segment_only:
                return True, f"BFLA_SEGMENT_ONLY_{segment_only.upper()}", Confidence.LIKELY, Severity.MEDIUM
            return True, "BFLA_ADMIN_ACCESS_BY_STANDARD_USER", Confidence.VERIFIED, Severity.HIGH
        elif sim_b >= 0.50:
            return True, "BFLA_ADMIN_ACCESS_SUSPECTED", Confidence.LIKELY, Severity.MEDIUM

    # Access control properly rejected non-admin
    return False, "BFLA_ACCESS_CONTROL_ENFORCED", Confidence.INFO, Severity.INFO


# ---------------------------------------------------------------------------
# BOLAScanner Implementation
# ---------------------------------------------------------------------------

class BOLAScanner(BaseScanner):
    """
    Dual-Identity Differential Engine for BOLA/IDOR and BFLA detection.

    Conducts multi-identity request replay using Identity A, Identity B, and
    Anonymous contexts. Attaches verifiable machine-checkable proof artifacts
    upon finding confirmation.
    """

    def __init__(
        self,
        rip_report: RipReport,
        settings: RipperSettings,
        progress_callback: Optional[Callable[[ProgressEvent], None]] = None,
        recon: Optional[Any] = None,
        identity_a_cookie: str = "",
        identity_a_token: str = "",
        identity_b_cookie: str = "",
        identity_b_token: str = "",
        identity_a_marker: str = "",
        identity_b_marker: str = "",
    ) -> None:
        super().__init__(rip_report, settings, progress_callback, recon)
        self._override_a_cookie = identity_a_cookie
        self._override_a_token = identity_a_token
        self._override_b_cookie = identity_b_cookie
        self._override_b_token = identity_b_token
        self._override_a_marker = identity_a_marker
        self._override_b_marker = identity_b_marker

        self._ssl_ctx = ssl.create_default_context()
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

    @property
    def name(self) -> str:
        return "bola"

    @property
    def description(self) -> str:
        return "Dual-identity differential engine for BOLA/IDOR and BFLA authorization flaw detection"

    # -----------------------------------------------------------------------
    # Identity Configuration Resolution
    # -----------------------------------------------------------------------

    def _get_identity_configs(self) -> Dict[str, str]:
        """Resolve cookies, tokens, and tenant markers with backward-compatible fallbacks."""
        a_cookie = (
            self._override_a_cookie
            or getattr(self._settings, "identity_a_cookie", "")
            or getattr(self._settings, "auth_cookie", "")
            or getattr(self._settings, "custom_cookies", "")
        )
        a_token = (
            self._override_a_token
            or getattr(self._settings, "identity_a_token", "")
            or getattr(self._settings, "auth_token", "")
        )
        b_cookie = (
            self._override_b_cookie
            or getattr(self._settings, "identity_b_cookie", "")
        )
        b_token = (
            self._override_b_token
            or getattr(self._settings, "identity_b_token", "")
        )
        a_marker = (
            self._override_a_marker
            or getattr(self._settings, "identity_a_tenant_marker", "")
            or getattr(self._settings, "identity_a_marker", "")
        )
        b_marker = (
            self._override_b_marker
            or getattr(self._settings, "identity_b_tenant_marker", "")
            or getattr(self._settings, "identity_b_marker", "")
        )

        return {
            "a_cookie": a_cookie,
            "a_token": a_token,
            "b_cookie": b_cookie,
            "b_token": b_token,
            "a_marker": a_marker,
            "b_marker": b_marker,
        }

    def _has_identity_a(self, cfg: Dict[str, str]) -> bool:
        """Return True if Identity A has at least one credential (cookie, token, or auth custom header)."""
        if cfg["a_cookie"] or cfg["a_token"]:
            return True
        custom_headers = getattr(self._settings, "custom_headers", None) or {}
        if isinstance(custom_headers, dict):
            return any(_is_auth_header_name(k) and v for k, v in custom_headers.items())
        return False

    def _is_url_in_scope(self, url: str) -> bool:
        """Respect existing same_origin_only / include_external scope guards."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        allowed_urls: List[str] = []
        target_url = self._get_target_url()
        if target_url:
            allowed_urls.append(target_url)
        for mt in getattr(self._settings, "multi_targets", []) or []:
            if mt:
                allowed_urls.append(mt)
        if not allowed_urls:
            return True

        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        req_netloc = parsed.netloc.lower()
        req_host = (parsed.hostname or "").lower()
        for base in allowed_urls:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if req_netloc == bp.netloc.lower():
                    return True
            else:
                base_host = (bp.hostname or "").lower()
                if req_host == base_host or req_host.endswith("." + base_host):
                    return True
        return False

    def _has_distinct_identity_b(self, cfg: Dict[str, str]) -> bool:
        """Return True if Identity B has non-empty credentials distinct from Identity A."""
        if not (cfg["b_cookie"] or cfg["b_token"]):
            return False
        return (cfg["b_cookie"] != cfg["a_cookie"]) or (cfg["b_token"] != cfg["a_token"])

    def _build_identity_headers(
        self,
        identity: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        """Build request headers isolated to the requested identity context."""
        headers = {
            "User-Agent": getattr(self._settings, "user_agent", DEFAULT_USER_AGENT),
            "Accept": "*/*",
        }
        id_upper = identity.upper()
        keep_custom_auth = (id_upper == "A")

        if self._settings.custom_headers:
            for k, v in self._settings.custom_headers.items():
                if keep_custom_auth or not _is_auth_header_name(k):
                    headers[k] = v

        if extra_headers:
            for k, v in extra_headers.items():
                if keep_custom_auth or not _is_auth_header_name(k):
                    headers[k] = v

        cfg = self._get_identity_configs()

        if id_upper == "A":
            cookie = cfg["a_cookie"]
            token = cfg["a_token"]
            if token and token.lower().startswith("cookie:"):
                cookie = cookie or token.split(":", 1)[1].strip()
                token = ""
            if cookie:
                headers["Cookie"] = cookie
            if token:
                auth_val = token if token.lower().startswith(("bearer ", "basic ", "token ")) else f"Bearer {token}"
                headers["Authorization"] = auth_val
        elif id_upper == "B":
            cookie = cfg["b_cookie"]
            token = cfg["b_token"]
            if token and token.lower().startswith("cookie:"):
                cookie = cookie or token.split(":", 1)[1].strip()
                token = ""
            if cookie:
                headers["Cookie"] = cookie
            if token:
                auth_val = token if token.lower().startswith(("bearer ", "basic ", "token ")) else f"Bearer {token}"
                headers["Authorization"] = auth_val
        elif id_upper in ("ANON", "ANONYMOUS"):
            # Anonymous context has neither Cookie, Authorization, nor API key headers
            pass

        return headers

    # -----------------------------------------------------------------------
    # Replay Request Dispatcher
    # -----------------------------------------------------------------------

    def _send_replay_request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Union[str, bytes, dict]] = None,
        timeout: Optional[float] = None,
    ) -> ReplayResponse:
        """Send HTTP probe request using standard urllib.request with redirect suppression."""
        req_headers = dict(headers or {})
        body_bytes: Optional[bytes] = None
        if data is not None:
            if isinstance(data, dict):
                body_bytes = urllib.parse.urlencode(data).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            elif isinstance(data, str):
                body_bytes = data.encode("utf-8")
            elif isinstance(data, bytes):
                body_bytes = data

        raw_timeout = timeout if timeout is not None else getattr(self._settings, "timeout", 10)
        try:
            timeout_sec = float(raw_timeout) if raw_timeout is not None else 10.0
        except (TypeError, ValueError):
            timeout_sec = 10.0
        if timeout_sec <= 0:
            timeout_sec = 10.0

        raw_delay = getattr(self._settings, "delay", 0.0)
        try:
            delay_sec = float(raw_delay) if raw_delay is not None else 0.0
        except (TypeError, ValueError):
            delay_sec = 0.0
        if delay_sec > 0:
            time.sleep(delay_sec)

        t0 = time.perf_counter()
        status_code = 0
        resp_headers: Dict[str, str] = {}
        body = ""
        error_msg = ""

        try:
            handlers: List[Any] = [
                urllib.request.HTTPSHandler(context=self._ssl_ctx),
                _NoRedirectHandler(),
            ]
            proxy = self._get_proxy()
            if proxy:
                handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

            opener = urllib.request.build_opener(*handlers)
            req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method.upper())
            from ..http_budget import acquire_budget
            acquire_budget("bola", settings=self._settings)

            with opener.open(req, timeout=timeout_sec) as resp:
                status_code = resp.status
                raw_bytes = resp.read(5 * 1024 * 1024)
                body = raw_bytes.decode("utf-8", errors="ignore")
                for k, v in resp.headers.items():
                    resp_headers[k.lower()] = v
        except HTTPError as e:
            status_code = e.code
            try:
                raw_bytes = e.read(5 * 1024 * 1024)
                body = raw_bytes.decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            for k, v in e.headers.items():
                resp_headers[k.lower()] = v
        except URLError as e:
            error_msg = str(e.reason)
        except Exception as e:
            error_msg = str(e)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        body_hash = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
        if "budget exhausted" not in error_msg:
            record_exchange(
                method=method, url=url, status=status_code,
                request_body=body_bytes, response_body=body,
                request_headers=req_headers, response_headers=resp_headers,
                elapsed_ms=elapsed_ms, error=error_msg,
            )

        return ReplayResponse(
            status=status_code,
            headers=resp_headers,
            body=body,
            body_hash=body_hash,
            url=url,
            elapsed_ms=elapsed_ms,
            error=error_msg,
        )

    # -----------------------------------------------------------------------
    # Proof Packaging & Finding Synthesis
    # -----------------------------------------------------------------------

    def _sanitize_headers_for_proof(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Redact sensitive auth tokens slightly for safe display in proof."""
        clean = {}
        for k, v in headers.items():
            if _is_auth_header_name(k):
                if len(v) > 16:
                    clean[k] = f"{v[:6]}...{v[-4:]}"
                else:
                    clean[k] = "***redacted***"
            else:
                clean[k] = v
        return clean

    def _package_proof(
        self,
        vuln_type: str,
        classification: str,
        url: str,
        method: str,
        headers_a: Dict[str, str],
        headers_b: Dict[str, str],
        resp_a: ReplayResponse,
        resp_b: ReplayResponse,
        resp_anon: ReplayResponse,
        marker_a: str,
        poc_curl: str,
        replay_identity_label: str = "Identity B",
    ) -> Dict[str, Any]:
        """Construct structured machine-checkable proof dictionary."""
        sim_b = compute_body_similarity(resp_a.body, resp_b.body) if resp_b.status else 0.0
        sim_anon = compute_body_similarity(resp_a.body, resp_anon.body)
        marker_leaked = bool(marker_a and marker_a.lower() in resp_b.body.lower())

        return {
            "scanner": "bola",
            "validator": "bola",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "vulnerability_type": vuln_type,
            "classification": classification,
            "target_url": url,
            "method": method,
            "baseline_request": {
                "url": url,
                "method": method,
                "identity": "Identity A",
                "headers": self._sanitize_headers_for_proof(headers_a),
            },
            "baseline_response": {
                "status": resp_a.status,
                "body_hash": resp_a.body_hash,
                "body_snippet": _redact_body_snippet(resp_a.body),
                "length": len(resp_a.body),
            },
            "replay_request": {
                "url": url,
                "method": method,
                "identity": replay_identity_label,
                "headers": self._sanitize_headers_for_proof(headers_b),
            },
            "replay_response": {
                "status": resp_b.status,
                "body_hash": resp_b.body_hash,
                "body_snippet": _redact_body_snippet(resp_b.body),
                "length": len(resp_b.body),
            },
            "anonymous_response": {
                "status": resp_anon.status,
                "body_snippet": _redact_body_snippet(resp_anon.body),
                "length": len(resp_anon.body),
            },
            "observed_delta": {
                "classification": classification,
                "similarity_ratio_b": round(sim_b, 3),
                "similarity_ratio_anon": round(sim_anon, 3),
                "marker_leaked": marker_leaked,
                "tenant_marker": marker_a if marker_leaked else "",
                "status_a": resp_a.status,
                "status_b": resp_b.status,
                "status_anon": resp_anon.status,
            },
            "poc_curl": poc_curl,
        }

    # -----------------------------------------------------------------------
    # Candidate Testing Methods
    # -----------------------------------------------------------------------

    def _test_candidate_bola(
        self,
        candidate: Dict[str, Any],
        cfg: Dict[str, str],
    ) -> Optional[Finding]:
        """Perform multi-identity replay for a BOLA/IDOR candidate."""
        if not self._has_identity_a(cfg):
            return None

        url = candidate["url"]
        method = candidate.get("method", "GET").upper()
        req_headers = candidate.get("headers", {})
        req_body = candidate.get("body", None)
        obj_id = candidate.get("object_id", "")
        id_location = candidate.get("id_location", "path")

        has_id_b = self._has_distinct_identity_b(cfg)
        self_scoped = obj_id.lower() in _SELF_SCOPED_TOKENS

        headers_a = self._build_identity_headers("A", req_headers)
        headers_anon = self._build_identity_headers("ANON", req_headers)

        # Baseline request with Identity A
        resp_a = self._send_replay_request(url, method=method, headers=headers_a, data=req_body)
        if resp_a.status < 200 or resp_a.status >= 300:
            return None

        # Cross-tenant replay with Identity B only when distinct Identity B is configured
        if has_id_b:
            headers_b = self._build_identity_headers("B", req_headers)
            resp_b = self._send_replay_request(url, method=method, headers=headers_b, data=req_body)
        else:
            headers_b = headers_anon
            resp_b = ReplayResponse()

        # Unauthenticated replay with Anonymous
        resp_anon = self._send_replay_request(url, method=method, headers=headers_anon, data=req_body)

        marker_a = cfg["a_marker"]
        is_vuln, classification, confidence, severity = evaluate_differential_response(
            resp_a=resp_a,
            resp_b=resp_b,
            resp_anon=resp_anon,
            marker_a=marker_a,
            marker_b=cfg.get("b_marker", ""),
            self_scoped=self_scoped,
            has_identity_b=has_id_b,
            url=url,
            requires_auth=bool(candidate.get("requires_auth", False)),
        )

        if not is_vuln:
            return None

        is_missing_auth = classification.startswith("MISSING_AUTHENTICATION")
        if is_missing_auth:
            poc_headers = {}
            replay_label = "Anonymous"
            replay_headers = headers_anon
            replay_resp = resp_anon
        else:
            poc_headers = {}
            if headers_b.get("Cookie"):
                poc_headers["Cookie"] = headers_b["Cookie"]
            if headers_b.get("Authorization"):
                poc_headers["Authorization"] = headers_b["Authorization"]
            replay_label = "Identity B"
            replay_headers = headers_b
            replay_resp = resp_b

        poc_curl = generate_poc_curl(url, method=method, headers=poc_headers, data=req_body)

        proof = self._package_proof(
            vuln_type="BOLA",
            classification=classification,
            url=url,
            method=method,
            headers_a=headers_a,
            headers_b=replay_headers,
            resp_a=resp_a,
            resp_b=replay_resp,
            resp_anon=resp_anon,
            marker_a=marker_a,
            poc_curl=poc_curl,
            replay_identity_label=replay_label,
        )

        parsed_path = urlparse(url).path
        sim_pct = round(compute_body_similarity(resp_a.body, replay_resp.body) * 100, 1)

        if is_missing_auth:
            evidence_lines = [
                f"Baseline [Identity A]: HTTP {resp_a.status} OK (Length: {len(resp_a.body)})",
                f"Anonymous (unauth):    HTTP {resp_anon.status} OK (Length: {len(resp_anon.body)}, Similarity: {sim_pct}%)",
            ]
            title = f"Missing Authentication / Unauthenticated Object Access: {parsed_path}"
            description = (
                f"Differential replay identified missing authentication enforcement on {url}. "
                f"Resource accessed by Identity A was readable without credentials (HTTP {resp_anon.status})."
            )
        else:
            evidence_lines = [
                f"Baseline [Identity A]: HTTP {resp_a.status} OK (Length: {len(resp_a.body)})",
                f"Replay   [Identity B]: HTTP {resp_b.status} OK (Length: {len(resp_b.body)}, Similarity: {sim_pct}%)",
                f"Anonymous:             HTTP {resp_anon.status}",
            ]
            if marker_a and marker_a.lower() in resp_b.body.lower():
                evidence_lines.append(f"Tenant Marker Leak:    '{marker_a}' disclosed to Identity B")
            leaked_fields = _leaked_sensitive_fields(resp_a.body, resp_b.body)
            if leaked_fields:
                evidence_lines.append(
                    "Sensitive Field Leak:  " + ", ".join(leaked_fields)
                    + " (exact owner values, redacted in proof)")

            title = f"Broken Object Level Authorization (BOLA / IDOR): {parsed_path}"
            description = (
                f"Dual-identity differential replay identified Broken Object Level Authorization on {url}. "
                f"Resource belonging to Identity A was readable using Identity B credentials with HTTP {resp_b.status}."
            )

        return Finding(
            severity=severity,
            category="bola",
            title=title,
            description=description,
            evidence="\n".join(evidence_lines),
            url=url,
            confidence=confidence.value,
            remediation=(
                "Implement strict server-side authorization checks verifying that the authenticated user "
                "owns or is permitted to access the specific requested object ID before returning data."
            ),
            metadata={
                "proof": proof,
                "proof_attached": (confidence == Confidence.VERIFIED),
                "poc_curl": poc_curl,
                "cwe": "CWE-639",
                "owasp": "API1:2023 - Broken Object Level Authorization",
                "method": method,
                "object_id": obj_id,
                "id_location": id_location,
                "classification": classification,
                "leaked_sensitive_fields": (
                    _leaked_sensitive_fields(resp_a.body, resp_b.body)
                    if not is_missing_auth else []),
            },
        )

    def _test_candidate_bfla(
        self,
        candidate: Dict[str, Any],
        cfg: Dict[str, str],
    ) -> Optional[Finding]:
        """Perform multi-identity replay for a BFLA administrative candidate."""
        if not self._has_identity_a(cfg):
            return None

        url = candidate["url"]
        method = candidate.get("method", "GET").upper()
        req_headers = candidate.get("headers", {})
        req_body = candidate.get("body", None)

        has_id_b = self._has_distinct_identity_b(cfg)
        headers_a = self._build_identity_headers("A", req_headers)
        headers_anon = self._build_identity_headers("ANON", req_headers)

        # Baseline request with Identity A (Admin)
        resp_a = self._send_replay_request(url, method=method, headers=headers_a, data=req_body)
        if resp_a.status < 200 or resp_a.status >= 300:
            return None

        if has_id_b:
            headers_b = self._build_identity_headers("B", req_headers)
            resp_b = self._send_replay_request(url, method=method, headers=headers_b, data=req_body)
        else:
            headers_b = headers_anon
            resp_b = ReplayResponse()

        # Replay with Anonymous
        resp_anon = self._send_replay_request(url, method=method, headers=headers_anon, data=req_body)

        is_vuln, classification, confidence, severity = evaluate_bfla_response(
            resp_a=resp_a,
            resp_b=resp_b,
            resp_anon=resp_anon,
            has_identity_b=has_id_b,
            url=url,
        )

        if not is_vuln:
            # Check safe path-normalization bypasses when Identity B was denied on canonical admin path
            if has_id_b and resp_b.status in (401, 403):
                for variant_label, variant_url in _bfla_path_variants(url):
                    if not self._is_url_in_scope(variant_url):
                        continue
                    v_resp_b = self._send_replay_request(variant_url, method=method, headers=headers_b, data=req_body)
                    if (
                        not v_resp_b.error
                        and v_resp_b.status == 200
                        and not is_login_or_error_response(v_resp_b, resp_a.header("content-type"))
                        and compute_body_similarity(resp_a.body, v_resp_b.body) >= 0.70
                    ):
                        poc_headers = {}
                        if headers_b.get("Cookie"):
                            poc_headers["Cookie"] = headers_b["Cookie"]
                        if headers_b.get("Authorization"):
                            poc_headers["Authorization"] = headers_b["Authorization"]
                        poc_curl = generate_poc_curl(variant_url, method=method, headers=poc_headers, data=req_body)
                        proof = self._package_proof(
                            vuln_type="BFLA",
                            classification="BFLA_PATH_NORMALIZATION_BYPASS",
                            url=variant_url,
                            method=method,
                            headers_a=headers_a,
                            headers_b=headers_b,
                            resp_a=resp_a,
                            resp_b=v_resp_b,
                            resp_anon=resp_anon,
                            marker_a="",
                            poc_curl=poc_curl,
                            replay_identity_label="Identity B",
                        )
                        proof["canonical_url"] = url
                        proof["canonical_b_status"] = resp_b.status
                        proof["bypass_variant"] = variant_label
                        sim_pct = round(compute_body_similarity(resp_a.body, v_resp_b.body) * 100, 1)
                        return Finding(
                            severity=Severity.HIGH,
                            category="bfla",
                            title=f"BFLA Path Normalization Bypass ({variant_label}): {urlparse(url).path}",
                            description=(
                                f"Admin endpoint {url} rejected Identity B with HTTP {resp_b.status}, "
                                f"but variant {variant_url} ({variant_label}) returned HTTP 200 "
                                f"(similarity {sim_pct}% to Admin baseline)."
                            ),
                            evidence=(
                                f"Canonical [Identity B]: {url} -> HTTP {resp_b.status}\n"
                                f"Variant   [Identity B]: {variant_url} ({variant_label}) -> HTTP 200 ({sim_pct}% match)\n"
                                f"Baseline  [Admin A]:    {url} -> HTTP {resp_a.status}"
                            ),
                            url=variant_url,
                            confidence=Confidence.VERIFIED.value,
                            remediation=(
                                "Normalize request paths (trailing slashes, case, dot segments) BEFORE "
                                "evaluating RBAC/authorization middleware, and enforce authorization at "
                                "the handler/controller layer."
                            ),
                            metadata={
                                "proof": proof,
                                "proof_attached": True,
                                "poc_curl": poc_curl,
                                "cwe": "CWE-285",
                                "owasp": "API5:2023 - Broken Function Level Authorization",
                                "method": method,
                                "classification": "BFLA_PATH_NORMALIZATION_BYPASS",
                                "bypass_variant": variant_label,
                                "canonical_url": url,
                            },
                        )
            return None

        is_unauth = (classification == "BFLA_UNAUTHENTICATED_ADMIN_ACCESS")
        if is_unauth:
            poc_headers = {}
            replay_label = "Anonymous"
            replay_headers = headers_anon
            replay_resp = resp_anon
        else:
            poc_headers = {}
            if headers_b.get("Cookie"):
                poc_headers["Cookie"] = headers_b["Cookie"]
            if headers_b.get("Authorization"):
                poc_headers["Authorization"] = headers_b["Authorization"]
            replay_label = "Identity B"
            replay_headers = headers_b
            replay_resp = resp_b

        poc_curl = generate_poc_curl(url, method=method, headers=poc_headers, data=req_body)

        proof = self._package_proof(
            vuln_type="BFLA",
            classification=classification,
            url=url,
            method=method,
            headers_a=headers_a,
            headers_b=replay_headers,
            resp_a=resp_a,
            resp_b=replay_resp,
            resp_anon=resp_anon,
            marker_a="",
            poc_curl=poc_curl,
            replay_identity_label=replay_label,
        )

        parsed_path = urlparse(url).path
        sim_pct = round(compute_body_similarity(resp_a.body, replay_resp.body) * 100, 1)

        if is_unauth:
            evidence_lines = [
                f"Baseline [Identity A Admin]: HTTP {resp_a.status} OK (Length: {len(resp_a.body)})",
                f"Anonymous (unauth):          HTTP {resp_anon.status} OK (Length: {len(resp_anon.body)}, Similarity: {sim_pct}%)",
            ]
            title = f"Broken Function Level Authorization (BFLA): {parsed_path} Accessible Without Auth"
            description = (
                f"Differential replay identified unauthenticated access to administrative endpoint {url}. "
                f"Anonymous caller received HTTP {resp_anon.status} OK with administrative data."
            )
        else:
            evidence_lines = [
                f"Baseline [Identity A Admin]: HTTP {resp_a.status} OK (Length: {len(resp_a.body)})",
                f"Replay   [Identity B User]:  HTTP {resp_b.status} OK (Length: {len(resp_b.body)}, Similarity: {sim_pct}%)",
                f"Anonymous:                   HTTP {resp_anon.status}",
            ]
            title = f"Broken Function Level Authorization (BFLA): {parsed_path} Accessible by Standard User"
            description = (
                f"Dual-identity differential replay identified Broken Function Level Authorization on administrative endpoint {url}. "
                f"Identity B (standard non-admin user) received HTTP {resp_b.status} OK with administrative data."
            )

        return Finding(
            severity=severity,
            category="bfla",
            title=title,
            description=description,
            evidence="\n".join(evidence_lines),
            url=url,
            confidence=confidence.value,
            remediation=(
                "Enforce strict role-based access control (RBAC) on all administrative routes, validating that "
                "the calling user's authenticated session possesses the required administrative privilege."
            ),
            metadata={
                "proof": proof,
                "proof_attached": (confidence == Confidence.VERIFIED),
                "poc_curl": poc_curl,
                "cwe": "CWE-285",
                "owasp": "API5:2023 - Broken Function Level Authorization",
                "method": method,
                "classification": classification,
            },
        )

    def _test_adjacent_id_idor(
        self,
        candidate: Dict[str, Any],
        cfg: Dict[str, str],
    ) -> Optional[Finding]:
        """
        Test adjacent numeric IDs (id-1, id+1) unauthenticated and with current session (if any).
        Flags only when the response differs from a not-found baseline and contains another record's fields.
        """
        url = candidate["url"]
        method = candidate.get("method", "GET").upper()
        req_headers = candidate.get("headers", {})
        orig_id: int = candidate["object_id"]
        not_found_url: str = candidate["not_found_url"]
        adjacent_probes: List[Tuple[int, str]] = candidate["adjacent_probes"]

        if not self._is_url_in_scope(url) or not self._is_url_in_scope(not_found_url):
            return None

        # Anonymous first, then the non-owner Identity B (the cleanest
        # cross-tenant proof), then the current/owner session.
        contexts: List[Tuple[str, Dict[str, str]]] = [
            ("ANON", self._build_identity_headers("ANON", req_headers)),
        ]
        if self._has_distinct_identity_b(cfg):
            contexts.append(("B", self._build_identity_headers("B", req_headers)))
        if self._has_identity_a(cfg):
            contexts.append(("A", self._build_identity_headers("A", req_headers)))

        for ctx_label, ctx_headers in contexts:
            not_found_resp = self._send_replay_request(not_found_url, method=method, headers=ctx_headers)
            if not_found_resp.error:
                continue
            orig_resp = self._send_replay_request(url, method=method, headers=ctx_headers)

            for adj_id, adj_url in adjacent_probes:
                if not self._is_url_in_scope(adj_url):
                    continue
                adj_resp = self._send_replay_request(adj_url, method=method, headers=ctx_headers)
                is_other_record, diff_fields = _contains_another_record(
                    orig_resp=orig_resp,
                    adj_resp=adj_resp,
                    not_found_resp=not_found_resp,
                    orig_id=orig_id,
                    adj_id=adj_id,
                )
                if not is_other_record:
                    continue

                is_unauth = (ctx_label == "ANON")
                classification = (
                    "ADJACENT_ID_IDOR_UNAUTHENTICATED" if is_unauth
                    else "ADJACENT_ID_IDOR_IDENTITY_B" if ctx_label == "B"
                    else "ADJACENT_ID_IDOR_AUTHENTICATED"
                )
                severity = Severity.CRITICAL if is_unauth else Severity.HIGH

                poc_headers: Dict[str, str] = {}
                if not is_unauth:
                    if ctx_headers.get("Cookie"):
                        poc_headers["Cookie"] = ctx_headers["Cookie"]
                    if ctx_headers.get("Authorization"):
                        poc_headers["Authorization"] = ctx_headers["Authorization"]
                poc_curl = generate_poc_curl(adj_url, method=method, headers=poc_headers)

                proof: Dict[str, Any] = {
                    "scanner": "bola",
                    "validator": "bola",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "vulnerability_type": "IDOR_ADJACENT_ID",
                    "classification": classification,
                    "identity": ("Anonymous" if is_unauth else "Identity B"
                                 if ctx_label == "B" else "Current Session"),
                    "target_url": url,
                    "adjacent_url": adj_url,
                    "original_id": orig_id,
                    "adjacent_id": adj_id,
                    "differing_fields": diff_fields,
                    "not_found_baseline": {
                        "url": not_found_url,
                        "status": not_found_resp.status,
                        "body_hash": not_found_resp.body_hash,
                        "length": len(not_found_resp.body),
                    },
                    "original_response": {
                        "url": url,
                        "status": orig_resp.status,
                        "body_hash": orig_resp.body_hash,
                        "body_snippet": _redact_body_snippet(orig_resp.body),
                        "length": len(orig_resp.body),
                    },
                    "adjacent_request": {
                        "url": adj_url,
                        "method": method,
                        "headers": self._sanitize_headers_for_proof(ctx_headers),
                    },
                    "adjacent_response": {
                        "status": adj_resp.status,
                        "body_hash": adj_resp.body_hash,
                        "body_snippet": _redact_body_snippet(adj_resp.body),
                        "length": len(adj_resp.body),
                    },
                    "poc_curl": poc_curl,
                }

                parsed_path = urlparse(adj_url).path
                ctx_desc = ("unauthenticated" if is_unauth else
                            "with non-owner Identity B" if ctx_label == "B"
                            else "with current session")
                return Finding(
                    severity=severity,
                    category="bola",
                    title=f"Adjacent-ID IDOR ({'Unauthenticated' if is_unauth else 'Identity B' if ctx_label == 'B' else 'Session'}): {parsed_path}",
                    description=(
                        f"Adjacent numeric ID enumeration {ctx_desc} on {url} returned another record "
                        f"at {adj_url} (id={adj_id}, original id={orig_id}). Response differed from "
                        f"not-found baseline ({not_found_resp.status}) and exposed fields: {', '.join(diff_fields[:10])}."
                    ),
                    evidence=(
                        f"Context:            {ctx_label}\n"
                        f"Not-Found Baseline: {not_found_url} -> HTTP {not_found_resp.status} ({len(not_found_resp.body)}b)\n"
                        f"Original Request:   {url} -> HTTP {orig_resp.status} ({len(orig_resp.body)}b)\n"
                        f"Adjacent Request:   {adj_url} -> HTTP {adj_resp.status} ({len(adj_resp.body)}b)\n"
                        f"Record Fields:      {', '.join(diff_fields[:10])}"
                    ),
                    url=adj_url,
                    confidence=Confidence.VERIFIED.value,
                    remediation=(
                        "Enforce server-side object-level authorization verifying the caller owns or is "
                        "authorized to access the requested record ID. Avoid predictable sequential IDs "
                        "for sensitive resources where possible."
                    ),
                    metadata={
                        "proof": proof,
                        "proof_attached": True,
                        "poc_curl": poc_curl,
                        "cwe": "CWE-639",
                        "owasp": "API1:2023 - Broken Object Level Authorization",
                        "method": method,
                        "original_id": orig_id,
                        "adjacent_id": adj_id,
                        "differing_fields": diff_fields,
                        "leaked_sensitive_fields": sorted(
                            _sensitive_leaf_values(adj_resp.body)),
                        "classification": classification,
                    },
                )

        return None

    # -----------------------------------------------------------------------
    # Scan Orchestration
    # -----------------------------------------------------------------------

    def scan(self) -> ScanResult:
        """Execute the dual-identity differential scan and adjacent-ID IDOR checks."""
        start_time = time.time()
        authorized = bool(getattr(self._settings, "authorized", False))
        if not authorized:
            self._log("Dual-identity differential scan running without explicit authorized=True flag.")
        self._log("Initializing dual-identity differential scan")

        cfg = self._get_identity_configs()
        has_id_a = self._has_identity_a(cfg)
        has_id_b = self._has_distinct_identity_b(cfg)

        # Gather all target candidates from report requests, files, pages, recon endpoints, and settings
        captured = getattr(self._report, "captured_requests", None) or []
        files = getattr(self._report, "files", None) or []
        pages = getattr(self._report, "pages", None) or []

        all_items: List[Any] = list(captured)
        for f in files:
            u = getattr(f, "url", "")
            if u:
                all_items.append({"url": u, "method": "GET"})
        for p in pages:
            if isinstance(p, str) and p:
                all_items.append({"url": p, "method": "GET"})

        target_url = self._get_target_url()
        if target_url:
            all_items.append({"url": target_url, "method": "GET"})

        for mt in getattr(self._settings, "multi_targets", []) or []:
            if mt:
                all_items.append({"url": mt, "method": "GET"})

        def _append_finding_candidates(finding: Finding) -> None:
            meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
            if meta.get("type") == "graphql_operation":
                return
            cand_u = (
                finding.url
                or meta.get("full_url", "")
                or (finding.title if finding.title.startswith(("http://", "https://", "/")) else "")
            )
            if not cand_u or "${" in cand_u:
                return
            from .discovery import is_destructive_path
            if is_destructive_path(cand_u):
                return
            if cand_u.startswith("/") and target_url:
                cand_u = urljoin(target_url, cand_u)
            if not self._is_url_in_scope(cand_u):
                return
            if is_destructive_path(cand_u):
                return  # never replay logout/stop/delete actions
            raw_method = str(meta.get("method", "GET") or "GET").upper()
            cand_method = "GET" if raw_method in ("UNKNOWN", "ROUTE") else raw_method
            base_item: Dict[str, Any] = {"url": cand_u, "method": cand_method}
            allowed_m = meta.get("allowed_methods")
            if isinstance(allowed_m, list) and allowed_m:
                base_item["allowed_methods"] = [str(m).upper() for m in allowed_m]
            all_items.append(base_item)

            # Wire link query URLs discovered inside pages (e.g. /item?id=42)
            for lp in (meta.get("link_params") or []):
                if isinstance(lp, dict):
                    lp_u = str(lp.get("url", "") or "").strip()
                    if lp_u.startswith("/") and target_url:
                        lp_u = urljoin(target_url, lp_u)
                    if lp_u and "${" not in lp_u and self._is_url_in_scope(lp_u):
                        all_items.append({"url": lp_u, "method": "GET"})

            # Wire ID-like params (including inferred) when URL has no query or path ID yet
            parsed_cand_path = urlparse(cand_u).path
            has_path_id = bool(_ID_PATH_PATTERN.search(parsed_cand_path)) or any(
                _RE_INT.match(seg) or _RE_UUID.match(seg) or _RE_HASH.match(seg)
                for seg in parsed_cand_path.split("/")
                if seg
            )
            if "?" not in cand_u and not has_path_id:
                inferred_set = {
                    str(ip) for ip in (meta.get("inferred_params") or []) if isinstance(ip, str)
                }
                for pname in (meta.get("params") or []):
                    if isinstance(pname, str) and pname.lower() in _ID_QUERY_KEYS:
                        syn_u = f"{cand_u}?{urlencode({pname: '1'})}"
                        all_items.append({
                            "url": syn_u,
                            "method": cand_method,
                            "inferred": pname in inferred_set,
                        })
                        break

            # Wire form actions (with fields) into BOLA/BFLA candidates
            for frm in (meta.get("forms") or []):
                if not isinstance(frm, dict):
                    continue
                fa = str(frm.get("action", "") or "").strip()
                if fa.startswith("/") and target_url:
                    fa = urljoin(target_url, fa)
                if fa and "${" not in fa and self._is_url_in_scope(fa):
                    fm = str(frm.get("method", "GET") or "GET").upper()
                    f_body = {
                        str(fl["name"]): str(fl.get("value") or "")
                        for fl in (frm.get("fields") or [])
                        if isinstance(fl, dict) and fl.get("name")
                    }
                    all_items.append({"url": fa, "method": fm, "body": f_body or None})

        has_recon_endpoints = False
        if self._recon and hasattr(self._recon, "scan_results"):
            for sr in self._recon.scan_results:
                if getattr(sr, "scanner_name", "") == "endpoints":
                    has_recon_endpoints = True
                for f in getattr(sr, "findings", []) or []:
                    cat = getattr(f, "category", "")
                    if cat not in ("endpoints", "paths"):
                        continue
                    _append_finding_candidates(f)

        # Also extract routes from downloaded JS/HTML forms/OpenAPI when EndpointScanner hasn't run
        if not has_recon_endpoints and files:
            try:
                from .endpoints import EndpointScanner
                ep_res = EndpointScanner(self._report, self._settings).scan()
                for f in ep_res.findings:
                    _append_finding_candidates(f)
            except Exception:
                pass

        bola_candidates: List[Dict[str, Any]] = []
        bfla_candidates: List[Dict[str, Any]] = []
        if has_id_a:
            bola_candidates = extract_object_id_candidates(all_items)
            # Bounded replay volume: sensitive-looking object paths first.
            from ..perf_cache import (filter_new_candidates,
                                      filter_new_candidates_capped)
            bfla_candidates = filter_new_candidates(
                self, bfla_candidates,
                key=lambda c: f"bfla:{c.get('method')}:{c.get('url')}")
            bola_candidates.sort(key=lambda c: (
                0 if re.search(r"secret|private|admin|account|user|order|"
                               r"invoice|payment|document|note|book",
                               c.get("url", ""), re.IGNORECASE) else 1,
                c.get("url", "")))
            bola_candidates = filter_new_candidates_capped(
                self, bola_candidates,
                key=lambda c: f"bola:{c.get('method')}:{c.get('url')}",
                cap=100)
            bfla_candidates = extract_admin_route_candidates(all_items)

            self._log(f"Extracted {len(bola_candidates)} BOLA candidates and {len(bfla_candidates)} BFLA candidates")

            # Test BOLA candidates
            for cand in bola_candidates:
                try:
                    finding = self._test_candidate_bola(cand, cfg)
                    if finding:
                        self._add_finding(finding)
                except Exception as e:
                    self._log(f"Error testing BOLA on {cand.get('url', '')}: {e}")

            # Test BFLA candidates
            for cand in bfla_candidates:
                try:
                    finding = self._test_candidate_bfla(cand, cfg)
                    if finding:
                        self._add_finding(finding)
                except Exception as e:
                    self._log(f"Error testing BFLA on {cand.get('url', '')}: {e}")
        else:
            self._log("Identity A credentials not configured; skipping dual-identity replay to avoid false positives.")

        # Adjacent-ID IDOR check (unauthenticated and current session if configured)
        adjacent_candidates = extract_adjacent_id_candidates(all_items)
        from ..perf_cache import filter_new_candidates_capped
        adjacent_candidates = filter_new_candidates_capped(
            self, adjacent_candidates,
            key=lambda c: f"adjacent:{c.get('method')}:{c.get('url')}",
            cap=25)
        self._log(f"Extracted {len(adjacent_candidates)} adjacent-ID IDOR candidates")
        for cand in adjacent_candidates:
            try:
                finding = self._test_adjacent_id_idor(cand, cfg)
                if finding:
                    self._add_finding(finding)
            except Exception as e:
                self._log(f"Error testing adjacent-ID IDOR on {cand.get('url', '')}: {e}")

        verified_count = sum(1 for f in self._findings if f.confidence == "VERIFIED")
        self._log(f"Dual-identity scan complete: {len(self._findings)} findings ({verified_count} VERIFIED)")

        return self._build_result(
            start_time,
            bola_candidates_count=len(bola_candidates),
            bfla_candidates_count=len(bfla_candidates),
            adjacent_id_candidates_count=len(adjacent_candidates),
            dual_identity_configured=has_id_b,
            authorized=authorized,
        )
