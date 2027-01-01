"""
Business-logic checks for WebRipper Recon (opt-in, state-changing).

Three differential checks against discovered, in-scope checkout/profile
endpoints. Purchases are never completed: order-confirmation/payment
endpoints are excluded outright, and probes only apply coupons, update
quantities/prices, or update a configured test account's profile.

1. Coupon reuse: same code applied twice in one session stacks the
   discount (total drops twice). VERIFIED only when both drops are
   near-equal; otherwise POSSIBLE. Only an observed code is ever used;
   codes are never guessed, so an empty coupon field skips this check
   (the negative-quantity check needs no code and still runs).
2. Negative/zero quantity or price: VERIFIED only when the resulting
   total goes negative; a mere drop stays POSSIBLE.
2b. Client-supplied price/total tampering: an observed positive price
   or total field is lowered to ~1% of its value. VERIFIED only when
   the total collapses by at least half while a repeat-baseline
   control (before) and a restore control (after, original value
   re-sent) both hold the baseline total; an unstable repeat control
   suppresses the finding, a failed restore downgrades to POSSIBLE.
2c. Stateful cart differential (cart_stateful.py): authorized +
   disposable session only; own item, controls, persistence read-back,
   restore/delete, never checkout.
3. Mass assignment: role/is_admin/verified fields sent to a profile
   update endpoint. Skipped without a configured test session.
   VERIFIED only when a follow-up read shows the value persisted.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import aiohttp

from ..localhost_resolver import lab_connector
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner, read_body_capped
from .discovery import (input_params, is_destructive_path,
                        is_templated_cart_path, iter_discovered,
                        template_params)
from ..models import Finding, ScanResult, Severity

_MAX_ENDPOINTS = 15
_MAX_BODY_BYTES = 200_000
_EPS = 0.01

_COUPON_FIELDS = frozenset({
    "coupon", "coupon_code", "promo", "promo_code", "discount_code",
    "voucher", "voucher_code", "gift_card", "giftcard",
})
_QTY_FIELDS = frozenset({"qty", "quantity", "count", "units", "item_count"})
_PRICE_FIELDS = frozenset({"price", "unit_price", "amount", "item_price", "cost"})
# Client-supplied order-total fields: trusting these is price tampering too.
_TOTAL_FIELDS = frozenset({
    "total", "grand_total", "total_due", "amount_due", "subtotal",
    "discounted_total", "order_total", "cart_total",
})
_CHECKOUT_HINTS = ("checkout", "cart", "basket", "order", "payment", "coupon", "promo")
# Never submit anything to endpoints that complete a purchase.
_COMPLETION_RE = re.compile(
    r"(place[-_/]?order|complete|confirm|finali[sz]e|purchase|pay\b|payment[-_/]?(submit|confirm|complete)|submit[-_/]?order|charge)",
    re.IGNORECASE,
)
_PROFILE_HINTS = ("profile", "account", "settings", "/me", "user")
_PRIVILEGE_FIELDS = {"role": "admin", "is_admin": True, "verified": True}
_PRIVILEGE_ROLE_KEYS = frozenset({"role", "roles", "account_type", "accounttype"})
_PRIVILEGE_BOOL_KEYS = frozenset({
    "is_admin", "isadmin", "admin",
    "is_staff", "isstaff",
    "is_superuser", "issuperuser",
    "verified", "is_verified", "isverified",
    "email_verified", "emailverified",
})
_PRIVILEGE_PLAN_KEYS = frozenset({"plan", "tier", "subscription_tier", "subscriptiontier"})
_PRIVILEGE_LIST_KEYS = frozenset({"permissions", "scopes"})
_PRIVILEGE_STATE_KEYS = (
    _PRIVILEGE_ROLE_KEYS | _PRIVILEGE_BOOL_KEYS | _PRIVILEGE_PLAN_KEYS | _PRIVILEGE_LIST_KEYS
)
_ELEVATED_ROLES = frozenset({"admin", "administrator", "superuser", "staff", "owner"})
_ELEVATED_PLANS = frozenset({"pro", "enterprise", "admin", "unlimited", "business", "premium"})
_PRIVILEGE_VARIANTS: List[Tuple[str, Dict[str, Any], str]] = [
    ("role", {"role": "admin"}, "any"),
    ("is_admin", {"is_admin": True}, "any"),
    ("isAdmin", {"isAdmin": True}, "any"),
    ("verified", {"verified": True}, "any"),
    ("is_verified", {"is_verified": True}, "any"),
    ("email_verified", {"email_verified": True}, "any"),
    ("is_staff", {"is_staff": True}, "any"),
    ("is_superuser", {"is_superuser": True}, "any"),
    ("admin", {"admin": True}, "any"),
    ("plan", {"plan": "enterprise"}, "any"),
    ("tier", {"tier": "enterprise"}, "any"),
    ("permissions", {"permissions": ["admin"]}, "json"),
    ("user.role (nested)", {"user": {"role": "admin"}}, "json"),
    ("profile.is_admin (nested)", {"profile": {"is_admin": True}}, "json"),
    ("user[role]", {"user[role]": "admin"}, "form"),
    ("user.role", {"user.role": "admin"}, "form"),
]
_TOTAL_KEYS = (
    "grand_total", "total_due", "amount_due", "discounted_total",
    "total", "subtotal", "amount", "balance",
)
_TOTAL_HTML_RE = re.compile(
    r"(?:grand\s*)?total[^0-9\-]{0,30}(-?\$?\s*-?\d[\d,]*\.?\d*)", re.IGNORECASE
)
_STATIC_EXTS = (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".zip")


@dataclass
class _Candidate:
    method: str
    url: str
    params: Dict[str, Any] = field(default_factory=dict)
    content_type: str = "form"  # form | json | query
    allowed_methods: List[str] = field(default_factory=list)
    source: str = ""
    template: str = ""  # original templated URL; url stays templated
    # until the stateful cart check substitutes the own cart/item id


def _extract_total(body: str) -> Optional[float]:
    """Best-effort order total from a JSON or HTML response."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict):
        stack = [data]
        found: Dict[str, float] = {}
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if isinstance(v, (dict, list)):
                        stack.append(v)
                    elif k.lower() in _TOTAL_KEYS and isinstance(v, (int, float)) \
                            and not isinstance(v, bool):
                        found.setdefault(k.lower(), float(v))
            elif isinstance(cur, list):
                stack.extend(cur)
        for key in _TOTAL_KEYS:
            if key in found:
                return found[key]
    m = _TOTAL_HTML_RE.search(body or "")
    if m:
        try:
            return float(m.group(1).replace("$", "").replace(",", "").strip())
        except ValueError:
            return None
    return None


def _privilege_state(body: str) -> Dict[str, Any]:
    """Privilege/verification/plan values visible in a profile response."""
    state: Dict[str, Any] = {}
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict):
        stack = [data]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    lk = k.lower()
                    if lk in _PRIVILEGE_STATE_KEYS and lk not in state:
                        if isinstance(v, (str, bool, int, list)):
                            state[lk] = v
                    elif isinstance(v, (dict, list)):
                        stack.append(v)
            elif isinstance(cur, list):
                stack.extend(cur)
        return state
    low = (body or "").lower()
    if re.search(r"role[\"'\s:=]+admin", low):
        state["role"] = "admin"
    if re.search(r"is_admin[\"'\s:=]+true", low):
        state["is_admin"] = True
    if re.search(r"isadmin[\"'\s:=]+true", low):
        state["isadmin"] = True
    if re.search(r"\bverified[\"'\s:=]+true", low):
        state["verified"] = True
    return state


def _is_truthy_flag(val: Any) -> bool:
    return val is True or val == 1 or str(val).strip().lower() in ("true", "1")


def _is_privileged(state: Dict[str, Any]) -> bool:
    for k in _PRIVILEGE_ROLE_KEYS:
        val = state.get(k)
        if isinstance(val, str) and val.strip().lower() in _ELEVATED_ROLES:
            return True
        if isinstance(val, list) and any(str(x).strip().lower() in _ELEVATED_ROLES for x in val):
            return True
    for k in ("is_admin", "isadmin", "admin", "is_staff", "isstaff", "is_superuser", "issuperuser"):
        if k in state and _is_truthy_flag(state[k]):
            return True
    return False


def _newly_elevated_fields(baseline: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    """Return privilege/verification/plan fields that flipped to an elevated value."""
    elevated: List[str] = []
    for k in _PRIVILEGE_ROLE_KEYS:
        if k not in after:
            continue
        val_after = after[k]
        val_base = baseline.get(k)
        if isinstance(val_after, str) and val_after.strip().lower() in _ELEVATED_ROLES:
            if not (isinstance(val_base, str) and val_base.strip().lower() == val_after.strip().lower()):
                elevated.append(f"{k}={val_after}")
        elif isinstance(val_after, list) and any(str(x).strip().lower() in _ELEVATED_ROLES for x in val_after):
            if val_after != val_base:
                elevated.append(f"{k}={val_after}")
    for k in _PRIVILEGE_BOOL_KEYS:
        if k in after and _is_truthy_flag(after[k]) and not _is_truthy_flag(baseline.get(k)):
            elevated.append(f"{k}=true")
    for k in _PRIVILEGE_PLAN_KEYS:
        if k not in after:
            continue
        va = str(after[k]).strip().lower()
        vb = str(baseline.get(k, "")).strip().lower()
        if va in _ELEVATED_PLANS and va != vb:
            elevated.append(f"{k}={after[k]}")
    for k in _PRIVILEGE_LIST_KEYS:
        if k in after and isinstance(after[k], list):
            base_items = {str(x).lower() for x in (baseline.get(k) or []) if isinstance(x, str)}
            new_items = [str(x) for x in after[k] if str(x).lower() in _ELEVATED_ROLES and str(x).lower() not in base_items]
            if new_items:
                elevated.append(f"{k}={new_items}")
    return elevated


class BusinessLogicScanner(BaseScanner):
    """Coupon reuse, negative quantity/price, and mass-assignment checks."""

    @property
    def name(self) -> str:
        return "business_logic"

    @property
    def description(self) -> str:
        return "Tests coupon reuse, negative quantity/price, price/total tampering, and mass assignment (opt-in)"

    # -- guards / helpers (mirrors access.py) ------------------------------

    def _effective_delay(self) -> float:
        raw = getattr(self._settings, "delay", 0.0) or getattr(
            self._settings, "rate_limit_delay", 0.0)
        try:
            delay = float(raw or 0.0)
        except (TypeError, ValueError):
            return 0.0
        return delay if delay > 0 else 0.0

    def _is_url_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if getattr(self._settings, "include_external", False):
            return True
        allowed = [self._get_target_url()] + list(
            getattr(self._settings, "multi_targets", []) or [])
        allowed = [a for a in allowed if a]
        if not allowed:
            return True
        same_origin = bool(getattr(self._settings, "same_origin_only", True))
        for base in allowed:
            bp = urlparse(base)
            if not bp.netloc:
                continue
            if same_origin:
                if parsed.netloc.lower() == bp.netloc.lower():
                    return True
            else:
                bh = (bp.hostname or "").lower()
                rh = (parsed.hostname or "").lower()
                if bh and (rh == bh or rh.endswith("." + bh)):
                    return True
        return False

    def _has_test_session(self) -> bool:
        s = self._settings
        return bool(
            getattr(s, "auth_cookie", "") or getattr(s, "auth_token", "")
            or getattr(s, "custom_cookies", "")
            or getattr(s, "identity_a_cookie", "") or getattr(s, "identity_a_token", "")
        )

    # -- candidate collection ------------------------------------------------

    def _parse_body(self, raw: Any) -> Tuple[Dict[str, Any], str]:
        if isinstance(raw, dict):
            return dict(raw), "json"
        if isinstance(raw, str) and raw.strip():
            stripped = raw.strip()
            if stripped.startswith("{"):
                try:
                    data = json.loads(stripped)
                    if isinstance(data, dict):
                        return data, "json"
                except ValueError:
                    pass
            if "=" in stripped:
                return dict(parse_qsl(stripped, keep_blank_values=True)), "form"
        return {}, "form"

    def _collect_candidates(self) -> List[_Candidate]:
        target = self._get_target_url()
        out: List[_Candidate] = []
        seen = set()

        def add(method: str, url: str, params: Dict[str, Any], ctype: str,
                allowed_methods: Optional[List[str]] = None, source: str = "") -> None:
            if not isinstance(url, str):
                return
            u = url.strip().split("#")[0]
            if not u or "${" in u:
                return
            # Keep templated cart/basket endpoints for the stateful
            # cart differential; every other templated URL is dropped
            # (no guessed ids). Non-stateful checks skip templates.
            templated = bool(template_params(u))
            if templated and not is_templated_cart_path(u):
                return
            if "{" in u and not templated:
                return
            if u.startswith("/") and target:
                u = urljoin(target, u)
            parsed = urlparse(u)
            if parsed.path.lower().endswith(_STATIC_EXTS):
                return
            if _COMPLETION_RE.search(parsed.path):
                return  # never touch order-completion endpoints
            if is_destructive_path(u):
                return
            if not self._is_url_in_scope(u):
                return
            key = (method.upper(), parsed.path, tuple(sorted(params.keys())))
            if key in seen:
                return
            seen.add(key)
            out.append(_Candidate(method.upper(), u, dict(params), ctype,
                                  list(allowed_methods or []), source,
                                  template=u if templated else ""))

        for req in getattr(self._report, "captured_requests", None) or []:
            if isinstance(req, dict):
                url = req.get("url", "")
                method = str(req.get("method", "GET") or "GET")
                raw = req.get("post_data") or req.get("body")
            else:
                url = getattr(req, "url", "")
                method = str(getattr(req, "method", "GET") or "GET")
                raw = getattr(req, "post_data", None) or getattr(req, "body", None)
            params, ctype = self._parse_body(raw)
            if isinstance(url, str) and urlparse(url).query:
                q = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
                if not params:
                    params, ctype = q, "query"
            add(method, url, params, ctype)

        for page in getattr(self._report, "pages", None) or []:
            if isinstance(page, str) and urlparse(page).query:
                q = dict(parse_qsl(urlparse(page).query, keep_blank_values=True))
                add("GET", page, q, "query")
            elif isinstance(page, str):
                add("GET", page, {}, "query")

        # Forms in downloaded HTML files.
        for f in self._get_downloaded_files((".html", ".htm")):
            try:
                with open(f.local_path, "r", encoding="utf-8", errors="ignore") as fh:
                    html = fh.read(500_000)
            except OSError:
                continue
            for form_m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.I | re.S):
                attrs, inner = form_m.group(1), form_m.group(2)
                action_m = re.search(r'action\s*=\s*["\']([^"\']*)', attrs, re.I)
                method_m = re.search(r'method\s*=\s*["\'](\w+)', attrs, re.I)
                action = action_m.group(1) if action_m else (getattr(f, "url", "") or target)
                method = (method_m.group(1) if method_m else "GET").upper()
                params: Dict[str, Any] = {}
                for inp in re.finditer(r"<input\b([^>]*)>", inner, re.I):
                    ia = inp.group(1)
                    name_m = re.search(r'name\s*=\s*["\']([^"\']+)', ia, re.I)
                    if not name_m:
                        continue
                    val_m = re.search(r'value\s*=\s*["\']([^"\']*)', ia, re.I)
                    params[name_m.group(1)] = val_m.group(1) if val_m else ""
                if params:
                    add(method, urljoin(getattr(f, "url", "") or target, action),
                        params, "form" if method != "GET" else "query", source="html_form")

        # Discovery metadata (endpoints + paths findings): forms, observed /
        # inferred input params, allowed_methods. Response JSON keys are
        # NOT inputs and are never used as candidate fields.
        for entry in iter_discovered(self._recon, target or "",
                                     include_templated_cart=True):
            url = entry["url"]
            allowed = entry["allowed_methods"]
            for form in entry["forms"]:
                action = str(form.get("action") or url)
                fmethod = str(form.get("method") or "GET").upper()
                fparams: Dict[str, Any] = {}
                for fld in form.get("fields") or []:
                    if isinstance(fld, dict) and fld.get("name") and not fld.get("disabled"):
                        fparams[str(fld["name"])] = str(fld.get("value") or "")
                if fparams:
                    add(fmethod, action, fparams,
                        "form" if fmethod != "GET" else "query",
                        allowed_methods=allowed, source="discovered_form")
            params: Dict[str, Any] = {}
            parsed = urlparse(url)
            for k, v in parse_qsl(parsed.query, keep_blank_values=True):
                params[k] = v
            for lp in entry["link_params"]:
                lp_map = lp.get("params") if isinstance(lp.get("params"), dict) else {}
                for k, v in lp_map.items():
                    params.setdefault(str(k), str(v or ""))
            for name in input_params(entry):
                params.setdefault(name, "")
            path = entry["path"].lower()
            # Checkout-shaped endpoint with no field metadata: hypothesize a
            # quantity field only (opt-in scanner). Coupon codes are never
            # guessed; coupon check still requires an observed code.
            if any(h in path for h in _CHECKOUT_HINTS) and not (
                    {k.lower() for k in params} & (_QTY_FIELDS | _PRICE_FIELDS)):
                params.setdefault("qty", "1")
            for name in list(params):
                if name.lower() in _QTY_FIELDS and str(params[name]).strip() == "":
                    params[name] = "1"
            method = entry["method"] if entry["method"] in ("GET", "POST", "PUT", "PATCH") else "GET"
            if method == "GET" and any(h in path for h in _CHECKOUT_HINTS):
                method = "POST"
            entry_ctype = str(entry.get("content_type", "") or "").lower()
            add(method, url, params,
                entry_ctype if method != "GET" and entry_ctype in ("json", "form")
                else ("form" if method != "GET" else "query"),
                allowed_methods=allowed, source="discovered")
        return out

    # -- entry point -----------------------------------------------------------

    def scan(self) -> ScanResult:
        start = time.time()
        candidates = self._collect_candidates()
        def _prio(c: _Candidate) -> int:
            score = 0
            if c.source in ("discovered_form", "html_form"):
                score -= 3
            elif c.source == "discovered":
                score -= 2
            keys = {k.lower() for k in c.params}
            if keys & (_COUPON_FIELDS | _QTY_FIELDS | _PRICE_FIELDS | _TOTAL_FIELDS):
                score -= 2
            if c.method in ("POST", "PUT", "PATCH"):
                score -= 1
            return score

        from ..perf_cache import filter_new_candidates_capped

        def _cand_key(family: str):
            return lambda c: (
                f"{family}:{c.method}:{urlparse(c.url).netloc}"
                f"{urlparse(c.url).path}:"
                f"{tuple(sorted(c.params.keys()))}")

        checkout = filter_new_candidates_capped(
            self,
            # Templates are owned by the stateful cart check (which
            # receives the full candidate list); keeping them out of
            # the capped stateless list stops basket/checkout/coupon
            # template variants crowding out real checkout endpoints.
            sorted((c for c in candidates
                    if self._is_checkout(c) and not c.template),
                   key=_prio),
            key=_cand_key("checkout"), cap=_MAX_ENDPOINTS)
        profile = filter_new_candidates_capped(
            self,
            sorted((c for c in candidates if self._is_profile(c)),
                   key=_prio),
            key=_cand_key("profile"), cap=_MAX_ENDPOINTS)
        self._log(
            f"Business-logic checks: {len(checkout)} checkout, {len(profile)} profile candidates")
        try:
            self._run_coro_sync(self._run(checkout, profile, candidates))
        except Exception as exc:
            self._log(f"Business-logic check error: {exc}")
        self._log(f"Business-logic scan complete: {len(self._findings)} findings")
        return self._build_result(
            start, target=self._settings.url,
            checkout_candidates=len(checkout), profile_candidates=len(profile))

    def _is_checkout(self, c: _Candidate) -> bool:
        path = urlparse(c.url).path.lower()
        keys = {k.lower() for k in c.params}
        return bool(keys & (_COUPON_FIELDS | _QTY_FIELDS | _PRICE_FIELDS
                            | _TOTAL_FIELDS)) or \
            any(h in path for h in _CHECKOUT_HINTS)

    def _is_profile(self, c: _Candidate) -> bool:
        path = urlparse(c.url).path.lower()
        # Never mass-assignment-probe credential/account-destruction
        # routes: a password-change or delete probe can kill the very
        # test session later scanners depend on.
        if any(h in path for h in ("password", "delete", "destroy", "deactivate")):
            return False
        if any("password" in k.lower() for k in c.params):
            return False
        return any(h in path for h in _PROFILE_HINTS) and \
            not any(h in path for h in ("login", "logout", "register", "signup"))

    async def _run(self, checkout: List[_Candidate], profile: List[_Candidate],
                   candidates: Optional[List[_Candidate]] = None) -> None:
        timeout = aiohttp.ClientTimeout(
            total=float(getattr(self._settings, "timeout", 30) or 30))
        # Fresh session per check family so cart state does not contaminate.
        for cand in checkout:
            if cand.template:
                continue  # stateful cart check owns templates
            if urlparse(cand.url).path.rstrip("/").rsplit("/", 1)[-1] \
                    .lower().replace("-", "").replace("_", "") \
                    in ("basketitems", "cartitems"):
                continue  # add-item collection: stateful check owns it;
                # stateless probes would only pollute the own cart
            async with self._session(timeout) as session:
                await self._check_coupon(session, cand)
            async with self._session(timeout) as session:
                await self._check_negative(session, cand)
            async with self._session(timeout) as session:
                await self._check_price_tamper(session, cand)
        if profile:
            if not self._has_test_session():
                self._log("Mass-assignment check skipped: no configured test session")
            else:
                async with self._session(timeout) as session:
                    for cand in profile:
                        await self._check_mass_assignment(session, cand)
        await self._check_stateful_cart(timeout, candidates or checkout)

    def _session(self, timeout: aiohttp.ClientTimeout) -> aiohttp.ClientSession:
        return aiohttp.ClientSession(trust_env=True, 
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=lab_connector(),
            headers=self._build_headers(),
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            max_line_size=131072, max_field_size=131072,
        )

    async def _send(
        self, session: aiohttp.ClientSession, cand: _Candidate,
        params: Dict[str, Any], method: Optional[str] = None,
        preserve_query: bool = False,
        content_type_override: Optional[str] = None,
    ) -> Optional[Tuple[int, str]]:
        resp = await self._send_ex(
            session, cand, params, method=method,
            preserve_query=preserve_query,
            content_type_override=content_type_override,
        )
        return (resp[0], resp[1]) if resp is not None else None

    async def _send_ex(
        self, session: aiohttp.ClientSession, cand: _Candidate,
        params: Dict[str, Any], method: Optional[str] = None,
        preserve_query: bool = False,
        content_type_override: Optional[str] = None,
    ) -> Optional[Tuple[int, str, str]]:
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        verb = (method or cand.method or "GET").upper()
        if verb not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            verb = "POST"
        ctype = content_type_override or cand.content_type
        url, kwargs = cand.url, {}
        if verb == "GET" or ctype == "query":
            if params or (not preserve_query and cand.params):
                parsed = urlparse(url)
                url = urlunparse(parsed._replace(query=urlencode(
                    {k: str(v) for k, v in params.items()})))
            verb = "GET" if verb == "GET" else verb
            if verb != "GET":
                kwargs["data"] = {k: str(v) for k, v in params.items()}
        elif ctype == "json":
            kwargs["json"] = params
        else:
            kwargs["data"] = {k: str(v) for k, v in params.items()}
        try:
            async with session.request(
                verb, url, proxy=self._get_proxy(), allow_redirects=False, **kwargs
            ) as resp:
                body = (await read_body_capped(resp, _MAX_BODY_BYTES)).decode("utf-8", "ignore")
                return resp.status, body, (resp.headers.get("Content-Type", "") or "")
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return None

    # -- 1. coupon reuse -------------------------------------------------------

    async def _check_coupon(self, session: aiohttp.ClientSession, cand: _Candidate) -> None:
        field_name = next(
            (k for k in cand.params if k.lower() in _COUPON_FIELDS), None)
        if not field_name:
            return
        code = str(cand.params.get(field_name) or "").strip()
        if not code:
            return  # no observed valid code; never guess/brute-force codes
        base_params = {k: v for k, v in cand.params.items() if k != field_name}

        baseline = await self._send(session, cand, base_params)
        first = await self._send(session, cand, dict(cand.params))
        second = await self._send(session, cand, dict(cand.params))
        if not baseline or not first or not second:
            return
        if not all(200 <= s < 300 for s, _ in (baseline, first, second)):
            return
        t0, t1, t2 = (_extract_total(b) for _, b in (baseline, first, second))
        if t0 is None or t1 is None or t2 is None:
            return
        drop1, drop2 = t0 - t1, t1 - t2
        if drop1 <= _EPS or drop2 <= _EPS:
            return
        unambiguous = abs(drop1 - drop2) <= max(0.02, 0.2 * drop1)
        path = urlparse(cand.url).path or "/"
        self._add_finding(Finding(
            severity=Severity.MEDIUM,
            confidence="VERIFIED" if unambiguous else "POSSIBLE",
            category="business_logic",
            title=f"Coupon reuse stacks discount: {path}",
            description=(
                f"Applying the same coupon code twice in one session reduced the "
                f"total twice ({t0:.2f} -> {t1:.2f} -> {t2:.2f}). The server "
                "does not enforce single application of a coupon."),
            evidence=(
                f"Baseline (no coupon) total={t0:.2f}\n"
                f"After 1st application total={t1:.2f} (drop {drop1:.2f})\n"
                f"After 2nd application total={t2:.2f} (drop {drop2:.2f})"),
            url=cand.url,
            remediation="Track applied coupon codes per cart/order server-side and "
                        "reject re-application; recompute totals from line items.",
            metadata={
                "cwe": "CWE-840", "owasp": "A04:2021 Insecure Design",
                "field": field_name,
                "proof": {
                    "validator": "business_coupon_reuse",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": cand.method, "url": cand.url,
                                "verification_type": "differential_coupon_reuse"},
                    "response": {"totals": [t0, t1, t2]},
                    "observed_delta": f"total {t0:.2f} -> {t1:.2f} -> {t2:.2f} "
                                      "on repeated application of one code",
                },
            },
        ))

    # -- 2. negative / zero quantity or price -----------------------------------

    async def _check_negative(self, session: aiohttp.ClientSession, cand: _Candidate) -> None:
        fields = [k for k in cand.params
                  if k.lower() in _QTY_FIELDS or k.lower() in _PRICE_FIELDS]
        if not fields:
            return
        baseline = await self._send(session, cand, dict(cand.params))
        if not baseline or not (200 <= baseline[0] < 300):
            return
        t0 = _extract_total(baseline[1])
        if t0 is None or t0 <= 0:
            return
        path = urlparse(cand.url).path or "/"
        for field_name in fields[:4]:
            for probe in (-1, 0):
                params = dict(cand.params)
                params[field_name] = probe if cand.content_type == "json" else str(probe)
                resp = await self._send(session, cand, params)
                if not resp or not (200 <= resp[0] < 300):
                    continue
                total = _extract_total(resp[1])
                if total is None or total >= t0 - _EPS:
                    continue
                verified = total < -_EPS
                if probe == 0 and not verified and total > _EPS:
                    continue  # zero qty merely reducing total is expected
                self._add_finding(Finding(
                    severity=Severity.HIGH if verified else Severity.MEDIUM,
                    confidence="VERIFIED" if verified else "POSSIBLE",
                    category="business_logic",
                    title=f"{'Negative' if probe < 0 else 'Zero'} {field_name} "
                          f"accepted, total {t0:.2f} -> {total:.2f}: {path}",
                    description=(
                        f"Setting {field_name}={probe} was accepted and changed the "
                        f"order total from {t0:.2f} to {total:.2f}"
                        + (" (negative total)." if verified else ".")
                        + " No order was completed."),
                    evidence=(
                        f"Baseline total={t0:.2f}\n"
                        f"Probe {field_name}={probe} -> HTTP {resp[0]}, total={total:.2f}\n"
                        f"Body excerpt: {resp[1][:200]!r}"),
                    url=cand.url,
                    remediation="Validate quantity/price server-side (positive, bounded) "
                                "and recompute totals from server-side catalogue prices.",
                    metadata={
                        "cwe": "CWE-20", "owasp": "A04:2021 Insecure Design",
                        "field": field_name, "probe_value": probe,
                        "proof": {
                            "validator": "business_negative_value",
                            "verified_at": datetime.now(timezone.utc).isoformat(),
                            "request": {"method": cand.method, "url": cand.url,
                                        "verification_type": "differential_negative_value"},
                            "response": {"status": resp[0], "baseline_total": t0,
                                         "probe_total": total},
                            "observed_delta": f"{field_name}={probe}: total "
                                              f"{t0:.2f} -> {total:.2f}",
                        },
                    },
                ))
                break  # one finding per field is enough

    # -- 2b. client-supplied price/total tampering -------------------------------

    async def _check_price_tamper(
            self, session: aiohttp.ClientSession, cand: _Candidate) -> None:
        # A bare price param is often a search filter, not a charge: only
        # probe in a checkout context (checkout-shaped path, or a sibling
        # quantity/coupon field tying it to a cart/order).
        keys = {k.lower() for k in cand.params}
        if not (any(h in urlparse(cand.url).path.lower()
                    for h in _CHECKOUT_HINTS)
                or keys & (_QTY_FIELDS | _COUPON_FIELDS)):
            return
        fields = []
        for k, v in cand.params.items():
            if k.lower() not in (_PRICE_FIELDS | _TOTAL_FIELDS):
                continue
            try:
                orig = float(str(v).replace("$", "").replace(",", "").strip())
            except (TypeError, ValueError):
                continue
            tamper = round(max(0.01, orig * 0.01), 2)
            if orig > 0 and tamper < orig * 0.5:
                fields.append((k, orig, tamper))
        if not fields:
            return
        path = urlparse(cand.url).path or "/"
        for field_name, orig, tamper in fields[:3]:
            async def _total(params: Dict[str, Any]) -> Optional[float]:
                resp = await self._send(session, cand, params)
                if not resp or not (200 <= resp[0] < 300):
                    return None
                return _extract_total(resp[1])

            t0 = await _total(dict(cand.params))
            if t0 is None or t0 <= 0:
                return
            tol = max(0.02, 0.02 * t0)
            # Negative control 1: identical repeat must hold the baseline,
            # else totals drift on their own and no differential is sound.
            t_ctrl = await _total(dict(cand.params))
            if t_ctrl is None or abs(t_ctrl - t0) > tol:
                return
            probe = dict(cand.params)
            probe[field_name] = tamper if cand.content_type == "json" else str(tamper)
            t1 = await _total(probe)
            if t1 is None or t1 > t0 * 0.5:
                continue  # server-priced (or drop too small to attribute)
            # Negative control 2: restoring the original value must restore
            # the baseline, ruling out a one-time discount/expiry artefact.
            t_restore = await _total(dict(cand.params))
            restored = t_restore is not None and abs(t_restore - t0) <= tol
            self._add_finding(Finding(
                severity=Severity.HIGH if restored else Severity.MEDIUM,
                confidence="VERIFIED" if restored else "POSSIBLE",
                category="business_logic",
                title=f"Client-supplied {field_name} tampering accepted, "
                      f"total {t0:.2f} -> {t1:.2f}: {path}",
                description=(
                    f"Lowering the client-supplied {field_name} from {orig:.2f} "
                    f"to {tamper:.2f} collapsed the order total from {t0:.2f} "
                    f"to {t1:.2f}; the server trusts a client-provided price/"
                    "total instead of recomputing it."
                    + (" Repeat-baseline and restore controls both held "
                       f"{t0:.2f}." if restored else
                       " The restore control did not return to baseline, so "
                       "state drift cannot be fully excluded.")
                    + " No order was completed."),
                evidence=(
                    f"Baseline total={t0:.2f}\n"
                    f"Repeat-baseline control total={t_ctrl:.2f}\n"
                    f"Probe {field_name}={tamper:.2f} (was {orig:.2f}) "
                    f"-> total={t1:.2f}\n"
                    f"Restore control total="
                    f"{t_restore:.2f}" if t_restore is not None else
                    f"Baseline total={t0:.2f}\nProbe total={t1:.2f}\n"
                    "Restore control unavailable"),
                url=cand.url,
                remediation="Never accept price/total from the client; recompute "
                            "totals server-side from catalogue prices and "
                            "validated quantities.",
                metadata={
                    "cwe": "CWE-472", "owasp": "A04:2021 Insecure Design",
                    "field": field_name, "original_value": orig,
                    "probe_value": tamper,
                    "proof": {
                        "validator": "business_price_tamper",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {"method": cand.method, "url": cand.url,
                                    "verification_type":
                                        "differential_price_tamper_controls"},
                        "response": {"baseline_total": t0,
                                     "control_total": t_ctrl,
                                     "probe_total": t1,
                                     "restore_total": t_restore},
                        "observed_delta": (
                            f"{field_name} {orig:.2f}->{tamper:.2f}: total "
                            f"{t0:.2f} -> {t1:.2f}, controls "
                            f"{t_ctrl:.2f}/{t_restore}"),
                    },
                },
            ))
            return  # one tamper finding per endpoint is enough


    # -- 2c. stateful cart differential -------------------------------------

    def _cart_gate(self) -> Tuple[bool, str]:
        """Authorized + disposable session only; an operator session
        alone never runs stateful cart probes on a real account."""
        s = self._settings
        if not getattr(s, "authorized", False):
            return False, "--authorized not set"
        if not (getattr(s, "auto_auth_flow", False)
                or getattr(s, "auth_test_disposable", False)):
            return False, "no disposable account/session"
        if not self._has_test_session():
            return False, "no session token/cookie"
        return True, "authorized+disposable"

    async def _check_stateful_cart(self, timeout, candidates) -> None:
        ok, reason = self._cart_gate()
        if not ok:
            self._log(f"Stateful cart check skipped: {reason}")
            return
        from .cart_stateful import _CART_ID_KEYS, _find_key, _parse, \
            run_cart_differential

        async with self._session(timeout) as session:
            async def send(method, url, params):
                cand = _Candidate(method, url, {}, "json")
                return await self._send(session, cand, params, method=method,
                                        preserve_query=True)

            async def login():
                """Re-login the disposable account to learn its cart id.
                Credentials/response are used in memory only."""
                s = self._settings
                url = getattr(s, "auth_login_url", "") or \
                    getattr(s, "auto_auth_login_url", "")
                user = getattr(s, "auth_test_username", "") or \
                    getattr(s, "auto_auth_a_username", "")
                pw = getattr(s, "auth_test_password", "") or \
                    getattr(s, "auto_auth_a_password", "")
                if not (url and user and pw):
                    return None
                names = [str(n) for n in
                         (getattr(s, "auto_auth_login_params", []) or [])]
                params: Dict[str, Any] = {}
                for name in names:
                    low = name.lower()
                    if "pass" in low:
                        params[name] = pw
                    elif "mail" in low or "user" in low or "login" in low:
                        params[name] = user
                if not params:
                    params = {"email": user, "password": pw}
                resp = await send("POST", url, params)
                if resp and 200 <= resp[0] < 300:
                    return _find_key(_parse(resp[1]), _CART_ID_KEYS)
                return None

            for finding in await run_cart_differential(
                    send, candidates, login=login, log=self._log):
                self._add_finding(finding)

    # -- 3. mass assignment -------------------------------------------------------

    async def _check_mass_assignment(
        self, session: aiohttp.ClientSession, cand: _Candidate
    ) -> None:
        path = urlparse(cand.url).path or "/"
        baseline = await self._send_ex(session, cand, {}, method="GET", preserve_query=True)
        if not baseline or baseline[0] != 200:
            return
        base_state = _privilege_state(baseline[1])
        if _is_privileged(base_state):
            return  # test account already privileged; nothing to prove

        # Start with the candidate's own content type (form for discovery-only
        # candidates); if baseline is JSON we also fall back to JSON below so
        # both form-parsing APIs and strict JSON APIs are covered.
        base_ct = (baseline[2] or "").lower()
        effective_ctype = cand.content_type
        json_fallback_available = (effective_ctype != "json" and "json" in base_ct)

        def _format_params(base_p: Dict[str, Any], patch_p: Dict[str, Any], ctype: str) -> Dict[str, Any]:
            merged = dict(base_p)
            for k, v in patch_p.items():
                if ctype == "json":
                    merged[k] = v
                elif isinstance(v, bool):
                    merged[k] = str(v).lower()
                elif isinstance(v, (dict, list)):
                    merged[k] = json.dumps(v)
                else:
                    merged[k] = v
            return merged

        if cand.method in ("POST", "PUT", "PATCH"):
            verbs = [cand.method]
        elif cand.allowed_methods:
            verbs = [v for v in ("PATCH", "PUT", "POST")
                     if v in cand.allowed_methods] or ["PATCH"]
        else:
            # No verb evidence: try update verbs in order; many servers
            # implement POST/PUT but not PATCH (501).
            verbs = ["PATCH", "PUT", "POST"]

        # Resolve working verb using the primary combined probe first
        primary_params = _format_params(cand.params, _PRIVILEGE_FIELDS, effective_ctype)
        active_verb = verbs[0]
        update = None
        for v in verbs:
            resp = await self._send(session, cand, primary_params, method=v,
                                    content_type_override=effective_ctype)
            if resp and resp[0] not in (404, 405, 501):
                active_verb = v
                update = resp
                if 200 <= resp[0] < 300:
                    break
            elif resp and update is None:
                update = resp
                active_verb = v

        # Retry primary as JSON if server rejected form with 415
        if update and update[0] == 415 and effective_ctype != "json":
            effective_ctype = "json"
            primary_params = _format_params(cand.params, _PRIVILEGE_FIELDS, "json")
            update = await self._send(session, cand, primary_params, method=active_verb,
                                      content_type_override="json")

        persisted = False
        echoed = False
        matched_variant = "combined(role,is_admin,verified)"
        elevated_fields: List[str] = []
        follow: Optional[Tuple[int, str]] = None
        final_update: Optional[Tuple[int, str]] = update

        if update and 200 <= update[0] < 300:
            follow = await self._send(session, cand, {}, method="GET", preserve_query=True)
            if follow and follow[0] == 200:
                p_fields = _newly_elevated_fields(base_state, _privilege_state(follow[1]))
                if p_fields:
                    persisted = True
                    elevated_fields = p_fields
            if not persisted:
                e_fields = _newly_elevated_fields(base_state, _privilege_state(update[1]))
                if e_fields:
                    echoed = True
                    elevated_fields = e_fields

        # If the initial form probe did not persist on a JSON-responding endpoint,
        # retry the combined probe as JSON before trying individual variants.
        if not persisted and json_fallback_available:
            effective_ctype = "json"
            json_primary = _format_params(cand.params, _PRIVILEGE_FIELDS, "json")
            j_update = await self._send(session, cand, json_primary, method=active_verb,
                                        content_type_override="json")
            if j_update and 200 <= j_update[0] < 300:
                j_follow = await self._send(session, cand, {}, method="GET", preserve_query=True)
                if j_follow and j_follow[0] == 200:
                    p_fields = _newly_elevated_fields(base_state, _privilege_state(j_follow[1]))
                    if p_fields:
                        persisted = True
                        elevated_fields = p_fields
                        final_update = j_update
                        follow = j_follow
                if not persisted and not echoed:
                    e_fields = _newly_elevated_fields(base_state, _privilege_state(j_update[1]))
                    if e_fields:
                        echoed = True
                        elevated_fields = e_fields
                        final_update = j_update
                        follow = j_follow

        # If combined probe failed (e.g., strict 400/422 validation) or did not persist,
        # probe individual camelCase, nested JSON, and bracket/dot form variants.
        if not persisted:
            best_echo: Optional[Tuple[str, List[str], Tuple[int, str], Optional[Tuple[int, str]]]] = None
            for label, variant_fields, target_ctype in _PRIVILEGE_VARIANTS:
                send_ctype = effective_ctype if target_ctype == "any" else target_ctype
                # Skip form-only bracket/dot variants if server requires JSON
                if target_ctype == "form" and effective_ctype == "json":
                    # Still skip unless candidate originated as form
                    if cand.content_type != "form":
                        continue
                # Skip JSON-only nested/list variants if candidate is explicitly form without JSON baseline
                if target_ctype == "json" and send_ctype != "json":
                    continue
                v_params = _format_params(cand.params, variant_fields, send_ctype)
                v_resp = await self._send(session, cand, v_params, method=active_verb,
                                          content_type_override=send_ctype)
                if not v_resp or not (200 <= v_resp[0] < 300):
                    continue
                v_follow = await self._send(session, cand, {}, method="GET", preserve_query=True)
                if v_follow and v_follow[0] == 200:
                    p_fields = _newly_elevated_fields(base_state, _privilege_state(v_follow[1]))
                    if p_fields:
                        persisted = True
                        matched_variant = label
                        elevated_fields = p_fields
                        final_update = v_resp
                        follow = v_follow
                        break
                e_fields = _newly_elevated_fields(base_state, _privilege_state(v_resp[1]))
                if e_fields and best_echo is None:
                    best_echo = (label, e_fields, v_resp, v_follow)

            if not persisted and not echoed and best_echo is not None:
                echoed = True
                matched_variant, elevated_fields, final_update, follow = best_echo

        if not persisted and not echoed:
            return
        update_status = final_update[0] if final_update else 0
        self._add_finding(Finding(
            severity=Severity.CRITICAL if persisted else Severity.HIGH,
            confidence="VERIFIED" if persisted else "POSSIBLE",
            category="business_logic",
            title=f"Mass assignment of privilege fields: {path}",
            description=(
                f"Profile update accepted privilege/status variant '{matched_variant}'"
                + (f" ({', '.join(elevated_fields)}) and a follow-up read shows the "
                   "elevated value persisted on the test account." if persisted else
                   f" ({', '.join(elevated_fields)}) and echoed it in the response, "
                   "but a follow-up read did not confirm persistence.")),
            evidence=(
                f"{active_verb} {cand.url} variant={matched_variant} "
                f"-> HTTP {update_status}\n"
                f"Elevated fields: {elevated_fields}\n"
                f"Follow-up GET state: "
                f"{_privilege_state(follow[1]) if follow else 'unavailable'}"),
            url=cand.url,
            remediation="Allowlist bindable profile fields server-side; never bind "
                        "role/admin/verification/plan fields from client input.",
            metadata={
                "cwe": "CWE-915", "owasp": "API3:2023 - Broken Object Property Level Authorization",
                "persisted": persisted,
                "variant": matched_variant,
                "elevated_fields": elevated_fields,
                "proof": {
                    "validator": "business_mass_assignment",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": active_verb, "url": cand.url,
                                "variant": matched_variant,
                                "verification_type": "mass_assignment_followup_read"},
                    "response": {"update_status": update_status, "persisted": persisted,
                                 "elevated_fields": elevated_fields},
                    "observed_delta": (
                        f"{matched_variant} persisted ({', '.join(elevated_fields)}) on follow-up read"
                        if persisted else
                        f"{matched_variant} echoed ({', '.join(elevated_fields)}), not confirmed persisted"
                    ),
                },
            },
        ))
