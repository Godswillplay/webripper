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
from ..ledger import aiohttp_trace_configs

from .base import BaseScanner
from .discovery import input_params, iter_discovered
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
_CHECKOUT_HINTS = ("checkout", "cart", "basket", "order", "payment", "coupon", "promo")
# Never submit anything to endpoints that complete a purchase.
_COMPLETION_RE = re.compile(
    r"(place[-_/]?order|complete|confirm|finali[sz]e|purchase|pay\b|payment[-_/]?(submit|confirm|complete)|submit[-_/]?order|charge)",
    re.IGNORECASE,
)
_PROFILE_HINTS = ("profile", "account", "settings", "/me", "user")
_PRIVILEGE_FIELDS = {"role": "admin", "is_admin": True, "verified": True}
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
    """role/is_admin/verified values visible in a profile response."""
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
                    if lk in _PRIVILEGE_FIELDS and lk not in state \
                            and isinstance(v, (str, bool, int)):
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
    return state


def _is_privileged(state: Dict[str, Any]) -> bool:
    return (
        str(state.get("role", "")).lower() == "admin"
        or state.get("is_admin") is True
        or state.get("is_admin") == 1
    )


class BusinessLogicScanner(BaseScanner):
    """Coupon reuse, negative quantity/price, and mass-assignment checks."""

    @property
    def name(self) -> str:
        return "business_logic"

    @property
    def description(self) -> str:
        return "Tests coupon reuse, negative quantity/price, and mass assignment (opt-in)"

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
            if not u or "${" in u or "{" in u:
                return
            if u.startswith("/") and target:
                u = urljoin(target, u)
            parsed = urlparse(u)
            if parsed.path.lower().endswith(_STATIC_EXTS):
                return
            if _COMPLETION_RE.search(parsed.path):
                return  # never touch order-completion endpoints
            if not self._is_url_in_scope(u):
                return
            key = (method.upper(), parsed.path, tuple(sorted(params.keys())))
            if key in seen:
                return
            seen.add(key)
            out.append(_Candidate(method.upper(), u, dict(params), ctype,
                                  list(allowed_methods or []), source))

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
        for entry in iter_discovered(self._recon, target or ""):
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
            add(method, url, params, "form" if method != "GET" else "query",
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
            if keys & (_COUPON_FIELDS | _QTY_FIELDS | _PRICE_FIELDS):
                score -= 2
            if c.method in ("POST", "PUT", "PATCH"):
                score -= 1
            return score

        checkout = sorted((c for c in candidates if self._is_checkout(c)),
                          key=_prio)[:_MAX_ENDPOINTS]
        profile = sorted((c for c in candidates if self._is_profile(c)),
                         key=_prio)[:_MAX_ENDPOINTS]
        self._log(
            f"Business-logic checks: {len(checkout)} checkout, {len(profile)} profile candidates")
        try:
            self._run_coro_sync(self._run(checkout, profile))
        except Exception as exc:
            self._log(f"Business-logic check error: {exc}")
        self._log(f"Business-logic scan complete: {len(self._findings)} findings")
        return self._build_result(
            start, target=self._settings.url,
            checkout_candidates=len(checkout), profile_candidates=len(profile))

    def _is_checkout(self, c: _Candidate) -> bool:
        path = urlparse(c.url).path.lower()
        keys = {k.lower() for k in c.params}
        return bool(keys & (_COUPON_FIELDS | _QTY_FIELDS | _PRICE_FIELDS)) or \
            any(h in path for h in _CHECKOUT_HINTS)

    def _is_profile(self, c: _Candidate) -> bool:
        path = urlparse(c.url).path.lower()
        return any(h in path for h in _PROFILE_HINTS) and \
            not any(h in path for h in ("login", "logout", "register", "signup"))

    async def _run(self, checkout: List[_Candidate], profile: List[_Candidate]) -> None:
        timeout = aiohttp.ClientTimeout(
            total=float(getattr(self._settings, "timeout", 30) or 30))
        # Fresh session per check family so cart state does not contaminate.
        for cand in checkout:
            async with self._session(timeout) as session:
                await self._check_coupon(session, cand)
            async with self._session(timeout) as session:
                await self._check_negative(session, cand)
        if profile:
            if not self._has_test_session():
                self._log("Mass-assignment check skipped: no configured test session")
            else:
                async with self._session(timeout) as session:
                    for cand in profile:
                        await self._check_mass_assignment(session, cand)

    def _session(self, timeout: aiohttp.ClientTimeout) -> aiohttp.ClientSession:
        return aiohttp.ClientSession(
            trace_configs=aiohttp_trace_configs(),
            timeout=timeout,
            connector=aiohttp.TCPConnector(ssl=False),
            headers=self._build_headers(),
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            max_line_size=131072, max_field_size=131072,
        )

    async def _send(
        self, session: aiohttp.ClientSession, cand: _Candidate,
        params: Dict[str, Any], method: Optional[str] = None,
        preserve_query: bool = False,
    ) -> Optional[Tuple[int, str]]:
        delay = self._effective_delay()
        if delay > 0:
            await asyncio.sleep(delay)
        verb = (method or cand.method or "GET").upper()
        if verb not in ("GET", "POST", "PUT", "PATCH"):
            verb = "POST"
        url, kwargs = cand.url, {}
        if verb == "GET" or cand.content_type == "query":
            if params or (not preserve_query and cand.params):
                parsed = urlparse(url)
                url = urlunparse(parsed._replace(query=urlencode(
                    {k: str(v) for k, v in params.items()})))
            verb = "GET" if verb == "GET" else verb
            if verb != "GET":
                kwargs["data"] = {k: str(v) for k, v in params.items()}
        elif cand.content_type == "json":
            kwargs["json"] = params
        else:
            kwargs["data"] = {k: str(v) for k, v in params.items()}
        try:
            async with session.request(
                verb, url, proxy=self._get_proxy(), allow_redirects=False, **kwargs
            ) as resp:
                body = (await resp.content.read(_MAX_BODY_BYTES)).decode("utf-8", "ignore")
                return resp.status, body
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

    # -- 3. mass assignment -------------------------------------------------------

    async def _check_mass_assignment(
        self, session: aiohttp.ClientSession, cand: _Candidate
    ) -> None:
        path = urlparse(cand.url).path or "/"
        baseline = await self._send(session, cand, {}, method="GET", preserve_query=True)
        if not baseline or baseline[0] != 200:
            return
        if _is_privileged(_privilege_state(baseline[1])):
            return  # test account already privileged; nothing to prove
        params = dict(cand.params)
        for k, v in _PRIVILEGE_FIELDS.items():
            params[k] = v if cand.content_type == "json" else str(v).lower() \
                if isinstance(v, bool) else v
        if cand.method in ("POST", "PUT", "PATCH"):
            verbs = [cand.method]
        elif cand.allowed_methods:
            verbs = [v for v in ("PATCH", "PUT", "POST")
                     if v in cand.allowed_methods] or ["PATCH"]
        else:
            # No verb evidence: try update verbs in order; many servers
            # implement POST/PUT but not PATCH (501).
            verbs = ["PATCH", "PUT", "POST"]
        verb, update = verbs[0], None
        for verb in verbs:
            update = await self._send(session, cand, params, method=verb)
            if update and 200 <= update[0] < 300:
                break
        if not update or not (200 <= update[0] < 300):
            return
        follow = await self._send(session, cand, {}, method="GET", preserve_query=True)
        persisted = bool(follow and follow[0] == 200
                         and _is_privileged(_privilege_state(follow[1])))
        echoed = _is_privileged(_privilege_state(update[1]))
        if not persisted and not echoed:
            return
        self._add_finding(Finding(
            severity=Severity.CRITICAL if persisted else Severity.HIGH,
            confidence="VERIFIED" if persisted else "POSSIBLE",
            category="business_logic",
            title=f"Mass assignment of privilege fields: {path}",
            description=(
                "Profile update accepted role/is_admin/verified fields"
                + (" and a follow-up read shows the privileged value persisted "
                   "on the test account." if persisted else
                   " and echoed them in the response, but a follow-up read did "
                   "not confirm persistence.")),
            evidence=(
                f"{verb} {cand.url} with role=admin,is_admin=true,verified=true "
                f"-> HTTP {update[0]}\n"
                f"Follow-up GET state: "
                f"{_privilege_state(follow[1]) if follow else 'unavailable'}"),
            url=cand.url,
            remediation="Allowlist bindable profile fields server-side; never bind "
                        "role/is_admin/verified from client input.",
            metadata={
                "cwe": "CWE-915", "owasp": "A04:2021 Insecure Design",
                "persisted": persisted,
                "proof": {
                    "validator": "business_mass_assignment",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": verb, "url": cand.url,
                                "verification_type": "mass_assignment_followup_read"},
                    "response": {"update_status": update[0], "persisted": persisted},
                    "observed_delta": "privilege fields persisted on follow-up read"
                                      if persisted else
                                      "privilege fields echoed, not confirmed persisted",
                },
            },
        ))
