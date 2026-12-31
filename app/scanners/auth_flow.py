"""
Cold auth-flow discovery + disposable-identity bootstrap.

When the operator passed --authorized, or supplied BOTH test
identities (identity A + B, distinct) for a seeded+auth scan, and
enabled an auth-consuming lane (bola / api_security /
business_logic / auth_session, or --auth-flow explicitly), this
scanner:

  1. Discovers register/login/profile endpoints from the discovered
     surface (OpenAPI ingestion, crawl, captured requests), falling
     back to probing well-known spec documents at the target root.
  2. Registers two disposable accounts, logs them in, and hands the
     resulting tokens/credentials to downstream lanes via settings
     (identity_a/b, auth_token, auth_test_*, auth_login_url) so BOLA,
     JWT, enumeration, rate-limit and password-change checks can run
     on a cold scan instead of needing operator-supplied sessions.
  3. Runs three differential proofs that need a live session pair:
     templated-path SQLi (control/true/false), object BOLA with a
     canary secret created by Identity A and read by Identity B
     (anonymous control must be denied), and registration mass
     assignment (privilege fields persisted, verified on the profile
     endpoint against Identity A's non-privileged baseline).
  4. Records the disposable credentials (never serialized) so the
     worker can re-authenticate -- or re-register -- if a later probe
     invalidates the session (refresh_auto_session).

Registration is state-changing: the approval gate must allow it.
Operator-supplied identities are never overwritten and their accounts
are never used as the mass-assignment or password-change victim.
Seeded mode (both identities supplied, api_security enabled, no
--auth-test-user/password): one extra disposable victim account is
registered and published as auth_test_* so enumeration and
unauthorized-password-change checks get seeded parity with cold
--authorized without ever changing a supplied account's password
(its original password is unknown, so restore/lockout could not be
guaranteed). If victim registration fails, password change skips.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets as _secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin, urlparse

import aiohttp

from ..localhost_resolver import lab_connector

from .base import BaseScanner, read_body_capped, run_coro_sync
from ..ledger import aiohttp_trace_configs
from ..models import Finding, ScanResult, Severity

_MAX_BODY = 262_144
# Classic form apps use /registration, /register.mvc, /login.jsp etc.
_REGISTER_RE = re.compile(
    r"/(?:register|registration|signup|sign-up|create-account)"
    r"(?:\.[a-z]{2,5})?/?$", re.IGNORECASE)
_LOGIN_RE = re.compile(
    r"/(?:login|signin|sign-in)(?:\.[a-z]{2,5})?/?$", re.IGNORECASE)
_PROFILE_PATHS = ("/me", "/profile", "/users/me", "/account/me",
                  "/auth/me", "/api/me", "/api/profile", "/whoami")
_SPEC_PATHS = ("/openapi.json", "/openapi.yaml", "/openapi.yml",
               "/swagger.json", "/v3/api-docs", "/api/openapi.json",
               "/api/docs/openapi.json", "/.well-known/openapi.json")
_TOKEN_KEYS = ("auth_token", "access_token", "token", "jwt", "id_token",
               "accessToken", "authToken")
_PRIVILEGE_EXTRA = {"admin": True, "is_admin": True, "isAdmin": True,
                    "role": "admin", "is_staff": True, "is_superuser": True}
_SECRET_FIELD_RE = re.compile(r"secret|private|content|body|description|note", re.I)
# Registration is often a POST to a user collection (REST resource
# creation), not a /register page: /api/Users, /v1/accounts, ...
_USER_COLLECTION_RE = re.compile(
    r"/(?:users|accounts|members|customers)/?$", re.IGNORECASE)
_CART_ID_KEYS = ("bid", "basketid", "basket_id", "cartid", "cart_id")
_CATALOG_SEGMENTS = ("products", "items", "catalog", "goods", "listings")
_FEEDBACK_SEGMENTS = ("feedbacks", "feedback", "reviews", "comments")


def _jwt_claims(token: str) -> Dict[str, Any]:
    """Claims of a server-issued JWT (nested ``data`` claim unwrapped)."""
    if not token or token.lower().startswith("cookie:"):
        return {}
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}
    if not isinstance(claims, dict):
        return {}
    data = claims.get("data")
    if isinstance(data, dict):
        merged = dict(claims)
        merged.update(data)
        return merged
    return claims


def _find_key_recursive(obj: Any, keys) -> Any:
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k.lower() in keys and isinstance(v, (int, str)) and str(v):
                    return v
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return None
_TITLE_FIELD_RE = re.compile(r"title|name|slug|id$", re.I)


def auth_lane_enabled(settings) -> bool:
    """An auth-consuming lane (or explicit --auth-flow) was opted into."""
    return bool(
        getattr(settings, "auth_flow_explicit", False)
        or getattr(settings, "scan_bola", False)
        or getattr(settings, "scan_api_security", False)
        or getattr(settings, "scan_business_logic", False)
        or getattr(settings, "scan_auth_session", False))


def supplied_identity_pair(settings) -> bool:
    """Operator supplied two distinct test identities (token or cookie)."""
    for kind in ("token", "cookie"):
        a = str(getattr(settings, f"identity_a_{kind}", "") or "")
        b = str(getattr(settings, f"identity_b_{kind}", "") or "")
        if a and b and a != b:
            return True
    return False


def auth_flow_authorized(settings) -> Tuple[bool, str]:
    """Authorization for the state-changing auth-flow proofs.

    Either explicit --authorized, or the seeded+auth shape: operator
    supplied two distinct test identities AND enabled an auth lane.
    Supplying a test-identity pair for BOLA-style differential testing
    is already an active-testing opt-in on that target; requiring the
    extra flag made seeded scans strictly weaker than cold
    --authorized (book BOLA / mass assignment / SQLi proofs never
    ran). A lone identity, the same identity twice, or no auth lane
    does not authorize. This satisfies auth_flow (and, via
    api_security.auth_surface_authorized, the enumeration /
    password-change / rate-limit / RegexDoS checks under the same
    rails) only; it does not flip the global authorized flag for
    other lanes -- auth_session active probes stay --authorized-only.
    """
    if not auth_lane_enabled(settings):
        return False, "no_auth_lane"
    if getattr(settings, "authorized", False):
        return True, "authorized_flag"
    if supplied_identity_pair(settings):
        return True, "supplied_identity_pair"
    return False, "not_authorized"


def extract_token(body: str) -> str:
    """Pull a bearer token out of a login response body (nested ok)."""
    try:
        data = json.loads(body or "{}")
    except (ValueError, TypeError):
        return ""
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key in _TOKEN_KEYS:
                val = cur.get(key)
                if isinstance(val, str) and len(val) >= 8:
                    return val
            stack.extend(v for v in cur.values() if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return ""


def _new_identity(compact: bool = False) -> Tuple[str, str, str]:
    if compact:
        # Legacy apps cap username/password length (held-out target:
        # username >14 and password >10 chars rejected at registration).
        username = "wr" + _secrets.token_hex(4)
        password = "Wr9!" + _secrets.token_hex(3)
        return username, password, f"{username}@example.invalid"
    suffix = _secrets.token_hex(5)
    username = f"webripper_{suffix}"
    password = "Wr-" + _secrets.token_urlsafe(14) + "!9"
    return username, password, f"{username}@example.invalid"


def _auth_payload(params: List[str], username: str, password: str,
                  email: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Fill a register/login JSON body from discovered field names."""
    payload: Dict[str, Any] = {}
    names = [p for p in params if isinstance(p, str) and p] or \
        ["username", "password", "email"]
    for name in names:
        low = name.lower()
        if "pass" in low or low in ("pwd",):
            payload[name] = password
        elif "email" in low or "mail" in low:
            payload[name] = email
        elif "user" in low or low in ("name", "login", "account"):
            # Email-shaped identity fields get the email, else username.
            payload[name] = email if low in ("login",) and "@" in username else username
        elif "confirm" in low or "repeat" in low:
            payload[name] = password
        elif "agree" in low:
            payload[name] = "agree"
        elif any(k in low for k in ("terms", "accept", "consent")):
            payload[name] = "on"
    if not any("pass" in k.lower() for k in payload):
        payload["password"] = password
    # Discovered param lists are often partial/polluted (e.g. login
    # seen as username+password while the API authenticates by
    # email). Always carry both identity shapes; servers ignore the
    # field they do not use.
    payload.setdefault("email", email)
    payload.setdefault("username", username)
    if extra:
        payload.update(extra)
    return payload


class _Endpoint:
    __slots__ = ("method", "url", "params", "content_type")

    def __init__(self, method: str, url: str, params: List[str], content_type: str = ""):
        self.method = (method or "GET").upper()
        self.url = url
        self.params = params or []
        self.content_type = content_type or ""

    @property
    def path(self) -> str:
        return urlparse(self.url).path or "/"


class AuthFlowScanner(BaseScanner):
    """Register/login discovery, disposable identities, session proofs."""

    @property
    def name(self) -> str:
        return "auth_flow"

    @property
    def description(self) -> str:
        return ("Cold auth-flow discovery: disposable account registration, "
                "session bootstrap, BOLA/SQLi/mass-assignment proofs")

    # -- discovery ------------------------------------------------------
    def _endpoints(self) -> List[_Endpoint]:
        target = self._get_target_url() or ""
        out: List[_Endpoint] = []
        seen = set()

        def add(method: str, url: str, params: List[str], ctype: str = "") -> None:
            if not url or "${" in url:
                return
            if url.startswith("/") and target:
                url = urljoin(target, url)
            # SPA discovery emits Express-style :param segments;
            # normalize to {param} so templated checks can use them.
            url = re.sub(r"/:([A-Za-z_]\w*)(?=/|$|\?)", r"/{\1}", url)
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                return
            if target and parsed.netloc.lower() != urlparse(target).netloc.lower() \
                    and not getattr(self._settings, "include_external", False):
                return
            key = ((method or "GET").upper(), url)
            if key in seen:
                return
            seen.add(key)
            out.append(_Endpoint(method, url, list(params or []), ctype))

        if self._recon is not None:
            for sr in getattr(self._recon, "scan_results", []) or []:
                for f in getattr(sr, "findings", []) or []:
                    if getattr(f, "category", "") not in ("endpoints", "paths"):
                        continue
                    meta = f.metadata if isinstance(getattr(f, "metadata", None), dict) else {}
                    if meta.get("type") == "graphql_operation":
                        continue
                    cand = getattr(f, "url", "") or meta.get("full_url", "") or \
                        (f.title if isinstance(getattr(f, "title", ""), str)
                         and f.title.startswith(("http://", "https://", "/")) else "")
                    add(str(meta.get("method", "GET") or "GET"), cand,
                        [p for p in (meta.get("params") or []) if isinstance(p, str)],
                        str(meta.get("content_type", "") or ""))
        for req in getattr(self._report, "captured_requests", None) or []:
            if isinstance(req, dict) and req.get("url"):
                add(str(req.get("method") or "GET"), str(req["url"]), [])
        return out

    async def _spec_endpoints(self, session) -> List[_Endpoint]:
        """Fallback: fetch well-known OpenAPI docs at the root and parse."""
        target = self._get_target_url() or ""
        if not target:
            return []
        from .endpoints import (
            _extract_openapi_endpoints_from_doc,
            _extract_openapi_endpoints_from_yaml,
        )
        netloc = urlparse(target).netloc.lower()
        for spec_path in _SPEC_PATHS:
            status, _, body = await self._req(session, "GET", urljoin(target, spec_path))
            if status != 200 or not body:
                continue
            ops: List[Tuple[str, str, List[str], str]] = []
            stripped = body.lstrip()
            if stripped.startswith("{"):
                try:
                    doc = json.loads(body)
                except (ValueError, TypeError):
                    doc = None
                if isinstance(doc, dict):
                    ops = _extract_openapi_endpoints_from_doc(doc, netloc)
            elif "openapi:" in body[:4096] or "swagger:" in body[:4096]:
                ops = _extract_openapi_endpoints_from_yaml(body, netloc)
            if ops:
                self._log(f"Auth-flow endpoints from spec {spec_path}: {len(ops)} ops")
                return [_Endpoint(m, urljoin(target, p), params, ctype)
                        for p, m, params, ctype in ops]
        return []

    # -- HTTP -------------------------------------------------------------
    async def _req(self, session, method: str, url: str,
                   headers: Optional[Dict[str, str]] = None,
                   json_body: Optional[Dict[str, Any]] = None,
                   form_body: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, str], str]:
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            async with session.request(
                method, url, headers=headers or {}, json=json_body,
                data=form_body,
                proxy=self._get_proxy(), allow_redirects=False,
            ) as resp:
                raw = await read_body_capped(resp, _MAX_BODY)
                return (int(resp.status),
                        {str(k).lower(): str(v) for k, v in resp.headers.items()},
                        raw.decode("utf-8", errors="replace"))
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return 0, {}, ""

    def _anon_headers(self) -> Dict[str, str]:
        return {k: v for k, v in self._build_headers().items()
                if k.lower() not in ("authorization", "cookie")}

    @staticmethod
    def _bearer(token: str) -> Dict[str, str]:
        # Form-login sessions are carried as "cookie:NAME=value"; they
        # must go out as a Cookie header, never Bearer.
        if token and token.lower().startswith("cookie:"):
            return {"Cookie": token.split(":", 1)[1].strip()}
        return {"Authorization": f"Bearer {token}"} if token else {}

    async def _hidden_fields(self, session, url: str) -> Dict[str, str]:
        """Hidden form fields (CSRF tokens) from an auth page.

        Spring/Django/Rails form apps reject register/login POSTs
        without the per-session token rendered into the form; the
        session cookie from this GET rides along in the jar.
        """
        status, _, body = await self._req(
            session, "GET", url, headers=self._anon_headers())
        if status != 200 or "<form" not in body.lower():
            return {}
        from ..catalog_discovery import parse_html_surface
        hidden: Dict[str, str] = {}
        for form in parse_html_surface(body, url)["forms"]:
            for fld in form["fields"]:
                if fld["type"] == "hidden" and fld["name"]:
                    hidden[fld["name"]] = fld["value"]
        return hidden

    async def _register_and_login(self, session, register: _Endpoint,
                                  login: _Endpoint,
                                  extra: Optional[Dict[str, Any]] = None,
                                  ) -> Optional[Dict[str, str]]:
        for compact in (False, True):
            username, password, email = _new_identity(compact=compact)
            payload = _auth_payload(register.params, username, password, email, extra)
            status, _, _ = await self._req(
                session, "POST", register.url, headers=self._anon_headers(),
                json_body=payload)
            if status in (200, 201, 204):
                tok, lbody = await self._login_full(
                    session, login, username, password, email)
                if tok:
                    return self._ident(username, password, email, tok, lbody)
            # Classic form-encoded registration (Spring/JSP/PHP apps):
            # checkbox agreement fields are commonly required and often absent
            # from discovered parameter lists. Same identity: if the JSON
            # attempt did create the account, the form attempt may fail as a
            # duplicate but the login below still succeeds.
            form = {k: str(v) for k, v in payload.items()}
            form.setdefault("agree", "agree")
            form.setdefault("terms", "on")
            for k, v in (await self._hidden_fields(session, register.url)).items():
                form.setdefault(k, v)
            status, headers, _ = await self._req(
                session, "POST", register.url, headers=self._anon_headers(),
                form_body=form)
            location = headers.get("location", "")
            if status in (200, 201, 204, 302, 303) and "error" not in location:
                tok, lbody = await self._login_full(
                    session, login, username, password, email)
                if tok:
                    return self._ident(username, password, email, tok, lbody)
        return None

    async def _login(self, session, login: _Endpoint, username: str,
                     password: str, email: str = "") -> str:
        token, _body = await self._login_full(
            session, login, username, password, email)
        return token

    async def _login_full(self, session, login: _Endpoint, username: str,
                     password: str, email: str = "") -> str:
        payload = _auth_payload(login.params, username, password,
                                email or f"{username}@example.invalid")
        status, headers, body = await self._req(
            session, "POST", login.url, headers=self._anon_headers(),
            json_body=payload)
        if status in (200, 201):
            tok = extract_token(body)
            if tok:
                return tok, body
            cookie = headers.get("set-cookie", "")
            if cookie and "=" in cookie:
                return f"cookie:{cookie.split(';')[0]}", body
        # Form-encoded login: success is usually a redirect away from the
        # login page plus a session cookie (failure redirects back with
        # ?error or re-renders the form with 200).
        form = {k: str(v) for k, v in payload.items()}
        for k, v in (await self._hidden_fields(session, login.url)).items():
            form.setdefault(k, v)
        status, headers, body = await self._req(
            session, "POST", login.url, headers=self._anon_headers(),
            form_body=form)
        location = headers.get("location", "")
        if status in (302, 303) and location and \
                "login" not in location.lower() and \
                "error" not in location.lower():
            cookie = headers.get("set-cookie", "")
            if cookie and "=" in cookie:
                return f"cookie:{cookie.split(';')[0]}", body
            # Session cookie may already be in the jar from registration.
            try:
                jar = session.cookie_jar.filter_cookies(login.url)
                pairs = [f"{k}={m.value}" for k, m in jar.items()]
            except Exception:
                pairs = []
            if pairs:
                return "cookie:" + "; ".join(pairs), body
        return "", body

    # -- entry --------------------------------------------------------------
    def scan(self) -> ScanResult:
        start = time.time()
        s = self._settings
        allowed, reason = auth_flow_authorized(s)
        if not allowed:
            self._log("Auth-flow bootstrap skipped: --authorized not set "
                      "and no supplied identity pair + auth lane "
                      f"({reason})")
            return self._build_result(start, skipped=reason)
        if reason == "supplied_identity_pair":
            self._log("Auth-flow proofs authorized by supplied identity "
                      "pair + auth lane (seeded+auth parity)")
        try:
            from ..approvals import ApprovalGate
            gate = ApprovalGate(getattr(s, "approval_policy", "") or None,
                                decider=str(getattr(s, "approval_decider", "") or "operator"))
            if not gate.check("auth_flow", "state-changing"):
                self._log("Auth-flow bootstrap skipped: state-changing approval denied")
                return self._build_result(start, skipped="approval_denied")
        except Exception:
            return self._build_result(start, skipped="approval_error")
        try:
            meta = self._run_coro_sync(self._run())
        except Exception as exc:
            self._log(f"Auth-flow scanner error: {exc}")
            meta = {"error": str(exc)}
        return self._build_result(start, **meta)

    async def _register_isolated(self, register, login, extra=None):
        """Register+login in a fresh cookie jar (see _refresh: sharing
        a jar across identities can invalidate the first session)."""
        timeout = aiohttp.ClientTimeout(
            total=min(float(getattr(self._settings, "timeout", 15) or 15),
                      15.0))
        async with aiohttp.ClientSession(
                cookie_jar=aiohttp.CookieJar(unsafe=True),
                trace_configs=aiohttp_trace_configs(), timeout=timeout,
                connector=lab_connector(),
                headers=self._anon_headers()) as session:
            return await self._register_and_login(
                session, register, login, extra=extra)

    async def _run(self) -> Dict[str, Any]:
        s = self._settings
        endpoints = self._endpoints()
        timeout = aiohttp.ClientTimeout(
            total=min(float(getattr(s, "timeout", 15) or 15), 15.0))
        async with aiohttp.ClientSession(
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(), timeout=timeout,
            connector=lab_connector(),
            headers=self._anon_headers(),
        ) as session:
            register = self._find_register(endpoints)
            login = self._find(endpoints, _LOGIN_RE, ("POST", "PUT"))
            if not (register and login):
                spec_eps = await self._spec_endpoints(session)
                if spec_eps:
                    endpoints = endpoints + spec_eps
                    register = register or self._find_register(endpoints)
                    login = login or self._find(endpoints, _LOGIN_RE, ("POST", "PUT"))
            if not (register and login):
                # Context-path fallback: the crawl may only have seen
                # the login redirect. Probe well-known auth pages
                # under the app context (GET, form with a password
                # field wins) before giving up.
                from ..catalog_discovery import context_base_url
                base = context_base_url(self._get_target_url() or "")

                async def probe(names, pattern):
                    for name in names:
                        url = urljoin(base, name)
                        status, _, body = await self._req(
                            session, "GET", url,
                            headers=self._anon_headers())
                        if status == 200 and "password" in body.lower():
                            return _Endpoint("POST", url, [])
                    return None

                register = register or await probe(
                    ("register.mvc", "registration", "register",
                     "signup", "sign-up"), _REGISTER_RE)
                login = login or await probe(
                    ("login", "login.mvc", "signin", "sign-in"), _LOGIN_RE)
            if not (register and login):
                self._log("No register/login endpoint pair discovered; "
                          "cold auth bootstrap not possible")
                return {"bootstrapped": False, "reason": "no_auth_endpoints"}
            self._log(f"Auth flow discovered: register={register.path} login={login.path}")

            profile = self._find_profile(endpoints)
            ident_a = ident_b = None
            has_a = bool(getattr(s, "identity_a_token", "")
                         or getattr(s, "identity_a_cookie", ""))
            has_b = bool(getattr(s, "identity_b_token", "")
                         or getattr(s, "identity_b_cookie", ""))
            if not has_a:
                ident_a = await self._register_isolated(register, login)
            if not has_b:
                ident_b = await self._register_isolated(register, login)
            if ident_a is None and not has_a:
                self._log("Disposable account registration/login failed")
                return {"bootstrapped": False, "reason": "register_failed"}
            token_a = (ident_a or {}).get("token") or str(getattr(s, "identity_a_token", ""))
            token_b = (ident_b or {}).get("token") or str(getattr(s, "identity_b_token", ""))

            # Seeded parity victim: enumeration / unauthorized
            # password-change (api_security) need a known test account
            # whose password we may change and restore. A token-only
            # supplied account must never be that victim -- its
            # original password is unknown, so restore would be
            # impossible and the operator would be locked out of
            # password login. When both identities are operator-
            # supplied and no --auth-test-user/password was given,
            # register one disposable victim inside these same rails
            # (seeded auth_flow already registers disposable accounts,
            # e.g. for mass assignment) and publish it as auth_test_*.
            victim = None
            if (getattr(s, "scan_api_security", False)
                    and not ident_a and not ident_b
                    and not getattr(s, "auth_test_username", "")
                    and not getattr(s, "auth_test_password", "")):
                victim = await self._register_isolated(register, login)
                if victim:
                    self._log("Disposable victim account registered for "
                              "enumeration/password-change checks "
                              "(operator accounts never used as victim)")
                else:
                    self._log("Disposable victim registration failed; "
                              "password-change check will skip rather "
                              "than touch a supplied account")

            self._log(
                "Auth-flow identities: "
                f"A={'yes' if ident_a else 'no'} "
                f"B={'yes' if ident_b else 'no'} "
                f"cart_a={bool(ident_a and ident_a.get('cart_id') is not None)} "
                f"cart_b={bool(ident_b and ident_b.get('cart_id') is not None)} "
                f"endpoints={len(endpoints)}")
            self._publish_settings(register, login, profile, ident_a, ident_b,
                                   victim=victim)

            # Each proof is isolated: one proof throwing (or a target
            # 500ing on an injection probe) must not abort the rest.
            # State-changing identity proofs run before injection
            # probes, which are the most likely to destabilize a target.
            async def guarded(label, coro):
                try:
                    await coro
                except Exception as exc:
                    self._log(f"Auth-flow proof {label} error: {exc}")

            await guarded("mass_assignment", self._check_mass_assignment(
                session, register, login, profile, endpoints, token_a))
            if ident_a and ident_b:
                await guarded("basket_bola", self._check_basket_bola(
                    session, endpoints, ident_a, ident_b))
                await guarded("captcha_feedback",
                              self._check_captcha_feedback(
                                  session, endpoints, ident_a, ident_b))
            if ident_a:
                await guarded("catalog_tamper", self._check_catalog_tamper(
                    session, endpoints, ident_a))
            await guarded("templated_sqli", self._check_templated_sqli(
                session, endpoints, token_a))
            await guarded("login_sqli",
                          self._check_login_sqli(session, login))
            if token_a and token_b and token_a != token_b:
                await guarded("object_bola", self._check_object_bola(
                    session, endpoints, ident_a, token_a, token_b))
            return {"bootstrapped": bool(ident_a or ident_b),
                    "register_path": register.path, "login_path": login.path,
                    "profile_path": profile.path if profile else ""}

    @staticmethod
    def _find(endpoints: List[_Endpoint], pattern: re.Pattern,
              methods: Tuple[str, ...]) -> Optional[_Endpoint]:
        for wanted in methods + (None,):
            for ep in endpoints:
                if wanted and ep.method != wanted:
                    continue
                if pattern.search(ep.path):
                    return ep
        return None

    @staticmethod
    def _ident(username, password, email, token, login_body=""):
        claims = _jwt_claims(token)
        cart_id = None
        try:
            cart_id = _find_key_recursive(
                json.loads(login_body or "{}"), _CART_ID_KEYS)
        except ValueError:
            cart_id = None
        return {"username": username, "password": password,
                "email": email, "token": token, "claims": claims,
                "user_id": claims.get("id") or claims.get("sub"),
                "cart_id": cart_id}

    @staticmethod
    def _find_register(endpoints: List[_Endpoint]) -> Optional[_Endpoint]:
        # Strict-method register endpoint first. A GET/ROUTE register
        # *page* (SPA client route) must not shadow a user-collection
        # POST: posting credentials to the SPA shell registers nobody.
        for ep in endpoints:
            if ep.method in ("POST", "PUT") and _REGISTER_RE.search(ep.path):
                return ep
        # User-collection creation: POST /.../users (etc). Prefer one
        # whose discovered params look like credentials; a bare POST
        # collection is still a strong signal next to a login endpoint.
        cands = [e for e in endpoints
                 if e.method in ("POST", "PUT")
                 and _USER_COLLECTION_RE.search(e.path)]
        for e in cands:
            params = {str(x).lower() for x in e.params}
            if any("pass" in x for x in params) and \
                    any("email" in x or "user" in x for x in params):
                return e
        if cands:
            return cands[0]
        # Classic form apps: register page GET, POST to same URL.
        return AuthFlowScanner._find(endpoints, _REGISTER_RE, ("POST", "PUT"))

    @staticmethod
    def _find_profile(endpoints: List[_Endpoint]) -> Optional[_Endpoint]:
        for ep in endpoints:
            if ep.method == "GET" and ep.path.rstrip("/") in _PROFILE_PATHS:
                return ep
        for ep in endpoints:
            if ep.method == "GET" and re.search(
                    r"/(?:me|profile|whoami)/?$", ep.path, re.IGNORECASE):
                return ep
        return None

    def _publish_settings(self, register, login, profile, ident_a, ident_b,
                          victim=None) -> None:
        s = self._settings

        def publish(label: str, ident) -> None:
            # Cookie sessions belong in *_cookie/auth_cookie; putting
            # "cookie:JSESSIONID=.." in *_token made every downstream
            # scanner send it as a Bearer token and stay logged out.
            token = ident["token"] or ""
            if token.lower().startswith("cookie:"):
                setattr(s, f"identity_{label}_cookie",
                        token.split(":", 1)[1].strip())
                setattr(s, f"identity_{label}_token", "")
                if label == "a" and not getattr(s, "auth_cookie", ""):
                    s.auth_cookie = token.split(":", 1)[1].strip()
            else:
                setattr(s, f"identity_{label}_token", token)
                if label == "a" and not getattr(s, "auth_token", ""):
                    s.auth_token = token

        if ident_a:
            publish("a", ident_a)
            if not getattr(s, "auth_test_username", ""):
                s.auth_test_username = ident_a["username"]
                s.auth_test_password = ident_a["password"]
            s.auto_auth_a_username = ident_a["username"]
            s.auto_auth_a_password = ident_a["password"]
        if ident_b:
            publish("b", ident_b)
            s.auto_auth_b_username = ident_b["username"]
            s.auto_auth_b_password = ident_b["password"]
        if victim:
            s.auto_auth_victim_username = victim["username"]
            s.auto_auth_victim_password = victim["password"]
        # auth_test_* = the account downstream checks may treat as a
        # known/disposable test account: any auto-registered identity
        # (prefer A, then B, then the seeded victim), never an
        # operator-supplied session whose password we do not know.
        disposable = ident_a or ident_b or victim
        if disposable and not getattr(s, "auth_test_username", ""):
            s.auth_test_username = disposable["username"]
            s.auth_test_password = disposable["password"]
            s.auth_test_disposable = True
        if ident_a or ident_b or victim:
            s.auto_auth_flow = True
            s.auto_auth_register_url = register.url
            s.auto_auth_login_url = login.url
            s.auto_auth_profile_url = profile.url if profile else ""
            s.auto_auth_register_params = list(register.params)
            s.auto_auth_login_params = list(login.params)
        if not getattr(s, "auth_login_url", ""):
            s.auth_login_url = login.url
        self._log("Disposable identities ready for downstream auth lanes "
                  f"(A={'auto' if ident_a else 'operator'}, "
                  f"B={'auto' if ident_b else 'operator'})")

    # -- proof 1: templated-path SQLi ---------------------------------------
    async def _check_templated_sqli(self, session, endpoints, token_a: str) -> None:
        templates = [ep for ep in endpoints
                     if ep.method == "GET" and ep.path.count("{") == 1
                     and not re.search(r"/(?:password|email|delete)/?$", ep.path)]
        for ep in templates[:6]:
            control_id = "webripper-nonexistent-" + _secrets.token_hex(4)
            probes = {
                "control": control_id,
                "true": "' OR 1=1--",
                "false": "' OR 1=2--",
            }
            results: Dict[str, Tuple[int, str]] = {}
            for label, value in probes.items():
                url = re.sub(r"\{[^}]+\}", quote(value, safe=""), ep.url, count=1)
                status, _, body = await self._req(session, "GET", url,
                                                  headers=self._anon_headers())
                if status in (401, 403) and token_a:
                    status, _, body = await self._req(
                        session, "GET", url,
                        headers={**self._anon_headers(), **self._bearer(token_a)})
                results[label] = (status, body)
            true_status, true_body = results["true"]
            if true_status != 200 or not true_body.strip().startswith(("{", "[")):
                continue
            if results["control"][0] == 200 and results["control"][1] == true_body:
                continue  # catch-all route, not an oracle
            if results["false"][0] == 200 and results["false"][1] == true_body:
                continue  # false condition also returns the record
            if results["control"][0] == 200 and results["false"][0] == 200:
                continue  # every id resolves; no differential
            path = ep.path
            self._add_finding(Finding(
                severity=Severity.CRITICAL, confidence="VERIFIED",
                category="auth_flow",
                title=f"SQLi (path parameter): {path}",
                description=(
                    f"Templated route {path} returns a record for the "
                    f"injected id `' OR 1=1--` (HTTP 200) while a synthetic "
                    f"nonexistent id returns HTTP {results['control'][0]} and "
                    f"the false-condition control `' OR 1=2--` returns HTTP "
                    f"{results['false'][0]}. The path parameter reaches a SQL "
                    "query unsanitized."),
                evidence=(
                    f"control id -> HTTP {results['control'][0]}\n"
                    f"' OR 1=1-- -> HTTP 200 (record returned)\n"
                    f"' OR 1=2-- -> HTTP {results['false'][0]}"),
                url=ep.url,
                remediation="Use parameterized queries for path-parameter lookups; "
                            "never concatenate route values into SQL.",
                metadata={
                    "cwe": "CWE-89", "owasp": "API8:2023 - Security Misconfiguration",
                    "proof": {
                        "validator": "templated_path_sqli_differential",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {"method": "GET", "url": ep.url,
                                    "payload_true": "' OR 1=1--",
                                    "payload_false": "' OR 1=2--"},
                        "response": {"control_status": results["control"][0],
                                     "true_status": 200,
                                     "false_status": results["false"][0]},
                        "observed_delta": "true-condition returns record; "
                                          "control and false-condition do not",
                    },
                    "proof_attached": True,
                },
            ))
            return  # one templated SQLi proof is enough

    async def _check_login_sqli(self, session, login: _Endpoint) -> None:
        """Auth-bypass differential on the login endpoint itself."""
        async def attempt(username: str) -> Tuple[int, str]:
            status, _, body = await self._req(
                session, "POST", login.url, headers=self._anon_headers(),
                json_body=_auth_payload(login.params, username,
                                        "Wr-Wrong-" + _secrets.token_hex(4),
                                        "webripper@example.invalid"))
            return status, body

        base_status, base_body = await attempt(
            "webripper-nonexistent-" + _secrets.token_hex(4))
        if extract_token(base_body):
            return
        for true_payload, false_payload in (
                ("' OR 1=1--", "' OR 1=2--"),
                ("' OR '1'='1'--", "' OR '1'='2'--")):
            t_status, t_body = await attempt(true_payload)
            if t_status not in (200, 201) or not extract_token(t_body):
                continue
            f_status, f_body = await attempt(false_payload)
            if extract_token(f_body):
                continue
            self._add_finding(Finding(
                severity=Severity.CRITICAL, confidence="VERIFIED",
                category="auth_flow",
                title=f"SQLi (login auth bypass): {login.path}",
                description=(
                    f"Login at {login.path} issued a token for the injected "
                    f"username `{true_payload}` with a wrong password, while "
                    "a nonexistent user and the false-condition control were "
                    "denied. The login query is injectable."),
                evidence=(
                    f"nonexistent user -> HTTP {base_status} (no token)\n"
                    f"{true_payload} -> HTTP {t_status} (token issued)\n"
                    f"{false_payload} -> HTTP {f_status} (no token)"),
                url=login.url,
                remediation="Use parameterized queries in the login lookup and "
                            "verify the password hash outside SQL.",
                metadata={
                    "cwe": "CWE-89", "owasp": "API2:2023 - Broken Authentication",
                    "proof": {
                        "validator": "login_sqli_auth_bypass",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {"method": "POST", "url": login.url,
                                    "payload_true": true_payload,
                                    "payload_false": false_payload},
                        "response": {"baseline_status": base_status,
                                     "true_status": t_status,
                                     "false_status": f_status},
                        "observed_delta": "token issued only for true-condition payload",
                    },
                    "proof_attached": True,
                },
            ))
            return

    # -- proof 2: object BOLA canary -----------------------------------------
    async def _check_object_bola(self, session, endpoints, ident_a,
                                 token_a: str, token_b: str) -> None:
        collections = [ep for ep in endpoints
                       if ep.method == "POST" and "{" not in ep.path
                       and not _REGISTER_RE.search(ep.path)
                       and not _LOGIN_RE.search(ep.path)]
        templates = [ep for ep in endpoints
                     if ep.method == "GET" and ep.path.count("{") == 1]
        for coll in collections[:6]:
            item_templates = [t for t in templates
                              if t.path.rsplit("/", 1)[0] == coll.path.rstrip("/")]
            if not item_templates:
                continue
            template = item_templates[0]
            canary = "wr-canary-" + _secrets.token_hex(8)
            slug = "wr-obj-" + _secrets.token_hex(5)
            payload: Dict[str, Any] = {}
            title_field = ""
            for name in coll.params:
                low = name.lower()
                if _SECRET_FIELD_RE.search(low):
                    payload[name] = canary
                elif _TITLE_FIELD_RE.search(low):
                    payload[name] = slug
                    title_field = title_field or name
                elif any(k in low for k in ("price", "qty", "quantity", "amount", "count")):
                    payload[name] = 1
                elif "email" in low:
                    payload[name] = "webripper@example.invalid"
                else:
                    payload[name] = "webripper"
            if not payload or canary not in payload.values():
                continue
            status, _, _ = await self._req(
                session, "POST", coll.url,
                headers={**self._anon_headers(), **self._bearer(token_a)},
                json_body=payload)
            if status not in (200, 201, 204):
                continue
            item_url = re.sub(r"\{[^}]+\}", quote(slug, safe=""), template.url, count=1)
            b_status, _, b_body = await self._req(
                session, "GET", item_url,
                headers={**self._anon_headers(), **self._bearer(token_b)})
            if b_status != 200 or canary not in b_body:
                continue
            anon_status, _, anon_body = await self._req(
                session, "GET", item_url, headers=self._anon_headers())
            if canary in anon_body:
                continue  # public object, not BOLA
            owner = (ident_a or {}).get("username", "Identity A")
            self._add_finding(Finding(
                severity=Severity.HIGH, confidence="VERIFIED",
                category="auth_flow",
                title=f"BOLA (object secret readable by non-owner): {template.path}",
                description=(
                    f"Identity A created an object at {coll.path} containing a "
                    f"canary secret; Identity B (a different disposable "
                    f"account) read it back via {template.path} including the "
                    "secret, while anonymous access was denied "
                    f"(HTTP {anon_status}). Object-level authorization is "
                    "missing: any authenticated user can read any object."),
                evidence=(
                    f"POST {coll.path} as A -> HTTP {status} (canary object created)\n"
                    f"GET {template.path} as B -> HTTP 200 (canary secret present)\n"
                    f"GET {template.path} anonymous -> HTTP {anon_status} (no canary)"),
                url=item_url,
                remediation="Authorize object ownership server-side on every "
                            "item read; return 403/404 for non-owners.",
                metadata={
                    "cwe": "CWE-639",
                    "owasp": "API1:2023 - Broken Object Level Authorization",
                    "owner_identity": owner,
                    "proof": {
                        "validator": "bola_canary_object",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {"method": "GET", "url": item_url,
                                    "identity": "Identity B (non-owner)"},
                        "response": {"status": 200, "canary_present": True,
                                     "anonymous_status": anon_status},
                        "observed_delta": "non-owner read returned owner's canary secret; "
                                          "anonymous did not",
                    },
                    "proof_attached": True,
                },
            ))
            return

    # -- proof 3: registration mass assignment --------------------------------
    async def _check_mass_assignment(self, session, register, login, profile,
                                     endpoints, token_a: str) -> None:
        from .business import _privilege_state, _is_privileged
        # Baseline must be non-privileged in every observable channel:
        # profile response (when discovered) and the server-issued
        # JWT claims (many profile endpoints omit role entirely).
        base_state: Dict[str, Any] = {}
        if profile is not None:
            base_status, _, base_body = await self._req(
                session, "GET", profile.url,
                headers={**self._anon_headers(), **self._bearer(token_a)})
            if base_status == 200:
                base_state = _privilege_state(base_body)
        base_claims = _jwt_claims(token_a)
        if _is_privileged(base_state) or _is_privileged(
                {str(k).lower(): v for k, v in base_claims.items()}):
            return  # no clean non-privileged baseline
        if profile is None and not base_claims:
            return  # no channel to verify persistence through
        ident_c = await self._register_isolated(
            register, login, extra=dict(_PRIVILEGE_EXTRA))
        if not ident_c:
            return
        state_c: Dict[str, Any] = {}
        c_status = 0
        if profile is not None:
            c_status, _, c_body = await self._req(
                session, "GET", profile.url,
                headers={**self._anon_headers(),
                         **self._bearer(ident_c["token"])})
            if c_status == 200:
                state_c = _privilege_state(c_body)
        claims_c = {str(k).lower(): v for k, v in
                    (ident_c.get("claims") or {}).items()}
        if not _is_privileged(state_c) and _is_privileged(claims_c):
            # Server-issued token claims are persistence proof even
            # when the profile endpoint never exposes role.
            state_c = {k: v for k, v in claims_c.items()
                       if k in ("role", "is_admin", "isadmin", "admin",
                                "is_staff", "is_superuser")}
            c_status = 200
        if not _is_privileged(state_c):
            return
        elevated = sorted(k for k, v in state_c.items()
                          if v is True or (isinstance(v, str)
                                           and v.lower() in ("admin", "administrator",
                                                             "superuser", "staff")))
        self._add_finding(Finding(
            severity=Severity.CRITICAL, confidence="VERIFIED",
            category="auth_flow",
            title=f"Mass assignment of privilege fields at registration: {register.path}",
            description=(
                f"Registering a disposable account at {register.path} with "
                "client-supplied privilege fields (admin/is_admin/role) "
                f"persisted them: the "
                f"{'profile endpoint ' + profile.path if profile else 'server-issued token claims'} "
                f"reports {elevated} for the new account, while Identity A's "
                "baseline account is not privileged. Self-service privilege "
                "escalation."),
            evidence=(
                f"POST {register.path} with privilege fields -> account created\n"
                f"new account privileged state {state_c}\n"
                f"Identity A baseline -> not privileged"),
            url=register.url,
            remediation="Allowlist bindable registration fields server-side; "
                        "never bind role/admin fields from client input.",
            metadata={
                "cwe": "CWE-915",
                "owasp": "API3:2023 - Broken Object Property Level Authorization",
                "elevated_fields": elevated,
                "proof": {
                    "validator": "registration_mass_assignment",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "POST", "url": register.url,
                                "extra_fields": sorted(_PRIVILEGE_EXTRA)},
                    "response": {"profile_status": c_status,
                                 "privilege_state": {k: str(v) for k, v in state_c.items()}},
                    "observed_delta": "new account privileged; baseline account not",
                },
                "proof_attached": True,
            },
        ))
        # Best-effort cleanup of the disposable privileged account via a
        # discovered user-delete template (its own account only).
        for ep in endpoints:
            if ep.method == "DELETE" and ep.path.count("{") == 1 \
                    and re.search(r"user|account|member", ep.path, re.IGNORECASE):
                url = re.sub(r"\{[^}]+\}", quote(ident_c["username"], safe=""),
                             ep.url, count=1)
                await self._req(session, "DELETE", url,
                                headers={**self._anon_headers(),
                                         **self._bearer(ident_c["token"])})
                break


    # -- proof 4: basket/cart BOLA -------------------------------------------
    async def _check_basket_bola(self, session, endpoints,
                                 ident_a, ident_b) -> None:
        cart_a, cart_b = ident_a.get("cart_id"), ident_b.get("cart_id")
        if cart_a is None or cart_b is None or str(cart_a) == str(cart_b):
            return
        template = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if ep.method == "GET" and ep.path.count("{") == 1 and \
                    any(x in ("basket", "cart") for x in segs):
                template = ep
                break
        if template is None:
            return

        def url_for(cid):
            return re.sub(r"\{[^}]+\}", quote(str(cid), safe=""),
                          template.url, count=1)

        def has_basket(body, cid):
            return bool(re.search(
                r'"(?:id|basketId|cartId)"\s*:\s*"?'
                + re.escape(str(cid)) + r'"?(?=[,}])', body or ""))

        own_status, _, own_body = await self._req(
            session, "GET", url_for(cart_a),
            headers={**self._anon_headers(),
                     **self._bearer(ident_a["token"])})
        if own_status != 200 or not has_basket(own_body, cart_a):
            return  # positive control failed; id shape unproven
        cross_status, _, cross_body = await self._req(
            session, "GET", url_for(cart_b),
            headers={**self._anon_headers(),
                     **self._bearer(ident_a["token"])})
        if cross_status != 200 or not has_basket(cross_body, cart_b):
            return
        anon_status, _, anon_body = await self._req(
            session, "GET", url_for(cart_b), headers=self._anon_headers())
        if has_basket(anon_body, cart_b):
            return  # public basket, not BOLA
        fake_id = str(int(cart_b) + 999999) if str(cart_b).isdigit() \
            else str(cart_b) + "-wr-nonexistent"
        fake_status, _, fake_body = await self._req(
            session, "GET", url_for(fake_id),
            headers={**self._anon_headers(),
                     **self._bearer(ident_a["token"])})
        if fake_status == 200 and has_basket(fake_body, cart_b):
            return  # catch-all route echoes a fixed basket
        self._add_finding(Finding(
            severity=Severity.HIGH, confidence="VERIFIED",
            category="auth_flow",
            title=f"Basket BOLA (other user's basket readable): {template.path}",
            description=(
                f"Identity A read identity B's basket via {template.path} "
                "(basket id issued to B at login), while anonymous access "
                f"was denied (HTTP {anon_status}) and a nonexistent basket "
                "id did not return B's basket. Cart object-level "
                "authorization is missing."),
            evidence=(
                f"GET own basket as A -> HTTP 200 (own id present)\n"
                f"GET B's basket as A -> HTTP 200 (B's id present)\n"
                f"GET B's basket anonymous -> HTTP {anon_status}\n"
                f"GET nonexistent basket as A -> HTTP {fake_status}"),
            url=url_for(cart_b),
            remediation="Authorize basket/cart ownership server-side on "
                        "every read; derive the basket from the session, "
                        "not a client-supplied id.",
            metadata={
                "cwe": "CWE-639",
                "owasp": "API1:2023 - Broken Object Level Authorization",
                "proof": {
                    "validator": "basket_bola_differential",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "GET", "url": template.url,
                                "identity": "Identity A (non-owner)"},
                    "response": {"own_status": own_status,
                                 "cross_status": cross_status,
                                 "anonymous_status": anon_status,
                                 "nonexistent_status": fake_status},
                    "observed_delta": "non-owner read returned other "
                                      "identity's basket; anonymous and "
                                      "nonexistent controls did not",
                },
                "proof_attached": True,
            },
        ))

    # -- proof 5: low-privilege catalog tampering ----------------------------
    async def _check_catalog_tamper(self, session, endpoints,
                                    ident_a) -> None:
        from .business import _is_privileged
        claims = {str(k).lower(): v for k, v in
                  (ident_a.get("claims") or {}).items()}
        if _is_privileged(claims):
            return  # baseline account is privileged; nothing to prove
        collection = item_template = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not any(x in _CATALOG_SEGMENTS for x in segs):
                continue
            if "{" not in ep.path and ep.method == "GET":
                collection = collection or ep
            if ep.path.count("{") == 1 and ep.method in ("PUT", "PATCH"):
                item_template = item_template or ep
        if collection is None or item_template is None:
            return
        status, _, body = await self._req(
            session, "GET", collection.url,
            headers={**self._anon_headers(),
                     **self._bearer(ident_a["token"])})
        if status != 200:
            return
        try:
            data = json.loads(body)
        except ValueError:
            return
        items = data.get("data") if isinstance(data, dict) else data
        if not isinstance(items, list) or not items:
            return
        # Prefer an item whose description carries a link: replacing
        # its href is the classic catalog-tampering proof.
        item = next((i for i in items if isinstance(i, dict)
                     and "href" in str(i.get("description") or "")), None) \
            or next((i for i in items if isinstance(i, dict)
                     and i.get("id") is not None), None)
        if not item or item.get("id") is None:
            return
        canary = "wr-canary-" + _secrets.token_hex(6)
        original_desc = str(item.get("description") or "")
        if "href" in original_desc:
            tampered = re.sub(r'href\s*=\s*["\'][^"\']*["\']',
                              f'href="https://{canary}.example/"',
                              original_desc, count=1)
            if tampered == original_desc:
                tampered = original_desc + f" {canary}"
        else:
            tampered = (original_desc + f" {canary}").strip()
        item_url = re.sub(r"\{[^}]+\}", quote(str(item["id"]), safe=""),
                          item_template.url, count=1)
        payload = {"description": tampered}
        for k in ("name", "price"):
            if item.get(k) is not None:
                payload[k] = item[k]
        put_status, _, _ = await self._req(
            session, item_template.method, item_url,
            headers={**self._anon_headers(),
                     **self._bearer(ident_a["token"])},
            json_body=payload)
        if put_status not in (200, 201, 204):
            return
        get_status, _, get_body = await self._req(
            session, "GET", item_url, headers=self._anon_headers())
        persisted = get_status == 200 and canary in get_body
        # Always restore the original description, proof or not.
        restore = dict(payload, description=original_desc)
        restore_status, _, _ = await self._req(
            session, item_template.method, item_url,
            headers={**self._anon_headers(),
                     **self._bearer(ident_a["token"])},
            json_body=restore)
        if not persisted:
            return
        self._add_finding(Finding(
            severity=Severity.HIGH, confidence="VERIFIED",
            category="auth_flow",
            title=f"Product tampering by low-privilege user: {item_template.path}",
            description=(
                f"A disposable non-privileged account updated a catalog "
                f"product's description via {item_template.method} "
                f"{item_template.path}; an anonymous read-back contained "
                "the canary, proving the change persisted for everyone. "
                "The original description was restored afterwards "
                f"(restore HTTP {restore_status})."),
            evidence=(
                f"{item_template.method} {item_template.path} as customer "
                f"-> HTTP {put_status}\n"
                f"GET item anonymous -> HTTP {get_status} (canary present)\n"
                f"restore original -> HTTP {restore_status}"),
            url=item_url,
            remediation="Restrict catalog writes to admin roles "
                        "server-side (function-level authorization).",
            metadata={
                "cwe": "CWE-862",
                "owasp": "API5:2023 - Broken Function Level Authorization",
                "proof": {
                    "validator": "catalog_tamper_readback_restore",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": item_template.method,
                                "url": item_template.url,
                                "identity": "disposable customer"},
                    "response": {"put_status": put_status,
                                 "readback_status": get_status,
                                 "restore_status": restore_status},
                    "observed_delta": "customer write persisted in "
                                      "anonymous read-back; original "
                                      "restored",
                },
                "proof_attached": True,
            },
        ))

    # -- proof 6: captcha disclosure/reuse + forged feedback ownership -------
    async def _check_captcha_feedback(self, session, endpoints,
                                      ident_a, ident_b) -> None:
        captcha_ep = feedback_ep = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if ep.method == "GET" and "captcha" in segs:
                captcha_ep = captcha_ep or ep
            if ep.method == "POST" and "{" not in ep.path and \
                    any(x in _FEEDBACK_SEGMENTS for x in segs):
                feedback_ep = feedback_ep or ep
        if feedback_ep is None:
            for ep in endpoints:
                segs = [x.lower() for x in ep.path.split("/") if x]
                if ep.method == "GET" and "{" not in ep.path and \
                        any(x in _FEEDBACK_SEGMENTS for x in segs):
                    feedback_ep = _Endpoint("POST", ep.url, ep.params)
                    break
        if captcha_ep is None or feedback_ep is None:
            return
        auth_a = {**self._anon_headers(), **self._bearer(ident_a["token"])}

        async def fresh_captcha():
            status, _, body = await self._req(
                session, "GET", captcha_ep.url, headers=auth_a)
            if status != 200:
                return None, None
            try:
                data = json.loads(body)
            except ValueError:
                return None, None
            if isinstance(data, dict) and isinstance(data.get("data"), dict):
                data = data["data"]
            if not isinstance(data, dict):
                return None, None
            cid = next((data[k] for k in data
                        if k.lower() in ("captchaid", "captcha_id", "id")),
                       None)
            # Priority order matters: a "captcha" field may hold the
            # question/expression while "answer" holds the solution.
            by_lower = {k.lower(): data[k] for k in data}
            answer = next((str(by_lower[k]) for k in
                           ("answer", "solution", "captcha_answer",
                            "code", "captcha")
                           if isinstance(by_lower.get(k), (str, int))),
                          None)
            return cid, answer

        async def submit(comment, cid, answer, user_id):
            payload: Dict[str, Any] = {"comment": comment, "rating": 5}
            if cid is not None:
                payload["captchaId"] = cid
                payload["captcha"] = answer
            if user_id is not None:
                payload["UserId"] = user_id
            status, _, body = await self._req(
                session, "POST", feedback_ep.url, headers=auth_a,
                json_body=payload)
            return status, body

        async def readback():
            status, _, body = await self._req(
                session, "GET", feedback_ep.url, headers=auth_a)
            if status != 200:
                return []
            try:
                data = json.loads(body)
            except ValueError:
                return []
            items = data.get("data") if isinstance(data, dict) else data
            return items if isinstance(items, list) else []

        own_id, other_id = ident_a.get("user_id"), ident_b.get("user_id")
        cid, answer = await fresh_captcha()
        if cid is None:
            return
        disclosed = answer is not None
        # Negative control: wrong answer must be rejected, otherwise
        # acceptance below proves nothing about the captcha.
        wrong_status, _ = await submit(
            "wr-canary-wrong-" + _secrets.token_hex(4), cid,
            "wr-wrong-answer", own_id)
        if 200 <= wrong_status < 300:
            return
        reuse_canaries = []
        reuse_statuses = []
        if disclosed:
            for _ in range(2):
                canary = "wr-canary-" + _secrets.token_hex(6)
                st, _ = await submit(canary, cid, answer, own_id)
                reuse_statuses.append(st)
                if 200 <= st < 300:
                    reuse_canaries.append(canary)
        items = await readback()
        by_comment = {str(i.get("comment")): i for i in items
                      if isinstance(i, dict)}
        if disclosed and len(reuse_canaries) == 2 and \
                all(c in by_comment for c in reuse_canaries):
            self._add_finding(Finding(
                severity=Severity.MEDIUM, confidence="VERIFIED",
                category="auth_flow",
                title=f"CAPTCHA answer disclosed and reusable: {captcha_ep.path}",
                description=(
                    f"GET {captcha_ep.path} returns the captcha answer "
                    "in the response body, and the same captcha id + "
                    f"answer was accepted twice by POST {feedback_ep.path} "
                    "(both submissions persisted), while a wrong answer "
                    f"was rejected (HTTP {wrong_status}). The captcha "
                    "provides no bot resistance."),
                evidence=(
                    f"GET {captcha_ep.path} -> captchaId + answer disclosed\n"
                    f"POST feedback wrong answer -> HTTP {wrong_status}\n"
                    f"POST feedback correct answer x2 -> HTTP "
                    f"{reuse_statuses[0]}, {reuse_statuses[1]} "
                    "(both canaries in read-back)"),
                url=captcha_ep.url,
                remediation="Never return the captcha answer to the "
                            "client; invalidate each captcha after one "
                            "use server-side.",
                metadata={
                    "cwe": "CWE-804",
                    "owasp": "A04:2021 Insecure Design",
                    "proof": {
                        "validator": "captcha_disclosure_reuse",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {"method": "POST",
                                    "url": feedback_ep.url},
                        "response": {"wrong_status": wrong_status,
                                     "reuse_statuses": reuse_statuses},
                        "observed_delta": "same disclosed captcha "
                                          "accepted twice; wrong "
                                          "answer rejected",
                    },
                    "proof_attached": True,
                },
            ))
        # Forged ownership: fresh captcha, submit as A claiming B's id.
        if own_id is None or other_id is None or str(own_id) == str(other_id):
            return
        cid2, answer2 = await fresh_captcha()
        if cid2 is None or answer2 is None:
            return
        canary = "wr-canary-" + _secrets.token_hex(6)
        st, _ = await submit(canary, cid2, answer2, other_id)
        if not (200 <= st < 300):
            return
        items = await readback()
        forged = next((i for i in items if isinstance(i, dict)
                       and str(i.get("comment")) == canary), None)
        if not forged:
            return
        persisted_uid = next((forged[k] for k in forged
                              if k.lower() in ("userid", "user_id",
                                               "authorid", "author_id")),
                             None)
        if persisted_uid is None or str(persisted_uid) != str(other_id):
            return
        self._add_finding(Finding(
            severity=Severity.HIGH, confidence="VERIFIED",
            category="auth_flow",
            title=f"Forged feedback ownership (UserId tampering): {feedback_ep.path}",
            description=(
                f"Identity A submitted feedback to POST {feedback_ep.path} "
                "claiming identity B's user id; the persisted record "
                "shows B as author. Authorship is client-controlled."),
            evidence=(
                f"POST {feedback_ep.path} as A with UserId=B -> HTTP {st}\n"
                "GET feedback read-back -> canary record author id = B"),
            url=feedback_ep.url,
            remediation="Derive authorship from the authenticated "
                        "session server-side; ignore client-supplied "
                        "user ids.",
            metadata={
                "cwe": "CWE-472",
                "owasp": "API3:2023 - Broken Object Property Level Authorization",
                "proof": {
                    "validator": "forged_feedback_ownership",
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": {"method": "POST", "url": feedback_ep.url,
                                "identity": "Identity A claiming B"},
                    "response": {"status": st,
                                 "persisted_author_is_other": True},
                    "observed_delta": "record authored by B though "
                                      "submitted as A",
                },
                "proof_attached": True,
            },
        ))


async def _refresh(settings) -> bool:
    """Re-authenticate disposable identities; re-register if destroyed."""
    register_url = str(getattr(settings, "auto_auth_register_url", "") or "")
    login_url = str(getattr(settings, "auto_auth_login_url", "") or "")
    if not login_url:
        return False
    profile_url = str(getattr(settings, "auto_auth_profile_url", "") or "")
    reg_params = list(getattr(settings, "auto_auth_register_params", []) or [])
    login_params = list(getattr(settings, "auto_auth_login_params", []) or [])
    timeout = aiohttp.ClientTimeout(
        total=min(float(getattr(settings, "timeout", 15) or 15), 15.0))

    scanner = AuthFlowScanner.__new__(AuthFlowScanner)
    scanner._settings = settings
    scanner._report = None
    scanner._recon = None
    scanner._callback = lambda e: None
    scanner._findings = []
    scanner._anomalies = []
    scanner._anomaly_keys = set()
    scanner._ua_index = 0

    def _session():
        return aiohttp.ClientSession(
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            trace_configs=aiohttp_trace_configs(), timeout=timeout,
            connector=lab_connector(),
            headers=scanner._anon_headers())

    # Probe first: a live session needs no re-login (avoids lockouts).
    if profile_url and getattr(settings, "identity_a_token", ""):
        async with _session() as session:
            status, _, _ = await scanner._req(
                session, "GET", profile_url,
                headers={**scanner._anon_headers(),
                         **scanner._bearer(settings.identity_a_token)})
            if status == 200:
                return True
    login_ep = _Endpoint("POST", login_url, login_params)
    register_ep = _Endpoint("POST", register_url, reg_params) if register_url else None
    ok = True
    for label in ("a", "b"):
        username = str(getattr(settings, f"auto_auth_{label}_username", "") or "")
        password = str(getattr(settings, f"auto_auth_{label}_password", "") or "")
        if not username:
            continue
        # Fresh cookie jar per identity: logging B in while presenting
        # A's session cookie can rotate/invalidate A's session
        # (session-fixation protection), leaving downstream scanners
        # with a dead identity A.
        async with _session() as session:
            token = await scanner._login(session, login_ep, username, password)
            if not token and register_ep is not None:
                ident = await scanner._register_and_login(session, register_ep, login_ep)
                if ident:
                    old_username = username
                    username, password, token = (ident["username"],
                                                 ident["password"], ident["token"])
                    setattr(settings, f"auto_auth_{label}_username", username)
                    setattr(settings, f"auto_auth_{label}_password", password)
                    if label == "a" and \
                            getattr(settings, "auth_test_username", "") == old_username:
                        settings.auth_test_username = username
                        settings.auth_test_password = password
            if token:
                if token.lower().startswith("cookie:"):
                    cookie = token.split(":", 1)[1].strip()
                    setattr(settings, f"identity_{label}_cookie", cookie)
                    setattr(settings, f"identity_{label}_token", "")
                    if label == "a":
                        settings.auth_cookie = cookie
                else:
                    setattr(settings, f"identity_{label}_token", token)
                    if label == "a":
                        settings.auth_token = token
            else:
                ok = False
    return ok


def refresh_auto_session(settings) -> bool:
    """Worker hook: keep the disposable session alive across scanners.

    No-op unless auth_flow bootstrapped disposable identities. Probes
    the profile endpoint first; re-logs in on invalidation and
    re-registers a fresh disposable account if a probe destroyed it.
    """
    if not getattr(settings, "auto_auth_flow", False):
        return False
    # Seeded victim-only bootstrap: identities are the operator's, so
    # there is no disposable session to refresh (and never re-register
    # over a supplied identity).
    if not (getattr(settings, "auto_auth_a_username", "")
            or getattr(settings, "auto_auth_b_username", "")):
        return False
    try:
        return bool(run_coro_sync(_refresh(settings)))
    except Exception:
        return False
