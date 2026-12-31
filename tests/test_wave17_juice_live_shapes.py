"""Wave17 JUICE live shapes: status-first 2FA, Z85 coupon, cookie JWT.

Generic shapes learned from a live authorized local target (no
target-specific names in product code):
  * JWT identity endpoint is cookie-transport only and answers
    anonymous requests with 200 + empty user object; a second
    endpoint rejects anon/garbage with 401 and (vuln twin) accepts
    alg=none and HS256 signed with an exposed RSA public-key PEM
    fetched from a well-known key path (no JWKS published).
  * 2FA enrollment is status-first: GET status returns the TOTP
    secret + setupToken, POST setup requires password + setupToken
    + initialToken in one call; login then returns 401 with a nested
    tmpToken. Vuln twin allows tmpToken/TOTP replay and unlimited
    wrong codes; hardened twin is single-use and locks out (429).
  * Coupon codes are Z85-encoded ``MMMYY-DD`` lines in an exposed
    file whose finding evidence only carries a truncated snippet,
    so codes must be harvested by fetching the exposed file itself.
    Expired observed code is rejected; the structured transform to
    the current month is accepted and returns a discount field
    (basket itself carries no total). Hardened twin uses a ledger.

127.0.0.1 ephemeral ports only. Secrets/codes never in findings.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)
from tests.test_wave16_juice_classes import _E, _N, _TOTP_SECRET, _public_pem

_Z85 = ("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        ".-:+=^!/*?&<>()[]{}@%$#")
_MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN",
           "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"]


def _z85_encode(raw: bytes) -> str:
    out = ""
    for i in range(0, len(raw), 4):
        v = int.from_bytes(raw[i:i + 4], "big")
        chunk = ""
        for _ in range(5):
            chunk = _Z85[v % 85] + chunk
            v //= 85
        out += chunk
    return out


def _z85_decode(text: str) -> bytes:
    out = b""
    for i in range(0, len(text), 5):
        v = 0
        for c in text[i:i + 5]:
            v = v * 85 + _Z85.index(c)
        out += v.to_bytes(4, "big")
    return out


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_dec(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _totp(secret_b32: str) -> str:
    key = base64.b32decode(secret_b32)
    counter = int(time.time() // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0]
            & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def _jwt(claims, header=None, sig="sig"):
    hdr = header or {"alg": "RS256", "typ": "JWT"}
    return (f"{_b64u(json.dumps(hdr, separators=(',', ':')).encode())}."
            f"{_b64u(json.dumps(claims, separators=(',', ':')).encode())}.{sig}")


class _State:
    def __init__(self):
        self.users = {}
        self.next_id = 10
        self.twofa = {}        # email -> enabled bool
        self.tmp_tokens = {}   # tmp -> {"email","used","wrong"}
        self.baskets = {}      # bid -> coupon code or None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hardened = False
    state = None
    hits = None
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def handle_error(self, request, client_address):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            data = {}
        return data if isinstance(data, dict) else {}

    def _claims(self, token):
        parts = (token or "").split(".")
        if len(parts) != 3:
            return None, None, ""
        try:
            header = json.loads(_b64u_dec(parts[0]))
            claims = json.loads(_b64u_dec(parts[1]))
        except Exception:
            return None, None, ""
        return header, claims, parts[2]

    def _caller(self, transport):
        if transport == "cookie":
            m = re.search(r"(?:^|;\s*)token=([^;]+)",
                          self.headers.get("Cookie") or "")
            token = m.group(1) if m else ""
        else:
            auth = self.headers.get("Authorization") or ""
            token = auth[7:] if auth.startswith("Bearer ") else ""
        header, claims, sig = self._claims(token)
        if not claims:
            return None
        data = claims.get("data") or claims
        if sig == "sig" and header.get("alg") == "RS256":
            return data
        if self.hardened:
            return None
        alg = str(header.get("alg") or "")
        if alg.lower() == "none" and not sig:
            return data
        if alg == "HS256":
            signing = ".".join(token.split(".")[:2]).encode()
            try:
                sig_b = _b64u_dec(sig) if sig else b""
            except Exception:
                sig_b = b""
            pem = _public_pem(_N, _E)
            for key in (pem.encode(), pem.rstrip("\n").encode(), b""):
                if hmac.compare_digest(
                        hmac.new(key, signing, hashlib.sha256).digest(),
                        sig_b):
                    return data
        return None

    def do_GET(self):
        path = unquote(urlparse(self.path).path)
        st = self.state
        with self.lock:
            self.hits.append(("GET", path))
        if path == "/encryptionkeys/jwt.pub":
            return self._send(200, _public_pem(_N, _E), "text/plain")
        if path in ("/ftp/", "/ftp"):
            return self._send(
                200,
                '<html><a href="legal.md">legal.md</a>'
                '<a href="coupons_2013.md.bak">coupons</a></html>',
                "text/html")
        if path == "/ftp/legal.md":
            return self._send(200, "legal\n", "text/plain")
        if path == "/ftp/coupons_2013.md.bak":
            return self._send(403, '{"error":"forbidden"}')
        if path == "/ftp/coupons_2013.md.bak%00.md":
            lines = [_z85_encode(f"{m}13-10".encode()) for m in _MONTHS]
            return self._send(200, "\n".join(lines) + "\n", "text/plain")
        if path == "/rest/user/whoami":
            caller = self._caller("cookie")
            if not caller:
                return self._send(200, '{"user":{}}')
            return self._send(200, json.dumps({"user": {
                "id": caller.get("id"), "email": caller.get("email"),
                "role": caller.get("role")}}))
        if path.rstrip("/") == "/rest/user/authentication-details":
            caller = self._caller("bearer")
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            return self._send(200, json.dumps({"data": [{
                "id": caller.get("id"), "email": caller.get("email"),
                "role": caller.get("role")}]}))
        if path == "/rest/2fa/status":
            caller = self._caller("bearer")
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            if st.twofa.get(caller.get("email")):
                return self._send(200, '{"setup":true}')
            return self._send(200, json.dumps({
                "setup": False, "secret": _TOTP_SECRET,
                "email": caller.get("email"), "setupToken": "setup-1"}))
        m = re.match(r"^/rest/basket/(\d+)$", path)
        if m:
            caller = self._caller("bearer")
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            if self.hardened and int(m.group(1)) != caller.get("id", 0) + 100:
                return self._send(403, '{"error":"forbidden"}')
            bid = int(m.group(1))
            return self._send(200, json.dumps({"data": {
                "id": bid, "coupon": st.baskets.get(bid),
                "Products": [{"id": 1, "price": 1.99}]}}))
        return self._send(404, '{"error":"not found"}')

    def do_POST(self):
        path = unquote(urlparse(self.path).path)
        st = self.state
        with self.lock:
            self.hits.append(("POST", path))
        data = self._body()
        if path.rstrip("/") == "/api/Users":
            email, password = data.get("email"), data.get("password")
            if not isinstance(email, str) or not isinstance(password, str) \
                    or not email or not password:
                return self._send(400, '{"error":"email/password required"}')
            user = {"id": st.next_id, "email": email,
                    "password": password,
                    "role": "admin" if (not self.hardened
                                        and data.get("role") == "admin")
                    else "customer"}
            st.next_id += 1
            st.users[email] = user
            return self._send(201, json.dumps({"data": {
                "id": user["id"], "email": email, "role": user["role"]}}))
        if path == "/rest/user/login":
            email, password = data.get("email"), data.get("password")
            user = st.users.get(email) if isinstance(email, str) else None
            if not user or user["password"] != password:
                return self._send(401, '{"error":"invalid credentials"}')
            if st.twofa.get(email):
                tmp = f"tmp-{user['id']}-{len(st.tmp_tokens)}"
                st.tmp_tokens[tmp] = {"email": email, "used": False,
                                      "wrong": 0}
                return self._send(401, json.dumps({
                    "status": "totp_token_required",
                    "data": {"tmpToken": tmp}}))
            token = _jwt({"data": {"id": user["id"], "email": email,
                                   "role": user["role"]},
                          "bid": user["id"] + 100})
            return self._send(200, json.dumps({"authentication": {
                "token": token, "bid": user["id"] + 100,
                "umail": email}}))
        if path == "/rest/2fa/setup":
            caller = self._caller("bearer")
            if not caller:
                return self._send(401, "")
            user = st.users.get(caller.get("email") or "")
            if not user or user["password"] != data.get("password") \
                    or data.get("setupToken") != "setup-1" \
                    or str(data.get("initialToken") or "") != _totp(_TOTP_SECRET):
                return self._send(401, "")
            st.twofa[user["email"]] = True
            return self._send(200, "")
        if path == "/rest/2fa/verify":
            rec = st.tmp_tokens.get(str(data.get("tmpToken") or ""))
            if not rec:
                return self._send(401, "")
            if self.hardened and (rec["used"] or rec["wrong"] >= 5):
                return self._send(429, "")
            if str(data.get("totpToken") or "") != _totp(_TOTP_SECRET):
                rec["wrong"] += 1
                if self.hardened and rec["wrong"] >= 5:
                    return self._send(429, "")
                return self._send(401, "")
            rec["used"] = True
            user = st.users[rec["email"]]
            token = _jwt({"data": {"id": user["id"], "email": rec["email"],
                                   "role": user["role"]},
                          "bid": user["id"] + 100})
            return self._send(200, json.dumps({"authentication": {
                "token": token, "bid": user["id"] + 100}}))
        if path == "/rest/2fa/disable":
            caller = self._caller("bearer")
            if not caller:
                return self._send(401, "")
            user = st.users.get(caller.get("email") or "")
            if not user or user["password"] != data.get("password"):
                return self._send(401, "")
            st.twofa[user["email"]] = False
            return self._send(200, "")
        return self._send(404, '{"error":"not found"}')

    def do_PUT(self):
        path = unquote(urlparse(self.path).path)
        st = self.state
        with self.lock:
            self.hits.append(("PUT", path))
        self._body()
        m = re.match(r"^/rest/basket/(\d+)/coupon/(.+)$", path)
        if m:
            if not self._caller("bearer"):
                return self._send(401, '{"error":"unauthorized"}')
            bid, code = int(m.group(1)), unquote(m.group(2))
            try:
                plain = _z85_decode(code).decode()
            except Exception:
                plain = ""
            mm = re.match(r"^(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|"
                          r"NOV|DEC)(\d{2})-(\d{2})$", plain)
            now = time.gmtime()
            current = f"{_MONTHS[now.tm_mon - 1]}{now.tm_year % 100:02d}"
            if not mm or plain[:5] != current or self.hardened:
                return self._send(404, "Invalid coupon.")
            st.baskets[bid] = code
            return self._send(200, json.dumps(
                {"discount": int(mm.group(3))}))
        return self._send(404, '{"error":"not found"}')


@pytest.fixture(params=[False, True], ids=["vuln", "hardened"])
def server(request):
    _Handler.hardened = request.param
    _Handler.state = _State()
    _Handler.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", request.param
    srv.shutdown()
    srv.server_close()


def _recon(base):
    paths = [
        ("/api/Users/", {"method": "POST", "params": []}),
        ("/rest/user/login", {"method": "POST",
                              "params": ["username", "password"]}),
        ("/rest/user/whoami", {"method": "GET", "params": []}),
        ("/rest/user/authentication-details/",
         {"method": "GET", "params": []}),
        ("/rest/basket/{id}", {"method": "GET", "params": ["id"]}),
        ("/rest/basket/{id}/coupon/{id}",
         {"method": "PUT", "params": ["id"]}),
        ("/rest/2fa/status", {"method": "GET", "params": []}),
        ("/rest/2fa/setup", {"method": "POST",
                             "params": ["initialToken", "password",
                                        "setupToken"]}),
        ("/rest/2fa/verify", {"method": "POST",
                              "params": ["tmpToken", "totpToken"]}),
        ("/rest/2fa/disable", {"method": "POST", "params": ["password"]}),
    ]
    findings = [Finding(severity=Severity.INFO, category="endpoints",
                        title=p, description="discovered", url=base + p,
                        confidence="INFO", metadata=dict(m))
                for p, m in paths]
    # Ordering-realistic: auth_flow runs before cold_proof, so no
    # exposed-file finding exists yet; only directory endpoints.
    for p in ("/ftp/", "/ftp/legal.md"):
        findings.append(Finding(
            severity=Severity.INFO, category="endpoints", title=p,
            description="discovered", url=base + p,
            confidence="INFO", metadata={"method": "GET",
                                         "params": []}))
    recon = ReconReport(url=base)
    recon.scan_results = [ScanResult(scanner_name="endpoints",
                                     findings=findings)]
    return recon


def test_live_shapes_convert(server):
    base, hardened = server
    from app.scanners.auth_flow import AuthFlowScanner
    from app.scanners.jwt import JWTScanner
    recon = _recon(base)
    settings = RipperSettings(url=base, timeout=5)
    settings.authorized = True
    settings.scan_bola = True
    auth = AuthFlowScanner(RipReport(url=base), settings, recon=recon)
    auth._recon = recon
    result = auth.scan()
    assert getattr(settings, "identity_a_token", "")
    jwt = JWTScanner(RipReport(url=base), settings, recon=recon)
    jwt._recon = recon
    jwt_result = jwt.scan()
    findings = result.findings + jwt_result.findings
    blob = json.dumps([f.__dict__ for f in findings], default=str)
    assert _TOTP_SECRET not in blob
    check_ids = {(f.metadata or {}).get("check_id") for f in findings}
    verified_ids = {(f.metadata or {}).get("check_id")
                    for f in findings if f.confidence == "VERIFIED"}
    # 2FA was enrolled on the disposable account and cleaned up.
    assert not any(_Handler.state.twofa.values())
    if hardened:
        assert not verified_ids, verified_ids
        assert "two_factor_rate_limit_absent" not in check_ids
        return
    # Coupon: Z85 current-month transform of an observed expired code.
    assert "coupon_forgery" in verified_ids, verified_ids
    # 2FA: status-first enrollment reached verify; replay + no rate
    # limit are the live weaknesses (bypass itself is rejected).
    assert "two_factor_replay" in verified_ids, verified_ids
    assert "two_factor_rate_limit_absent" in check_ids, check_ids
    assert "two_factor_bypass" not in verified_ids
    # JWT: alg=none (cookie whoami canary and/or bearer endpoint) and
    # RS->HS confusion with the exposed PEM (no JWKS published).
    assert "jwt_alg_none_escalated" in verified_ids, verified_ids
    assert "jwt_alg_confusion_public_key" in verified_ids, verified_ids


def test_coupon_mutations_z85_current_month():
    from app.scanners.auth_flow import AuthFlowScanner
    expired = _z85_encode(b"JAN13-10")
    mutations = AuthFlowScanner._coupon_mutations(expired)
    plains = []
    for m in mutations:
        try:
            plains.append(_z85_decode(m).decode())
        except Exception:
            pass
    now = time.gmtime()
    current = f"{_MONTHS[now.tm_mon - 1]}{now.tm_year % 100:02d}"
    assert f"{current}-10" in plains, plains
