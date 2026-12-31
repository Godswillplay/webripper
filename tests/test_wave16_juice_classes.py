"""Wave16 JUICE-CLASSES: XXE, NoSQL, JWT kid/alg-confusion, 2FA,
file upload, coupon/business-logic -- generic shapes, secure twins.

Generic shapes only (no target-specific names in product code):
  * JWT: RS256 token, profile endpoint; vuln twin accepts alg=none
    (incl. case variants) with escalated claims, kid=/dev/null signed
    with the empty key, kid SQLi UNION SELECT known-key, embedded-jwk
    self-signed RS256, and RS->HS confusion signed with the public key
    reconstructed from the published JWKS. Hardened twin rejects all.
  * NoSQL: operator-object filter (``id[$ne]=``) returns records a
    nonexistent exact id and ``$eq`` control do not; operator-id
    PATCH on a reviews collection rewrites every entry (read-back +
    restore). Hardened twin strict-types ids.
  * XXE: XML content-type switch on a complaints POST and XML file
    upload expand an internal-entity canary. Hardened twin rejects
    XML / does not expand. No external file is ever read or stored.
  * Upload: endpoint is NOT in the discovered surface -- well-known
    upload paths under discovered prefixes must find it; dangerous
    type (.html canary) accepted and retrievable; oversize accepted.
    Hardened twin allowlists types and caps size.
  * 2FA: setup discloses a TOTP secret to the enrolling disposable
    account (normal), confirm enables it; vuln twin then still logs
    in with a full token (2FA not enforced) -- hardened twin demands
    verify and rejects empty/wrong codes. Secret never in findings.
  * Coupon: expired codes harvested from an exposed-file finding;
    base64/date-structured code mutated to a future date is accepted
    and discounts the basket, expired original + random code are
    rejected controls; re-applying stacks. Hardened twin validates
    server-side. Codes are never guessed from scratch.

127.0.0.1 ephemeral ports only.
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
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)

# Fixed RSA key for JWKS/confusion fixture (test-only primes).
_P = 170141183460469231731687303715884105727
_Q = 170141183460469231731687303715884105721
_N = _P * _Q
_E = 65537
_TOTP_SECRET = "JBSWY3DPEHPK3PXP"  # base32 test secret


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_dec(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _der_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(x: int) -> bytes:
    raw = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(0x02, raw)


def _public_pem(n: int, e: int) -> str:
    """SubjectPublicKeyInfo PEM for an RSA key (fixture-side encoder)."""
    rsa_pub = _der(0x30, _der_int(n) + _der_int(e))
    alg = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101"))
               + _der(0x05, b""))
    spki = _der(0x30, alg + _der(0x03, b"\x00" + rsa_pub))
    b64 = base64.b64encode(spki).decode()
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{lines}\n-----END PUBLIC KEY-----\n"


def _totp(secret_b32: str, when: float | None = None) -> str:
    key = base64.b32decode(secret_b32)
    counter = int((when or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def _jwt(claims, header=None, sig="sig"):
    hdr = header or {"alg": "RS256", "typ": "JWT"}
    return (f"{_b64u(json.dumps(hdr, separators=(',', ':')).encode())}."
            f"{_b64u(json.dumps(claims, separators=(',', ':')).encode())}.{sig}")


class _State:
    def __init__(self):
        self.users = {}
        self.next_id = 10
        self.orders = [{"id": "ord-1", "total": 42}, {"id": "ord-2", "total": 7}]
        self.reviews = [{"_id": 1, "message": "orig-one"},
                        {"_id": 2, "message": "orig-two"}]
        self.uploads = {}
        self.baskets = {}      # bid -> {"total":100,"discount":0}
        self.twofa = {}        # email -> {"enabled":bool}
        self.tmp_tokens = {}   # tmp -> email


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

    def _raw(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _body(self):
        try:
            return json.loads(self._raw() or b"{}")
        except ValueError:
            return {}

    # -- JWT verification (vuln twin implements the classic flaws) --
    def _caller(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        token = auth[7:]
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            header = json.loads(_b64u_dec(parts[0]))
            claims = json.loads(_b64u_dec(parts[1]))
        except Exception:
            return None
        data = claims.get("data") or claims
        if parts[2] == "sig" and header.get("alg") == "RS256":
            return data
        if self.hardened:
            return None
        alg = str(header.get("alg") or "")
        signing = f"{parts[0]}.{parts[1]}".encode()
        try:
            sig = _b64u_dec(parts[2]) if parts[2] else b""
        except Exception:
            sig = b""
        if alg.lower() == "none" and not parts[2]:
            return data
        kid = str(header.get("kid") or "")
        if alg == "HS256" and (kid.endswith("/dev/null") or kid == "/dev/null"):
            if hmac.compare_digest(
                    hmac.new(b"", signing, hashlib.sha256).digest(), sig):
                return data
        m = re.search(r"UNION\s+SELECT\s+'([^']+)'", kid, re.I)
        if alg == "HS256" and m:
            if hmac.compare_digest(
                    hmac.new(m.group(1).encode(), signing,
                             hashlib.sha256).digest(), sig):
                return data
        if alg == "HS256":  # RS->HS confusion: public key as HMAC secret
            pem = _public_pem(_N, _E)
            for key in (pem.encode(), pem.rstrip("\n").encode()):
                if hmac.compare_digest(
                        hmac.new(key, signing, hashlib.sha256).digest(), sig):
                    return data
        jwk = header.get("jwk")
        if alg == "RS256" and isinstance(jwk, dict) and jwk.get("n"):
            try:
                n = int.from_bytes(_b64u_dec(jwk["n"]), "big")
                e = int.from_bytes(_b64u_dec(jwk["e"]), "big")
                k = (n.bit_length() + 7) // 8
                em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
                digest = hashlib.sha256(signing).digest()
                if em.endswith(digest) and b"\x00\x01" in em[:4]:
                    return data
            except Exception:
                pass
        return None

    def do_GET(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        st = self.state
        with self.lock:
            self.hits.append(("GET", path))
        if path == "/.well-known/openid-configuration":
            host = self.headers.get("Host") or "127.0.0.1"
            return self._send(200, json.dumps(
                {"issuer": f"http://{host}",
                 "jwks_uri": f"http://{host}/.well-known/jwks.json"}))
        if path == "/.well-known/jwks.json":
            n_b = _N.to_bytes((_N.bit_length() + 7) // 8, "big")
            e_b = _E.to_bytes(3, "big")
            return self._send(200, json.dumps({"keys": [
                {"kty": "RSA", "kid": "test-key", "n": _b64u(n_b),
                 "e": _b64u(e_b)}]}))
        if path == "/rest/user/whoami":
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            return self._send(200, json.dumps({"user": {
                "id": caller.get("id"), "email": caller.get("email"),
                "role": caller.get("role")}}))
        if path == "/rest/order-history/orders":
            if not self._caller():
                return self._send(401, '{"error":"unauthorized"}')
            qs = parse_qs(p.query)
            if "id" in qs:
                wanted = qs["id"][0]
                return self._send(200, json.dumps(
                    {"data": [o for o in st.orders if o["id"] == wanted]}))
            for key, vals in qs.items():
                m = re.match(r"id\[(\$\w+)\]", key)
                if m and not self.hardened:
                    op, val = m.group(1), vals[0]
                    if op == "$ne":
                        rows = [o for o in st.orders if o["id"] != val]
                    elif op == "$eq":
                        rows = [o for o in st.orders if o["id"] == val]
                    else:
                        rows = []
                    return self._send(200, json.dumps({"data": rows}))
                if m and self.hardened:
                    return self._send(400, '{"error":"bad id type"}')
            return self._send(200, json.dumps({"data": st.orders}))
        if re.match(r"^/rest/products/\d+/reviews$", path):
            return self._send(200, json.dumps({"data": st.reviews}))
        if path.startswith("/rest/basket/"):
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            if self.hardened:
                try:
                    if int(path.rsplit("/", 1)[1]) != caller["id"] + 100:
                        return self._send(403, '{"error":"forbidden"}')
                except (ValueError, KeyError, TypeError):
                    pass
            try:
                bid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(404, '{"error":"not found"}')
            basket = st.baskets.setdefault(bid, {"total": 100, "discount": 0})
            return self._send(200, json.dumps({"data": {
                "id": bid, "total": basket["total"] - basket["discount"],
                "discount": basket["discount"]}}))
        if path == "/rest/2fa/status":
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            enabled = st.twofa.get(caller.get("email"), {}).get("enabled", False)
            return self._send(200, json.dumps({"setup": enabled}))
        if path.startswith("/uploads/"):
            name = path.rsplit("/", 1)[1]
            if name in st.uploads:
                ctype = ("text/html" if name.endswith(".html")
                         else "application/octet-stream")
                return self._send(200, st.uploads[name], ctype)
            return self._send(404, "nope", "text/plain")
        return self._send(404, '{"error":"not found"}')

    def do_POST(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        st = self.state
        with self.lock:
            self.hits.append(("POST", path))
        if path == "/file-upload":
            raw = self._raw()
            m = re.search(rb'filename="([^"]+)"', raw)
            name = m.group(1).decode() if m else "file.bin"
            # crude multipart payload extraction
            payload = raw.split(b"\r\n\r\n", 1)[-1].rsplit(b"\r\n--", 1)[0]
            if self.hardened and not name.lower().endswith((".txt", ".pdf")):
                return self._send(400, '{"error":"file type not allowed"}')
            if self.hardened and len(payload) > 100_000:
                return self._send(413, '{"error":"file too large"}')
            if name.lower().endswith(".xml"):
                text = payload.decode("utf-8", "ignore")
                ext = re.search(r'<!ENTITY\s+\w+\s+SYSTEM\s+"([^"]+)"', text)
                if ext and not self.hardened:
                    return self._send(500, json.dumps(
                        {"error": f"failed to load external entity {ext.group(1)}"}))
                ent = re.search(r'<!ENTITY\s+\w+\s+"([^"]+)"', text)
                if ent and not self.hardened:
                    return self._send(200, json.dumps(
                        {"status": "success", "parsed": ent.group(1)}))
                return self._send(400, '{"error":"xml rejected"}')
            st.uploads[name] = payload
            return self._send(200, json.dumps(
                {"status": "success", "url": f"/uploads/{name}"}))
        raw_body = self._raw()
        try:
            data = json.loads(raw_body or b"{}")
        except ValueError:
            data = {}
        if path.rstrip("/") == "/api/Users":
            email = str(data.get("email") or "")
            password = str(data.get("password") or "")
            if not email or not password:
                return self._send(400, '{"error":"email/password required"}')
            user = {"id": st.next_id, "email": email,
                    "password": password, "role": "customer"}
            st.next_id += 1
            st.users[email] = user
            return self._send(201, json.dumps({"status": "success", "data": {
                "id": user["id"], "email": email, "role": "customer"}}))
        if path == "/rest/user/login":
            user = st.users.get(str(data.get("email") or ""))
            if not user or user["password"] != str(data.get("password") or ""):
                return self._send(401, '{"error":"invalid credentials"}')
            enabled = st.twofa.get(user["email"], {}).get("enabled", False)
            if enabled and self.hardened:
                tmp = f"tmp-{user['id']}-{len(st.tmp_tokens)}"
                st.tmp_tokens[tmp] = user["email"]
                return self._send(200, json.dumps(
                    {"tmpToken": tmp, "twoFactorRequired": True}))
            token = _jwt({"data": {"id": user["id"], "email": user["email"],
                                   "role": user["role"]},
                          "bid": user["id"] + 100})
            return self._send(200, json.dumps({"authentication": {
                "token": token, "bid": user["id"] + 100,
                "umail": user["email"]}}))
        if path.rstrip("/") == "/api/Complaints":
            ctype = self.headers.get("Content-Type") or ""
            if "xml" in ctype:
                text = raw_body.decode("utf-8", "ignore")
                ext = re.search(r'<!ENTITY\s+\w+\s+SYSTEM\s+"([^"]+)"', text)
                if ext and not self.hardened:
                    return self._send(500, json.dumps(
                        {"error": f"failed to load external entity {ext.group(1)}"}))
                ent = re.search(r'<!ENTITY\s+\w+\s+"([^"]+)"', text)
                marker = ent.group(1) if ent else ""
                if marker and not self.hardened:
                    return self._send(201, json.dumps(
                        {"status": "success", "data": {"message": marker}}))
                return self._send(400, '{"error":"xml rejected"}')
            return self._send(201, json.dumps({"status": "success", "data": {
                "message": str(data.get("message") or "")}}))
        if path == "/rest/2fa/setup":
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            user = st.users.get(caller.get("email") or "")
            if not user or user["password"] != str(data.get("password") or ""):
                return self._send(401, '{"error":"bad password"}')
            if data.get("initialToken") or data.get("setupToken"):
                code = str(data.get("initialToken") or data.get("totpToken") or "")
                if code != _totp(_TOTP_SECRET):
                    return self._send(401, '{"error":"bad totp"}')
                st.twofa[user["email"]] = {"enabled": True}
                return self._send(200, json.dumps({"setup": True}))
            return self._send(200, json.dumps(
                {"secret": _TOTP_SECRET, "setupToken": "setup-1"}))
        if path == "/rest/2fa/verify":
            tmp = str(data.get("tmpToken") or "")
            email = st.tmp_tokens.get(tmp)
            if not email:
                return self._send(401, '{"error":"bad tmp token"}')
            # Hardened twin: tmpToken single-use + verify lockout.
            used = getattr(st, "tmp_used", None)
            if used is None:
                used = st.tmp_used = {}
            rec = used.setdefault(tmp, {"used": False, "wrong": 0})
            if self.hardened and (rec["used"] or rec["wrong"] >= 5):
                return self._send(429, '{"error":"locked out"}')
            if str(data.get("totpToken") or "") != _totp(_TOTP_SECRET):
                rec["wrong"] += 1
                if self.hardened and rec["wrong"] >= 5:
                    return self._send(429, '{"error":"locked out"}')
                return self._send(401, '{"error":"bad totp"}')
            rec["used"] = True
            user = st.users[email]
            token = _jwt({"data": {"id": user["id"], "email": email,
                                   "role": user["role"]},
                          "bid": user["id"] + 100})
            return self._send(200, json.dumps({"authentication": {
                "token": token, "bid": user["id"] + 100}}))
        if path == "/rest/2fa/disable":
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            user = st.users.get(caller.get("email") or "")
            if not user or user["password"] != str(data.get("password") or ""):
                return self._send(401, '{"error":"bad password"}')
            st.twofa[user["email"]] = {"enabled": False}
            return self._send(200, json.dumps({"setup": False}))
        return self._send(404, '{"error":"not found"}')

    def do_PUT(self):
        path = unquote(urlparse(self.path).path)
        st = self.state
        with self.lock:
            self.hits.append(("PUT", path))
        data = self._body()
        m = re.match(r"^/rest/basket/(\d+)/coupon/(.+)$", path)
        if m:
            if not self._caller():
                return self._send(401, '{"error":"unauthorized"}')
            bid, code = int(m.group(1)), unquote(m.group(2))
            basket = st.baskets.setdefault(bid, {"total": 100, "discount": 0})
            decoded = code
            try:
                decoded = base64.b64decode(code + "=" * (-len(code) % 4),
                                           validate=False).decode()
            except Exception:
                pass
            mm = re.match(r"SAVE(\d+)-(\d{4})$", decoded)
            if not mm:
                return self._send(404, '{"error":"invalid coupon"}')
            discount, year = int(mm.group(1)), int(mm.group(2))
            if self.hardened:
                # Server-side ledger: only the exact issued code works.
                if code != base64.b64encode(b"SAVE10-2099").decode():
                    return self._send(404, '{"error":"invalid coupon"}')
            elif year < 2026:
                return self._send(404, '{"error":"coupon expired"}')
            if basket["discount"] and self.hardened:
                return self._send(400, '{"error":"coupon already applied"}')
            basket["discount"] += discount
            return self._send(200, json.dumps({"data": {
                "discount": basket["discount"],
                "total": basket["total"] - basket["discount"]}}))
        return self._send(404, '{"error":"not found"}')

    def do_PATCH(self):
        path = unquote(urlparse(self.path).path)
        st = self.state
        with self.lock:
            self.hits.append(("PATCH", path))
        data = self._body()
        if path == "/rest/products/reviews":
            if not self._caller():
                return self._send(401, '{"error":"unauthorized"}')
            rid, message = data.get("id"), str(data.get("message") or "")
            if isinstance(rid, dict):
                if self.hardened:
                    return self._send(400, '{"error":"bad id type"}')
                if "$ne" in rid:
                    for review in st.reviews:
                        if review["_id"] != rid["$ne"]:
                            review["message"] = message
                    return self._send(200, json.dumps(
                        {"status": "success", "modified": len(st.reviews)}))
                return self._send(400, '{"error":"bad operator"}')
            for review in st.reviews:
                if review["_id"] == rid:
                    review["message"] = message
                    return self._send(200, json.dumps({"status": "success"}))
            return self._send(404, '{"error":"not found"}')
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
        ("/rest/order-history/orders", {"method": "GET", "params": ["id"]}),
        ("/rest/products/1/reviews", {"method": "GET", "params": []}),
        ("/rest/products/reviews", {"method": "PATCH", "params": ["id"]}),
        ("/api/Complaints/", {"method": "POST", "params": ["message"]}),
        ("/rest/basket/{id}", {"method": "GET", "params": ["id"]}),
        ("/rest/basket/{id}/coupon/{id}", {"method": "PUT", "params": ["id"]}),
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
    expired = base64.b64encode(b"SAVE10-2013").decode()
    findings.append(Finding(
        severity=Severity.HIGH, category="cold_proof",
        title="Exposed File Download: coupons_2013.md.bak",
        description="exposed coupon file",
        url=base + "/ftp/coupons_2013.md.bak%2500.md",
        confidence="VERIFIED",
        metadata={"proof": {"response": {"body_snippet": expired}}}))
    recon = ReconReport(url=base)
    recon.scan_results = [ScanResult(scanner_name="endpoints",
                                     findings=findings)]
    return recon


def _run_auth(base, authorized=True):
    from app.scanners.auth_flow import AuthFlowScanner
    recon = _recon(base)
    settings = RipperSettings(url=base, timeout=5)
    settings.authorized = authorized
    settings.scan_bola = True
    scanner = AuthFlowScanner(RipReport(url=base), settings, recon=recon)
    scanner._recon = recon
    return scanner.scan(), settings, recon


def _run_jwt(base, settings, recon):
    from app.scanners.jwt import JWTScanner
    scanner = JWTScanner(RipReport(url=base), settings, recon=recon)
    scanner._recon = recon
    return scanner.scan()


def test_active_classes_proofs(server):
    base, hardened = server
    result, settings, recon = _run_auth(base)
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    assert getattr(settings, "identity_a_token", ""), vtitles
    jwt_result = _run_jwt(base, settings, recon)
    jwt_verified = [f for f in jwt_result.findings
                    if f.confidence == "VERIFIED"]
    jwt_titles = " | ".join(f.title for f in jwt_verified)
    all_findings = result.findings + jwt_result.findings
    blob = json.dumps([f.__dict__ for f in all_findings], default=str)
    assert _TOTP_SECRET not in blob  # 2FA secret never stored
    if hardened:
        assert not verified, vtitles
        assert not jwt_verified, jwt_titles
        # Reviews restored / untouched, 2FA cleaned up.
        assert _Handler.state.reviews[0]["message"] == "orig-one"
        assert not any(v.get("enabled")
                       for v in _Handler.state.twofa.values())
        return
    for needle in ("NoSQL", "XXE", "upload", "Two-factor", "Coupon"):
        assert needle.lower() in vtitles.lower(), (needle, vtitles)
    # JWT: at least kid + one alg-confusion class beyond alg=none.
    assert "kid" in jwt_titles.lower(), jwt_titles
    assert any(k in jwt_titles.lower()
               for k in ("jwk", "confusion", "none")), jwt_titles
    for f in verified + jwt_verified:
        assert (f.metadata.get("proof") or {}), f.title
    # Operator-PATCH proof restored original review messages.
    assert [r["message"] for r in _Handler.state.reviews] == \
        ["orig-one", "orig-two"]
    # 2FA disabled again after proof (no residue on disposable account).
    assert not any(v.get("enabled") for v in _Handler.state.twofa.values())


def test_active_classes_require_authorization(server):
    base, hardened = server
    if hardened:
        pytest.skip("gate check on vuln twin only")
    result, settings, recon = _run_auth(base, authorized=False)
    assert not [f for f in result.findings if f.confidence == "VERIFIED"]
    assert not _Handler.state.users  # no accounts created
    hit_paths = {p for _, p in _Handler.hits}
    assert "/file-upload" not in hit_paths
    assert not any("2fa" in p or "coupon" in p for p in hit_paths)
    # JWT active probes also gated: plant a token, run unauthorized.
    settings.authorized = False
    settings.auth_token = _jwt({"data": {"id": 1, "email": "a@b.c",
                                         "role": "customer"}})
    _Handler.hits.clear()
    jwt_result = _run_jwt(base, settings, recon)
    assert not [f for f in jwt_result.findings
                if f.confidence == "VERIFIED"]
    assert not any(p == "/rest/user/whoami" for _, p in _Handler.hits)


def test_totp_and_pem_helpers():
    from app.scanners.auth_flow import _totp_code
    assert _totp_code(_TOTP_SECRET, when=59) == _totp(_TOTP_SECRET, when=59)
    from app.scanners.jwt import rsa_public_pem
    assert rsa_public_pem(_N, _E) == _public_pem(_N, _E)
