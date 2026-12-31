"""Wave15 JUICE: proof conversion via disposable-identity bootstrap.

Generic shapes only (no target-specific names in product code):
  * registration is a POST to a user *collection* (``/api/Users/``),
    not a ``/register`` page -- discovery that only looks for
    register/signup paths never bootstraps identities, so every
    downstream auth lane starves;
  * the profile endpoint omits role, but the server-issued JWT claims
    carry it -- registration mass assignment is provable from claims
    against the baseline identity's claims;
  * cart/basket id issued at login (``bid``) lets identity A read
    identity B's basket (anon control denied);
  * a low-privilege disposable account can PUT a catalog product's
    description and it persists (read-back + restore);
  * captcha endpoint discloses its answer and the same captcha can be
    replayed to submit feedback twice (wrong-answer control rejected);
    feedback ownership (UserId) can be forged to another user;
  * redirect allowlist is a substring check: plain attacker host is
    blocked, ``allowed.attacker`` / ``attacker/?allowed`` pass.

Hardened twin (role stripped, owner-only basket, admin-only product
PUT, single-use undisclosed captcha, server-set UserId, exact-host
redirect allowlist) must produce no VERIFIED from these checks.
127.0.0.1 ephemeral ports only.
"""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)


def _jwt(claims):
    def enc(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.sig"


class _State:
    def __init__(self):
        self.users = {}          # email -> dict(id,email,password,role)
        self.next_id = 10
        self.products = {1: {"id": 1, "name": "apple juice",
                             "description": "tasty", "price": 1.99}}
        self.captchas = {}       # id -> answer
        self.next_captcha = 1
        self.feedbacks = []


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

    def _send(self, status, body, ctype="application/json", extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def _caller(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        try:
            payload = auth[7:].split(".")[1]
            payload += "=" * (-len(payload) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
        except Exception:
            return None
        return claims.get("data") or claims

    def do_GET(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        st = self.state
        with self.lock:
            self.hits.append(("GET", path))
        if path == "/robots.txt":
            return self._send(404, "nope", "text/plain")
        if path == "/.well-known/security.txt":
            return self._send(404, "nope", "text/plain")
        if path == "/rest/user/whoami":
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            # Profile omits role by design (claims carry it).
            return self._send(200, json.dumps(
                {"user": {"id": caller["id"], "email": caller["email"]}}))
        if path.startswith("/rest/basket/"):
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            try:
                bid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(404, '{"error":"not found"}')
            if self.hardened and bid != caller["id"] + 100:
                return self._send(403, '{"error":"forbidden"}')
            return self._send(200, json.dumps({"data": {
                "id": bid, "Products": [{"id": 1, "quantity": 1}]}}))
        if path.rstrip("/") == "/api/Products":
            return self._send(200, json.dumps(
                {"status": "success", "data": list(st.products.values())}))
        if path.startswith("/api/Products/"):
            try:
                pid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(404, '{"error":"not found"}')
            if pid in st.products:
                return self._send(200, json.dumps(
                    {"status": "success", "data": st.products[pid]}))
            return self._send(404, '{"error":"not found"}')
        if path.rstrip("/") == "/api/Feedbacks":
            return self._send(200, json.dumps(
                {"status": "success", "data": st.feedbacks}))
        if path.rstrip("/") == "/rest/captcha":
            cid = st.next_captcha
            st.next_captcha += 1
            st.captchas[cid] = "42"
            body = {"captchaId": cid, "image": "data:image/svg+xml,x"}
            if not self.hardened:
                body["captcha"] = "6*7"  # question
                body["answer"] = "42"  # answer disclosed
            return self._send(200, json.dumps(body))
        if path == "/redirect":
            to = parse_qs(p.query).get("to", [""])[0]
            allowed = "https://allowed.example/path"
            host = urlparse(to).hostname or ""
            ok = (host == "allowed.example") if self.hardened \
                else (allowed in to)
            if ok:
                return self._send(302, "", "text/plain",
                                  {"Location": to})
            return self._send(406, '{"error":"untrusted redirect"}')
        return self._send(404, '{"error":"not found"}')

    def do_POST(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        st = self.state
        data = self._body()
        with self.lock:
            self.hits.append(("POST", path))
        if path.rstrip("/") == "/api/Users":
            email = str(data.get("email") or "")
            password = str(data.get("password") or "")
            if not email or not password:
                return self._send(400, '{"error":"email/password required"}')
            role = "customer"
            if not self.hardened and str(data.get("role", "")).lower() == "admin":
                role = "admin"
            user = {"id": st.next_id, "email": email,
                    "password": password, "role": role}
            st.next_id += 1
            st.users[email] = user
            return self._send(201, json.dumps({"status": "success", "data": {
                "id": user["id"], "email": email, "role": role}}))
        if path == "/rest/user/login":
            user = st.users.get(str(data.get("email") or ""))
            if not user or user["password"] != str(data.get("password") or ""):
                return self._send(401, '{"error":"invalid credentials"}')
            token = _jwt({"data": {"id": user["id"], "email": user["email"],
                                   "role": user["role"]}})
            return self._send(200, json.dumps({"authentication": {
                "token": token, "bid": user["id"] + 100,
                "umail": user["email"]}}))
        if path.rstrip("/") == "/api/Feedbacks":
            cid = data.get("captchaId")
            answer = str(data.get("captcha") or "")
            if st.captchas.get(cid) != answer:
                return self._send(401, '{"error":"wrong captcha"}')
            if self.hardened:
                del st.captchas[cid]  # single use
            caller = self._caller()
            uid = data.get("UserId")
            if self.hardened or uid is None:
                uid = caller["id"] if caller else None
            fb = {"id": len(st.feedbacks) + 1,
                  "comment": str(data.get("comment") or ""),
                  "rating": data.get("rating"), "UserId": uid}
            st.feedbacks.append(fb)
            return self._send(201, json.dumps(
                {"status": "success", "data": fb}))
        return self._send(404, '{"error":"not found"}')

    def do_PUT(self):
        p = urlparse(self.path)
        path = unquote(p.path)
        st = self.state
        data = self._body()
        with self.lock:
            self.hits.append(("PUT", path))
        if path.startswith("/api/Products/"):
            caller = self._caller()
            if not caller:
                return self._send(401, '{"error":"unauthorized"}')
            if self.hardened and caller.get("role") != "admin":
                return self._send(403, '{"error":"forbidden"}')
            try:
                pid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(404, '{"error":"not found"}')
            if pid not in st.products:
                return self._send(404, '{"error":"not found"}')
            for k in ("name", "description", "price"):
                if k in data:
                    st.products[pid][k] = data[k]
            return self._send(200, json.dumps(
                {"status": "success", "data": st.products[pid]}))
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
        ("/register", {"method": "ROUTE", "params": []}),
        ("/api/Users/", {"method": "POST", "params": []}),
        ("/rest/user/login", {"method": "POST",
                              "params": ["username", "password"]}),
        ("/rest/user/whoami", {"method": "GET", "params": []}),
        ("/api/Products/", {"method": "GET", "params": []}),
        ("/api/Products/:id", {"method": "PUT", "params": []}),
        ("/rest/basket/:id", {"method": "GET", "params": []}),
        ("/rest/captcha/", {"method": "GET", "params": []}),
        ("/api/Feedbacks/", {"method": "POST", "params": []}),
        ("/redirect?to=https://allowed.example/path",
         {"method": "GET", "params": ["to"]}),
    ]
    findings = [Finding(severity=Severity.INFO, category="endpoints",
                        title=p, description="discovered", url=base + p,
                        confidence="INFO", metadata=dict(m))
                for p, m in paths]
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
    return scanner.scan(), settings


def _run_cold(base):
    from app.scanners.cold_proof import ColdProofScanner
    recon = _recon(base)
    settings = RipperSettings(url=base, timeout=5)
    settings.scan_api_security = True
    scanner = ColdProofScanner(RipReport(url=base), settings, recon=recon)
    scanner._recon = recon
    return scanner.scan()


def test_disposable_bootstrap_and_proofs(server):
    base, hardened = server
    result, settings = _run_auth(base)
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    # Bootstrap itself must work in both worlds (identities published).
    assert getattr(settings, "identity_a_token", ""), vtitles
    assert getattr(settings, "identity_b_token", ""), vtitles
    if hardened:
        assert not verified, vtitles
        return
    assert "Mass assignment" in vtitles, vtitles
    assert "Basket" in vtitles or "Cart" in vtitles, vtitles
    assert "Product" in vtitles or "Catalog" in vtitles, vtitles
    assert "CAPTCHA" in vtitles or "Captcha" in vtitles, vtitles
    assert "Forged" in vtitles or "ownership" in vtitles.lower(), vtitles
    for f in verified:
        assert (f.metadata.get("proof") or {}), f.title
    # Product tampering restored after proof.
    assert _Handler.state.products[1]["description"] == "tasty"


def test_auth_proofs_require_authorization(server):
    base, hardened = server
    if hardened:
        pytest.skip("gate check on vuln twin only")
    result, settings = _run_auth(base, authorized=False)
    assert not [f for f in result.findings if f.confidence == "VERIFIED"]
    assert not _Handler.state.users  # no accounts created


def test_redirect_allowlist_bypass(server):
    base, hardened = server
    result = _run_cold(base)
    verified = [f for f in result.findings if f.confidence == "VERIFIED"]
    vtitles = " | ".join(f.title for f in verified)
    if hardened:
        assert "Redirect" not in vtitles, vtitles
        return
    assert "Redirect" in vtitles, vtitles
    for f in verified:
        if "Redirect" in f.title:
            assert (f.metadata.get("proof") or {}), f.title


def test_bola_candidates_skip_unsubstituted_templates():
    """Template URLs ({id}/:id) are not concrete objects: replaying
    them literally can crash fragile handlers and proves nothing."""
    from app.scanners.bola import extract_object_id_candidates
    cands = extract_object_id_candidates([
        "http://127.0.0.1:9/rest/products/{id}/reviews?id=1",
        "http://127.0.0.1:9/rest/basket/:id?id=1",
        "http://127.0.0.1:9/api/Users/42",
    ])
    urls = [c["url"] for c in cands]
    assert urls == ["http://127.0.0.1:9/api/Users/42"], urls
