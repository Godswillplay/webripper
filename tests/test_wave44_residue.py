"""Wave44 lane C: generic residue reduction for disposable objects.

Delete is often denied (admin-gated write routes) even for objects
the scanner itself created with canary markers. Cleanup must then
try, in order and bounded: delete as owner, delete as a
manufactured-admin session (only when legitimately obtained via the
mass-assignment proof), update-to-inert/rename/deactivate via
discovered or REST-sibling update endpoints, and soft-delete flags.
Observed (non-disposable) objects are never touched, and cleanup
failure is reported as residue remaining -- never hidden behind a
"deleted afterwards" claim. Fake in-memory session: no network.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from urllib.parse import urlparse

from app.models import RipReport, RipperSettings
from app.scanners.auth_flow import AuthFlowScanner, _Endpoint

BASE = "http://127.0.0.1:3999"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(claims) -> str:
    return (f"{_b64u(json.dumps({'alg': 'HS256'}).encode())}."
            f"{_b64u(json.dumps(claims).encode())}.sig")


def _claims(token: str):
    try:
        seg = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(
            seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


class _Resp:
    def __init__(self, status, body):
        self.status = status
        self.headers = {"content-type": "application/json"}
        self._raw = body.encode() if isinstance(body, str) else body
        outer = self

        class _Content:
            async def iter_chunked(self, n):
                yield outer._raw
        self.content = _Content()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _App:
    """Shop twin: DELETE denied, PUT inert works (mode='inert');
    mode='delete' allows owner delete; mode='stuck' denies all."""

    def __init__(self, mode="inert"):
        self.mode = mode
        self.users = [
            {"id": 1, "email": "admin@shop.test", "password": "x",
             "role": "admin"},
            {"id": 101, "email": "a@example.invalid", "password": "pw-a",
             "role": "customer"},
        ]
        self.next_user = 200
        self.products = [{"id": 1, "name": "juice",
                          "description": "tasty", "price": 1.99}]
        self.next_product = 50
        self.mutations = []  # (method, path) for PUT/PATCH/DELETE

    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        body = body or {}
        if method in ("PUT", "PATCH", "DELETE"):
            self.mutations.append((method, path))
        if method == "POST" and path == "/api/Users":
            email = str(body.get("email") or "")
            user = {"id": self.next_user, "email": email,
                    "password": str(body.get("password") or ""),
                    "role": body.get("role") or "customer"}
            self.next_user += 1
            self.users.append(user)
            if not email.strip():
                return 400, json.dumps({"error": "empty"})
            return 201, json.dumps({"data": {"id": user["id"],
                                             "email": email,
                                             "role": user["role"]}})
        if method == "GET" and path == "/api/Users":
            return 200, json.dumps({"data": [
                {"id": u["id"], "email": u["email"],
                 "role": u["role"]} for u in self.users]})
        m = re.match(r"^/api/Users/(\d+)$", path)
        if m and method in ("DELETE", "PUT", "PATCH"):
            uid = int(m.group(1))
            user = next((u for u in self.users if u["id"] == uid), None)
            if user is None:
                return 404, "{}"
            if self.mode == "stuck":
                return 403, json.dumps({"error": "denied"})
            if method == "DELETE":
                if self.mode != "delete":
                    return 401, json.dumps({"error": "admin only"})
                self.users = [u for u in self.users if u["id"] != uid]
                return 200, json.dumps({"data": {"id": uid}})
            if method == "PATCH":
                return 405, json.dumps({"error": "no patch"})
            for key in ("email", "username", "password", "isActive",
                        "active", "deleted"):
                if key in body:
                    user[key] = body[key]
            return 200, json.dumps({"data": {"id": uid,
                                             "email": user["email"]}})
        if method == "POST" and path == "/rest/user/login":
            email = str(body.get("email") or "")
            password = str(body.get("password") or "")
            user = next((u for u in self.users
                         if u["email"] == email
                         and u["password"] == password), None)
            if user:
                return 200, json.dumps({"authentication": {"token":
                    _jwt({"id": user["id"], "email": email,
                          "role": user["role"], "bid": 11})}})
            return 401, json.dumps({"error": "invalid"})
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": self.products})
        if method == "POST" and path == "/api/Products":
            prod = {"id": self.next_product, "name": body.get("name"),
                    "description": body.get("description"),
                    "price": body.get("price")}
            self.next_product += 1
            self.products.append(prod)
            return 201, json.dumps({"data": prod})
        m = re.match(r"^/api/Products/(\d+)$", path)
        if m and method in ("DELETE", "PUT", "PATCH"):
            pid = int(m.group(1))
            prod = next((p for p in self.products if p["id"] == pid),
                        None)
            if prod is None:
                return 404, "{}"
            if self.mode == "stuck":
                return 403, json.dumps({"error": "denied"})
            if method == "DELETE":
                if self.mode != "delete":
                    return 401, json.dumps({"error": "admin only"})
                self.products = [p for p in self.products
                                 if p["id"] != pid]
                return 200, json.dumps({"data": {"id": pid}})
            if method == "PATCH":
                return 405, json.dumps({"error": "no patch"})
            for key in ("name", "description", "price", "deleted",
                        "visible", "active"):
                if key in body:
                    prod[key] = body[key]
            return 200, json.dumps({"data": prod})
        return 404, json.dumps({"error": "not found"})


class _Session:
    def __init__(self, app):
        self.app = app

    def request(self, method, url, headers=None, json=None, data=None,
                proxy=None, allow_redirects=True):
        status, body = self.app.handle(method, url, headers, json)
        return _Resp(status, body)


def _scanner():
    settings = RipperSettings(url=BASE)
    settings.delay = 0
    return AuthFlowScanner(RipReport(url=BASE), settings)


def _endpoints():
    # Deliberately no DELETE/PUT templates for Users/Products: the
    # live surface often only exposes collection GET/POST, so cleanup
    # must infer the REST item sibling for scanner-created ids.
    return [
        _Endpoint("POST", BASE + "/api/Users", ["email", "password"]),
        _Endpoint("POST", BASE + "/rest/user/login",
                  ["email", "password"]),
        _Endpoint("GET", BASE + "/api/Products", []),
    ]


def _ident_a():
    return {"token": _jwt({"id": 101, "email": "a@example.invalid",
                           "role": "customer", "bid": 11}),
            "user_id": 101, "cart_id": 11, "username": "a",
            "email": "a@example.invalid", "claims": {}}


def _run(app):
    scanner = _scanner()
    # _register_isolated opens a real aiohttp session; route it to
    # the in-memory twin instead.
    scanner._register_isolated = (
        lambda register, login, extra=None:
        scanner._register_and_login(
            _Session(app), register, login, extra=extra))
    eps = _endpoints()
    register, login = eps[0], eps[1]
    ident_a = _ident_a()

    async def go():
        session = _Session(app)
        await scanner._check_mass_assignment(
            session, register, login, None, eps, ident_a["token"])
        await scanner._check_registration_validation(
            session, register, login, eps, ident_a)
        await scanner._check_catalog_create_xss(session, eps, ident_a)
        await scanner._cleanup_manufactured_admin(
            session, eps, register)

    asyncio.run(go())
    return scanner


def _residue(scanner, needle):
    for finding in scanner._findings:
        if needle.lower() in finding.title.lower():
            proof = (finding.metadata or {}).get("proof") or {}
            return finding, (proof.get("response") or {}).get("residue")
    raise AssertionError([f.title for f in scanner._findings])


def test_delete_denied_update_inert_works_and_ledgers():
    app = _App(mode="inert")
    scanner = _run(app)
    # Canary product inerted: row may remain, payload + canary gone.
    assert not any("<iframe" in str(p.get("description") or "")
                   for p in app.products)
    assert not any("wr-canary-" in str(p.get("name") or "")
                   for p in app.products)
    # Probe users inerted: no empty or XSS email remains.
    emails = [u["email"] for u in app.users]
    assert "" not in emails
    assert not any("<iframe" in e for e in emails)
    for needle in ("Empty identity", "Stored XSS via registration",
                   "catalog create"):
        finding, residue = _residue(scanner, needle)
        assert residue and residue["outcome"] == "inerted", residue
        attempts = residue["attempts"]
        assert 0 < len(attempts) <= 8
        # Order: owner delete, manufactured-admin delete, inert PUT.
        assert attempts[0]["method"] == "DELETE"
        assert attempts[0]["actor"] == "owner"
        assert attempts[0]["status"] == 401
        assert any(a["method"] == "DELETE"
                   and a["actor"] == "manufactured_admin"
                   for a in attempts), attempts
        assert any(a["method"] == "PUT" and a["status"] == 200
                   for a in attempts), attempts
        assert "residue" in finding.evidence.lower()
        assert "deleted afterwards" not in finding.description.lower()
    # Manufactured admin account itself cleaned up last (inerted).
    assert not any(u.get("role") == "admin" and u["id"] != 1
                   and "wr-residue" not in str(u["email"])
                   for u in app.users)
    kinds = [e["kind"] for e in scanner._residue_ledger]
    assert "manufactured_admin_account" in kinds, kinds


def test_observed_objects_never_touched():
    app = _App(mode="inert")
    scanner = _run(app)
    touched = {path for _m, path in app.mutations}
    assert "/api/Products/1" not in touched, app.mutations
    assert "/api/Users/1" not in touched, app.mutations
    assert "/api/Users/101" not in touched, app.mutations
    # Guard: no canary marker -> no request at all.
    before = list(app.mutations)

    async def go():
        return await scanner._cleanup_disposable(
            _Session(app), kind="catalog_item", object_id=1,
            canary="", collection_url=BASE + "/api/Products",
            owner_headers={}, inert_payload={"name": "x"})

    entry = asyncio.run(go())
    assert entry["outcome"] == "skipped_no_canary"
    assert entry["attempts"] == []
    assert app.mutations == before


def test_cleanup_failure_reported_not_hidden():
    app = _App(mode="stuck")
    scanner = _run(app)
    for needle in ("Empty identity", "Stored XSS via registration",
                   "catalog create"):
        finding, residue = _residue(scanner, needle)
        assert residue["outcome"] == "residue_remains", residue
        assert len(residue["attempts"]) <= 8
        assert "residue remains" in finding.description.lower()
        assert "deleted afterwards" not in finding.description.lower()
        assert "residue" in finding.evidence.lower()


def test_owner_delete_success_short_circuits():
    app = _App(mode="delete")
    scanner = _run(app)
    assert [p["id"] for p in app.products] == [1]
    emails = [u["email"] for u in app.users]
    assert "" not in emails
    assert not any("<iframe" in e for e in emails)
    _finding, residue = _residue(scanner, "catalog create")
    assert residue["outcome"] == "deleted"
    assert all(a["method"] == "DELETE" for a in residue["attempts"])
