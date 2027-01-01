"""Wave43 lane C: generic proof classes that convert more live
challenges on authorized disposable targets.

Classes (all generic shapes, no target-specific names):
  * cross-owner basket/cart write (parent-id tampering on add-item)
  * captcha burst reuse (10 rapid submissions, one solution) +
    rating boundary (0-star feedback persisted)
  * registration validation (empty identity accepted; stored-XSS
    payload persisted in the email identity field)
  * targeted SQLi login for observed account emails (comment
    bypass), not just the generic OR-1=1 shape
  * low-privilege catalog create with stored-XSS description

Vuln twin must produce VERIFIED findings and clean up its
disposable state; hardened twin must stay silent on the new
classes. Fake in-memory session: no network.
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
    """In-memory shop twin. hardened=True flips every new class off."""

    def __init__(self, hardened=False):
        self.hardened = hardened
        self.users = [
            {"id": 1, "email": "admin@shop.test", "password": "x"},
            {"id": 2, "email": "jim@shop.test", "password": "x"},
            {"id": 3, "email": "bender@shop.test", "password": "x"},
            {"id": 101, "email": "a@example.invalid", "password": "pw-a"},
            {"id": 102, "email": "b@example.invalid", "password": "pw-b"},
        ]
        self.next_user = 200
        self.products = [{"id": 1, "name": "juice", "description": "tasty",
                          "price": 1.99}]
        self.next_product = 50
        self.basket_items = []          # {id, BasketId, ProductId, quantity}
        self.next_item = 500
        self.feedbacks = []             # {id, comment, rating, UserId}
        self.next_feedback = 900
        self.captcha_seq = 0
        self.captcha_used = set()
        self.logins = []

    # -- helpers ------------------------------------------------------
    def _caller(self, headers):
        auth = (headers or {}).get("Authorization", "")
        return _claims(auth.replace("Bearer ", "")) if auth else {}

    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        body = body or {}
        caller = self._caller(headers)

        if method == "POST" and path == "/api/Users":
            email = str(body.get("email") or "")
            password = str(body.get("password") or "")
            if self.hardened and (not email.strip()
                                  or not password.strip()
                                  or "<" in email or ">" in email
                                  or "@" not in email):
                return 400, json.dumps({"error": "validation"})
            user = {"id": self.next_user, "email": email,
                    "password": password}
            self.next_user += 1
            self.users.append(user)
            if not email.strip():
                # Real-world shape: validation error returned after
                # the row was already persisted.
                return 400, json.dumps(
                    {"error": "email/password cannot be empty"})
            return 201, json.dumps({"data": {"id": user["id"],
                                             "email": email}})
        if method == "GET" and path == "/api/Users":
            return 200, json.dumps({"data": [
                {"id": u["id"], "email": u["email"]} for u in self.users]})
        m = re.match(r"^/api/Users/(\d+)$", path)
        if method == "DELETE" and m:
            uid = int(m.group(1))
            self.users = [u for u in self.users if u["id"] != uid]
            return 200, json.dumps({"data": {"id": uid}})
        if method == "POST" and path == "/rest/user/login":
            email = str(body.get("email") or "")
            password = str(body.get("password") or "")
            self.logins.append(email)
            if not self.hardened and email.endswith("'--"):
                target = email[:-3]
                user = next((u for u in self.users
                             if u["email"] == target), None)
                if user:
                    return 200, json.dumps({"authentication": {"token":
                        _jwt({"id": user["id"], "email": target,
                              "bid": 99})}})
                return 401, json.dumps({"error": "invalid"})
            user = next((u for u in self.users
                         if u["email"] == email
                         and u["password"] == password), None)
            if user:
                return 200, json.dumps({"authentication": {"token":
                    _jwt({"id": user["id"], "email": email, "bid": 11})}})
            return 401, json.dumps({"error": "invalid"})
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": self.products})
        if method == "POST" and path == "/api/Products":
            if self.hardened:
                return 403, json.dumps({"error": "forbidden"})
            prod = {"id": self.next_product,
                    "name": body.get("name"),
                    "description": body.get("description"),
                    "price": body.get("price")}
            self.next_product += 1
            self.products.append(prod)
            return 201, json.dumps({"data": prod})
        m = re.match(r"^/api/Products/(\d+)$", path)
        if method == "DELETE" and m:
            pid = int(m.group(1))
            self.products = [p for p in self.products if p["id"] != pid]
            return 200, json.dumps({"data": {"id": pid}})
        if method == "GET" and path == "/api/Products/1":
            return 200, json.dumps({"data": self.products[0]})
        if method == "POST" and path == "/api/BasketItems":
            bid = body.get("BasketId", body.get("basketId"))
            pid = body.get("ProductId", body.get("productId"))
            if bid is None or pid is None:
                return 400, json.dumps({"error": "missing"})
            # Create validates the parent basket in both twins; the
            # vuln shape is the update path below not doing so.
            if str(bid) != str(caller.get("bid")):
                return 401, json.dumps({"error": "Invalid BasketId"})
            if str(bid) not in ("11", "22"):
                return 400, json.dumps({"error": "no such basket"})
            item = {"id": self.next_item, "BasketId": bid,
                    "ProductId": pid, "quantity": body.get("quantity", 1)}
            self.next_item += 1
            self.basket_items.append(item)
            return 201, json.dumps({"data": item})
        m = re.match(r"^/api/BasketItems/(\d+)$", path)
        if method in ("PUT", "PATCH") and m:
            iid = int(m.group(1))
            item = next((i for i in self.basket_items
                         if i["id"] == iid), None)
            if item is None:
                return 404, json.dumps({"error": "not found"})
            if self.hardened and \
                    str(item["BasketId"]) != str(caller.get("bid")):
                return 403, json.dumps({"error": "not your basket"})
            if "quantity" in body:
                item["quantity"] = body["quantity"]
            return 200, json.dumps({"data": item})
        if method == "DELETE" and m:
            iid = int(m.group(1))
            self.basket_items = [i for i in self.basket_items
                                 if i["id"] != iid]
            return 200, json.dumps({"data": {"id": iid}})
        m = re.match(r"^/rest/basket/(\d+)$", path)
        if method == "GET" and m:
            bid = m.group(1)
            items = [i for i in self.basket_items
                     if str(i["BasketId"]) == bid]
            return 200, json.dumps({"data": {"id": int(bid),
                                             "BasketItems": items}})
        if method == "GET" and path.rstrip("/") == "/rest/captcha":
            self.captcha_seq += 1
            return 200, json.dumps({"captchaId": self.captcha_seq,
                                    "answer": "42"})
        if method == "POST" and path.rstrip("/") == "/api/Feedbacks":
            cid = body.get("captchaId")
            if str(body.get("captcha")) != "42":
                return 401, json.dumps({"error": "captcha"})
            if self.hardened and cid in self.captcha_used:
                return 401, json.dumps({"error": "captcha reused"})
            rating = body.get("rating")
            if self.hardened and (not isinstance(rating, (int, float))
                                  or rating < 1 or rating > 5):
                return 400, json.dumps({"error": "rating range"})
            self.captcha_used.add(cid)
            fb = {"id": self.next_feedback, "comment": body.get("comment"),
                  "rating": rating, "UserId": body.get("UserId")}
            self.next_feedback += 1
            self.feedbacks.append(fb)
            return 201, json.dumps({"data": fb})
        if method == "GET" and path.rstrip("/") == "/api/Feedbacks":
            return 200, json.dumps({"data": self.feedbacks})
        m = re.match(r"^/api/Feedbacks/(\d+)$", path)
        if method == "DELETE" and m:
            fid = int(m.group(1))
            self.feedbacks = [f for f in self.feedbacks if f["id"] != fid]
            return 200, json.dumps({"data": {"id": fid}})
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
    return [
        _Endpoint("POST", BASE + "/api/Users", ["email", "password"]),
        _Endpoint("DELETE", BASE + "/api/Users/{id}", []),
        _Endpoint("POST", BASE + "/rest/user/login",
                  ["email", "password"]),
        _Endpoint("GET", BASE + "/api/Products", []),
        _Endpoint("DELETE", BASE + "/api/Products/{id}", []),
        _Endpoint("PUT", BASE + "/api/Products/{id}", []),
        _Endpoint("POST", BASE + "/api/BasketItems", []),
        _Endpoint("DELETE", BASE + "/api/BasketItems/{id}", []),
        _Endpoint("GET", BASE + "/rest/basket/{id}", []),
        _Endpoint("GET", BASE + "/rest/captcha/", []),
        _Endpoint("POST", BASE + "/api/Feedbacks/", []),
        _Endpoint("GET", BASE + "/api/Feedbacks/", []),
        _Endpoint("DELETE", BASE + "/api/Feedbacks/{id}", []),
    ]


def _idents():
    a = {"token": _jwt({"id": 101, "email": "a@example.invalid",
                        "bid": 11}),
         "user_id": 101, "cart_id": 11, "username": "a",
         "email": "a@example.invalid", "claims": {}}
    b = {"token": _jwt({"id": 102, "email": "b@example.invalid",
                        "bid": 22}),
         "user_id": 102, "cart_id": 22, "username": "b",
         "email": "b@example.invalid", "claims": {}}
    return a, b


def _run_all(app):
    scanner = _scanner()
    eps = _endpoints()
    ident_a, ident_b = _idents()
    register = next(e for e in eps if e.path == "/api/Users")
    login = next(e for e in eps if e.path == "/rest/user/login")

    async def go():
        session = _Session(app)
        await scanner._check_basket_manipulate(
            session, eps, ident_a, ident_b)
        await scanner._check_captcha_feedback(
            session, eps, ident_a, ident_b)
        await scanner._check_registration_validation(
            session, register, login, eps, ident_a)
        await scanner._check_login_sqli(
            session, login, eps, ident_a["token"])
        await scanner._check_catalog_create_xss(session, eps, ident_a)

    asyncio.run(go())
    return scanner


NEW_TITLES = (
    "Basket manipulation",
    "CAPTCHA answer disclosed",
    "Rating boundary",
    "Empty identity registration",
    "Stored XSS via registration",
    "Targeted SQLi login",
    "catalog create with stored XSS",
)


def test_vuln_twin_converts_and_cleans_up():
    app = _App(hardened=False)
    scanner = _run_all(app)
    titles = [f.title for f in scanner._findings]
    for needle in NEW_TITLES:
        assert any(needle.lower() in t.lower() for t in titles), titles
    assert all(f.confidence == "VERIFIED" for f in scanner._findings)
    # Disposable state restored: no basket item, feedback, product or
    # validation-probe account left behind.
    assert app.basket_items == []
    assert app.feedbacks == []
    assert [p["id"] for p in app.products] == [1]
    emails = [u["email"] for u in app.users]
    assert "" not in emails
    assert not any("<iframe" in e for e in emails)


def test_differential_proofs_not_hijacked_by_generic_validators():
    """Completed differential proofs (controls included) are
    authoritative: generic SQLi/XSS replay validators cannot
    reproduce identity/captcha-primed proofs and must not
    downgrade them (assignment_proof precedent)."""
    from app.validation.engine import ValidationEngine
    app = _App(hardened=False)
    scanner = _run_all(app)
    engine = ValidationEngine(RipperSettings(url=BASE))
    for finding in scanner._findings:
        if (finding.metadata or {}).get("differential_proof"):
            assert engine._select_validator(finding) is None, finding.title


def test_hardened_twin_silent_on_new_classes():
    app = _App(hardened=True)
    scanner = _run_all(app)
    titles = [f.title for f in scanner._findings]
    for needle in NEW_TITLES:
        assert not any(needle.lower() in t.lower() for t in titles), titles
    assert app.basket_items == []
    assert [p["id"] for p in app.products] == [1]
