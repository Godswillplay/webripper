"""Wave44 lane A: next generic Juice challenge classes.

Classes (generic shapes, observed data only, disposable state):
  * basket item parent reassignment (own item PUT with another
    basket's id in the parent field; mass-assignment shape)
  * profile form CSRF (cookie-authenticated state-changing form
    accepted with a cross-origin Referer and no token)
  * review like repeat (same identity likes own review repeatedly;
    count increments every time, no deduplication)
  * CSAF advisory follow-through (provider-metadata -> directory_url
    rebased to target origin -> index.txt -> advisory documents)
  * well-known log/file directory listing follow-through
    (/support/logs/ etc. probed even when undiscovered, listed
    files downloaded)

Vuln twin converts + cleans up; hardened twin silent. Fake
in-memory sessions: no network.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from urllib.parse import urlparse

from app.models import RipReport, RipperSettings
from app.scanners.auth_flow import AuthFlowScanner, _Endpoint
from app.scanners.cold_proof import ColdProofScanner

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
    def __init__(self, status, body, ctype="application/json"):
        self.status = status
        self.headers = {"content-type": ctype}
        self._raw = body.encode() if isinstance(body, str) else body
        outer = self

        class _Content:
            async def iter_chunked(self, n):
                yield outer._raw

            async def read(self, n=-1):
                return outer._raw
        self.content = _Content()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _App:
    def __init__(self, hardened=False):
        self.hardened = hardened
        self.users = {101: {"id": 101, "email": "a@example.invalid",
                            "username": ""},
                      102: {"id": 102, "email": "b@example.invalid",
                            "username": ""}}
        self.basket_items = []
        self.next_item = 500
        self.reviews = []
        self.next_review = 1

    def _caller(self, headers):
        headers = headers or {}
        auth = headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return _claims(auth[7:])
        cookie = headers.get("Cookie", "")
        m = re.search(r"token=([^;]+)", cookie)
        return _claims(m.group(1)) if m else {}

    def handle(self, method, url, headers, body, form):
        path = urlparse(url).path
        body = body or {}
        caller = self._caller(headers)
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": [
                {"id": 1, "name": "juice", "description": "tasty",
                 "price": 1.99}]})
        if method == "POST" and path == "/api/BasketItems":
            bid = body.get("BasketId", body.get("basketId"))
            if str(bid) != str(caller.get("bid")):
                return 401, json.dumps({"error": "Invalid BasketId"})
            item = {"id": self.next_item, "BasketId": bid,
                    "ProductId": body.get("ProductId", 1),
                    "quantity": body.get("quantity", 1)}
            self.next_item += 1
            self.basket_items.append(item)
            return 201, json.dumps({"data": item})
        m = re.match(r"^/api/BasketItems/(\d+)$", path)
        if method in ("PUT", "PATCH") and m:
            item = next((i for i in self.basket_items
                         if i["id"] == int(m.group(1))), None)
            if item is None:
                return 404, json.dumps({"error": "not found"})
            new_parent = body.get("BasketId", body.get("basketId"))
            if self.hardened and (
                    str(item["BasketId"]) != str(caller.get("bid"))
                    or (new_parent is not None
                        and str(new_parent) != str(caller.get("bid")))):
                return 403, json.dumps({"error": "not your basket"})
            if "quantity" in body:
                item["quantity"] = body["quantity"]
            if new_parent is not None:
                item["BasketId"] = new_parent
            return 200, json.dumps({"data": item})
        if method == "DELETE" and m:
            self.basket_items = [i for i in self.basket_items
                                 if i["id"] != int(m.group(1))]
            return 200, json.dumps({"data": {}})
        m = re.match(r"^/rest/basket/(\d+)$", path)
        if method == "GET" and m:
            items = [i for i in self.basket_items
                     if str(i["BasketId"]) == m.group(1)]
            return 200, json.dumps({"data": {"id": int(m.group(1)),
                                             "BasketItems": items}})
        if path == "/profile" and method == "POST":
            referer = (headers or {}).get("Referer", "")
            if self.hardened and referer and \
                    urlparse(referer).netloc not in ("", "127.0.0.1:3999"):
                return 403, "<html>csrf check failed</html>"
            user = self.users.get(caller.get("id"))
            if user is None:
                return 401, "<html>login</html>"
            user["username"] = str((form or {}).get("username") or "")
            return 200, f"<html>profile {user['username']}</html>"
        if path == "/profile" and method == "GET":
            user = self.users.get(caller.get("id")) or {}
            return 200, f"<html>profile {user.get('username', '')}</html>"
        m = re.match(r"^/rest/products/(\d+)/reviews$", path)
        if m and method == "PUT":
            review = {"_id": f"rev{self.next_review}",
                      "product": m.group(1),
                      "message": body.get("message"),
                      "author": body.get("author"),
                      "likesCount": 0, "likedBy": []}
            self.next_review += 1
            self.reviews.append(review)
            return 201, json.dumps({"status": "success"})
        if m and method == "GET":
            return 200, json.dumps({"data": [
                r for r in self.reviews if r["product"] == m.group(1)]})
        if path == "/rest/products/reviews" and method == "POST":
            review = next((r for r in self.reviews
                           if r["_id"] == body.get("id")), None)
            if review is None:
                return 404, json.dumps({"error": "not found"})
            email = caller.get("email") or ""
            if self.hardened and email in review["likedBy"]:
                return 200, json.dumps({"data": review})
            review["likesCount"] += 1
            review["likedBy"].append(email)
            return 200, json.dumps({"data": review})
        m = re.match(r"^/rest/products/reviews/(\w+)$", path)
        if m and method == "DELETE":
            self.reviews = [r for r in self.reviews
                            if r["_id"] != m.group(1)]
            return 200, json.dumps({"data": {}})
        return 404, json.dumps({"error": "not found"})


class _Session:
    def __init__(self, app):
        self.app = app

    def request(self, method, url, headers=None, json=None, data=None,
                proxy=None, allow_redirects=True):
        status, body = self.app.handle(method, url, headers, json, data)
        return _Resp(status, body)


def _scanner():
    settings = RipperSettings(url=BASE)
    settings.delay = 0
    return AuthFlowScanner(RipReport(url=BASE), settings)


def _endpoints():
    return [
        _Endpoint("GET", BASE + "/api/Products", []),
        _Endpoint("POST", BASE + "/api/BasketItems", []),
        _Endpoint("DELETE", BASE + "/api/BasketItems/{id}", []),
        _Endpoint("GET", BASE + "/rest/basket/{id}", []),
        _Endpoint("GET", BASE + "/profile", []),
        _Endpoint("GET", BASE + "/rest/products/{id}/reviews", []),
        _Endpoint("PUT", BASE + "/rest/products/{id}/reviews", []),
        _Endpoint("POST", BASE + "/rest/products/reviews", []),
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


def _run_auth(app):
    scanner = _scanner()
    eps = _endpoints()
    ident_a, ident_b = _idents()

    async def go():
        session = _Session(app)
        await scanner._check_basket_manipulate(
            session, eps, ident_a, ident_b)
        await scanner._check_profile_csrf(session, eps, ident_a)
        await scanner._check_review_like_repeat(session, eps, ident_a)

    asyncio.run(go())
    return scanner


NEW_TITLES = (
    "Basket item reassignment",
    "CSRF",
    "Review like repeat",
)


def test_vuln_twin_converts_and_cleans_up():
    app = _App(hardened=False)
    scanner = _run_auth(app)
    titles = [f.title for f in scanner._findings]
    for needle in NEW_TITLES:
        assert any(needle.lower() in t.lower() for t in titles), titles
    assert all(f.confidence == "VERIFIED" for f in scanner._findings)
    # Disposable state restored: no basket item left, username
    # restored, canary review deleted (or reported residue).
    assert app.basket_items == []
    assert app.users[101]["username"] == ""
    assert app.reviews == []


def test_hardened_twin_silent_on_new_classes():
    app = _App(hardened=True)
    scanner = _run_auth(app)
    titles = [f.title for f in scanner._findings]
    for needle in NEW_TITLES:
        assert not any(needle.lower() in t.lower() for t in titles), titles
    assert app.basket_items == []
    assert app.users[101]["username"] == ""


# -- cold proof: CSAF traversal + log-dir listing follow-through ------

class _ColdApp:
    def __init__(self, hardened=False):
        self.hardened = hardened
        self.hits = []

    def handle(self, url):
        path = urlparse(url).path
        self.hits.append(path)
        if self.hardened:
            return 404, "nope", "text/plain"
        if path == "/.well-known/csaf/provider-metadata.json":
            return 200, json.dumps({
                "canonical_url":
                    "http://localhost:3000/.well-known/csaf/"
                    "provider-metadata.json",
                "distributions": [{"directory_url":
                                   "http://localhost:3000/"
                                   ".well-known/csaf/"}],
                "publisher": {"name": "Example Vendor"},
            }), "application/json"
        if path == "/.well-known/csaf/index.txt":
            return 200, "2024/example-sa-2024-001.json\n", "text/plain"
        if path == "/.well-known/csaf/2024/example-sa-2024-001.json":
            return 200, json.dumps({
                "document": {"title": "Example advisory",
                             "tracking": {"id": "EXAMPLE-SA-2024-001"}},
                "vulnerabilities": [{"cve": "CVE-2024-0001"}],
            }), "application/json"
        if path in ("/support/logs/", "/support/logs"):
            return 200, (
                "<title>listing directory /support/logs/</title>"
                '<a href="./..">..</a>'
                '<a href="access.log.2027-01-01">access.log</a>'
                '<a href="audit.json">audit.json</a>'), "text/html"
        if path == "/support/logs/access.log.2027-01-01":
            return 200, ('127.0.0.1 - - [01/Jan/2027] "GET / HTTP/1.1"'
                         " 200\n"), "text/plain"
        if path == "/support/logs/audit.json":
            return 200, '{"events": []}', "application/json"
        return 404, "nope", "text/plain"


class _ColdSession:
    def __init__(self, app):
        self.app = app

    def get(self, url, proxy=None, allow_redirects=True):
        status, body, ctype = self.app.handle(url)
        return _Resp(status, body, ctype)


def _run_cold(app):
    settings = RipperSettings(url=BASE)
    settings.delay = 0
    scanner = ColdProofScanner(RipReport(url=BASE), settings)
    scanner._requests = 0

    async def go():
        session = _ColdSession(app)
        await scanner._csaf_chain(session, BASE)
        await scanner._file_dirs(session, BASE, [], [])

    asyncio.run(go())
    return scanner


def test_cold_vuln_csaf_and_log_dir_follow_through():
    app = _ColdApp(hardened=False)
    scanner = _run_cold(app)
    titles = [f.title for f in scanner._findings]
    assert any("csaf" in t.lower() or "advisory" in t.lower()
               for t in titles), titles
    assert any("access.log" in t for t in titles), titles
    # Advisory document itself was fetched (follow-through, not
    # just the metadata file).
    assert "/.well-known/csaf/2024/example-sa-2024-001.json" in app.hits


def test_cold_hardened_silent():
    app = _ColdApp(hardened=True)
    scanner = _run_cold(app)
    titles = [f.title for f in scanner._findings]
    assert not any("csaf" in t.lower() or "advisory" in t.lower()
                   or "access.log" in t for t in titles), titles
