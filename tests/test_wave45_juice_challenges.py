"""Wave45 lane A: next generic Juice challenge classes.

Classes (generic shapes, observed data only, disposable state):
  * cross-owner update/delete of owned objects (identity B creates
    a canary address/feedback object; identity A must not be able
    to update or delete it)
  * review edit ownership (B's canary review edited by A via the
    review collection PATCH shape; restored afterwards)
  * encoded media-path follow-through (a media collection returns
    a file path containing fragment-reserved characters; the file
    is only retrievable percent-encoded, unauthenticated)
  * nested password-hash exposure (the same unauthenticated media
    collection embeds user objects carrying unmasked password
    hashes; values are never quoted)

Vuln twin converts + cleans up; hardened twin silent. Fake
in-memory sessions: no network.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from urllib.parse import unquote, urlparse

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


class _Headers(dict):
    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def items(self):
        return super().items()


class _Resp:
    def __init__(self, status, body, ctype="application/json"):
        self.status = status
        self.headers = _Headers({"content-type": ctype})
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
        self.addresses = []
        self.feedbacks = []
        self.reviews = []
        self.next_id = 500

    def _caller(self, headers):
        auth = (headers or {}).get("Authorization", "")
        return _claims(auth[7:]) if auth.startswith("Bearer ") else {}

    def handle(self, method, url, headers, body, form):
        path = urlparse(url).path
        body = body or {}
        caller = self._caller(headers)
        uid = caller.get("id")
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": [
                {"id": 1, "name": "juice", "price": 1.99}]})
        if method == "POST" and path.rstrip("/") == "/api/Addresss":
            obj = dict(body, id=self.next_id, UserId=uid)
            self.next_id += 1
            self.addresses.append(obj)
            return 201, json.dumps({"data": obj})
        if method == "GET" and path.rstrip("/") == "/api/Addresss":
            return 200, json.dumps({"data": [
                a for a in self.addresses if a["UserId"] == uid]})
        m = re.match(r"^/api/Addresss/(\d+)$", path)
        if m and method in ("PUT", "PATCH", "DELETE", "GET"):
            obj = next((a for a in self.addresses
                        if a["id"] == int(m.group(1))), None)
            if obj is None:
                return 404, json.dumps({"error": "not found"})
            if self.hardened and obj["UserId"] != uid:
                return 403, json.dumps({"error": "not yours"})
            if method == "GET":
                if obj["UserId"] != uid:
                    return 400, json.dumps({"error": "malicious"})
                return 200, json.dumps({"data": obj})
            if method == "DELETE":
                self.addresses.remove(obj)
                return 200, json.dumps({"data": {}})
            obj.update(body)
            obj["UserId"] = uid  # owner reassignment on update
            return 200, json.dumps({"data": obj})
        if method == "POST" and path.rstrip("/") == "/api/Feedbacks":
            obj = dict(body, id=self.next_id, UserId=uid)
            self.next_id += 1
            self.feedbacks.append(obj)
            return 201, json.dumps({"data": obj})
        if method == "GET" and path.rstrip("/") == "/api/Feedbacks":
            return 200, json.dumps({"data": self.feedbacks})
        m = re.match(r"^/api/Feedbacks/(\d+)$", path)
        if m and method in ("PUT", "PATCH", "DELETE"):
            obj = next((f for f in self.feedbacks
                        if f["id"] == int(m.group(1))), None)
            if obj is None:
                return 404, json.dumps({"error": "not found"})
            if self.hardened and obj["UserId"] != uid:
                return 403, json.dumps({"error": "not yours"})
            if method == "DELETE":
                self.feedbacks.remove(obj)
                return 200, json.dumps({"data": {}})
            obj.update(body)
            return 200, json.dumps({"data": obj})
        m = re.match(r"^/rest/products/(\d+)/reviews$", path)
        if m and method == "PUT":
            self.reviews.append({
                "_id": f"rev{self.next_id}", "product": m.group(1),
                "message": body.get("message"),
                "author": body.get("author"), "likesCount": 0})
            self.next_id += 1
            return 201, json.dumps({"status": "success"})
        if m and method == "GET":
            return 200, json.dumps({"data": self.reviews})
        if path == "/rest/products/reviews" and method == "PATCH":
            rev = next((r for r in self.reviews
                        if r["_id"] == body.get("id")), None)
            if rev is None:
                return 404, json.dumps({"error": "not found"})
            if self.hardened and rev["author"] != caller.get("email"):
                return 403, json.dumps({"error": "not yours"})
            rev["message"] = body.get("message")
            return 200, json.dumps({"data": rev})
        m = re.match(r"^/rest/products/reviews/(\w+)$", path)
        if m and method == "DELETE":
            return 500, json.dumps({"error": "delete unsupported"})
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
        _Endpoint("POST", BASE + "/api/Addresss/", []),
        _Endpoint("GET", BASE + "/api/Addresss/", []),
        _Endpoint("POST", BASE + "/api/Feedbacks/", []),
        _Endpoint("GET", BASE + "/api/Feedbacks/", []),
        _Endpoint("GET", BASE + "/rest/products/{id}/reviews", []),
        _Endpoint("PUT", BASE + "/rest/products/{id}/reviews", []),
        _Endpoint("POST", BASE + "/rest/products/reviews", []),
        _Endpoint("PATCH", BASE + "/rest/products/reviews", []),
    ]


def _idents():
    a = {"token": _jwt({"id": 101, "email": "a@example.invalid"}),
         "user_id": 101, "cart_id": 11, "username": "a",
         "email": "a@example.invalid", "claims": {}}
    b = {"token": _jwt({"id": 102, "email": "b@example.invalid"}),
         "user_id": 102, "cart_id": 22, "username": "b",
         "email": "b@example.invalid", "claims": {}}
    return a, b


def _run_auth(app):
    scanner = _scanner()
    eps = _endpoints()
    ident_a, ident_b = _idents()

    async def go():
        session = _Session(app)
        await scanner._check_owned_object_mutation(
            session, eps, ident_a, ident_b)
        await scanner._check_review_edit_ownership(
            session, eps, ident_a, ident_b)

    asyncio.run(go())
    return scanner


NEW_TITLES = (
    "Cross-owner update",
    "Cross-owner delete",
    "Review edit",
)


def test_vuln_twin_converts_and_cleans_up():
    app = _App(hardened=False)
    scanner = _run_auth(app)
    titles = [f.title for f in scanner._findings]
    for needle in NEW_TITLES:
        assert any(needle.lower() in t.lower() for t in titles), titles
    assert all(f.confidence == "VERIFIED" for f in scanner._findings)
    # Disposable address/feedback objects are gone; the canary
    # review's message is restored and its residue is ledgered.
    assert app.addresses == []
    assert app.feedbacks == []
    assert len(app.reviews) == 1
    assert "edited" not in app.reviews[0]["message"]
    assert scanner._residue_ledger


def test_hardened_twin_silent_on_new_classes():
    app = _App(hardened=True)
    scanner = _run_auth(app)
    titles = [f.title for f in scanner._findings]
    for needle in NEW_TITLES:
        assert not any(needle.lower() in t.lower() for t in titles), titles
    # Owner cleanup still removed the disposable objects.
    assert app.addresses == []
    assert app.feedbacks == []
    assert "edited" not in app.reviews[0]["message"]


# -- cold proof: encoded media path + nested hash exposure -----------

class _ColdApp:
    def __init__(self, hardened=False):
        self.hardened = hardened
        self.hits = []

    def handle(self, url):
        path = unquote(urlparse(url).path)
        self.hits.append(path)
        if self.hardened:
            if path == "/rest/memories":
                return 200, json.dumps({"data": [{
                    "id": 1, "caption": "cat",
                    "imagePath": "assets/uploads/cat-1.jpg",
                    "User": {"id": 2, "email": "x@example.invalid",
                             "password": "****************"}}]}), \
                    "application/json"
            return 404, "nope", "text/plain"
        if path == "/rest/memories":
            return 200, json.dumps({"data": [{
                "id": 1, "caption": "cat #cute",
                "imagePath": "assets/uploads/cat-#cute-123.jpg",
                "User": {"id": 2, "email": "x@example.invalid",
                         "password": "0123456789abcdef" * 2}}]}), \
                "application/json"
        if path == "/assets/uploads/cat-#cute-123.jpg":
            return 200, b"\xff\xd8\xff\xe0" + b"\x00" * 64, "image/jpeg"
        if path in ("/ftp/", "/ftp"):
            names = [f"a{i}.md" for i in range(8)] + [
                "suspicious_errors.yml", "quarantine"]
            links = "".join(f'<a href="{n}">{n}</a>' for n in names)
            return 200, ("<title>listing directory /ftp/</title>"
                         + links), "text/html"
        if path.startswith("/ftp/a") and path.endswith(".md"):
            return 200, "listed document\n", "text/plain"
        if path == "/ftp/suspicious_errors.yml":
            return 403, "blocked", "text/plain"
        if path.startswith("/ftp/suspicious_errors.yml\x00"):
            return 200, "title: Suspicious Errors\ndetection:\n", \
                "text/plain"
        if path in ("/ftp/quarantine/", "/ftp/quarantine"):
            return 200, ("<title>listing directory "
                         "/ftp/quarantine/</title>"
                         '<a href="payload.url">payload.url</a>'), \
                "text/html"
        if path == "/ftp/quarantine/payload.url":
            return 200, "[InternetShortcut]\nURL=https://example.invalid\n", \
                "text/plain"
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
        await scanner._encoded_media_paths(
            session, BASE, [BASE + "/rest/memories"])
        await scanner._file_dirs(session, BASE, [], [])

    asyncio.run(go())
    return scanner


def test_cold_vuln_encoded_media_and_hash_exposure():
    app = _ColdApp(hardened=False)
    scanner = _run_cold(app)
    titles = [f.title for f in scanner._findings]
    assert any("percent-encoding" in t.lower() for t in titles), titles
    assert any("password hash" in t.lower() for t in titles), titles
    # The encoded file itself was fetched (follow-through).
    assert "/assets/uploads/cat-#cute-123.jpg" in app.hits
    # Hash values are never quoted in findings.
    blob = json.dumps([f.evidence + f.description
                       for f in scanner._findings])
    assert "0123456789abcdef" not in blob
    # Listed-file follow-through reaches past the first 8 sensitive
    # files (signature file via extension-filter bypass) and one
    # subdirectory level (quarantine payload shortcut).
    assert any("suspicious_errors.yml" in t for t in titles), titles
    assert any("payload.url" in t for t in titles), titles


def test_cold_hardened_silent():
    app = _ColdApp(hardened=True)
    scanner = _run_cold(app)
    titles = [f.title for f in scanner._findings]
    assert not any("percent-encoding" in t.lower()
                   or "password hash" in t.lower()
                   for t in titles), titles
