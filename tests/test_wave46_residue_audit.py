"""Wave46 lane C: residue/cleanup audit of the Wave45 shapes.

Wave44 established the ledger discipline for disposable objects:
bounded cleanup alternatives (delete owner/manufactured-admin,
update-to-inert, soft-delete), verified where a read-back exists,
and every failure ledgered -- never silent. Wave45's new checks
(cross-owner owned-object mutation, review edit) bypassed that:
a single owner DELETE, no inert alternative (the live canary
complaint / canary reviews stayed behind), no verification that a
2xx delete actually removed the object, and silent abandonment
when a created object's id could not be read back. The older
review-like check likewise left residue unledgered whenever it
produced no finding, and an empty-identity probe account that
neither logged in nor listed was neither cleaned nor ledgered.

Fake in-memory sessions: no network, disposable state only.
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

            async def read(self, n=-1):
                return outer._raw
        self.content = _Content()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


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


def _idents():
    a = {"token": _jwt({"id": 101, "email": "a@example.invalid"}),
         "user_id": 101, "cart_id": 11, "username": "a",
         "email": "a@example.invalid", "claims": {}}
    b = {"token": _jwt({"id": 102, "email": "b@example.invalid"}),
         "user_id": 102, "cart_id": 22, "username": "b",
         "email": "b@example.invalid", "claims": {}}
    return a, b


def _caller(headers):
    auth = (headers or {}).get("Authorization", "")
    return _claims(auth[7:]) if auth.startswith("Bearer ") else {}


# -- owned object: delete denied / fake delete -> inert + ledger -----

class _ComplaintApp:
    """Hardened cross-owner; owner DELETE denied (or fake-200 that
    keeps the row); owner PUT update-to-inert works."""

    def __init__(self, fake_delete=False):
        self.fake_delete = fake_delete
        self.complaints = []
        self.next_id = 700

    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        body = body or {}
        uid = _caller(headers).get("id")
        if method == "POST" and path.rstrip("/") == "/api/Complaints":
            obj = dict(body, id=self.next_id, UserId=uid)
            self.next_id += 1
            self.complaints.append(obj)
            return 201, json.dumps({"data": obj})
        if method == "GET" and path.rstrip("/") == "/api/Complaints":
            return 200, json.dumps({"data": [
                c for c in self.complaints if c["UserId"] == uid]})
        m = re.match(r"^/api/Complaints/(\d+)$", path)
        if m and method in ("PUT", "PATCH", "DELETE"):
            obj = next((c for c in self.complaints
                        if c["id"] == int(m.group(1))), None)
            if obj is None:
                return 404, "{}"
            if obj["UserId"] != uid:
                return 403, json.dumps({"error": "not yours"})
            if method == "DELETE":
                if self.fake_delete:
                    return 200, json.dumps({"data": {}})  # row stays
                return 403, json.dumps({"error": "delete denied"})
            obj.update(body)
            return 200, json.dumps({"data": obj})
        return 404, "{}"


def _run_owned(app):
    scanner = _scanner()
    eps = [_Endpoint("POST", BASE + "/api/Complaints/", []),
           _Endpoint("GET", BASE + "/api/Complaints/", [])]
    ident_a, ident_b = _idents()
    asyncio.run(scanner._check_owned_object_mutation(
        _Session(app), eps, ident_a, ident_b))
    return scanner


def test_owned_object_delete_denied_falls_back_to_inert_and_ledgers():
    app = _ComplaintApp()
    scanner = _run_owned(app)
    # Hardened cross-owner: no finding, but residue still handled.
    assert scanner._findings == []
    assert len(app.complaints) == 1  # row may remain...
    # ...but the canary payload is gone (inerted), not left behind.
    assert app.complaints[0]["message"].startswith("wr-residue-"), \
        app.complaints
    entries = [e for e in scanner._residue_ledger
               if e["kind"] == "owned_object_complaints"]
    assert len(entries) == 1, scanner._residue_ledger
    entry = entries[0]
    assert entry["outcome"] == "inerted", entry
    assert entry["verified"] is True, entry
    attempts = entry["attempts"]
    assert any(a["method"] == "DELETE" and a["actor"] == "owner"
               and a["status"] == 403 for a in attempts), attempts
    assert any(a["method"] == "PUT" and a["status"] == 200
               for a in attempts), attempts
    assert all("path" in a and "action" in a for a in attempts)


def test_owned_object_fake_delete_is_verified_and_inerted():
    app = _ComplaintApp(fake_delete=True)
    scanner = _run_owned(app)
    assert scanner._findings == []
    # A 2xx DELETE that keeps the row must not be taken as cleanup.
    assert app.complaints[0]["message"].startswith("wr-residue-"), \
        app.complaints
    entries = [e for e in scanner._residue_ledger
               if e["kind"] == "owned_object_complaints"]
    assert entries and entries[0]["outcome"] == "inerted", entries


# -- created object with unreadable id: ledger, never silent ---------

class _UnknownIdApp:
    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        if method == "POST" and path.rstrip("/") == "/api/Addresss":
            return 201, json.dumps({"data": {"fullName": "x"}})
        if method == "GET" and path.rstrip("/") == "/api/Addresss":
            return 200, json.dumps({"data": []})
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": [{"id": 1}]})
        if method == "PUT" and re.match(
                r"^/rest/products/(\d+)/reviews$", path):
            return 201, json.dumps({"status": "success"})
        if method == "GET" and re.match(
                r"^/rest/products/(\d+)/reviews$", path):
            return 200, json.dumps({"data": []})
        return 404, "{}"


def test_created_object_unknown_id_is_ledgered_not_abandoned():
    app = _UnknownIdApp()
    scanner = _scanner()
    eps = [_Endpoint("POST", BASE + "/api/Addresss/", []),
           _Endpoint("GET", BASE + "/api/Addresss/", []),
           _Endpoint("GET", BASE + "/api/Products", []),
           _Endpoint("GET", BASE + "/rest/products/{id}/reviews", []),
           _Endpoint("PUT", BASE + "/rest/products/{id}/reviews", []),
           _Endpoint("PATCH", BASE + "/rest/products/reviews", [])]
    ident_a, ident_b = _idents()

    async def go():
        session = _Session(app)
        await scanner._check_owned_object_mutation(
            session, eps, ident_a, ident_b)
        await scanner._check_review_edit_ownership(
            session, eps, ident_a, ident_b)

    asyncio.run(go())
    assert scanner._findings == []
    by_kind = {e["kind"]: e for e in scanner._residue_ledger}
    for kind in ("owned_object_addresss", "canary_review"):
        assert kind in by_kind, scanner._residue_ledger
        assert by_kind[kind]["outcome"] == "created_id_unknown", \
            by_kind[kind]
        assert by_kind[kind]["object_id"] is None


# -- canary review: delete 500 -> inert via owner PATCH --------------

class _ReviewApp:
    """Vuln review-edit; DELETE 500s (live Juice shape); owner
    PATCH works, so the canary message can be inerted."""

    def __init__(self):
        self.reviews = []

    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        body = body or {}
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": [{"id": 1}]})
        m = re.match(r"^/rest/products/(\d+)/reviews$", path)
        if m and method == "PUT":
            self.reviews.append({
                "_id": "rev1", "message": body.get("message"),
                "author": body.get("author"), "likesCount": 0})
            return 201, json.dumps({"status": "success"})
        if m and method == "GET":
            return 200, json.dumps({"data": self.reviews})
        if path == "/rest/products/reviews" and method == "PATCH":
            rev = next((r for r in self.reviews
                        if r["_id"] == body.get("id")), None)
            if rev is None:
                return 404, "{}"
            rev["message"] = body.get("message")
            return 200, json.dumps({"data": rev})
        if re.match(r"^/rest/products/reviews/(\w+)$", path) \
                and method == "DELETE":
            return 500, json.dumps({"error": "delete unsupported"})
        return 404, "{}"


def test_review_delete_500_inerts_canary_and_ledgers():
    app = _ReviewApp()
    scanner = _scanner()
    eps = [_Endpoint("GET", BASE + "/api/Products", []),
           _Endpoint("GET", BASE + "/rest/products/{id}/reviews", []),
           _Endpoint("PUT", BASE + "/rest/products/{id}/reviews", []),
           _Endpoint("PATCH", BASE + "/rest/products/reviews", [])]
    ident_a, ident_b = _idents()
    asyncio.run(scanner._check_review_edit_ownership(
        _Session(app), eps, ident_a, ident_b))
    assert any("Review edit" in f.title for f in scanner._findings)
    assert len(app.reviews) == 1  # row remains (delete unsupported)
    # Canary content inerted rather than restored-and-left.
    assert app.reviews[0]["message"].startswith("wr-residue-"), \
        app.reviews
    entries = [e for e in scanner._residue_ledger
               if e["kind"] == "canary_review"]
    assert entries and entries[0]["outcome"] == "inerted", entries
    assert any(a["method"] == "DELETE" and a["status"] == 500
               for a in entries[0]["attempts"]), entries
    assert any(a["method"] == "PATCH" and a["status"] == 200
               for a in entries[0]["attempts"]), entries


# -- review-like: no finding must not mean silent residue ------------

class _LikeApp:
    """Likes deduplicated (no finding); review DELETE 500 and
    inert PATCH denied, so residue remains -- and must ledger."""

    def __init__(self):
        self.reviews = []
        self.liked_by = set()

    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        body = body or {}
        email = _caller(headers).get("email")
        if method == "GET" and path == "/api/Products":
            return 200, json.dumps({"data": [{"id": 1}]})
        m = re.match(r"^/rest/products/(\d+)/reviews$", path)
        if m and method == "PUT":
            self.reviews.append({
                "_id": "rev9", "message": body.get("message"),
                "author": body.get("author"), "likesCount": 0,
                "likedBy": []})
            return 201, json.dumps({"status": "success"})
        if m and method == "GET":
            return 200, json.dumps({"data": self.reviews})
        if path == "/rest/products/reviews" and method == "POST":
            rev = self.reviews[0]
            if email not in self.liked_by:
                self.liked_by.add(email)
                rev["likesCount"] += 1
                rev["likedBy"].append(email)
            return 200, json.dumps({"data": rev})
        if path == "/rest/products/reviews" and method == "PATCH":
            return 403, json.dumps({"error": "no edit"})
        if re.match(r"^/rest/products/reviews/(\w+)$", path) \
                and method == "DELETE":
            return 500, json.dumps({"error": "delete unsupported"})
        return 404, "{}"


def test_review_like_no_finding_still_ledgers_residue():
    app = _LikeApp()
    scanner = _scanner()
    eps = [_Endpoint("GET", BASE + "/api/Products", []),
           _Endpoint("GET", BASE + "/rest/products/{id}/reviews", []),
           _Endpoint("PUT", BASE + "/rest/products/{id}/reviews", []),
           _Endpoint("POST", BASE + "/rest/products/reviews", [])]
    ident_a, _ident_b = _idents()
    asyncio.run(scanner._check_review_like_repeat(
        _Session(app), eps, ident_a))
    assert scanner._findings == []  # deduplicated: silent proof
    entries = [e for e in scanner._residue_ledger
               if e["kind"] == "canary_review"]
    assert entries, scanner._residue_ledger
    assert entries[0]["outcome"] == "residue_remains", entries
    assert any(a["method"] == "DELETE" and a["status"] == 500
               for a in entries[0]["attempts"]), entries


# -- empty-identity probe: created but unproven -> cleanup/ledger ----

class _EmptyProbeApp:
    """Register accepts the empty identity (201 + id) but login
    fails and the listing does not show it: no finding, yet the
    probe account exists and must be cleaned up / ledgered."""

    def __init__(self):
        self.deleted = []

    def handle(self, method, url, headers, body):
        path = urlparse(url).path
        body = body or {}
        if method == "POST" and path == "/api/Users":
            if not str(body.get("email") or "").strip():
                return 201, json.dumps({"data": {"id": 777,
                                                 "email": ""}})
            return 400, json.dumps({"error": "bad email"})
        if method == "GET" and path == "/api/Users":
            return 200, json.dumps({"data": [
                {"id": 101, "email": "a@example.invalid"}]})
        if method == "POST" and path == "/rest/user/login":
            return 401, json.dumps({"error": "invalid"})
        m = re.match(r"^/api/Users/(\d+)$", path)
        if m and method == "DELETE":
            self.deleted.append(int(m.group(1)))
            return 200, json.dumps({"data": {}})
        if m and method in ("PUT", "PATCH"):
            return 200, json.dumps({"data": {}})
        return 404, "{}"


def test_empty_identity_unproven_probe_is_cleaned_and_ledgered():
    app = _EmptyProbeApp()
    scanner = _scanner()
    register = _Endpoint("POST", BASE + "/api/Users",
                         ["email", "password"])
    login = _Endpoint("POST", BASE + "/rest/user/login",
                      ["email", "password"])
    eps = [register, login,
           _Endpoint("GET", BASE + "/api/Users", [])]
    ident_a, _ident_b = _idents()
    asyncio.run(scanner._check_registration_validation(
        _Session(app), register, login, eps, ident_a))
    assert not any("Empty identity" in f.title
                   for f in scanner._findings)
    assert app.deleted == [777], app.deleted
    entries = [e for e in scanner._residue_ledger
               if e["kind"] == "probe_user"
               and e["object_id"] == 777]
    assert entries and entries[0]["outcome"] == "deleted", entries
