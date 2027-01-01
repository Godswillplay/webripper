"""Wave 42: Juice counterfactual write cells + Feedbacks FP guard.

Wave 41 live Juice: Addresss read/lifecycle/collection refuted at the
24-request cap, write-operation cells abstained (rollback reserve did
not fit after lifecycle/collection were reserved ahead of them), and
Feedbacks -- public by design -- was never reached.  Had it been
reached, anonymous readability of the owner canary would have been
confirmed as a private-object leak: a false positive, because a
fieldless JS-derived surface declares no authentication expectation.

Fixes under test (twin fixtures, public vs private):
1. Public-resource guard: before any confirmation, probe anonymous
   item + collection readability of the owner canary.  Anon-readable
   with no declared security => public-by-design, abstain (never
   confirm read/collection/write/delete).  Declared security
   contradicted by anon readability is still a real confirmation.
2. Write-cell prioritisation within the default 24 budget: reserve
   for one decisive write cell (primary-object reuse after the read
   engine: stranger-positive control deletes/updates its own primary,
   the cell mutates the owner primary) ahead of lifecycle/collection,
   which become opportunistic leftovers.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote, urlparse

from app.counterfactual_auto import run_counterfactual_auto
from app.models import ReconReport, RipReport, RipperSettings

BASE = "http://127.0.0.1:9"


def openapi_doc(declared_security=False, update=False):
    sec = [{"bearer": []}] if declared_security else []

    def body(fields):
        return {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}

    item = {"get": {"security": sec}, "delete": {"security": sec}}
    if update:
        item["put"] = {"security": sec, **body(["name", "content"])}
    return {"openapi": "3.0.0", "paths": {
        "/users/v1/register": {"post": body(
            ["username", "password", "email"])},
        "/users/v1/login": {"post": body(["username", "password"])},
        # Juice Addresss/Feedbacks shape: create + list + item
        # read/delete, server-assigned id, no update modelled.
        "/api/things": {
            "post": {"security": sec, **body(["name", "content"])},
            "get": {"security": sec}},
        "/api/things/{thing_id}": item,
    }}


class ThingsAPI:
    """Owned things; public/private and write flaws switchable."""

    def __init__(self, public_item=False, public_list=False,
                 read_vuln=False, delete_vuln=False, update_vuln=False,
                 ghost_400=False):
        self.public_item = public_item
        self.public_list = public_list
        self.read_vuln = read_vuln
        self.delete_vuln = delete_vuln
        self.update_vuln = update_vuln
        self.ghost_400 = ghost_400
        self.users, self.tokens, self.things, self.calls = {}, {}, {}, []
        self._seq = 0

    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        body = json.loads(probe["body"]) if probe.get("body") else {}
        auth = (headers or {}).get("Authorization", "")
        actor = self.tokens.get(auth.removeprefix("Bearer ").strip())
        self.calls.append((method, path, actor or "anon"))
        status, payload = self.handle(method, path, body, actor)
        return {"status": status, "body": payload, "headers": {},
                "error": ""}

    def handle(self, method, path, body, actor):
        if path == "/users/v1/register" and method == "POST":
            if body.get("username") in self.users:
                return 400, "{}"
            self.users[body["username"]] = body.get("password", "")
            return 200, '{"status":"success"}'
        if path == "/users/v1/login" and method == "POST":
            if self.users.get(body.get("username")) == \
                    body.get("password") and body.get("password"):
                tok = f"tok-{body['username']}-secretvalue"
                self.tokens[tok] = body["username"]
                return 200, json.dumps({"auth_token": tok})
            return 401, "{}"
        if path == "/api/things" and method == "POST":
            if not actor:
                return 401, "{}"
            self._seq += 1
            tid = f"thing-{self._seq}"
            self.things[tid] = {"owner": actor,
                                "name": body.get("name", ""),
                                "content": body.get("content", "")}
            return 201, json.dumps({"id": tid})
        if path == "/api/things" and method == "GET":
            if not actor and not self.public_list:
                return 401, "{}"
            visible = [t for t in self.things.values()
                       if self.public_list or t["owner"] == actor]
            return 200, json.dumps({"things": [
                {"id": i, **t} for i, t in self.things.items()
                if t in visible]})
        m = re.match(r"^/api/things/(.+)$", path)
        if m:
            tid = unquote(m.group(1))
            thing = self.things.get(tid)
            if thing is None:
                # Juice Shop shape: non-numeric/ghost id -> HTTP 400.
                return (400 if self.ghost_400 else 404), "{}"
            if method == "GET":
                if actor == thing["owner"] or self.public_item or \
                        (actor and self.read_vuln):
                    return 200, json.dumps({"id": tid, **thing})
                return (401 if not actor else 403), "{}"
            if method == "PUT":
                if actor != thing["owner"] and not self.update_vuln:
                    return (401 if not actor else 403), "{}"
                thing["content"] = body.get("content", thing["content"])
                thing["name"] = body.get("name", thing["name"])
                return 200, '{"status":"success"}'
            if method == "DELETE":
                if actor != thing["owner"] and not self.delete_vuln:
                    return (401 if not actor else 403), "{}"
                del self.things[tid]
                return 200, '{"status":"success"}'
        return 404, "{}"


def run(api, budget=24, **doc_kw):
    settings = RipperSettings(
        url=BASE, authorized=True, counterfactual=True,
        counterfactual_execute=True, counterfactual_budget=budget,
        live_allowlist="127.0.0.1", use_external_tools=False)
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    return run_counterfactual_auto(recon, settings, transport=api,
                                   openapi_doc=openapi_doc(**doc_kw))


def guard_exp(result):
    return next((e for e in result["experiments"]
                 if e["kind"] == "public-resource-guard"), None)


def write_exp(result):
    return next((e for e in result["experiments"]
                 if e["kind"] == "write-operations"), None)


def cells(result):
    exp = write_exp(result)
    return {(c["operation"], c["actor"]): c["outcome"]
            for c in exp["cells"]} if exp else {}


# ---------------------------------------------------------- public guard

def test_public_item_and_list_abstains_never_confirms():
    # Feedbacks twin: anon-readable item+list, stranger can even
    # delete -- still no confirmation without a declared-private
    # expectation; the oracle abstains as public-by-design.
    api = ThingsAPI(public_item=True, public_list=True,
                    delete_vuln=True)
    result = run(api)
    assert result["findings"] == [], result["experiments"]
    guard = guard_exp(result)
    assert guard is not None, result["experiments"]
    assert guard["outcome"] == "inconclusive"
    assert "public" in guard["reason"]
    assert not any(e["outcome"] == "confirmed"
                   for e in result["experiments"])
    # Abstention is cheap: primaries cleaned up inside the cap.
    assert api.things == {}, api.things
    assert result["summary"]["requests_sent"] == len(api.calls) <= 24


def test_public_collection_only_abstains():
    # Item read denies anon, but the collection listing serves the
    # owner canary anonymously (Feedbacks list shape).
    api = ThingsAPI(public_list=True, delete_vuln=True)
    result = run(api)
    assert result["findings"] == [], result["experiments"]
    guard = guard_exp(result)
    assert guard is not None and guard["outcome"] == "inconclusive"
    assert "collection" in guard["reason"]
    assert not any(e["outcome"] == "confirmed"
                   for e in result["experiments"])
    assert api.things == {}, api.things


def test_declared_private_anon_readable_still_confirms():
    # OpenAPI declares security on read/list; anon readability then
    # contradicts a declared expectation -- a real auth failure, the
    # guard must not swallow it.
    api = ThingsAPI(public_item=True, public_list=True)
    result = run(api, declared_security=True)
    assert result["findings"], result["experiments"]
    assert any(f.confidence == "VERIFIED" for f in result["findings"])


# ------------------------------------------------- write-cell prioritised

def test_private_patched_write_cell_decisive_within_24():
    # Addresss twin at the default cap: the stranger delete cell must
    # actually run and refute, not abstain on reserve while
    # lifecycle/collection consume the budget.
    api = ThingsAPI()
    result = run(api, budget=24)
    assert result["findings"] == [], result["experiments"]
    assert cells(result).get(("delete", "stranger")) == "refuted", \
        result["experiments"]
    assert result["summary"]["requests_sent"] == len(api.calls) <= 24
    assert api.things == {}, api.things
    residue = result["summary"]["cleanup"]["residue"]
    assert {r["kind"] for r in residue} == {"account"}, residue


def test_private_delete_vuln_write_cell_confirmed_within_24():
    api = ThingsAPI(delete_vuln=True)
    result = run(api, budget=24)
    assert cells(result).get(("delete", "stranger")) == "confirmed", \
        result["experiments"]
    ids = {f.metadata["check_id"] for f in result["findings"]
           if f.confidence == "VERIFIED"}
    assert "counterfactual.stranger_private_delete_effective" in ids
    assert result["summary"]["requests_sent"] == len(api.calls) <= 24
    assert api.things == {}, api.things


def test_private_update_shape_write_cell_decisive_within_24():
    api = ThingsAPI(update_vuln=True)
    result = run(api, budget=24, update=True)
    decisive = [o for o in cells(result).values()
                if o in ("confirmed", "refuted")]
    assert decisive, result["experiments"]
    assert cells(result).get(("update", "stranger")) == "confirmed", \
        result["experiments"]
    assert result["summary"]["requests_sent"] <= 24
    assert api.things == {}, api.things


def test_ghost_id_400_negative_twin_still_calibrates():
    # Live Juice Addresss: DELETE of a nonexistent (non-numeric) id
    # returns HTTP 400, not 404.  That is a rejection, not a
    # soft-accept: the negative twin must calibrate so the stranger
    # delete cell can refute instead of abstaining.
    api = ThingsAPI(ghost_400=True)
    result = run(api, budget=24)
    assert result["findings"] == [], result["experiments"]
    assert cells(result).get(("delete", "stranger")) == "refuted", \
        result["experiments"]
    assert api.things == {}, api.things
