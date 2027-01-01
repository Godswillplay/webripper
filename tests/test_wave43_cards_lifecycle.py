"""Wave 43 lane A: Juice Cards lifecycle cell funding.

Wave 42 live Juice (default budget): Addresss+Cards read /
collection / write all refuted and Addresss lifecycle refuted, but
Cards lifecycle abstained "not funded (53/58)" even though the
allocation table marked every cell funded.  Cap math audit:

  priced: identities 4 + per resource read 12 + collection 3 +
          write 6 + lifecycle 6 = 58
  actual: write bundle spent 7 per resource (twin controls 3 +
          stranger delete cell 2 + anon delete cell 2), not the
          priced 6 (controls + ONE actor cell), so the true need
          was 60 and the last lifecycle cell starved by 2.

Fix without inflating the cap: price the write bundle at its true
7 (both actor cells) and stop paying twice for the anonymous
collection probe -- the public-resource guard already lists the
collection anonymously against the same intact owner canary, so
the collection-invariant cell reuses that observation and prices
at 2 (stranger list + owner positive control).  Net priced need
stays 58.  Execution reserves must also protect funded cells:
the write runner reserves the funded lifecycle cell (and later
funded cells), with branch-aware cleanup accounting (a confirmed
delete pays list-verify instead of owner cleanup; the stranger
positive control destroys the stranger primary it would otherwise
reserve cleanup for).
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote, urlparse

from app.counterfactual_auto import run_counterfactual_auto
from app.models import ReconReport, RipReport, RipperSettings

BASE = "http://127.0.0.1:9"
COLLECTIONS = ("/api/Addresss", "/api/Cards")


def openapi_doc(declared_security=False):
    sec = [{"bearer": []}] if declared_security else []

    def body(fields):
        return {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}

    paths = {
        "/users/v1/register": {"post": body(
            ["username", "password", "email"])},
        "/users/v1/login": {"post": body(["username", "password"])},
    }
    for coll in COLLECTIONS:
        # Juice shape: create + list + item read/delete,
        # server-assigned id, no update modelled.
        paths[coll] = {"post": {"security": sec,
                                **body(["name", "content"])},
                       "get": {"security": sec}}
        paths[coll + "/{thing_id}"] = {
            "get": {"security": sec}, "delete": {"security": sec}}
    return {"openapi": "3.0.0", "paths": paths}


class TwoThingsAPI:
    """Addresss+Cards twin; patched by default, flaws switchable."""

    def __init__(self, public_list=False, delete_vuln=False):
        self.public_list = public_list
        self.delete_vuln = delete_vuln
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
        for coll in COLLECTIONS:
            if path == coll and method == "POST":
                if not actor:
                    return 401, "{}"
                self._seq += 1
                tid = f"thing-{self._seq}"
                self.things[tid] = {"owner": actor, "coll": coll,
                                    "name": body.get("name", ""),
                                    "content": body.get("content", "")}
                return 201, json.dumps({"id": tid})
            if path == coll and method == "GET":
                if not actor and not self.public_list:
                    return 401, "{}"
                visible = {i: t for i, t in self.things.items()
                           if t["coll"] == coll and (
                               self.public_list or t["owner"] == actor)}
                return 200, json.dumps({"things": [
                    {"id": i, **t} for i, t in visible.items()]})
            m = re.match(re.escape(coll) + r"/(.+)$", path)
            if m:
                tid = unquote(m.group(1))
                thing = self.things.get(tid)
                if thing is None or thing["coll"] != coll:
                    return 404, "{}"
                if method == "GET":
                    if actor == thing["owner"]:
                        return 200, json.dumps({"id": tid, **thing})
                    return (401 if not actor else 403), "{}"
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


def outcomes(result):
    return {(e["resource"], e["kind"]): e["outcome"]
            for e in result["experiments"]}


def test_cards_lifecycle_funded_and_refuted_within_cap_58():
    # The Wave 42 live shape, patched twin: every priced cell on
    # both resources must actually run inside the same adaptive
    # cap of 58 -- no budget inflation to buy the last cell.
    api = TwoThingsAPI()
    result = run(api)
    summary = result["summary"]
    assert summary["budget"] == 58, summary["budget_plan"]
    assert summary["budget_plan"]["priced_need"] == 58
    prices = {(c["resource"], c["kind"]): c["price"]
              for c in summary["allocation"]}
    for coll in COLLECTIONS:
        assert prices[(coll, "write-operations")] == 7, prices
        assert prices[(coll, "collection-invariant")] == 2, prices
    assert all(c["funded"] for c in summary["allocation"])
    got = outcomes(result)
    for coll in COLLECTIONS:
        for kind in ("identity-swap-read", "collection-invariant",
                     "write-operations", "lifecycle-replay"):
            assert got.get((coll, kind)) == "refuted", \
                (coll, kind, result["experiments"])
    assert result["findings"] == []
    assert summary["requests_sent"] == len(api.calls) <= 58
    assert api.things == {}, api.things


def test_collection_reuses_guard_anon_probe_not_repaid():
    # One anonymous collection list per resource total (the guard's),
    # reused as the collection cell's anon observation.
    api = TwoThingsAPI()
    result = run(api)
    for coll in COLLECTIONS:
        anon_lists = [c for c in api.calls
                      if c == ("GET", coll, "anon")]
        assert len(anon_lists) == 1, (coll, api.calls)
    coll_exps = [e for e in result["experiments"]
                 if e["kind"] == "collection-invariant"]
    assert len(coll_exps) == 2
    for exp in coll_exps:
        anon_obs = [o for o in exp["observations"]
                    if o["actor"] == "anon"]
        assert len(anon_obs) == 1, exp


def test_declared_private_public_list_collection_still_confirms():
    # Leaky twin: declared security, but the collection listing
    # serves the owner canary anonymously.  Reusing the guard
    # observation must still confirm, not swallow the leak.
    api = TwoThingsAPI(public_list=True)
    result = run(api, declared_security=True)
    got = outcomes(result)
    for coll in COLLECTIONS:
        assert got.get((coll, "collection-invariant")) == \
            "confirmed", result["experiments"]
    assert any(f.confidence == "VERIFIED"
               for f in result["findings"])
    assert result["summary"]["requests_sent"] <= \
        result["summary"]["budget"] <= 58
