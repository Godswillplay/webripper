"""Wave 15: auto-discovered WRITE-operation counterfactual experiments.

Gap closed: the auto model mainly proved reads.  Update went through
the multi-op engine only when the budget cleared its threshold, a
server-assigned-id resource never got a stranger/anon delete probe
(rollback could not recreate the same id), and the create operation
itself (anonymous create persisting a private canary) was never an
experiment.  Wave 15 adds sacrificial disposable-object write cells
(create/update/delete) with rollback reserve checked *before* any
mutation, a residue sweep, twin patched refutation (positive +
negative controls must calibrate or the oracle abstains), and joint
pricing against the full actor x object x operation matrix.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote, urlparse

from app.counterfactual_auto import model_from_openapi, run_counterfactual_auto
from app.models import ReconReport, RipReport, RipperSettings

BASE = "http://127.0.0.1:9"


def openapi_doc():
    sec = [{"bearer": []}]

    def body(fields):
        return {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}

    return {"openapi": "3.0.0", "paths": {
        "/users/v1/register": {"post": body(
            ["username", "password", "email"])},
        "/users/v1/login": {"post": body(["username", "password"])},
        # Server-assigned id: create returns the id, no client id field.
        "/api/docs": {
            "post": {"security": sec, **body(["name", "content"])},
            "get": {"security": sec}},
        "/api/docs/{doc_id}": {
            "get": {"security": sec},
            "put": {"security": sec, **body(["name", "content"])},
            "delete": {"security": sec}},
    }}


class DocsAPI:
    """Owned docs, read patched; write flaws switchable per test."""

    def __init__(self, delete_vuln=False, update_vuln=False,
                 soft_update=False, anon_create=False):
        self.delete_vuln = delete_vuln
        self.update_vuln = update_vuln
        self.soft_update = soft_update
        self.anon_create = anon_create
        self.users, self.tokens, self.docs, self.calls = {}, {}, {}, []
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
        if path == "/api/docs" and method == "POST":
            if not actor and not self.anon_create:
                return 401, '{"error":"login required"}'
            self._seq += 1
            doc_id = f"doc-{self._seq}"
            self.docs[doc_id] = {"owner": actor or "anon",
                                 "name": body.get("name", ""),
                                 "content": body.get("content", "")}
            return 201, json.dumps({"id": doc_id})
        if path == "/api/docs" and method == "GET":
            if not actor:
                return 401, "{}"
            mine = [{"id": i, **d} for i, d in self.docs.items()
                    if d["owner"] == actor]
            return 200, json.dumps({"docs": mine})
        m = re.match(r"^/api/docs/(.+)$", path)
        if m:
            doc_id = unquote(m.group(1))
            doc = self.docs.get(doc_id)
            if doc is None:
                return 404, '{"error":"not found"}'
            if method == "GET":
                if actor != doc["owner"] and not (
                        doc["owner"] == "anon" and not actor):
                    return (401 if not actor else 403), "{}"
                return 200, json.dumps({"id": doc_id, **doc})
            if method == "PUT":
                if actor != doc["owner"]:
                    if self.soft_update:
                        return 200, '{"status":"success"}'  # no persist
                    if not self.update_vuln:
                        return (401 if not actor else 403), "{}"
                doc["content"] = body.get("content", doc["content"])
                doc["name"] = body.get("name", doc["name"])
                return 200, '{"status":"success"}'
            if method == "DELETE":
                if actor != doc["owner"] and not self.delete_vuln:
                    return (401 if not actor else 403), "{}"
                del self.docs[doc_id]
                return 200, '{"status":"success"}'
        return 404, "{}"


def settings(**kw):
    base = dict(url=BASE, authorized=True, counterfactual=True,
                counterfactual_execute=True, counterfactual_budget=90,
                live_allowlist="127.0.0.1", use_external_tools=False)
    base.update(kw)
    return RipperSettings(**base)


def run(api, **kw):
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    return run_counterfactual_auto(recon, settings(**kw), transport=api,
                                   openapi_doc=openapi_doc())


def write_exp(result):
    return next(e for e in result["experiments"]
                if e["kind"] == "write-operations")


def check_ids(result):
    return {f.metadata["check_id"] for f in result["findings"]
            if f.confidence == "VERIFIED"}


# ------------------------------------------------------------------ proof

def test_server_id_stranger_and_anon_delete_proven_sacrificial():
    api = DocsAPI(delete_vuln=True)
    result = run(api)
    exp = write_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert exp["tier"] == "proof-gated"
    ids = check_ids(result)
    assert "counterfactual.stranger_private_delete_effective" in ids
    assert "counterfactual.anonymous_private_delete_effective" in ids
    cells = {(c["operation"], c["actor"]): c["outcome"]
             for c in exp["cells"]}
    assert cells[("delete", "stranger")] == "confirmed"
    assert cells[("delete", "anon")] == "confirmed"
    assert cells[("create", "anon")] == "refuted"
    # Joint pricing vs full matrix, actual within worst case.
    pricing = exp["pricing"]
    assert pricing["expected_requests"] < pricing["full_matrix_requests"]
    assert exp["requests_sent"] <= pricing["worst_case_requests"]
    assert pricing["rollback_reserve"] > 0
    assert result["summary"]["requests_sent"] == len(api.calls) <= 90
    # Residue sweep: every disposable doc is gone; only the two
    # manufactured accounts remain as reported residue.
    assert api.docs == {}, api.docs
    residue = result["summary"]["cleanup"]["residue"]
    assert {r["kind"] for r in residue} == {"account"}, residue
    assert exp["cleanup"]["residue"] == []
    blob = json.dumps({k: v for k, v in result.items()
                       if k != "findings"}, default=str)
    blob += json.dumps([f.metadata for f in result["findings"]],
                       default=str)
    assert "wr-canary-" not in blob and "wr-marker-" not in blob
    assert "secretvalue" not in blob and "Wr-" not in blob


def test_anonymous_create_persisted_proven_and_cleaned():
    api = DocsAPI(anon_create=True)
    result = run(api)
    assert "counterfactual.anonymous_create_persisted" in check_ids(result)
    exp = write_exp(result)
    cells = {(c["operation"], c["actor"]): c["outcome"]
             for c in exp["cells"]}
    assert cells[("create", "anon")] == "confirmed"
    # The anonymous-owned object cannot be deleted by any manufactured
    # identity: the sweep must report it as residue, never hide it.
    assert len(api.docs) == 1, api.docs
    residue = write_exp(result)["cleanup"]["residue"]
    assert any(r["label"] == "create-anon" for r in residue), residue


# ------------------------------------------------------- twin refutation

def test_patched_twin_refutes_write_cells_no_findings():
    api = DocsAPI()
    result = run(api)
    assert result["findings"] == [], result["experiments"]
    exp = write_exp(result)
    assert exp["outcome"] == "refuted", exp
    assert exp["tier"] == "proof-gated"
    for control in ("owner-positive-prestate",
                    "stranger-positive-delete", "negative-twin-delete"):
        assert control in exp["controls_satisfied"], exp
    assert api.docs == {}, api.docs


def test_soft_accept_update_is_not_proof():
    # PUT returns 200 to the stranger but nothing persists: owner
    # read-back must refute, never confirm.
    api = DocsAPI(soft_update=True)
    result = run(api)
    assert "counterfactual.stranger_private_write_persisted" \
        not in check_ids(result)
    assert result["findings"] == []


# ------------------------------------------------------------------ rails

def test_dry_run_plans_write_pricing_zero_requests():
    api = DocsAPI(delete_vuln=True)
    result = run(api, counterfactual_execute=False)
    assert api.calls == []
    exp = write_exp(result)
    assert exp["outcome"] == "planned"
    pricing = exp["pricing"]
    assert pricing["expected_requests"] < pricing["full_matrix_requests"]
    assert pricing["worst_case_requests"] < \
        pricing["full_matrix_requests"]
    assert {"create", "update", "delete"} <= set(exp["joint_operations"])


def test_rails_fail_closed_zero_requests():
    for kw in ({"authorized": False},
               {"live_allowlist": "example.com"},
               {"approval_policy": "state-changing=deny"},
               {"kill_switch": True}):
        api = DocsAPI(delete_vuln=True)
        result = run(api, **kw)
        assert api.calls == [], kw
        assert result["findings"] == []


def test_rollback_reserve_abstains_before_mutating():
    # Budget covers manufacture + read engine but not a write cell
    # plus its rollback/cleanup reserve: no sacrificial mutation may
    # start, and the write oracle abstains instead of guessing.
    api = DocsAPI(delete_vuln=True)
    result = run(api, counterfactual_budget=20)
    assert len(api.calls) <= 20
    assert "counterfactual.stranger_private_delete_effective" \
        not in check_ids(result)
    exp = write_exp(result)
    assert exp["outcome"] in ("inconclusive", "refuted"), exp
    if exp["outcome"] == "inconclusive":
        assert "reserve" in exp["reason"] or "budget" in exp["reason"]


# ------------------------------------------------------------- unit pricing

def test_write_pricing_joint_vs_matrix():
    from app.counterfactual_write import price_write_experiments
    model = model_from_openapi(openapi_doc(), BASE)
    docs = next(r for r in model.resources if r.collection == "/api/docs")
    pricing = price_write_experiments(docs, has_stranger=True,
                                      covered={"update"})
    # Covered update cells are not re-priced; delete+create remain.
    assert pricing["operations"] == ["create", "delete"]
    assert pricing["expected_requests"] <= pricing["worst_case_requests"]
    assert pricing["worst_case_requests"] < \
        pricing["full_matrix_requests"]
    assert pricing["rollback_reserve"] >= 2
    assert pricing["cells"] == [
        {"operation": "delete", "actor": "stranger"},
        {"operation": "delete", "actor": "anon"},
        {"operation": "create", "actor": "anon"}]


def test_catalog_parity_anonymous_create():
    from app.check_catalog import list_checks
    ids = {c.id for c in list_checks()}
    assert "counterfactual.anonymous_create_persisted" in ids
