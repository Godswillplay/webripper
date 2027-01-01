"""Wave 16: delete-operation AUTO from empty recon.

Wave 15 proved stranger/anon delete only when the exact REST shape
``DELETE /collection/{id}`` had already been modelled; recon dropped
delete-shaped paths and early-stopped at read sufficiency, so the
delete operation was never discovered from an empty surface.  Wave 16
auto-discovers delete operations in every common shape -- OpenAPI
(exact/action/body-id), REST JS (fetch/axios/jQuery concat), catalog
content forms/links -- keeps recon walking (spec first) until a
delete op is discovered, and otherwise twin-calibrates a labelled
inferred REST candidate on sacrificial objects.  Lifecycle per cell:
create -> owner pre-state -> stranger/anon attempt -> owner verify
gone/survives (+ list verify vs soft-delete), rollback/residue
accounting, patched-twin refutation, pricing vs matrix, hard budget.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote, urlparse

from app.counterfactual_auto import model_from_openapi, run_counterfactual_auto
from app.models import ReconReport, RipReport, RipperSettings

BASE = "http://127.0.0.1:9"

_JS_BASE = """
fetch('/users/v1/register',{method:'POST',body:JSON.stringify(
  {username:u,password:p,email:e})});
fetch('/users/v1/login',{method:'POST',body:JSON.stringify(
  {username:u,password:p})});
fetch('/api/notes',{method:'POST',body:JSON.stringify({content:c})});
fetch(`/api/notes/${id}`);
fetch('/api/notes');
"""
_JS_DELETE = {
    "action-suffix": "$.post('/api/notes/' + id + '/delete', {});",
    "exact-rest": "axios.delete(`/api/notes/${id}`);",
    "catalog": "var cfg = {menuService: 'service/lessonmenu.mvc'};",
}


def _spec(delete_path, delete_op):
    sec = [{"bearer": []}]

    def body(fields):
        return {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}

    paths = {
        "/users/v1/register": {"post": body(
            ["username", "password", "email"])},
        "/users/v1/login": {"post": body(["username", "password"])},
        "/api/notes": {"post": {"security": sec, **body(["content"])},
                       "get": {"security": sec}},
        "/api/notes/{id}": {"get": {"security": sec}},
    }
    if delete_path:
        paths[delete_path] = delete_op
    return {"openapi": "3.0.0", "paths": paths}


class NotesAPI:
    """Owned notes, read patched; delete shape/flaw switchable.

    shape: action-suffix (JS) | exact-rest (JS) | spec-prefix |
    catalog (content form) | inferred (REST works, undiscovered) |
    unsupported (no delete anywhere, 405) | body-id (spec supplied
    by caller).  mode: vuln | patched | soft.
    """

    def __init__(self, shape="action-suffix", mode="vuln"):
        self.shape = shape
        self.mode = mode
        self.users, self.tokens, self.notes, self.calls = {}, {}, {}, []
        self._seq = 0

    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        raw = probe.get("body") or ""
        body = json.loads(raw) if raw.startswith("{") else {}
        auth = (headers or {}).get("Authorization", "")
        actor = self.tokens.get(auth.removeprefix("Bearer ").strip())
        self.calls.append((method, path, actor or "anon"))
        status, payload = self.handle(method, path, body, actor)
        return {"status": status, "body": payload, "headers": {},
                "error": ""}

    def _delete(self, note_id, actor):
        note = self.notes.get(note_id)
        if note is None or note.get("soft"):
            return 404, "{}"
        if actor != note["owner"] and self.mode == "patched":
            return (401 if not actor else 403), "{}"
        if self.mode == "soft" and actor != note["owner"]:
            note["soft"] = True       # item denies, list still shows
            return 200, '{"status":"success"}'
        del self.notes[note_id]
        return 200, '{"status":"success"}'

    def handle(self, method, path, body, actor):
        if path == "/" and method == "GET":
            return 200, ('<html><script src="/app.js"></script>'
                         '</html>')
        if path == "/app.js" and method == "GET":
            return 200, _JS_BASE + _JS_DELETE.get(self.shape, "")
        if path == "/openapi.json" and method == "GET" \
                and self.shape == "spec-prefix":
            return 200, json.dumps(_spec(
                "/api/notes/delete/{id}",
                {"post": {"security": [{"bearer": []}]}}))
        if path == "/service/lessonmenu.mvc" and method == "GET" \
                and self.shape == "catalog":
            if not actor:
                return 401, "{}"
            return 200, json.dumps([{"name": "Lessons", "children": [
                {"name": "Access notes",
                 "link": "#lesson/NotesLesson.lesson/0"},
                {"name": "Other topic",
                 "link": "#lesson/OtherLesson.lesson/0"}]}])
        if path == "/NotesLesson.lesson" and method == "GET" \
                and self.shape == "catalog":
            if not actor:
                return 401, "{}"
            return 200, ('<html><form action="/api/notes/123/delete" '
                         'method="POST"><input type="submit"></form>'
                         '</html>')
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
        if path == "/api/notes" and method == "POST":
            if not actor:
                return 401, "{}"
            self._seq += 1
            note_id = f"note-{self._seq}"
            self.notes[note_id] = {"owner": actor,
                                   "content": body.get("content", "")}
            return 201, json.dumps({"id": note_id})
        if path == "/api/notes" and method == "GET":
            if not actor:
                return 401, "{}"
            mine = [{"id": i, **n} for i, n in self.notes.items()
                    if n["owner"] == actor]
            return 200, json.dumps({"notes": mine})
        if path == "/api/notes/delete" and method == "POST" \
                and self.shape == "body-id":
            return self._delete(str(body.get("note_id", "")), actor)
        m = re.match(r"^/api/notes/([^/]+)/delete$", path)
        if m and method == "POST":
            return self._delete(unquote(m.group(1)), actor)
        m = re.match(r"^/api/notes/delete/([^/]+)$", path)
        if m and method == "POST":
            return self._delete(unquote(m.group(1)), actor)
        m = re.match(r"^/api/notes/([^/]+)$", path)
        if m:
            note_id = unquote(m.group(1))
            note = self.notes.get(note_id)
            if method == "DELETE":
                if self.shape == "unsupported":
                    return 405, "{}"
                return self._delete(note_id, actor)
            if note is None or note.get("soft"):
                return 404, "{}"
            if method == "GET":
                if actor != note["owner"]:
                    return (401 if not actor else 403), "{}"
                return 200, json.dumps({"id": note_id, **note})
        return 404, "{}"


def settings(**kw):
    base = dict(url=BASE, authorized=True, counterfactual=True,
                counterfactual_execute=True, counterfactual_budget=140,
                live_allowlist="127.0.0.1", use_external_tools=False)
    base.update(kw)
    return RipperSettings(**base)


def run(api, **kw):
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    return run_counterfactual_auto(recon, settings(**kw), transport=api)


def write_exp(result):
    return next(e for e in result["experiments"]
                if e["kind"] == "write-operations")


def check_ids(result):
    return {f.metadata["check_id"] for f in result["findings"]
            if f.confidence == "VERIFIED"}


def delete_cells(exp):
    return {c["actor"]: c["outcome"] for c in exp["cells"]
            if c["operation"] == "delete"}


# ------------------------------------------------- empty-recon discovery

def test_empty_recon_js_action_delete_discovered_and_proven():
    api = NotesAPI("action-suffix", "vuln")
    result = run(api)
    exp = write_exp(result)
    assert exp["delete_discovery"]["shape"] == "action-suffix", exp
    assert exp["delete_discovery"]["discovered"] is True
    assert "live-js" in exp["delete_discovery"]["sources"]
    # Delete found in shell JS: recon early-stops, no spec walk.
    assert result["summary"]["recon"]["delete_discovered"] is True
    assert not any(c[1] == "/openapi.json" for c in api.calls)
    assert delete_cells(exp) == {"stranger": "confirmed",
                                 "anon": "confirmed"}, exp
    ids = check_ids(result)
    assert "counterfactual.stranger_private_delete_effective" in ids
    assert "counterfactual.anonymous_private_delete_effective" in ids
    # Lifecycle accounting: gone, list-verified, no residue.
    for record in exp["lifecycle"]:
        assert record["prestate_verified"] is True
        assert record["owner_post_state"] == "gone"
        assert record["list_verify"] == "canary-absent"
        assert record["rollback"] in ("sacrificial-destroyed",
                                      "primary-destroyed")  # Wave 42 primary reuse
        assert record["residue"] is False
    assert api.notes == {}, api.notes
    pricing = exp["pricing"]["delete"]
    assert pricing["expected_requests"] < \
        pricing["full_matrix_requests"]
    assert pricing["worst_case_requests"] < \
        pricing["full_matrix_requests"]
    assert result["summary"]["requests_sent"] == len(api.calls) <= 140
    blob = json.dumps({k: v for k, v in result.items()
                       if k != "findings"}, default=str)
    assert "wr-canary-" not in blob and "secretvalue" not in blob


def test_empty_recon_spec_delete_seek_after_read_sufficient():
    # JS models register/login/create/read but no delete; the delete
    # op hides only in the OpenAPI spec.  Recon must not early-stop
    # at read sufficiency.
    api = NotesAPI("spec-prefix", "vuln")
    result = run(api)
    exp = write_exp(result)
    assert any(c[1] == "/openapi.json" for c in api.calls)
    assert result["summary"]["recon"]["delete_discovered"] is True
    assert exp["delete_discovery"]["shape"] == "action-prefix", exp
    assert delete_cells(exp)["stranger"] == "confirmed"
    assert "counterfactual.stranger_private_delete_effective" \
        in check_ids(result)
    assert api.notes == {}


def test_empty_recon_catalog_form_delete_discovered():
    api = NotesAPI("catalog", "vuln")
    result = run(api)
    exp = write_exp(result)
    assert exp["delete_discovery"]["shape"] == "action-suffix", exp
    assert "live-content" in exp["delete_discovery"]["sources"], exp
    assert delete_cells(exp)["stranger"] == "confirmed"
    assert api.notes == {}


def test_empty_recon_inferred_rest_candidate_proven():
    # No delete op anywhere discoverable, but REST DELETE works:
    # the labelled inferred candidate is twin-calibrated and proven.
    api = NotesAPI("inferred", "vuln")
    result = run(api)
    exp = write_exp(result)
    assert result["summary"]["recon"]["delete_discovered"] is False
    assert exp["delete_discovery"]["inferred"] is True
    assert exp["delete_discovery"]["shape"] == "inferred-rest"
    assert delete_cells(exp) == {"stranger": "confirmed",
                                 "anon": "confirmed"}, exp
    assert "counterfactual.anonymous_private_delete_effective" \
        in check_ids(result)
    assert api.notes == {}


def test_inferred_candidate_unsupported_abstains_not_clean():
    # No delete operation exists (405): calibration must abstain --
    # inconclusive, no finding, residue honestly reported.
    api = NotesAPI("unsupported", "patched")
    result = run(api)
    exp = write_exp(result)
    assert exp["delete_discovery"]["inferred"] is True
    assert delete_cells(exp) and all(
        o == "inconclusive" for o in delete_cells(exp).values()), exp
    assert exp["outcome"] != "refuted"
    assert not any("delete_effective" in i for i in check_ids(result))
    assert api.notes, "objects remain: residue must be reported"
    residue = result["summary"]["cleanup"]["residue"]
    assert any(r["kind"] == "object" for r in residue), residue


# ------------------------------------------------------- twin refutation

def test_patched_action_delete_refuted_survives_and_swept():
    api = NotesAPI("action-suffix", "patched")
    result = run(api)
    exp = write_exp(result)
    assert result["findings"] == [], result["experiments"]
    assert delete_cells(exp) == {"stranger": "refuted",
                                 "anon": "refuted"}, exp
    for record in exp["lifecycle"]:
        assert record["owner_post_state"] == "survives"
        assert record["rollback"] in ("swept-by-owner",
                                      "primary-retained-for-cleanup")
        assert record["residue"] is False
    assert api.notes == {}, api.notes


def test_soft_delete_list_verify_abstains():
    # Delete returns 200 and the item read denies, but the canary is
    # still in the owner's collection: not a proven delete.
    api = NotesAPI("action-suffix", "soft")
    result = run(api)
    exp = write_exp(result)
    assert delete_cells(exp)["stranger"] == "inconclusive", exp
    record = next(r for r in exp["lifecycle"]
                  if r["actor"] == "stranger")
    assert record["owner_post_state"] == "soft-deleted"
    assert record["list_verify"] == "canary-still-listed"
    assert not any("delete_effective" in i for i in check_ids(result))


def test_body_id_delete_from_openapi_proven():
    api = NotesAPI("body-id", "vuln")
    sec = [{"bearer": []}]

    def body(fields):
        return {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}
    doc = _spec("/api/notes/delete",
                {"post": {"security": sec, **body(["note_id"])}})
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    result = run_counterfactual_auto(recon, settings(), transport=api,
                                     openapi_doc=doc)
    exp = write_exp(result)
    assert exp["delete_discovery"]["shape"] == "body-id", exp
    assert delete_cells(exp)["stranger"] == "confirmed"
    assert api.notes == {}


# ------------------------------------------------------------- modelling

def test_delete_modelling_shapes_and_forbidden():
    sec = [{"bearer": []}]

    def body(fields):
        return {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}
    # Collection-wide delete with no id field: never modelled.
    doc = _spec("/api/notes/delete",
                {"post": {"security": sec, **body(["reason"])}})
    model = model_from_openapi(doc, BASE)
    notes = next(r for r in model.resources
                 if r.collection == "/api/notes")
    assert notes.delete is None
    assert notes.to_dict()["delete_discovery"]["inferred"] is True
    # Account delete is never an owned-object resource delete.
    doc = _spec("/users/v1/{username}", {"delete": {"security": sec}})
    model = model_from_openapi(doc, BASE)
    assert all(r.collection != "/users/v1" for r in model.resources)
    notes = next(r for r in model.resources
                 if r.collection == "/api/notes")
    assert notes.delete is None


def test_delete_pricing_vs_matrix_and_dry_run():
    from app.counterfactual_delete import price_delete_experiments
    doc = _spec(None, None)
    model = model_from_openapi(doc, BASE)
    notes = next(r for r in model.resources
                 if r.collection == "/api/notes")
    pricing = price_delete_experiments(notes, has_stranger=True)
    assert pricing["discovery"]["inferred"] is True
    assert pricing["expected_requests"] == 13.0
    assert pricing["worst_case_requests"] == 16
    assert pricing["full_matrix_requests"] == 32
    assert pricing["rollback_reserve"] == 3
    # Dry-run from empty recon: zero requests, recon priced.
    api = NotesAPI("action-suffix", "vuln")
    result = run(api, counterfactual_execute=False)
    assert api.calls == []
    assert result["summary"]["requests_sent"] == 0


def test_rails_and_hard_budget():
    for kw in ({"authorized": False},
               {"live_allowlist": "example.com"},
               {"approval_policy": "state-changing=deny"},
               {"kill_switch": True}):
        api = NotesAPI("action-suffix", "vuln")
        result = run(api, **kw)
        assert api.calls == [], kw
        assert result["findings"] == []
    api = NotesAPI("action-suffix", "vuln")
    result = run(api, counterfactual_budget=16)
    assert len(api.calls) <= 16
    assert not any("delete_effective" in i for i in check_ids(result))
