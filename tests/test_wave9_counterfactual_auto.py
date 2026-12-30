"""Wave 9: counterfactual universe auto-discovery.

From a discovered OpenAPI spec and/or a captured session the engine must
model operations/identities/owned objects itself, manufacture disposable
canaried accounts/objects, and run authorization / lifecycle / invariant
counterfactual experiments (identity swap, object-id swap, pre/post-state
replay) with negative controls, tiered outcomes, hard budgets and rails
(authorized + allowlist, dry-run default for anything state-changing).
No hand-written universe spec anywhere in this file's execute paths.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from app.counterfactual import run_counterfactual
from app.counterfactual_auto import (
    discover_universe,
    model_from_openapi,
    model_from_surface,
    run_counterfactual_auto,
)
from app.models import (
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)

BASE = "http://127.0.0.1:9"


def openapi_doc():
    sec = [{"bearerAuth": []}]
    return {
        "openapi": "3.0.1",
        "info": {"title": "Notes", "version": "1"},
        "servers": [{"url": "/"}],
        "components": {"securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/users/v1/register": {"post": {
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "required": ["username", "password"],
                    "properties": {
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                        "email": {"type": "string", "format": "email"}}}}}},
                "responses": {"200": {"description": "ok"}}}},
            "/users/v1/login": {"post": {
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "required": ["username", "password"],
                    "properties": {"username": {"type": "string"},
                                   "password": {"type": "string"}}}}}},
                "responses": {"200": {"description": "ok"}}}},
            "/users/v1/{username}": {"get": {
                "security": sec,
                "parameters": [{"name": "username", "in": "path",
                                "required": True,
                                "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}}}},
            "/users/v1/{username}/password": {"put": {
                "security": sec,
                "parameters": [{"name": "username", "in": "path",
                                "required": True,
                                "schema": {"type": "string"}}],
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object",
                    "properties": {"password": {"type": "string"}}}}}},
                "responses": {"200": {"description": "ok"}}}},
            "/api/notes": {
                "post": {"security": sec, "requestBody": {"content": {
                    "application/json": {"schema": {
                        "type": "object", "required": ["title", "secret"],
                        "properties": {
                            "title": {"type": "string"},
                            "secret": {"type": "string"},
                            "visibility": {"type": "string",
                                           "enum": ["private", "public"]},
                            "priority": {"type": "integer"}}}}}},
                    "responses": {"201": {"description": "created"}}},
                "get": {"security": sec,
                        "responses": {"200": {"description": "list"}}}},
            "/api/notes/{title}": {
                "get": {"security": sec, "parameters": [
                    {"name": "title", "in": "path", "required": True,
                     "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}}},
                "put": {"security": sec, "parameters": [
                    {"name": "title", "in": "path", "required": True,
                     "schema": {"type": "string"}}],
                    "requestBody": {"content": {"application/json": {
                        "schema": {"type": "object", "properties": {
                            "title": {"type": "string"},
                            "secret": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "ok"}}},
                "delete": {"security": sec, "parameters": [
                    {"name": "title", "in": "path", "required": True,
                     "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}}}},
            # Server-assigned-id resource: create returns the id.
            "/api/docs": {"post": {"security": sec, "requestBody": {
                "content": {"application/json": {"schema": {
                    "type": "object", "required": ["name", "content"],
                    "properties": {"name": {"type": "string"},
                                   "content": {"type": "string"}}}}}},
                "responses": {"201": {"description": "created"}}}},
            "/api/docs/{doc_id}": {"get": {"security": sec, "parameters": [
                {"name": "doc_id", "in": "path", "required": True,
                 "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}}}},
        },
    }


class FixtureAPI:
    """Local fixture API: auth + owned notes/docs with switchable flaws."""

    def __init__(self, read_vuln=False, write_vuln=False, list_leak=False,
                 lifecycle_broken=False, anon_read=False):
        self.read_vuln = read_vuln
        self.write_vuln = write_vuln
        self.list_leak = list_leak
        self.lifecycle_broken = lifecycle_broken
        self.anon_read = anon_read
        self.users = {}          # username -> password
        self.tokens = {}         # token -> username
        self.notes = {}          # title -> {owner, secret, visibility}
        self.docs = {}           # id -> {owner, name, content}
        self.calls = []          # (method, path, actor)
        self._seq = 0

    # transport(probe, headers) -> (status, body, error)
    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        body = {}
        if probe.get("body"):
            try:
                body = json.loads(probe["body"])
            except ValueError:
                body = {}
        actor = self._actor(headers)
        self.calls.append((method, path, actor or "anon"))
        return self.handle(method, path, body, actor)

    def _actor(self, headers):
        auth = (headers or {}).get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip()
        return self.tokens.get(token)

    def handle(self, method, path, body, actor):
        if path == "/openapi.json" and method == "GET":
            return 200, json.dumps(openapi_doc()), ""
        if path == "/users/v1/register" and method == "POST":
            user = body.get("username", "")
            if not user or user in self.users:
                return 400, '{"error":"exists"}', ""
            self.users[user] = body.get("password", "")
            return 200, '{"status":"success"}', ""
        if path == "/users/v1/login" and method == "POST":
            user = body.get("username", "")
            if self.users.get(user) and \
                    self.users[user] == body.get("password"):
                token = f"tok-{user}-secretvalue"
                self.tokens[token] = user
                return 200, json.dumps({"auth_token": token}), ""
            return 401, '{"error":"bad credentials"}', ""
        if path == "/api/notes" and method == "POST":
            if not actor:
                return 401, '{"error":"login required"}', ""
            title = body.get("title", "")
            if title in self.notes:
                return 400, '{"error":"exists"}', ""
            self.notes[title] = {
                "owner": actor, "secret": body.get("secret", ""),
                "visibility": body.get("visibility", "private")}
            return 201, json.dumps({"title": title}), ""
        if path == "/api/notes" and method == "GET":
            if not actor:
                return 401, '{"error":"login required"}', ""
            items = []
            for title, note in self.notes.items():
                if self.list_leak or note["owner"] == actor or \
                        note["visibility"] == "public":
                    items.append({"title": title, "secret": note["secret"],
                                  "owner": note["owner"]})
            return 200, json.dumps({"notes": items}), ""
        m = re.match(r"^/api/notes/(.+)$", path)
        if m:
            from urllib.parse import unquote
            title = unquote(m.group(1))
            note = self.notes.get(title)
            if method == "GET":
                if note is None:
                    return 404, '{"error":"not found"}', ""
                allowed = note["visibility"] == "public" or \
                    actor == note["owner"] or \
                    (self.read_vuln and actor) or \
                    (self.anon_read and not actor)
                if not actor and not allowed:
                    return 401, '{"error":"login required"}', ""
                if not allowed:
                    return 403, '{"error":"forbidden"}', ""
                return 200, json.dumps({"title": title, **note}), ""
            if not actor:
                return 401, '{"error":"login required"}', ""
            if note is None:
                return 404, '{"error":"not found"}', ""
            if method == "PUT":
                if actor != note["owner"] and not self.write_vuln:
                    return 403, '{"error":"forbidden"}', ""
                note["secret"] = body.get("secret", note["secret"])
                return 200, '{"status":"success"}', ""
            if method == "DELETE":
                if actor != note["owner"]:
                    return 403, '{"error":"forbidden"}', ""
                if not self.lifecycle_broken:
                    del self.notes[title]
                return 200, '{"status":"success"}', ""
        if path == "/api/docs" and method == "POST":
            if not actor:
                return 401, '{"error":"login required"}', ""
            self._seq += 1
            doc_id = f"doc-{self._seq}"
            self.docs[doc_id] = {"owner": actor, "name": body.get("name", ""),
                                 "content": body.get("content", "")}
            return 201, json.dumps({"id": doc_id, "name": body["name"]}), ""
        m = re.match(r"^/api/docs/(.+)$", path)
        if m and method == "GET":
            doc = self.docs.get(m.group(1))
            if doc is None:
                return 404, '{"error":"not found"}', ""
            if not actor:
                return 401, '{"error":"login required"}', ""
            if actor != doc["owner"] and not self.read_vuln:
                return 403, '{"error":"forbidden"}', ""
            return 200, json.dumps({"id": m.group(1), **doc}), ""
        return 404, '{"error":"not found"}', ""


def settings(**kw):
    base = dict(url=BASE, authorized=True, counterfactual=True,
                counterfactual_execute=True, counterfactual_budget=60,
                live_allowlist="127.0.0.1", use_external_tools=False)
    base.update(kw)
    return RipperSettings(**base)


def recon_with_spec():
    """Recon whose endpoints surface carries the OpenAPI operations."""
    findings = []
    for path, item in openapi_doc()["paths"].items():
        for method, op in item.items():
            params = []
            schema = (((op.get("requestBody") or {}).get("content") or {})
                      .get("application/json", {}).get("schema") or {})
            params += list((schema.get("properties") or {}).keys())
            params += [p["name"] for p in op.get("parameters") or []]
            findings.append(Finding(
                severity=Severity.INFO, category="endpoints",
                title=BASE + path, description="endpoint", url=BASE + path,
                metadata={"method": method.upper(), "params": params,
                          "content_type": "json",
                          "param_source": "openapi"}))
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    recon.scan_results.append(ScanResult(scanner_name="endpoints",
                                         findings=findings))
    return recon


# ------------------------------------------------------------------ model

def test_model_from_openapi_models_auth_resources_and_invariants():
    model = model_from_openapi(openapi_doc(), BASE)
    assert model.register.path == "/users/v1/register"
    assert model.login.path == "/users/v1/login"
    notes = next(r for r in model.resources if r.collection == "/api/notes")
    assert notes.item_template == "/api/notes/{title}"
    assert notes.id_param == "title"
    assert notes.canary_field == "secret"
    assert notes.id_field == "title"          # client-chosen id
    assert notes.create and notes.read and notes.update and notes.delete
    assert notes.visibility_field == "visibility"
    kinds = {inv["kind"] for inv in notes.invariants}
    assert {"identity-swap-read", "object-swap-read", "negative-twin",
            "lifecycle-replay", "invariant-write"} <= kinds
    # Account/password operations are never owned-object resources.
    assert all("password" not in r.collection and
               "users" not in r.collection for r in model.resources)
    docs = next(r for r in model.resources if r.collection == "/api/docs")
    assert docs.id_field == ""                # server-assigned id
    assert docs.canary_field == "content"


def test_model_from_openapi_yaml_vampi_shape():
    yaml_text = """
openapi: 3.0.1
info:
  title: VAmPI
  version: '0.1'
servers:
  - url: http://localhost:5000
paths:
  /users/v1/register:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                username:
                  type: string
                password:
                  type: string
                email:
                  type: string
      responses:
        '200':
          description: ok
  /users/v1/login:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                username:
                  type: string
                password:
                  type: string
      responses:
        '200':
          description: ok
  /books/v1:
    get:
      responses:
        '200':
          description: ok
    post:
      security:
        - bearerAuth: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                book_title:
                  type: string
                secret:
                  type: string
      responses:
        '200':
          description: ok
  /books/v1/{book_title}:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: book_title
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: ok
"""
    model = model_from_openapi(yaml_text, "http://127.0.0.1:5000")
    books = next(r for r in model.resources if r.collection == "/books/v1")
    assert books.canary_field == "secret"
    assert books.id_field == "book_title"
    assert books.read is not None and books.create is not None
    assert model.register is not None and model.login is not None


def test_model_from_captured_session_keeps_no_secret_values():
    recon = ReconReport(url=BASE, rip_report=RipReport(
        url=BASE, captured_requests=[
            {"method": "POST", "url": BASE + "/api/notes", "status": 201,
             "post_data": json.dumps(
                 {"title": "mine", "secret": "CAPTURED-SECRET-VALUE"})},
            {"method": "GET", "url": BASE + "/api/notes/mine", "status": 200,
             "response_body": '{"title":"mine","secret":"CAPTURED-SECRET-VALUE"}'},
            {"method": "GET", "url": BASE + "/api/notes/other", "status": 200,
             "response_body": '{"title":"other","secret":"x"}'},
            {"method": "POST", "url": BASE + "/users/v1/login", "status": 200,
             "post_data": '{"username":"u","password":"CAPTURED-PASSWORD"}'},
        ]))
    model = model_from_surface(recon, settings())
    notes = next(r for r in model.resources if r.collection == "/api/notes")
    assert notes.canary_field == "secret"
    blob = json.dumps(model.to_dict())
    assert "CAPTURED-SECRET-VALUE" not in blob
    assert "CAPTURED-PASSWORD" not in blob
    assert "captured" in model.sources


# ------------------------------------------------------------------ dry-run

def test_dry_run_is_default_and_sends_zero_requests():
    api = FixtureAPI(read_vuln=True)
    result = run_counterfactual_auto(
        recon_with_spec(), settings(counterfactual_execute=False),
        transport=api)
    assert api.calls == []
    assert result["summary"]["requests_sent"] == 0
    assert result["summary"]["mode"] == "auto"
    kinds = {e["kind"] for e in result["experiments"]}
    assert {"identity-swap-read", "object-swap-read", "lifecycle-replay"} \
        <= kinds
    assert all(e["outcome"] == "planned" for e in result["experiments"])
    assert result["model"]["resources"]
    assert result["summary"]["estimated_requests"] > 0


def test_bare_counterfactual_without_spec_auto_discovers_dry_run():
    result = run_counterfactual(recon_with_spec(),
                                settings(counterfactual_execute=False))
    assert result["summary"]["mode"] == "auto"
    assert result["summary"]["requests_sent"] == 0
    assert result["experiments"]


# ------------------------------------------------------------------ execute

def test_execute_manufactures_universe_and_confirms_bola():
    api = FixtureAPI(read_vuln=True)
    result = run_counterfactual_auto(recon_with_spec(), settings(),
                                     transport=api)
    assert result["summary"]["requests_sent"] == len(api.calls)
    assert result["summary"]["requests_sent"] <= 60
    assert result["summary"]["identities_manufactured"] == 2
    assert result["summary"]["objects_manufactured"] >= 2
    verified = [f for f in result["findings"] if f.confidence == "VERIFIED"]
    assert verified, result["experiments"]
    assert any(f.metadata["check_id"] ==
               "counterfactual.stranger_private_canary_leak"
               for f in verified)
    exp = next(e for e in result["experiments"]
               if e["kind"] == "identity-swap-read"
               and e["outcome"] == "confirmed")
    assert "owner-positive" in exp["controls_satisfied"]
    assert "negative-twin" in exp["controls_satisfied"]
    # Cleanup: manufactured notes were deleted again.
    assert result["summary"]["cleanup"]["deleted"] >= 2
    assert not [t for t in api.notes if t.startswith("wr-")]
    # No canary / password / token values anywhere in the result.
    blob = json.dumps({k: v for k, v in result.items() if k != "findings"},
                      default=str)
    blob += json.dumps([f.metadata for f in result["findings"]],
                       default=str)
    assert "wr-canary-" not in blob
    assert "secretvalue" not in blob
    assert "Wr-" not in blob


def test_execute_patched_refutes_with_negative_controls():
    api = FixtureAPI()
    result = run_counterfactual_auto(recon_with_spec(), settings(),
                                     transport=api)
    assert result["findings"] == []
    read = [e for e in result["experiments"]
            if e["kind"] == "identity-swap-read"]
    assert read and all(e["outcome"] == "refuted" for e in read)
    assert all("stranger-positive" in e["controls_satisfied"]
               for e in read if e["resource"] == "/api/notes")


def test_execute_write_invariant_when_read_is_patched():
    api = FixtureAPI(write_vuln=True)
    result = run_counterfactual_auto(recon_with_spec(), settings(),
                                     transport=api)
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.stranger_private_write_persisted" in ids
    assert "counterfactual.stranger_private_canary_leak" not in ids


def test_execute_lifecycle_replay_catches_undeleted_object():
    api = FixtureAPI(lifecycle_broken=True)
    result = run_counterfactual_auto(recon_with_spec(), settings(),
                                     transport=api)
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.deleted_object_still_readable" in ids
    life = next(e for e in result["experiments"]
                if e["kind"] == "lifecycle-replay"
                and e["resource"] == "/api/notes")
    assert life["outcome"] == "confirmed" and life["tier"] == "proof-gated"


def test_execute_list_invariant_catches_collection_leak():
    api = FixtureAPI(list_leak=True)
    result = run_counterfactual_auto(recon_with_spec(), settings(),
                                     transport=api)
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.collection_canary_leak" in ids


def test_execute_with_captured_session_identities_only():
    api = FixtureAPI(read_vuln=True)
    api.users = {"alice": "pw-a", "bob": "pw-b"}
    api.tokens = {"tok-alice": "alice", "tok-bob": "bob"}
    recon = recon_with_spec()
    # Strip auth endpoints: only the captured sessions can identify actors.
    for sr in recon.scan_results:
        sr.findings = [f for f in sr.findings if "/users/" not in f.url]
    result = run_counterfactual_auto(
        recon, settings(identity_a_token="tok-alice",
                        identity_b_token="tok-bob"), transport=api)
    assert result["summary"]["identities_manufactured"] == 0
    assert any(f.confidence == "VERIFIED" for f in result["findings"])
    assert not any(p.endswith("/register") for _, p, _ in api.calls)


def test_execute_fetches_openapi_when_surface_is_empty():
    api = FixtureAPI(read_vuln=True)
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    result = run_counterfactual_auto(recon, settings(), transport=api)
    assert "openapi-fetched" in result["model"]["sources"]
    assert any(f.confidence == "VERIFIED" for f in result["findings"])


# ------------------------------------------------------------------ rails

@pytest.mark.parametrize("kw", [
    {"authorized": False},
    {"live_allowlist": "", "scope_hosts": ""},
    {"live_allowlist": "example.com"},
    {"approval_policy": "state-changing=deny"},
    {"approval_policy": "active-probe=deny"},
    {"kill_switch": True},
])
def test_rails_fail_closed_with_zero_requests(kw):
    api = FixtureAPI(read_vuln=True)
    result = run_counterfactual_auto(recon_with_spec(), settings(**kw),
                                     transport=api)
    assert api.calls == []
    assert result["findings"] == []
    assert result["summary"]["requests_sent"] == 0
    assert any(e["outcome"] == "denied" for e in result["experiments"])


def test_hard_budget_caps_every_request_including_manufacture():
    api = FixtureAPI(read_vuln=True)
    result = run_counterfactual_auto(
        recon_with_spec(), settings(counterfactual_budget=5), transport=api)
    assert len(api.calls) <= 5
    assert result["summary"]["requests_sent"] <= 5
    assert not any(f.confidence == "VERIFIED" for f in result["findings"])


def test_no_resource_model_is_inconclusive_not_clean():
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    api = FixtureAPI()
    api.handle = lambda *a: (404, '{"error":"not found"}', "")
    result = run_counterfactual_auto(recon, settings(), transport=api)
    assert result["findings"] == []
    assert result["summary"]["outcomes"].get("inconclusive", 0) >= 1


# ------------------------------------------------------- planner / report

def test_planner_and_report_integration():
    from app.counterfactual import add_counterfactual_hypotheses
    from app.hypothesis import IntentPlanner
    from app.report import _render_counterfactual_section_html

    api = FixtureAPI(read_vuln=True)
    recon = recon_with_spec()
    result = run_counterfactual_auto(recon, settings(), transport=api)
    planner = IntentPlanner(settings())
    added = add_counterfactual_hypotheses(planner, result)
    assert added >= 1
    recon.counterfactual_experiments = {
        k: v for k, v in result.items() if k != "findings"}
    html = _render_counterfactual_section_html(recon)
    assert "auto-discovered" in html
    assert "/api/notes" in html
    assert "wr-canary-" not in html


def test_discover_universe_prefers_openapi_fields_over_captured():
    recon = recon_with_spec()
    recon.rip_report.captured_requests.append({
        "method": "POST", "url": BASE + "/api/notes", "status": 201,
        "post_data": '{"title":"x","secret":"y"}'})
    model = discover_universe(recon, settings())
    notes = next(r for r in model.resources if r.collection == "/api/notes")
    assert notes.visibility_field == "visibility"
    assert {"openapi", "captured"} <= set(model.sources) or \
        "endpoints" in model.sources


# ------------------------------------------------------------- real HTTP

def test_real_localhost_http_fixture():
    api = FixtureAPI(read_vuln=True)

    class Handler(BaseHTTPRequestHandler):
        def _go(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw or b"{}") if raw else {}
            actor = api._actor(dict(self.headers))
            api.calls.append((self.command, urlparse(self.path).path,
                              actor or "anon"))
            status, payload, _ = api.handle(
                self.command, urlparse(self.path).path, body, actor)
            data = payload.encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = _go

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        recon = ReconReport(url=base, rip_report=RipReport(url=base))
        result = run_counterfactual_auto(
            recon, settings(url=base))     # default urllib transport
        assert any(f.confidence == "VERIFIED" for f in result["findings"]), \
            result["experiments"]
        assert result["summary"]["requests_sent"] == len(api.calls)
    finally:
        server.shutdown()


def test_no_counterfactual_auto_restores_spec_requirement():
    result = run_counterfactual(
        recon_with_spec(),
        settings(counterfactual_execute=False, counterfactual_auto=False))
    assert result["summary"].get("mode") != "auto"
    assert result["experiments"][0]["outcome"] == "inconclusive"
    assert "no counterfactual spec" in result["experiments"][0]["reason"]
