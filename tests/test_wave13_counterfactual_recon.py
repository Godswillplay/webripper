"""Wave 13: counterfactual recon auto-discovery from the live surface.

Wave 12 proved the lesson oracle on a real target but the recon was
hand-seeded in catalog shape: the routes were fed in as findings.
Here recon starts EMPTY (base URL only).  The lane itself must walk
the live surface -- shell redirect, auth forms, shell JS catalog
constant, authenticated catalog, content pages (early-stopped, not
the full matrix), inline API calls -- manufacture disposable
identities behind the rails, infer the profile item sibling as a
labelled hypothesis, and let the twin-calibrated oracle confirm or
abstain.  Patched/soft-200 twins must never become findings, rails
fail closed with zero requests, dry-run plans with recon pricing.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlparse

import pytest

from app.counterfactual_auto import discover_universe, run_counterfactual_auto
from app.counterfactual_lesson import infer_lesson_model
from app.counterfactual_recon import price_live_recon
from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)

BASE = "http://127.0.0.1:9/ctx"


def empty_recon(base=BASE):
    return ReconReport(url=base, rip_report=RipReport(url=base))


def settings(base=BASE, **kw):
    cfg = dict(url=base, authorized=True, counterfactual=True,
               counterfactual_execute=True, counterfactual_budget=80,
               live_allowlist="127.0.0.1", use_external_tools=False)
    cfg.update(kw)
    return RipperSettings(**cfg)


class LiveLessonAPI:
    """Live lesson-catalog surface; nothing is seeded into recon.

    The profile item route appears NOWHERE in shell/JS/catalog/
    content -- only the own-profile API call in lesson content.
    """

    def __init__(self, mode="vuln"):
        self.mode = mode          # vuln|patched|soft200
        self.users = {}
        self.sessions = {}
        self.calls = []
        self._seq = 2000

    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        raw = probe.get("body") or ""
        if raw.startswith("{"):
            body = json.loads(raw)
        elif raw:
            body = {k: v[0] for k, v in parse_qs(raw).items()}
        else:
            body = {}
        cookie = (headers or {}).get("Cookie", "")
        m = re.search(r"JSESSIONID=([^;]+)", cookie)
        actor = self.sessions.get(m.group(1)) if m else None
        self.calls.append((method, path, actor or "anon"))
        status, payload, resp_headers = self.handle(
            method, path, body, actor)
        return {"status": status, "body": payload,
                "headers": resp_headers, "error": ""}

    def handle(self, method, path, body, actor):
        if not path.startswith("/ctx"):
            return 404, "not found", {}
        path = path[len("/ctx"):] or "/"
        if ";jsessionid=" in path:
            # Servlet matrix-param redirect loop if replayed as-is.
            return 302, "", {"Location":
                             "/ctx/login;jsessionid=loopagain"}
        if path == "/" and method == "GET":
            return 302, "", {"Location":
                             "/ctx/login;jsessionid=abc123",
                             "Set-Cookie": "JSESSIONID=pre; Path=/ctx"}
        if path == "/login" and method == "GET":
            return 200, (
                '<html><script src="js/app.js"></script>'
                '<form action="login" method="POST">'
                '<input name="username"><input name="password" '
                'type="password"><input type="submit"></form>'
                '<a href="register.mvc">Register</a></html>'), {}
        if path == "/register.mvc" and method == "GET":
            return 200, (
                '<html><form action="register.mvc" method="POST">'
                '<input name="username"><input name="password" '
                'type="password"><input name="matchingPassword" '
                'type="password"><input name="agree" type="checkbox">'
                '<input type="submit"></form></html>'), {}
        if path == "/js/app.js" and method == "GET":
            return 200, ("var cfg = {menuService: "
                         "'service/lessonmenu.mvc'};"), {}
        if path == "/register.mvc" and method == "POST":
            username = body.get("username", "")
            if not username or username in self.users or \
                    body.get("password") != body.get("matchingPassword") \
                    or "agree" not in body:
                return 200, "<html>registration failed</html>", {}
            self._seq += 1
            self.users[username] = {"password": body.get("password"),
                                    "uid": self._seq}
            return 302, "", {"Location": "/ctx/login"}
        if path == "/login" and method == "POST":
            user = self.users.get(body.get("username", ""))
            if user and user["password"] == body.get("password"):
                tok = f"sess-{user['uid']}-secretvalue"
                self.sessions[tok] = body["username"]
                return 302, "", {"Location": "/ctx/welcome",
                                 "Set-Cookie": f"JSESSIONID={tok}; Path=/ctx"}
            return 302, "", {"Location": "/ctx/login?error=true"}
        if not actor:
            return 302, "", {"Location": "/ctx/login"}
        if path == "/service/lessonmenu.mvc" and method == "GET":
            children = [{"name": f"Topic {i}",
                         "link": f"#lesson/Topic{i}Lesson.lesson/0"}
                        for i in range(20)]
            children.append({"name": "Access Control",
                             "link": "#lesson/AccessLesson.lesson/0"})
            return 200, json.dumps(
                [{"name": "Lessons", "children": children}]), {}
        if path == "/AccessLesson.lesson" and method == "GET":
            return 200, (
                "<html><script>$.get('AccessLesson/profile', "
                "function(d){});</script>"
                '<form action="AccessLesson/diff-attributes" '
                'method="POST"><input name="attributes">'
                '<input type="submit"></form></html>'), {}
        m = re.match(r"^/Topic(\d+)Lesson\.lesson$", path)
        if m and method == "GET":
            i = m.group(1)
            return 200, (
                f'<html><form action="Topic{i}Lesson/attack" '
                'method="POST"><input name="answer">'
                '<input type="submit"></form></html>'), {}
        if path == "/AccessLesson/profile" and method == "GET":
            user = self.users[actor]
            return 200, json.dumps(
                {"userId": user["uid"], "username": actor,
                 "color": "blue", "role": "user"}), {}
        m = re.match(r"^/AccessLesson/profile/(\d+)$", path)
        if m and method == "GET":
            uid = int(m.group(1))
            owner = next((u for u, d in self.users.items()
                          if d["uid"] == uid), None)
            if owner is None or (actor != owner
                                 and self.mode != "vuln"):
                if self.mode == "soft200":
                    return 200, json.dumps(
                        {"lessonCompleted": False,
                         "feedback": "no", "output": ""}), {}
                return (404 if owner is None else 403), \
                    '{"error":"denied"}', {}
            user = self.users[owner]
            return 200, json.dumps(
                {"userId": user["uid"], "username": owner,
                 "color": "blue", "role": "user"}), {}
        if method == "POST":
            return 200, json.dumps(
                {"lessonCompleted": False, "feedback": "try again",
                 "output": ""}), {}
        return 404, "not found", {}


def lesson_exp(result):
    return next(e for e in result["experiments"]
                if e["kind"] == "lesson-profile")


# ------------------------------------------------------------------ live

def test_live_recon_empty_surface_discovers_and_verifies():
    api = LiveLessonAPI("vuln")
    result = run_counterfactual_auto(empty_recon(), settings(),
                                     transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert exp["tier"] == "proof-gated"
    verified = [f for f in result["findings"]
                if f.confidence == "VERIFIED"]
    assert verified and verified[0].metadata["check_id"] == \
        "counterfactual.lesson_profile_leak"
    for control in ("owner-positive", "stranger-positive",
                    "negative-twin", "public-trap"):
        assert control in exp["controls_satisfied"], exp
    # Recon provenance: discovered live, early-stopped content walk.
    recon = result["summary"]["recon"]
    assert recon["live"] is True and recon["sufficient"] is True
    assert recon["requests"] > 0
    assert recon["catalog_entries"] >= 21
    assert recon["content_fetched"] < recon["catalog_entries"] // 2
    assert recon["pricing"]["expected_requests"] < \
        recon["pricing"]["full_matrix_requests"]
    assert recon["requests"] <= recon["pricing"]["worst_case_requests"]
    sources = set(result["model"]["sources"])
    assert {"live-shell", "live-catalog", "live-content"} <= sources
    assert "inferred-sibling" in sources
    assert result["model"]["lesson"]["profile_template"] == \
        "/AccessLesson/profile/{userId}"
    assert result["summary"]["requests_sent"] == len(api.calls)
    assert len(api.calls) <= 80
    # Recon identity reused as owner: exactly two accounts total.
    assert result["summary"]["identities_manufactured"] == 2
    assert len(api.users) == 2
    blob = json.dumps({k: v for k, v in result.items()
                       if k != "findings"}, default=str)
    for username in api.users:
        assert username not in blob
    assert "secretvalue" not in blob


@pytest.mark.parametrize("mode", ["patched", "soft200"])
def test_live_recon_twin_abstains_or_refutes_never_finding(mode):
    api = LiveLessonAPI(mode)
    result = run_counterfactual_auto(empty_recon(), settings(),
                                     transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] in ("refuted", "inconclusive"), exp
    assert result["findings"] == []


def test_live_recon_rails_fail_closed_zero_requests():
    for kw in ({"authorized": False},
               {"live_allowlist": "example.com"},
               {"approval_policy": "state-changing=deny"},
               {"kill_switch": True}):
        api = LiveLessonAPI("vuln")
        result = run_counterfactual_auto(empty_recon(),
                                         settings(**kw), transport=api)
        assert api.calls == [], kw
        assert result["findings"] == []


def test_live_recon_dry_run_plans_with_pricing_zero_requests():
    api = LiveLessonAPI("vuln")
    result = run_counterfactual_auto(
        empty_recon(), settings(counterfactual_execute=False),
        transport=api)
    assert api.calls == []
    exp = result["experiments"][0]
    assert exp["kind"] == "discovery"
    pricing = exp["pricing"]["recon"]
    assert pricing["expected_requests"] < \
        pricing["full_matrix_requests"]
    assert pricing["worst_case_requests"] <= 80


def test_live_recon_budget_caps_everything():
    api = LiveLessonAPI("vuln")
    result = run_counterfactual_auto(
        empty_recon(), settings(counterfactual_budget=12), transport=api)
    assert len(api.calls) <= 12
    assert not any(f.confidence == "VERIFIED"
                   for f in result["findings"])


def test_live_recon_disabled_abstains_without_catalog_walk():
    api = LiveLessonAPI("vuln")
    result = run_counterfactual_auto(
        empty_recon(), settings(counterfactual_live_recon=False),
        transport=api)
    assert not any("lessonmenu" in c[1] for c in api.calls)
    assert result["findings"] == []


def test_recon_pricing_beats_full_matrix_and_caps():
    price = price_live_recon(budget=80)
    assert price["expected_requests"] < price["full_matrix_requests"]
    assert price["worst_case_requests"] <= 80
    assert price_live_recon(budget=10)["worst_case_requests"] <= 10


# ------------------------------------------------------- surface shapes

def test_surface_ops_from_real_spa_catalog_emissions():
    """spa_catalog emits forms[] metadata + concrete ids, not the
    hand-seeded params shape; the model must consume both."""
    def finding(url, method="GET", **meta):
        meta.setdefault("method", method)
        return Finding(severity=Severity.INFO, category="endpoints",
                       title=url, description="endpoint", url=url,
                       metadata=meta)
    findings = [
        finding(BASE + "/register.mvc", "POST",
                forms=[{"action": BASE + "/register.mvc",
                        "method": "POST",
                        "fields": [{"name": n, "type": "text"}
                                   for n in ("username", "password",
                                             "matchingPassword",
                                             "agree")]}]),
        finding(BASE + "/login", "POST",
                forms=[{"action": BASE + "/login", "method": "POST",
                        "fields": [{"name": "username", "type": "text"},
                                   {"name": "password",
                                    "type": "password"}]}]),
        finding(BASE + "/service/lessonmenu.mvc",
                catalog_service=True),
        finding(BASE + "/AccessLesson.lesson", catalog_entry=True,
                forms=[{"action": BASE + "/AccessLesson/diff",
                        "method": "POST",
                        "fields": [{"name": "attributes",
                                    "type": "text"}]}]),
        finding(BASE + "/QueryLesson.lesson", catalog_entry=True,
                forms=[{"action": BASE + "/QueryLesson/attack",
                        "method": "POST",
                        "fields": [{"name": "query", "type": "text"}]}]),
        finding(BASE + "/AccessLesson/profile", catalog_form=True),
        finding(BASE + "/AccessLesson/profile/12345",
                client_api_call=True),
    ]
    recon = empty_recon()
    recon.scan_results.append(
        ScanResult(scanner_name="spa_catalog", findings=findings))
    model = discover_universe(recon, settings())
    assert model.register is not None
    assert model.register.path == "/register.mvc"
    assert {f.name for f in model.register.body_fields} >= \
        {"username", "password", "matchingPassword", "agree"}
    lesson = infer_lesson_model(model)
    assert lesson is not None and lesson.usable, model.to_dict()
    assert lesson.profile_template == \
        "/AccessLesson/profile/{userId}"


# ---------------------------------------------------------------- openapi

class LiveOpenAPI:
    """Spec-only API (VAmPI shape): no shell, no catalog."""

    @staticmethod
    def _op(fields, security=False):
        op = {"requestBody": {"content": {"application/json": {
            "schema": {"type": "object", "required": fields,
                       "properties": {f: {"type": "string"}
                                      for f in fields}}}}}}
        if security:
            op["security"] = [{"bearer": []}]
        return op

    SPEC = {"openapi": "3.0.0", "paths": {
        "/users/v1/register": {"post": _op(
            ["username", "password", "email"])},
        "/users/v1/login": {"post": _op(["username", "password"])},
        "/books/v1": {
            "post": _op(["book_title", "secret"], security=True),
            "get": {"security": [{"bearer": []}]}},
        "/books/v1/{book_title}": {
            "get": {"security": [{"bearer": []}]}},
    }}

    def __init__(self):
        self.users = {}
        self.books = {}
        self.calls = []

    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        raw = probe.get("body") or ""
        body = json.loads(raw) if raw.startswith("{") else {}
        auth = (headers or {}).get("Authorization", "")
        actor = auth.removeprefix("Bearer tok-") \
            if auth.startswith("Bearer tok-") else None
        self.calls.append((method, path, actor or "anon"))
        if path == "/openapi.json" and method == "GET":
            return {"status": 200, "body": json.dumps(self.SPEC),
                    "headers": {}, "error": ""}
        if path == "/users/v1/register" and method == "POST":
            self.users[body["username"]] = body["password"]
            return {"status": 200, "body": '{"message":"ok"}',
                    "headers": {}, "error": ""}
        if path == "/users/v1/login" and method == "POST":
            if self.users.get(body.get("username")) == \
                    body.get("password"):
                return {"status": 200, "body": json.dumps(
                    {"auth_token": f"tok-{body['username']}"}),
                    "headers": {}, "error": ""}
            return {"status": 401, "body": "{}", "headers": {},
                    "error": ""}
        if not actor:
            return {"status": 401, "body": "{}", "headers": {},
                    "error": ""}
        if path == "/books/v1" and method == "POST":
            self.books[body["book_title"]] = (actor, body["secret"])
            return {"status": 200, "body": json.dumps(
                {"book_title": body["book_title"]}),
                "headers": {}, "error": ""}
        if path == "/books/v1" and method == "GET":
            mine = [{"book_title": t} for t, (o, _s)
                    in self.books.items() if o == actor]
            return {"status": 200, "body": json.dumps(mine),
                    "headers": {}, "error": ""}
        m = re.match(r"^/books/v1/(.+)$", path)
        if m and method == "GET":
            book = self.books.get(m.group(1))
            if book is None:
                return {"status": 404, "body": "{}", "headers": {},
                        "error": ""}
            # BOLA: any authenticated user reads any secret.
            return {"status": 200, "body": json.dumps(
                {"book_title": m.group(1), "secret": book[1]}),
                "headers": {}, "error": ""}
        return {"status": 404, "body": "{}", "headers": {}, "error": ""}


def test_live_recon_openapi_only_empty_surface_verifies():
    api = LiveOpenAPI()
    base = "http://127.0.0.1:9"
    result = run_counterfactual_auto(empty_recon(base),
                                     settings(base), transport=api)
    verified = [f for f in result["findings"]
                if f.confidence == "VERIFIED"]
    assert verified, result["experiments"]
    recon = result["summary"]["recon"]
    assert recon["live"] is True and recon["sufficient"] is True
    assert "openapi-fetched" in result["model"]["sources"] or \
        "live-openapi" in result["model"]["sources"]
    assert result["summary"]["requests_sent"] == len(api.calls)
    assert len(api.calls) <= 80
