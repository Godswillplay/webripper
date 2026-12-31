"""Wave 11: counterfactual engine on lesson-catalog (WebGoat-style) apps.

Generic shape under test (renamed, no target names): a context-path app
(/ctx) with form register (``register.mvc``, agree + matching-password
fields) and form login answering 302 + session cookie, an authenticated
catalog service (``service/lessonmenu.mvc``) listing ``*.lesson``
content pages, assignment forms grouped under lesson prefixes, a
lesson-local login decoy, and a per-user profile resource
(own-profile read + ``profile/{userId}`` item read) nested under one
lesson prefix.  There is no collection-create owned object and no
OpenAPI: the owned object is the manufactured identity's own profile,
whose unique username marker must not leak to the stranger/anonymous
identity.  Catalog/content readability is a public trap, generic
200 feedback shells abstain, and unverifiable pre-state abstains.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlparse

import pytest

from app.counterfactual_auto import discover_universe, run_counterfactual_auto
from app.counterfactual_lesson import infer_lesson_model, price_lesson_experiment
from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)

BASE = "http://127.0.0.1:9/ctx"

# (method, path-under-context, params, content_type)
ROUTES = [
    ("POST", "/register.mvc",
     ["username", "password", "matchingPassword", "agree"], "form"),
    ("POST", "/login", ["username", "password"], "form"),
    ("GET", "/service/lessonmenu.mvc", [], None),
    ("GET", "/AccessLesson.lesson", [], None),
    ("GET", "/QueryLesson.lesson", [], None),
    ("GET", "/CryptoLesson.lesson", [], None),
    ("POST", "/AccessLesson/login", ["username", "password"], "form"),
    ("GET", "/AccessLesson/profile", [], None),
    ("GET", "/AccessLesson/profile/{userId}", [], None),
    ("POST", "/AccessLesson/diff-attributes", ["attributes"], "form"),
    ("POST", "/QueryLesson/attack2", ["query"], "form"),
    ("POST", "/QueryLesson/attack3", ["query"], "form"),
    ("POST", "/CryptoLesson/hashing", ["answer_pwd1"], "form"),
    ("POST", "/CryptoLesson/encoding", ["answer_user"], "form"),
]


def recon():
    findings = [Finding(
        severity=Severity.INFO, category="endpoints",
        title=BASE + path, description="endpoint", url=BASE + path,
        metadata={"method": method, "params": params,
                  "content_type": ctype, "param_source": "spa_catalog"})
        for method, path, params, ctype in ROUTES]
    r = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    r.scan_results.append(ScanResult(scanner_name="spa_catalog",
                                     findings=findings))
    return r


def settings(**kw):
    base = dict(url=BASE, authorized=True, counterfactual=True,
                counterfactual_execute=True, counterfactual_budget=60,
                live_allowlist="127.0.0.1", use_external_tools=False)
    base.update(kw)
    return RipperSettings(**base)


class LessonAPI:
    """Context-path lesson-catalog fixture with switchable flaws."""

    def __init__(self, mode="vuln"):
        # vuln|anon-vuln|patched|soft200|prestate|csrf
        self.mode = mode
        self.users = {}       # username -> {password, uid}
        self.sessions = {}    # cookie value -> username
        self.calls = []
        self._seq = 1000
        self._last_cookie = ""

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
        self._last_cookie = cookie
        m = re.search(r"JSESSIONID=([^;]+)", cookie)
        actor = self.sessions.get(m.group(1)) if m else None
        self.calls.append((method, path, actor or "anon",
                           probe.get("content_type", "")))
        status, payload, resp_headers = self.handle(
            method, path, body, actor, raw)
        return {"status": status, "body": payload,
                "headers": resp_headers, "error": ""}

    def _profile(self, username):
        user = self.users[username]
        if self.mode == "prestate":
            return {"color": "blue", "role": "user"}
        return {"userId": user["uid"], "username": username,
                "color": "blue", "role": "user"}

    def handle(self, method, path, body, actor, raw):
        # Everything lives under the /ctx context path; a doubled
        # context (model bug) 404s like a real servlet container.
        if not path.startswith("/ctx/"):
            return 404, "not found", {}
        path = path[len("/ctx"):]
        if self.mode == "csrf" and method == "GET" and \
                path in ("/register.mvc", "/login"):
            token = "csrf-" + path.strip("/").replace(".", "-")
            return 200, (
                '<html><form><input type="hidden" name="_csrf" '
                f'value="{token}"></form></html>'), {
                "Set-Cookie": "JSESSIONID=pre-auth; Path=/ctx"}
        if path == "/register.mvc" and method == "POST":
            if raw.startswith("{"):
                return 400, "form encoding required", {}
            if self.mode == "csrf" and (
                    body.get("_csrf") != "csrf-register-mvc"
                    or not actor and "pre-auth" not in
                    (self._last_cookie or "")):
                return 403, "csrf/session required", {}
            username = body.get("username", "")
            if not username or username in self.users or \
                    body.get("password") != body.get("matchingPassword") or \
                    "agree" not in body:
                return 200, "<html>registration failed</html>", {}
            self._seq += 1
            self.users[username] = {"password": body.get("password"),
                                    "uid": self._seq}
            return 302, "", {"Location": "/ctx/login"}
        if path == "/login" and method == "POST":
            if self.mode == "csrf" and (
                    body.get("_csrf") != "csrf-login"
                    or "pre-auth" not in (self._last_cookie or "")):
                return 403, "csrf/session required", {}
            if raw.startswith("{"):
                return 401, "form encoding required", {}
            user = self.users.get(body.get("username", ""))
            if user and user["password"] == body.get("password"):
                token = f"sess-{user['uid']}-secretvalue"
                self.sessions[token] = body["username"]
                return 302, "", {
                    "Location": "/ctx/welcome",
                    "Set-Cookie": f"JSESSIONID={token}; Path=/ctx; HttpOnly"}
            return 302, "", {"Location": "/ctx/login?error=true",
                             "Set-Cookie": "JSESSIONID=anon; Path=/ctx"}
        if not actor:
            if path == "/AccessLesson/profile" or \
                    re.match(r"^/AccessLesson/profile/\d+$", path):
                if self.mode == "anon-vuln":
                    m = re.match(r"^/AccessLesson/profile/(\d+)$", path)
                    if m:
                        owner = next(
                            (u for u, d in self.users.items()
                             if d["uid"] == int(m.group(1))), None)
                        if owner:
                            return 200, json.dumps(
                                self._profile(owner)), {}
                return 302, "", {"Location": "/ctx/login"}
            return 302, "", {"Location": "/ctx/login"}
        if path == "/service/lessonmenu.mvc" and method == "GET":
            return 200, json.dumps([
                {"name": "Access", "children": [
                    {"name": "Access Lesson",
                     "link": "#lesson/AccessLesson.lesson/0"}]},
                {"name": "Query", "children": [
                    {"name": "Query Lesson",
                     "link": "#lesson/QueryLesson.lesson/0"}]},
            ]), {}
        if path.endswith(".lesson") and method == "GET":
            return 200, "<html>lesson content</html>", {}
        if path == "/AccessLesson/profile" and method == "GET":
            return 200, json.dumps(self._profile(actor)), {}
        m = re.match(r"^/AccessLesson/profile/(\d+)$", path)
        if m and method == "GET":
            uid = int(m.group(1))
            owner = next((u for u, d in self.users.items()
                          if d["uid"] == uid), None)
            if owner is None:
                if self.mode == "soft200":
                    return 200, json.dumps(
                        {"lessonCompleted": False,
                         "feedback": "no such user",
                         "output": ""}), {}
                return 404, '{"error":"not found"}', {}
            if actor != owner and self.mode not in (
                    "vuln", "anon-vuln", "csrf"):
                if self.mode == "soft200":
                    return 200, json.dumps(
                        {"lessonCompleted": False,
                         "feedback": "not your profile",
                         "output": ""}), {}
                return 403, '{"error":"forbidden"}', {}
            return 200, json.dumps(self._profile(owner)), {}
        if method == "POST":
            return 200, json.dumps(
                {"lessonCompleted": False, "feedback": "try again",
                 "output": ""}), {}
        return 404, "not found", {}


def lesson_exp(result):
    return next(e for e in result["experiments"]
                if e["kind"] == "lesson-profile")


# ------------------------------------------------------------------ model

def test_lesson_model_inferred_from_catalog_surface():
    model = discover_universe(recon(), settings())
    # Context path stripped exactly once; app auth beats lesson-local decoy.
    assert model.register is not None
    assert model.register.path == "/register.mvc"
    assert model.login is not None
    assert model.login.path == "/login"
    lesson = infer_lesson_model(model)
    assert lesson is not None and lesson.usable
    assert lesson.catalog_path == "/service/lessonmenu.mvc"
    assert len(lesson.content_pages) == 3
    assert lesson.profile_template == "/AccessLesson/profile/{userId}"
    assert lesson.own_profile_path == "/AccessLesson/profile"
    assert set(lesson.assignment_prefixes) >= {
        "AccessLesson", "QueryLesson", "CryptoLesson"}
    blob = json.dumps(lesson.to_dict())
    assert "secretvalue" not in blob
    assert model.to_dict()["lesson"]["usable"] is True


def test_no_lesson_model_for_plain_shop_surface():
    from tests.test_wave10_counterfactual_multi import recon as shop_recon
    from tests.test_wave10_counterfactual_multi import settings as shop_settings
    model = discover_universe(shop_recon(), shop_settings())
    assert infer_lesson_model(model) is None


def test_lesson_pricing_beats_checklist_and_matrix():
    lesson = infer_lesson_model(discover_universe(recon(), settings()))
    price = price_lesson_experiment(lesson)
    assert price["decisive"] is True
    assert price["expected_requests"] < price["checklist_requests"]
    assert price["worst_case_requests"] < price["full_matrix_requests"]
    assert price["shared_controls"]
    assert price["savings_vs_checklist"] > 0
    assert price["savings_vs_full_matrix"] > 0


# ------------------------------------------------------------------ plan

def test_dry_run_plans_lesson_zero_requests():
    api = LessonAPI("vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_execute=False), transport=api)
    assert api.calls == []
    exp = lesson_exp(result)
    assert exp["outcome"] == "planned"
    assert exp["pricing"]["expected_requests"] > 0
    assert result["model"]["lesson"]["usable"] is True


# ---------------------------------------------------------------- execute

def test_execute_form_cookie_identities_profile_leak_verified():
    api = LessonAPI("vuln")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert exp["tier"] == "proof-gated"
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.lesson_profile_leak" in ids
    verified = [f for f in result["findings"]
                if f.confidence == "VERIFIED"]
    assert verified and verified[0].severity.name == "HIGH"
    for control in ("owner-positive", "stranger-positive",
                    "negative-twin", "public-trap"):
        assert control in exp["controls_satisfied"], exp
    assert result["summary"]["identities_manufactured"] == 2
    assert result["summary"]["requests_sent"] == len(api.calls)
    assert len(api.calls) <= 16
    # Form encoding used for register/login; no doubled context path.
    auth_calls = [c for c in api.calls if c[0] == "POST"
                  and c[1] in ("/ctx/register.mvc", "/ctx/login")]
    assert auth_calls and all(c[3] == "form" for c in auth_calls)
    assert not any("/ctx/ctx" in c[1] for c in api.calls)
    # No usernames (the marker), passwords or session values leak out.
    blob = json.dumps({k: v for k, v in result.items()
                       if k != "findings"}, default=str)
    blob += json.dumps([f.metadata for f in result["findings"]],
                       default=str)
    for username in api.users:
        assert username not in blob
    assert "secretvalue" not in blob
    assert "Wr-" not in blob
    # Disposable accounts are residue, reported not hidden.
    residue = result["summary"]["cleanup"]["residue"]
    assert len([r for r in residue if r["kind"] == "account"]) == 2


def test_execute_anon_profile_leak_is_critical():
    api = LessonAPI("anon-vuln")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed"
    anon = [f for f in result["findings"]
            if f.metadata["check_id"] ==
            "counterfactual.lesson_profile_anon_leak"]
    assert anon and anon[0].confidence == "VERIFIED"
    assert anon[0].severity.name == "CRITICAL"
    assert "anon" in exp["leaked_to"]


def test_patched_twin_refuted_catalog_trap_not_a_finding():
    api = LessonAPI("patched")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "refuted", exp
    assert result["findings"] == []
    assert any(o.get("cell") == "trap-catalog"
               for o in exp["observations"])


@pytest.mark.parametrize("mode", ["soft200", "prestate"])
def test_lesson_abstention_never_a_finding(mode):
    api = LessonAPI(mode)
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "inconclusive", exp
    assert result["findings"] == []


@pytest.mark.parametrize("kw", [
    {"authorized": False},
    {"live_allowlist": "example.com"},
    {"approval_policy": "state-changing=deny"},
    {"kill_switch": True},
])
def test_lesson_rails_fail_closed_zero_requests(kw):
    api = LessonAPI("vuln")
    result = run_counterfactual_auto(recon(), settings(**kw), transport=api)
    assert api.calls == []
    assert result["findings"] == []


def test_lesson_budget_caps_and_abstains():
    api = LessonAPI("vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=6), transport=api)
    assert len(api.calls) <= 6
    assert not any(f.confidence == "VERIFIED"
                   for f in result["findings"])


def test_catalog_registers_lesson_checks():
    from app.check_catalog import CheckCatalog
    catalog = CheckCatalog()
    for cid in ("counterfactual.lesson_profile_leak",
                "counterfactual.lesson_profile_anon_leak"):
        check = catalog.get(cid)
        assert check is not None and check.lane == "counterfactual"
        assert check.tier_ceiling == "proof-gated"


def test_real_localhost_http_lesson_fixture():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    api = LessonAPI("vuln")

    class Handler(BaseHTTPRequestHandler):
        def _go(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode() if length else ""
            probe = {"method": self.command,
                     "url": "http://127.0.0.1" + self.path,
                     "body": raw,
                     "content_type": ("form" if "form" in
                                      (self.headers.get("Content-Type")
                                       or "") else "json")}
            result = api(probe, dict(self.headers))
            data = result["body"].encode()
            self.send_response(result["status"])
            for key, value in result["headers"].items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _go

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}/ctx"
        findings = [Finding(
            severity=Severity.INFO, category="endpoints",
            title=base + path, description="endpoint", url=base + path,
            metadata={"method": method, "params": params,
                      "content_type": ctype,
                      "param_source": "spa_catalog"})
            for method, path, params, ctype in ROUTES]
        r = ReconReport(url=base, rip_report=RipReport(url=base))
        r.scan_results.append(ScanResult(scanner_name="spa_catalog",
                                         findings=findings))
        result = run_counterfactual_auto(r, settings(url=base))
        assert any(f.confidence == "VERIFIED"
                   for f in result["findings"]), result["experiments"]
        assert result["summary"]["requests_sent"] == len(api.calls)
    finally:
        server.shutdown()


def test_execute_csrf_form_auth_session_continuity():
    """Spring-style form auth: hidden CSRF fields + pre-auth session
    cookie from the register/login pages must ride the POSTs."""
    api = LessonAPI("csrf")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert result["summary"]["identities_manufactured"] == 2


def test_execute_supplied_session_identities_only():
    """Operator-supplied sessions (e.g. lesson-local logins) drive the
    experiment with zero manufacture requests."""
    api = LessonAPI("vuln")
    api.users = {"alice-lesson": {"password": "x", "uid": 41},
                 "bob-lesson": {"password": "y", "uid": 42}}
    api.sessions = {"sess-a": "alice-lesson", "sess-b": "bob-lesson"}
    result = run_counterfactual_auto(
        recon(), settings(identity_a_cookie="JSESSIONID=sess-a",
                          identity_b_cookie="JSESSIONID=sess-b"),
        transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert result["summary"]["identities_manufactured"] == 0
    assert not any(c[0] == "POST" for c in api.calls)
