"""Wave 12: manufacture lesson sessions for seeded lesson profiles.

Renamed generic shape mirroring real lesson-catalog behaviour found
live: assignment endpoints 500 until the lesson content page is
opened in-session (priming), the own-profile read is gated by a
*lesson-local* login whose demo credentials are documented in the
lesson content itself, the victim profile is a seeded object (not
manufactured), and the item route answers AttackResult-style
feedback shells for own/nonexistent ids while leaking another
principal's profile fields for a neighbouring id.  The engine must
prime, harvest the documented credentials, lesson-login, discover
the seeded neighbour within a bounded priced search, and calibrate
against shell/catalog/anon controls -- or abstain on the patched
twin.  No operator-supplied sessions, no target names.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlparse

import pytest

from app.counterfactual_auto import discover_universe, run_counterfactual_auto
from app.counterfactual_lesson import (
    harvest_lesson_credentials, infer_lesson_model, price_lesson_experiment)
from tests.test_wave11_counterfactual_lesson import recon, settings

ADA = {"userId": 700100, "name": "Ada Lovelace", "color": "yellow",
       "size": "small", "role": 3}
VERA = {"userId": 700104, "name": "Vera Victim", "color": "brown",
        "size": "large", "role": 1}


class SeededLessonAPI:
    """Lesson-catalog fixture: priming + lesson-local seeded login."""

    def __init__(self, mode="seeded-vuln"):
        # seeded-vuln|seeded-patched|seeded-nocreds|priming-manufactured
        self.mode = mode
        self.users = {}
        self.sessions = {}        # cookie -> app username
        self.lesson_auth = {}     # cookie -> lesson username
        self.primed = set()       # cookies that opened lesson content
        self.calls = []
        self._seq = 1000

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
        token = m.group(1) if m else ""
        actor = self.sessions.get(token)
        self.calls.append((method, path, actor or "anon"))
        status, payload, resp_headers = self.handle(
            method, path, body, actor, token, raw)
        return {"status": status, "body": payload,
                "headers": resp_headers, "error": ""}

    def _shell(self, feedback="not quite"):
        return 200, json.dumps({"lessonCompleted": False,
                                "feedback": feedback, "output": ""}), {}

    def handle(self, method, path, body, actor, token, raw):
        if not path.startswith("/ctx/"):
            return 404, "not found", {}
        path = path[len("/ctx"):]
        if path == "/register.mvc" and method == "POST":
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
            return 200, json.dumps([{"name": "Access", "children": [
                {"name": "Access Lesson",
                 "link": "#lesson/AccessLesson.lesson/0"}]}]), {}
        if path.endswith(".lesson") and method == "GET":
            self.primed.add(token)
            creds = "" if self.mode == "seeded-nocreds" else (
                "The id and password for the account in this case "
                "are 'ada' and 'wren'. Authenticate first, then "
                "view your profile.")
            return 200, f"<html>{creds}</html>", {}
        # Assignment endpoints 500 until lesson content primed.
        if path.startswith("/AccessLesson/") and token not in self.primed:
            return 500, "lesson not started", {}
        if path == "/AccessLesson/login" and method == "POST":
            if body.get("username") == "ada" and \
                    body.get("password") == "wren":
                self.lesson_auth[token] = "ada"
                return self._shell("authenticated")
            return self._shell("login failed")
        if self.mode == "priming-manufactured":
            profile = {"userId": self.users[actor]["uid"],
                       "username": actor, "color": "blue", "role": "user"}
            if path == "/AccessLesson/profile" and method == "GET":
                return 200, json.dumps(profile), {}
            m = re.match(r"^/AccessLesson/profile/(\d+)$", path)
            if m and method == "GET":
                owner = next((u for u, d in self.users.items()
                              if d["uid"] == int(m.group(1))), None)
                if owner is None:
                    return 404, '{"error":"not found"}', {}
                return 200, json.dumps(
                    {"userId": self.users[owner]["uid"],
                     "username": owner, "color": "blue",
                     "role": "user"}), {}
        if path == "/AccessLesson/profile" and method == "GET":
            if self.lesson_auth.get(token) == "ada":
                return 200, json.dumps(ADA), {}
            return 200, json.dumps(
                {"error": "You do not have privileges. "
                          "Authenticate first please."}), {}
        m = re.match(r"^/AccessLesson/profile/(\d+)$", path)
        if m and method == "GET":
            if self.lesson_auth.get(token) != "ada":
                return self._shell("You must authenticate first")
            uid = int(m.group(1))
            if uid == VERA["userId"] and self.mode == "seeded-vuln":
                output = ("{userId=700104, name=Vera Victim, "
                          "color=brown, size=large, role=1}")
                return 200, json.dumps(
                    {"lessonCompleted": True, "feedback": "ok",
                     "output": output}), {}
            if uid == ADA["userId"]:
                return self._shell("that is your own profile")
            return self._shell("no such profile")
        if method == "POST":
            return self._shell()
        return 404, "not found", {}


def lesson_exp(result):
    return next(e for e in result["experiments"]
                if e["kind"] == "lesson-profile")


# ------------------------------------------------------------------ model

def test_model_captures_lesson_login_and_priming_content():
    lesson = infer_lesson_model(discover_universe(recon(), settings()))
    assert lesson is not None
    assert lesson.lesson_login_path == "/AccessLesson/login"
    assert lesson.priming_content_path == "/AccessLesson.lesson"
    assert lesson.to_dict()["lesson_login"] == "/AccessLesson/login"


@pytest.mark.parametrize("text,expected", [
    ("The id and password for the account are 'ada' and 'wren'.",
     [("ada", "wren")]),
    ("User Name is ada, password is wren.", [("ada", "wren")]),
    ("username: ada / password: wren", [("ada", "wren")]),
    ("no credentials documented here", []),
])
def test_harvest_documented_lesson_credentials(text, expected):
    assert harvest_lesson_credentials(text) == expected


def test_seeded_pricing_covers_search_and_controls():
    lesson = infer_lesson_model(discover_universe(recon(), settings()))
    price = price_lesson_experiment(lesson)
    seeded = price["seeded_lesson"]
    assert seeded["decisive"] is True
    assert seeded["worst_case_requests"] > price["worst_case_requests"]
    assert seeded["neighbor_search_cap"] >= 8
    assert seeded["expected_requests"] < seeded["worst_case_requests"]


# ---------------------------------------------------------------- execute

def test_seeded_lesson_session_manufactured_and_verified():
    api = SeededLessonAPI("seeded-vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=48), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert exp["tier"] == "proof-gated"
    assert exp["seeded_lesson"]["lesson_session_manufactured"] is True
    assert exp["seeded_lesson"]["victim_discovered"] is True
    for control in ("lesson-session", "owner-positive", "negative-twin",
                    "public-trap", "anon-denied", "stranger-denied"):
        assert control in exp["controls_satisfied"], exp
    verified = [f for f in result["findings"]
                if f.confidence == "VERIFIED"]
    assert verified and verified[0].severity.name == "HIGH"
    assert verified[0].metadata["check_id"] == \
        "counterfactual.lesson_profile_leak"
    assert result["summary"]["identities_manufactured"] == 2
    assert result["summary"]["requests_sent"] == len(api.calls)
    assert len(api.calls) <= 32
    assert exp["requests_sent"] <= \
        exp["pricing"]["seeded_lesson"]["worst_case_requests"]
    # Priming happened in-session before lesson login / profile probes.
    paths = [(c[0], c[1]) for c in api.calls]
    assert ("GET", "/ctx/AccessLesson.lesson") in paths
    assert paths.index(("GET", "/ctx/AccessLesson.lesson")) < \
        paths.index(("POST", "/ctx/AccessLesson/login"))
    # No documented credentials, markers or session values leak out.
    blob = json.dumps({k: v for k, v in result.items()
                       if k != "findings"}, default=str)
    blob += json.dumps([f.metadata for f in result["findings"]],
                       default=str)
    for secret in ("wren", "Vera Victim", "Ada Lovelace",
                   "secretvalue"):
        assert secret not in blob
    residue = result["summary"]["cleanup"]["residue"]
    assert len([r for r in residue if r["kind"] == "account"]) == 2
    assert any(r["kind"] == "lesson-session" for r in residue)


def test_seeded_patched_twin_abstains_never_a_finding():
    api = SeededLessonAPI("seeded-patched")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=48), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "inconclusive", exp
    assert result["findings"] == []
    assert len(api.calls) <= 40


def test_seeded_no_documented_credentials_abstains():
    api = SeededLessonAPI("seeded-nocreds")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=48), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "inconclusive", exp
    assert result["findings"] == []


def test_priming_alone_unlocks_manufactured_profiles():
    api = SeededLessonAPI("priming-manufactured")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=48), transport=api)
    exp = lesson_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert result["summary"]["identities_manufactured"] == 2


def test_seeded_budget_caps_and_abstains():
    api = SeededLessonAPI("seeded-vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=14), transport=api)
    assert len(api.calls) <= 14
    assert not any(f.confidence == "VERIFIED"
                   for f in result["findings"])
