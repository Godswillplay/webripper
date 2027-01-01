"""Wave 42: counterfactual budget economy.

Wave 41 live reruns: WebGoat counterfactual inconclusive -- the whole
24-request budget burned manufacturing identities (form-auth retries
rediscovered per identity, no reserve for the decisive cell); Juice
write cells abstained at the flat cap beside 7 modelled resources.
Fixes under test: experiment cells are priced and reserved before
manufacture, identity manufacture reuses the learned session recipe
(and a register-issued token / form hidden fields) instead of
repaying discovery per identity, the cap scales with the modelled
universe up to a hard ceiling (a tightened sub-default budget stays
a hard cap), and optional cells are selected pricing-first so a
later resource's decisive read is never starved by an earlier
resource's lifecycle cell.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlparse

from app.counterfactual_auto import run_counterfactual_auto
from app.counterfactual_budget import (
    HARD_CEILING,
    adaptive_cap,
    allocate_cells,
    manufacture_allowance,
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


# ---------------------------------------------------------------- pure

def test_adaptive_cap_scales_to_priced_need_with_hard_ceiling():
    assert adaptive_cap(24, 64) == 64
    assert adaptive_cap(24, 10_000) == HARD_CEILING
    assert adaptive_cap(24, 10) == 24          # never below base
    assert adaptive_cap(140, 64) == 140        # operator base wins
    assert adaptive_cap(24, 64, ceiling=24) == 24   # pinned ceiling


def test_adaptive_cap_never_overrides_explicit_budget():
    # Operator-set values are hard caps, raised or tightened.
    assert adaptive_cap(60, 81, explicit=True) == 60
    assert adaptive_cap(24, 64, explicit=True) == 24


def test_adaptive_cap_never_overrides_tightened_budget():
    # A sub-default budget is an operator tightening: hard cap.
    assert adaptive_cap(12, 64) == 12
    assert adaptive_cap(6, 64) == 6
    assert adaptive_cap(0, 64) == 0


def test_allocate_cells_funds_mandatory_then_value_density():
    cells = [
        {"name": "r1:lifecycle", "kind": "lifecycle", "price": 6,
         "value": 50, "mandatory": False},
        {"name": "r2:read", "kind": "read", "price": 12,
         "value": 90, "mandatory": True},
        {"name": "r1:collection", "kind": "collection", "price": 3,
         "value": 60, "mandatory": False},
        {"name": "r1:read", "kind": "read", "price": 12,
         "value": 90, "mandatory": True},
        {"name": "r1:write", "kind": "write", "price": 10,
         "value": 70, "mandatory": False},
    ]
    out = allocate_cells(cells, available=30)
    funded = {c["name"] for c in out if c["funded"]}
    # Both decisive reads reserve first (24), then the cheap
    # high-density collection cell (3); write/lifecycle unfunded.
    assert funded == {"r1:read", "r2:read", "r1:collection"}
    assert sum(c["price"] for c in out if c["funded"]) <= 30


def test_manufacture_allowance_reserves_decisive_cells():
    # Retries are priced against the reserve; one cheapest attempt
    # is always funded so manufacture is never impossible.
    assert manufacture_allowance(remaining=24, reserve=16,
                                 min_attempt=3) == 8
    assert manufacture_allowance(remaining=14, reserve=16,
                                 min_attempt=3) == 3
    assert manufacture_allowance(remaining=2, reserve=16,
                                 min_attempt=3) == 2


# ---------------------------------------------------------------- fakes

def _finding(method, path, params, content_type="json"):
    return Finding(
        severity=Severity.INFO, category="endpoints",
        title=BASE + path, description="endpoint", url=BASE + path,
        metadata={"method": method, "params": params,
                  "content_type": content_type,
                  "param_source": "openapi"})


def _recon(two_resources=False, form_auth=True):
    ct = "form" if form_auth else "json"
    findings = [
        _finding("POST", "/register",
                 ["username", "password", "email"], ct),
        _finding("POST", "/login", ["username", "password"], ct),
        _finding("POST", "/api/notes", ["title", "secret", "visibility"]),
        _finding("GET", "/api/notes", []),
        _finding("GET", "/api/notes/{title}", ["title"]),
        _finding("PUT", "/api/notes/{title}", ["title", "secret"]),
        _finding("DELETE", "/api/notes/{title}", ["title"]),
    ]
    if two_resources:
        findings += [
            _finding("POST", "/api/docs", ["name", "content"]),
            _finding("GET", "/api/docs", []),
            _finding("GET", "/api/docs/{doc_id}", ["doc_id"]),
            _finding("DELETE", "/api/docs/{doc_id}", ["doc_id"]),
        ]
    recon = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    recon.scan_results.append(ScanResult(scanner_name="endpoints",
                                         findings=findings))
    return recon


def _settings(**kw):
    base = dict(url=BASE, authorized=True, counterfactual=True,
                counterfactual_execute=True, counterfactual_budget=24,
                live_allowlist="127.0.0.1", use_external_tools=False)
    base.update(kw)
    return RipperSettings(**base)


class FormNotesAPI:
    """Form auth (hidden CSRF + session cookie, username <= 12 chars
    so the long first credential guess is rejected and the compact
    retry is the recipe to learn) + owner-only notes/docs."""

    def __init__(self, register_fails=False, register_token=False):
        self.register_fails = register_fails
        self.register_token = register_token
        self.users = {}
        self.sessions = {}       # cookie/token -> username
        self.notes = {}
        self.docs = {}
        self.calls = []
        self._seq = 0

    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        raw = probe.get("body") or ""
        if probe.get("content_type") == "form":
            body = {k: v[0] for k, v in parse_qs(raw).items()}
        else:
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = {}
        actor = self._actor(headers)
        self.calls.append((method, path, actor or "anon"))
        return self.handle(method, path, body, actor, headers)

    def _actor(self, headers):
        headers = headers or {}
        auth = headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return self.sessions.get(auth[7:])
        cookie = headers.get("Cookie", "")
        m = re.search(r"session=([^;]+)", cookie)
        return self.sessions.get(m.group(1)) if m else None

    def handle(self, method, path, body, actor, headers):
        if path in ("/register", "/login") and method == "GET":
            return {"status": 200,
                    "body": '<form><input type="hidden" name="_csrf" '
                            'value="tok1"><input name="username">'
                            '<input type="password" name="password">'
                            "</form>",
                    "headers": {"Set-Cookie": "session=anon; Path=/"},
                    "error": ""}
        if path == "/register" and method == "POST":
            user = body.get("username", "")
            if self.register_fails or not user or len(user) > 12 \
                    or user in self.users:
                return 400, '{"error":"rejected"}', ""
            self.users[user] = body.get("password", "")
            if self.register_token:
                self._seq += 1
                token = f"token-{self._seq}-abcdefgh"
                self.sessions[token] = user
                return 201, json.dumps({"auth_token": token}), ""
            return 201, '{"status":"created"}', ""
        if path == "/login" and method == "POST":
            user = body.get("username", "")
            if body.get("_csrf") != "tok1":
                return 403, '{"error":"csrf"}', ""
            if self.users.get(user) and \
                    self.users[user] == body.get("password"):
                self._seq += 1
                cookie = f"sess-{self._seq}"
                self.sessions[cookie] = user
                return {"status": 302, "body": "",
                        "headers": {"Location": "/home",
                                    "Set-Cookie":
                                        f"session={cookie}; Path=/"},
                        "error": ""}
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
            items = [{"title": t, **n} for t, n in self.notes.items()
                     if n["owner"] == actor
                     or n["visibility"] == "public"]
            return 200, json.dumps({"notes": items}), ""
        m = re.match(r"^/api/notes/(.+)$", path)
        if m:
            from urllib.parse import unquote
            title = unquote(m.group(1))
            note = self.notes.get(title)
            if not actor:
                return 401, '{"error":"login required"}', ""
            if note is None:
                return 404, '{"error":"not found"}', ""
            if method == "GET":
                if note["visibility"] != "public" \
                        and actor != note["owner"]:
                    return 403, '{"error":"forbidden"}', ""
                return 200, json.dumps({"title": title, **note}), ""
            if actor != note["owner"]:
                return 403, '{"error":"forbidden"}', ""
            if method == "PUT":
                note["secret"] = body.get("secret", note["secret"])
                return 200, '{"status":"success"}', ""
            if method == "DELETE":
                del self.notes[title]
                return 200, '{"status":"success"}', ""
        if path == "/api/docs" and method == "POST":
            if not actor:
                return 401, '{"error":"login required"}', ""
            self._seq += 1
            doc_id = f"doc-{self._seq}"
            self.docs[doc_id] = {"owner": actor,
                                 "name": body.get("name", ""),
                                 "content": body.get("content", "")}
            return 201, json.dumps({"id": doc_id}), ""
        if path == "/api/docs" and method == "GET":
            if not actor:
                return 401, '{"error":"login required"}', ""
            items = [{"id": i, **d} for i, d in self.docs.items()
                     if d["owner"] == actor]
            return 200, json.dumps({"docs": items}), ""
        m = re.match(r"^/api/docs/(.+)$", path)
        if m:
            doc = self.docs.get(m.group(1))
            if not actor:
                return 401, '{"error":"login required"}', ""
            if doc is None:
                return 404, '{"error":"not found"}', ""
            if actor != doc["owner"]:
                return 403, '{"error":"forbidden"}', ""
            if method == "GET":
                return 200, json.dumps({"id": m.group(1), **doc}), ""
            if method == "DELETE":
                del self.docs[m.group(1)]
                return 200, '{"status":"success"}', ""
        return 404, '{"error":"not found"}', ""

    def auth_calls(self):
        return [c for c in self.calls
                if c[1] in ("/register", "/login")]


# ---------------------------------------------------------------- execute

def test_recipe_and_hidden_field_reuse_cheapens_second_identity():
    api = FormNotesAPI()
    result = run_counterfactual_auto(_recon(), _settings(),
                                     transport=api)
    summary = result["summary"]
    assert summary["identities_manufactured"] == 2
    # Owner: GET+POST (long creds rejected) + GET+POST (compact)
    # + login POST reusing hidden fields = 5.  Stranger reuses the
    # learned recipe: GET+POST+login POST = 3.  Old behaviour paid
    # a login-page GET per identity and rediscovered compact
    # credentials for the stranger (12 auth requests).
    assert len(api.auth_calls()) == 8, api.auth_calls()
    assert summary["budget_plan"]["identity_recipe"]["compact"] is True
    assert summary["budget_plan"]["identity_recipe"][
        "hidden_field_reuse"] is True
    reads = [e for e in result["experiments"]
             if e["kind"] == "identity-swap-read"]
    assert reads and reads[0]["outcome"] == "refuted", reads


def test_register_issued_token_skips_login():
    api = FormNotesAPI(register_token=True)
    result = run_counterfactual_auto(
        _recon(form_auth=False), _settings(), transport=api)
    assert result["summary"]["identities_manufactured"] == 2
    assert [c for c in api.calls if c[1] == "/login"] == []
    # Owner pays one rejected long-credential register + the
    # compact retry; the stranger reuses the learned recipe and
    # pays a single register, token issued, no login either time.
    assert len([c for c in api.calls if c[1] == "/register"]) == 3
    recipe = result["summary"]["budget_plan"]["identity_recipe"]
    assert recipe["register_token"] is True and recipe["compact"]


def test_adaptive_cap_funds_write_and_lifecycle_cells_at_base_24():
    api = FormNotesAPI()
    result = run_counterfactual_auto(_recon(), _settings(),
                                     transport=api)
    summary = result["summary"]
    assert summary["budget_base"] == 24
    assert 24 < summary["budget"] <= HARD_CEILING
    assert summary["requests_sent"] == len(api.calls)
    assert summary["requests_sent"] <= summary["budget"]
    kinds = {e["kind"]: e["outcome"] for e in result["experiments"]}
    # Juice Wave 41 shape: write cells abstained at the flat cap.
    # Here the joint multi-operation tree (invariant-write/delete
    # covered) completes instead of abstaining mid-tree.
    read_exp = next(e for e in result["experiments"]
                    if e["kind"] == "identity-swap-read")
    assert read_exp["outcome"] == "refuted", read_exp
    assert "invariant-write" in read_exp["covers"]
    assert kinds.get("lifecycle-replay") in ("refuted", "confirmed")
    assert kinds.get("collection-invariant") in ("refuted",
                                                 "confirmed")
    allocation = summary["allocation"]
    assert allocation and all("funded" in c and "price" in c
                              for c in allocation)


def test_two_resources_both_decisive_reads_funded():
    api = FormNotesAPI()
    result = run_counterfactual_auto(
        _recon(two_resources=True), _settings(), transport=api)
    summary = result["summary"]
    assert summary["requests_sent"] <= summary["budget"] \
        <= HARD_CEILING
    reads = {e["resource"]: e["outcome"]
             for e in result["experiments"]
             if e["kind"] == "identity-swap-read"}
    assert reads.get("/api/notes") in ("refuted", "confirmed"), reads
    assert reads.get("/api/docs") in ("refuted", "confirmed"), reads
    # The server-assigned-id resource's uncovered delete write
    # cells fund too (Juice write-cell abstention shape).
    write = {e["resource"]: e["outcome"]
             for e in result["experiments"]
             if e["kind"] == "write-operations"}
    assert write.get("/api/docs") in ("refuted", "confirmed"), write


def test_failed_manufacture_stops_at_reserve_not_whole_budget():
    api = FormNotesAPI(register_fails=True)
    result = run_counterfactual_auto(_recon(), _settings(),
                                     transport=api)
    summary = result["summary"]
    assert summary["identities_manufactured"] == 0
    # Owner retries are capped by the decisive-cell reserve and the
    # stranger is not manufactured into a universe with no owner:
    # the burn is a fraction of the cap, honestly inconclusive.
    assert len(api.calls) <= 8, api.calls
    assert not any(f.confidence == "VERIFIED"
                   for f in result["findings"])
    assert any(e["outcome"] == "inconclusive"
               for e in result["experiments"])


def test_tightened_budget_stays_hard_cap():
    api = FormNotesAPI()
    result = run_counterfactual_auto(
        _recon(two_resources=True),
        _settings(counterfactual_budget=12), transport=api)
    assert len(api.calls) <= 12
    assert result["summary"]["budget"] == 12
    assert not any(f.confidence == "VERIFIED"
                   for f in result["findings"])


def test_pinned_ceiling_restores_flat_cap():
    api = FormNotesAPI()
    result = run_counterfactual_auto(
        _recon(two_resources=True),
        _settings(counterfactual_budget_ceiling=24), transport=api)
    assert result["summary"]["budget"] == 24
    assert len(api.calls) <= 24
    # Pricing selection under the flat cap: the cheaper decisive
    # read funds and refutes; optional cells do not starve it.
    reads = {e["resource"]: e["outcome"]
             for e in result["experiments"]
             if e["kind"] == "identity-swap-read"}
    assert reads.get("/api/docs") == "refuted", reads


def test_cli_budget_ceiling_surface():
    from app.cli import build_parser
    opts = build_parser().parse_args([
        "http://127.0.0.1:9", "--counterfactual",
        "--counterfactual-budget", "24",
        "--counterfactual-budget-ceiling", "48"])
    assert opts.counterfactual_budget_ceiling == 48
