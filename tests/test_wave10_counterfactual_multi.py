"""Wave 10: multi-resource counterfactual auto-model (no OpenAPI).

Generic shape under test (renamed, no target names): an account
collection whose create is registration, a nested login, a profile op,
a session-owned container readable only via an item route, a child
collection whose create carries two foreign keys (owned container +
public catalog) and a numeric marker field, and a public catalog.
The engine must infer the resource graph from discovered routes /
session shape, price the joint experiment against full-matrix and
per-resource checklist baselines, manufacture disposable
identities/containers/children, calibrate with twin + negative-twin +
public-trap controls, abstain when calibration fails, and clean up
the disposable children (residue reported, never hidden).
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

import pytest

from app.counterfactual_auto import discover_universe, run_counterfactual_auto
from app.counterfactual_multi import infer_resource_graph, price_multi_resource
from app.models import (
    Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity,
)

BASE = "http://127.0.0.1:9"

ROUTES = [
    ("POST", "/api/Members", ["email", "password", "passwordRepeat"]),
    ("POST", "/rest/session/login", ["email", "password"]),
    ("GET", "/rest/session/whoami", []),
    ("GET", "/rest/cart/{id}", []),
    ("POST", "/api/CartItems", ["ItemId", "CartId", "quantity"]),
    ("GET", "/api/CartItems/{id}", []),
    ("PUT", "/api/CartItems/{id}", ["quantity"]),
    ("DELETE", "/api/CartItems/{id}", []),
    ("GET", "/api/Items", []),
    ("GET", "/api/Items/{id}", []),
]


def recon():
    findings = [Finding(
        severity=Severity.INFO, category="endpoints", title=BASE + path,
        description="endpoint", url=BASE + path,
        metadata={"method": method, "params": params,
                  "content_type": "json", "param_source": "bundle"})
        for method, path, params in ROUTES]
    r = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    r.scan_results.append(ScanResult(scanner_name="endpoints",
                                     findings=findings))
    return r


def settings(**kw):
    base = dict(url=BASE, authorized=True, counterfactual=True,
                counterfactual_execute=True, counterfactual_budget=80,
                live_allowlist="127.0.0.1", use_external_tools=False)
    base.update(kw)
    return RipperSettings(**base)


class ShopAPI:
    """Container+child+catalog fixture with switchable flaws."""

    def __init__(self, mode="vuln"):
        self.mode = mode          # vuln|child-vuln|patched|soft404|prestate
        self.users = {}
        self.tokens = {}
        self.carts = {}
        self.children = {}
        self.calls = []
        self._seq = 100

    def __call__(self, probe, headers):
        method = probe["method"].upper()
        path = urlparse(probe["url"]).path
        body = json.loads(probe["body"]) if probe.get("body") else {}
        token = (headers or {}).get("Authorization", "").removeprefix(
            "Bearer ").strip()
        actor = self.tokens.get(token)
        self.calls.append((method, path, actor or "anon"))
        return self.handle(method, path, body, actor)

    def handle(self, method, path, body, actor):
        if path == "/api/Members" and method == "POST":
            email = body.get("email", "")
            if not email or email in self.users or \
                    body.get("password") != body.get("passwordRepeat"):
                return 400, '{"error":"bad"}', ""
            self._seq += 1
            uid, cid = self._seq, self._seq + 5000
            self.users[email] = {"password": body.get("password"),
                                 "uid": uid, "cid": cid}
            self.carts[cid] = email
            return 201, json.dumps({"data": {"id": uid, "email": email}}), ""
        if path == "/rest/session/login" and method == "POST":
            user = self.users.get(body.get("email", ""))
            if user and user["password"] == body.get("password"):
                token = f"tok-{user['uid']}-secretvalue"
                self.tokens[token] = body["email"]
                return 200, json.dumps({"authentication": {
                    "token": token, "cid": user["cid"],
                    "umail": body["email"]}}), ""
            return 401, '{"error":"bad credentials"}', ""
        if path == "/rest/session/whoami" and method == "GET":
            if not actor:
                return 401, '{"error":"login required"}', ""
            user = self.users[actor]
            return 200, json.dumps({"user": {
                "id": user["uid"], "email": actor,
                "cid": user["cid"]}}), ""
        if path == "/api/Items" and method == "GET":
            return 200, json.dumps({"data": [
                {"id": 11, "name": "apple"}, {"id": 12, "name": "pear"}]}), ""
        m = re.match(r"^/api/Items/(\d+)$", path)
        if m and method == "GET":
            return 200, json.dumps({"data": {"id": int(m.group(1)),
                                             "name": "apple"}}), ""
        m = re.match(r"^/rest/cart/(\d+)$", path)
        if m and method == "GET":
            cid = int(m.group(1))
            if cid not in self.carts:
                if self.mode == "soft404":
                    return 200, '{"data":{"Products":[]}}', ""
                return 404, '{"error":"not found"}', ""
            owner = self.carts[cid]
            allowed = actor == owner or self.mode in ("vuln", "qtycap") and actor
            if not actor:
                return 401, '{"error":"login required"}', ""
            if not allowed:
                if self.mode == "soft404":
                    return 200, '{"data":{"Products":[]}}', ""
                return 403, '{"error":"forbidden"}', ""
            items = [{"id": i, **c} for i, c in self.children.items()
                     if c["CartId"] == cid]
            if self.mode == "prestate" and actor == owner:
                items = []
            return 200, json.dumps({"data": {"id": cid,
                                             "Products": items}}), ""
        if path == "/api/CartItems" and method == "POST":
            if not actor:
                return 401, '{"error":"login required"}', ""
            if self.carts.get(body.get("CartId")) != actor:
                return 403, '{"error":"not your cart"}', ""
            if self.mode == "qtycap" and (body.get("quantity") or 0) > 5:
                return 400, '{"error":"quantity cap"}', ""
            self._seq += 1
            child_id = self._seq + 9000
            self.children[child_id] = {
                "CartId": body.get("CartId"), "ItemId": body.get("ItemId"),
                "quantity": body.get("quantity")}
            return 201, json.dumps({"data": {"id": child_id,
                                             **self.children[child_id]}}), ""
        m = re.match(r"^/api/CartItems/(\d+)$", path)
        if m:
            child_id = int(m.group(1))
            child = self.children.get(child_id)
            if child is None:
                return 404, '{"error":"not found"}', ""
            owner = self.carts.get(child["CartId"])
            if method == "GET":
                if not actor:
                    return 401, '{"error":"login required"}', ""
                if actor != owner and self.mode not in ("vuln", "child-vuln", "qtycap"):
                    return 403, '{"error":"forbidden"}', ""
                return 200, json.dumps({"data": {"id": child_id,
                                                 **child}}), ""
            if method == "DELETE":
                if actor != owner:
                    return 403, '{"error":"forbidden"}', ""
                del self.children[child_id]
                return 200, '{"status":"success"}', ""
        return 404, '{"error":"not found"}', ""


def test_graph_inferred_from_routes_without_openapi():
    model = discover_universe(recon(), settings())
    assert model.register is not None
    assert model.register.path == "/api/Members"
    assert model.login.path == "/rest/session/login"
    graph = infer_resource_graph(model)
    assert graph is not None and graph.usable
    assert graph.container_template == "/rest/cart/{id}"
    assert graph.child_collection == "/api/CartItems"
    assert graph.container_fk == "CartId"
    assert graph.catalog_fk == "ItemId"
    assert graph.catalog_collection == "/api/Items"
    assert graph.marker_field == "quantity"
    assert "secretvalue" not in json.dumps(graph.to_dict())


def test_joint_pricing_beats_matrix_and_checklist():
    graph = infer_resource_graph(discover_universe(recon(), settings()))
    price = price_multi_resource(graph)
    assert price["decisive"] is True
    assert price["joint_expected_requests"] < price["checklist_requests"]
    assert price["joint_worst_case_requests"] < \
        price["full_matrix_requests"]
    assert price["shared_controls"]
    assert price["savings_vs_checklist"] > 0
    assert price["savings_vs_full_matrix"] > 0


def test_no_graph_without_fk_child():
    r = ReconReport(url=BASE, rip_report=RipReport(url=BASE))
    assert infer_resource_graph(discover_universe(r, settings())) is None


def multi_exp(result):
    return next(e for e in result["experiments"]
                if e["kind"] == "multi-resource")


def test_execute_container_leak_verified_and_cleaned_up():
    api = ShopAPI("vuln")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = multi_exp(result)
    assert exp["outcome"] == "confirmed", exp
    assert exp["tier"] == "proof-gated"
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.multi_resource_container_leak" in ids
    for control in ("owner-positive", "stranger-positive",
                    "negative-twin"):
        assert control in exp["controls_satisfied"]
    assert api.children == {}
    assert exp["cleanup"]["children_deleted"] == 2
    assert exp["cleanup"]["residue"]
    assert result["summary"]["requests_sent"] == len(api.calls)
    blob = json.dumps({k: v for k, v in result.items()
                       if k != "findings"}, default=str)
    assert "secretvalue" not in blob
    assert "Wr-" not in blob


def test_execute_child_only_leak_classified_separately():
    api = ShopAPI("child-vuln")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = multi_exp(result)
    assert exp["outcome"] == "confirmed"
    ids = {f.metadata["check_id"] for f in result["findings"]}
    assert "counterfactual.multi_resource_child_leak" in ids
    assert "counterfactual.multi_resource_container_leak" not in ids
    assert api.children == {}


def test_patched_twin_refuted_public_trap_not_a_finding():
    api = ShopAPI("patched")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = multi_exp(result)
    assert exp["outcome"] == "refuted", exp
    assert result["findings"] == []
    assert any(o.get("cell") == "trap-public"
               for o in exp["observations"])
    assert api.children == {}


@pytest.mark.parametrize("mode", ["soft404", "prestate"])
def test_twin_abstention_never_a_finding(mode):
    api = ShopAPI(mode)
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    exp = multi_exp(result)
    assert exp["outcome"] == "inconclusive", exp
    assert not [f for f in result["findings"]
                if "multi_resource" in f.metadata.get("check_id", "")]
    assert api.children == {}


def test_dry_run_plans_multi_with_pricing_zero_requests():
    api = ShopAPI("vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_execute=False), transport=api)
    assert api.calls == []
    exp = multi_exp(result)
    assert exp["outcome"] == "planned"
    assert exp["pricing"]["joint_expected_requests"] > 0
    assert result["model"]["resource_graph"]["usable"] is True


@pytest.mark.parametrize("kw", [
    {"authorized": False},
    {"live_allowlist": "example.com"},
    {"approval_policy": "state-changing=deny"},
    {"kill_switch": True},
])
def test_rails_fail_closed_zero_requests(kw):
    api = ShopAPI("vuln")
    result = run_counterfactual_auto(recon(), settings(**kw), transport=api)
    assert api.calls == []
    assert result["findings"] == []


def test_budget_reserves_cleanup_or_abstains():
    api = ShopAPI("vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=9), transport=api)
    assert len(api.calls) <= 9
    assert not any(f.confidence == "VERIFIED"
                   for f in result["findings"])
    assert api.children == {}


def test_catalog_registers_multi_checks():
    from app.check_catalog import CheckCatalog
    catalog = CheckCatalog()
    for cid in ("counterfactual.multi_resource_container_leak",
                "counterfactual.multi_resource_child_leak"):
        check = catalog.get(cid)
        assert check is not None and check.lane == "counterfactual"
        assert check.tier_ceiling == "proof-gated"


def test_quantity_capped_child_manufacture_still_confirms():
    api = ShopAPI("qtycap")
    result = run_counterfactual_auto(recon(), settings(), transport=api)
    assert multi_exp(result)["outcome"] == "confirmed"
    assert api.children == {}
