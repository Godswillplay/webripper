"""Wave22 cart variants twin fixture (in-process fake cart API).

Modes model the live Juice Shop result and the bypass shapes the
wave21 integer-PUT-only probes missed:
- juice: -1/0/1.5 persist, huge blocked everywhere, price ignored
- patch_bypass: PUT validated, PATCH unguarded
- add_bypass: update validated, create unguarded
- string_bypass: numeric validated, string coerced and persisted
- total_tamper: quantity validated, client total sets basket total
- patched: everything validated/ignored -> zero findings
"""

from __future__ import annotations

import asyncio
import json

from app.scanners.cart_stateful import _item_state, run_cart_differential

BASE = "http://cart.test"


class _Cand:
    def __init__(self, url):
        self.url, self.params = url, {}


CANDS = [_Cand(f"{BASE}/api/BasketItems"),
         _Cand(f"{BASE}/api/BasketItems/{{id}}"),
         _Cand(f"{BASE}/rest/basket/{{id}}"),
         _Cand(f"{BASE}/api/Products"),
         _Cand(f"{BASE}/rest/basket/{{id}}/checkout")]


class FakeCart:
    def __init__(self, mode):
        self.mode = mode
        self.items = {}
        self.next_id = 101
        self.total_override = None
        self.forbidden = []

    def _valid(self, qty):
        return isinstance(qty, int) and not isinstance(qty, bool) \
            and 1 <= qty <= 10

    def _check(self, qty, verb):
        """True if this verb/mode accepts qty."""
        m = self.mode
        if m == "juice":
            return isinstance(qty, (int, float)) and qty <= 5
        if m == "patch_bypass":
            return verb == "PATCH" or self._valid(qty)
        if m == "add_bypass":
            return verb == "POST" or self._valid(qty)
        if m == "string_bypass":
            if isinstance(qty, str):
                return True
            return self._valid(qty)
        return self._valid(qty)  # total_tamper, patched

    async def send(self, method, url, params):
        path = url[len(BASE):]
        if "checkout" in path or "order" in path or "payment" in path:
            self.forbidden.append(path)
            return 200, "{}"
        if path == "/api/Products":
            return 200, json.dumps({"data": [
                {"id": 1, "name": "Widget", "price": 10.0}]})
        if path == "/api/BasketItems" and method == "POST":
            qty = params.get("quantity", 1)
            if not self._check(qty, "POST"):
                return 400, json.dumps({"error": "invalid quantity"})
            item = {"id": self.next_id, "ProductId": 1, "BasketId": 7,
                    "quantity": float(qty) if isinstance(qty, str) else qty}
            if float(item["quantity"]).is_integer():
                item["quantity"] = int(item["quantity"])
            self.items[item["id"]] = item
            self.next_id += 1
            return 201, json.dumps({"data": dict(item)})
        if path == "/rest/basket/7":
            products = [{"id": 1, "price": 10.0,
                         "BasketItem": dict(i)}
                        for i in self.items.values()]
            total = self.total_override
            if total is None:
                total = round(sum(10.0 * i["quantity"]
                                  for i in self.items.values()), 2)
            return 200, json.dumps({"data": {
                "id": 7, "Products": products, "total": total}})
        if path.startswith("/api/BasketItems/"):
            iid = int(path.rsplit("/", 1)[-1])
            item = self.items.get(iid)
            if item is None:
                return 404, json.dumps({"error": "not found"})
            if method == "GET":
                return 200, json.dumps({"data": dict(item)})
            if method == "DELETE":
                del self.items[iid]
                return 200, "{}"
            qty = params.get("quantity", item["quantity"])
            if not self._check(qty, method):
                return 400, json.dumps({"error": "invalid quantity"})
            item["quantity"] = float(qty) if isinstance(qty, str) else qty
            if float(item["quantity"]).is_integer():
                item["quantity"] = int(item["quantity"])
            if self.mode == "total_tamper" and "total" in params:
                self.total_override = params["total"]
            return 200, json.dumps({"data": dict(item)})
        return 404, "{}"

    async def login(self):
        return 7


def _run(mode):
    cart = FakeCart(mode)
    findings = asyncio.run(run_cart_differential(
        cart.send, CANDS, login=cart.login))
    assert cart.items == {}, f"{mode}: own items left behind {cart.items}"
    assert cart.forbidden == []
    return findings


def _qty(findings):
    return {f.metadata["probe_value"]: f for f in findings
            if f.metadata.get("check_id") == "cart_quantity_persisted"}


def test_juice_shape_fractional_verified_huge_and_price_silent():
    findings = _run("juice")
    by_probe = _qty(findings)
    assert set(by_probe) == {-1, 0, 1.5}   # huge honestly blocked
    assert all(f.confidence == "VERIFIED" for f in by_probe.values())
    assert "1.5 x 10.0 = 15.0" in by_probe[1.5].evidence
    assert not [f for f in findings
                if f.metadata.get("check_id")
                == "cart_price_field_persisted"]


def test_patch_verb_bypass_verified():
    by_probe = _qty(_run("patch_bypass"))
    assert 999999 in by_probe
    assert by_probe[999999].confidence == "VERIFIED"
    assert "PATCH" in by_probe[999999].metadata["via"]


def test_add_path_bypass_verified():
    by_probe = _qty(_run("add_bypass"))
    assert set(by_probe) == {-1, 1.5, 999999}
    assert all("add/create" in f.metadata["via"]
               for f in by_probe.values())


def test_string_type_confusion_verified():
    by_probe = _qty(_run("string_bypass"))
    assert 999999 in by_probe
    assert "string" in by_probe[999999].metadata["via"]


def test_total_field_tamper_via_basket_total():
    findings = _run("total_tamper")
    price = [f for f in findings if f.metadata.get("check_id")
             == "cart_price_field_persisted"]
    assert len(price) == 1
    assert price[0].metadata["field"] == "total"
    assert price[0].confidence == "VERIFIED"
    assert _qty(findings) == {}


def test_patched_zero_false_positives():
    assert _run("patched") == []


def test_item_state_nested_price_and_total():
    data = {"data": {"id": 7, "total": 29.85, "Products": [
        {"id": 1, "price": 19.9,
         "BasketItem": {"id": 9, "quantity": 1.5}}]}}
    state = _item_state(data, 9)
    assert state["quantity"] == 1.5
    assert state["price"] == 19.9 and state["price_nested"] is True
    assert state["basket_total"] == 29.85
