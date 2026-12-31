"""Stateful cart differential (authorized + disposable session only).

Wave20 diagnosis: templated cart endpoints were dropped by discovery
and basket reads carry no server total, so the stateless price/total
differential could never fire on a real SPA cart. This check instead
proves persistence directly:

  add own item (qty 1) -> valid-quantity control (qty 2 persists)
  -> fake-item control (nonexistent item id stays silent)
  -> probes: quantity -1 / 0 / fractional 1.5 / huge via update;
     where the update path rejects a value, the same value via
     PATCH (verb-bound validation), as a string (type confusion),
     and via the add/create path (weaker creation validation)
  -> price/total-field tamper read back through the item, the
     nested product price in the basket view, and the basket total
     (implied total = quantity x nested price in evidence)
  -> follow-up read after every probe; VERIFIED only when the
     tampered value persisted on read-back, echo-only is POSSIBLE
  -> restore qty 1 after each probe, delete the own item at the end.

Wave22 live note (Juice Shop, fresh DB, disposable account): huge
quantity is honestly blocked on every variant tried (int/string/
array/object/overflow/duplicate-key, add and update; PATCH is not
routed), and a client price/total on the basket item is ignored --
but fractional quantity 1.5 persists on both add and update and
flows into the order total (price x quantity), which the wave21
integer-only probes missed.

Rails: caller gates on authorized + disposable account/session;
checkout/order/payment/coupon-completion paths are refused outright;
requests are bounded; evidence carries ids/quantities/status only --
never tokens, cookies, or passwords. No order is ever placed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..models import Finding, Severity
from .discovery import instantiate_template, template_params

_MAX_REQUESTS = 64
_FORBIDDEN_RE = re.compile(
    r"(checkout|place[-_/]?order|complete|confirm|finali[sz]e|purchase|"
    r"payment|pay\b|charge|coupon)", re.IGNORECASE)
_QTY_KEYS = ("quantity", "qty", "count", "units")
_PRICE_KEYS = ("price", "unit_price", "unitprice", "item_price", "amount", "cost")
_CART_ID_KEYS = ("bid", "basketid", "basket_id", "cartid", "cart_id")
_PRODUCT_ID_KEYS = ("productid", "product_id", "itemid", "item_id", "sku")
_HUGE_QTY = 999999
_FAKE_ITEM_ID = 999999999


@dataclass
class CartSurface:
    item_collection: str = ""   # POST add own item
    item_template: str = ""     # PUT/PATCH/DELETE own item {id}
    basket_template: str = ""   # GET own basket {id}
    basket_own: str = ""        # GET own cart (no id)
    products: str = ""          # GET product list (pick own item)
    observed_params: Dict[str, Any] = None

    def usable(self) -> bool:
        return bool(self.item_collection and self.item_template)


def _segments(url: str) -> List[str]:
    return [s for s in urlparse(url).path.split("/") if s]


def _norm(seg: str) -> str:
    return seg.lower().replace("-", "").replace("_", "")


def derive_surface(candidates) -> CartSurface:
    """Pick cart endpoints by exact path shape from discovered candidates.

    Only terminal shapes qualify (collection, collection/{id},
    basket/{id}); anything with extra segments after the id --
    checkout, coupon, orders -- is never selected.
    """
    surf = CartSurface(observed_params={})
    for cand in candidates or []:
        url = getattr(cand, "url", "") or ""
        if not url or "${" in url or _FORBIDDEN_RE.search(urlparse(url).path):
            continue
        segs = _segments(url)
        if not segs:
            continue
        norms = [_norm(s) for s in segs]
        templated = bool(template_params(url))
        last, prev = norms[-1], norms[-2] if len(norms) > 1 else ""
        is_item_coll = last in ("basketitems", "cartitems") or (
            last == "items" and prev in ("cart", "basket", "carts", "baskets"))
        is_item_tmpl = templated and (
            prev in ("basketitems", "cartitems")
            or (prev == "items" and len(norms) > 2
                and norms[-3] in ("cart", "basket", "carts", "baskets")))
        is_basket_tmpl = templated and prev in ("basket", "cart")
        if is_item_coll and not templated and not surf.item_collection:
            surf.item_collection = url.rstrip("/")
            surf.observed_params.update(getattr(cand, "params", {}) or {})
        elif is_item_tmpl and not surf.item_template:
            surf.item_template = url
            surf.observed_params.update(getattr(cand, "params", {}) or {})
        elif is_basket_tmpl and not surf.basket_template:
            surf.basket_template = url
        elif not templated and last in ("basket", "cart") \
                and not surf.basket_own:
            surf.basket_own = url.rstrip("/")
        elif not templated and last in ("products", "product") \
                and not surf.products:
            surf.products = url.rstrip("/")
    if surf.item_collection and not surf.item_template:
        surf.item_template = surf.item_collection + "/{id}"
    return surf


def _walk(data: Any):
    if isinstance(data, dict):
        yield data
        for v in data.values():
            yield from _walk(v)
    elif isinstance(data, list):
        for v in data:
            yield from _walk(v)


def _parse(body: str) -> Any:
    try:
        return json.loads(body or "")
    except (ValueError, TypeError):
        return None


def _find_key(data: Any, keys) -> Optional[Any]:
    for node in _walk(data):
        for k, v in node.items():
            if k.lower().replace("-", "_") in keys and v is not None \
                    and not isinstance(v, (dict, list)):
                return v
    return None


_TOTAL_KEYS = ("total", "totalprice", "total_price", "grandtotal",
               "grand_total", "baskettotal", "basket_total", "carttotal",
               "cart_total")


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _walk_ancestors(data: Any, ancestors=()):
    if isinstance(data, dict):
        yield data, ancestors
        for v in data.values():
            yield from _walk_ancestors(v, ancestors + (data,))
    elif isinstance(data, list):
        for v in data:
            yield from _walk_ancestors(v, ancestors)


def _basket_total(data: Any) -> Optional[float]:
    for node in _walk(data):
        for k, v in node.items():
            if k.lower().replace("-", "_") in _TOTAL_KEYS:
                num = _num(v)
                if num is not None:
                    return num
    return None


def _item_state(data: Any, item_id: Any) -> Optional[Dict[str, Any]]:
    """Quantity/price of OUR item in a basket or item read, else None.

    Price may sit on the item node or on an ancestor product node
    (basket views nest BasketItem inside Product{price}); the basket
    total is captured when the view exposes one.
    """
    for node, ancestors in _walk_ancestors(data):
        nid = node.get("id", node.get("Id"))
        if nid is None or str(nid) != str(item_id):
            continue
        qty = next((_num(node[k]) for k in node
                    if k.lower() in _QTY_KEYS
                    and _num(node[k]) is not None), None)
        if qty is None:
            continue
        if float(qty).is_integer():
            qty = int(qty)
        state: Dict[str, Any] = {"quantity": qty}
        for src in (node,) + tuple(reversed(ancestors)):
            for k in src:
                if k.lower().replace("-", "_") in _PRICE_KEYS \
                        and _num(src[k]) is not None \
                        and "price" not in state:
                    state["price"] = _num(src[k])
                    state["price_field"] = k
                    state["price_nested"] = src is not node
        total = _basket_total(data)
        if total is not None:
            state["basket_total"] = total
        return state
    return None


def _field_name(observed: Dict[str, Any], keys, pascal: str, camel: str) -> str:
    for k in observed or {}:
        if k.lower().replace("-", "_") in keys:
            return k
    return pascal  # caller overrides casing by surface style


class _Budget:
    def __init__(self, send):
        self._send = send
        self.count = 0

    async def __call__(self, method, url, params=None):
        if _FORBIDDEN_RE.search(urlparse(url).path):
            raise ValueError(f"refusing forbidden cart path: {url}")
        if self.count >= _MAX_REQUESTS:
            return None
        self.count += 1
        return await self._send(method, url, params or {})


async def run_cart_differential(send, candidates, *, login=None,
                                log: Callable[[str], None] = lambda m: None
                                ) -> List[Finding]:
    """Run the differential. ``send(method,url,params)->(status,body)|None``
    carries the disposable session; ``login()`` optionally re-logs-in the
    disposable account and returns its cart id (secret never stored)."""
    surf = derive_surface(candidates)
    if not surf.usable():
        log("Stateful cart check skipped: no cart item collection/template "
            "in discovered surface")
        return []
    req = _Budget(send)
    findings: List[Finding] = []
    pascal = "BasketItems" in surf.item_collection or \
        "CartItems" in surf.item_collection
    # Observed params may carry a hypothesized "qty" (business lane
    # guesses it for checkout-shaped paths), so canonical "quantity"
    # is tried first and the valid-quantity control locks the field
    # that actually persists.
    qty_field = "quantity"
    qty_alternatives = [k for k in (surf.observed_params or {})
                        if k.lower() in _QTY_KEYS and k != qty_field]
    product_field = _field_name(
        surf.observed_params, _PRODUCT_ID_KEYS,
        "ProductId" if pascal else "productId",
        "productId")
    basket_field = _field_name(
        surf.observed_params, _CART_ID_KEYS[1:],
        "BasketId" if "Basket" in surf.item_collection else "CartId",
        "basketId")

    # -- own cart id: disposable re-login, else own-cart read ----------
    cart_id = None
    if login is not None:
        try:
            cart_id = await login()
        except Exception:
            cart_id = None
    if cart_id is None and surf.basket_own:
        resp = await req("GET", surf.basket_own)
        if resp and resp[0] == 200:
            data = _parse(resp[1])
            cart_id = _find_key(data, _CART_ID_KEYS) or _find_key(data, ("id",))

    # -- product to add: first catalogue entry, else id 1 --------------
    product_id, product_price = None, None
    if surf.products:
        resp = await req("GET", surf.products)
        if resp and resp[0] == 200:
            for node in _walk(_parse(resp[1])):
                if isinstance(node.get("id"), (int, str)) and (
                        "price" in {k.lower() for k in node}
                        or "name" in {k.lower() for k in node}):
                    product_id = node["id"]
                    product_price = _find_key(node, _PRICE_KEYS)
                    break
    if product_id is None:
        product_id = 1

    # -- add own item ---------------------------------------------------
    add_params: Dict[str, Any] = {product_field: product_id, qty_field: 1}
    if cart_id is not None:
        add_params[basket_field] = cart_id
    resp = await req("POST", surf.item_collection, add_params)
    if (not resp or not (200 <= resp[0] < 300)) and qty_alternatives:
        qty_field = qty_alternatives[0]
        add_params = {product_field: product_id, qty_field: 1}
        if cart_id is not None:
            add_params[basket_field] = cart_id
        resp = await req("POST", surf.item_collection, add_params)
    if not resp or not (200 <= resp[0] < 300):
        log(f"Stateful cart check skipped: add-own-item HTTP "
            f"{resp[0] if resp else 'none'}")
        return []
    data = _parse(resp[1])
    item_id = _find_key(data, ("id",))
    if item_id is None:
        log("Stateful cart check skipped: add response carried no item id")
        return []
    if cart_id is None:
        cart_id = _find_key(data, _CART_ID_KEYS)
    item_url = instantiate_template(surf.item_template, item_id)
    basket_url = None
    if surf.basket_template and cart_id is not None:
        basket_url = instantiate_template(surf.basket_template, cart_id)
    elif surf.basket_own:
        basket_url = surf.basket_own

    async def read_state() -> Optional[Dict[str, Any]]:
        for url in (basket_url, item_url):
            if not url:
                continue
            r = await req("GET", url)
            if r and r[0] == 200:
                state = _item_state(_parse(r[1]), item_id)
                if state is not None:
                    return state
        return None

    async def update(params: Dict[str, Any], url: str = None):
        return await req("PUT", url or item_url, params)

    try:
        baseline = await read_state()
        if baseline is None or baseline["quantity"] != 1:
            log("Stateful cart check skipped: own item not readable at "
                "quantity 1 after add")
            return findings

        # Valid-quantity control: the update path must work normally;
        # it also locks which quantity field name the API honours.
        control = None
        for field in [qty_field] + qty_alternatives:
            await update({field: 2})
            control = await read_state()
            if control is not None and control["quantity"] == 2:
                qty_field = field
                break
        if control is None or control["quantity"] != 2:
            log("Stateful cart check skipped: valid-quantity control did "
                "not persist; differential unsound")
            return findings
        await update({qty_field: 1})

        # Fake-item control: a nonexistent item must stay silent.
        fake_url = instantiate_template(surf.item_template, _FAKE_ITEM_ID)
        fake = await update({qty_field: -1}, url=fake_url)
        fake_state = None
        if fake and 200 <= fake[0] < 300:
            fake_state = _item_state(_parse(fake[1]), _FAKE_ITEM_ID)
        fake_silent = not (fake_state and fake_state["quantity"] == -1)
        if not fake_silent:
            log("Stateful cart check: fake-item control echoed; "
                "downgrading persistence claims")

        path = urlparse(surf.item_template).path
        verified_probes = set()

        def qty_finding(probe, method, via, resp, state, persisted,
                        echoed):
            verified = persisted and fake_silent
            if verified:
                verified_probes.add(probe)
            label = {-1: "Negative", 0: "Zero", 1.5: "Fractional"}.get(
                probe, "Huge")
            implied = ""
            if state and state.get("price") is not None:
                implied = (f"; implied line total quantity x price = "
                           f"{state['quantity']} x {state['price']} = "
                           f"{round(state['quantity'] * state['price'], 2)}")
            findings.append(Finding(
                severity=Severity.HIGH if probe < 0 else Severity.MEDIUM,
                confidence="VERIFIED" if verified else "POSSIBLE",
                category="business_logic",
                title=f"{label} cart quantity persisted on own item: {path}",
                description=(
                    f"Setting {qty_field}={probe} via {via} on the "
                    f"disposable account's own cart item "
                    + ("persisted on follow-up read" if persisted
                       else "was echoed but not confirmed persisted")
                    + f" (baseline 1, valid control 2, fake-item "
                      f"control {'silent' if fake_silent else 'echoed'}"
                      f"{implied}). No checkout/order/payment was touched."),
                evidence=(
                    f"POST {surf.item_collection} -> own item id={item_id}\n"
                    f"Valid control {qty_field}=2 persisted on read-back\n"
                    f"Fake-item control HTTP {fake[0] if fake else 'none'}, "
                    f"silent={fake_silent}\n"
                    f"Probe {method} {qty_field}={probe!r} via {via} -> "
                    f"HTTP {resp[0] if resp else 'none'}; follow-up read "
                    f"quantity={state['quantity'] if state else 'absent'}"
                    f"{implied}"),
                url=item_url,
                remediation="Validate quantity server-side (positive "
                            "integer, bounded by stock/policy) on every "
                            "cart add/update verb and type; recompute "
                            "totals server-side.",
                metadata={
                    "cwe": "CWE-20", "owasp": "A04:2021 Insecure Design",
                    "check_id": "cart_quantity_persisted",
                    "field": qty_field, "probe_value": probe,
                    "persisted": persisted, "via": via,
                    "proof": {
                        "validator": "stateful_cart_differential",
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                        "request": {"method": method, "url": item_url,
                                    "verification_type":
                                        "cart_quantity_persistence"},
                        "response": {"probe": probe, "persisted": persisted,
                                     "via": via,
                                     "fake_control_silent": fake_silent,
                                     "valid_control_quantity": 2},
                        "observed_delta": (
                            f"{qty_field} 1->{probe} via {via} "
                            + ("persisted on follow-up read" if persisted
                               else "echoed only")),
                    },
                },
            ))

        async def probe_update(probe, value, method, via):
            resp = await req(method, item_url, {qty_field: value})
            state = await read_state()
            persisted = state is not None and state["quantity"] == probe
            echoed = bool(resp and 200 <= resp[0] < 300
                          and (_item_state(_parse(resp[1]), item_id) or {})
                          .get("quantity") == probe)
            if probe == 0 and state is None:
                persisted = echoed = False  # zero removing item is legit
            if persisted or (echoed and probe < 0):
                qty_finding(probe, method, via, resp, state, persisted,
                            echoed)
            await update({qty_field: 1})  # restore after every probe
            return persisted

        for probe in (-1, 0, 1.5, _HUGE_QTY):
            if await probe_update(probe, probe, "PUT", "update"):
                continue
            if probe == 0:
                continue
            # Update path rejected it: try verb-bound validation
            # (PATCH unguarded where PUT is checked), then string
            # type confusion, each only until one persists.
            if await probe_update(probe, probe, "PATCH",
                                  "PATCH update (PUT rejected)"):
                continue
            await probe_update(probe, str(probe), "PUT",
                               "string-typed update (numeric rejected)")

        # Add/create path: weaker creation validation than update.
        # Only for values the update path did not already verify;
        # a merged response (same item id) is ambiguous and skipped.
        for probe in (-1, 1.5, _HUGE_QTY):
            if probe in verified_probes:
                continue
            params = {product_field: product_id, qty_field: probe}
            if cart_id is not None:
                params[basket_field] = cart_id
            resp = await req("POST", surf.item_collection, params)
            if not resp or not (200 <= resp[0] < 300):
                continue
            new_id = _find_key(_parse(resp[1]), ("id",))
            if new_id is None or str(new_id) == str(item_id):
                await update({qty_field: 1})
                continue
            new_url = instantiate_template(surf.item_template, new_id)
            state = None
            for url in (basket_url, new_url):
                if not url:
                    continue
                r = await req("GET", url)
                if r and r[0] == 200:
                    state = _item_state(_parse(r[1]), new_id)
                    if state is not None:
                        break
            persisted = state is not None and state["quantity"] == probe
            if persisted:
                qty_finding(probe, "POST",
                            "add/create (update rejected)", resp, state,
                            True, False)
            await req("DELETE", new_url)

        # Price/total-field tamper: probe even when the item node
        # carries no price -- read back through the nested product
        # price and the basket total in the basket view. A client
        # price the server ignores (Juice Shop) stays silent.
        state = await read_state()
        orig_price = _num((state or {}).get("price", product_price))
        if orig_price and orig_price > 0:
            price_field = (state or {}).get("price_field") or "price"
            base_total = (state or {}).get("basket_total")
            tamper = round(max(0.01, orig_price * 0.01), 2)
            price_verified = False
            for field in (price_field, "total"):
                if price_verified:
                    break
                resp = await update({qty_field: 1, field: tamper})
                after = await read_state()
                total_hit = bool(
                    after and after.get("basket_total") is not None and (
                        after["basket_total"] == tamper or (
                            base_total is not None and abs(
                                after["basket_total"]
                                - (base_total - orig_price + tamper)) < 0.005
                            and after["basket_total"] != base_total)))
                persisted = bool(after and (
                    after.get("price") == tamper or total_hit))
                echoed = bool(resp and 200 <= resp[0] < 300
                              and (_item_state(_parse(resp[1]), item_id)
                                   or {}).get("price") == tamper)
                if persisted or echoed:
                    verified = persisted and fake_silent
                    price_verified = verified
                    findings.append(Finding(
                        severity=Severity.HIGH if verified
                        else Severity.MEDIUM,
                        confidence="VERIFIED" if verified else "POSSIBLE",
                        category="business_logic",
                        title=(f"Client-supplied cart {field} persisted: "
                               f"{path}"),
                        description=(
                            f"Lowering {field} from {orig_price} to "
                            f"{tamper} on the disposable account's own "
                            f"cart item "
                            + ("persisted on follow-up read (item/nested "
                               "price or basket total)."
                               if persisted else
                               "was echoed but not confirmed persisted.")
                            + " No checkout/order/payment was touched."),
                        evidence=(
                            f"Baseline price={orig_price} "
                            f"basket_total={base_total}\n"
                            f"Probe PUT {field}={tamper} -> HTTP "
                            f"{resp[0] if resp else 'none'}; follow-up "
                            f"read price="
                            f"{after.get('price') if after else 'absent'} "
                            f"basket_total="
                            f"{after.get('basket_total') if after else 'absent'}"),
                        url=item_url,
                        remediation="Never accept price/total from the "
                                    "client; price cart items from the "
                                    "server-side catalogue.",
                        metadata={
                            "cwe": "CWE-472",
                            "owasp": "A04:2021 Insecure Design",
                            "check_id": "cart_price_field_persisted",
                            "field": field, "probe_value": tamper,
                            "persisted": persisted,
                            "proof": {
                                "validator": "stateful_cart_differential",
                                "verified_at": datetime.now(
                                    timezone.utc).isoformat(),
                                "request": {"method": "PUT",
                                            "url": item_url,
                                            "verification_type":
                                                "cart_price_persistence"},
                                "response": {"baseline_price": orig_price,
                                             "probe_price": tamper,
                                             "persisted": persisted,
                                             "fake_control_silent":
                                                 fake_silent},
                                "observed_delta": (
                                    f"{field} {orig_price}->{tamper} "
                                    + ("persisted on follow-up read"
                                       if persisted else "echoed only")),
                            },
                        },
                    ))
                await update({qty_field: 1, field: orig_price})
    finally:
        # Always remove our own item; never leave cart state behind.
        try:
            await req("DELETE", item_url)
            gone = await read_state()
            log(f"Stateful cart check cleanup: own item deleted, "
                f"read-back {'absent' if gone is None else 'still present'} "
                f"({req.count} requests)")
        except Exception as exc:  # cleanup best-effort, never mask findings
            log(f"Stateful cart check cleanup failed: {exc}")
    return findings
