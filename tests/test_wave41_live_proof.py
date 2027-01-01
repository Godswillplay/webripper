"""Wave 41 live-proof era: fieldless JS-derived surface modelling.

Live Juice Shop rerun: counterfactual auto-discovery abstained with
274 operations modelled -- POST /api/Users (register) and complete
create/read/delete resources (/api/Addresss, /api/BasketItems) were
all discovered without body fields, so no register and no canary
carrier could be modelled.  Synthesized shape-based fallbacks must
model both; twin calibration still abstains if the guess is wrong.
"""
from __future__ import annotations

from app.counterfactual_auto import Operation, _build_model, _object_payload

BASE = "http://127.0.0.1:3041"


def _juice_like_ops():
    return [
        Operation(method="POST", path="/api/Users",
                  sources=["spa-catalog", "live-js"]),
        Operation(method="POST", path="/rest/user/login",
                  sources=["spa-catalog", "live-js"]),
        Operation(method="GET", path="/rest/user/whoami",
                  sources=["endpoints"]),
        Operation(method="POST", path="/api/Addresss",
                  sources=["live-js"]),
        Operation(method="GET", path="/api/Addresss",
                  sources=["endpoints"]),
        Operation(method="GET", path="/api/Addresss/{id}",
                  sources=["endpoints"]),
        Operation(method="PUT", path="/api/Addresss/{id}",
                  sources=["live-js"]),
        Operation(method="DELETE", path="/api/Addresss/{id}",
                  sources=["endpoints"]),
    ]


def test_fieldless_account_create_beside_login_is_register():
    model = _build_model(BASE, _juice_like_ops(), ["live-js"])
    assert model.register is not None
    assert model.register.path == "/api/Users"
    assert "synthesized-register" in model.register.sources
    assert model.login is not None
    assert model.login.path == "/rest/user/login"


def test_fieldless_complete_resource_gets_synthesized_canary():
    model = _build_model(BASE, _juice_like_ops(), ["live-js"])
    usable = [r for r in model.resources if r.usable]
    assert [r.collection for r in usable] == ["/api/Addresss"]
    resource = usable[0]
    assert resource.canary_field
    assert any("synthesized canary" in reason
               for reason in resource.reasons)
    payload = _object_payload(resource, "wrslug", "WRCANARY123")
    # Every conventional carrier carries the canary; fillers present.
    for name in ("comment", "fullName", "streetAddress", "city",
                 "country"):
        assert payload[name] == "WRCANARY123"
    assert payload["rating"] == 1
    assert "zipCode" in payload


def test_no_register_synthesis_without_login():
    ops = [op for op in _juice_like_ops()
           if op.path != "/rest/user/login"]
    model = _build_model(BASE, ops, ["live-js"])
    assert model.register is None


def test_rest_sibling_inference_recovers_lost_create_and_read():
    # Juice run-3 shape: list + item delete kept, create + item read
    # lost by bundle discovery.
    ops = [
        Operation(method="POST", path="/api/Users", sources=["live-js"]),
        Operation(method="POST", path="/rest/user/login",
                  sources=["live-js"]),
        Operation(method="GET", path="/api/Feedbacks",
                  sources=["endpoints"]),
        Operation(method="DELETE", path="/api/Feedbacks/{id}",
                  sources=["endpoints"]),
        Operation(method="GET", path="/api/Addresss",
                  sources=["endpoints"]),
        Operation(method="GET", path="/api/Addresss/{id}",
                  sources=["endpoints"]),
        Operation(method="DELETE", path="/api/Addresss/{id}",
                  sources=["endpoints"]),
    ]
    model = _build_model(BASE, ops, ["live-js"])
    usable = {r.collection for r in model.resources if r.usable}
    assert usable == {"/api/Feedbacks", "/api/Addresss"}
    keys = {(op.method, op.path) for op in model.operations}
    assert ("POST", "/api/Addresss") in keys
    assert ("POST", "/api/Feedbacks") in keys
    assert ("GET", "/api/Feedbacks/{id}") in keys


def test_real_fields_preferred_over_synthesized():
    from app.counterfactual_auto import Field
    ops = _juice_like_ops()
    for op in ops:
        if op.path == "/api/Addresss" and op.method == "POST":
            op.body_fields = [Field(name="secret_note")]
    model = _build_model(BASE, ops, ["live-js"])
    resource = [r for r in model.resources
                if r.collection == "/api/Addresss"][0]
    assert resource.canary_field == "secret_note"
    assert resource.score > 3.0
