"""Wave 42 fix lane: VAmPI CF regression + WebGoat lesson funding.

Integration (69d5da6) flags:
1. VAmPI manufacture abstained: captured surface modelled only
   synthesized/inferred resources (POST /books/v1 inferred, generic
   carrier fields), so the payload lacked the schema's required
   id-param field + secret carrier and create answered 400; a bogus
   /users/v1 account-collection resource also modelled (405).
   Synthesized payloads must carry the descriptive id-param field
   (slug) and a secret canary candidate, a synthesized secret name
   must not count as declared-private evidence for the public
   guard, and versioned account collections are not resources.
2. WebGoat lesson cell was "funded" at price 7 (identity-swap tree
   expected) while execution takes the seeded route (worst 33) and
   identity manufacture burned 11/24, so the decisive cell starved.
   The lesson cell must price the seeded worst case, identity
   manufacture must price first-identity discovery + recipe reuse,
   and manufacture allowance must never spend the reserve.
"""
from __future__ import annotations

from app.counterfactual_auto import (
    Operation,
    _build_model,
    _cell_plan,
    _object_payload,
    _public_resource_guard,
    discover_universe,
    run_counterfactual_auto,
)
from app.counterfactual_lesson import infer_lesson_model
from tests.test_wave11_counterfactual_lesson import recon, settings
from tests.test_wave12_counterfactual_lesson_session import (
    SeededLessonAPI,
    lesson_exp,
)

BASE = "http://127.0.0.1:5042"


def _vampi_like_ops():
    from app.counterfactual_auto import Field
    return [
        Operation(method="POST", path="/users/v1/register",
                  body_fields=[Field("username"), Field("password"),
                               Field("email")],
                  sources=["endpoints"]),
        Operation(method="POST", path="/users/v1/login",
                  body_fields=[Field("username"), Field("password")],
                  sources=["endpoints"]),
        Operation(method="GET", path="/books/v1", sources=["endpoints"]),
        Operation(method="GET", path="/books/v1/{book_title}",
                  sources=["endpoints"]),
        Operation(method="GET", path="/users/v1", sources=["endpoints"]),
        Operation(method="GET", path="/users/v1/{username}",
                  sources=["endpoints"]),
        Operation(method="DELETE", path="/users/v1/{username}",
                  sources=["endpoints"]),
    ]


def test_synthesized_payload_carries_id_param_and_secret():
    model = _build_model(BASE, _vampi_like_ops(), ["endpoints"])
    usable = [r for r in model.resources if r.usable]
    # Versioned account collection is not an owned-object resource.
    assert [r.collection for r in usable] == ["/books/v1"]
    resource = usable[0]
    assert resource.id_field == "book_title"
    payload = _object_payload(resource, "wrslug123", "WRCANARY123")
    assert payload["book_title"] == "wrslug123"
    assert payload["secret"] == "WRCANARY123"


class _GuardRunner:
    def __init__(self, body):
        self.sent = 0
        self.body = body

    def send(self, purpose, actor, method, url, headers, **kw):
        self.sent += 1
        return 200, self.body, {}, ""


def test_synthesized_secret_is_not_declared_private_evidence():
    model = _build_model(BASE, _vampi_like_ops(), ["endpoints"])
    resource = [r for r in model.resources if r.usable][0]
    assert resource.canary_field == "secret"
    runner = _GuardRunner("public listing WRCANARY123")
    exp = _public_resource_guard(
        runner, model, resource,
        {"object_id": "wrslug123", "canary": "WRCANARY123"})
    # Our guessed field name cannot prove the resource was declared
    # private: anon-readable synthesized canary abstains (public
    # guard intact), it does not fall through to confirmation.
    assert exp is not None
    assert exp["outcome"] == "inconclusive"
    assert "public-by-design" in exp["reason"]


def test_lesson_cell_prices_seeded_worst_case():
    model = discover_universe(recon(), settings())
    lesson = infer_lesson_model(model)
    assert lesson is not None and lesson.lesson_login_path
    cells = _cell_plan(model, [], None, lesson)
    assert len(cells) == 1
    cell = cells[0]
    assert cell["kind"] == "lesson-profile" and cell["mandatory"]
    # Seeded route worst case (priming + lesson login + bounded
    # neighbour search + controls), not the ~7 tree expectation.
    assert cell["price"] >= 33, cell
    assert cell.get("decisive_price", cell["price"]) >= 33, cell


def test_lesson_decisive_cell_funded_at_default_budget():
    api = SeededLessonAPI("seeded-vuln")
    result = run_counterfactual_auto(
        recon(), settings(counterfactual_budget=24), transport=api)
    summary = result["summary"]
    exp = lesson_exp(result)
    allocation = [c for c in summary["allocation"]
                  if c["kind"] == "lesson-profile"]
    assert allocation and allocation[0]["funded"], summary
    # Cap scaled to identity discovery + seeded worst case; the
    # decisive cell actually ran to a verdict, not budget abstention.
    assert summary["budget"] > 24
    assert summary["requests_sent"] <= summary["budget"]
    assert exp["outcome"] == "confirmed", exp
    assert "budget exhausted" not in exp["reason"]
    # Manufacture never spent past its allowance / into the reserve.
    for record in summary["budget_plan"]["manufacture"]:
        assert record["spent"] <= record["allowance"], record
