"""Wave 56 VOI planner: pricing, Bayesian update, stop rule, integration."""

from types import SimpleNamespace

from app.hypothesis import Hypothesis, IntentPlanner
from app.models import RipperSettings
from app.voi_planner import CLASS_PRIORS, VOIPlanner


def hyp(family="idor", scanner="bola", priority=75.0, cost=6,
        endpoint="http://t.test/users/1", param="id", state="pending"):
    h = Hypothesis(hyp_id="", endpoint=endpoint, method="GET",
                   check_family=family, scanner=scanner,
                   title=f"{family} check", priority=priority,
                   estimated_requests=cost, param=param)
    h.state = state
    return h


# -- pricing ------------------------------------------------------------------

def test_cheap_likely_beats_expensive_unlikely_at_equal_priority():
    voi = VOIPlanner()
    cors = hyp("cors", "cors", priority=75.0, cost=4)      # prior .20
    sqli = hyp("sqli", "vulns", priority=75.0, cost=10)    # prior .07
    ranked = voi.rank([sqli, cors])
    assert ranked[0].family == "cors"
    assert ranked[0].voi_per_request > ranked[1].voi_per_request


def test_priority_shifts_probability_in_log_odds():
    voi = VOIPlanner()
    weak = voi.price_one(hyp(priority=35.0))
    neutral = voi.price_one(hyp(priority=75.0))
    strong = voi.price_one(hyp(priority=115.0))
    assert weak.probability < neutral.probability < strong.probability
    # Neutral priority reproduces the class prior.
    assert abs(neutral.probability - CLASS_PRIORS["idor"][0]) < 1e-9
    assert 0.005 <= weak.probability and strong.probability <= 0.85


def test_expected_requests_include_control_cost_only_on_confirm():
    voi = VOIPlanner(control_cost=2.0)
    priced = voi.price_one(hyp(cost=6))
    assert priced.expected_requests == 6 + priced.probability * 2.0
    assert priced.expected_verified == priced.probability * priced.value
    assert priced.voi_per_request == \
        priced.expected_verified / priced.expected_requests


def test_unknown_family_gets_default_prior():
    priced = VOIPlanner().price_one(hyp("no-such-family", "vulns"))
    assert 0.0 < priced.probability < 1.0


# -- Bayesian update ------------------------------------------------------------

def test_confirm_raises_and_refute_lowers_posterior():
    voi = VOIPlanner()
    _, _, before = voi.posterior("idor")
    voi.observe("idor", "confirmed")
    _, _, after_confirm = voi.posterior("idor")
    assert after_confirm > before
    for _ in range(5):
        voi.observe("idor", "refuted")
    _, _, after_refutes = voi.posterior("idor")
    assert after_refutes < before
    # Learning is per-family: an untouched family keeps its prior.
    assert abs(voi.posterior("sqli")[2] - CLASS_PRIORS["sqli"][0]) < 1e-9


def test_inconclusive_and_skipped_carry_no_information():
    voi = VOIPlanner()
    before = voi.posterior("idor")
    voi.observe("idor", "inconclusive")
    voi.observe("idor", "skipped")
    assert voi.posterior("idor") == before
    assert voi.observations == 0


def test_refutes_sink_family_in_ranking():
    voi = VOIPlanner()
    hyps = [hyp("idor", "bola", cost=6), hyp("cors", "cors", cost=4)]
    assert voi.rank(hyps)[0].family in ("idor", "cors")
    for _ in range(20):
        voi.observe("idor", "refuted")
    assert voi.rank(hyps)[0].family == "cors"
    # ...and confirms raise it back.
    for _ in range(20):
        voi.observe("idor", "confirmed")
    assert voi.rank(hyps)[0].family == "idor"


# -- selection / stopping -------------------------------------------------------

def test_select_respects_budget_and_prefers_density():
    voi = VOIPlanner(budget_requests=10)
    hyps = [hyp("sqli", "vulns", cost=10, endpoint="http://t.test/a"),
            hyp("cors", "cors", cost=4, endpoint="http://t.test/b"),
            hyp("secrets", "secrets", cost=1, endpoint="http://t.test/c")]
    selected, skipped = voi.select(hyps)
    spent = sum(ph.expected_requests for ph in selected)
    assert spent <= 10
    assert {ph.family for ph in selected} >= {"cors", "secrets"}


def test_select_stops_below_threshold():
    voi = VOIPlanner(threshold=0.05)  # very demanding floor
    selected, skipped = voi.select([hyp("sqli", "vulns", cost=10)])
    assert selected == []
    assert skipped[0][1] == "voi marginal below threshold"


def test_should_stop_reasons():
    voi = VOIPlanner(budget_requests=100, threshold=0.0015)
    assert voi.should_stop([hyp()]) is None
    assert voi.should_stop([hyp()], spent_requests=100) == \
        "request budget exhausted"
    assert voi.should_stop([]) == "no pending hypotheses"
    strict = VOIPlanner(threshold=1.0)
    assert strict.should_stop([hyp()]) == "voi marginal below threshold"


def test_scanner_scores_are_value_density():
    voi = VOIPlanner()
    scores = voi.scanner_scores([
        hyp("cors", "cors", cost=4), hyp("sqli", "vulns", cost=10)])
    assert scores["cors"] > scores["vulns"] > 0


# -- IntentPlanner integration ----------------------------------------------------

def _planner(**kw):
    settings = RipperSettings()
    for k, v in kw.items():
        setattr(settings, k, v)
    return IntentPlanner(settings=settings)


def test_voi_off_by_default_and_behaviour_unchanged():
    planner = _planner()
    assert planner.voi is None and planner.voi_enabled is False
    assert planner.ledger.budget["voi"] is None


def test_voi_orders_scanners_by_density_not_priority():
    planner = _planner(voi_planner_enabled=True)
    # vulns has the higher static priority, cors the better price.
    planner.ledger.add(hyp("sqli", "vulns", priority=95.0, cost=10,
                           endpoint="http://t.test/search"))
    planner.ledger.add(hyp("cors", "cors", priority=80.0, cost=4,
                           endpoint="http://t.test/api"))
    scanners = [SimpleNamespace(name="vulns"), SimpleNamespace(name="cors")]
    assert [s.name for s in planner.order_scanners(scanners)] == \
        ["cors", "vulns"]
    # Baseline (VOI off) keeps priority order.
    base = _planner()
    base.ledger.add(hyp("sqli", "vulns", priority=95.0, cost=10,
                        endpoint="http://t.test/search"))
    base.ledger.add(hyp("cors", "cors", priority=80.0, cost=4,
                        endpoint="http://t.test/api"))
    assert [s.name for s in base.order_scanners(scanners)] == \
        ["vulns", "cors"]


def test_voi_apply_budgets_threshold_skip_and_revive():
    planner = _planner(voi_planner_enabled=True,
                       voi_marginal_threshold=0.05)
    planner.ledger.add(hyp("sqli", "vulns", cost=10,
                           endpoint="http://t.test/search"))
    planner.apply_budgets()
    (h,) = planner.ledger.hypotheses
    assert h.state == "skipped"
    assert h.outcome_reason == "voi marginal below threshold"
    # Posterior rises (family starts confirming) -> next round revives it.
    for _ in range(30):
        planner.voi.observe("sqli", "confirmed")
    planner.apply_budgets()
    assert h.state == "pending"


def test_voi_apply_budgets_selects_density_first_under_budget():
    planner = _planner(voi_planner_enabled=True,
                       hypothesis_request_budget=5)
    planner.request_budget = 5
    planner.ledger.add(hyp("sqli", "vulns", priority=99.0, cost=10,
                           endpoint="http://t.test/search"))
    planner.ledger.add(hyp("cors", "cors", priority=70.0, cost=4,
                           endpoint="http://t.test/api"))
    planner.apply_budgets()
    states = {h.check_family: h.state for h in planner.ledger.hypotheses}
    assert states["cors"] == "pending"     # fits, best density
    assert states["sqli"] == "skipped"     # does not fit remaining budget


def test_resolve_feeds_posterior_exactly_once():
    planner = _planner(voi_planner_enabled=True)
    h = planner.ledger.add(hyp("idor", "bola"))
    h.state = "confirmed"
    recon = SimpleNamespace(scan_results=[], all_anomalies=[])
    planner.resolve(recon)
    planner.resolve(recon)  # repeated resolve must not double-count
    assert planner.voi.observations == 1
    assert planner.voi.posterior("idor")[2] > CLASS_PRIORS["idor"][0]
    assert planner.ledger.budget["voi"]["observations"] == 1


def test_dispatch_voi_order_spends_lane_budget_on_best_value():
    from app.specialists import SpecialistOrchestrator
    # injection lane budget 10: one expensive low-prior sqli (priority
    # 99, cost 10) vs two cheaper ssrf/traversal checks.
    def build():
        settings = RipperSettings()
        settings.specialist_lane_budgets = "injection=10"
        orch = SpecialistOrchestrator(settings=settings)
        hyps = [
            hyp("sqli", "vulns", priority=99.0, cost=10,
                endpoint="http://t.test/search"),
            hyp("ssrf", "vulns", priority=80.0, cost=4,
                endpoint="http://t.test/fetch"),
            hyp("path-traversal", "vulns", priority=78.0, cost=8,
                endpoint="http://t.test/file"),
        ]
        for i, h in enumerate(hyps, 1):
            h.hyp_id = f"hyp-{i:04d}"
        return orch, hyps

    orch, hyps = build()
    orch.dispatch(hyps, target_url="http://t.test")
    base_assigned = {h.check_family for h in hyps if h.state != "skipped"}
    assert base_assigned == {"sqli"}  # priority order eats the budget

    orch, hyps = build()
    orch.dispatch(hyps, target_url="http://t.test",
                  voi_planner=VOIPlanner())
    voi_assigned = {h.check_family for h in hyps if h.state != "skipped"}
    assert "ssrf" in voi_assigned and len(voi_assigned) >= 1
    assert voi_assigned != base_assigned


def test_voi_state_persistence_and_clamping(tmp_path):
    import pytest
    p1 = VOIPlanner()
    p1.observe("sqli", "confirmed")
    p1.observe("sqli", "confirmed")
    p1.observe("xss", "refuted")
    state_file = tmp_path / "voi_state.json"
    p1.save_state(str(state_file))

    p2 = VOIPlanner()
    assert p2.load_state(str(state_file)) == 2
    assert p2.posterior("sqli") == pytest.approx(p1.posterior("sqli"))
    assert p2.posterior("xss") == pytest.approx(p1.posterior("xss"))
    assert p2.observations == 3

    # Corrupt/invalid entries are ignored and huge pseudo-counts are clamped.
    p3 = VOIPlanner()
    loaded = p3.import_state({
        "families": {
            "bad_neg": {"alpha": -1.0, "beta": 2.0},
            "bad_nan": {"alpha": float("nan"), "beta": 1.0},
            "huge": {"alpha": 10000.0, "beta": 10000.0, "confirmed": 50, "refuted": 50},
        }
    }, max_pseudo_count=100.0)
    assert loaded == 1
    a, b, mean = p3.posterior("huge")
    assert abs((a + b) - 100.0) < 1e-6
    assert abs(mean - 0.5) < 1e-6
    assert p3.load_state(str(tmp_path / "missing.json")) == 0
