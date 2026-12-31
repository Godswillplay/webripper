"""Wave20 lane C: statistical differential core + validator wiring.

Local fixtures only: validator tests mock ``send_request`` with
scripted elapsed times; nothing touches a network.
"""

from __future__ import annotations

import urllib.parse
from unittest.mock import patch

import pytest

from app.diff_stats import (
    Decision,
    DiffConfig,
    SequentialDifferential,
    Verdict,
    analyze_differential,
    analyze_family,
    collect_sequential,
    correct_pvalues,
)
from app.models import Finding, Severity
from app.validation import HTTPResponse, SQLiValidator
from app.validation.cmdi import CommandInjectionValidator

TIMING_CFG = DiffConfig(min_effect=1500.0, min_samples_per_group=4,
                        max_samples_per_group=8)


# ---------------------------------------------------------------------------
# Core verdicts
# ---------------------------------------------------------------------------

def test_clean_separation_supports():
    result = analyze_differential([28, 30, 32, 31], [2050, 2100, 2080, 2120],
                                  TIMING_CFG)
    assert result.verdict is Verdict.SUPPORTS
    assert result.median_diff == pytest.approx(2059.5)
    assert result.cliffs_delta == 1.0
    assert result.p_value == pytest.approx(1 / 70)
    assert result.ci_low > 1500.0
    assert result.control_stable


def test_noisy_baseline_trap_abstains():
    # Alternating fast/slow controls with consistently slow probes:
    # a threshold-only check verifies this; the core must not.
    result = analyze_differential([30, 2400, 40, 2600],
                                  [2100, 2150, 2050, 2200], TIMING_CFG)
    assert result.verdict is Verdict.ABSTAIN
    assert not result.control_stable
    assert "unstable_controls" in result.reasons


def test_insufficient_samples_abstain_despite_separation():
    result = analyze_differential([30, 31], [2100, 2200],
                                  DiffConfig(min_effect=1500.0))
    assert result.verdict is Verdict.ABSTAIN
    assert "insufficient_samples" in result.reasons


def test_stable_no_effect_is_futility_not_abstain():
    result = analyze_differential([100, 105, 98, 102, 101],
                                  [103, 99, 104, 100, 102], TIMING_CFG)
    assert result.verdict is Verdict.NO_EFFECT
    assert result.control_stable


def test_effect_below_minimum_does_not_support():
    # Real but tiny shift: statistically clean, below the caller's
    # minimum effect of interest.
    cfg = DiffConfig(min_effect=1500.0, min_samples_per_group=4)
    result = analyze_differential([100, 101, 99, 100],
                                  [400, 401, 399, 400], cfg)
    assert result.verdict is not Verdict.SUPPORTS


def test_less_direction():
    cfg = DiffConfig(min_effect=50.0, direction="less",
                     min_samples_per_group=4)
    result = analyze_differential([500, 510, 495, 505],
                                  [100, 105, 98, 102], cfg)
    assert result.verdict is Verdict.SUPPORTS
    wrong = analyze_differential([100, 105, 98, 102],
                                 [500, 510, 495, 505], cfg)
    assert wrong.verdict is not Verdict.SUPPORTS


def test_deterministic_including_monte_carlo_path():
    # 16 vs 16 forces Monte-Carlo permutation + bootstrap; seeded
    # RNG must make repeated runs byte-identical.
    cfg = DiffConfig(min_effect=10.0, min_samples_per_group=4,
                     max_samples_per_group=16)
    baseline = [100 + (i % 7) for i in range(16)]
    probe = [130 + (i % 5) for i in range(16)]
    first = analyze_differential(baseline, probe, cfg).to_dict()
    second = analyze_differential(baseline, probe, cfg).to_dict()
    assert first == second
    assert first["verdict"] == "supports"


def test_bounded_and_nonfinite_inputs():
    cfg = DiffConfig(min_effect=1.0, max_samples_per_group=8)
    result = analyze_differential([1.0] * 100 + [float("nan"), "x"],
                                  [5.0] * 100, cfg)
    assert result.n_baseline == 8
    assert result.n_probe == 8
    assert result.truncated
    assert result.dropped_nonfinite == 2


def test_config_hard_caps():
    with pytest.raises(ValueError):
        DiffConfig(max_samples_per_group=10_000)
    with pytest.raises(ValueError):
        DiffConfig(bootstrap_resamples=10_000_000)
    with pytest.raises(ValueError):
        DiffConfig(direction="sideways")
    with pytest.raises(ValueError):
        SequentialDifferential(TIMING_CFG, max_rounds=10_000)


# ---------------------------------------------------------------------------
# Multiple-comparison correction
# ---------------------------------------------------------------------------

def test_correct_pvalues_known_values():
    assert correct_pvalues([0.01, 0.04, 0.03], "bonferroni") == \
        pytest.approx([0.03, 0.12, 0.09])
    assert correct_pvalues([0.01, 0.04, 0.03], "holm") == \
        pytest.approx([0.03, 0.06, 0.06])
    assert correct_pvalues([0.01, 0.04, 0.03], "bh") == \
        pytest.approx([0.03, 0.04, 0.04])
    assert correct_pvalues([], "holm") == []


def test_family_correction_can_flip_marginal_support():
    case = ([30, 31, 29, 30], [2100, 2110, 2090, 2105])
    single = analyze_differential(*case, TIMING_CFG)
    assert single.verdict is Verdict.SUPPORTS
    family = analyze_family([case] * 5, TIMING_CFG)
    # Holm: 5 * 1/70 = 0.071 > alpha, so none may support.
    assert all(r.verdict is Verdict.ABSTAIN for r in family)
    assert family[0].adjusted_p_value == pytest.approx(5 / 70)


# ---------------------------------------------------------------------------
# Sequential sampling
# ---------------------------------------------------------------------------

def test_sequential_early_support_stops_sampling():
    calls = {"baseline": 0, "probe": 0}

    def baseline_fn():
        calls["baseline"] += 1
        return 30.0

    def probe_fn():
        calls["probe"] += 1
        return 2100.0

    seq = collect_sequential(baseline_fn, probe_fn, TIMING_CFG,
                             max_rounds=6, initial_pairs=[(30.0, 2100.0)])
    assert seq.decision is Decision.SUPPORT
    assert seq.rounds == 4  # stopped at min_samples, not the budget
    assert calls == {"baseline": 3, "probe": 3}
    # Alpha was spent across the planned looks, not reused per look.
    assert seq.alpha_per_look == pytest.approx(0.05 / 3)


def test_sequential_comparisons_delay_support():
    # Same clean data, but five hypotheses in the family: support
    # must wait for enough rounds to survive the correction.
    seq = collect_sequential(lambda: 30.0, lambda: 2100.0, TIMING_CFG,
                             max_rounds=6, comparisons=5,
                             initial_pairs=[(30.0, 2100.0)])
    assert seq.decision is Decision.SUPPORT
    assert seq.rounds == 6


def test_sequential_unstable_controls_stop_early():
    baselines = iter([2400.0, 30.0, 2600.0, 40.0, 2500.0])
    seq = collect_sequential(lambda: next(baselines), lambda: 2100.0,
                             TIMING_CFG, max_rounds=6,
                             initial_pairs=[(30.0, 2100.0)])
    assert seq.decision is Decision.ABSTAIN
    assert seq.rounds < 6
    assert not seq.result.control_stable


def test_sequential_futility_and_budget_abstain():
    futile = collect_sequential(lambda: 100.0, lambda: 102.0, TIMING_CFG,
                                max_rounds=6)
    assert futile.decision is Decision.FUTILITY
    assert futile.rounds == 4

    # Overlapping but not futile: budget exhausts undecided -> abstain.
    probes = iter([2100.0, 40.0, 2050.0, 35.0, 2150.0])
    undecided = collect_sequential(lambda: 100.0, lambda: next(probes),
                                   TIMING_CFG, max_rounds=5)
    assert undecided.decision is Decision.ABSTAIN
    assert undecided.rounds == 5


def test_sequential_failed_sample_never_supports():
    seq = collect_sequential(lambda: 30.0, lambda: None, TIMING_CFG,
                             max_rounds=6,
                             initial_pairs=[(30.0, 2100.0)] * 3)
    assert seq.decision is Decision.ABSTAIN

    def boom():
        raise ConnectionError("down")

    seq = collect_sequential(boom, lambda: 2100.0, TIMING_CFG,
                             max_rounds=6)
    assert seq.decision is Decision.ABSTAIN
    assert seq.rounds == 0


# ---------------------------------------------------------------------------
# SQLi timing validator wiring (mocked transport)
# ---------------------------------------------------------------------------

def _sqli_finding():
    return Finding(
        severity=Severity.HIGH, category="vulns",
        title="Blind SQLi in user_id",
        description="Time-based blind SQL injection",
        url="http://127.0.0.1/profile?user_id=42",
        confidence="LIKELY", metadata={"parameter": "user_id"})


def test_sqli_timing_verifies_with_statistical_support():
    validator = SQLiValidator()
    sleep_calls = []

    def mock_send(url, method="GET", timeout=None, **kwargs):
        if "SLEEP" in url or "WAITFOR" in url or "pg_sleep" in url:
            sleep_calls.append(url)
            return HTTPResponse(status=200, body="Profile data",
                                elapsed_ms=2100.0)
        return HTTPResponse(status=200, body="Profile data",
                            elapsed_ms=30.0)

    with patch.object(validator, "send_request", side_effect=mock_send):
        validated = validator.validate(_sqli_finding())

    assert validated.confidence == "VERIFIED"
    stats = validated.metadata["proof"]["extra"]["diff_stats"]
    assert stats["decision"] == "support"
    assert stats["verdict"] == "supports"
    assert stats["rounds"] == 4
    # Bounded: gate probe + 3 confirmation probes, no more.
    assert len(sleep_calls) == 4


def test_sqli_timing_noisy_baseline_trap_does_not_verify():
    validator = SQLiValidator()
    state = {"non_sleep": 0}

    def mock_send(url, method="GET", timeout=None, **kwargs):
        if "SLEEP" in url or "WAITFOR" in url or "pg_sleep" in url:
            return HTTPResponse(status=200, body="Profile data",
                                elapsed_ms=2100.0)
        state["non_sleep"] += 1
        # Controls alternate fast / slower-than-probe: the endpoint
        # is simply unstable, whatever the probe does.
        elapsed = 30.0 if state["non_sleep"] % 2 else 2400.0
        return HTTPResponse(status=200, body="Profile data",
                            elapsed_ms=elapsed)

    with patch.object(validator, "send_request", side_effect=mock_send):
        validated = validator.validate(_sqli_finding())

    assert validated.confidence != "VERIFIED"
    assert validated.metadata["diff_stats_timing"]["decision"] == "abstain"


def test_sqli_timing_single_hiccup_does_not_verify():
    validator = SQLiValidator()
    state = {"sleep": 0}

    def mock_send(url, method="GET", timeout=None, **kwargs):
        if "SLEEP" in url or "WAITFOR" in url or "pg_sleep" in url:
            state["sleep"] += 1
            # First probe crosses the old threshold (hiccup); the
            # sleep never fires again.
            elapsed = 2100.0 if state["sleep"] == 1 else 40.0
            return HTTPResponse(status=200, body="Profile data",
                                elapsed_ms=elapsed)
        return HTTPResponse(status=200, body="Profile data",
                            elapsed_ms=30.0)

    with patch.object(validator, "send_request", side_effect=mock_send):
        validated = validator.validate(_sqli_finding())

    assert validated.confidence != "VERIFIED"
    assert validated.metadata["diff_stats_timing"]["decision"] in (
        "abstain", "futility")


# ---------------------------------------------------------------------------
# CMDi time validator wiring (mocked transport)
# ---------------------------------------------------------------------------

def _cmdi_finding():
    return Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="Command Injection: cmd @ /ping",
        description="Time differential candidate",
        url="http://127.0.0.1/ping?cmd=127.0.0.1",
        confidence="LIKELY",
        metadata={"vuln_type": "Command Injection", "parameter": "cmd",
                  "original": "127.0.0.1", "cmdi_style": "time",
                  "method": "GET", "content_type": "query"})


def _cmdi_mock(control_elapsed):
    """control_elapsed(call_index) -> ms for zero-delay controls."""
    state = {"control": 0, "sleep": 0}

    def mock_send(url, method="GET", **kwargs):
        value = urllib.parse.parse_qs(
            urllib.parse.urlparse(url).query).get("cmd", [""])[0]
        if "sleep 3" in value:
            state["sleep"] += 1
            elapsed = 3100.0
        elif "sleep 0" in value:
            state["control"] += 1
            elapsed = control_elapsed(state["control"])
        else:
            elapsed = 100.0
        return HTTPResponse(status=200, body="ok", elapsed_ms=elapsed,
                            url=url)

    return mock_send, state


def test_cmdi_time_verifies_with_statistical_support():
    validator = CommandInjectionValidator()
    mock_send, state = _cmdi_mock(lambda _i: 110.0)
    with patch.object(validator, "send_request", side_effect=mock_send):
        validated = validator.validate(_cmdi_finding())

    assert validated.confidence == "VERIFIED"
    stats = validated.metadata["proof"]["extra"]["diff_stats"]
    assert stats["decision"] == "support"
    assert stats["rounds"] == 4
    # Bounded: 2 gate probes + 2 confirmation probes.
    assert state["sleep"] == 4


def test_cmdi_time_unstable_control_trap_does_not_verify():
    validator = CommandInjectionValidator()
    # Gate control is fast; confirmation controls turn slower than
    # the sleep probe -- the endpoint, not the payload, is slow.
    mock_send, _state = _cmdi_mock(
        lambda i: 110.0 if i == 1 else 3400.0)
    with patch.object(validator, "send_request", side_effect=mock_send):
        validated = validator.validate(_cmdi_finding())

    assert validated.confidence != "VERIFIED"
    assert validated.metadata["diff_stats_timing"]["decision"] == "abstain"
    assert not validated.metadata["diff_stats_timing"]["control_stable"]
