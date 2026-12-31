"""Statistical differential core for scanners and validators.

Many WebRipper checks are differentials: a baseline/control sample set
versus a probe sample set (response times for sleep payloads, lengths,
counts, scores).  Historically those sites compared one baseline value
against one or two probe values with a fixed threshold, which is exactly
how a noisy endpoint manufactures a false VERIFIED.

This module is the reusable decision layer for such sites.  It answers
one question -- "do these two sample sets support a real effect in the
expected direction?" -- with three possible answers:

* ``SUPPORTS``   -- effect size, rank test, and bootstrap CI all agree.
* ``NO_EFFECT``  -- controls are stable and the CI rules out an effect
  as large as the caller cares about (futility).
* ``ABSTAIN``    -- anything else: too few samples, unstable controls,
  overlapping distributions, or an effect that is present but not
  decisive.  Abstaining is the safe answer; callers must treat it as
  "not proven", never as proof.

Design rails, in line with the proof discipline elsewhere in WebRipper:

* Statistics can only *support* or *downgrade/abstain*.  A SUPPORTS
  verdict is never by itself a VERIFIED finding; callers keep their
  existing proof gates (thresholds, controls, canaries) and require
  SUPPORTS *in addition*.
* Deterministic: bootstrap and Monte-Carlo permutation use a seeded
  RNG from the config, so identical inputs give identical verdicts.
* Bounded: sample counts, bootstrap resamples, and permutation work
  are hard-capped; oversized inputs are truncated and flagged.
* Multiple comparisons are corrected (Holm by default for a family,
  Bonferroni-equivalent for a single hypothesis among ``comparisons``
  attempted), and sequential looks spend alpha by Bonferroni across
  the planned looks, so "keep sampling until it passes" cannot inflate
  the false-positive rate.

No third-party dependencies; pure stdlib.
"""

from __future__ import annotations

import itertools
import math
import random
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# Hard ceilings: no config may exceed these, whatever a caller asks for.
HARD_MAX_SAMPLES_PER_GROUP = 64
HARD_MAX_BOOTSTRAP = 10_000
HARD_MAX_PERMUTATIONS = 20_000
HARD_MAX_ROUNDS = 32
_EXACT_PERMUTATION_LIMIT = 60_000  # combinations enumerated exactly


class Verdict(str, Enum):
    SUPPORTS = "supports"
    NO_EFFECT = "no_effect"
    ABSTAIN = "abstain"


class Decision(str, Enum):
    """Sequential-sampling decision after a round."""

    CONTINUE = "continue"
    SUPPORT = "support"
    FUTILITY = "futility"
    ABSTAIN = "abstain"


@dataclass(frozen=True)
class DiffConfig:
    """Decision parameters for one differential.

    ``min_effect`` is in the samples' own units (ms, seconds, bytes):
    the smallest median shift worth calling real.  ``direction`` is the
    expected probe-vs-baseline shift: ``"greater"``, ``"less"``, or
    ``"two-sided"``.
    """

    alpha: float = 0.05
    min_effect: float = 0.0
    direction: str = "greater"
    min_samples_per_group: int = 3
    max_samples_per_group: int = 16
    min_cliffs_delta: float = 0.5
    max_control_robust_cv: float = 0.75
    ci_level: float = 0.95
    bootstrap_resamples: int = 2_000
    permutations: int = 10_000
    seed: int = 20270101

    def __post_init__(self) -> None:
        if not 0.0 < self.alpha < 1.0:
            raise ValueError("alpha must be in (0, 1)")
        if self.min_effect < 0:
            raise ValueError("min_effect must be >= 0")
        if self.direction not in ("greater", "less", "two-sided"):
            raise ValueError(f"unknown direction {self.direction!r}")
        if self.min_samples_per_group < 2:
            raise ValueError("min_samples_per_group must be >= 2")
        if not self.min_samples_per_group <= self.max_samples_per_group:
            raise ValueError("max_samples_per_group < min_samples_per_group")
        if self.max_samples_per_group > HARD_MAX_SAMPLES_PER_GROUP:
            raise ValueError(
                f"max_samples_per_group exceeds hard cap "
                f"{HARD_MAX_SAMPLES_PER_GROUP}")
        if not 0.0 <= self.min_cliffs_delta <= 1.0:
            raise ValueError("min_cliffs_delta must be in [0, 1]")
        if self.max_control_robust_cv <= 0:
            raise ValueError("max_control_robust_cv must be > 0")
        if not 0.5 < self.ci_level < 1.0:
            raise ValueError("ci_level must be in (0.5, 1)")
        if not 100 <= self.bootstrap_resamples <= HARD_MAX_BOOTSTRAP:
            raise ValueError(
                f"bootstrap_resamples must be in [100, {HARD_MAX_BOOTSTRAP}]")
        if not 100 <= self.permutations <= HARD_MAX_PERMUTATIONS:
            raise ValueError(
                f"permutations must be in [100, {HARD_MAX_PERMUTATIONS}]")


@dataclass(frozen=True)
class DiffResult:
    verdict: Verdict
    reasons: Tuple[str, ...]
    n_baseline: int
    n_probe: int
    baseline_median: float
    probe_median: float
    median_diff: float            # probe - baseline
    hodges_lehmann_diff: float    # median of pairwise probe-baseline
    cliffs_delta: float           # P(probe>base) - P(probe<base)
    mann_whitney_u: float         # U for the probe group
    p_value: float                # raw, directional
    adjusted_p_value: float       # after multiple-comparison correction
    comparisons: int
    ci_low: float                 # bootstrap CI for median_diff
    ci_high: float
    control_robust_cv: float
    control_iqr: float
    control_stable: bool
    alpha_used: float
    truncated: bool = False
    dropped_nonfinite: int = 0

    @property
    def supports(self) -> bool:
        return self.verdict is Verdict.SUPPORTS

    def to_dict(self) -> Dict[str, object]:
        return {
            "verdict": self.verdict.value,
            "reasons": list(self.reasons),
            "n_baseline": self.n_baseline,
            "n_probe": self.n_probe,
            "baseline_median": round(self.baseline_median, 4),
            "probe_median": round(self.probe_median, 4),
            "median_diff": round(self.median_diff, 4),
            "hodges_lehmann_diff": round(self.hodges_lehmann_diff, 4),
            "cliffs_delta": round(self.cliffs_delta, 4),
            "mann_whitney_u": round(self.mann_whitney_u, 2),
            "p_value": round(self.p_value, 6),
            "adjusted_p_value": round(self.adjusted_p_value, 6),
            "comparisons": self.comparisons,
            "ci_low": round(self.ci_low, 4),
            "ci_high": round(self.ci_high, 4),
            "control_robust_cv": round(self.control_robust_cv, 4),
            "control_iqr": round(self.control_iqr, 4),
            "control_stable": self.control_stable,
            "alpha_used": round(self.alpha_used, 6),
            "truncated": self.truncated,
            "dropped_nonfinite": self.dropped_nonfinite,
        }


# ---------------------------------------------------------------------------
# Small numeric helpers (no statistics module surprises, fully deterministic)
# ---------------------------------------------------------------------------

def _median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _quantile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _clean(samples: Iterable[object], cap: int) -> Tuple[List[float], bool, int]:
    """Finite floats only, truncated to ``cap``; reports what was lost."""
    out: List[float] = []
    dropped = 0
    truncated = False
    for value in samples:
        try:
            number = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            dropped += 1
            continue
        if not math.isfinite(number):
            dropped += 1
            continue
        if len(out) >= cap:
            truncated = True
            continue
        out.append(number)
    return out, truncated, dropped


def _ranks(pooled: Sequence[float]) -> List[float]:
    """Average ranks (1-based), ties sharing the mean rank."""
    order = sorted(range(len(pooled)), key=lambda i: pooled[i])
    ranks = [0.0] * len(pooled)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and pooled[order[j + 1]] == pooled[order[i]]:
            j += 1
        mean_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = mean_rank
        i = j + 1
    return ranks


def _mann_whitney(baseline: List[float], probe: List[float],
                  config: DiffConfig) -> Tuple[float, float]:
    """U for probe and directional permutation p-value.

    Exact enumeration of group assignments when the combination count
    is small (the usual case for bounded timing samples); otherwise a
    seeded Monte-Carlo permutation, so results stay reproducible.
    """
    n_b, n_p = len(baseline), len(probe)
    pooled = baseline + probe
    ranks = _ranks(pooled)
    rank_sum_probe = sum(ranks[n_b:])
    u_probe = rank_sum_probe - n_p * (n_p + 1) / 2.0
    expected = n_b * n_p / 2.0

    def extreme(u: float) -> bool:
        if config.direction == "greater":
            return u >= u_probe - 1e-9
        if config.direction == "less":
            return u <= u_probe + 1e-9
        return abs(u - expected) >= abs(u_probe - expected) - 1e-9

    total = math.comb(n_b + n_p, n_p)
    if total <= _EXACT_PERMUTATION_LIMIT:
        hits = 0
        offset = n_p * (n_p + 1) / 2.0
        for combo in itertools.combinations(range(n_b + n_p), n_p):
            if extreme(sum(ranks[i] for i in combo) - offset):
                hits += 1
        return u_probe, hits / total
    rng = random.Random(config.seed)
    indices = list(range(n_b + n_p))
    offset = n_p * (n_p + 1) / 2.0
    hits = 0
    for _ in range(config.permutations):
        chosen = rng.sample(indices, n_p)
        if extreme(sum(ranks[i] for i in chosen) - offset):
            hits += 1
    # +1 smoothing: a Monte-Carlo p of exactly 0 is never honest.
    return u_probe, (hits + 1) / (config.permutations + 1)


def _bootstrap_median_diff_ci(baseline: List[float], probe: List[float],
                              config: DiffConfig) -> Tuple[float, float]:
    rng = random.Random(config.seed + 1)
    diffs = []
    for _ in range(config.bootstrap_resamples):
        b = _median([baseline[rng.randrange(len(baseline))]
                     for _ in baseline])
        p = _median([probe[rng.randrange(len(probe))] for _ in probe])
        diffs.append(p - b)
    tail = (1.0 - config.ci_level) / 2.0
    return _quantile(diffs, tail), _quantile(diffs, 1.0 - tail)


def correct_pvalues(pvalues: Sequence[float],
                    method: str = "holm") -> List[float]:
    """Multiple-comparison correction: ``holm``, ``bonferroni``, ``bh``.

    Returns adjusted p-values in the original order, each in [0, 1].
    Holm is the default: uniformly more powerful than Bonferroni while
    controlling the family-wise error rate under any dependence.
    """
    ps = [min(1.0, max(0.0, float(p))) for p in pvalues]
    m = len(ps)
    if m == 0:
        return []
    if method == "bonferroni":
        return [min(1.0, p * m) for p in ps]
    if method not in ("holm", "bh"):
        raise ValueError(f"unknown correction method {method!r}")
    order = sorted(range(m), key=lambda i: ps[i])
    adjusted = [0.0] * m
    if method == "holm":
        running = 0.0
        for rank, idx in enumerate(order):
            running = max(running, (m - rank) * ps[idx])
            adjusted[idx] = min(1.0, running)
    else:  # Benjamini-Hochberg (FDR)
        running = 1.0
        for rank in range(m - 1, -1, -1):
            idx = order[rank]
            running = min(running, ps[idx] * m / (rank + 1))
            adjusted[idx] = min(1.0, running)
    return adjusted


# ---------------------------------------------------------------------------
# Core analysis
# ---------------------------------------------------------------------------

def _directional(value: float, direction: str) -> float:
    if direction == "less":
        return -value
    if direction == "two-sided":
        return abs(value)
    return value


def analyze_differential(baseline: Iterable[object],
                         probe: Iterable[object],
                         config: Optional[DiffConfig] = None,
                         *, comparisons: int = 1,
                         alpha: Optional[float] = None,
                         adjusted_p: Optional[float] = None) -> DiffResult:
    """Judge one baseline-vs-probe differential.

    ``comparisons`` is how many hypotheses were (or will be) tested in
    the family this one belongs to -- e.g. payload dialects tried
    until one responded.  The raw p-value is Bonferroni-scaled by it
    (the worst-case Holm step for a single reported hypothesis); use
    :func:`analyze_family` when all family members are in hand.
    ``alpha`` overrides ``config.alpha`` (sequential alpha spending).
    """
    cfg = config or DiffConfig()
    alpha_used = cfg.alpha if alpha is None else alpha
    if not 0.0 < alpha_used < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    comparisons = max(1, int(comparisons))
    base, trunc_b, drop_b = _clean(baseline, cfg.max_samples_per_group)
    prob, trunc_p, drop_p = _clean(probe, cfg.max_samples_per_group)
    truncated = trunc_b or trunc_p
    dropped = drop_b + drop_p

    if not base or not prob:
        return DiffResult(
            verdict=Verdict.ABSTAIN, reasons=("empty_sample_group",),
            n_baseline=len(base), n_probe=len(prob),
            baseline_median=_median(base) if base else 0.0,
            probe_median=_median(prob) if prob else 0.0,
            median_diff=0.0, hodges_lehmann_diff=0.0, cliffs_delta=0.0,
            mann_whitney_u=0.0, p_value=1.0, adjusted_p_value=1.0,
            comparisons=comparisons, ci_low=0.0, ci_high=0.0,
            control_robust_cv=0.0, control_iqr=0.0, control_stable=False,
            alpha_used=alpha_used, truncated=truncated,
            dropped_nonfinite=dropped)

    base_med = _median(base)
    probe_med = _median(prob)
    median_diff = probe_med - base_med
    pairwise = [p - b for p in prob for b in base]
    hl_diff = _median(pairwise)
    greater = sum(1 for d in pairwise if d > 0)
    less = sum(1 for d in pairwise if d < 0)
    cliffs = (greater - less) / len(pairwise)
    u_probe, p_value = _mann_whitney(base, prob, cfg)
    adj_p = (min(1.0, max(0.0, adjusted_p)) if adjusted_p is not None
             else min(1.0, p_value * comparisons))
    ci_low, ci_high = _bootstrap_median_diff_ci(base, prob, cfg)

    # Control stability: robust (MAD-based) coefficient of variation.
    # The scale floor keeps trivial absolute jitter on a near-zero
    # baseline (5ms vs 15ms when the effect of interest is 1500ms)
    # from reading as instability, while genuinely bimodal controls
    # (30ms / 2400ms alternating) still trip it.
    mad = _median([abs(v - base_med) for v in base])
    robust_sigma = 1.4826 * mad
    scale = max(abs(base_med), 0.25 * cfg.min_effect, 1e-9)
    robust_cv = robust_sigma / scale
    control_iqr = _quantile(base, 0.75) - _quantile(base, 0.25)
    stable = robust_cv <= cfg.max_control_robust_cv and not (
        cfg.min_effect > 0 and control_iqr > 1.5 * cfg.min_effect)

    effect = _directional(median_diff, cfg.direction)
    cliffs_dir = _directional(cliffs, cfg.direction)
    if cfg.direction == "greater":
        ci_dir_low, ci_dir_high = ci_low, ci_high
    elif cfg.direction == "less":
        ci_dir_low, ci_dir_high = -ci_high, -ci_low
    else:
        ci_dir_low = min(abs(ci_low), abs(ci_high)) \
            if ci_low * ci_high > 0 else -min(abs(ci_low), abs(ci_high))
        ci_dir_high = max(abs(ci_low), abs(ci_high))

    reasons: List[str] = []
    enough = (len(base) >= cfg.min_samples_per_group
              and len(prob) >= cfg.min_samples_per_group)
    if not enough:
        reasons.append("insufficient_samples")
    if not stable:
        reasons.append("unstable_controls")
    if effect < cfg.min_effect:
        reasons.append("effect_below_minimum")
    if cliffs_dir < cfg.min_cliffs_delta:
        reasons.append("cliffs_delta_below_minimum")
    if adj_p > alpha_used:
        reasons.append("adjusted_p_above_alpha")
    if ci_dir_low <= 0:
        reasons.append("ci_includes_zero")

    if not reasons:
        verdict = Verdict.SUPPORTS
        reasons = ["effect_rank_and_ci_agree"]
    elif (enough and stable and cfg.min_effect > 0
          and ci_dir_high < cfg.min_effect):
        # Stable controls and the CI excludes any effect worth
        # caring about: this is evidence of absence, not absence
        # of evidence.
        verdict = Verdict.NO_EFFECT
        reasons = ["ci_excludes_minimum_effect"]
    else:
        verdict = Verdict.ABSTAIN

    return DiffResult(
        verdict=verdict, reasons=tuple(reasons),
        n_baseline=len(base), n_probe=len(prob),
        baseline_median=base_med, probe_median=probe_med,
        median_diff=median_diff, hodges_lehmann_diff=hl_diff,
        cliffs_delta=cliffs, mann_whitney_u=u_probe,
        p_value=p_value, adjusted_p_value=adj_p,
        comparisons=comparisons, ci_low=ci_low, ci_high=ci_high,
        control_robust_cv=robust_cv, control_iqr=control_iqr,
        control_stable=stable, alpha_used=alpha_used,
        truncated=truncated, dropped_nonfinite=dropped)


def analyze_family(cases: Sequence[Tuple[Iterable[object],
                                         Iterable[object]]],
                   config: Optional[DiffConfig] = None,
                   *, method: str = "holm") -> List[DiffResult]:
    """Analyze a family of differentials with joint correction.

    Use when several payloads/parameters were all tested and any one
    of them supporting would be reported -- the family-wise error
    rate is what matters, not the per-test rate.
    """
    cfg = config or DiffConfig()
    raw = [analyze_differential(b, p, cfg) for b, p in cases]
    adjusted = correct_pvalues([r.p_value for r in raw], method=method)
    out = []
    for (b, p), adj in zip(cases, adjusted):
        out.append(analyze_differential(
            b, p, cfg, comparisons=len(cases), adjusted_p=adj))
    return out


# ---------------------------------------------------------------------------
# Sequential sampling with alpha spending
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SequentialResult:
    decision: Decision
    result: DiffResult
    rounds: int
    alpha_per_look: float
    baseline_samples: Tuple[float, ...] = field(default_factory=tuple)
    probe_samples: Tuple[float, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        data = self.result.to_dict()
        data.update({
            "decision": self.decision.value,
            "rounds": self.rounds,
            "alpha_per_look": round(self.alpha_per_look, 6),
            "baseline_samples": [round(v, 4)
                                 for v in self.baseline_samples],
            "probe_samples": [round(v, 4) for v in self.probe_samples],
        })
        return data


class SequentialDifferential:
    """Round-by-round differential with a hard sample budget.

    Each round adds one baseline and one probe sample (callers should
    interleave them in time so slow drift hits both groups).  Support
    may stop sampling early, but only at a Bonferroni-spent alpha
    across the planned looks, so repeated peeking cannot manufacture
    significance.  Unstable controls or a ruled-out effect stop for
    futility/abstention; exhausting the budget undecided abstains.
    """

    def __init__(self, config: Optional[DiffConfig] = None, *,
                 max_rounds: int = 6, comparisons: int = 1,
                 min_rounds: Optional[int] = None) -> None:
        self.config = config or DiffConfig()
        if not 1 <= max_rounds <= HARD_MAX_ROUNDS:
            raise ValueError(
                f"max_rounds must be in [1, {HARD_MAX_ROUNDS}]")
        if max_rounds > self.config.max_samples_per_group:
            raise ValueError(
                "max_rounds exceeds config.max_samples_per_group")
        self.max_rounds = max_rounds
        self.comparisons = max(1, int(comparisons))
        self.min_rounds = (self.config.min_samples_per_group
                           if min_rounds is None else min_rounds)
        if not 2 <= self.min_rounds <= max_rounds:
            raise ValueError("min_rounds must be in [2, max_rounds]")
        planned_looks = max_rounds - self.min_rounds + 1
        self.alpha_per_look = self.config.alpha / planned_looks
        self._baseline: List[float] = []
        self._probe: List[float] = []
        self._final: Optional[SequentialResult] = None

    @property
    def rounds(self) -> int:
        return len(self._baseline)

    def add_pair(self, baseline_value: float,
                 probe_value: float) -> SequentialResult:
        if self._final is not None:
            return self._final
        if self.rounds >= self.max_rounds:
            raise ValueError("sequential budget exhausted")
        for value in (baseline_value, probe_value):
            if not math.isfinite(float(value)):
                raise ValueError("samples must be finite")
        self._baseline.append(float(baseline_value))
        self._probe.append(float(probe_value))
        return self._evaluate()

    def _evaluate(self) -> SequentialResult:
        result = analyze_differential(
            self._baseline, self._probe, self.config,
            comparisons=self.comparisons, alpha=self.alpha_per_look)
        rounds = self.rounds
        if result.supports and rounds >= self.min_rounds:
            decision = Decision.SUPPORT
        elif not result.control_stable and rounds >= 3:
            # Noisy controls will not become trustworthy by adding
            # more of them within this budget; abstain now and save
            # the remaining requests.
            decision = Decision.ABSTAIN
        elif result.verdict is Verdict.NO_EFFECT \
                and rounds >= self.min_rounds:
            decision = Decision.FUTILITY
        elif (rounds >= self.min_rounds
              and _directional(result.median_diff,
                               self.config.direction) <= 0
              and _directional(result.cliffs_delta,
                               self.config.direction) <= 0):
            decision = Decision.FUTILITY
        elif rounds >= self.max_rounds:
            decision = Decision.ABSTAIN
        else:
            decision = Decision.CONTINUE
        seq = SequentialResult(
            decision=decision, result=result, rounds=rounds,
            alpha_per_look=self.alpha_per_look,
            baseline_samples=tuple(self._baseline),
            probe_samples=tuple(self._probe))
        if decision is not Decision.CONTINUE:
            self._final = seq
        return seq


def collect_sequential(baseline_fn: Callable[[], Optional[float]],
                       probe_fn: Callable[[], Optional[float]],
                       config: Optional[DiffConfig] = None, *,
                       max_rounds: int = 6, comparisons: int = 1,
                       min_rounds: Optional[int] = None,
                       initial_pairs: Sequence[Tuple[float, float]] = (),
                       ) -> SequentialResult:
    """Drive a :class:`SequentialDifferential` from sample callables.

    ``initial_pairs`` seeds rounds already collected (e.g. the gate
    samples that triggered confirmation); they count against the
    budget.  A callable returning ``None`` or raising means the
    sample could not be taken (transport failure): sampling stops
    and the verdict abstains -- a failed request is not evidence.
    Baseline and probe are interleaved each round.
    """
    gate = SequentialDifferential(
        config, max_rounds=max_rounds, comparisons=comparisons,
        min_rounds=min_rounds)
    seq: Optional[SequentialResult] = None
    for base_value, probe_value in initial_pairs:
        seq = gate.add_pair(base_value, probe_value)
        if seq.decision is not Decision.CONTINUE:
            return seq
    while gate.rounds < max_rounds:
        try:
            base_value = baseline_fn()
            if base_value is None:
                break
            probe_value = probe_fn()
            if probe_value is None:
                break
        except Exception:
            break
        seq = gate.add_pair(base_value, probe_value)
        if seq.decision is not Decision.CONTINUE:
            return seq
    if seq is not None and seq.decision is not Decision.CONTINUE:
        return seq
    # Sampling broke off (failed sample) or budget ended undecided:
    # abstain on whatever was collected, never support.
    if gate.rounds == 0:
        result = analyze_differential([], [], gate.config,
                                      comparisons=comparisons,
                                      alpha=gate.alpha_per_look)
        return SequentialResult(Decision.ABSTAIN, result, 0,
                                gate.alpha_per_look)
    assert seq is not None
    return replace(seq, decision=Decision.ABSTAIN)
