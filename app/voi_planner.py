"""Value-of-information (VOI) request planner (Wave 56).

The hypothesis planner (:mod:`app.hypothesis`) ranks checks by a static
priority score.  Priority is not a price: a priority-90 check that costs
10 requests and confirms 5% of the time is worth less, per request, than
a priority-70 check that costs 2 requests and confirms 20% of the time.
Under a request budget the quantity that matters is *expected verified
value per expected request*, and that quantity changes as evidence
arrives -- a family that keeps refuting on this target should sink, a
family that just confirmed should rise.

This module prices every hypothesis that way:

* each check family carries a Beta prior over P(confirm | tested),
  seeded from a conservative class base rate;
* the hypothesis's existing priority (surface signals, method, status,
  source) shifts that prior in log-odds space, so strong surface
  evidence still counts, but as a probability, not an arbitrary score;
* expected requests include the confirmation/control cost paid only
  when the check actually confirms (``cost + p * control_cost``);
* ``voi_per_request = p * value / expected_requests`` is the marginal
  value of the next request spent on that hypothesis;
* outcomes update the family posterior (Beta-Bernoulli conjugate:
  confirm -> alpha+1, refute -> beta+1, inconclusive -> no update,
  because an errored check carries no information about the family);
* selection is greedy by marginal value under the request budget and
  stops when the best remaining marginal falls below a threshold --
  spending requests whose expected verified yield is negligible is
  how budgets die.

The planner never judges truth: it only orders and prices work for the
deterministic scanners and proof gate, exactly like the intent
planner it plugs into.  It is duck-typed over hypothesis objects
(``check_family``, ``scanner``, ``priority``, ``estimated_requests``)
so it has no import cycle with :mod:`app.hypothesis`.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# family -> (prior mean P(confirm), value weight of a verified finding)
# Priors are deliberately conservative class base rates for a check
# that surface heuristics already flagged as plausible; the Beta
# strength (below) is weak so a handful of real outcomes on the
# target outweighs the prior.  Value weights are relative severity /
# reportability, normalised so a verified authz/RCE-class finding is
# worth ~2x a verified redirect/CORS-class finding.
CLASS_PRIORS: Dict[str, Tuple[float, float]] = {
    "idor": (0.18, 0.95),
    "ssrf": (0.08, 0.95),
    "header-trust": (0.12, 0.85),
    "business-logic": (0.15, 0.80),
    "sqli": (0.07, 1.00),
    "xss": (0.12, 0.75),
    "open-redirect": (0.10, 0.45),
    "path-traversal": (0.06, 0.90),
    "cors": (0.20, 0.55),
    "auth-forms": (0.10, 0.65),
    "stored-xss": (0.08, 0.85),
    "graphql": (0.15, 0.75),
    "known-cve": (0.10, 0.80),
    "exposed-path": (0.15, 0.70),
    "secrets": (0.12, 0.90),
    "command-injection": (0.04, 1.00),
    "deserialization": (0.04, 1.00),
    "credential-reuse": (0.25, 0.95),
    "authenticated-authz": (0.20, 0.95),
    "counterfactual-authz": (0.22, 0.95),
}
_DEFAULT_PRIOR = (0.08, 0.70)
# Beta strength: alpha+beta at seed time.  8 pseudo-observations --
# ~8 real outcomes move the posterior halfway to the observed rate.
PRIOR_STRENGTH = 8.0
# Requests spent confirming/controlling a hit (negative control,
# twin replay, proof re-request).  Paid only on confirm, hence
# weighted by p in expected requests.
CONTROL_COST = 2.0
# Default stop threshold: expected verified value per request.
# 0.0015 ~= 0.15 expected verified findings per 100 requests; below
# that, the marginal request is better saved than spent.
DEFAULT_THRESHOLD = 0.0015
# Priority (hypothesis planner's 0..~110 scale) -> log-odds shift.
# 75 is neutral; +/-40 priority points ~= one logit.
_PRIORITY_NEUTRAL = 75.0
_PRIORITY_PER_LOGIT = 40.0
_P_MIN, _P_MAX = 0.005, 0.85


def _sigmoid(x: float) -> float:
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    e = math.exp(x)
    return e / (1.0 + e)


def _logit(p: float) -> float:
    p = min(max(p, 1e-9), 1.0 - 1e-9)
    return math.log(p / (1.0 - p))


@dataclass
class PricedHypothesis:
    """A hypothesis with its VOI price attached."""

    hyp: Any
    family: str
    scanner: str
    prior: float               # family posterior mean before signal shift
    probability: float         # P(confirm) after signal shift
    value: float               # value weight of a verified finding
    cost_requests: float       # base probe cost
    expected_requests: float   # cost + p * control cost
    expected_verified: float   # p * value
    voi_per_request: float     # marginal expected verified value / request

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": getattr(self.hyp, "hyp_id", ""),
            "family": self.family,
            "scanner": self.scanner,
            "endpoint": getattr(self.hyp, "endpoint", ""),
            "prior": round(self.prior, 4),
            "probability": round(self.probability, 4),
            "value": self.value,
            "cost_requests": self.cost_requests,
            "expected_requests": round(self.expected_requests, 2),
            "expected_verified": round(self.expected_verified, 4),
            "voi_per_request": round(self.voi_per_request, 6),
        }


@dataclass
class _FamilyState:
    alpha: float
    beta: float
    confirmed: int = 0
    refuted: int = 0

    @property
    def mean(self) -> float:
        return self.alpha / (self.alpha + self.beta)


class VOIPlanner:
    """Prices, ranks, selects and learns over hypotheses.

    ``threshold`` is the marginal-value floor (expected verified
    value per request); selection stops below it.  ``budget_requests``
    of 0 means no request cap (threshold still applies to selection).
    """

    def __init__(self, threshold: float = DEFAULT_THRESHOLD,
                 budget_requests: int = 0,
                 control_cost: float = CONTROL_COST,
                 prior_strength: float = PRIOR_STRENGTH) -> None:
        self.threshold = max(0.0, float(threshold))
        self.budget_requests = max(0, int(budget_requests or 0))
        self.control_cost = max(0.0, float(control_cost))
        self.prior_strength = max(0.5, float(prior_strength))
        self._families: Dict[str, _FamilyState] = {}
        self._lock = threading.Lock()
        self.observations = 0

    # -- posterior state ----------------------------------------------------

    def _family(self, family: str) -> _FamilyState:
        state = self._families.get(family)
        if state is None:
            mean, _ = CLASS_PRIORS.get(family, _DEFAULT_PRIOR)
            state = _FamilyState(
                alpha=mean * self.prior_strength,
                beta=(1.0 - mean) * self.prior_strength)
            self._families[family] = state
        return state

    def posterior(self, family: str) -> Tuple[float, float, float]:
        """(alpha, beta, mean) for a family, seeding the prior if new."""
        with self._lock:
            s = self._family(str(family or "").lower())
            return s.alpha, s.beta, s.mean

    def observe(self, family: str, outcome: str, weight: float = 1.0) -> float:
        """Bayesian update from one settled hypothesis.

        ``confirmed`` -> alpha += weight; ``refuted`` -> beta +=
        weight; anything else (inconclusive/skipped/pending) carries
        no information and leaves the posterior untouched.  Returns
        the family's posterior mean after the update.
        """
        outcome = str(outcome or "").lower()
        w = max(0.0, float(weight))
        with self._lock:
            state = self._family(str(family or "").lower())
            if w and outcome == "confirmed":
                state.alpha += w
                state.confirmed += 1
                self.observations += 1
            elif w and outcome == "refuted":
                state.beta += w
                state.refuted += 1
                self.observations += 1
            return state.mean

    def observe_hypothesis(self, hyp: Any) -> float:
        return self.observe(getattr(hyp, "check_family", ""),
                            getattr(hyp, "state", ""))

    # -- pricing --------------------------------------------------------------

    def price_one(self, hyp: Any) -> PricedHypothesis:
        family = str(getattr(hyp, "check_family", "") or "").lower()
        _, value = CLASS_PRIORS.get(family, _DEFAULT_PRIOR)
        with self._lock:
            prior = self._family(family).mean
        priority = float(getattr(hyp, "priority", _PRIORITY_NEUTRAL)
                         or _PRIORITY_NEUTRAL)
        shift = (priority - _PRIORITY_NEUTRAL) / _PRIORITY_PER_LOGIT
        # White-box / follow-on hypotheses carry evidence a surface
        # heuristic does not; the priority boost already reflects it,
        # so no extra term -- one signal path, no double counting.
        p = min(_P_MAX, max(_P_MIN, _sigmoid(_logit(prior) + shift)))
        cost = max(1.0, float(getattr(hyp, "estimated_requests", 1) or 1))
        expected_requests = cost + p * self.control_cost
        expected_verified = p * value
        return PricedHypothesis(
            hyp=hyp, family=family,
            scanner=str(getattr(hyp, "scanner", "") or "").lower(),
            prior=prior, probability=p, value=value,
            cost_requests=cost, expected_requests=expected_requests,
            expected_verified=expected_verified,
            voi_per_request=expected_verified / expected_requests)

    def price(self, hyps: Iterable[Any]) -> List[PricedHypothesis]:
        return [self.price_one(h) for h in hyps]

    def rank(self, hyps: Iterable[Any]) -> List[PricedHypothesis]:
        """Best marginal value first; deterministic tie-break."""
        priced = self.price(hyps)
        priced.sort(key=lambda ph: (
            -ph.voi_per_request, -ph.expected_verified,
            str(getattr(ph.hyp, "endpoint", "")), ph.family,
            str(getattr(ph.hyp, "param", ""))))
        return priced

    # -- selection / stopping -------------------------------------------------

    def select(self, hyps: Sequence[Any],
               budget_requests: Optional[int] = None,
               spent_requests: float = 0.0,
               ) -> Tuple[List[PricedHypothesis], List[Tuple[PricedHypothesis, str]]]:
        """Greedy marginal-value selection under budget + threshold.

        Returns ``(selected, [(priced, skip_reason), ...])``.  A
        hypothesis that does not fit the remaining budget is skipped
        but cheaper ones behind it may still fit (knapsack-lite);
        once the best remaining marginal is below threshold, every
        remaining hypothesis is below it too (ranked order), so
        selection stops outright.
        """
        budget = self.budget_requests if budget_requests is None \
            else max(0, int(budget_requests))
        remaining = (float(budget) - float(spent_requests)) if budget else math.inf
        selected: List[PricedHypothesis] = []
        skipped: List[Tuple[PricedHypothesis, str]] = []
        ranked = self.rank(hyps)
        for i, ph in enumerate(ranked):
            if ph.voi_per_request < self.threshold:
                skipped.extend(
                    (rest, "voi marginal below threshold")
                    for rest in ranked[i:])
                break
            if ph.expected_requests > remaining:
                skipped.append((ph, "request budget exhausted"))
                continue
            selected.append(ph)
            remaining -= ph.expected_requests
        return selected, skipped

    def should_stop(self, hyps: Sequence[Any],
                    spent_requests: float = 0.0) -> Optional[str]:
        """Reason to stop spending, or None to keep going."""
        if self.budget_requests and spent_requests >= self.budget_requests:
            return "request budget exhausted"
        ranked = self.rank(
            [h for h in hyps
             if str(getattr(h, "state", "pending")) in ("pending", "testing")])
        if not ranked:
            return "no pending hypotheses"
        if ranked[0].voi_per_request < self.threshold:
            return "voi marginal below threshold"
        return None

    def scanner_scores(self, hyps: Iterable[Any],
                       top_k: int = 10) -> Dict[str, float]:
        """Value density per scanner over its best ``top_k`` hypotheses.

        A scanner runs as a unit, so its price is the expected
        verified value of its best work divided by that work's
        expected requests -- not its single best hypothesis (which
        would favour scanners with one lucky signal) and not all of
        its hypotheses (which would punish scanners with a long tail
        the budget will never reach).
        """
        by_scanner: Dict[str, List[PricedHypothesis]] = {}
        for ph in self.price(hyps):
            if ph.scanner:
                by_scanner.setdefault(ph.scanner, []).append(ph)
        scores: Dict[str, float] = {}
        for scanner, rows in by_scanner.items():
            rows.sort(key=lambda ph: -ph.voi_per_request)
            best = rows[:max(1, int(top_k))]
            denom = sum(ph.expected_requests for ph in best)
            scores[scanner] = (sum(ph.expected_verified for ph in best)
                               / denom) if denom else 0.0
        return scores

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            families = {
                name: {
                    "alpha": round(s.alpha, 3), "beta": round(s.beta, 3),
                    "posterior_mean": round(s.mean, 4),
                    "confirmed": s.confirmed, "refuted": s.refuted,
                }
                for name, s in sorted(self._families.items())
            }
        return {
            "threshold": self.threshold,
            "budget_requests": self.budget_requests or None,
            "control_cost": self.control_cost,
            "observations": self.observations,
            "families": families,
        }

    # -- persistence (cross-engagement posterior warm-start) ----------------

    def export_state(self) -> Dict[str, Any]:
        """Serialize learned family posteriors for cross-run reuse."""
        with self._lock:
            return {
                "version": 1,
                "observations": self.observations,
                "families": {
                    name: {
                        "alpha": round(s.alpha, 6),
                        "beta": round(s.beta, 6),
                        "confirmed": s.confirmed,
                        "refuted": s.refuted,
                    }
                    for name, s in sorted(self._families.items())
                },
            }

    def import_state(self, state: Dict[str, Any],
                     *, max_pseudo_count: float = 500.0) -> int:
        """Load validated posterior counts from a prior run; returns loaded count."""
        if not isinstance(state, dict):
            return 0
        raw_families = state.get("families")
        if not isinstance(raw_families, dict):
            return 0
        cap = max(1.0, float(max_pseudo_count))
        loaded = 0
        with self._lock:
            for name, entry in raw_families.items():
                if not isinstance(entry, dict):
                    continue
                fam = str(name or "").strip().lower()
                if not fam:
                    continue
                try:
                    alpha = float(entry.get("alpha", 0.0))
                    beta = float(entry.get("beta", 0.0))
                    confirmed = max(0, int(entry.get("confirmed", 0) or 0))
                    refuted = max(0, int(entry.get("refuted", 0) or 0))
                except (TypeError, ValueError):
                    continue
                if (not math.isfinite(alpha) or not math.isfinite(beta)
                        or alpha <= 0.0 or beta <= 0.0):
                    continue
                # Clamp extreme pseudo-counts so stale/corrupt snapshots cannot
                # freeze learning indefinitely.
                total = alpha + beta
                if total > cap:
                    scale = cap / total
                    alpha *= scale
                    beta *= scale
                self._families[fam] = _FamilyState(
                    alpha=alpha, beta=beta,
                    confirmed=confirmed, refuted=refuted,
                )
                loaded += 1
            if loaded:
                self.observations = sum(
                    s.confirmed + s.refuted for s in self._families.values()
                )
        return loaded

    def save_state(self, path: str) -> None:
        """Atomically persist posterior state to JSON."""
        import json
        import os
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.export_state(), fh, indent=2)
        os.replace(tmp, path)

    def load_state(self, path: str) -> int:
        """Load posterior state from JSON if present; returns loaded family count."""
        import json
        import os
        if not path or not os.path.isfile(path):
            return 0
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return 0
        return self.import_state(data)
