"""Budget economy for the counterfactual auto lane (Wave 42).

Wave 41 live reruns priced the failure plainly: WebGoat spent its
whole flat 24-request budget manufacturing identities (form-auth
retries rediscovered per identity, nothing reserved for the
decisive cell) and Juice Shop write cells abstained at the same
flat cap beside seven modelled resources.  A flat cap is both too
small for a rich universe and unguarded against manufacture burn.

This module is the pure pricing core the auto lane now plans with:

* ``adaptive_cap`` -- the *default* budget is a base.  When the
  modelled universe prices above it, the cap scales to the priced
  need, never past a hard ceiling (default 96).  An operator-set
  budget (any explicit value, tightening or raising) is a hard
  cap and never scales; pinning the ceiling to the base also
  restores the old flat behaviour.  The global HTTP budget still
  binds every request on top.
* ``allocate_cells`` -- experiment cells are priced before any
  manufacture.  Mandatory decisive cells (lesson / multi-resource /
  per-resource identity-swap read, manufacture and cleanup
  included) reserve first across *all* resources; the prioritised
  write cell funds next, then remaining optional cells (collection,
  lifecycle) by value per request, so an early resource's
  lifecycle/collection cell can never starve a write cell or a
  later resource's decisive read.
* ``manufacture_allowance`` -- identity manufacture retries are
  priced against the reserved cells.  One cheapest attempt is
  always funded (manufacture must never be impossible), retries
  only spend headroom above the reserve.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Sequence

DEFAULT_BASE_BUDGET = 24
HARD_CEILING = 96

# Decisive-cell values: a calibrated identity-swap read is the
# lane's core proof; collection is cheap and decisive; write cells
# prove mutation invariants; lifecycle replay is the priciest
# optional cell per verdict.
CELL_VALUES = {
    "lesson-profile": 100,
    "multi-resource": 100,
    "identity-swap-read": 90,
    "collection-invariant": 60,
    "write-operations": 70,
    "lifecycle-replay": 50,
}


def adaptive_cap(base: int, priced_need: int,
                 ceiling: int = HARD_CEILING,
                 explicit: bool = False) -> int:
    """Effective hard cap for a priced universe.

    An explicit operator budget is a hard cap, returned unchanged.
    The default base scales to the priced need clamped to
    ``[base, max(base, ceiling)]`` -- the ceiling caps scaling,
    never an operator base above it.  A sub-default base is
    treated as an explicit tightening even without the flag."""
    base = max(0, int(base or 0))
    if explicit or base < DEFAULT_BASE_BUDGET:
        return base
    ceiling = max(base, int(ceiling or HARD_CEILING))
    need = max(base, int(math.ceil(priced_need or 0)))
    return min(need, ceiling)


def allocate_cells(cells: Sequence[Dict[str, Any]],
                   available: int) -> List[Dict[str, Any]]:
    """Fund priced cells against ``available`` requests.

    Mandatory cells reserve first, by value density, across every
    resource; write-operation cells fund next (prioritised ahead of
    collection/lifecycle), then other optional cells by value
    density (value/price), ties broken by plan order.  Returns
    copies with ``funded`` set; input order is preserved."""
    available = max(0, int(available or 0))
    priced = []
    for idx, cell in enumerate(cells):
        entry = dict(cell)
        entry["price"] = max(1, int(math.ceil(cell.get("price") or 1)))
        entry["value"] = int(cell.get("value") or 0)
        entry["mandatory"] = bool(cell.get("mandatory"))
        entry["funded"] = False
        entry["_idx"] = idx
        priced.append(entry)
    remaining = available
    mandatory = [e for e in priced if e["mandatory"]]
    mandatory.sort(key=lambda e: (-(e["value"] / e["price"]),
                                  e["_idx"]))
    for entry in mandatory:
        if entry["price"] <= remaining:
            entry["funded"] = True
            remaining -= entry["price"]
    optional = [e for e in priced if not e["mandatory"]]
    optional.sort(key=lambda e: (
        0 if e["kind"] in ("write-operations", "write") else 1,
        -(e["value"] / e["price"]), e["_idx"]))
    for entry in optional:
        if entry["price"] <= remaining:
            entry["funded"] = True
            remaining -= entry["price"]
    for entry in priced:
        del entry["_idx"]
    return priced


def manufacture_allowance(remaining: int, reserve: int,
                          min_attempt: int) -> int:
    """Requests identity manufacture may spend right now.

    Retries spend only headroom above the reserved experiment
    cells, but one cheapest attempt is always funded (bounded by
    what actually remains) so a reserve estimate can never make
    manufacture impossible."""
    remaining = max(0, int(remaining or 0))
    headroom = remaining - max(0, int(reserve or 0))
    return max(0, min(remaining, max(headroom,
                                     int(min_attempt or 0))))


def identity_attempt_prices(encoding: str) -> Dict[str, int]:
    """Cheapest / expected / worst request price of one identity
    manufacture attempt.  Form auth pays a hidden-field page GET +
    register POST + login POST reusing the form's hidden fields
    (3; expected 4 amortises one credential/encoding retry),
    plus a login-page GET + retry POST when hidden-field
    reuse is rejected (5 worst).  JSON pays register + login (2),
    or register alone when it issues a token."""
    # discovery = first form identity (one failed attempt at worst
    # price + the compact retry at min price; live WebGoat owner
    # manufacture spent 8), recipe = later identities reusing the
    # learned session recipe at min price.  Pricing form identities
    # at the flat expected price underfunded the reserve beside a
    # seeded lesson cell (Wave 42 integration: 11 spent vs 8
    # priced).  JSON register/login are single modelled POSTs whose
    # first attempt is expected to land (live VAmPI/Juice: 2 each);
    # the allowance reserve still protects decisive cells if a
    # JSON retry burns.
    if encoding == "form":
        return {"min": 3, "expected": 4, "worst": 5,
                "discovery": 8, "recipe": 3}
    return {"min": 1, "expected": 2, "worst": 2,
            "discovery": 2, "recipe": 2}
