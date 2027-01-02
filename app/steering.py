"""Operator/agent steering directives for planner, budgets, approvals.

An external agent (MCP ``steer_scan``) or operator writes a small
JSON directive file; the next scan (``--steering-file``) consumes
it.  Steering can only *tighten*: budgets can shrink but not grow
past the CLI values, approval policy can move auto->ask->deny but
never the reverse, scanners can be skipped, families prioritised.
It can never widen scope, grant authorization, or enable execution.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

_POLICY_RANK = {"auto": 0, "ask": 1, "deny": 2}


def load_steering(path: str) -> Dict[str, Any]:
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_steering(path: str, directives: Dict[str, Any]) -> Dict[str, Any]:
    """Merge directives into the steering file (validated, bounded)."""
    current = load_steering(path)
    if directives.get("budget_requests") is not None:
        current["budget_requests"] = max(
            0, int(directives["budget_requests"]))
    if directives.get("budget_seconds") is not None:
        current["budget_seconds"] = max(
            0.0, float(directives["budget_seconds"]))
    for key in ("skip_scanners", "prioritize_families"):
        val = directives.get(key)
        if val is not None:
            if isinstance(val, str):
                val = [v.strip() for v in val.split(",") if v.strip()]
            current[key] = [str(v).strip().lower() for v in val
                            if str(v).strip()][:50]
    if directives.get("approval_policy"):
        from .approvals import parse_approval_policy
        # Validate eagerly; invalid policy is refused, not stored.
        wanted = parse_approval_policy(str(directives["approval_policy"]))
        try:
            existing = parse_approval_policy(current.get("approval_policy") or None)
        except ValueError:
            existing = {}
        # Tighten-only merge: never relax an existing ask/deny in the file.
        merged = dict(existing)
        for cls, pol in wanted.items():
            prev = merged.get(cls, "auto")
            merged[cls] = pol if _POLICY_RANK[pol] >= _POLICY_RANK[prev] else prev
        # Persist only non-default (tightened) entries deterministically.
        tightened = {k: v for k, v in sorted(merged.items()) if v != "auto"}
        current["approval_policy"] = (
            ",".join(f"{k}={v}" for k, v in tightened.items())
            if tightened else str(directives["approval_policy"])
        )
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(current, fh, indent=2)
    os.replace(tmp, path)
    return current


def apply_steering(settings: Any, directives: Dict[str, Any]) -> Dict[str, Any]:
    """Apply tighten-only directives to settings; return what changed."""
    applied: Dict[str, Any] = {}
    if not directives:
        return applied
    budget = directives.get("budget_requests")
    if budget is not None:
        budget = max(0, int(budget))
        current = int(getattr(settings, "hypothesis_request_budget", 0) or 0)
        # Tighten only: a steering budget applies when it is set and
        # (no CLI cap or smaller than the CLI cap).
        if budget and (not current or budget < current):
            settings.hypothesis_request_budget = budget
            applied["budget_requests"] = budget
    seconds = directives.get("budget_seconds")
    if seconds is not None:
        seconds = max(0.0, float(seconds))
        current_s = float(
            getattr(settings, "hypothesis_time_budget_seconds", 0.0) or 0.0)
        if seconds and (not current_s or seconds < current_s):
            settings.hypothesis_time_budget_seconds = seconds
            applied["budget_seconds"] = seconds
    policy = directives.get("approval_policy")
    if policy:
        from .approvals import parse_approval_policy
        try:
            wanted = parse_approval_policy(str(policy))
            existing = parse_approval_policy(
                getattr(settings, "approval_policy", "") or None)
        except ValueError:
            wanted = {}
            existing = {}
        merged = dict(existing)
        for cls, pol in wanted.items():
            # Tighten only: never relax an existing ask/deny, and never
            # drop existing classes that the steering directive omitted.
            merged[cls] = pol if _POLICY_RANK[pol] >= _POLICY_RANK[
                existing.get(cls, "auto")] else existing[cls]
        if merged:
            settings.approval_policy = ",".join(
                f"{cls}={pol}" for cls, pol in sorted(merged.items()))
            applied["approval_policy"] = settings.approval_policy
    skip = directives.get("skip_scanners") or []
    if skip:
        applied["skip_scanners"] = [str(s).lower() for s in skip]
    prio = directives.get("prioritize_families") or []
    if prio:
        applied["prioritize_families"] = [str(s).lower() for s in prio]
    return applied
