"""Specialist lanes: deterministic dispatch over the hypothesis ledger.

Clean-room design.  Instead of a swarm of model agents each holding a
growing, shared context, work is split into named specialist lanes
(auth, api, injection, client, business, infra) that *own* check
families exclusively -- a family belongs to exactly one lane, so
ownership, budgets and accountability are never ambiguous.  Dispatch
is deterministic: hypotheses are priced, ranked, and assigned to their
owning lane in priority order against per-lane request/time budgets;
anything a lane cannot afford is skipped with the reason recorded,
never silently dropped and never handed to a different lane.

Each objective gets a fresh, scoped :class:`LaneContext`: only its own
endpoint, signals, budget slice and scope -- no shared mutable state
between objectives, no credentials, nothing carried over from a
previous objective.  Results merge back through the proof gate:
findings are tagged with their lane/objectives and their effective
confidence is computed by the receipt-verbatim gate before they enter
the report.  The lane registry is extensible -- future field modules
register a lane with its families and the dispatcher picks it up --
but registration refuses double ownership of a family.

Dispatch also enqueues one leased work item per objective (see
:mod:`app.task_leases`), so specialist execution is resumable and a
crashed run reclaims unfinished objectives instead of redoing them.
No LLM is required anywhere in this path.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .hypothesis import FAMILIES
from .hypothesis import _FAMILY_KEYWORDS as _FINDING_FAMILY_KEYWORDS
from .ledger import redact_url

LANE_NAMES = ("auth", "api", "injection", "client", "business", "infra")


@dataclass(frozen=True)
class SpecialistLane:
    """One specialist lane owning a disjoint set of check families."""

    name: str
    description: str
    families: frozenset
    scanners: frozenset = frozenset()
    request_budget: int = 0        # 0 = unlimited (global budget still applies)
    time_budget_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "description": self.description,
                "families": sorted(self.families),
                "scanners": sorted(self.scanners),
                "request_budget": self.request_budget or None,
                "time_budget_seconds": self.time_budget_seconds or None}


def _default_lanes() -> List[SpecialistLane]:
    return [
        SpecialistLane(
            "auth", "Authentication, session and object-level authorization",
            frozenset({"auth-forms", "header-trust", "idor",
                       "credential-reuse", "authenticated-authz",
                       "counterfactual-authz"}),
            frozenset({"bola", "forms", "jwt", "oauth", "cookies", "access",
                       "auth_flow", "auth_session", "chain_executor",
                       "counterfactual"})),
        SpecialistLane(
            "api", "API surface: CORS, GraphQL, contract and exposure checks",
            frozenset({"cors", "graphql"}),
            frozenset({"cors", "graphql", "endpoints", "templates",
                       "llmapp", "mcptarget", "ai_llm_mcp", "scenarios", "whitebox",
                       "api_security", "cold_proof", "spa_catalog"})),
        SpecialistLane(
            "injection", "Server-side injection and request forgery",
            frozenset({"sqli", "command-injection", "deserialization",
                       "path-traversal", "ssrf"}),
            frozenset({"vulns", "sast_whitebox"})),
        SpecialistLane(
            "client", "Client-side execution, reflection and secret exposure",
            frozenset({"xss", "stored-xss", "open-redirect", "secrets"}),
            frozenset({"javascript", "client_discovery", "secrets",
                       "headers", "screenshots", "stored_xss",
                       # Provided-data modules on the user-facing surface
                       "mobile", "privacy", "osint_defense",
                       "email_security", "identity_sso", "saas_posture"})),
        SpecialistLane(
            "business", "Business logic and value-bearing workflows",
            frozenset({"business-logic"}),
            frozenset({"business_logic"})),
        SpecialistLane(
            "infra", "Infrastructure, transport and known-vulnerability intel",
            frozenset({"known-cve", "exposed-path"}),
            frozenset({"paths", "cves", "tls", "dns", "subdomains",
                       "portscan", "waf", "tech", "emails", "github_dork",
                       # Provided-data field modules + gated universal /
                       # live red-team lanes (infrastructure posture)
                       "cloud", "cloud_posture", "cloud_ciem",
                       "container_k8s", "container_image", "iac",
                       "crypto_tls", "network_ad", "network_infra",
                       "detection_soc",
                       "supply_chain",
                       "binary_malware", "supply_chain",
                       "backup_resilience", "voip_uc", "supply_chain",
                       "database", "forensics", "iot_ot", "wireless",
                       "physical", "web3", "host_endpoint",
                       "cicd_pipeline",
                       "c2_simulation", "evasion_testing",
                       "network_posture", "redteam_post_exploitation",
                       "live_session", "live_privesc",
                       "live_credential_audit", "live_persistence",
                       "live_lateral_ssh", "live_c2", "live_evasion",
                       "live_cleanup", "external_tools", "zap"})),
    ]


class LaneRegistry:
    """Extensible registry enforcing exclusive family ownership."""

    def __init__(self, lanes: Sequence[SpecialistLane] = ()) -> None:
        self._lanes: Dict[str, SpecialistLane] = {}
        self._family_owner: Dict[str, str] = {}
        self._scanner_owner: Dict[str, str] = {}
        for lane in lanes:
            self.register(lane)

    def register(self, lane: SpecialistLane, *,
                 replace: bool = False) -> SpecialistLane:
        """Register a lane (future field modules plug in here).

        Refuses to register a family already owned by another lane:
        ambiguous ownership would make budgets and outcomes
        unattributable, so it is a hard error, not a warning.
        """
        name = str(lane.name or "").strip().lower()
        if not name:
            raise ValueError("lane name is required")
        if name in self._lanes and not replace:
            raise ValueError(f"lane {name!r} already registered")
        for family in lane.families:
            owner = self._family_owner.get(family)
            if owner is not None and owner != name:
                raise ValueError(
                    f"check family {family!r} already owned by lane {owner!r}")
        if replace and name in self._lanes:
            old = self._lanes[name]
            for family in old.families:
                self._family_owner.pop(family, None)
            for scanner in old.scanners:
                if self._scanner_owner.get(scanner) == name:
                    self._scanner_owner.pop(scanner, None)
        normalised = SpecialistLane(
            name=name, description=lane.description,
            families=frozenset(str(f).lower() for f in lane.families),
            scanners=frozenset(str(s).lower() for s in lane.scanners),
            request_budget=int(lane.request_budget or 0),
            time_budget_seconds=float(lane.time_budget_seconds or 0.0))
        self._lanes[name] = normalised
        for family in normalised.families:
            self._family_owner[family] = name
        for scanner in normalised.scanners:
            self._scanner_owner.setdefault(scanner, name)
        return normalised

    @property
    def lanes(self) -> List[SpecialistLane]:
        return [self._lanes[name] for name in sorted(self._lanes)]

    def lane(self, name: str) -> Optional[SpecialistLane]:
        return self._lanes.get(str(name or "").lower())

    def lane_for_family(self, family: str) -> Optional[SpecialistLane]:
        owner = self._family_owner.get(str(family or "").lower())
        return self._lanes.get(owner) if owner else None

    def lane_for_scanner(self, scanner: str) -> Optional[SpecialistLane]:
        owner = self._scanner_owner.get(str(scanner or "").lower())
        return self._lanes.get(owner) if owner else None

    def unowned_families(self) -> List[str]:
        return sorted(set(FAMILIES) - set(self._family_owner))

    def to_dict(self) -> Dict[str, Any]:
        return {"lanes": [lane.to_dict() for lane in self.lanes],
                "unowned_families": self.unowned_families()}


def default_registry() -> LaneRegistry:
    registry = LaneRegistry(_default_lanes())
    missing = registry.unowned_families()
    if missing:  # every known family must have exactly one owner
        raise AssertionError(f"families without a lane: {missing}")
    return registry


def parse_lane_budgets(raw: Any) -> Dict[str, int]:
    """Parse ``auth=100,api=50`` (or a dict) into per-lane request budgets."""
    budgets: Dict[str, int] = {}
    if isinstance(raw, dict):
        items = list(raw.items())
    else:
        items = []
        for chunk in str(raw or "").split(","):
            chunk = chunk.strip()
            if not chunk or "=" not in chunk:
                continue
            name, _, value = chunk.partition("=")
            items.append((name.strip(), value.strip()))
    for name, value in items:
        try:
            budgets[str(name).strip().lower()] = max(0, int(value))
        except (TypeError, ValueError):
            continue
    return budgets


@dataclass
class LaneContext:
    """Fresh scoped context for exactly one objective.

    Created per dispatch, never shared: ``scratch`` is private to this
    objective, signals are a tuple snapshot, and no credential material
    is present -- only the auth context *label*.
    """

    lane: str
    objective_id: str
    endpoint: str
    method: str
    check_family: str
    scanner: str
    signals: Tuple[str, ...] = ()
    priority: float = 0.0
    estimated_requests: int = 1
    estimated_seconds: float = 0.0
    lane_budget_remaining: Optional[int] = None
    scope_host: str = ""
    authorized: bool = False
    auth_context: str = ""
    param: str = ""
    # True when the objective was already terminal at dispatch time
    # (generated from findings after its scanner ran): assigned for
    # accounting so lane outcomes reconcile with the hypothesis
    # ledger, but it never consumed lane budget or execution.
    accounting_only: bool = False
    scratch: Dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        return {"lane": self.lane, "objective_id": self.objective_id,
                "endpoint": self.endpoint, "method": self.method,
                "check_family": self.check_family, "scanner": self.scanner,
                "signals": list(self.signals),
                "priority": round(self.priority, 2),
                "estimated_requests": self.estimated_requests,
                "estimated_seconds": round(self.estimated_seconds, 2),
                "lane_budget_remaining": self.lane_budget_remaining,
                "scope_host": self.scope_host,
                "authorized": self.authorized,
                "auth_context": self.auth_context, "param": self.param,
                "accounting_only": self.accounting_only}


@dataclass
class DispatchAssignment:
    context: LaneContext
    hypothesis: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return self.context.to_dict()


class SpecialistOrchestrator:
    """Deterministic lane dispatch over priced hypotheses."""

    def __init__(self, settings: Any = None,
                 registry: Optional[LaneRegistry] = None,
                 lease_store: Any = None) -> None:
        self.settings = settings
        self.registry = registry or default_registry()
        self.lease_store = lease_store
        self.enabled = bool(
            getattr(settings, "specialist_orchestration_enabled", True))
        self.lease_seconds = float(
            getattr(settings, "lease_seconds", 300) or 300)
        overrides = parse_lane_budgets(
            getattr(settings, "specialist_lane_budgets", ""))
        for name, budget in overrides.items():
            lane = self.registry.lane(name)
            if lane is not None and budget:
                self.registry.register(SpecialistLane(
                    name=lane.name, description=lane.description,
                    families=lane.families, scanners=lane.scanners,
                    request_budget=budget,
                    time_budget_seconds=lane.time_budget_seconds),
                    replace=True)
        self._lock = threading.RLock()
        self._assignments: Dict[str, DispatchAssignment] = {}
        self._skipped: Dict[str, str] = {}
        self._skipped_scanners: Dict[str, str] = {}
        self._lane_planned_requests: Dict[str, int] = {}
        self._lane_planned_seconds: Dict[str, float] = {}
        self._lane_findings: Dict[str, int] = {}
        self._started_at = time.monotonic()

    # -- dispatch ----------------------------------------------------------

    def dispatch(self, hypotheses: Sequence[Any], *,
                 target_url: str = "",
                 voi_planner: Any = None) -> Dict[str, Any]:
        """Assign pending hypotheses to owning lanes within lane budgets.

        Deterministic order (priority, then lane/endpoint/family),
        idempotent per objective: re-dispatching after a planner
        re-ingest only prices genuinely new objectives, so budgets are
        never double-spent.  Over-budget objectives are marked skipped
        on the hypothesis itself with the lane reason.

        With a VOI planner (Wave 56, opt-in) objectives are priced by
        expected verified value per expected request instead of static
        priority, so a binding lane budget is spent on the best-value
        experiments first; objectives below the VOI marginal threshold
        are skipped with that reason rather than consuming lane budget.
        """
        if not self.enabled:
            return {"assigned": 0, "skipped": 0}
        scope_host = urlsplit(target_url or "").netloc.lower()
        voi_skip: Dict[str, str] = {}
        if voi_planner is not None:
            ranked = voi_planner.rank(list(hypotheses))
            ordered = [ph.hyp for ph in ranked]
            voi_skip = {str(getattr(ph.hyp, "hyp_id", "")):
                        "voi marginal below threshold"
                        for ph in ranked
                        if ph.voi_per_request < voi_planner.threshold}
        else:
            ordered = sorted(
                hypotheses,
                key=lambda h: (-float(getattr(h, "priority", 0.0) or 0.0),
                               str(getattr(h, "endpoint", "")),
                               str(getattr(h, "check_family", "")),
                               str(getattr(h, "param", ""))))
        assigned = skipped = 0
        with self._lock:
            for hyp in ordered:
                objective_id = str(getattr(hyp, "hyp_id", "") or "")
                if not objective_id or objective_id in self._assignments:
                    continue
                if objective_id in self._skipped:
                    # A VOI-threshold skip is provisional: posteriors
                    # move, so re-price it on each dispatch round.
                    if voi_planner is not None and \
                            self._skipped[objective_id] == \
                            "voi marginal below threshold" and \
                            objective_id not in voi_skip:
                        del self._skipped[objective_id]
                        if getattr(hyp, "state", "") == "skipped" and \
                                getattr(hyp, "outcome_reason", "") == \
                                "voi marginal below threshold":
                            hyp.state = "pending"
                            hyp.outcome_reason = ""
                    else:
                        continue
                state = str(getattr(hyp, "state", "pending"))
                accounting_only = state not in ("pending", "testing")
                lane = self.registry.lane_for_family(
                    str(getattr(hyp, "check_family", "")))
                if lane is None:
                    self._skipped[objective_id] = "no lane owns this check family"
                    skipped += 1
                    continue
                est_requests = int(getattr(hyp, "estimated_requests", 1) or 1)
                est_seconds = float(getattr(hyp, "estimated_seconds", 0.0) or 0.0)
                planned_req = self._lane_planned_requests.get(lane.name, 0)
                planned_sec = self._lane_planned_seconds.get(lane.name, 0.0)
                reason = ""
                if not accounting_only and objective_id in voi_skip:
                    reason = voi_skip[objective_id]
                elif accounting_only:
                    pass  # already settled: no budget gate, no execution
                elif lane.request_budget and \
                        planned_req + est_requests > lane.request_budget:
                    reason = f"{lane.name} lane request budget exhausted"
                elif lane.time_budget_seconds and \
                        planned_sec + est_seconds > lane.time_budget_seconds:
                    reason = f"{lane.name} lane time budget exhausted"
                if reason:
                    hyp.state = "skipped"
                    hyp.outcome_reason = reason
                    self._skipped[objective_id] = reason
                    self._skipped_scanners[str(
                        getattr(hyp, "scanner", "")).lower()] = reason
                    skipped += 1
                    if self.lease_store is not None:
                        self.lease_store.enqueue(
                            objective_id, "objective", lane=lane.name,
                            payload={"check_family": hyp.check_family,
                                     "scanner": hyp.scanner},
                            priority=float(hyp.priority or 0.0))
                        self.lease_store.cancel(objective_id, reason=reason)
                    continue
                if not accounting_only:
                    self._lane_planned_requests[lane.name] = planned_req + est_requests
                    self._lane_planned_seconds[lane.name] = planned_sec + est_seconds
                remaining = (lane.request_budget - planned_req - est_requests
                             if lane.request_budget and not accounting_only else None)
                context = LaneContext(
                    lane=lane.name, objective_id=objective_id,
                    endpoint=redact_url(str(getattr(hyp, "endpoint", ""))),
                    method=str(getattr(hyp, "method", "GET")).upper(),
                    check_family=str(getattr(hyp, "check_family", "")),
                    scanner=str(getattr(hyp, "scanner", "")).lower(),
                    signals=tuple(str(s) for s in
                                  (getattr(hyp, "signals", []) or [])),
                    priority=float(getattr(hyp, "priority", 0.0) or 0.0),
                    estimated_requests=est_requests,
                    estimated_seconds=est_seconds,
                    lane_budget_remaining=remaining,
                    scope_host=scope_host,
                    authorized=bool(getattr(self.settings, "authorized", False)),
                    auth_context=str(getattr(
                        self.settings, "auth_context_name", "") or ""),
                    param=str(getattr(hyp, "param", "") or ""),
                    accounting_only=accounting_only)
                self._assignments[objective_id] = DispatchAssignment(
                    context=context, hypothesis=hyp)
                assigned += 1
                if self.lease_store is not None:
                    self.lease_store.enqueue(
                        objective_id, "objective", lane=lane.name,
                        payload=context.to_dict(),
                        priority=context.priority)
                    if accounting_only:
                        # Settle the lease to match the hypothesis outcome
                        # so the queue never shows phantom unfinished work.
                        if state == "skipped":
                            self.lease_store.cancel(
                                objective_id,
                                reason=str(getattr(hyp, "outcome_reason", "")
                                           or "skipped"))
                        else:
                            owner = f"{lane.name}:{context.scanner}"
                            if self.lease_store.claim_item(
                                    objective_id, owner,
                                    lease_seconds=self.lease_seconds):
                                self.lease_store.complete(
                                    objective_id, owner,
                                    result={"scanner": context.scanner,
                                            "lane": lane.name,
                                            "outcome": state,
                                            "accounting_only": True})
        return {"assigned": assigned, "skipped": skipped,
                "total_assigned": len(self._assignments),
                "total_skipped": len(self._skipped)}

    def assignments_for_scanner(self, scanner: str,
                                executable_only: bool = False) -> List[DispatchAssignment]:
        name = str(scanner or "").lower()
        return sorted(
            (a for a in self._assignments.values()
             if a.context.scanner == name
             and not (executable_only and a.context.accounting_only)),
            key=lambda a: (-a.context.priority, a.context.objective_id))

    def scanner_blocked(self, scanner: str) -> Optional[str]:
        """Reason when every objective for a scanner was lane-budget-skipped.

        Scanners with no dispatched objectives (discovery/passive) and
        scanners with at least one affordable objective always run.
        """
        name = str(scanner or "").lower()
        if self.assignments_for_scanner(name):
            return None
        return self._skipped_scanners.get(name)

    # -- execution lifecycle (leases) ---------------------------------------

    def claim_scanner_objectives(self, scanner: str) -> List[LaneContext]:
        """Lease this scanner's objectives and return fresh contexts.

        Contexts are rebuilt per claim so a resumed/reclaimed objective
        never inherits another run's scratch state.
        """
        contexts: List[LaneContext] = []
        for assignment in self.assignments_for_scanner(scanner, executable_only=True):
            base = assignment.context
            if self.lease_store is not None:
                owner = f"{base.lane}:{base.scanner}"
                item = self.lease_store.claim_item(
                    base.objective_id, owner,
                    lease_seconds=self.lease_seconds)
                if item is None:
                    continue  # completed elsewhere / live lease: resumable
            contexts.append(LaneContext(
                lane=base.lane, objective_id=base.objective_id,
                endpoint=base.endpoint, method=base.method,
                check_family=base.check_family, scanner=base.scanner,
                signals=tuple(base.signals), priority=base.priority,
                estimated_requests=base.estimated_requests,
                estimated_seconds=base.estimated_seconds,
                lane_budget_remaining=base.lane_budget_remaining,
                scope_host=base.scope_host, authorized=base.authorized,
                auth_context=base.auth_context, param=base.param))
        return contexts

    def complete_scanner_objectives(self, scanner: str, *,
                                    findings: int = 0) -> int:
        done = 0
        if self.lease_store is None:
            return 0
        for assignment in self.assignments_for_scanner(scanner, executable_only=True):
            owner = f"{assignment.context.lane}:{assignment.context.scanner}"
            if self.lease_store.complete(
                    assignment.context.objective_id, owner,
                    result={"scanner": scanner, "findings": int(findings),
                            "lane": assignment.context.lane}):
                done += 1
        return done

    def fail_scanner_objectives(self, scanner: str, *, error: str = "") -> int:
        done = 0
        if self.lease_store is None:
            return 0
        for assignment in self.assignments_for_scanner(scanner, executable_only=True):
            owner = f"{assignment.context.lane}:{assignment.context.scanner}"
            if self.lease_store.fail(
                    assignment.context.objective_id, owner,
                    error=error, retry=True):
                done += 1
        return done

    def cancel_scanner_objectives(self, scanner: str, *,
                                  reason: str = "") -> int:
        done = 0
        if self.lease_store is None:
            return 0
        for assignment in self.assignments_for_scanner(scanner, executable_only=True):
            if self.lease_store.cancel(assignment.context.objective_id,
                                       reason=reason):
                done += 1
        return done

    def cancel_unfinished(self, reason: str = "scan complete") -> int:
        """Cancel objectives that never ran (budget/approval/cancel)."""
        if self.lease_store is None:
            return 0
        cancelled = 0
        for item in self.lease_store.items(limit=10000):
            if item.state in ("queued", "leased"):
                if self.lease_store.cancel(item.item_id, reason=reason):
                    cancelled += 1
        return cancelled

    # -- result merge through the proof gate --------------------------------

    def _finding_family(self, finding: Any) -> str:
        """Classify a finding into a check family for lane attribution.

        Lane ownership is by family, not by scanner: the access scanner
        produces both header-trust (auth lane) and SSRF (injection lane)
        findings, so falling back to the scanner's primary lane
        misattributed every SSRF finding to auth.
        """
        meta = finding.metadata if isinstance(
            getattr(finding, "metadata", None), dict) else {}
        for value in (meta.get("check_family"), meta.get("candidate_kind"),
                      meta.get("type"), getattr(finding, "category", "")):
            family = str(value or "").strip().lower().replace("_", "-")
            if family in FAMILIES:
                return family
        text = (f"{getattr(finding, 'category', '')} "
                f"{getattr(finding, 'title', '')} "
                f"{meta.get('type', '')}").lower()
        # Longest keyword first so "stored xss" beats "xss" and
        # "server-side request" beats generic "header" style matches.
        best_family, best_len = "", 0
        for family, keywords in _FINDING_FAMILY_KEYWORDS.items():
            for keyword in keywords:
                if keyword in text and len(keyword) > best_len:
                    best_family, best_len = family, len(keyword)
        return best_family

    def _tag_finding(self, scanner: str, finding: Any,
                     assignments: Sequence[DispatchAssignment],
                     primary: Optional[SpecialistLane],
                     enforce_receipt_gate: Any) -> Tuple[str, bool]:
        if not isinstance(getattr(finding, "metadata", None), dict):
            finding.metadata = {}
        meta = finding.metadata
        finding_path = urlsplit(str(getattr(finding, "url", "") or "")).path
        family = self._finding_family(finding)
        # Prefer objectives matching both endpoint and family; then any
        # objective for the family on this endpoint from another scanner
        # (late accounting assignments included); then path-only.
        matched = [a for a in assignments
                   if urlsplit(a.context.endpoint).path == finding_path
                   and (not family or a.context.check_family == family)]
        if not matched and family:
            matched = [a for a in self._assignments.values()
                       if urlsplit(a.context.endpoint).path == finding_path
                       and a.context.check_family == family]
        if not matched:
            matched = [a for a in assignments
                       if urlsplit(a.context.endpoint).path == finding_path]
        family_lane = self.registry.lane_for_family(family) if family else None
        lane_name = matched[0].context.lane if matched else (
            family_lane.name if family_lane else (
                primary.name if primary else "unassigned"))
        meta["specialist_lane"] = lane_name
        if family:
            meta.setdefault("check_family", family)
        if matched:
            meta["objective_ids"] = [a.context.objective_id for a in matched]
        downgraded = False
        if enforce_receipt_gate is not None:
            effective, reason, receipt_verified = enforce_receipt_gate(
                finding, mutate=False)
            meta["proof_gate"] = {
                "effective_confidence": effective,
                "downgrade_reason": reason,
                "receipt_verified": receipt_verified,
            }
            downgraded = bool(reason)
        return lane_name, downgraded

    def merge_result(self, scanner: str, result: Any) -> Dict[str, Any]:
        """Tag a scanner result's findings with lane/objectives + proof gate.

        Effective confidence comes from the receipt-verbatim gate, so a
        lane can never smuggle an unproven VERIFIED into the report.
        """
        assignments = self.assignments_for_scanner(scanner)
        primary = self.registry.lane_for_scanner(scanner)
        downgraded = 0
        try:
            from .validation.receipt import enforce_receipt_gate
        except Exception:  # pragma: no cover - gate is in-tree
            enforce_receipt_gate = None  # type: ignore
        for finding in getattr(result, "findings", []) or []:
            lane_name, was_downgraded = self._tag_finding(
                scanner, finding, assignments, primary, enforce_receipt_gate)
            if was_downgraded:
                downgraded += 1
            with self._lock:
                self._lane_findings[lane_name] = \
                    self._lane_findings.get(lane_name, 0) + 1
        return {"scanner": scanner,
                "lane": primary.name if primary else "unassigned",
                "objectives": len(assignments),
                "findings": len(getattr(result, "findings", []) or []),
                "proof_gate_downgrades": downgraded}

    def retag_findings(self, recon: Any) -> int:
        """Re-tag every finding after final dispatch + validation.

        Findings produced before their objective existed (late
        hypotheses generated from findings) and findings whose
        confidence changed in validation get correct lane/objective/
        proof-gate metadata; lane finding counts are rebuilt from
        scratch so nothing double-counts.
        """
        try:
            from .validation.receipt import enforce_receipt_gate
        except Exception:  # pragma: no cover - gate is in-tree
            enforce_receipt_gate = None  # type: ignore
        counts: Dict[str, int] = {}
        tagged = 0
        for result in getattr(recon, "scan_results", []) or []:
            scanner = str(getattr(result, "scanner_name", "") or "").lower()
            assignments = self.assignments_for_scanner(scanner)
            primary = self.registry.lane_for_scanner(scanner)
            for finding in getattr(result, "findings", []) or []:
                lane_name, _ = self._tag_finding(
                    scanner, finding, assignments, primary,
                    enforce_receipt_gate)
                counts[lane_name] = counts.get(lane_name, 0) + 1
                tagged += 1
        with self._lock:
            self._lane_findings = counts
        return tagged

    # -- summary -------------------------------------------------------------

    def summary(self, traffic_rows: Sequence[Any] = ()) -> Dict[str, Any]:
        actual_by_scanner: Dict[str, int] = {}
        for row in traffic_rows or ():
            source = str(getattr(row, "source", "") or "").lower()
            actual_by_scanner[source] = actual_by_scanner.get(source, 0) + 1
        lanes: Dict[str, Any] = {}
        for lane in self.registry.lanes:
            assigned = [a for a in self._assignments.values()
                        if a.context.lane == lane.name]
            # Attribute actual scanner traffic to lanes by objective share.
            actual = 0.0
            scanners = {a.context.scanner for a in assigned}
            for scanner in scanners:
                total_for_scanner = len(self.assignments_for_scanner(scanner))
                lane_share = len([a for a in assigned
                                  if a.context.scanner == scanner])
                if total_for_scanner:
                    actual += actual_by_scanner.get(scanner, 0) * \
                        lane_share / total_for_scanner
            outcomes: Dict[str, int] = {}
            for assignment in assigned:
                state = str(getattr(assignment.hypothesis, "state", "")
                            or "pending")
                outcomes[state] = outcomes.get(state, 0) + 1
            lanes[lane.name] = {
                "description": lane.description,
                "families": sorted(lane.families),
                "objectives": len(assigned),
                "accounting_only_objectives": len(
                    [a for a in assigned if a.context.accounting_only]),
                "outcomes": dict(sorted(outcomes.items())),
                "planned_requests": self._lane_planned_requests.get(lane.name, 0),
                "planned_seconds": round(
                    self._lane_planned_seconds.get(lane.name, 0.0), 2),
                "request_budget": lane.request_budget or None,
                "actual_requests_attributed": round(actual, 1),
                "findings": self._lane_findings.get(lane.name, 0),
            }
        return {
            "enabled": self.enabled,
            "lanes": lanes,
            "total_objectives": len(self._assignments),
            "skipped_objectives": len(self._skipped),
            "skipped_reasons": dict(sorted(
                {r: list(self._skipped.values()).count(r)
                 for r in set(self._skipped.values())}.items())),
            "registry": self.registry.to_dict(),
            "elapsed_seconds": round(time.monotonic() - self._started_at, 2),
        }

    def to_dict(self, traffic_rows: Sequence[Any] = ()) -> Dict[str, Any]:
        return {"summary": self.summary(traffic_rows),
                "assignments": [a.to_dict() for a in sorted(
                    self._assignments.values(),
                    key=lambda a: (-a.context.priority,
                                   a.context.objective_id))[:500]]}
