"""OPPLAN: deterministic DAG planner/executor for engagement tasks.

Clean-room design.  An operation plan is a set of tasks with explicit
dependencies; the planner turns it into one deterministic execution
order and the executor walks that order under hard rails:

* **deterministic topological order** -- Kahn's algorithm, ready tasks
  taken by (priority desc, id asc), so the same plan always produces
  the same order regardless of insertion order or dict iteration.
* **validation before anything runs** -- duplicate ids, unknown or
  self dependencies, and cycles (reported as a concrete path) are
  rejected up front.
* **leases** -- a task is claimed by an owner for a bounded TTL before
  it runs; heartbeats extend, expiry makes it reclaimable.  The same
  claim/complete/fail API serves external workers, so a crashed
  executor's in-flight task is recovered, not lost or duplicated.
* **budgets** -- caps on executed-task count, total task cost, and
  wall-clock seconds (injectable clock), checked before every task.
  A task that does not fit the remaining cost budget is skipped (a
  cheaper independent task may still run); exhausting the count or
  time budget halts the plan.
* **kill switch** -- duck-typed (``engaged`` / ``check()``, e.g.
  :class:`app.universal.KillSwitch`), checked before every task;
  engaging it cancels everything not yet terminal.
* **failure propagation** -- dependents of a failed/skipped/cancelled
  task are skipped transitively with the reason recorded; independent
  branches continue unless ``fail_fast`` is set.  Bounded retries via
  ``max_attempts``.
* **replayable ledger** -- every transition is an append-only,
  hash-chained event (``prev_hash`` -> ``hash``).  The ledger can be
  verified for tampering and replayed to reconstruct final task
  states without trusting the executor's in-memory view.
* **dry-run by default** -- ``run()`` plans and ledgers the order;
  handlers only fire with ``dry_run=False``.

Command tasks (``command=[...]`` argv) run through
:mod:`app.sandbox` via :func:`sandbox_command_handler`, inheriting its
allowlist/timeout/env/cwd rails.  Plain handler callables are the
caller's code -- a per-task ``timeout_seconds`` bounds them with a
daemon thread, which can abandon but not kill a stuck handler; use
sandbox command tasks when a hard kill matters.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

STATES = ("pending", "leased", "completed", "failed", "skipped", "cancelled")
_TERMINAL = frozenset({"completed", "failed", "skipped", "cancelled"})
_GENESIS = "0" * 64


class OpPlanError(ValueError):
    """Invalid plan (cycle, unknown dependency, duplicate id, ...)."""


def _now_iso(clock: Callable[[], float]) -> str:
    return datetime.fromtimestamp(clock(), tz=timezone.utc).isoformat()


@dataclass
class OpTask:
    id: str
    title: str = ""
    kind: str = ""
    deps: Tuple[str, ...] = ()
    priority: float = 0.0
    cost: float = 1.0
    timeout_seconds: Optional[float] = None
    max_attempts: int = 1
    command: Tuple[str, ...] = ()  # argv for sandbox command tasks
    payload: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.id = str(self.id or "").strip()
        # Preserve order while deduplicating dependency IDs.
        self.deps = tuple(dict.fromkeys(
            str(d).strip() for d in self.deps if str(d).strip()))
        self.command = tuple(str(c) for c in self.command)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OpTask":
        data = dict(data or {})
        return cls(
            id=str(data.get("id") or ""),
            title=str(data.get("title") or ""),
            kind=str(data.get("kind") or ""),
            deps=tuple(data.get("deps") or data.get("depends_on") or ()),
            priority=float(data.get("priority") or 0.0),
            cost=float(data.get("cost", 1.0)),
            timeout_seconds=(None if data.get("timeout_seconds") is None
                             else float(data["timeout_seconds"])),
            max_attempts=int(data.get("max_attempts") or 1),
            command=tuple(data.get("command") or ()),
            payload=dict(data.get("payload") or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "title": self.title, "kind": self.kind,
                "deps": list(self.deps), "priority": self.priority,
                "cost": self.cost, "timeout_seconds": self.timeout_seconds,
                "max_attempts": self.max_attempts,
                "command": list(self.command), "payload": dict(self.payload)}


@dataclass
class OpBudget:
    max_tasks: Optional[int] = None    # executed attempts cap
    max_cost: Optional[float] = None   # summed task cost cap
    max_seconds: Optional[float] = None  # wall-clock cap for the run

    @classmethod
    def from_dict(cls, data: Optional[Mapping[str, Any]]) -> "OpBudget":
        data = dict(data or {})
        return cls(
            max_tasks=(None if data.get("max_tasks") is None
                       else int(data["max_tasks"])),
            max_cost=(None if data.get("max_cost") is None
                      else float(data["max_cost"])),
            max_seconds=(None if data.get("max_seconds") is None
                         else float(data["max_seconds"])),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {"max_tasks": self.max_tasks, "max_cost": self.max_cost,
                "max_seconds": self.max_seconds}


@dataclass
class _TaskRuntime:
    state: str = "pending"
    owner: str = ""
    lease_expires_at: float = 0.0
    attempts: int = 0
    reclaims: int = 0
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    reason: str = ""


@dataclass
class OpRunResult:
    plan_name: str
    order: List[str] = field(default_factory=list)       # planned topo order
    executed: List[str] = field(default_factory=list)    # attempts, in order
    states: Dict[str, str] = field(default_factory=dict)
    results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    errors: Dict[str, str] = field(default_factory=dict)
    spent_cost: float = 0.0
    elapsed_seconds: float = 0.0
    dry_run: bool = True
    halted_reason: str = ""  # "" | kill_switch | budget_tasks | budget_seconds
    ledger: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.halted_reason and all(
            s == "completed" for s in self.states.values())

    def to_dict(self) -> Dict[str, Any]:
        return {"plan": self.plan_name, "order": list(self.order),
                "executed": list(self.executed), "states": dict(self.states),
                "results": dict(self.results), "errors": dict(self.errors),
                "spent_cost": self.spent_cost,
                "elapsed_seconds": round(self.elapsed_seconds, 3),
                "dry_run": self.dry_run, "halted_reason": self.halted_reason,
                "ok": self.ok, "ledger": list(self.ledger)}


class OpPlan:
    """A validated task DAG with leases, budgets, and a hash-chained ledger."""

    def __init__(self, name: str = "opplan",
                 tasks: Sequence[OpTask] = (),
                 budget: Optional[OpBudget] = None, *,
                 fail_fast: bool = False,
                 lease_seconds: float = 300.0,
                 kill_switch: Any = None,
                 clock: Optional[Callable[[], float]] = None) -> None:
        self.name = str(name or "opplan")
        self.budget = budget or OpBudget()
        self.fail_fast = bool(fail_fast)
        self.lease_seconds = float(lease_seconds)
        self.kill_switch = kill_switch
        self._clock = clock or time.time
        self.tasks: Dict[str, OpTask] = {}
        self._runtime: Dict[str, _TaskRuntime] = {}
        self.ledger: List[Dict[str, Any]] = []
        self._lock = threading.RLock()
        for task in tasks:
            self.add(task)
        self._record("plan_created", "", {"tasks": sorted(self.tasks),
                                          "budget": self.budget.to_dict()})

    # -- construction / validation -----------------------------------------

    def add(self, task: OpTask) -> OpTask:
        if not task.id:
            raise OpPlanError("task id is required")
        if task.id in self.tasks:
            raise OpPlanError(f"duplicate task id: {task.id}")
        if task.cost < 0:
            raise OpPlanError(f"task {task.id}: cost must be >= 0")
        if task.max_attempts < 1:
            raise OpPlanError(f"task {task.id}: max_attempts must be >= 1")
        if task.timeout_seconds is not None and task.timeout_seconds <= 0:
            raise OpPlanError(f"task {task.id}: timeout_seconds must be positive")
        self.tasks[task.id] = task
        self._runtime[task.id] = _TaskRuntime()
        return task

    def validate(self) -> List[str]:
        errors: List[str] = []
        for task in self.tasks.values():
            for dep in task.deps:
                if dep == task.id:
                    errors.append(f"task {task.id} depends on itself")
                elif dep not in self.tasks:
                    errors.append(f"task {task.id} depends on unknown task {dep}")
        cycle = self._find_cycle()
        if cycle:
            errors.append("dependency cycle: " + " -> ".join(cycle))
        return errors

    def _find_cycle(self) -> List[str]:
        # Iterative DFS over dep edges; returns one concrete cycle path.
        WHITE, GREY, BLACK = 0, 1, 2
        color = {tid: WHITE for tid in self.tasks}
        for root in sorted(self.tasks):
            if color[root] != WHITE:
                continue
            stack: List[Tuple[str, int]] = [(root, 0)]
            path: List[str] = []
            while stack:
                node, idx = stack[-1]
                if idx == 0:
                    color[node] = GREY
                    path.append(node)
                deps = [d for d in self.tasks[node].deps if d in self.tasks]
                if idx < len(deps):
                    stack[-1] = (node, idx + 1)
                    nxt = deps[idx]
                    if color[nxt] == GREY:
                        start = path.index(nxt)
                        return path[start:] + [nxt]
                    if color[nxt] == WHITE:
                        stack.append((nxt, 0))
                else:
                    color[node] = BLACK
                    path.pop()
                    stack.pop()
        return []

    def order(self) -> List[str]:
        """Deterministic topological order: priority desc, then id asc."""
        errors = self.validate()
        if errors:
            raise OpPlanError("; ".join(errors))
        indegree = {tid: 0 for tid in self.tasks}
        dependents: Dict[str, List[str]] = {tid: [] for tid in self.tasks}
        for task in self.tasks.values():
            for dep in task.deps:
                indegree[task.id] += 1
                dependents[dep].append(task.id)
        ready = [tid for tid, deg in indegree.items() if deg == 0]
        out: List[str] = []
        while ready:
            ready.sort(key=lambda tid: (-self.tasks[tid].priority, tid))
            node = ready.pop(0)
            out.append(node)
            for child in dependents[node]:
                indegree[child] -= 1
                if indegree[child] == 0:
                    ready.append(child)
        return out

    def dependents_of(self, task_id: str) -> List[str]:
        return sorted(t.id for t in self.tasks.values() if task_id in t.deps)

    def waves(self) -> List[List[str]]:
        """Deterministic topological layers (tasks in a wave share no deps)."""
        errors = self.validate()
        if errors:
            raise OpPlanError("; ".join(errors))
        indegree = {tid: len(self.tasks[tid].deps) for tid in self.tasks}
        dependents: Dict[str, List[str]] = {tid: [] for tid in self.tasks}
        for task in self.tasks.values():
            for dep in task.deps:
                dependents[dep].append(task.id)
        current = [tid for tid, deg in indegree.items() if deg == 0]
        layers: List[List[str]] = []
        while current:
            current.sort(key=lambda tid: (-self.tasks[tid].priority, tid))
            layers.append(list(current))
            nxt: List[str] = []
            for node in current:
                for child in dependents[node]:
                    indegree[child] -= 1
                    if indegree[child] == 0:
                        nxt.append(child)
            current = nxt
        return layers

    def critical_path(self) -> List[str]:
        """Longest cost-weighted dependency chain (deterministic tie-break)."""
        ordered = self.order()
        if not ordered:
            return []
        best_cost: Dict[str, float] = {}
        best_path: Dict[str, Tuple[str, ...]] = {}
        for tid in ordered:
            task = self.tasks[tid]
            if not task.deps:
                best_cost[tid] = task.cost
                best_path[tid] = (tid,)
                continue
            pred = max(
                task.deps,
                key=lambda d: (best_cost[d], -len(best_path[d]), d),
            )
            best_cost[tid] = best_cost[pred] + task.cost
            best_path[tid] = best_path[pred] + (tid,)
        end = max(
            ordered,
            key=lambda tid: (best_cost[tid], len(best_path[tid]), tid),
        )
        return list(best_path[end])

    def summary(self) -> Dict[str, Any]:
        layers = self.waves()
        crit = self.critical_path()
        return {
            "plan": self.name,
            "tasks": len(self.tasks),
            "order": self.order(),
            "waves": layers,
            "max_parallelism": max((len(w) for w in layers), default=0),
            "critical_path": crit,
            "critical_path_cost": round(
                sum(self.tasks[tid].cost for tid in crit), 4),
            "budget": self.budget.to_dict(),
        }

    # -- ledger --------------------------------------------------------------

    def _record(self, event_type: str, task_id: str,
                detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self._lock:
            prev = self.ledger[-1]["hash"] if self.ledger else _GENESIS
            event: Dict[str, Any] = {
                "seq": len(self.ledger), "at": _now_iso(self._clock),
                "plan": self.name, "type": event_type, "task": task_id,
                "detail": dict(detail or {}), "prev_hash": prev,
            }
            canonical = json.dumps(event, sort_keys=True, default=str)
            event["hash"] = hashlib.sha256(
                (prev + canonical).encode("utf-8")).hexdigest()
            self.ledger.append(event)
            return event

    def export_ledger_jsonl(self) -> str:
        return "".join(json.dumps(e, default=str) + "\n" for e in self.ledger)

    # -- state views -----------------------------------------------------------

    def state(self, task_id: str) -> str:
        return self._runtime[task_id].state

    def states(self) -> Dict[str, str]:
        return {tid: rt.state for tid, rt in sorted(self._runtime.items())}

    def task_status(self, task_id: str) -> Dict[str, Any]:
        rt = self._runtime[task_id]
        return {"id": task_id, "state": rt.state, "owner": rt.owner,
                "lease_expires_at": rt.lease_expires_at or None,
                "attempts": rt.attempts, "reclaims": rt.reclaims,
                "result": dict(rt.result), "error": rt.error,
                "reason": rt.reason}

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "budget": self.budget.to_dict(),
                "fail_fast": self.fail_fast,
                "tasks": [self.tasks[tid].to_dict() for tid in self.order()],
                "states": self.states()}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], **kw: Any) -> "OpPlan":
        data = dict(data or {})
        tasks = [OpTask.from_dict(t) for t in (data.get("tasks") or [])]
        return cls(name=str(data.get("name") or "opplan"), tasks=tasks,
                   budget=OpBudget.from_dict(data.get("budget")),
                   fail_fast=bool(data.get("fail_fast", False)), **kw)

    # -- leases (external-worker API) -------------------------------------------

    def _deps_completed(self, task_id: str) -> bool:
        return all(self._runtime[d].state == "completed"
                   for d in self.tasks[task_id].deps)

    def _reclaim_expired(self) -> None:
        now = self._clock()
        for tid, rt in self._runtime.items():
            if rt.state == "leased" and rt.lease_expires_at <= now:
                rt.state, rt.owner, rt.lease_expires_at = "pending", "", 0.0
                rt.reclaims += 1
                self._record("lease_expired", tid, {"reclaims": rt.reclaims})

    def claim_next(self, owner: str,
                   ttl: Optional[float] = None) -> Optional[OpTask]:
        """Lease the next ready task (deps completed) to ``owner``."""
        with self._lock:
            self._reclaim_expired()
            ready = [tid for tid, rt in self._runtime.items()
                     if rt.state == "pending" and self._deps_completed(tid)]
            if not ready:
                return None
            ready.sort(key=lambda tid: (-self.tasks[tid].priority, tid))
            return self._claim(ready[0], owner, ttl)

    def _claim(self, task_id: str, owner: str,
               ttl: Optional[float] = None) -> OpTask:
        rt = self._runtime[task_id]
        rt.state, rt.owner = "leased", str(owner)
        rt.lease_expires_at = self._clock() + float(
            self.lease_seconds if ttl is None else ttl)
        self._record("task_leased", task_id,
                     {"owner": rt.owner, "lease_expires_at": rt.lease_expires_at})
        return self.tasks[task_id]

    def heartbeat(self, task_id: str, owner: str,
                  ttl: Optional[float] = None) -> bool:
        with self._lock:
            rt = self._runtime[task_id]
            if rt.state != "leased" or rt.owner != str(owner):
                return False
            rt.lease_expires_at = self._clock() + float(
                self.lease_seconds if ttl is None else ttl)
            self._record("task_heartbeat", task_id, {"owner": rt.owner})
            return True

    def complete(self, task_id: str, owner: str,
                 result: Optional[Dict[str, Any]] = None) -> bool:
        with self._lock:
            rt = self._runtime[task_id]
            if rt.state == "completed":
                return True  # idempotent
            if rt.state != "leased" or rt.owner != str(owner):
                return False
            rt.state, rt.owner, rt.lease_expires_at = "completed", "", 0.0
            rt.result = dict(result or {})
            self._record("task_completed", task_id, {"result": rt.result})
            return True

    def fail(self, task_id: str, owner: str, error: str = "") -> bool:
        with self._lock:
            rt = self._runtime[task_id]
            if rt.state in _TERMINAL:
                return rt.state == "failed"
            if rt.state != "leased" or rt.owner != str(owner):
                return False
            rt.attempts += 1
            rt.error = str(error or "failed")
            rt.owner, rt.lease_expires_at = "", 0.0
            if rt.attempts < self.tasks[task_id].max_attempts:
                rt.state = "pending"
                self._record("task_retry", task_id,
                             {"attempts": rt.attempts, "error": rt.error})
            else:
                rt.state = "failed"
                self._record("task_failed", task_id, {"error": rt.error})
                self._propagate_skips()
            return True

    # -- failure propagation ------------------------------------------------------

    def _propagate_skips(self) -> None:
        changed = True
        while changed:
            changed = False
            for tid in sorted(self.tasks):
                rt = self._runtime[tid]
                if rt.state != "pending":
                    continue
                bad = [d for d in self.tasks[tid].deps
                       if self._runtime[d].state in ("failed", "skipped", "cancelled")]
                if bad:
                    rt.state = "skipped"
                    rt.reason = f"dependency {bad[0]} {self._runtime[bad[0]].state}"
                    self._record("task_skipped", tid, {"reason": rt.reason})
                    changed = True
            if self.fail_fast and any(
                    rt.state == "failed" for rt in self._runtime.values()):
                for tid in sorted(self.tasks):
                    rt = self._runtime[tid]
                    if rt.state == "pending":
                        rt.state, rt.reason = "skipped", "fail_fast after failure"
                        self._record("task_skipped", tid, {"reason": rt.reason})
                        changed = True

    def _kill_engaged(self) -> bool:
        return bool(self.kill_switch is not None
                    and getattr(self.kill_switch, "engaged", False))

    # -- execution ------------------------------------------------------------------

    def run(self, handler: Optional[Callable[[OpTask, Dict[str, Any]], Any]] = None,
            *, dry_run: bool = True, owner: str = "opplan-executor"
            ) -> OpRunResult:
        """Walk the plan.  Dry-run (default) only ledgers the order.

        ``handler(task, context)`` returns a result dict / None (success)
        or False / raises (failure).  ``context`` carries ``results`` of
        completed dependencies and the plan itself.  Tasks with a
        ``command`` and no handler fail closed -- pass
        :func:`sandbox_command_handler` to execute them.
        """
        order = self.order()  # raises on invalid plan
        result = OpRunResult(plan_name=self.name, order=list(order),
                             dry_run=bool(dry_run))
        started = self._clock()
        if dry_run:
            self._record("plan_dry_run", "", {"order": list(order)})
            result.states = self.states()
            result.ledger = list(self.ledger)
            return result

        executed_attempts = 0
        while True:
            if self._kill_engaged():
                for tid in sorted(self.tasks):
                    rt = self._runtime[tid]
                    if rt.state not in _TERMINAL:
                        rt.state, rt.reason = "cancelled", "kill switch engaged"
                        rt.owner, rt.lease_expires_at = "", 0.0
                        self._record("task_cancelled", tid, {"reason": rt.reason})
                result.halted_reason = "kill_switch"
                self._record("plan_halted", "", {"reason": "kill_switch"})
                break
            self._propagate_skips()
            with self._lock:
                self._reclaim_expired()
                ready = [tid for tid, rt in self._runtime.items()
                         if rt.state == "pending" and self._deps_completed(tid)]
            if not ready:
                break
            ready.sort(key=lambda tid: (-self.tasks[tid].priority, tid))
            task = self.tasks[ready[0]]
            elapsed = self._clock() - started
            # Budget gates, checked before the attempt is charged.
            if (self.budget.max_tasks is not None
                    and executed_attempts >= self.budget.max_tasks):
                result.halted_reason = "budget_tasks"
                self._skip_remaining("task budget exhausted")
                self._record("plan_halted", "", {"reason": "budget_tasks"})
                break
            if (self.budget.max_seconds is not None
                    and elapsed >= self.budget.max_seconds):
                result.halted_reason = "budget_seconds"
                self._skip_remaining("time budget exhausted")
                self._record("plan_halted", "", {"reason": "budget_seconds"})
                break
            if (self.budget.max_cost is not None
                    and result.spent_cost + task.cost > self.budget.max_cost):
                rt = self._runtime[task.id]
                rt.state = "skipped"
                rt.reason = (f"cost budget: {result.spent_cost}+{task.cost} "
                             f"> {self.budget.max_cost}")
                self._record("task_skipped", task.id, {"reason": rt.reason})
                continue

            result.spent_cost += task.cost
            executed_attempts += 1
            result.executed.append(task.id)
            with self._lock:
                self._claim(task.id, owner)
            self._record("task_started", task.id,
                         {"attempt": self._runtime[task.id].attempts + 1,
                          "cost": task.cost})
            context = {
                "plan": self,
                "results": {d: dict(self._runtime[d].result)
                            for d in task.deps},
            }
            ok, payload, error = self._invoke(handler, task, context)
            if ok:
                self.complete(task.id, owner, payload)
            else:
                self.fail(task.id, owner, error)

        result.elapsed_seconds = self._clock() - started
        result.states = self.states()
        result.results = {tid: dict(rt.result) for tid, rt in
                          self._runtime.items() if rt.state == "completed"}
        result.errors = {tid: rt.error for tid, rt in self._runtime.items()
                         if rt.error}
        self._record("plan_finished", "",
                     {"states": result.states,
                      "halted_reason": result.halted_reason,
                      "spent_cost": result.spent_cost})
        result.ledger = list(self.ledger)
        return result

    def _skip_remaining(self, reason: str) -> None:
        for tid in sorted(self.tasks):
            rt = self._runtime[tid]
            if rt.state == "pending":
                rt.state, rt.reason = "skipped", reason
                self._record("task_skipped", tid, {"reason": reason})

    def _invoke(self, handler: Optional[Callable[..., Any]], task: OpTask,
                context: Dict[str, Any]) -> Tuple[bool, Dict[str, Any], str]:
        if handler is None:
            return False, {}, ("no handler supplied"
                               + (" (command task needs sandbox_command_handler)"
                                  if task.command else ""))
        box: Dict[str, Any] = {}

        def _call() -> None:
            try:
                box["value"] = handler(task, context)
            except Exception as exc:  # handler failure = task failure
                box["error"] = f"{type(exc).__name__}: {exc}"

        if task.timeout_seconds is not None:
            thread = threading.Thread(target=_call, daemon=True)
            thread.start()
            thread.join(timeout=task.timeout_seconds)
            if thread.is_alive():
                return False, {}, f"handler timeout after {task.timeout_seconds}s"
        else:
            _call()
        if "error" in box:
            return False, {}, str(box["error"])
        value = box.get("value")
        if value is False:
            return False, {}, "handler returned False"
        if isinstance(value, dict):
            return True, value, ""
        if value is None or value is True:
            return True, {}, ""
        return True, {"value": value}, ""


def sandbox_command_handler(sandbox: Any) -> Callable[[OpTask, Dict[str, Any]], Any]:
    """Handler executing ``task.command`` argv through an app.sandbox.Sandbox.

    The sandbox's own dry-run flag still applies: a dry-run sandbox
    yields ``planned`` results, which count as task failure here so a
    plan never reports success for work that did not run -- construct
    the sandbox with ``dry_run=False`` (or pass execute via policy
    review) for live command plans.
    """
    def _handler(task: OpTask, context: Dict[str, Any]) -> Any:
        if not task.command:
            raise ValueError(f"task {task.id} has no command")
        timeout = task.timeout_seconds
        # execute=None: the sandbox's own dry_run flag decides.
        res = sandbox.run(list(task.command), timeout=timeout)
        if res.decision == "denied":
            raise PermissionError(f"sandbox denied {task.id}: {res.reason}")
        if res.decision == "timeout":
            raise TimeoutError(f"sandbox timeout {task.id}: {res.reason}")
        if res.decision != "executed":
            raise RuntimeError(f"sandbox {res.decision} for {task.id}: {res.reason}")
        if res.exit_code != 0:
            raise RuntimeError(
                f"command exited {res.exit_code}: {res.stderr.strip()[:500]}")
        return {"exit_code": res.exit_code, "stdout": res.stdout,
                "stderr": res.stderr, "duration": round(res.duration, 3),
                "stdout_truncated": res.stdout_truncated}
    return _handler


# -- ledger verification / replay (standalone, trust nothing) -------------------

def verify_ledger(events: Sequence[Mapping[str, Any]]) -> Tuple[bool, str]:
    """Check seq continuity and the hash chain.  (ok, reason)."""
    prev = _GENESIS
    for idx, raw in enumerate(events):
        event = dict(raw)
        if event.get("seq") != idx:
            return False, f"seq gap at {idx}: got {event.get('seq')}"
        if event.get("prev_hash") != prev:
            return False, f"prev_hash mismatch at seq {idx}"
        claimed = event.pop("hash", "")
        canonical = json.dumps(event, sort_keys=True, default=str)
        actual = hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()
        if claimed != actual:
            return False, f"hash mismatch at seq {idx} (tampered or corrupt)"
        prev = claimed
    return True, ""


def replay_ledger(events: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Reconstruct final task states from ledger events alone."""
    states: Dict[str, str] = {}
    results: Dict[str, Any] = {}
    halted = ""
    for raw in events:
        event = dict(raw)
        etype, task = event.get("type", ""), event.get("task", "")
        detail = event.get("detail") or {}
        if etype == "plan_created":
            for tid in detail.get("tasks") or []:
                states.setdefault(tid, "pending")
        elif etype == "task_leased" and task:
            states[task] = "leased"
        elif etype == "lease_expired" and task:
            states[task] = "pending"
        elif etype == "task_retry" and task:
            states[task] = "pending"
        elif etype == "task_completed" and task:
            states[task] = "completed"
            results[task] = detail.get("result") or {}
        elif etype == "task_failed" and task:
            states[task] = "failed"
        elif etype == "task_skipped" and task:
            states[task] = "skipped"
        elif etype == "task_cancelled" and task:
            states[task] = "cancelled"
        elif etype == "plan_halted":
            halted = str(detail.get("reason") or "")
    return {"states": states, "results": results, "halted_reason": halted}
