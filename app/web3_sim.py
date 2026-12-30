"""Local fork-simulation tier for the Web3 lane (deterministic, offline).

A small EVM-lite / state-machine simulator over an operator-provided
contract *model* or fixture source.  It models balances, per-account
credits, ownership, a reentrancy callback and guard/CEI behaviour --
enough to confirm or refute a planted reentrancy or access-control
flaw *inside the model* and emit a step trace as evidence.

Hard rails:
  * No chain, node, RPC endpoint or fork service is ever contacted.
    Models carrying fork/RPC/network fields are refused outright.
  * No real EVM bytecode is executed; this is a bounded model.
  * A confirmed simulation is tier ``simulated`` with confidence at
    most ``LIKELY`` -- never VERIFIED / proof-gated from simulation
    alone, because the model is only as faithful as the fixture.
  * Depth, steps, trace length and amounts are capped; malformed
    models degrade to an inconclusive result instead of raising.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import Finding, Severity

MAX_DEPTH = 64
MAX_STEPS = 1000
MAX_TRACE = 200
MAX_AMOUNT = 10 ** 24
MAX_ACCOUNTS = 100

_NETWORK_KEY_RE = re.compile(
    r"(?i)(fork|rpc|endpoint|provider|mainnet|testnet|node_url|"
    r"chain_url|ws_url|http_url|url$)")
_EFFECT_BY_NAME = (
    (re.compile(r"(?i)set_?owner|transfer_?ownership|change_?owner"),
     "set_owner"),
    (re.compile(r"(?i)mint"), "mint"),
    (re.compile(r"(?i)withdraw_?all|sweep|drain|rescue"), "drain"),
    (re.compile(r"(?i)pause"), "pause"),
    (re.compile(r"(?i)upgrade|set_?implementation"), "set_implementation"),
    (re.compile(r"(?i)grant_?role|add_?minter"), "grant_role"),
    (re.compile(r"(?i)burn"), "burn"),
)


@dataclass
class SimResult:
    confirmed: bool = False
    verdict: str = "inconclusive"  # confirmed | refuted | inconclusive
    scenario: str = ""
    trace: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    final_state: Dict[str, Any] = field(default_factory=dict)
    attacker_gain: int = 0
    entitled: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "confirmed": self.confirmed,
            "verdict": self.verdict,
            "scenario": self.scenario,
            "trace": list(self.trace),
            "attacker_gain": self.attacker_gain,
            "entitled": self.entitled,
            "final_state": dict(self.final_state),
            "errors": list(self.errors),
            "findings": [f.to_dict() for f in self.findings],
        }


class _Revert(Exception):
    pass


def _amount(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value.strip())
    return None


def _network_keys(data: Any, depth: int = 0) -> List[str]:
    found: List[str] = []
    if depth > 6:
        return found
    if isinstance(data, dict):
        for key, val in list(data.items())[:200]:
            name = str(key)
            if _NETWORK_KEY_RE.search(name) and val not in (None, "",
                                                           False):
                found.append(name)
            found.extend(_network_keys(val, depth + 1))
    elif isinstance(data, (list, tuple)):
        for item in list(data)[:50]:
            found.extend(_network_keys(item, depth + 1))
    return found


def _unwrap(model: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(model, dict):
        return None
    for key in ("simulation", "fork_simulation", "contract_model",
                "model", "sim"):
        inner = model.get(key)
        if isinstance(inner, dict):
            merged = dict(inner)
            for outer_key, outer_val in model.items():
                if outer_key != key and outer_key not in merged:
                    merged[outer_key] = outer_val
            return merged
    return model


def _effect_for(name: str, spec: Dict[str, Any]) -> str:
    effect = str(spec.get("effect") or "").strip().lower()
    if effect:
        return effect
    for pattern, inferred in _EFFECT_BY_NAME:
        if pattern.search(name):
            return inferred
    return ""


def _ops_for(name: str, spec: Dict[str, Any]) -> List[str]:
    """Translate a function spec (explicit ops or flags) to op names."""
    raw_ops = spec.get("ops") or spec.get("steps")
    if isinstance(raw_ops, (list, tuple)) and raw_ops:
        ops: List[str] = []
        for item in list(raw_ops)[:100]:
            if isinstance(item, dict):
                ops.append(str(item.get("op") or item.get("action")
                               or "").strip().lower())
            else:
                ops.append(str(item).strip().lower())
        return [op for op in ops if op]
    effect = _effect_for(name, spec)
    guarded = bool(spec.get("guarded") or spec.get("access_control")
                   or spec.get("only_owner") or spec.get("onlyOwner"))
    if effect and effect != "withdraw":
        ops = (["require_owner"] if guarded else []) + [effect]
        return ops
    # Withdraw-shaped default.
    cei = spec.get("effects_before_call")
    if cei is None:
        cei = spec.get("cei", spec.get("checks_effects_interactions"))
    ops = ["read_amount"]
    if cei:
        ops += ["set_balance_zero", "external_call_value"]
    else:
        ops += ["external_call_value", "set_balance_zero"]
    if guarded:
        ops.insert(0, "require_owner")
    return ops


def _model_from_source(model: Dict[str, Any],
                       errors: List[str]) -> Dict[str, Any]:
    """Derive a function model from provided fixture source via AST."""
    source = model.get("source") or model.get("contract_source")
    if not isinstance(source, str) or not source.strip():
        return model
    from .web3_ast import (has_access_guard, has_reentrancy_guard,
                           parse_solidity)

    unit = parse_solidity(source)
    functions: Dict[str, Dict[str, Any]] = {}
    for contract in unit.contracts:
        for fn in contract.functions:
            if not fn.has_body or not fn.is_public:
                continue
            spec: Dict[str, Any] = {
                "guarded": has_access_guard(fn, contract),
                "non_reentrant": has_reentrancy_guard(fn, contract),
            }
            effect = _effect_for(fn.name, {})
            if effect:
                spec["effect"] = effect
            calls = [c for c in fn.external_calls
                     if c.method in ("call", "send", "transfer")]
            if calls:
                first_call = min(c.offset for c in calls)
                write_before = any(off < first_call
                                   for off, _ in fn.state_writes)
                spec["effects_before_call"] = write_before
                spec.setdefault("effect", "withdraw")
            functions[fn.name] = spec
    if not functions:
        errors.append("no public functions modelled from source")
    merged = dict(model)
    contract = dict(merged.get("contract") or {})
    contract.setdefault("functions", functions)
    if "balance" not in contract:
        contract["balance"] = merged.get("contract_balance", 0)
    if "balances" not in contract:
        contract["balances"] = merged.get("balances", {})
    merged["contract"] = contract
    return merged


class _Simulator:
    def __init__(self, state: Dict[str, Any], attacker: str,
                 max_depth: int) -> None:
        self.state = state
        self.attacker = attacker
        self.max_depth = max_depth
        self.trace: List[str] = []
        self.steps = 0
        self.functions: Dict[str, Dict[str, Any]] = {}

    def log(self, message: str) -> None:
        if len(self.trace) < MAX_TRACE:
            self.trace.append(message[:300])

    def call(self, name: str, sender: str, depth: int = 0) -> None:
        spec = self.functions.get(name)
        if spec is None:
            raise _Revert(f"unknown function {name}")
        if depth > self.max_depth or self.steps > MAX_STEPS:
            self.log(f"depth/step cap reached at {name} depth={depth}")
            raise _Revert("simulation cap")
        snapshot = copy.deepcopy(self.state)
        self.log(
            f"call {name} sender={sender} depth={depth} "
            f"contract_balance={self.state['contract_balance']} "
            f"credit[{sender}]={self.state['credits'].get(sender, 0)}")
        frame: Dict[str, Any] = {"amount": 0, "locked_here": False}
        try:
            if spec.get("non_reentrant") or spec.get("nonReentrant"):
                if self.state["locked"]:
                    self.log(f"revert {name}: reentrancy guard locked")
                    raise _Revert("reentrancy guard")
                self.state["locked"] = True
                frame["locked_here"] = True
                self.log(f"lock acquired in {name}")
            for op in _ops_for(name, spec):
                self.steps += 1
                if self.steps > MAX_STEPS:
                    raise _Revert("simulation cap")
                self._op(op, name, sender, depth, frame, spec)
        except _Revert:
            self.state = snapshot
            raise
        finally:
            if frame.get("locked_here"):
                self.state["locked"] = False
        self.log(
            f"return {name} depth={depth} "
            f"contract_balance={self.state['contract_balance']} "
            f"attacker_received={self.state['attacker_received']}")

    def _op(self, op: str, fn_name: str, sender: str, depth: int,
            frame: Dict[str, Any], spec: Dict[str, Any]) -> None:
        state = self.state
        if op in ("require_owner", "check_owner", "only_owner"):
            if sender != state["owner"]:
                self.log(f"revert {fn_name}: sender {sender} is not "
                         f"owner {state['owner']}")
                raise _Revert("not owner")
            self.log(f"access check passed in {fn_name}")
        elif op in ("read_amount", "check_balance", "require_balance"):
            frame["amount"] = state["credits"].get(sender, 0)
            self.log(f"{fn_name} reads credit[{sender}]="
                     f"{frame['amount']}")
            if op == "require_balance" and frame["amount"] <= 0:
                raise _Revert("no balance")
        elif op in ("set_balance_zero", "zero_balance", "debit"):
            state["credits"][sender] = 0
            self.log(f"{fn_name} zeroes credit[{sender}]")
        elif op in ("external_call_value", "external_call", "call",
                    "send_value", "transfer_value"):
            amount = int(frame.get("amount") or 0)
            if amount <= 0:
                self.log(f"{fn_name} external call with 0 value "
                         "(no credit to pay)")
                return
            if state["contract_balance"] < amount:
                self.log(f"revert {fn_name}: insufficient contract "
                         f"balance {state['contract_balance']} < {amount}")
                raise _Revert("insufficient balance")
            state["contract_balance"] -= amount
            if sender == self.attacker:
                state["attacker_received"] += amount
            self.log(f"{fn_name} pays {amount} to {sender}; "
                     f"contract_balance={state['contract_balance']} "
                     f"attacker_received={state['attacker_received']}")
            # Attacker contract fallback re-enters before the caller
            # frame continues (the essence of the callback model).
            if sender == self.attacker and depth < self.max_depth:
                self.log(f"attacker fallback re-enters {fn_name} "
                         f"at depth={depth + 1}")
                try:
                    self.call(fn_name, sender, depth + 1)
                except _Revert as exc:
                    self.log(f"reentrant call reverted: {exc}")
        elif op == "set_owner":
            state["owner"] = sender
            self.log(f"{fn_name} sets owner={sender}")
        elif op == "mint":
            amount = _amount(spec.get("amount")) or 1000
            amount = max(0, min(amount, MAX_AMOUNT))
            state["credits"][sender] = \
                state["credits"].get(sender, 0) + amount
            state["total_supply"] += amount
            self.log(f"{fn_name} mints {amount} to {sender}")
        elif op == "burn":
            amount = _amount(spec.get("amount")) or 0
            state["total_supply"] = max(
                0, state["total_supply"] - max(0, amount))
            self.log(f"{fn_name} burns {amount}")
        elif op in ("drain", "withdraw_all", "sweep"):
            amount = state["contract_balance"]
            state["contract_balance"] = 0
            if sender == self.attacker:
                state["attacker_received"] += amount
            self.log(f"{fn_name} drains {amount} to {sender}")
        elif op == "pause":
            state["paused"] = True
            self.log(f"{fn_name} pauses contract")
        elif op == "set_implementation":
            state["implementation"] = sender
            self.log(f"{fn_name} sets implementation={sender}")
        elif op == "grant_role":
            state.setdefault("roles", []).append(sender)
            self.log(f"{fn_name} grants role to {sender}")
        else:
            self.log(f"{fn_name} op {op} modelled as no-op")


def _finding(kind: str, title: str, description: str,
             result: SimResult, function: str) -> Finding:
    trace = list(result.trace[:50])
    evidence = " -> ".join(trace[:8])[:400]
    metadata: Dict[str, Any] = {
        "tier": "simulated",
        "mode_lane": "web3",
        "kind": kind,
        "check_id": kind,
        "area": "contract",
        "source": "provided simulation model",
        "line": 0,
        "function": function,
        "trace": trace,
        "attacker_gain": result.attacker_gain,
        "entitled": result.entitled,
        "verdict": result.verdict,
        "simulation": "local EVM-lite model; no chain/RPC contacted",
    }
    return Finding(
        severity=Severity.CRITICAL, category="web3", title=title,
        description=description, evidence=evidence,
        file_path="provided simulation model", line_number=0,
        confidence="LIKELY", metadata=metadata, tier="simulated",
        remediation="Apply checks-effects-interactions and a "
                    "reentrancy guard / access control as applicable, "
                    "then re-run the local simulation and confirm with "
                    "compiler-based analysis and tests; simulation "
                    "alone is not proof against a live deployment.")


def simulate_contract_model(model: Any) -> SimResult:
    """Simulate a provided contract model/fixture locally.

    Accepted shapes (all local data): a dict with ``contract``
    (``balance``, ``balances``/``credits``, ``owner``, ``functions``),
    ``attacker`` and ``scenario`` (``reentrancy`` / ``access_control``),
    or a ``source`` fixture plus balances from which the function
    model is derived by the AST parser.  Fork/RPC fields are refused.
    """
    result = SimResult()
    unwrapped = _unwrap(model)
    if unwrapped is None:
        result.errors.append("simulation model must be a dict")
        return result
    network = _network_keys(unwrapped)
    if network:
        result.errors.append(
            "network/fork simulation refused: fields "
            + ", ".join(sorted(set(network))[:5])
            + " present; only a local provided model is simulated, "
              "no chain/RPC is contacted")
        result.trace.append("refused: network fork/RPC model")
        return result
    model = _model_from_source(unwrapped, result.errors)
    contract = model.get("contract")
    if not isinstance(contract, dict):
        contract = {}
        for key in ("balance", "contract_balance", "balances",
                    "credits", "owner", "functions", "name"):
            if key in model:
                contract[key] = model[key]
    attacker = str(model.get("attacker") or "attacker")[:64]
    owner = str(contract.get("owner") or model.get("owner")
                or "owner")[:64]
    raw_balance = contract.get("balance", contract.get(
        "contract_balance", model.get("contract_balance")))
    balance = _amount(raw_balance) if raw_balance is not None else None
    raw_credits = contract.get("balances", contract.get(
        "credits", model.get("balances", {})))
    credits: Dict[str, int] = {}
    malformed = False
    if raw_balance is not None and (balance is None or balance < 0):
        malformed = True
    if not isinstance(raw_credits, dict):
        malformed = True
    else:
        for name, value in list(raw_credits.items())[:MAX_ACCOUNTS]:
            amount = _amount(value)
            if amount is None or amount < 0:
                malformed = True
                break
            credits[str(name)[:64]] = min(amount, MAX_AMOUNT)
    functions_raw = contract.get("functions") or model.get("functions")
    functions: Dict[str, Dict[str, Any]] = {}
    if isinstance(functions_raw, dict):
        for name, spec in list(functions_raw.items())[:200]:
            functions[str(name)[:128]] = spec if isinstance(
                spec, dict) else {}
    if malformed or not functions:
        if not functions:
            result.errors.append("no functions in simulation model")
        if malformed:
            result.errors.append("malformed balances in simulation model")
        return result
    if balance is None:
        balance = sum(credits.values())
    balance = min(balance, MAX_AMOUNT)
    entitled = credits.get(attacker, 0)
    result.entitled = entitled

    scenario = str(model.get("scenario") or model.get("attack")
                   or "").strip().lower().replace("-", "_")
    function = str(model.get("function") or model.get("entry")
                   or "")[:128]
    if scenario in ("reentrancy", "reentrant", "callback"):
        scenario = "reentrancy"
    elif scenario in ("access_control", "access", "privilege",
                      "unauthorized"):
        scenario = "access_control"
    elif function and _effect_for(function, functions.get(function, {})):
        scenario = "access_control"
    elif any(_effect_for(name, spec) == "withdraw"
             or "withdraw" in name.lower()
             for name, spec in functions.items()):
        scenario = "reentrancy"
    else:
        scenario = "access_control"
    result.scenario = scenario
    if not function:
        if scenario == "reentrancy":
            function = next(
                (n for n, s in functions.items()
                 if _effect_for(n, s) == "withdraw"
                 or "withdraw" in n.lower()),
                next(iter(functions)))
        else:
            function = next(
                (n for n, s in functions.items()
                 if _effect_for(n, s) not in ("", "withdraw")),
                next(iter(functions)))
    if function not in functions:
        result.errors.append(f"function {function!r} not in model")
        return result

    max_depth = _amount(model.get("max_depth"))
    max_depth = 16 if max_depth is None else max(
        1, min(max_depth, MAX_DEPTH))
    state: Dict[str, Any] = {
        "contract_balance": balance,
        "credits": dict(credits),
        "owner": owner,
        "total_supply": sum(credits.values()),
        "paused": False,
        "implementation": str(contract.get("implementation")
                              or "")[:64],
        "locked": False,
        "attacker_received": 0,
        "roles": [],
    }
    before = copy.deepcopy(state)
    sim = _Simulator(state, attacker, max_depth)
    sim.functions = functions
    sim.log(f"local simulation start scenario={scenario} "
            f"function={function} attacker={attacker} "
            f"entitled={entitled} contract_balance={balance}")
    reverted = False
    try:
        sim.call(function, attacker, 0)
    except _Revert as exc:
        reverted = True
        sim.log(f"top-level call reverted: {exc}")
    result.trace = sim.trace[:MAX_TRACE]
    final = sim.state
    result.attacker_gain = int(final.get("attacker_received") or 0)
    result.final_state = {
        "contract_balance": final["contract_balance"],
        "credits": dict(final["credits"]),
        "owner": final["owner"],
        "total_supply": final["total_supply"],
        "paused": final["paused"],
        "implementation": final["implementation"],
        "attacker_received": final["attacker_received"],
    }
    if scenario == "reentrancy":
        result.confirmed = result.attacker_gain > entitled
        if result.confirmed:
            result.verdict = "confirmed"
            result.findings.append(_finding(
                "web3-sim-reentrancy-confirmed",
                f"Reentrancy confirmed in local simulation of "
                f"{function}()",
                f"The local EVM-lite simulation paid the attacker "
                f"{result.attacker_gain} against an entitled credit "
                f"of {entitled} by re-entering {function}() from the "
                "payment callback before the credit was cleared. "
                "This confirms the flaw inside the provided model "
                "only (tier simulated, never proof against a live "
                "deployment).",
                result, function))
        else:
            result.verdict = "refuted"
    else:
        changed = (
            final["owner"] != before["owner"]
            or final["implementation"] != before["implementation"]
            or final["paused"] != before["paused"]
            or final["total_supply"] != before["total_supply"]
            or final["contract_balance"] != before["contract_balance"]
            or bool(final.get("roles")))
        result.confirmed = bool(changed and not reverted
                                and attacker != owner)
        if result.confirmed:
            result.verdict = "confirmed"
            result.findings.append(_finding(
                "web3-sim-access-control-confirmed",
                f"Access-control flaw confirmed in local simulation "
                f"of {function}()",
                f"A non-owner attacker successfully executed the "
                f"privileged {function}() in the local EVM-lite "
                "simulation and changed contract state. This "
                "confirms the flaw inside the provided model only "
                "(tier simulated, never proof against a live "
                "deployment).",
                result, function))
        else:
            result.verdict = "refuted"
    sim.log(f"simulation verdict={result.verdict} "
            f"attacker_gain={result.attacker_gain} entitled={entitled}")
    result.trace = sim.trace[:MAX_TRACE]
    # Refresh trace evidence now that the verdict line exists.
    for finding in result.findings:
        finding.metadata["trace"] = list(result.trace[:50])
    return result


def simulate_source(source: str, *, balances: Optional[Dict[str, int]]
                    = None, contract_balance: Optional[int] = None,
                    attacker: str = "attacker",
                    scenario: str = "reentrancy",
                    function: str = "") -> SimResult:
    """Simulate provided fixture source (AST-derived model, local)."""
    model: Dict[str, Any] = {
        "source": source,
        "attacker": attacker,
        "scenario": scenario,
        "balances": balances or {"attacker": 100, "victim": 900},
    }
    if contract_balance is not None:
        model["contract_balance"] = contract_balance
    if function:
        model["function"] = function
    return simulate_contract_model(model)
