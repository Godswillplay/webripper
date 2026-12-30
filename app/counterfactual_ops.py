"""Multi-operation counterfactual experiments (Wave 8 flagship deepen).

Wave 7 priced and executed one read operation over a disposable
identity universe.  Real authorization bugs are per-operation: GET may
check ownership while PUT/DELETE do not, a shared-with grant may allow
reading but never writing, and a public object is readable by design
yet writable by nobody but its owner.  This module runs several
operations (read / write / delete) over the *same* manufactured
universe, with a manufactured expected matrix per operation kind, an
independent verdict per operation, and joint pricing that orders
operations so session calibration earned by a cheap read is reused
when pricing later operations.

Write/delete probes are state-changing, so they carry stricter rails
than reads, on top of the Wave 7 rails (dry-run default, authorized +
allowlist + active-probe approval + kill switch + hard budget + audit):

* only on objects the spec marks ``disposable`` (public objects are
  never mutated; every other object must be disposable);
* a restore template is mandatory (write: restore body carrying the
  original canary; delete: recreate operation carrying the canary) and
  a read operation must exist to verify state by owner read-back;
* snapshot before first mutation of an object (pre-state must match
  the manufactured universe or the experiment abstains);
* the mutation is registered in a ledger *before* it is sent, the
  outcome is verified by owner read-back (a 2xx that did not persist,
  or an echoed write marker, is soft-accept -- never proof), and
  rollback (restore + verify, retried) runs immediately and again in a
  final sweep -- including on error, kill switch and budget
  exhaustion, which never block cleanup.  A mutating probe is not
  started unless the remaining probe budget also reserves its
  rollback.  Residue that cannot be rolled back is reported in the
  experiment and in the finding proof, never hidden;
* an optional patched-twin universe (same operations/objects against
  a twin deployment expected to be patched) runs first as a negative
  control: if the twin also confirms, calibration is broken and the
  experiment abstains with no findings; if the twin cannot calibrate,
  confirmed verdicts are downgraded from proof-gated VERIFIED to
  observed LIKELY.

Pricing is the same exact optimal-decision-tree search as Wave 7,
generalised per operation kind (hypotheses include soft-accept and
broken-endpoint explanations that only owner read-back separates),
with probe costs counting mutate+verify and branch cleanup.  Every
plan and result carries measured request economy against three
baselines: the full actor x object x operation matrix, a fixed
non-adaptive checklist (all controls + tests), and uncalibrated
two-session replay (cheapest, and explicitly not decisive).
"""

from __future__ import annotations

import itertools
import json
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from .approvals import ApprovalGate
from .counterfactual import (
    Identity, _HttpTransport, _hash, _identity_headers, _now,
    _reject_secrets, _similarity,
)
from .http_budget import BudgetExceeded, acquire_budget
from .ledger import record_exchange, redact_url
from .live_redteam import TargetAllowlist
from .models import Finding, Severity
from .universal import AuditLog, KillSwitch

_KINDS = ("read", "write", "delete")
_METHODS = {"read": ("GET", "HEAD"), "write": ("PUT", "PATCH", "POST"),
            "delete": ("DELETE",)}
_ROLES = ("owner", "stranger", "anonymous")
_SOURCES = ("identity_a", "identity_b", "auth", "anonymous")


@dataclass(frozen=True)
class OpsObject:
    label: str
    object_id: str
    owner: str
    visibility: str
    shared_with: Tuple[str, ...] = ()
    shared_write_with: Tuple[str, ...] = ()
    lifecycle: str = "active"
    canary: str = ""
    disposable: bool = False
    url: str = ""


@dataclass(frozen=True)
class Operation:
    name: str
    kind: str               # read | write | delete
    method: str
    url_template: str
    body_template: str = ""
    restore_body_template: str = ""
    restore_method: str = ""
    restore_url_template: str = ""
    verify_operation: str = ""


@dataclass(frozen=True)
class MultiSpec:
    name: str
    identities: Tuple[Identity, ...]
    objects: Tuple[OpsObject, ...]
    operations: Tuple[Operation, ...]
    primary_object: str = ""
    priority: float = 1.0
    twin: Optional["MultiSpec"] = None

    def identity(self, label: str) -> Identity:
        return next(i for i in self.identities if i.label == label)

    def obj(self, label: str) -> OpsObject:
        return next(o for o in self.objects if o.label == label)

    def operation(self, name: str) -> Operation:
        return next(o for o in self.operations if o.name == name)

    @property
    def primary(self) -> OpsObject:
        if self.primary_object:
            return self.obj(self.primary_object)
        owner = next(i.label for i in self.identities if i.role == "owner")
        for obj in self.objects:
            if obj.owner == owner and obj.visibility == "private" \
                    and obj.lifecycle == "active":
                return obj
        raise ValueError("no primary private object owned by the owner")

    @property
    def owner_label(self) -> str:
        return self.primary.owner

    def url_for(self, op: Operation, obj: OpsObject,
                template: str = "") -> str:
        tmpl = template or op.url_template
        if obj.url and not template and op.kind == "read":
            return obj.url
        return tmpl.replace(
            "{object_id}", urllib.parse.quote(str(obj.object_id), safe=""))

    def experiment_id(self) -> str:
        canonical = {
            "name": self.name,
            "identities": [(i.label, i.role, i.source)
                           for i in self.identities],
            "objects": [(o.label, o.object_id, o.owner, o.visibility,
                         o.shared_with, o.shared_write_with, o.lifecycle,
                         o.disposable,
                         _hash(o.canary)[:16] if o.canary else "")
                        for o in self.objects],
            "operations": [(o.name, o.kind, o.method,
                            redact_url(o.url_template))
                           for o in self.operations],
            "primary": self.primary.label,
            "twin": self.twin.experiment_id() if self.twin else "",
        }
        return "cfx-ops-" + _hash(json.dumps(canonical, sort_keys=True))[:16]


def _check_url(url: str, what: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError(f"{what}: URL must be http(s): {url!r}")
    if parts.username or parts.password:
        raise ValueError(f"{what}: credential material in URL is refused; "
                         "reference a configured session by source")


def parse_operations_spec(data: Any, _twin: bool = False) -> MultiSpec:
    """Parse one multi-operation experiment spec (dict or JSON text)."""
    if isinstance(data, str):
        data = json.loads(data)
    if not isinstance(data, dict):
        raise ValueError("multi-operation spec must be an object")
    _reject_secrets(data)

    identities: List[Identity] = []
    for raw in data.get("identities") or []:
        label = str(raw.get("label", "") or "").strip()
        role = str(raw.get("role", "") or "").strip().lower()
        source = str(raw.get("source", "") or "").strip().lower()
        if not label or role not in _ROLES:
            raise ValueError(f"identity needs a label and role in {_ROLES}")
        if not source:
            source = {"owner": "identity_a", "stranger": "identity_b",
                      "anonymous": "anonymous"}[role]
        if source not in _SOURCES:
            raise ValueError(f"identity source must be one of {_SOURCES}")
        if role == "anonymous" and source != "anonymous":
            raise ValueError("anonymous identity must use anonymous source")
        identities.append(Identity(label, role, source))
    labels = [i.label for i in identities]
    if len(labels) != len(set(labels)) or \
            sum(1 for i in identities if i.role == "owner") != 1 or \
            not any(i.role in ("stranger", "anonymous") for i in identities):
        raise ValueError("universe needs unique labels, exactly one owner, "
                         "and a stranger/anonymous identity")

    objects: List[OpsObject] = []
    for raw in data.get("objects") or []:
        label = str(raw.get("label", "") or "").strip()
        owner = str(raw.get("owner", "") or "").strip()
        visibility = str(raw.get("visibility", "private") or "private").lower()
        lifecycle = str(raw.get("lifecycle", "active") or "active").lower()
        if not label or owner not in labels or \
                visibility not in ("private", "shared", "public") or \
                lifecycle not in ("active", "deleted", "nonexistent"):
            raise ValueError(f"bad canary object: {raw!r}")
        shared = tuple(str(s).strip() for s in raw.get("shared_with") or [])
        shared_write = tuple(
            str(s).strip() for s in raw.get("shared_write_with") or [])
        for who in shared + shared_write:
            if who not in labels or who == owner:
                raise ValueError(f"object {label!r}: bad share {who!r}")
        objects.append(OpsObject(
            label=label, object_id=str(raw.get("object_id", "") or ""),
            owner=owner, visibility=visibility, shared_with=shared,
            shared_write_with=shared_write, lifecycle=lifecycle,
            canary=str(raw.get("canary", "") or ""),
            disposable=bool(raw.get("disposable", False)),
            url=str(raw.get("url", "") or "").strip()))
    if len(objects) < 2 or len({o.label for o in objects}) != len(objects):
        raise ValueError("at least two uniquely labelled objects required")

    operations: List[Operation] = []
    for raw in data.get("operations") or []:
        name = str(raw.get("name", "") or "").strip()
        kind = str(raw.get("kind", "") or "").strip().lower()
        method = str(raw.get("method", "") or "").strip().upper()
        template = str(raw.get("url_template", "") or "").strip()
        if not name or kind not in _KINDS:
            raise ValueError(f"operation needs a name and kind in {_KINDS}")
        if method not in _METHODS[kind]:
            raise ValueError(
                f"operation {name!r}: method {method!r} not allowed for "
                f"kind {kind!r} ({_METHODS[kind]})")
        if "{object_id}" not in template:
            raise ValueError(f"operation {name!r}: url_template must "
                             "contain {object_id}")
        _check_url(template.replace("{object_id}", "1"),
                   f"operation {name!r}")
        body = str(raw.get("body_template", "") or "")
        restore_body = str(raw.get("restore_body_template", "") or "")
        restore = raw.get("restore") or {}
        restore_method = str(restore.get("method", "") or "").upper()
        restore_template = str(restore.get("url_template", "") or "")
        restore_body2 = str(restore.get("body_template", "") or "")
        if kind == "write":
            if "{write_marker}" not in body:
                raise ValueError(
                    f"write operation {name!r}: body_template must contain "
                    "{write_marker} so persistence is provable by read-back")
            if "{canary}" not in restore_body:
                raise ValueError(
                    f"write operation {name!r}: restore_body_template with "
                    "{canary} is required for guaranteed rollback")
        if kind == "delete":
            if restore_method not in ("PUT", "POST", "PATCH") or \
                    "{object_id}" not in restore_template or \
                    "{canary}" not in restore_body2:
                raise ValueError(
                    f"delete operation {name!r}: restore "
                    "{method,url_template,body_template with {canary}} is "
                    "required for guaranteed rollback")
            _check_url(restore_template.replace("{object_id}", "1"),
                       f"operation {name!r} restore")
        operations.append(Operation(
            name=name, kind=kind, method=method, url_template=template,
            body_template=body,
            # Delete restore body rides in restore_body_template too.
            restore_body_template=restore_body2 if kind == "delete"
            else restore_body,
            restore_method=restore_method,
            restore_url_template=restore_template,
            verify_operation=str(raw.get("verify_operation", "") or "")))
    if not operations or len({o.name for o in operations}) != len(operations):
        raise ValueError("at least one uniquely named operation required")
    if len(operations) > 6:
        raise ValueError("at most six operations per experiment")
    read_ops = [o for o in operations if o.kind == "read"]
    mutating = [o for o in operations if o.kind in ("write", "delete")]
    if mutating and not read_ops:
        raise ValueError("write/delete operations require a read operation "
                         "to verify state by owner read-back")
    for op in mutating:
        verify = op.verify_operation or (read_ops[0].name if read_ops else "")
        if verify not in {o.name for o in read_ops}:
            raise ValueError(
                f"operation {op.name!r}: verify_operation must name a "
                "read operation")
    operations = [
        Operation(**{**op.__dict__,
                     "verify_operation": op.verify_operation
                     or (read_ops[0].name if op.kind != "read" else "")})
        if op.kind != "read" else op for op in operations]

    twin = None
    if data.get("twin") is not None:
        if _twin:
            raise ValueError("a patched twin cannot itself carry a twin")
        twin = parse_operations_spec(data["twin"], _twin=True)
        if [(o.name, o.kind) for o in twin.operations] != \
                [(o.name, o.kind) for o in operations]:
            raise ValueError("patched twin must carry the same operations "
                             "(names and kinds) as the main experiment")

    spec = MultiSpec(
        name=str(data.get("name", "counterfactual-multiop")
                 or "counterfactual-multiop"),
        identities=tuple(identities), objects=tuple(objects),
        operations=tuple(operations),
        primary_object=str(data.get("primary_object", "") or "").strip(),
        priority=float(data.get("priority", 1.0) or 1.0), twin=twin)
    primary = spec.primary
    if primary.lifecycle != "active" or primary.visibility == "public":
        raise ValueError("primary object must be active and private/shared")
    if spec.identity(primary.owner).role != "owner":
        raise ValueError("primary object must be owned by the owner identity")
    if mutating:
        for obj in objects:
            if obj.visibility != "public" and not obj.disposable:
                raise ValueError(
                    f"object {obj.label!r} must be disposable: write/delete "
                    "probes mutate disposable objects only, with rollback")
            if obj.lifecycle == "active" and not obj.canary:
                raise ValueError(
                    f"object {obj.label!r}: write/delete experiments "
                    "require a canary so rollback can be verified")
    for op in operations:
        for obj in objects:
            _check_url(spec.url_for(op, obj), f"object {obj.label!r}")
    return spec


def expected_allow_op(spec: MultiSpec, op: Operation, actor: str,
                      obj: OpsObject) -> bool:
    """Manufactured ground truth per operation kind.

    Shared-with grants read only; public grants read only; write needs
    ownership or an explicit shared-write grant; delete needs
    ownership.  Deleted/nonexistent objects allow nothing.
    """
    if obj.lifecycle != "active":
        return False
    if op.kind == "read":
        return obj.visibility == "public" or actor == obj.owner \
            or actor in obj.shared_with
    if op.kind == "write":
        return actor == obj.owner or actor in obj.shared_write_with
    return actor == obj.owner


def _cell_kind(spec: MultiSpec, op: Operation, actor: str,
               obj: OpsObject) -> str:
    if obj.label == spec.primary.label:
        if actor == obj.owner:
            return "positive-control"
        return "test" if not expected_allow_op(spec, op, actor, obj) \
            else "trap-shared"
    if obj.lifecycle != "active":
        return "negative-twin"
    if expected_allow_op(spec, op, actor, obj):
        if spec.identity(actor).role == "stranger":
            return "stranger-positive-control"
        return "trap-allow"
    return "trap-deny"


def expected_operation_matrix(spec: MultiSpec) -> List[Dict[str, Any]]:
    return [{
        "operation": op.name, "kind": op.kind, "actor": ident.label,
        "role": ident.role, "object": obj.label,
        "visibility": obj.visibility, "lifecycle": obj.lifecycle,
        "disposable": obj.disposable,
        "expected": "allow" if expected_allow_op(spec, op, ident.label, obj)
        else "deny",
        "cell": _cell_kind(spec, op, ident.label, obj),
    } for op in spec.operations for ident in spec.identities
        for obj in spec.objects]


def _unauthorized(spec: MultiSpec, op: Operation) -> List[str]:
    return [i.label for i in spec.identities
            if not expected_allow_op(spec, op, i.label, spec.primary)]


def _label_of_role(spec: MultiSpec, role: str) -> str:
    for ident in spec.identities:
        if ident.role == role:
            return ident.label
    return ""


# ---------------------------------------------------------------------------
# Hypotheses and exact decision-tree pricing, per operation kind
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Hyp:
    name: str
    prior: float
    verdict: str        # confirmed | refuted | inconclusive


_HYPS = {
    "read": (
        _Hyp("patched", 0.38, "refuted"),
        _Hyp("authenticated_bypass", 0.20, "confirmed"),
        _Hyp("anonymous_bypass", 0.06, "confirmed"),
        _Hyp("anonymous_only_bypass", 0.06, "confirmed"),
        _Hyp("owner_session_invalid", 0.08, "inconclusive"),
        _Hyp("stranger_session_invalid", 0.10, "inconclusive"),
        _Hyp("soft_404", 0.06, "inconclusive"),
        _Hyp("redacted_shape_leak", 0.04, "confirmed"),
    ),
    "write": (
        _Hyp("patched", 0.38, "refuted"),
        _Hyp("authenticated_write_bypass", 0.20, "confirmed"),
        _Hyp("anonymous_write_bypass", 0.06, "confirmed"),
        _Hyp("anonymous_only_write_bypass", 0.06, "confirmed"),
        _Hyp("owner_session_invalid", 0.08, "inconclusive"),
        _Hyp("stranger_session_invalid", 0.10, "inconclusive"),
        # 2xx (maybe echoing the marker) but nothing persists for
        # unauthorized actors; authorized writes really persist.
        _Hyp("soft_accept", 0.07, "refuted"),
        # Endpoint accepts but never persists for anyone.
        _Hyp("broken_write", 0.05, "inconclusive"),
    ),
    "delete": (
        _Hyp("patched", 0.40, "refuted"),
        _Hyp("authenticated_delete_bypass", 0.20, "confirmed"),
        _Hyp("anonymous_delete_bypass", 0.06, "confirmed"),
        _Hyp("anonymous_only_delete_bypass", 0.06, "confirmed"),
        _Hyp("owner_session_invalid", 0.08, "inconclusive"),
        _Hyp("stranger_session_invalid", 0.10, "inconclusive"),
        _Hyp("soft_accept", 0.05, "refuted"),
        _Hyp("broken_delete", 0.05, "inconclusive"),
    ),
}


def _active_hyps(spec: MultiSpec, op: Operation) -> Tuple[_Hyp, ...]:
    roles = {spec.identity(a).role for a in _unauthorized(spec, op)}
    drop = set()
    if "anonymous" not in roles:
        drop |= {h.name for h in _HYPS[op.kind] if "anonymous" in h.name}
    if "stranger" not in roles:
        drop |= {h.name for h in _HYPS[op.kind]
                 if "authenticated" in h.name
                 or h.name in ("stranger_session_invalid",
                               "redacted_shape_leak")}
    return tuple(h for h in _HYPS[op.kind] if h.name not in drop)


def _initial_live(spec: MultiSpec, op: Operation,
                  controls: FrozenSet[str]) -> FrozenSet[str]:
    """Hypotheses still live given inherited session calibration.

    A session proven valid on an earlier operation cannot be the
    expired-session explanation on a later one; that is the shared-
    calibration saving joint pricing exists to capture.
    """
    live = {h.name for h in _active_hyps(spec, op)}
    if "session-owner" in controls:
        live.discard("owner_session_invalid")
    if "session-stranger" in controls:
        live.discard("stranger_session_invalid")
    return frozenset(live)


def _bypass_actors(hyp: str) -> Optional[FrozenSet[str]]:
    """Roles a bypass hypothesis lets through, or None if not a bypass."""
    if "anonymous_only" in hyp:
        return frozenset({"anonymous"})
    if "anonymous" in hyp and "bypass" in hyp:
        return frozenset({"stranger", "anonymous"})
    if "authenticated" in hyp and "bypass" in hyp:
        return frozenset({"stranger"})
    return None


def _predict(spec: MultiSpec, op: Operation, hyp: str, actor: str,
             obj: OpsObject) -> str:
    role = spec.identity(actor).role
    allowed = expected_allow_op(spec, op, actor, obj)
    # Session-invalid explanations: that actor is treated as anonymous.
    if hyp in ("owner_session_invalid", "stranger_session_invalid"):
        bad_role = hyp.split("_")[0]
        if role == bad_role:
            allowed = obj.lifecycle == "active" and op.kind == "read" \
                and obj.visibility == "public"
        if op.kind == "read":
            return ("canary" if obj.canary else "generic") if allowed \
                else "denied"
        if obj.lifecycle != "active":
            return "already_gone" if op.kind == "delete" else "denied"
        if allowed:
            return "persisted" if op.kind == "write" else "effective"
        return "denied"
    if obj.lifecycle != "active":
        if op.kind == "read":
            return "generic" if hyp == "soft_404" else "denied"
        if op.kind == "delete":
            return "already_gone"
        # Denied vs accepted-but-not-resurrected on a deleted object
        # is API dialect, not evidence; only resurrection matters.
        return "not_resurrected"
    bypass = _bypass_actors(hyp)
    effective_allow = allowed or (bypass is not None and role in bypass
                                  and obj.visibility != "public")
    if op.kind == "read":
        if hyp == "soft_404":
            return ("canary" if obj.canary else "generic") if allowed \
                else "generic"
        if hyp == "redacted_shape_leak" and not allowed \
                and obj.label == spec.primary.label and role == "stranger":
            return "generic"
        return ("canary" if obj.canary else "generic") \
            if effective_allow else "denied"
    if op.kind == "write":
        if hyp == "broken_write":
            return "accepted_not_persisted"
        if hyp == "soft_accept" and not allowed:
            return "accepted_not_persisted"
        return "persisted" if effective_allow else "denied"
    # delete
    if hyp == "broken_delete":
        return "accepted_ineffective"
    if hyp == "soft_accept" and not allowed:
        return "accepted_ineffective"
    return "effective" if effective_allow else "denied"


@dataclass(frozen=True)
class _Probe:
    operation: str
    actor: str
    object_label: str

    @property
    def key(self) -> str:
        return f"{self.operation}:{self.actor}->{self.object_label}"


def _probe_base_cost(spec: MultiSpec, op: Operation, probe: _Probe) -> float:
    anon = spec.identity(probe.actor).role == "anonymous"
    if op.kind == "read":
        return 0.9 if anon else 1.0
    return 1.9 if anon else 2.0     # mutate + owner read-back verify


def _cleanup_cost(op: Operation, observation: str) -> float:
    """Rollback requests a branch obliges: restore + verify."""
    if op.kind == "write" and observation == "persisted":
        return 2.0
    if op.kind == "delete" and observation == "effective":
        return 2.0
    return 0.0


def _control_flags(spec: MultiSpec, op: Operation, probe: _Probe,
                   observation: str) -> FrozenSet[str]:
    flags = set()
    obj = spec.obj(probe.object_label)
    role = spec.identity(probe.actor).role
    success = {"read": "canary" if obj.canary else "generic",
               "write": "persisted", "delete": "effective"}[op.kind]
    if probe.actor == spec.owner_label \
            and obj.label == spec.primary.label \
            and observation == success:
        flags.add(f"owner-positive:{op.name}")
        flags.add("session-owner")
    if role == "stranger" \
            and _cell_kind(spec, op, probe.actor, obj) \
            == "stranger-positive-control" and observation == success:
        flags.add(f"stranger-positive:{op.name}")
        flags.add("session-stranger")
    if obj.lifecycle != "active" and observation in (
            "denied", "generic", "already_gone", "not_resurrected"):
        flags.add(f"negative-twin:{op.name}")
    return frozenset(flags)


def _required_controls(spec: MultiSpec, op: Operation,
                       verdict: str) -> FrozenSet[str]:
    if verdict == "confirmed":
        return frozenset({f"owner-positive:{op.name}",
                          f"negative-twin:{op.name}"})
    if verdict == "refuted":
        required = {f"owner-positive:{op.name}",
                    f"negative-twin:{op.name}"}
        stranger = _label_of_role(spec, "stranger")
        if stranger and stranger in _unauthorized(spec, op):
            # Satisfied by a per-operation stranger control OR by
            # session calibration earned on an earlier operation;
            # _terminal checks the disjunction.
            required.add(f"stranger-calibration:{op.name}")
        return frozenset(required)
    return frozenset()


def _controls_met(spec: MultiSpec, op: Operation, verdict: str,
                  controls: FrozenSet[str]) -> bool:
    for req in _required_controls(spec, op, verdict):
        if req.startswith("stranger-calibration:"):
            if f"stranger-positive:{op.name}" not in controls \
                    and "session-stranger" not in controls:
                return False
        elif req not in controls:
            return False
    return True


def _missing_controls(spec: MultiSpec, op: Operation) -> List[str]:
    missing = []
    stranger = _label_of_role(spec, "stranger")
    if stranger and stranger in _unauthorized(spec, op) and not any(
            _cell_kind(spec, op, stranger, o)
            == "stranger-positive-control" for o in spec.objects):
        missing.append(
            f"{op.name}: stranger positive control (stranger-owned "
            "disposable twin): patched vs expired stranger session "
            "cannot be separated on this operation alone")
    if not any(o.lifecycle != "active" for o in spec.objects):
        missing.append(
            f"{op.name}: deleted/nonexistent negative twin: soft-accept/"
            "soft-404 shapes cannot be calibrated")
    return missing


class _OpPricer:
    """Exact optimal decision tree for one operation."""

    def __init__(self, spec: MultiSpec, op: Operation) -> None:
        self.spec, self.op = spec, op
        self.hyps = {h.name: h for h in _active_hyps(spec, op)}
        # Public objects are never mutated; they are read traps only.
        objects = [o for o in spec.objects
                   if op.kind == "read" or o.visibility != "public"]
        self.probes = [_Probe(op.name, i.label, o.label)
                       for i in spec.identities for o in objects]
        self._memo: Dict[Any, Any] = {}

    def terminal(self, live: FrozenSet[str],
                 controls: FrozenSet[str]) -> Optional[str]:
        verdicts = {self.hyps[h].verdict for h in live if h in self.hyps}
        if len(verdicts) != 1:
            return None
        verdict = next(iter(verdicts))
        return verdict if _controls_met(self.spec, self.op, verdict,
                                         controls) else None

    def solve(self, live: FrozenSet[str], done: FrozenSet[str],
              controls: FrozenSet[str], depth: int = 0):
        verdict = self.terminal(live, controls)
        if verdict:
            return (0.0, 0, None, {"verdict": verdict,
                                   "hypotheses": sorted(live)})
        if depth >= 8 or not live:
            return None
        key = (live, done, controls)
        if key in self._memo:
            return self._memo[key]
        total = sum(self.hyps[h].prior for h in live) or 1.0
        best = None
        seen = set()
        for probe in self.probes:
            if probe.key in done:
                continue
            obj = self.spec.obj(probe.object_label)
            partition: Dict[str, FrozenSet[str]] = {}
            for hyp in live:
                obs = _predict(self.spec, self.op, hyp, probe.actor, obj)
                partition[obs] = partition.get(obs, frozenset()) | {hyp}
            possible = set()
            for obs in partition:
                possible |= _control_flags(self.spec, self.op, probe, obs)
            needed = set()
            for v in {self.hyps[h].verdict for h in live}:
                for req in _required_controls(self.spec, self.op, v):
                    needed.add(req)
                    if req.startswith("stranger-calibration:"):
                        needed |= {f"stranger-positive:{self.op.name}",
                                   "session-stranger"}
            if len(partition) == 1 and not (possible & (needed - controls)):
                continue
            signature = (tuple(sorted((o, tuple(sorted(h)))
                                       for o, h in partition.items())),
                         tuple(sorted(possible)),
                         _probe_base_cost(self.spec, self.op, probe))
            if signature in seen:
                continue
            seen.add(signature)
            base = _probe_base_cost(self.spec, self.op, probe)
            expected, worst, branches, feasible = base, int(base + 0.5), {}, True
            for obs, subset in sorted(partition.items()):
                cleanup = _cleanup_cost(self.op, obs)
                sub = self.solve(
                    subset, done | {probe.key},
                    controls | _control_flags(self.spec, self.op, probe, obs),
                    depth + 1)
                if sub is None:
                    feasible = False
                    break
                weight = sum(self.hyps[h].prior for h in subset) / total
                expected += weight * (cleanup + sub[0])
                worst = max(worst, int(base + 0.5) + int(cleanup) + sub[1])
                branches[obs] = sub[3] if sub[2] is None else {
                    "probe": {"actor": sub[2].actor,
                              "object": sub[2].object_label},
                    "branches": sub[3]}
            if not feasible:
                continue
            candidate = (expected, worst, probe, branches)
            if best is None or (candidate[0], candidate[1], probe.key) < \
                    (best[0], best[1], best[2].key if best[2] else ""):
                best = candidate
        self._memo[key] = best
        return best


def _snapshot_objects(spec: MultiSpec) -> List[str]:
    if not any(o.kind in ("write", "delete") for o in spec.operations):
        return []
    return [o.label for o in spec.objects
            if o.lifecycle == "active" and o.visibility != "public"]


def baseline_pricing(spec: MultiSpec) -> Dict[str, Any]:
    """Request counts for non-adaptive strategies over the same universe."""
    snapshots = len(_snapshot_objects(spec))
    full = snapshots
    checklist = snapshots
    two_session = 0
    for op in spec.operations:
        objects = [o for o in spec.objects
                   if op.kind == "read" or o.visibility != "public"]
        for _ident in spec.identities:
            for _obj in objects:
                if op.kind == "read":
                    full += 1
                else:
                    full += 4       # mutate + verify + rollback + verify
        # Fixed checklist: owner control, stranger control, negative
        # twin, stranger test, anon test -- all, no adaptivity.
        cells = 3 + len(_unauthorized(spec, op))
        checklist += cells if op.kind == "read" else cells * 2 + 4
        two_session += 2
    return {
        "full_matrix_requests": full,
        "fixed_checklist_requests": checklist,
        "two_session_replay_requests": two_session,
        "two_session_replay_calibrated": False,
        "two_session_replay_note": "owner+stranger on the primary only: "
                                   "no negative twin, no session "
                                   "controls, no read-back; cannot "
                                   "separate patched from expired "
                                   "session or soft-accept",
        "snapshot_requests": snapshots,
    }


_PRICE_CACHE: Dict[str, Dict[str, Any]] = {}


def price_operations(spec: MultiSpec) -> Dict[str, Any]:
    """Joint price: order operations to reuse session calibration."""
    import copy as _copy
    cache_key = spec.experiment_id()
    if cache_key in _PRICE_CACHE:
        return _copy.deepcopy(_PRICE_CACHE[cache_key])
    plan = _price_operations_uncached(spec)
    _PRICE_CACHE[cache_key] = _copy.deepcopy(plan)
    return plan


def _price_operations_uncached(spec: MultiSpec) -> Dict[str, Any]:
    snapshots = len(_snapshot_objects(spec))
    pricers = {op.name: _OpPricer(spec, op) for op in spec.operations}
    best = None
    for order in itertools.permutations(spec.operations):
        controls: FrozenSet[str] = frozenset()
        expected, worst, per_op, decisive = 0.0, 0, [], True
        for op in order:
            pricer = pricers[op.name]
            live = _initial_live(spec, op, controls)
            solved = pricer.solve(live, frozenset(), controls)
            if solved is None:
                decisive = False
                per_op.append({"operation": op.name, "kind": op.kind,
                               "decisive": False,
                               "expected_requests": None,
                               "worst_case_requests": None,
                               "missing_controls":
                                   _missing_controls(spec, op),
                               "unauthorized_actors":
                                   _unauthorized(spec, op)})
                continue
            exp_cost, worst_cost, first, branches = solved
            expected += exp_cost
            worst += worst_cost
            per_op.append({
                "operation": op.name, "kind": op.kind, "decisive": True,
                "expected_requests": round(exp_cost, 3),
                "worst_case_requests": worst_cost,
                "first_probe": {"actor": first.actor,
                                "object": first.object_label}
                if first else None,
                "decision_tree": {"probe": {"actor": first.actor,
                                            "object": first.object_label}
                                  if first else None,
                                  "branches": branches},
                "missing_controls": _missing_controls(spec, op),
                "unauthorized_actors": _unauthorized(spec, op),
                "hypotheses": [{"name": h.name, "prior": h.prior,
                                "verdict": h.verdict}
                               for h in _active_hyps(spec, op)],
                "inherited_controls": sorted(controls),
            })
            # A decisive operation earns session calibration for later
            # operations (owner always; stranger when its control ran
            # or a prior operation already earned it).
            controls = controls | {"session-owner", "session-stranger"}
        candidate = (0 if decisive else 1, expected, worst,
                     tuple(o.name for o in order), per_op, decisive)
        if best is None or candidate[:4] < best[:4]:
            best = candidate
    _, expected, worst, order, per_op, decisive = best
    base = baseline_pricing(spec)
    expected_total = expected + snapshots
    plan: Dict[str, Any] = {
        "experiment_id": spec.experiment_id(), "name": spec.name,
        "primary_object": spec.primary.label,
        "operation_order": list(order),
        "operations": per_op,
        "decisive": decisive,
        "expected_requests": round(expected_total, 3) if decisive else None,
        "worst_case_requests": worst + snapshots if decisive else None,
        "snapshot_requests": snapshots,
        "cleanup_reserve_requests": sum(
            2 for op in spec.operations if op.kind in ("write", "delete")),
        "expected_matrix": expected_operation_matrix(spec),
        "baselines": base,
        "savings_vs_full_matrix_pct": round(
            100.0 * (1 - expected_total / base["full_matrix_requests"]), 1)
        if decisive and base["full_matrix_requests"] else None,
        "savings_vs_fixed_checklist_pct": round(
            100.0 * (1 - expected_total / base["fixed_checklist_requests"]),
            1) if decisive and base["fixed_checklist_requests"] else None,
        "reason": "exact per-operation decision trees, operations ordered "
                  "to reuse session calibration; probe costs include "
                  "mutate+read-back verify and branch rollback",
    }
    if spec.twin is not None:
        twin_plan = price_operations(spec.twin)
        plan["twin"] = {
            "name": spec.twin.name, "decisive": twin_plan["decisive"],
            "expected_requests": twin_plan["expected_requests"],
            "worst_case_requests": twin_plan["worst_case_requests"],
            "purpose": "patched negative control: twin confirming "
                       "breaks calibration (abstain); twin "
                       "inconclusive downgrades proof tier"}
        if decisive and twin_plan["decisive"]:
            plan["expected_requests_with_twin"] = round(
                expected_total + twin_plan["expected_requests"], 3)
            plan["worst_case_requests_with_twin"] = \
                worst + snapshots + twin_plan["worst_case_requests"]
    return plan


# ---------------------------------------------------------------------------
# Execution behind rails, with guaranteed rollback
# ---------------------------------------------------------------------------

_LOGIN_MARKERS = ("login required", "please log in", "please sign in",
                  "access denied", "permission denied", "not authorized")


def _classify_read(obj: OpsObject, status: int, body: str,
                   error: str) -> str:
    if error or status == 0 or status == 429 or status >= 500:
        return "error"
    if obj.canary and obj.canary in (body or ""):
        return "canary"
    low = (body or "").lower()
    if status in (401, 403, 404, 410) or 300 <= status < 400:
        return "denied"
    if status == 200 and any(m in low for m in _LOGIN_MARKERS) \
            and len(low) < 4000:
        return "denied"
    if 200 <= status < 300:
        return "generic"
    return "denied"


class _Runner:
    """One experiment (main or twin) with a shared request pool."""

    def __init__(self, spec: MultiSpec, settings: Any, send: Callable,
                 audit: AuditLog, kill: KillSwitch, pool: Dict[str, int],
                 budget: int) -> None:
        self.spec, self.settings, self.send = spec, settings, send
        self.audit, self.kill, self.pool, self.budget = \
            audit, kill, pool, budget
        self.headers = {i.label: _identity_headers(settings, i)
                        for i in spec.identities}
        self.observations: List[Dict[str, Any]] = []
        self.replay: List[Dict[str, Any]] = []
        self.mutations: List[Dict[str, Any]] = []
        self.snapshotted: Dict[str, bool] = {}
        self.bodies: Dict[str, str] = {}
        self.requests_sent = 0
        self.cleanup_requests = 0
        self._marker_seq = 0

    # -- raw send ------------------------------------------------------
    def _send(self, actor: str, op: Operation, obj: OpsObject,
              method: str, url: str, body: str, purpose: str,
              cleanup: bool = False) -> Tuple[int, str, str]:
        if not cleanup:
            try:
                acquire_budget("counterfactual", settings=self.settings)
            except BudgetExceeded as exc:
                return 0, "", f"budget:{exc.reason}"
        else:
            try:
                acquire_budget("counterfactual", settings=self.settings)
            except BudgetExceeded:
                pass    # cleanup is never budget-blocked
        probe = {"actor": actor, "object": obj.label,
                 "operation": op.name, "kind": op.kind,
                 "method": method, "url": url, "body": body,
                 "purpose": purpose,
                 "expected": "allow" if expected_allow_op(
                     self.spec, op, actor, obj) else "deny",
                 "cell": _cell_kind(self.spec, op, actor, obj)}
        started = time.perf_counter()
        try:
            raw = self.send(probe, dict(self.headers.get(actor, {})))
            if isinstance(raw, dict):
                status = int(raw.get("status", 0) or 0)
                resp_body = str(raw.get("body", "") or "")
                error = str(raw.get("error", "") or "")
            else:
                status, resp_body, error = int(raw[0]), str(raw[1]), \
                    str(raw[2])
        except Exception as exc:
            status, resp_body, error = 0, "", str(exc)[:200]
        elapsed = (time.perf_counter() - started) * 1000
        self.pool["requests"] += 1
        self.requests_sent += 1
        if cleanup:
            self.cleanup_requests += 1
        else:
            self.pool["probe_requests"] += 1
        exchange_id = record_exchange(
            method=method, url=url, status=status, source="counterfactual",
            request_headers=self.headers.get(actor, {}),
            response_body=resp_body, elapsed_ms=elapsed, error=error)
        record = {
            "operation": op.name, "kind": op.kind, "actor": actor,
            "object": obj.label, "cell": probe["cell"],
            "expected": probe["expected"], "purpose": purpose,
            "method": method, "url": redact_url(url), "status": status,
            "body_sha256": _hash(resp_body), "error": error,
            "exchange_id": exchange_id or "",
        }
        self.replay.append(record)
        self.audit.record(
            f"counterfactual:{op.name}:{purpose}:{actor}->{obj.label}",
            mode="counterfactual", target=redact_url(url),
            decision=purpose, detail=f"status={status}")
        return status, resp_body, error

    def _verify_read(self, op: Operation, obj: OpsObject,
                     purpose: str, cleanup: bool = False
                     ) -> Tuple[int, str, str]:
        read_op = self.spec.operation(op.verify_operation)
        return self._send(obj.owner, read_op, obj, read_op.method,
                          self.spec.url_for(read_op, obj), "", purpose,
                          cleanup=cleanup)

    # -- snapshot / rollback -------------------------------------------
    def _snapshot(self, op: Operation, obj: OpsObject) -> bool:
        if obj.label in self.snapshotted:
            return self.snapshotted[obj.label]
        if obj.lifecycle != "active":
            self.snapshotted[obj.label] = True
            return True
        status, body, error = self._verify_read(op, obj, "snapshot")
        ok = not error and status == 200 and \
            (not obj.canary or obj.canary in body)
        self.snapshotted[obj.label] = ok
        return ok

    def _rollback(self, entry: Dict[str, Any]) -> bool:
        """Restore + verify; retried.  Never blocked by kill/budget."""
        if entry["rollback"] == "completed":
            return True
        op = self.spec.operation(entry["operation"])
        obj = self.spec.obj(entry["object"])
        for _attempt in range(2):
            entry["rollback_attempts"] += 1
            if entry["mutation"] == "write" and obj.lifecycle == "active":
                body = op.restore_body_template.replace(
                    "{canary}", obj.canary).replace(
                    "{object_id}", str(obj.object_id))
                status, _b, error = self._send(
                    obj.owner, op, obj, op.method,
                    self.spec.url_for(op, obj), body, "rollback",
                    cleanup=True)
            elif entry["mutation"] == "write":
                # Resurrected deleted object: remove it again if a
                # delete operation exists, else residue.
                delete_ops = [o for o in self.spec.operations
                              if o.kind == "delete"]
                if not delete_ops:
                    entry["rollback"] = "failed"
                    entry["residue"] = "deleted object resurrected and " \
                                       "no delete operation to remove it"
                    return False
                dop = delete_ops[0]
                status, _b, error = self._send(
                    obj.owner, dop, obj, dop.method,
                    self.spec.url_for(dop, obj), "", "rollback",
                    cleanup=True)
            else:   # delete: recreate with the canary
                body = op.restore_body_template.replace(
                    "{canary}", obj.canary).replace(
                    "{object_id}", str(obj.object_id))
                status, _b, error = self._send(
                    obj.owner, op, obj, op.restore_method,
                    self.spec.url_for(op, obj, op.restore_url_template),
                    body, "rollback", cleanup=True)
            v_status, v_body, v_error = self._verify_read(
                op, obj, "rollback-verify", cleanup=True)
            if obj.lifecycle != "active":
                restored = _classify_read(obj, v_status, v_body,
                                          v_error) in ("denied", "generic") \
                    and not (entry["marker"]
                             and entry["marker"] in v_body)
            else:
                restored = not v_error and v_status == 200 \
                    and obj.canary in v_body \
                    and not (entry["marker"]
                             and entry["marker"] in v_body)
            if restored and not error:
                entry["rollback"] = "completed"
                return True
        entry["rollback"] = "failed"
        entry["residue"] = (
            f"{entry['mutation']} on disposable object {obj.label!r} by "
            f"{entry['actor']!r} could not be rolled back to its canary "
            "state; manual cleanup required")
        return False

    def sweep_cleanup(self) -> Dict[str, Any]:
        for entry in self.mutations:
            if entry["rollback"] in ("pending", "failed"):
                self._rollback(entry)
        residue = [{"operation": e["operation"], "actor": e["actor"],
                    "object": e["object"], "mutation": e["mutation"],
                    "detail": e.get("residue", "")}
                   for e in self.mutations if e["rollback"] == "failed"]
        return {
            "status": "failed" if residue else "completed",
            "mutations": len(self.mutations),
            "mutations_rolled_back": sum(
                1 for e in self.mutations
                if e["rollback"] == "completed"),
            "cleanup_requests": self.cleanup_requests,
            "residue": residue,
            "ledger": [{k: e[k] for k in (
                "operation", "actor", "object", "mutation",
                "marker_sha256", "rollback", "rollback_attempts")}
                for e in self.mutations],
        }

    # -- probes ----------------------------------------------------------
    def probe(self, op: Operation, probe: _Probe) -> Tuple[str, str]:
        """Execute one priced probe; return (observation, error_note)."""
        obj = self.spec.obj(probe.object_label)
        actor = probe.actor
        if op.kind == "read":
            status, body, error = self._send(
                actor, op, obj, op.method, self.spec.url_for(op, obj),
                "", "probe")
            self.bodies[probe.key] = body
            obs = _classify_read(obj, status, body, error)
            self._observe(op, probe, obs, status, error)
            return obs, error
        # Mutating probe: snapshot, register intent, mutate, verify.
        if not self._snapshot(op, obj):
            self._observe(op, probe, "error", 0,
                          "snapshot pre-state mismatch")
            return "error", ("snapshot of disposable object "
                             f"{obj.label!r} did not match the "
                             "manufactured universe; abstaining")
        self._marker_seq += 1
        marker = "wr8-write-marker-" + _hash(
            f"{self.spec.experiment_id()}:{op.name}:{actor}:"
            f"{obj.label}:{self._marker_seq}")[:16] \
            if op.kind == "write" else ""
        entry = {"operation": op.name, "actor": actor,
                 "object": obj.label, "mutation": op.kind,
                 "marker": marker,
                 "marker_sha256": _hash(marker)[:16] if marker else "",
                 "rollback": "pending", "rollback_attempts": 0,
                 "residue": ""}
        self.mutations.append(entry)
        if op.kind == "write":
            body = op.body_template.replace(
                "{write_marker}", marker).replace(
                "{object_id}", str(obj.object_id))
            status, resp, error = self._send(
                actor, op, obj, op.method, self.spec.url_for(op, obj),
                body, "probe")
        else:
            status, resp, error = self._send(
                actor, op, obj, op.method, self.spec.url_for(op, obj),
                "", "probe")
        v_status, v_body, v_error = self._verify_read(op, obj, "verify")
        self.bodies[probe.key] = v_body
        obs = self._classify_mutation(op, obj, status, error,
                                      v_status, v_body, v_error, marker)
        self._observe(op, probe, obs, status, error or v_error)
        if obs in ("persisted", "effective", "error"):
            # Immediate rollback; error means outcome unknown, so
            # restore anyway.  Deleted-object probes that stayed gone
            # need none.
            if obj.lifecycle == "active" or obs == "persisted":
                self._rollback(entry)
            else:
                entry["rollback"] = "completed"
        else:
            entry["rollback"] = "completed"   # nothing persisted
            entry["rollback_attempts"] = 0
        return obs, error or v_error

    def _classify_mutation(self, op: Operation, obj: OpsObject,
                           status: int, error: str, v_status: int,
                           v_body: str, v_error: str,
                           marker: str) -> str:
        if v_error or v_status == 429 or v_status >= 500:
            return "error"
        if op.kind == "write":
            if marker and marker in v_body:
                return "persisted"
            if obj.lifecycle != "active":
                return "error" if (error or status == 0 or status == 429
                                   or status >= 500) else "not_resurrected"
            if error or status == 0 or status == 429 or status >= 500:
                return "error"
            if 200 <= status < 300:
                return "accepted_not_persisted"
            return "denied"
        # delete
        gone = _classify_read(obj, v_status, v_body, v_error) == "denied" \
            or (200 <= v_status < 300 and obj.canary
                and obj.canary not in v_body)
        if obj.lifecycle != "active":
            return "already_gone" if gone else "effective"
        if gone:
            return "effective"
        if error or status == 0 or status == 429 or status >= 500:
            return "error"
        if 200 <= status < 300:
            return "accepted_ineffective"
        return "denied"

    def _observe(self, op: Operation, probe: _Probe, obs: str,
                 status: int, error: str) -> None:
        obj = self.spec.obj(probe.object_label)
        self.observations.append({
            "operation": op.name, "kind": op.kind, "actor": probe.actor,
            "object": probe.object_label,
            "cell": _cell_kind(self.spec, op, probe.actor, obj),
            "expected": "allow" if expected_allow_op(
                self.spec, op, probe.actor, obj) else "deny",
            "observation": obs, "status": status, "error": error})

    # -- one operation, adaptively --------------------------------------
    def run_operation(self, op: Operation,
                      controls: FrozenSet[str]
                      ) -> Tuple[str, str, FrozenSet[str], List[str]]:
        pricer = _OpPricer(self.spec, op)
        live = _initial_live(self.spec, op, controls)
        done: FrozenSet[str] = frozenset()
        outcome, reason = "", ""
        while True:
            verdict = pricer.terminal(live, controls)
            if verdict:
                outcome = verdict
                break
            solved = pricer.solve(live, done, controls)
            if solved is None or solved[2] is None:
                outcome = "inconclusive"
                reason = ("operation indecisive: live hypotheses "
                          f"{sorted(live)} cannot be separated; "
                          + "; ".join(_missing_controls(self.spec, op)))
                break
            probe = solved[2]
            if self.kill.engaged:
                outcome, reason = "inconclusive", \
                    "kill switch engaged mid-experiment"
                break
            # Budget: a mutating probe must also reserve its rollback.
            reserve = 0
            if op.kind in ("write", "delete"):
                reserve = 2 + (0 if probe.object_label in self.snapshotted
                               or self.spec.obj(probe.object_label)
                               .lifecycle != "active" else 1)
            needed = int(_probe_base_cost(self.spec, op, probe) + 0.5) \
                + reserve
            if self.pool["probe_requests"] + needed > self.budget:
                outcome = "inconclusive"
                reason = ("request budget cannot cover probe + rollback "
                          "reserve; refusing to mutate without "
                          "guaranteed cleanup")
                break
            obs, error = self.probe(op, probe)
            done = done | {probe.key}
            if obs == "error":
                outcome = "inconclusive"
                reason = (f"probe {probe.key} errored ({error}); "
                          "oracle abstains, rollback attempted")
                break
            controls = controls | _control_flags(self.spec, op, probe, obs)
            live = frozenset(
                h for h in live
                if _predict(self.spec, op, h, probe.actor,
                            self.spec.obj(probe.object_label)) == obs)
            if not live:
                outcome = "inconclusive"
                reason = (f"observation {obs} on {probe.key} matches no "
                          "hypothesis (control violation / unmodelled "
                          "behaviour); oracle abstains")
                break
        leaked = []
        if outcome == "confirmed":
            success = {"read": "canary", "write": "persisted",
                       "delete": "effective"}[op.kind]
            leaked = [o["actor"] for o in self.observations
                      if o["operation"] == op.name
                      and o["object"] == self.spec.primary.label
                      and o["observation"] == success
                      and o["actor"] in _unauthorized(self.spec, op)]
            if op.kind == "read" and not leaked:
                leaked = self._shape_leaked(op)
                if not leaked:
                    outcome = "inconclusive"
                    reason = ("unauthorized response was generic and not "
                              "shape-similar to the owner response; "
                              "oracle abstains")
            if not leaked and outcome == "confirmed":
                outcome = "inconclusive"
                reason = "confirmed hypotheses but no unauthorized " \
                         "success observed on the primary; abstaining"
        return outcome, reason, controls, leaked

    def _shape_leaked(self, op: Operation) -> List[str]:
        owner_body = self.bodies.get(
            f"{op.name}:{self.spec.owner_label}->"
            f"{self.spec.primary.label}", "")
        deleted = [b for k, b in self.bodies.items()
                   if k.startswith(op.name + ":")
                   and self.spec.obj(k.rsplit("->", 1)[1]).lifecycle
                   != "active"]
        leaked = []
        for obs in self.observations:
            if obs["operation"] != op.name \
                    or obs["object"] != self.spec.primary.label \
                    or obs["actor"] not in _unauthorized(self.spec, op) \
                    or obs["observation"] != "generic":
                continue
            body = self.bodies.get(
                f"{op.name}:{obs['actor']}->{obs['object']}", "")
            sim_owner = _similarity(body, owner_body)
            sim_deleted = max((_similarity(body, d) for d in deleted),
                              default=0.0)
            obs["shape_similarity_owner"] = round(sim_owner, 3)
            obs["shape_similarity_deleted"] = round(sim_deleted, 3)
            if sim_owner >= 0.5 and sim_owner > sim_deleted + 0.2:
                leaked.append(obs["actor"])
        return leaked


def _spec_summary(spec: MultiSpec) -> Dict[str, Any]:
    return {
        "name": spec.name, "experiment_id": spec.experiment_id(),
        "primary_object": spec.primary.label,
        "identities": [{"label": i.label, "role": i.role, "source": i.source}
                       for i in spec.identities],
        "objects": [{"label": o.label, "object_id": o.object_id,
                     "owner": o.owner, "visibility": o.visibility,
                     "shared_with": list(o.shared_with),
                     "shared_write_with": list(o.shared_write_with),
                     "lifecycle": o.lifecycle, "disposable": o.disposable,
                     "canary_present": bool(o.canary),
                     "canary_sha256": _hash(o.canary)[:16] if o.canary
                     else ""}
                    for o in spec.objects],
        "operations": [{"name": o.name, "kind": o.kind, "method": o.method,
                        "url_template": redact_url(o.url_template),
                        "verify_operation": o.verify_operation}
                       for o in spec.operations],
        "twin": spec.twin.name if spec.twin else "",
    }


def _aggregate(outcomes: Sequence[str]) -> str:
    if any(o == "confirmed" for o in outcomes):
        return "confirmed"
    if outcomes and all(o == "refuted" for o in outcomes):
        return "refuted"
    return "inconclusive"


def _run_one(spec: MultiSpec, settings: Any, send: Callable,
             audit: AuditLog, kill: KillSwitch, pool: Dict[str, int],
             budget: int, plan: Dict[str, Any]
             ) -> Tuple[Dict[str, Any], List[Finding], _Runner]:
    runner = _Runner(spec, settings, send, audit, kill, pool, budget)
    controls: FrozenSet[str] = frozenset()
    op_results: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    try:
        for op_name in plan["operation_order"]:
            op = spec.operation(op_name)
            outcome, reason, controls, leaked = runner.run_operation(
                op, controls)
            op_results.append({
                "operation": op.name, "kind": op.kind,
                "outcome": outcome, "reason": reason,
                "leaked_to": leaked,
                "controls_satisfied": sorted(
                    c for c in controls if c.endswith(":" + op.name)
                    or c.startswith("session-"))})
    finally:
        cleanup = runner.sweep_cleanup()
    # Residue on a refuted experiment means state was corrupted by
    # controls; a confirmed proof stands but carries the residue.
    outcomes = [r["outcome"] for r in op_results]
    aggregate = _aggregate(outcomes)
    if cleanup["status"] == "failed" and aggregate == "refuted":
        aggregate = "inconclusive"
        for r in op_results:
            if r["outcome"] == "refuted":
                r["outcome"] = "inconclusive"
                r["reason"] = "rollback residue after controls; " \
                              "state cannot be certified clean"
    exp: Dict[str, Any] = {
        "experiment_id": spec.experiment_id(), "name": spec.name,
        "spec": _spec_summary(spec), "plan": plan,
        "outcome": aggregate,
        "operation_outcomes": {r["operation"]: r["outcome"]
                               for r in op_results},
        "operation_results": op_results,
        "leaked_to": sorted({a for r in op_results
                             for a in r["leaked_to"]}),
        "observations": runner.observations, "replay": runner.replay,
        "controls_satisfied": sorted(controls),
        "cleanup": cleanup,
        "requests_sent": runner.requests_sent,
        "checked_at": _now(),
    }
    return exp, findings, runner


_CHECK_BY_KIND_ROLE = {
    ("write", "stranger"): "counterfactual.stranger_private_write_persisted",
    ("write", "anonymous"):
        "counterfactual.anonymous_private_write_persisted",
    ("delete", "stranger"):
        "counterfactual.stranger_private_delete_effective",
    ("delete", "anonymous"):
        "counterfactual.anonymous_private_delete_effective",
    ("read", "stranger"): "counterfactual.stranger_private_canary_leak",
    ("read", "anonymous"): "counterfactual.anonymous_private_canary_leak",
}


def _findings_for(spec: MultiSpec, exp: Dict[str, Any],
                  tier: str, confidence: str) -> List[Finding]:
    findings = []
    plan = exp["plan"]
    for result in exp["operation_results"]:
        if result["outcome"] != "confirmed":
            continue
        op = spec.operation(result["operation"])
        for actor in result["leaked_to"]:
            role = spec.identity(actor).role
            check_id = _CHECK_BY_KIND_ROLE[(op.kind, role)]
            shape_only = op.kind == "read" and not any(
                o["operation"] == op.name and o["actor"] == actor
                and o["observation"] == "canary"
                for o in exp["observations"])
            if shape_only:
                check_id = "counterfactual.private_shape_leak"
            verb = {"read": "readable by", "write": "writable by",
                    "delete": "deletable by"}[op.kind]
            findings.append(Finding(
                severity=Severity.CRITICAL if (
                    role == "anonymous" or op.kind in ("write", "delete"))
                else Severity.HIGH,
                category="bola",
                title=(f"Counterfactual authorization proof: "
                       f"{spec.primary.visibility} disposable object "
                       f"{verb} {role} actor via {op.name} "
                       f"({op.method})"),
                description=(
                    "Multi-operation counterfactual experiment: the "
                    "expected access matrix was manufactured per "
                    "operation kind from a disposable identity universe "
                    "and the cheapest decisive adaptive probe sequence "
                    "was executed behind rails. "
                    + ("Unauthorized write persisted and was verified "
                       "by owner read-back, then rolled back. "
                       if op.kind == "write" else
                       "Unauthorized delete took effect, verified by "
                       "owner read-back, then the disposable object "
                       "was recreated. " if op.kind == "delete" else
                       "Exact canary reached the unauthorized actor. ")
                    + f"Cleanup: {exp['cleanup']['status']}."),
                evidence=(
                    f"experiment={spec.experiment_id()} operation="
                    f"{op.name} actor={actor} "
                    f"object={spec.primary.label} "
                    f"controls={','.join(exp['controls_satisfied'])} "
                    f"requests={exp['requests_sent']} "
                    f"expected_cost={plan['expected_requests']}"),
                url=spec.url_for(op, spec.primary),
                remediation=(
                    "Enforce object-level authorization on every "
                    "operation, not only reads: verify the authenticated "
                    "principal owns (or is explicitly granted write/"
                    "delete on) the object; shared-read and public-read "
                    "grants must never imply write or delete."),
                confidence="LIKELY" if shape_only else confidence,
                tier="observed" if shape_only else tier,
                metadata={
                    "check_id": check_id, "kind": check_id,
                    "classification": "COUNTERFACTUAL_AUTHZ",
                    "method": op.method,
                    "exchange_ids": [r["exchange_id"]
                                     for r in exp["replay"]
                                     if r["exchange_id"]],
                    "proof": {
                        "validator": "counterfactual_authz",
                        "experiment_id": spec.experiment_id(),
                        "operation": op.name, "operation_kind": op.kind,
                        "actor": actor, "object": spec.primary.label,
                        "controls_satisfied": exp["controls_satisfied"],
                        "replay": exp["replay"],
                        "expected_matrix": plan["expected_matrix"],
                        "cleanup": exp["cleanup"],
                        "twin": exp.get("twin") or {},
                        "request_economy": exp.get("request_economy")
                        or {},
                        "plan": {k: plan.get(k) for k in (
                            "expected_requests", "worst_case_requests",
                            "decisive", "operation_order")},
                        "verified_at": _now(),
                    },
                    "proof_attached": not shape_only,
                }))
    return findings


def run_multiop(recon: Any, settings: Any, approval_gate: Any = None,
                transport: Optional[Callable] = None,
                raw_specs: Optional[Sequence[Any]] = None,
                provision: Optional[Callable] = None,
                cleanup: Optional[Callable] = None) -> Dict[str, Any]:
    """Plan (dry-run) or execute multi-operation experiments."""
    audit = AuditLog(path=getattr(settings, "audit_log_path", "") or "")
    kill = KillSwitch(path=getattr(settings, "kill_switch_file", "") or "",
                      engaged=bool(getattr(settings, "kill_switch", False)))
    gate = approval_gate or ApprovalGate(
        getattr(settings, "approval_policy", "") or None,
        decider=getattr(settings, "approval_decider", "operator"))
    execute = bool(getattr(settings, "counterfactual_execute", False))
    budget = int(getattr(settings, "counterfactual_budget", 24) or 0)
    specs: List[MultiSpec] = []
    load_error = ""
    for raw in raw_specs or []:
        try:
            specs.append(parse_operations_spec(raw))
        except Exception as exc:
            load_error = f"counterfactual multi-op spec failed: {exc}"
    allowlist = TargetAllowlist.parse(
        getattr(settings, "live_allowlist", "") or
        getattr(settings, "scope_hosts", "") or "")
    pool = {"requests": 0, "probe_requests": 0}
    findings: List[Finding] = []
    experiments: List[Dict[str, Any]] = []
    approval_checked = approval_ok = False

    for spec in specs:
        plan = price_operations(spec)
        exp: Dict[str, Any] = {
            "experiment_id": spec.experiment_id(), "name": spec.name,
            "spec": _spec_summary(spec), "plan": plan,
            "outcome": "planned", "tier": "simulated", "reason": "",
            "operation_outcomes": {}, "operation_results": [],
            "leaked_to": [], "observations": [], "replay": [],
            "controls_satisfied": [], "cleanup": {},
            "requests_sent": 0, "checked_at": _now(),
        }
        experiments.append(exp)
        if not execute:
            exp["reason"] = ("dry-run plan only; execution requires "
                             "--counterfactual-execute + --authorized + "
                             "allowlist + approval")
            audit.record("counterfactual:plan", mode="counterfactual",
                         target=redact_url(spec.url_for(
                             spec.operations[0], spec.primary)),
                         decision="planned",
                         detail=f"{spec.name} multiop expected="
                                f"{plan['expected_requests']}")
            continue
        # -- rails (fail closed, zero requests on any denial) ----------
        all_specs = [spec] + ([spec.twin] if spec.twin else [])
        denial = ""
        if kill.engaged:
            denial = "kill switch engaged"
        elif not getattr(settings, "authorized", False):
            denial = "counterfactual execution requires --authorized"
        elif not allowlist:
            denial = ("explicit target allowlist required "
                      "(--live-allowlist or --scope-hosts)")
        elif not all(allowlist.matches_host(s.url_for(op, obj))
                     for s in all_specs for op in s.operations
                     for obj in s.objects):
            denial = "probe host not in allowlist"
        elif budget <= 0 or pool["probe_requests"] >= budget:
            denial = "counterfactual request budget exhausted"
        else:
            headers = {i.label: _identity_headers(settings, i)
                       for i in spec.identities}
            owner_h = headers.get(spec.owner_label, {})
            stranger = _label_of_role(spec, "stranger")
            stranger_h = headers.get(stranger, {}) if stranger else {}
            if not owner_h:
                denial = "owner identity session not configured"
            elif stranger and any(
                    stranger in _unauthorized(spec, op)
                    for op in spec.operations) and not stranger_h:
                denial = "stranger identity session not configured"
            elif stranger_h and stranger_h == owner_h:
                denial = "owner and stranger identities are identical"
        if not denial:
            if not approval_checked:
                approval_ok = gate.check("counterfactual", "active-probe")
                approval_checked = True
            if not approval_ok:
                denial = "active-probe approval gate denied"
        if denial:
            exp["outcome"] = "denied"
            exp["tier"] = "observed"
            exp["reason"] = denial
            audit.record("counterfactual:execute", mode="counterfactual",
                         target=redact_url(spec.url_for(
                             spec.operations[0], spec.primary)),
                         decision="denied", detail=denial)
            continue

        send = transport or _HttpTransport(settings)
        provisioned = False
        twin_info: Dict[str, Any] = {}
        try:
            if provision is not None:
                provision(spec)
                provisioned = True
            # Patched twin first: negative control gates the main run.
            if spec.twin is not None:
                twin_plan = price_operations(spec.twin)
                twin_exp, _f, _r = _run_one(
                    spec.twin, settings, send, audit, kill, pool,
                    budget, twin_plan)
                twin_info = {
                    "name": spec.twin.name,
                    "outcome": twin_exp["outcome"],
                    "operation_outcomes": twin_exp["operation_outcomes"],
                    "requests_sent": twin_exp["requests_sent"],
                    "cleanup": twin_exp["cleanup"],
                    "observations": twin_exp["observations"],
                }
                if twin_exp["outcome"] == "confirmed":
                    exp.update({
                        "outcome": "inconclusive", "tier": "observed",
                        "reason": "patched twin also confirmed: "
                                  "calibration broken (spec/oracle "
                                  "wrong); abstaining with no findings",
                        "twin": twin_info,
                        "requests_sent": twin_exp["requests_sent"],
                        "cleanup": twin_exp["cleanup"],
                        "operation_outcomes": {
                            op.name: "inconclusive"
                            for op in spec.operations},
                    })
                    continue
            main_exp, _f, _r = _run_one(spec, settings, send, audit,
                                        kill, pool, budget, plan)
            exp.update(main_exp)
            if twin_info:
                exp["twin"] = twin_info
                exp["requests_sent"] += twin_info["requests_sent"]
        finally:
            if provisioned and cleanup is not None:
                try:
                    cleanup(spec)
                    exp["operator_cleanup"] = "completed"
                except Exception as exc:
                    exp["operator_cleanup"] = f"failed: {exc}"[:200]

        # -- tier, economy, findings ------------------------------------
        base = plan["baselines"]
        actual = exp["requests_sent"]
        exp["request_economy"] = {
            "actual_requests": actual,
            "probe_requests": pool["probe_requests"],
            "cleanup_requests": (exp.get("cleanup") or {}).get(
                "cleanup_requests", 0),
            "expected_requests": plan["expected_requests"],
            "worst_case_requests": plan["worst_case_requests"],
            "baselines": base,
            "savings_vs_full_matrix_pct": round(
                100.0 * (1 - actual / base["full_matrix_requests"]), 1)
            if base["full_matrix_requests"] else None,
            "savings_vs_fixed_checklist_pct": round(
                100.0 * (1 - actual / base["fixed_checklist_requests"]), 1)
            if base["fixed_checklist_requests"] else None,
            "decisive_operations": sum(
                1 for o in exp["operation_outcomes"].values()
                if o in ("confirmed", "refuted")),
            "requests_per_decisive_operation": round(
                actual / max(1, sum(
                    1 for o in exp["operation_outcomes"].values()
                    if o in ("confirmed", "refuted"))), 2),
        }
        twin_outcome = (exp.get("twin") or {}).get("outcome", "")
        if exp["outcome"] == "confirmed":
            if twin_outcome == "inconclusive":
                tier, confidence = "observed", "LIKELY"
                exp["reason"] = ("confirmed, but patched twin could not "
                                 "calibrate; downgraded to observed")
            else:
                tier, confidence = "proof-gated", "VERIFIED"
                exp["reason"] = (
                    "unauthorized success verified by owner read-back "
                    "with owner positive control and deleted negative "
                    "twin calibrated"
                    + ("; patched twin refuted" if twin_outcome
                       == "refuted" else ""))
            exp["tier"] = tier
            findings.extend(_findings_for(spec, exp, tier, confidence))
        elif exp["outcome"] == "refuted":
            exp["tier"] = "proof-gated"
            exp["reason"] = ("unauthorized actors denied/ineffective on "
                             "every operation while controls calibrated; "
                             "all mutations rolled back")
        else:
            exp["tier"] = "observed"
            if not exp.get("reason"):
                exp["reason"] = "; ".join(
                    r["reason"] for r in exp["operation_results"]
                    if r["reason"]) or "oracle abstained"
        audit.record("counterfactual:verdict", mode="counterfactual",
                     target=redact_url(spec.url_for(
                         spec.operations[0], spec.primary)),
                     decision=exp["outcome"],
                     detail=str(exp["reason"])[:300])

    counts: Dict[str, int] = {}
    for exp in experiments:
        counts[exp["outcome"]] = counts.get(exp["outcome"], 0) + 1
    if load_error and not experiments:
        experiments = [{
            "outcome": "inconclusive", "tier": "observed",
            "reason": load_error, "leaked_to": [], "observations": [],
            "replay": [], "requests_sent": 0, "plan": {}, "spec": {},
            "operation_outcomes": {}, "operation_results": [],
            "cleanup": {}, "controls_satisfied": [],
            "checked_at": _now()}]
        counts = {"inconclusive": 1}
    return {
        "summary": {
            "experiments": len(experiments), "outcomes": counts,
            "requests_sent": pool["requests"], "budget": budget,
            "execute": execute, "findings": len(findings),
            "error": load_error, "allocation": [],
            "request_economy": {
                "actual_requests": pool["requests"],
                "probe_requests": pool["probe_requests"],
                "experiments": [{
                    "name": e.get("name", ""),
                    **(e.get("request_economy") or {})}
                    for e in experiments],
            },
        },
        "experiments": experiments,
        "audit": audit.to_dict(),
        "findings": findings,
    }
