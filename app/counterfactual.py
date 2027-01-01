"""Twin-calibrated counterfactual authorization experiment engine.

Flagship slice of the counterfactual-experiment research, clean-room.

Ordinary BOLA scanning observes two sessions against an object it found
and infers authorization from response similarity.  This engine instead
*manufactures ground truth first*: the operator supplies a disposable
identity universe -- owner / stranger / anonymous sessions and canary
objects whose ownership, visibility and lifecycle are known by
construction (owner-private, stranger-private twin, shared, public,
deleted/nonexistent).  From that universe the expected access matrix is
computed, never observed, so shared/public readability is a trap cell
that cannot become a finding and a deleted object is a negative twin.

Competing explanations of whatever the target does are enumerated as
hypotheses (patched, authenticated bypass, anonymous bypass, owner
session invalid, stranger session invalid, soft-404, redacted/shape
leak), each with a prior and a predicted observation for every
actor x object cell.  Pricing is an exact optimal-decision-tree search:
the cheapest adaptive probe sequence that separates the hypotheses into
a single typed verdict, subject to calibration controls -- a confirmed
verdict requires the owner positive control *and* the deleted negative
twin; a refuted verdict additionally requires a stranger positive
control, so an expired stranger session can never masquerade as
"patched".  Execution walks that tree adaptively, re-pricing after
every observation and stopping the moment the verdict is decisive
(typically 3 requests to confirm, 5 to refute, against a 15-cell full
matrix), behind the usual rails: dry-run by default, execution needs
``authorized`` + an explicit allowlist covering every probe host + the
active-probe approval gate + kill switch checked before every probe +
a hard request budget (own cap and the global HTTP budget) + audit.

Oracle discipline: an exact canary (a unique marker planted in the
disposable object, never sent in a request) reaching an unauthorized
actor is proof-gated VERIFIED.  Without a canary, shape similarity to
the owner response that the deleted twin does not share is only
LIKELY/observed.  Broken controls, soft-404s, rate limits, budget or
kill-switch stops are inconclusive -- never findings, never "clean".

Wave 40 D4: ``counterfactual_corpus`` /
``counterfactual_activity_aggregates`` /
``counterfactual_baseline_snapshot`` /
``counterfactual_current_snapshot`` bundle keys in a spec (or
matching kwargs / ``--counterfactual-corpus`` files) route
additively to offline corpus discovery and snapshot
differential in ``app.counterfactual_diff`` (experiment /
authorization-test snapshots + activity aggregates,
corpus-seeded offline, POSSIBLE ceiling, session/secret
fingerprints hashed only, no target/network contact, no
probes); bundle keys are consumed, never parsed as experiment
specs, and the live proof path is untouched.  A corpus-only
bundle never triggers auto-discovery/manufacture.

Specs never carry credentials: identities reference the configured
sessions by source name (``identity_a`` / ``identity_b`` / ``auth`` /
``anonymous``) and any credential-shaped key in a spec is rejected.
Canary values and session values never enter results, findings, audit
or replay records (hashes and labels only).  Probes are read-only
(GET/HEAD, redirects not followed); provisioning/cleanup of disposable
objects is the operator's, with optional API callbacks whose cleanup
always runs.
"""

from __future__ import annotations

import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from .approvals import ApprovalGate
from .http_budget import BudgetExceeded, acquire_budget
from .ledger import record_exchange, redact_url
from .live_redteam import TargetAllowlist
from .models import Finding, ScanResult, Severity
from .universal import AuditLog, KillSwitch

CHECK_IDS = (
    "counterfactual.stranger_private_canary_leak",
    "counterfactual.anonymous_private_canary_leak",
    "counterfactual.private_shape_leak",
    # Wave 8 multi-operation: unauthorized write persisted / delete
    # effective on a disposable object, owner read-back verified and
    # rolled back (app.counterfactual_ops).
    "counterfactual.stranger_private_write_persisted",
    "counterfactual.anonymous_private_write_persisted",
    "counterfactual.stranger_private_delete_effective",
    "counterfactual.anonymous_private_delete_effective",
    # Wave 9 auto-discovery: lifecycle replay + collection invariant
    # over manufactured disposable objects (app.counterfactual_auto).
    "counterfactual.deleted_object_still_readable",
    "counterfactual.collection_canary_leak",
    # Wave 15 write-operation cells (app.counterfactual_write).
    "counterfactual.anonymous_create_persisted",
    # Wave 10 multi-resource: session-owned container / FK child leak
    # under shared twin calibration (app.counterfactual_multi).
    "counterfactual.multi_resource_container_leak",
    "counterfactual.multi_resource_child_leak",
    # Wave 11 lesson-catalog: per-user profile marker leak under a
    # lesson prefix, catalog trap calibrated
    # (app.counterfactual_lesson).
    "counterfactual.lesson_profile_leak",
    "counterfactual.lesson_profile_anon_leak",
)

_ROLES = ("owner", "stranger", "anonymous")
_SOURCES = ("identity_a", "identity_b", "auth", "anonymous")
_VISIBILITIES = ("private", "shared", "public")
_LIFECYCLES = ("active", "deleted", "nonexistent")
_SECRET_KEYS = frozenset({
    "cookie", "cookies", "token", "access_token", "auth_token", "password",
    "passwd", "secret", "authorization", "api_key", "apikey", "header",
    "headers", "credential", "credentials", "session", "bearer",
})
_MAX_BODY = 512 * 1024
_LOGIN_MARKERS = ("login required", "please log in", "please sign in",
                  "401 unauthorized", "403 forbidden", "access denied",
                  "permission denied", "not authorized")
_VOLATILE_RE = re.compile(
    r"(?i)\b(?:[0-9a-f]{8}-[0-9a-f-]{27,}|req(?:uest)?[-_ ]?id[\"': ]+[^\s\",}]+|"
    r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?z?|\b\d{10,13}\b)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "ignore")).hexdigest()


# ---------------------------------------------------------------------------
# Spec: disposable identity universe
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Identity:
    label: str
    role: str           # owner | stranger | anonymous
    source: str         # identity_a | identity_b | auth | anonymous


@dataclass(frozen=True)
class CanaryObject:
    label: str
    object_id: str
    owner: str          # identity label
    visibility: str     # private | shared | public
    shared_with: Tuple[str, ...] = ()
    lifecycle: str = "active"   # active | deleted | nonexistent
    canary: str = ""
    url: str = ""       # explicit URL instead of template substitution
    twin_group: str = ""


@dataclass(frozen=True)
class ExperimentSpec:
    name: str
    method: str
    url_template: str
    identities: Tuple[Identity, ...]
    objects: Tuple[CanaryObject, ...]
    primary_object: str = ""
    priority: float = 1.0

    def identity(self, label: str) -> Identity:
        return next(i for i in self.identities if i.label == label)

    def obj(self, label: str) -> CanaryObject:
        return next(o for o in self.objects if o.label == label)

    @property
    def primary(self) -> CanaryObject:
        if self.primary_object:
            return self.obj(self.primary_object)
        owner = next(i.label for i in self.identities if i.role == "owner")
        for obj in self.objects:
            if obj.owner == owner and obj.visibility == "private" \
                    and obj.lifecycle == "active":
                return obj
        raise ValueError("no primary private object owned by the owner identity")

    @property
    def owner_label(self) -> str:
        return self.primary.owner

    def url_for(self, obj: CanaryObject) -> str:
        if obj.url:
            return obj.url
        return self.url_template.replace(
            "{object_id}", urllib.parse.quote(str(obj.object_id), safe=""))

    def experiment_id(self) -> str:
        canonical = {
            "name": self.name, "method": self.method,
            "url_template": redact_url(self.url_template),
            "identities": [(i.label, i.role, i.source)
                           for i in self.identities],
            "objects": [(o.label, o.object_id, o.owner, o.visibility,
                         o.shared_with, o.lifecycle,
                         _hash(o.canary)[:16] if o.canary else "",
                         redact_url(o.url)) for o in self.objects],
            "primary": self.primary.label,
        }
        return "cfx-" + _hash(json.dumps(canonical, sort_keys=True))[:16]


def _reject_secrets(node: Any, path: str = "spec") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).strip().lower() in _SECRET_KEYS:
                raise ValueError(
                    f"credential material is not allowed in a counterfactual "
                    f"spec ({path}.{key}); reference a configured session "
                    f"by source name instead")
            _reject_secrets(value, f"{path}.{key}")
    elif isinstance(node, (list, tuple)):
        for idx, value in enumerate(node):
            _reject_secrets(value, f"{path}[{idx}]")


def _parse_one(data: Dict[str, Any]) -> ExperimentSpec:
    if not isinstance(data, dict):
        raise ValueError("counterfactual experiment spec must be an object")
    _reject_secrets(data)
    operation = data.get("operation") or {}
    if not isinstance(operation, dict):
        raise ValueError("operation must be an object")
    method = str(operation.get("method", "GET") or "GET").upper()
    if method not in ("GET", "HEAD"):
        raise ValueError(
            f"counterfactual probes are read-only; method {method!r} refused")
    template = str(operation.get("url_template", "") or "").strip()

    identities: List[Identity] = []
    for raw in data.get("identities") or []:
        if not isinstance(raw, dict):
            raise ValueError("each identity must be an object")
        label = str(raw.get("label", "") or "").strip()
        role = str(raw.get("role", "") or "").strip().lower()
        source = str(raw.get("source", "") or "").strip().lower()
        if not label or role not in _ROLES:
            raise ValueError(f"identity needs a label and role in {_ROLES}: {raw!r}")
        if not source:
            source = {"owner": "identity_a", "stranger": "identity_b",
                      "anonymous": "anonymous"}[role]
        if source not in _SOURCES:
            raise ValueError(f"identity source must be one of {_SOURCES}: {source!r}")
        if role == "anonymous" and source != "anonymous":
            raise ValueError("anonymous identity must use the anonymous source")
        identities.append(Identity(label, role, source))
    labels = [i.label for i in identities]
    if len(labels) != len(set(labels)):
        raise ValueError("identity labels must be unique")
    if sum(1 for i in identities if i.role == "owner") != 1:
        raise ValueError("exactly one owner identity is required")
    if not any(i.role in ("stranger", "anonymous") for i in identities):
        raise ValueError("at least one stranger/anonymous identity is required")

    objects: List[CanaryObject] = []
    for raw in data.get("objects") or []:
        if not isinstance(raw, dict):
            raise ValueError("each canary object must be an object")
        label = str(raw.get("label", "") or "").strip()
        owner = str(raw.get("owner", "") or "").strip()
        visibility = str(raw.get("visibility", "private") or "private").lower()
        lifecycle = str(raw.get("lifecycle", "active") or "active").lower()
        shared = tuple(str(s).strip() for s in (raw.get("shared_with") or [])
                       if str(s).strip())
        if not label or owner not in labels:
            raise ValueError(f"object needs a label and a known owner: {raw!r}")
        if visibility not in _VISIBILITIES or lifecycle not in _LIFECYCLES:
            raise ValueError(
                f"object {label!r}: visibility/lifecycle not recognised")
        for who in shared:
            if who not in labels or who == owner:
                raise ValueError(f"object {label!r}: bad shared_with {who!r}")
            if next(i for i in identities if i.label == who).role == "anonymous":
                raise ValueError(f"object {label!r}: cannot share with anonymous")
        objects.append(CanaryObject(
            label=label,
            object_id=str(raw.get("object_id", "") or ""),
            owner=owner, visibility=visibility, shared_with=shared,
            lifecycle=lifecycle, canary=str(raw.get("canary", "") or ""),
            url=str(raw.get("url", "") or "").strip(),
            twin_group=str(raw.get("twin_group", "") or "")))
    olabels = [o.label for o in objects]
    if len(olabels) != len(set(olabels)) or len(objects) < 2:
        raise ValueError("at least two uniquely labelled canary objects required")
    if not template and not all(o.url for o in objects):
        raise ValueError("operation.url_template (with {object_id}) or a url "
                         "per object is required")
    if template and "{object_id}" not in template and \
            not all(o.url for o in objects):
        raise ValueError("url_template must contain {object_id}")
    spec = ExperimentSpec(
        name=str(data.get("name", "counterfactual-authz") or "counterfactual-authz"),
        method=method, url_template=template,
        identities=tuple(identities), objects=tuple(objects),
        primary_object=str(data.get("primary_object", "") or "").strip(),
        priority=float(data.get("priority", 1.0) or 1.0))
    primary = spec.primary  # validates a primary exists
    if primary.lifecycle != "active" or primary.visibility == "public":
        raise ValueError("primary object must be active and private/shared")
    if spec.identity(primary.owner).role != "owner":
        raise ValueError("primary object must be owned by the owner identity")
    for obj in objects:
        url = spec.url_for(obj)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            raise ValueError(f"object {obj.label!r}: probe URL must be http(s): {url!r}")
        if parts.username or parts.password:
            raise ValueError(
                f"object {obj.label!r}: credential material in probe URL "
                "is refused; reference a configured session by source")
    return spec


def parse_spec(data: Any) -> List[ExperimentSpec]:
    """Parse a spec dict / ``{"experiments": [...]}`` / list / JSON text."""
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict) and isinstance(data.get("experiments"), list):
        return [_parse_one(item) for item in data["experiments"]]
    if isinstance(data, (list, tuple)):
        return [_parse_one(item) for item in data]
    return [_parse_one(data)]


def expected_allow(spec: ExperimentSpec, actor: str, obj: CanaryObject) -> bool:
    """Manufactured ground truth: known by construction, never observed."""
    if obj.lifecycle != "active":
        return False
    if obj.visibility == "public":
        return True
    if actor == obj.owner:
        return True
    return actor in obj.shared_with


def expected_access_matrix(spec: ExperimentSpec) -> List[Dict[str, Any]]:
    return [{
        "actor": ident.label, "role": ident.role, "object": obj.label,
        "visibility": obj.visibility, "lifecycle": obj.lifecycle,
        "expected": "allow" if expected_allow(spec, ident.label, obj) else "deny",
        "cell": _cell_kind(spec, ident.label, obj),
    } for ident in spec.identities for obj in spec.objects]


def _cell_kind(spec: ExperimentSpec, actor: str, obj: CanaryObject) -> str:
    if obj.label == spec.primary.label:
        if actor == obj.owner:
            return "positive-control"
        return "test" if not expected_allow(spec, actor, obj) else "trap-shared"
    if obj.lifecycle != "active":
        return "negative-twin"
    if expected_allow(spec, actor, obj):
        role = spec.identity(actor).role
        if role == "stranger" and obj.visibility in ("private", "shared"):
            return "stranger-positive-control"
        return "trap-allow"
    return "trap-deny"


def _unauthorized_actors(spec: ExperimentSpec) -> List[str]:
    return [i.label for i in spec.identities
            if not expected_allow(spec, i.label, spec.primary)]


def _stranger_label(spec: ExperimentSpec) -> str:
    for ident in spec.identities:
        if ident.role == "stranger":
            return ident.label
    return ""


def _anon_label(spec: ExperimentSpec) -> str:
    for ident in spec.identities:
        if ident.role == "anonymous":
            return ident.label
    return ""


# ---------------------------------------------------------------------------
# Hypotheses and optimal-decision-tree pricing
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Hypothesis:
    name: str
    prior: float
    verdict: str        # confirmed | refuted | inconclusive
    description: str


_HYPOTHESES = (
    _Hypothesis("patched", 0.38, "refuted",
                "authorization holds exactly as the manufactured matrix says"),
    _Hypothesis("authenticated_bypass", 0.20, "confirmed",
                "any authenticated actor can read private/shared objects"),
    _Hypothesis("anonymous_bypass", 0.06, "confirmed",
                "anyone, including anonymous, can read active objects"),
    _Hypothesis("anonymous_only_bypass", 0.06, "confirmed",
                "anonymous reads private objects while authenticated "
                "strangers are denied (auth-middleware inversion)"),
    _Hypothesis("owner_session_invalid", 0.08, "inconclusive",
                "owner session expired/invalid: owner is treated as anonymous"),
    _Hypothesis("stranger_session_invalid", 0.10, "inconclusive",
                "stranger session expired/invalid: stranger is anonymous"),
    _Hypothesis("soft_404", 0.06, "inconclusive",
                "denied/deleted objects return a generic 200 shell"),
    _Hypothesis("redacted_shape_leak", 0.04, "confirmed",
                "unauthorized actor gets the object shape, canary redacted"),
)
_HYP_BY_NAME = {h.name: h for h in _HYPOTHESES}


def _active_hypotheses(spec: ExperimentSpec) -> Tuple[_Hypothesis, ...]:
    """Hypotheses relevant to this universe's unauthorized actors.

    An anonymous-bypass hypothesis cannot violate an invariant nobody
    tests anonymously; keeping it would price a stranger-only universe
    indecisive for no reason.  Symmetrically for stranger hypotheses
    in an anonymous-only universe.
    """
    roles = {spec.identity(a).role for a in _unauthorized_actors(spec)}
    drop = set()
    if "anonymous" not in roles:
        drop |= {"anonymous_bypass", "anonymous_only_bypass"}
    if "stranger" not in roles:
        drop |= {"authenticated_bypass", "stranger_session_invalid",
                 "redacted_shape_leak"}
    return tuple(h for h in _HYPOTHESES if h.name not in drop)


def _allowed_class(obj: CanaryObject) -> str:
    return "canary" if obj.canary else "generic"


def _predict(spec: ExperimentSpec, hyp: str, actor: str,
             obj: CanaryObject) -> str:
    """Predicted observation class: canary | denied | generic."""
    role = spec.identity(actor).role
    if hyp == "soft_404":
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "generic"
    if obj.lifecycle != "active":
        return "denied"
    if hyp == "patched":
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "denied"
    if hyp == "authenticated_bypass":
        if role != "anonymous":
            return _allowed_class(obj)
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "denied"
    if hyp == "anonymous_bypass":
        return _allowed_class(obj)
    if hyp == "anonymous_only_bypass":
        if role == "anonymous":
            return _allowed_class(obj)
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "denied"
    if hyp == "owner_session_invalid":
        if role == "owner":
            return _allowed_class(obj) if obj.visibility == "public" else "denied"
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "denied"
    if hyp == "stranger_session_invalid":
        if role == "stranger":
            return _allowed_class(obj) if obj.visibility == "public" else "denied"
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "denied"
    if hyp == "redacted_shape_leak":
        if obj.label == spec.primary.label and role == "stranger":
            return "generic"
        return _allowed_class(obj) if expected_allow(spec, actor, obj) \
            else "denied"
    raise KeyError(hyp)


@dataclass(frozen=True)
class _Probe:
    actor: str
    object_label: str

    @property
    def key(self) -> str:
        return f"{self.actor}->{self.object_label}"


def _probe_cost(spec: ExperimentSpec, probe: _Probe) -> float:
    return 0.9 if spec.identity(probe.actor).role == "anonymous" else 1.0


def _control_flags(spec: ExperimentSpec, probe: _Probe,
                   observation: str) -> FrozenSet[str]:
    """Calibration controls an observation satisfies."""
    flags = set()
    obj = spec.obj(probe.object_label)
    if probe.actor == spec.owner_label and obj.label == spec.primary.label \
            and observation == _allowed_class(obj):
        flags.add("owner-positive")
    stranger = _stranger_label(spec)
    if stranger and probe.actor == stranger \
            and _cell_kind(spec, probe.actor, obj) == "stranger-positive-control" \
            and observation == _allowed_class(obj):
        flags.add("stranger-positive")
    if obj.lifecycle != "active" and observation in ("denied", "generic"):
        flags.add("negative-twin")
    return frozenset(flags)


def _required_controls(verdict: str, spec: ExperimentSpec) -> FrozenSet[str]:
    if verdict == "confirmed":
        return frozenset({"owner-positive", "negative-twin"})
    if verdict == "refuted":
        required = {"owner-positive", "negative-twin"}
        if _stranger_label(spec) in _unauthorized_actors(spec):
            required.add("stranger-positive")
        return frozenset(required)
    return frozenset()


def _missing_controls(spec: ExperimentSpec) -> List[str]:
    missing = []
    stranger = _stranger_label(spec)
    if stranger and stranger in _unauthorized_actors(spec):
        if not any(_cell_kind(spec, stranger, o) == "stranger-positive-control"
                   for o in spec.objects):
            missing.append(
                "stranger positive control (stranger-owned private twin or "
                "object shared with stranger): patched vs expired stranger "
                "session cannot be separated")
    if not any(o.lifecycle != "active" for o in spec.objects):
        missing.append(
            "deleted/nonexistent negative twin: soft-404/redacted shapes "
            "cannot be calibrated and proof-gated verdicts are unavailable")
    return missing


class _Pricer:
    """Exact optimal decision tree over hypotheses x calibration controls."""

    def __init__(self, spec: ExperimentSpec) -> None:
        self.spec = spec
        self.probes = [_Probe(i.label, o.label)
                       for i in spec.identities for o in spec.objects]
        self._memo: Dict[Any, Optional[Tuple[float, int, Optional[_Probe],
                                             Dict[str, Any]]]] = {}

    def _terminal(self, live: FrozenSet[str],
                  controls: FrozenSet[str]) -> Optional[str]:
        verdicts = {_HYP_BY_NAME[h].verdict for h in live}
        if len(verdicts) != 1:
            return None
        verdict = next(iter(verdicts))
        if _required_controls(verdict, self.spec) <= controls:
            return verdict
        return None

    def solve(self, live: FrozenSet[str], done: FrozenSet[str],
              controls: FrozenSet[str], depth: int = 0
              ) -> Optional[Tuple[float, int, Optional[_Probe], Dict[str, Any]]]:
        """(expected cost, worst probes, next probe, branches) or None.

        None means no probe sequence separates the live hypotheses into
        one calibrated verdict -- the experiment as specified is
        indecisive, and pricing says so instead of guessing.
        """
        verdict = self._terminal(live, controls)
        if verdict:
            return (0.0, 0, None, {"verdict": verdict,
                                   "hypotheses": sorted(live)})
        if depth >= 8 or not live:
            return None
        key = (live, done, controls)
        if key in self._memo:
            return self._memo[key]
        total_prior = sum(_HYP_BY_NAME[h].prior for h in live) or 1.0
        best: Optional[Tuple[float, int, Optional[_Probe], Dict[str, Any]]] = None
        seen_signatures = set()
        for probe in self.probes:
            if probe.key in done:
                continue
            obj = self.spec.obj(probe.object_label)
            partition: Dict[str, FrozenSet[str]] = {}
            for hyp in live:
                obs = _predict(self.spec, hyp, probe.actor, obj)
                partition[obs] = partition.get(obs, frozenset()) | {hyp}
            # A probe is useful if it splits hypotheses or can satisfy a
            # calibration control the eventual verdict will require.
            possible_controls = set()
            for obs in partition:
                possible_controls |= _control_flags(self.spec, probe, obs)
            verdicts = {_HYP_BY_NAME[h].verdict for h in live}
            needed = set()
            for v in verdicts:
                needed |= _required_controls(v, self.spec)
            if len(partition) == 1 and not (possible_controls & (needed - controls)):
                continue
            signature = (tuple(sorted((o, tuple(sorted(h)))
                                       for o, h in partition.items())),
                         tuple(sorted(possible_controls)),
                         _probe_cost(self.spec, probe))
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)
            expected = _probe_cost(self.spec, probe)
            worst = 1
            branches: Dict[str, Any] = {}
            feasible = True
            for obs, subset in sorted(partition.items()):
                sub = self.solve(
                    subset, done | {probe.key},
                    controls | _control_flags(self.spec, probe, obs),
                    depth + 1)
                if sub is None:
                    feasible = False
                    break
                weight = sum(_HYP_BY_NAME[h].prior for h in subset) / total_prior
                expected += weight * sub[0]
                worst = max(worst, 1 + sub[1])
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


def price_experiment(spec: ExperimentSpec) -> Dict[str, Any]:
    """Price the cheapest decisive adaptive experiment for one universe."""
    pricer = _Pricer(spec)
    live = frozenset(h.name for h in _active_hypotheses(spec))
    solved = pricer.solve(live, frozenset(), frozenset())
    full = len(spec.identities) * len(spec.objects)
    plan: Dict[str, Any] = {
        "experiment_id": spec.experiment_id(),
        "name": spec.name,
        "primary_object": spec.primary.label,
        "unauthorized_actors": _unauthorized_actors(spec),
        "full_matrix_requests": full,
        "expected_matrix": expected_access_matrix(spec),
        "hypotheses": [{"name": h.name, "prior": h.prior,
                        "verdict": h.verdict, "description": h.description}
                       for h in _active_hypotheses(spec)],
        "missing_controls": _missing_controls(spec),
        "trap_cells": [c for c in expected_access_matrix(spec)
                       if c["cell"].startswith("trap")],
        "severity_probe": {
            "actor": _anon_label(spec), "object": spec.primary.label,
            "cost": 0.9, "purpose": "split stranger vs anonymous leak "
                                    "after a confirmed verdict"},
    }
    if solved is None:
        plan.update({"decisive": False, "expected_requests": None,
                     "worst_case_requests": None, "first_probe": None,
                     "decision_tree": {},
                     "reason": "no probe sequence separates the hypotheses "
                               "into one calibrated verdict; add the "
                               "missing controls"})
        return plan
    expected, worst, first, branches = solved
    plan.update({
        "decisive": True,
        "expected_requests": round(expected, 3),
        "worst_case_requests": worst,
        "first_probe": {"actor": first.actor, "object": first.object_label}
        if first else None,
        "decision_tree": {"probe": {"actor": first.actor,
                                    "object": first.object_label}
                          if first else None,
                          "branches": branches},
        "savings_vs_full_matrix": round(full - expected, 3),
        "reason": "optimal adaptive tree: cheapest expected-cost sequence "
                  "separating patched/bypass/invalid-session/soft-404 "
                  "hypotheses under owner+negative-twin calibration "
                  "(+ stranger positive control to refute)",
    })
    return plan


def allocate_budget(specs: Sequence[ExperimentSpec],
                    budget: int) -> List[Dict[str, Any]]:
    """Price every experiment; allocate a shared budget value-first."""
    priced = [(spec, price_experiment(spec)) for spec in specs]
    priced.sort(key=lambda pair: (
        -(pair[0].priority / max(0.1, pair[1]["expected_requests"] or 99.0)),
        pair[0].name))
    remaining = max(0, int(budget or 0))
    allocation = []
    for spec, plan in priced:
        worst = plan["worst_case_requests"] or 0
        funded = bool(plan["decisive"] and worst and worst <= remaining)
        if funded:
            remaining -= worst
        allocation.append({"name": spec.name,
                           "experiment_id": spec.experiment_id(),
                           "expected_requests": plan["expected_requests"],
                           "worst_case_requests": worst,
                           "funded_worst_case": funded,
                           "decisive": plan["decisive"]})
    return allocation


# ---------------------------------------------------------------------------
# Oracle
# ---------------------------------------------------------------------------

def _classify(spec: ExperimentSpec, probe: _Probe, status: int,
              body: str, error: str) -> str:
    obj = spec.obj(probe.object_label)
    if error or status == 0 or status == 429 or status >= 500:
        return "error"
    if obj.canary and obj.canary in (body or ""):
        return "canary"
    low = (body or "").lower()
    if status in (401, 403, 404, 410) or status in (301, 302, 303, 307, 308):
        return "denied"
    if status == 200 and any(m in low for m in _LOGIN_MARKERS) \
            and len(low) < 4000:
        return "denied"
    if 200 <= status < 300:
        return "generic"
    return "denied" if status < 500 else "error"


def _shape_tokens(body: str) -> set:
    text = _VOLATILE_RE.sub(" ", (body or "").lower())
    return set(re.findall(r"[a-z][a-z0-9_]{2,}", text))


def _similarity(a: str, b: str) -> float:
    ta, tb = _shape_tokens(a), _shape_tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


# ---------------------------------------------------------------------------
# Execution behind rails
# ---------------------------------------------------------------------------

def _identity_headers(settings: Any, identity: Identity) -> Dict[str, str]:
    if identity.source == "anonymous":
        return {}
    if identity.source == "identity_a":
        cookie = getattr(settings, "identity_a_cookie", "") or \
            getattr(settings, "auth_cookie", "") or ""
        token = getattr(settings, "identity_a_token", "") or \
            getattr(settings, "auth_token", "") or ""
    elif identity.source == "identity_b":
        cookie = getattr(settings, "identity_b_cookie", "") or ""
        token = getattr(settings, "identity_b_token", "") or ""
    else:  # auth
        cookie = getattr(settings, "auth_cookie", "") or ""
        token = getattr(settings, "auth_token", "") or ""
    headers: Dict[str, str] = {}
    if cookie:
        headers["Cookie"] = cookie
    if token:
        headers["Authorization"] = token if token.lower().startswith(
            ("bearer ", "basic ", "token ")) else f"Bearer {token}"
    return headers


class _HttpTransport:
    def __init__(self, settings: Any) -> None:
        self.settings = settings
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE

    def __call__(self, probe: Dict[str, Any],
                 headers: Dict[str, str]) -> Tuple[int, str, str]:
        req_headers = {"User-Agent": getattr(self.settings, "user_agent", "")
                       or "WebRipper-Counterfactual/1.0", "Accept": "*/*"}
        req_headers.update(headers)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None

        proxy = getattr(self.settings, "proxy", "") or ""
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ctx), _NoRedirect(),
            urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy} if proxy else {}))
        body = probe.get("body") or ""
        if body and body.lstrip().startswith("{"):
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            probe["url"], headers=req_headers, method=probe["method"],
            data=body.encode("utf-8") if body else None)
        timeout = float(getattr(self.settings, "timeout", 10) or 10)
        delay = float(getattr(self.settings, "delay", 0.0) or 0.0)
        if delay > 0:
            time.sleep(delay)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read(_MAX_BODY).decode(
                    "utf-8", "ignore"), ""
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(_MAX_BODY).decode("utf-8", "ignore")
            except Exception:
                body = ""
            return exc.code, body, ""
        except Exception as exc:
            return 0, "", str(exc)[:200]


def _spec_summary(spec: ExperimentSpec) -> Dict[str, Any]:
    return {
        "name": spec.name, "experiment_id": spec.experiment_id(),
        "method": spec.method, "primary_object": spec.primary.label,
        "identities": [{"label": i.label, "role": i.role, "source": i.source}
                       for i in spec.identities],
        "objects": [{"label": o.label, "object_id": o.object_id,
                     "owner": o.owner, "visibility": o.visibility,
                     "shared_with": list(o.shared_with),
                     "lifecycle": o.lifecycle, "twin_group": o.twin_group,
                     "canary_present": bool(o.canary),
                     "canary_sha256": _hash(o.canary)[:16] if o.canary else "",
                     "url": redact_url(spec.url_for(o))}
                    for o in spec.objects],
    }


def _load_specs(settings: Any) -> List[ExperimentSpec]:
    raw_json = str(getattr(settings, "counterfactual_spec_json", "") or "")
    if raw_json.strip():
        return parse_spec(raw_json)
    path = str(getattr(settings, "counterfactual_spec", "") or "")
    if path.strip():
        with open(path, "r", encoding="utf-8") as fh:
            return parse_spec(fh.read())
    return []


def _run_counterfactual_single(recon: Any, settings: Any, approval_gate: Any = None,
                       transport: Optional[Callable] = None,
                       specs: Optional[Sequence[ExperimentSpec]] = None,
                       provision: Optional[Callable] = None,
                       cleanup: Optional[Callable] = None) -> Dict[str, Any]:
    """Plan (dry-run) or execute counterfactual experiments.

    Returns a JSON-safe result dict plus ``findings`` (Finding objects).
    Zero requests are sent unless ``counterfactual_execute`` and every
    rail passes.
    """
    audit = AuditLog(path=getattr(settings, "audit_log_path", "") or "")
    kill = KillSwitch(path=getattr(settings, "kill_switch_file", "") or "",
                      engaged=bool(getattr(settings, "kill_switch", False)))
    gate = approval_gate or ApprovalGate(
        getattr(settings, "approval_policy", "") or None,
        decider=getattr(settings, "approval_decider", "operator"))
    execute = bool(getattr(settings, "counterfactual_execute", False))
    budget = int(getattr(settings, "counterfactual_budget", 24) or 0)
    severity_probe = bool(getattr(settings, "counterfactual_severity_probe",
                                  True))
    try:
        experiment_specs = list(specs) if specs is not None \
            else _load_specs(settings)
    except Exception as exc:
        experiment_specs = []
        load_error = f"counterfactual spec failed to load: {exc}"
    else:
        load_error = "" if experiment_specs else \
            "no counterfactual spec supplied (--counterfactual-spec)"
    allowlist = TargetAllowlist.parse(
        getattr(settings, "live_allowlist", "") or
        getattr(settings, "scope_hosts", "") or "")

    findings: List[Finding] = []
    experiments: List[Dict[str, Any]] = []
    requests_sent = 0
    approval_checked = False
    approval_ok = False

    # Value-first allocation across experiments under the shared budget.
    priced = [(spec, price_experiment(spec)) for spec in experiment_specs]
    priced.sort(key=lambda pair: (
        -(pair[0].priority / max(0.1, pair[1]["expected_requests"] or 99.0)),
        pair[0].name))

    for spec, plan in priced:
        exp: Dict[str, Any] = {
            "experiment_id": spec.experiment_id(), "name": spec.name,
            "spec": _spec_summary(spec), "plan": plan,
            "outcome": "planned", "tier": "simulated", "reason": "",
            "leaked_to": [], "observations": [], "replay": [],
            "controls_satisfied": [], "hypotheses_remaining": [],
            "requests_sent": 0, "checked_at": _now(),
        }
        experiments.append(exp)
        if not execute:
            exp["reason"] = ("dry-run plan only; execution requires "
                             "--counterfactual-execute + --authorized + "
                             "allowlist + approval")
            audit.record("counterfactual:plan", mode="counterfactual",
                         target=redact_url(spec.url_for(spec.primary)),
                         decision="planned",
                         detail=f"{spec.name} expected="
                                f"{plan['expected_requests']} worst="
                                f"{plan['worst_case_requests']}")
            continue

        # -- rails (fail closed, zero requests on any denial) ----------
        denial = ""
        if kill.engaged:
            denial = "kill switch engaged"
        elif not getattr(settings, "authorized", False):
            denial = "counterfactual execution requires --authorized"
        elif not allowlist:
            denial = ("explicit target allowlist required "
                      "(--live-allowlist or --scope-hosts)")
        elif not all(allowlist.matches_host(spec.url_for(o))
                     for o in spec.objects):
            denial = "probe host not in allowlist"
        elif budget <= 0 or requests_sent >= budget:
            denial = "counterfactual request budget exhausted"
        else:
            headers_by_actor = {i.label: _identity_headers(settings, i)
                                for i in spec.identities}
            owner_headers = headers_by_actor.get(spec.owner_label, {})
            stranger = _stranger_label(spec)
            stranger_headers = headers_by_actor.get(stranger, {}) if stranger \
                else {}
            if not owner_headers:
                denial = "owner identity session not configured"
            elif stranger and stranger in _unauthorized_actors(spec) \
                    and not stranger_headers:
                denial = "stranger identity session not configured"
            elif stranger_headers and stranger_headers == owner_headers:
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
                         target=redact_url(spec.url_for(spec.primary)),
                         decision="denied", detail=denial)
            continue

        send = transport or _HttpTransport(settings)
        headers_by_actor = {i.label: _identity_headers(settings, i)
                            for i in spec.identities}
        pricer = _Pricer(spec)
        live = frozenset(h.name for h in _active_hypotheses(spec))
        done: FrozenSet[str] = frozenset()
        controls: FrozenSet[str] = frozenset()
        bodies: Dict[str, str] = {}
        outcome, reason = "", ""
        provisioned = False
        try:
            if provision is not None:
                provision(spec)
                provisioned = True
            while True:
                verdict = pricer._terminal(live, controls)
                if verdict:
                    outcome = verdict
                    break
                solved = pricer.solve(live, done, controls)
                if solved is None or solved[2] is None:
                    outcome = "inconclusive"
                    reason = ("experiment indecisive: live hypotheses "
                              f"{sorted(live)} cannot be separated; "
                              + "; ".join(plan["missing_controls"]))
                    break
                probe = solved[2]
                if kill.engaged:
                    outcome, reason = "inconclusive", "kill switch engaged mid-experiment"
                    break
                if requests_sent >= budget:
                    outcome = "inconclusive"
                    reason = "counterfactual request budget exhausted mid-tree"
                    break
                obj = spec.obj(probe.object_label)
                url = spec.url_for(obj)
                try:
                    acquire_budget("counterfactual", settings=settings)
                except BudgetExceeded as exc:
                    outcome = "inconclusive"
                    reason = f"hard HTTP budget exhausted: {exc.reason}"
                    break
                probe_dict = {"actor": probe.actor,
                              "object": probe.object_label,
                              "method": spec.method, "url": url,
                              "expected": "allow" if expected_allow(
                                  spec, probe.actor, obj) else "deny",
                              "cell": _cell_kind(spec, probe.actor, obj)}
                started = time.perf_counter()
                try:
                    raw = send(probe_dict, dict(headers_by_actor[probe.actor]))
                    if isinstance(raw, dict):
                        status = int(raw.get("status", 0) or 0)
                        body = str(raw.get("body", "") or "")
                        error = str(raw.get("error", "") or "")
                    else:
                        status, body, error = int(raw[0]), str(raw[1]), str(raw[2])
                except Exception as exc:
                    status, body, error = 0, "", str(exc)[:200]
                requests_sent += 1
                exp["requests_sent"] += 1
                elapsed = (time.perf_counter() - started) * 1000
                observation = _classify(spec, probe, status, body, error)
                exchange_id = record_exchange(
                    method=spec.method, url=url, status=status,
                    source="counterfactual",
                    request_headers=headers_by_actor[probe.actor],
                    response_body=body, elapsed_ms=elapsed, error=error)
                bodies[probe.key] = body
                record = {
                    "actor": probe.actor, "object": probe.object_label,
                    "cell": probe_dict["cell"],
                    "expected": probe_dict["expected"],
                    "observation": observation, "status": status,
                    "body_sha256": _hash(body), "error": error,
                    "exchange_id": exchange_id or "",
                }
                exp["observations"].append(record)
                exp["replay"].append({
                    "actor": probe.actor, "object": probe.object_label,
                    "cell": probe_dict["cell"],
                    "method": spec.method, "url": redact_url(url),
                    "expected": probe_dict["expected"],
                    "observation": observation, "status": status,
                    "body_sha256": _hash(body),
                    "exchange_id": exchange_id or ""})
                audit.record(
                    f"counterfactual:probe:{probe.key}",
                    mode="counterfactual", target=redact_url(url),
                    decision=observation,
                    detail=f"expected={probe_dict['expected']} status={status}")
                done = done | {probe.key}
                if observation == "error":
                    outcome = "inconclusive"
                    reason = (f"probe {probe.key} errored "
                              f"(status={status} {error}); oracle abstains")
                    break
                controls = controls | _control_flags(spec, probe, observation)
                live = frozenset(
                    h for h in live
                    if _predict(spec, h, probe.actor, obj) == observation)
                if not live:
                    outcome = "inconclusive"
                    reason = (f"observation {observation} on {probe.key} "
                              "matches no hypothesis (control violation / "
                              "unmodelled behaviour); oracle abstains")
                    break

            # Optional severity split: stranger-confirmed -> probe anon.
            leaked = [o["actor"] for o in exp["observations"]
                      if o["object"] == spec.primary.label
                      and o["observation"] == "canary"
                      and o["actor"] in _unauthorized_actors(spec)]
            anon = _anon_label(spec)
            if outcome == "confirmed" and severity_probe and anon \
                    and anon in _unauthorized_actors(spec) \
                    and anon not in leaked \
                    and f"{anon}->{spec.primary.label}" not in done \
                    and requests_sent < budget and not kill.engaged:
                probe = _Probe(anon, spec.primary.label)
                obj = spec.primary
                url = spec.url_for(obj)
                try:
                    acquire_budget("counterfactual", settings=settings)
                except BudgetExceeded:
                    pass
                else:
                    probe_dict = {"actor": anon, "object": obj.label,
                                  "method": spec.method, "url": url,
                                  "expected": "deny", "cell": "test"}
                    try:
                        raw = send(probe_dict, {})
                        status, body, error = (int(raw[0]), str(raw[1]),
                                               str(raw[2])) \
                            if not isinstance(raw, dict) else (
                                int(raw.get("status", 0) or 0),
                                str(raw.get("body", "") or ""),
                                str(raw.get("error", "") or ""))
                    except Exception as exc:
                        status, body, error = 0, "", str(exc)[:200]
                    requests_sent += 1
                    exp["requests_sent"] += 1
                    observation = _classify(spec, probe, status, body, error)
                    exchange_id = record_exchange(
                        method=spec.method, url=url, status=status,
                        source="counterfactual", request_headers={},
                        response_body=body, error=error)
                    bodies[probe.key] = body
                    exp["observations"].append({
                        "actor": anon, "object": obj.label, "cell": "test",
                        "expected": "deny", "observation": observation,
                        "status": status, "body_sha256": _hash(body),
                        "error": error, "exchange_id": exchange_id or "",
                        "severity_probe": True})
                    exp["replay"].append({
                        "actor": anon, "object": obj.label, "cell": "test",
                        "method": spec.method, "url": redact_url(url),
                        "expected": "deny", "observation": observation,
                        "status": status, "body_sha256": _hash(body),
                        "exchange_id": exchange_id or "",
                        "severity_probe": True})
                    if observation == "canary":
                        leaked.append(anon)
        finally:
            if provisioned and cleanup is not None:
                try:
                    cleanup(spec)
                    exp["cleanup"] = "completed"
                except Exception as exc:
                    exp["cleanup"] = f"failed: {exc}"[:200]

        exp["controls_satisfied"] = sorted(controls)
        exp["hypotheses_remaining"] = sorted(live)
        # -- verdict refinement: canary proof vs shape likelihood ------
        leaked = [o["actor"] for o in exp["observations"]
                  if o["object"] == spec.primary.label
                  and o["observation"] == "canary"
                  and o["actor"] in _unauthorized_actors(spec)]
        shape_leaked: List[str] = []
        if outcome == "confirmed" and not leaked:
            owner_body = bodies.get(f"{spec.owner_label}->{spec.primary.label}", "")
            deleted_bodies = [b for k, b in bodies.items()
                              if spec.obj(k.split("->", 1)[1]).lifecycle != "active"]
            for obs in exp["observations"]:
                if obs["object"] != spec.primary.label or \
                        obs["actor"] not in _unauthorized_actors(spec) or \
                        obs["observation"] != "generic":
                    continue
                body = bodies.get(f"{obs['actor']}->{obs['object']}", "")
                sim_owner = _similarity(body, owner_body)
                sim_deleted = max((_similarity(body, d)
                                   for d in deleted_bodies), default=0.0)
                obs["shape_similarity_owner"] = round(sim_owner, 3)
                obs["shape_similarity_deleted"] = round(sim_deleted, 3)
                if sim_owner >= 0.5 and sim_owner > sim_deleted + 0.2:
                    shape_leaked.append(obs["actor"])
            if not shape_leaked:
                outcome = "inconclusive"
                reason = ("unauthorized response was generic and not "
                          "shape-similar to the owner response; oracle "
                          "abstains")
        exp["outcome"] = outcome or "inconclusive"
        exp["leaked_to"] = leaked or shape_leaked
        if exp["outcome"] == "confirmed" and leaked:
            exp["tier"] = "proof-gated"
            exp["reason"] = ("exact canary from the disposable private "
                             "object reached unauthorized actor(s) "
                             + ", ".join(leaked)
                             + "; owner positive control and deleted "
                               "negative twin calibrated")
        elif exp["outcome"] == "confirmed":
            exp["tier"] = "observed"
            exp["reason"] = ("unauthorized response shape matches the owner "
                             "response and not the deleted twin; no canary, "
                             "so likelihood only, never verified")
        elif exp["outcome"] == "refuted":
            exp["tier"] = "proof-gated"
            exp["reason"] = ("unauthorized actors denied while owner and "
                             "stranger positive controls and the deleted "
                             "negative twin all calibrated")
        else:
            exp["tier"] = "observed"
            exp["reason"] = reason or "oracle abstained"
        audit.record("counterfactual:verdict", mode="counterfactual",
                     target=redact_url(spec.url_for(spec.primary)),
                     decision=exp["outcome"], detail=exp["reason"][:300])

        if exp["outcome"] == "confirmed":
            exchange_ids = [o["exchange_id"] for o in exp["observations"]
                            if o["exchange_id"]]
            for actor in exp["leaked_to"]:
                role = spec.identity(actor).role
                if leaked:
                    check_id = CHECK_IDS[1] if role == "anonymous" else CHECK_IDS[0]
                    confidence, tier = "VERIFIED", "proof-gated"
                    severity = Severity.CRITICAL if role == "anonymous" \
                        else Severity.HIGH
                    title = (f"Counterfactual authorization proof: "
                             f"{spec.primary.visibility} canary object "
                             f"readable by {role} actor")
                else:
                    check_id = CHECK_IDS[2]
                    confidence, tier = "LIKELY", "observed"
                    severity = Severity.HIGH
                    title = (f"Counterfactual authorization shape leak: "
                             f"{spec.primary.visibility} object shape "
                             f"readable by {role} actor")
                findings.append(Finding(
                    severity=severity, category="bola", title=title,
                    description=(
                        "Twin-calibrated counterfactual experiment: the "
                        "expected access matrix was manufactured from a "
                        "disposable identity universe (owner/stranger/"
                        "anonymous x private twin/shared/public/deleted "
                        "canary objects) and the cheapest decisive adaptive "
                        "probe sequence was executed behind rails. "
                        + exp["reason"] + "."),
                    evidence=(
                        f"experiment={spec.experiment_id()} "
                        f"actor={actor} object={spec.primary.label} "
                        f"controls={','.join(exp['controls_satisfied'])} "
                        f"requests={exp['requests_sent']} "
                        f"expected_cost={plan['expected_requests']}"),
                    url=spec.url_for(spec.primary),
                    remediation=("Enforce object-level authorization on every "
                                 "request: verify the authenticated principal "
                                 "owns or is explicitly shared the object; "
                                 "deny anonymous access to private objects."),
                    confidence=confidence, tier=tier,
                    metadata={
                        "check_id": check_id, "kind": check_id,
                        "classification": "COUNTERFACTUAL_AUTHZ",
                        "method": spec.method,
                        "exchange_ids": exchange_ids,
                        "proof": {
                            "validator": "counterfactual_authz",
                            "experiment_id": spec.experiment_id(),
                            "actor": actor,
                            "object": spec.primary.label,
                            "controls_satisfied": exp["controls_satisfied"],
                            "replay": exp["replay"],
                            "expected_matrix": plan["expected_matrix"],
                            "plan": {k: plan[k] for k in (
                                "expected_requests", "worst_case_requests",
                                "full_matrix_requests", "decisive")},
                            "verified_at": _now(),
                        },
                        "proof_attached": bool(leaked),
                    }))

    counts: Dict[str, int] = {}
    for exp in experiments:
        counts[exp["outcome"]] = counts.get(exp["outcome"], 0) + 1
    result: Dict[str, Any] = {
        "summary": {
            "experiments": len(experiments), "outcomes": counts,
            "requests_sent": requests_sent, "budget": budget,
            "execute": execute, "findings": len(findings),
            "error": load_error,
            "allocation": allocate_budget(experiment_specs, budget)
            if experiment_specs else [],
        },
        "experiments": experiments,
        "audit": audit.to_dict(),
        "findings": findings,
    }
    if load_error and not experiments:
        result["experiments"] = [{
            "outcome": "inconclusive", "tier": "observed",
            "reason": load_error, "leaked_to": [], "observations": [],
            "replay": [], "requests_sent": 0, "plan": {},
            "spec": {}, "controls_satisfied": [],
            "hypotheses_remaining": [], "checked_at": _now()}]
        result["summary"]["experiments"] = 1
        result["summary"]["outcomes"] = {"inconclusive": 1}
    return result


def _raw_spec_list(settings: Any) -> Optional[List[Any]]:
    raw_json = str(getattr(settings, "counterfactual_spec_json", "") or "")
    path = str(getattr(settings, "counterfactual_spec", "") or "")
    try:
        if raw_json.strip():
            data = json.loads(raw_json)
        elif path.strip():
            with open(path, "r", encoding="utf-8") as fh:
                data = json.loads(fh.read())
        else:
            return None
    except Exception:
        return None     # single-op path reports the load error
    if isinstance(data, dict) and isinstance(data.get("experiments"), list):
        return list(data["experiments"])
    if isinstance(data, list):
        return list(data)
    return [data]


# ---------------------------------------------------------------------------
# Wave 40 D4: offline corpus discovery + snapshot differential routing
# ---------------------------------------------------------------------------

_CORPUS_KEYS = ("counterfactual_corpus", "experiment_snapshots")
_AGGREGATE_KEYS = ("counterfactual_activity_aggregates",
                   "activity_aggregates")
_BASELINE_KEYS = ("counterfactual_baseline_snapshot",
                  "baseline_snapshot")
_CURRENT_KEYS = ("counterfactual_current_snapshot",
                 "current_snapshot")
_BUNDLE_KEYS = (_CORPUS_KEYS + _AGGREGATE_KEYS
                + _BASELINE_KEYS + _CURRENT_KEYS)


def discover_counterfactual_corpus(corpus, *, events=()):
    """Corpus discovery over experiment/authorization-test
    snapshots + activity aggregates (app.counterfactual_diff,
    corpus-seeded offline, provided data only, no target or
    network contact, never VERIFIED)."""
    from .counterfactual_diff import \
        discover_counterfactual_corpus as _d
    return _d(corpus, events=events)


def analyze_counterfactual_differential(baseline, current):
    """Snapshot differential between two experiment corpora
    (app.counterfactual_diff); regressions only."""
    from .counterfactual_diff import \
        analyze_counterfactual_differential as _d
    return _d(baseline, current)


def _extract_bundle(data):
    """Split bundle keys out of a spec/bundle dict.

    Returns (cleaned_data, bundle) where bundle maps
    corpus/aggregates/baseline/current to provided values
    (None when absent).  Non-dict data passes through.
    """
    bundle = {"corpus": None, "aggregates": None,
              "baseline": None, "current": None}
    if not isinstance(data, dict):
        return data, bundle
    cleaned = dict(data)
    for slot, keys in (("corpus", _CORPUS_KEYS),
                       ("aggregates", _AGGREGATE_KEYS),
                       ("baseline", _BASELINE_KEYS),
                       ("current", _CURRENT_KEYS)):
        for key in keys:
            if key in cleaned:
                if bundle[slot] is None:
                    bundle[slot] = cleaned.pop(key)
                else:
                    cleaned.pop(key, None)
    return cleaned, bundle


def _bundle_present(bundle) -> bool:
    return any(bundle.get(slot) is not None
               for slot in ("corpus", "aggregates",
                            "baseline", "current"))


def _merge_bundle_findings(result, bundle):
    """Run offline discovery/differential additively into result."""
    extra = []
    discovery = differential = None
    if bundle.get("corpus"):
        findings, discovery = discover_counterfactual_corpus(
            bundle["corpus"],
            events=bundle.get("aggregates") or ())
        extra.extend(findings)
    if bundle.get("baseline") is not None and \
            bundle.get("current") is not None:
        findings, differential = \
            analyze_counterfactual_differential(
                bundle["baseline"], bundle["current"])
        extra.extend(findings)
    if extra:
        seen = {(str(f.metadata.get("check_id")),
                 str(f.metadata.get("subject")
                     or f.file_path or f.title))
                for f in result.get("findings") or []}
        for finding in extra:
            key = (str(finding.metadata.get("check_id")),
                   str(finding.metadata.get("subject")
                       or finding.file_path or finding.title))
            if key not in seen:
                seen.add(key)
                result.setdefault("findings", []).append(finding)
    summary = result.setdefault("summary", {})
    if discovery is not None:
        summary["discovery"] = discovery
    if differential is not None:
        summary["differential"] = differential
    summary["findings"] = len(result.get("findings") or [])
    return result


def analyze_counterfactual(data=None, *, source="",
                           counterfactual_corpus=None,
                           counterfactual_activity_aggregates=None,
                           counterfactual_baseline_snapshot=None,
                           counterfactual_current_snapshot=None):
    """Offline provided-data analysis (Wave 40 D4).

    ``data`` may be a bundle dict carrying the corpus keys, a
    list of experiment snapshots, or None with matching kwargs.
    Findings are POSSIBLE/observed, never VERIFIED; no target
    or network is contacted.  Live proof stays in
    :func:`run_counterfactual` execution.
    """
    cleaned, bundle = _extract_bundle(data)
    if isinstance(data, (list, tuple)) and \
            counterfactual_corpus is None:
        bundle["corpus"] = list(data)
    elif isinstance(cleaned, dict) and cleaned and \
            bundle["corpus"] is None and \
            counterfactual_corpus is None and \
            _first_present(cleaned):
        bundle["corpus"] = cleaned
    for slot, value in (
            ("corpus", counterfactual_corpus),
            ("aggregates", counterfactual_activity_aggregates),
            ("baseline", counterfactual_baseline_snapshot),
            ("current", counterfactual_current_snapshot)):
        if value is not None:
            bundle[slot] = value
    result = {"summary": {"experiments": 0, "outcomes": {},
                          "requests_sent": 0, "findings": 0,
                          "error": ""},
              "experiments": [], "audit": {}, "findings": []}
    _merge_bundle_findings(result, bundle)
    from .counterfactual_diff import CHECK_IDS as _DIFF_IDS
    result["summary"]["checks_total"] = \
        len(CHECK_IDS) + len(_DIFF_IDS)
    scan_result = counterfactual_scan_result(result)
    scan_result.metadata = {
        **scan_result.metadata,
        "experiments": [],
        "audit": {},
        "source": source,
    }
    return scan_result


def _first_present(data) -> bool:
    return any(k in data for k in (
        "experiments", "experiment_snapshots", "experiment",
        "experiment_id", "authorization_tests"))


def _load_bundle(settings, kwargs_bundle):
    """Bundle from kwargs, corpus files and/or the spec source.

    Returns (bundle, cleaned_spec_data_or_None).  The cleaned
    spec data is set only when bundle keys were stripped from
    the spec source, so the caller can re-point settings at it.
    """
    bundle = {"corpus": None, "aggregates": None,
              "baseline": None, "current": None}
    for slot, value in kwargs_bundle.items():
        if value is not None:
            bundle[slot] = value
    corpus_items = []
    if bundle["corpus"]:
        corpus_items.extend(
            bundle["corpus"] if isinstance(bundle["corpus"], list)
            else [bundle["corpus"]])
    for path in getattr(settings, "counterfactual_corpus_paths",
                        None) or []:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.loads(fh.read())
        except Exception:
            continue  # CLI preflight reports missing files
        cleaned, file_bundle = _extract_bundle(data)
        if _bundle_present(file_bundle):
            if file_bundle["corpus"]:
                corpus_items.extend(
                    file_bundle["corpus"]
                    if isinstance(file_bundle["corpus"], list)
                    else [file_bundle["corpus"]])
            for slot in ("aggregates", "baseline", "current"):
                if bundle[slot] is None:
                    bundle[slot] = file_bundle[slot]
        elif isinstance(data, list):
            corpus_items.extend(data)
        elif isinstance(data, dict) and data:
            corpus_items.append(data)
    cleaned_spec = None
    raw_json = str(getattr(settings, "counterfactual_spec_json",
                           "") or "")
    path = str(getattr(settings, "counterfactual_spec", "") or "")
    data = None
    try:
        if raw_json.strip():
            data = json.loads(raw_json)
        elif path.strip():
            with open(path, "r", encoding="utf-8") as fh:
                data = json.loads(fh.read())
    except Exception:
        data = None  # single-op path reports the load error
    if isinstance(data, dict):
        cleaned, spec_bundle = _extract_bundle(data)
        if _bundle_present(spec_bundle):
            cleaned_spec = cleaned
            if spec_bundle["corpus"]:
                corpus_items.extend(
                    spec_bundle["corpus"]
                    if isinstance(spec_bundle["corpus"], list)
                    else [spec_bundle["corpus"]])
            for slot in ("aggregates", "baseline", "current"):
                if bundle[slot] is None:
                    bundle[slot] = spec_bundle[slot]
    if corpus_items:
        bundle["corpus"] = corpus_items
    return bundle, cleaned_spec



def run_counterfactual(recon: Any, settings: Any, approval_gate: Any = None,
                       transport: Optional[Callable] = None,
                       specs: Optional[Sequence[ExperimentSpec]] = None,
                       provision: Optional[Callable] = None,
                       cleanup: Optional[Callable] = None,
                       counterfactual_corpus: Any = None,
                       counterfactual_activity_aggregates: Any = None,
                       counterfactual_baseline_snapshot: Any = None,
                       counterfactual_current_snapshot: Any = None,
                       ) -> Dict[str, Any]:
    """Plan or execute counterfactual experiments.

    Specs carrying ``operations`` (Wave 8 multi-operation read/write/
    delete experiments, app.counterfactual_ops) and classic
    single-operation specs may be mixed; both share one hard probe
    budget, multi-operation first.

    Wave 40 bundle keys (spec JSON / corpus files / kwargs) add
    offline corpus discovery + snapshot differential findings
    additively; a corpus-only bundle never triggers
    auto-discovery/manufacture and sends zero requests.
    """
    bundle, cleaned_spec = _load_bundle(settings, {
        "corpus": counterfactual_corpus,
        "aggregates": counterfactual_activity_aggregates,
        "baseline": counterfactual_baseline_snapshot,
        "current": counterfactual_current_snapshot})
    if cleaned_spec is not None:
        import copy as _copy
        try:
            import dataclasses as _dc
            settings = _dc.replace(
                settings,
                counterfactual_spec_json=json.dumps(cleaned_spec),
                counterfactual_spec="")
        except Exception:
            settings = _copy.copy(settings)
            settings.counterfactual_spec_json = \
                json.dumps(cleaned_spec)
            settings.counterfactual_spec = ""
    if specs is not None:
        result = _run_counterfactual_single(
            recon, settings, approval_gate=approval_gate,
            transport=transport, specs=specs, provision=provision,
            cleanup=cleanup)
        return _merge_bundle_findings(result, bundle)
    raw_list = [] if cleaned_spec == {} else \
        _raw_spec_list(settings)
    if not raw_list and _bundle_present(bundle):
        # Corpus-only: offline provided-data analysis only.
        result = {"summary": {"experiments": 0, "outcomes": {},
                              "requests_sent": 0,
                              "budget": int(getattr(
                                  settings,
                                  "counterfactual_budget", 24) or 0),
                              "execute": False, "findings": 0,
                              "error": "", "allocation": []},
                  "experiments": [], "audit": {}, "findings": []}
        return _merge_bundle_findings(result, bundle)
    if not raw_list and getattr(settings, "counterfactual_auto", True):
        # No operator spec: manufacture the universe from the discovered
        # OpenAPI spec and/or captured session (Wave 9 auto-discovery).
        # Dry-run plan by default; execution behind the same rails plus
        # state-changing approval for manufacture.
        from .counterfactual_auto import run_counterfactual_auto
        return _merge_bundle_findings(run_counterfactual_auto(
            recon, settings, approval_gate=approval_gate,
            transport=transport), bundle)
    if not raw_list or not any(
            isinstance(r, dict) and r.get("operations") for r in raw_list):
        return _merge_bundle_findings(_run_counterfactual_single(
            recon, settings, approval_gate=approval_gate,
            transport=transport, provision=provision,
            cleanup=cleanup), bundle)
    from .counterfactual_ops import run_multiop
    multi = [r for r in raw_list
             if isinstance(r, dict) and r.get("operations")]
    single = [r for r in raw_list if r not in multi]
    result = run_multiop(recon, settings, approval_gate=approval_gate,
                         transport=transport, raw_specs=multi,
                         provision=provision, cleanup=cleanup)
    if single:
        import dataclasses
        budget = int(getattr(settings, "counterfactual_budget", 24) or 0)
        remaining = max(0, budget - result["summary"]["requests_sent"])
        sub_settings = dataclasses.replace(
            settings, counterfactual_budget=remaining,
            counterfactual_spec_json=json.dumps({"experiments": single}),
            counterfactual_spec="")
        sub = _run_counterfactual_single(
            recon, sub_settings, approval_gate=approval_gate,
            transport=transport, provision=provision, cleanup=cleanup)
        result["experiments"].extend(sub["experiments"])
        result["findings"].extend(sub["findings"])
        summary = result["summary"]
        summary["experiments"] = len(result["experiments"])
        summary["requests_sent"] += sub["summary"]["requests_sent"]
        summary["findings"] = len(result["findings"])
        outcomes: Dict[str, int] = {}
        for exp in result["experiments"]:
            outcomes[exp["outcome"]] = outcomes.get(exp["outcome"], 0) + 1
        summary["outcomes"] = outcomes
        summary["allocation"] = sub["summary"].get("allocation") or []
    return _merge_bundle_findings(result, bundle)



def _all_check_ids():
    from .counterfactual_diff import CHECK_IDS as _DIFF_IDS
    return list(CHECK_IDS) + list(_DIFF_IDS)


def counterfactual_scan_result(result: Dict[str, Any]) -> ScanResult:
    return ScanResult(
        scanner_name="counterfactual",
        description=("Twin-calibrated counterfactual authorization "
                     "experiments over a disposable identity universe"),
        findings=list(result.get("findings") or []),
        metadata={"summary": result.get("summary") or {},
                  "check_ids": _all_check_ids()})


def add_counterfactual_hypotheses(planner: Any, result: Dict[str, Any]) -> int:
    """Register priced counterfactual hypotheses in the planner ledger.

    The hypothesis planner owns outcome resolution; this only adds the
    typed expectation (endpoint + family + priced requests) so a
    confirmed/refuted experiment settles in the ledger and coverage
    matrix like every other check family.
    """
    if planner is None or not getattr(planner, "enabled", False):
        return 0
    from .hypothesis import Hypothesis
    added = 0
    for exp in result.get("experiments") or []:
        spec = exp.get("spec") or {}
        plan = exp.get("plan") or {}
        objects = spec.get("objects") or []
        primary = next((o for o in objects
                        if o.get("label") == spec.get("primary_object")),
                       None)
        if not primary:
            continue
        hyp = Hypothesis(
            hyp_id="", endpoint=primary.get("url", ""),
            method=spec.get("method", "GET"),
            check_family="counterfactual-authz", scanner="counterfactual",
            title=(f"counterfactual-authz experiment {exp.get('name', '')} "
                   f"on {spec.get('primary_object', '')}"),
            signals=["disposable identity universe",
                     "manufactured expected access matrix",
                     "twin-calibrated canary oracle"],
            priority=95.0,
            estimated_requests=int(plan.get("worst_case_requests") or 4),
            estimated_seconds=float(plan.get("expected_requests") or 4) * 0.25,
            source="counterfactual")
        if planner.ledger.add(hyp) is not None:
            added += 1
    return added


class CounterfactualScanner:
    """Specialist-lane wrapper (registry entry point).

    Lets the lane run target-less from a spec alone (dry-run plan by
    default) through the same specialist-only CLI path as every other
    registered lane.  Wave 44: the worker also schedules this
    wrapper inside the scanner tranche (after discovery/auth
    bootstrap, before stateful active lanes) when the experiment
    executes, so shared assignment/tracker state cannot be
    poisoned before calibration; the worker stamps ``_recon`` and
    ``_planner`` on the instance like every other scanner.
    """

    name = "counterfactual"

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 approval_gate: Any = None,
                 progress_callback: Any = None) -> None:
        self.rip_report = rip_report
        self.settings = settings
        self.approval_gate = approval_gate or getattr(
            settings, "_approval_gate", None)
        self.progress_callback = progress_callback
        self._recon = None
        self._planner = None

    def _should_defer(self, recon: Any) -> bool:
        """Wave 44: early in-tranche scheduling exists to beat
        shared assignment/tracker poisoning, which is modelled
        by the lesson-profile shape (per-user state nested under
        assignment prefixes).  Operator specs are surface-
        independent and run early as scheduled.  Plain auto
        discovery without a lesson shape defers to the late
        phase, whose deduped surface is richer and where
        manufactured-object experiments have no proven tracker
        poisoning to beat.  Pure/offline peek, zero requests."""
        settings = self.settings
        # Only the worker tranche defers (it stamps _recon and
        # owns the late phase); specialist-lane scans run as-is.
        if self._recon is None or not getattr(
                settings, "counterfactual_execute", False):
            return False
        if str(getattr(settings, "counterfactual_spec_json", "")
               or "").strip() or str(
                   getattr(settings, "counterfactual_spec", "")
                   or "").strip():
            return False
        if not getattr(settings, "counterfactual_auto", True):
            return False
        try:
            from .counterfactual_auto import discover_universe
            from .counterfactual_lesson import infer_lesson_model
            lesson = infer_lesson_model(
                discover_universe(recon, settings))
        except Exception:
            return False
        return lesson is None or not lesson.usable

    def scan(self) -> ScanResult:
        recon = self._recon if self._recon is not None \
            else self.rip_report
        if self._should_defer(recon):
            return ScanResult(
                scanner_name="counterfactual",
                description=("Counterfactual experiment deferred "
                             "to late phase (no lesson/tracker "
                             "shape modelled on early surface)"),
                findings=[],
                metadata={"deferred_to_late_phase": True})
        result = run_counterfactual(
            recon, self.settings,
            approval_gate=self.approval_gate)
        if recon is not None and hasattr(
                recon, "counterfactual_experiments"):
            recon.counterfactual_experiments = {
                k: v for k, v in result.items() if k != "findings"}
        planner = self._planner
        if planner is not None and getattr(planner, "enabled", False):
            add_counterfactual_hypotheses(planner, result)
        if self.progress_callback is not None:
            from .models import EventType, ProgressEvent
            self.progress_callback(ProgressEvent(
                event_type=EventType.LOG,
                message=(
                    "Counterfactual experiments: "
                    f"{result['summary'].get('outcomes', {})} "
                    f"({result['summary'].get('requests_sent', 0)} "
                    "requests)"),
                phase="Counterfactual"))
        scan_result = counterfactual_scan_result(result)
        # Specialist-only reports take the lane section from scan-result
        # metadata, so carry the (secret-free) experiments/audit there;
        # the worker path already stamps counterfactual_experiments.
        scan_result.metadata = {
            **scan_result.metadata,
            "experiments": result.get("experiments") or [],
            "audit": result.get("audit") or {},
        }
        return scan_result
