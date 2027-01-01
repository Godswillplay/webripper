"""Multi-resource counterfactual experiments (Wave 10).

Wave 9 auto-modelled a single owned-object resource from OpenAPI or a
captured surface.  Real applications without a spec (the common case)
often hide ownership one level down: a session-owned *container* that
is only readable through an item route, a *child* collection whose
create carries foreign keys to that container and to a public
*catalog*, and no string field anywhere that can carry a canary.  A
single-resource model sees three unrelated routes and abstains.

This module infers that resource graph generically from discovered
operations -- foreign-key field names matched to collection/item-route
stems, never target-specific names -- then runs one joint experiment
over all three resources:

* disposable identities are manufactured by the caller; each identity's
  container id is inferred from its own login/profile session payload
  (id-shaped fields, validated against the container route, distinct
  per identity or the oracle abstains);
* a disposable child is created in each identity's container pointing
  at a public catalog item, with a distinct numeric marker.  The
  manufactured child id + catalog id pair is the canary: unique by
  construction, never sent to an unauthorized actor;
* calibration is twin-based and shared across resources: owner
  container positive control, stranger container positive control
  (expired stranger session cannot masquerade as patched), a
  nonexistent-container negative twin (soft-404 calibration), and the
  public catalog item as a trap cell whose readability is expected
  and can never become a finding;
* joint pricing is an exact optimal-decision-tree search over the
  competing hypotheses (patched / container BOLA / child BOLA /
  anonymous BOLA / soft-404 / invalid sessions) with controls shared
  between resources, reported against the full actor x object matrix
  and the per-resource checklist that repays shared controls;
* cleanup deletes the disposable children and verifies the marker is
  gone from the owner container (lifecycle replay); accounts and
  containers that cannot be deleted are reported as residue.

Abstention discipline matches the rest of the lane: broken controls,
colliding container ids, unverifiable pre-state, generic-200 shells
where a denial is required, errors and budget exhaustion are
inconclusive -- never findings, never "clean".  An exact manufactured
marker reaching an unauthorized actor under calibrated controls is
proof-gated VERIFIED.  Session values, tokens and passwords never
enter results (labels and hashes only).
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .counterfactual import _hash, _now
from .models import Finding, Severity

MULTI_CHECK_IDS = (
    "counterfactual.multi_resource_container_leak",
    "counterfactual.multi_resource_child_leak",
)

_FK_RE = re.compile(r"^(.+?)(?:Id|_id|ID)$")
_MARKER_RE = re.compile(r"^(?:quantity|qty|count|amount|units|volume)$", re.I)
_ACCOUNT_SEGMENTS = {"users", "user", "accounts", "account", "members",
                     "member", "auth", "sessions", "tokens", "customers"}
_ID_KEY_RE = re.compile(r"(?i)(?:^id$|id$|_id$)")


def _stem(segment: str) -> str:
    stem = re.sub(r"[^a-z0-9]", "", (segment or "").lower())
    if stem.endswith("ies") and len(stem) > 3:
        stem = stem[:-3] + "y"
    elif stem.endswith("s") and len(stem) > 1:
        stem = stem[:-1]
    return stem


def _last_segment(path: str) -> str:
    parts = [p for p in (path or "").split("/") if p and "{" not in p]
    return parts[-1] if parts else ""


@dataclass
class ResourceGraph:
    """Container (session-owned) + child (FKs) + catalog (public)."""
    container_template: str = ""
    container_id_param: str = "id"
    container_collection: str = ""
    child_collection: str = ""
    child_template: str = ""
    child_id_param: str = "id"
    container_fk: str = ""
    catalog_fk: str = ""
    catalog_collection: str = ""
    catalog_template: str = ""
    catalog_id_param: str = "id"
    marker_field: str = ""
    child_create: Any = None
    child_delete: Any = None
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return bool(self.container_template and self.child_collection
                    and self.container_fk and self.catalog_fk
                    and self.catalog_collection and self.marker_field)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "usable": self.usable,
            "container_template": self.container_template,
            "container_collection": self.container_collection,
            "child_collection": self.child_collection,
            "child_template": self.child_template,
            "container_fk": self.container_fk,
            "catalog_fk": self.catalog_fk,
            "catalog_collection": self.catalog_collection,
            "catalog_template": self.catalog_template,
            "marker_field": self.marker_field,
            "score": round(self.score, 2),
            "reasons": list(self.reasons),
            "invariants": [
                {"kind": "multi-resource-container",
                 "statement": "stranger/anonymous must not read the "
                              "owner container or its manufactured child",
                 "operation": f"GET {self.container_template}"},
                {"kind": "multi-resource-child",
                 "statement": "stranger/anonymous must not read the "
                              "owner child directly by id",
                 "operation": f"GET {self.child_template}"},
                {"kind": "multi-resource-trap",
                 "statement": "the public catalog item is readable by "
                              "design; readability is a trap cell, never "
                              "a finding",
                 "operation": f"GET {self.catalog_template}"},
            ] if self.usable else [],
        }


def infer_resource_graph(model: Any) -> Optional[ResourceGraph]:
    """Infer container+child+catalog graph from modelled operations.

    Pure/offline.  A child candidate is a collection create carrying
    at least two foreign keys; one FK must resolve to an item route
    (the session-owned container) and another to a listable collection
    with an item route (the catalog).  Returns the best graph or None.
    """
    ops = list(getattr(model, "operations", []) or [])
    if not ops:
        return None
    collections: Dict[str, Dict[str, Any]] = {}
    items: Dict[str, Dict[str, Any]] = {}
    for op in ops:
        path = op.path
        if op.path_params:
            parent, _, seg = path.rpartition("/")
            if re.fullmatch(r"\{[^{}]+\}", seg) and parent:
                items.setdefault(parent, {})[op.method] = op
        else:
            collections.setdefault(path, {})[op.method] = op

    def node_for_fk(fk_stem: str, exclude: str) -> List[Tuple[str, str]]:
        out = []
        for parent in items:
            if parent != exclude and _stem(_last_segment(parent)) == fk_stem:
                out.append(("item", parent))
        for coll in collections:
            if coll != exclude and _stem(_last_segment(coll)) == fk_stem:
                out.append(("collection", coll))
        return out

    best: Optional[ResourceGraph] = None
    for child_path, methods in sorted(collections.items()):
        create = methods.get("POST")
        if create is None:
            continue
        if _last_segment(child_path).lower() in _ACCOUNT_SEGMENTS:
            continue
        fks: List[Tuple[str, str]] = []
        marker = ""
        for fld in create.body_fields:
            m = _FK_RE.match(fld.name)
            if m and _stem(m.group(1)):
                fks.append((fld.name, _stem(m.group(1))))
            elif _MARKER_RE.match(fld.name):
                marker = marker or fld.name
        if len(fks) < 2 or not marker:
            continue
        catalog = container = None
        containers = []
        for fk_name, fk_stem in fks:
            for kind, path in node_for_fk(fk_stem, child_path):
                if kind == "collection" and "GET" in collections[path] \
                        and "GET" in items.get(path, {}):
                    if catalog is None:
                        catalog = (fk_name, path)
                if kind == "item" and "GET" in items[path] and \
                        _last_segment(path).lower() not in \
                        _ACCOUNT_SEGMENTS and not (
                            path in collections
                            and "GET" in collections[path]
                            and "POST" not in collections[path]):
                    # A listable collection with an item route is the
                    # catalog, not the session-owned container.  An
                    # inferred POST create on the catalog (REST
                    # sibling inference) must not promote it to
                    # container either: collect candidates and pick
                    # one that is not the catalog below.
                    containers.append((fk_name, path))
        container = next(
            (c for c in containers
             if catalog is None or (c[0] != catalog[0]
                                    and c[1] != catalog[1])), None)
        if not catalog or not container or catalog[0] == container[0] \
                or catalog[1] == container[1]:
            continue
        child_item = items.get(child_path, {})
        graph = ResourceGraph(
            container_template=container[1] + "/{" +
            items[container[1]]["GET"].path_params[-1] + "}",
            container_id_param=items[container[1]]["GET"].path_params[-1],
            container_collection=container[1]
            if container[1] in collections else "",
            child_collection=child_path,
            child_template=(child_path + "/{" +
                            child_item["GET"].path_params[-1] + "}")
            if "GET" in child_item else "",
            child_id_param=child_item["GET"].path_params[-1]
            if "GET" in child_item else "id",
            container_fk=container[0], catalog_fk=catalog[0],
            catalog_collection=catalog[1],
            catalog_template=catalog[1] + "/{" +
            items[catalog[1]]["GET"].path_params[-1] + "}",
            catalog_id_param=items[catalog[1]]["GET"].path_params[-1],
            marker_field=marker, child_create=create,
            child_delete=child_item.get("DELETE"),
            score=6.0 + (1.0 if "DELETE" in child_item else 0.0)
            + (1.0 if "GET" in child_item else 0.0),
            reasons=[
                f"child create carries FKs {container[0]!r} (container) "
                f"and {catalog[0]!r} (catalog)",
                f"numeric marker field {marker!r} (no canary string "
                "needed; manufactured child id is the marker)",
                "container readable via item route; its id is inferred "
                "per identity from the session payload",
                "catalog list+item modelled (public trap cell)",
            ])
        if best is None or graph.score > best.score:
            best = graph
    return best


# ---------------------------------------------------------------------------
# Joint pricing vs full-matrix / checklist baselines
# ---------------------------------------------------------------------------

_HYPS: Dict[str, Tuple[float, str]] = {
    "patched": (0.36, "refuted"),
    "container_bola": (0.18, "confirmed"),
    "child_bola": (0.12, "confirmed"),
    "anonymous_bola": (0.08, "confirmed"),
    "soft_404": (0.08, "inconclusive"),
    "stranger_session_invalid": (0.10, "inconclusive"),
    "owner_session_invalid": (0.08, "inconclusive"),
}
_PROBES: Dict[str, Dict[str, str]] = {
    "owner->owner-container": {
        "patched": "marker", "container_bola": "marker",
        "child_bola": "marker", "anonymous_bola": "marker",
        "soft_404": "marker", "stranger_session_invalid": "marker",
        "owner_session_invalid": "denied"},
    "stranger->stranger-container": {
        "patched": "marker", "container_bola": "marker",
        "child_bola": "marker", "anonymous_bola": "marker",
        "soft_404": "marker", "stranger_session_invalid": "denied",
        "owner_session_invalid": "marker"},
    "stranger->owner-container": {
        "patched": "denied", "container_bola": "marker",
        "child_bola": "denied", "anonymous_bola": "marker",
        "soft_404": "generic", "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "anon->owner-container": {
        "patched": "denied", "container_bola": "denied",
        "child_bola": "denied", "anonymous_bola": "marker",
        "soft_404": "generic", "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "stranger->owner-child": {
        "patched": "denied", "container_bola": "denied",
        "child_bola": "marker", "anonymous_bola": "marker",
        "soft_404": "generic", "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "anon->owner-child": {
        "patched": "denied", "container_bola": "denied",
        "child_bola": "denied", "anonymous_bola": "marker",
        "soft_404": "generic", "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "owner->nonexistent-container": {
        "patched": "denied", "container_bola": "denied",
        "child_bola": "denied", "anonymous_bola": "denied",
        "soft_404": "generic", "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
}
_CONTROLS = {
    ("owner->owner-container", "marker"): "owner-positive",
    ("stranger->stranger-container", "marker"): "stranger-positive",
    ("owner->nonexistent-container", "denied"): "negative-twin",
    ("owner->nonexistent-container", "generic"): "negative-twin",
}
_REQUIRED = {
    "confirmed": frozenset({"owner-positive", "negative-twin"}),
    "refuted": frozenset({"owner-positive", "stranger-positive",
                          "negative-twin"}),
    "inconclusive": frozenset(),
}


def _price_tree(probes: Sequence[str],
                hyps: Optional[Sequence[str]] = None
                ) -> Optional[Tuple[float, int]]:
    """Exact optimal decision tree (expected, worst) over hypotheses."""
    from functools import lru_cache

    probe_tuple = tuple(probes)

    @lru_cache(maxsize=None)
    def solve(live: frozenset, done: frozenset,
              controls: frozenset) -> Optional[Tuple[float, int]]:
        verdicts = {_HYPS[h][1] for h in live}
        if len(verdicts) == 1:
            verdict = next(iter(verdicts))
            if _REQUIRED[verdict] <= controls:
                return (0.0, 0)
        if not live:
            return None
        total = sum(_HYPS[h][0] for h in live) or 1.0
        best: Optional[Tuple[float, int]] = None
        for probe in probe_tuple:
            if probe in done:
                continue
            partition: Dict[str, frozenset] = {}
            for hyp in live:
                obs = _PROBES[probe][hyp]
                partition[obs] = partition.get(obs, frozenset()) | {hyp}
            possible = {_CONTROLS[(probe, obs)] for obs in partition
                        if (probe, obs) in _CONTROLS}
            needed = set()
            for verdict in verdicts:
                needed |= _REQUIRED[verdict]
            if len(partition) == 1 and not (possible & (needed - controls)):
                continue
            expected, worst, feasible = 1.0, 1, True
            for obs, subset in partition.items():
                gained = _CONTROLS.get((probe, obs))
                sub = solve(subset, done | {probe},
                            controls | ({gained} if gained else set()))
                if sub is None:
                    feasible = False
                    break
                expected += (sum(_HYPS[h][0] for h in subset) / total) \
                    * sub[0]
                worst = max(worst, 1 + sub[1])
            if feasible and (best is None or (expected, worst) < best):
                best = (expected, worst)
        return best

    return solve(frozenset(hyps or _HYPS), frozenset(), frozenset())


def price_multi_resource(graph: ResourceGraph) -> Dict[str, Any]:
    """Joint price vs full-matrix and per-resource checklist baselines."""
    joint = _price_tree(list(_PROBES))
    shared_hyps = ["patched", "anonymous_bola", "soft_404",
                   "stranger_session_invalid", "owner_session_invalid"]
    container_tree = _price_tree([
        "owner->owner-container", "stranger->stranger-container",
        "stranger->owner-container", "anon->owner-container",
        "owner->nonexistent-container"],
        hyps=shared_hyps + ["container_bola"])
    child_tree = _price_tree([
        "owner->owner-container", "stranger->stranger-container",
        "stranger->owner-child", "anon->owner-child",
        "owner->nonexistent-container"],
        hyps=shared_hyps + ["child_bola"])
    checklist = None
    if container_tree and child_tree:
        checklist = round(container_tree[0] + child_tree[0] + 2, 3)
    full_matrix = 18        # 3 actors x 6 objects
    if joint is None:
        return {"decisive": False, "joint_expected_requests": None,
                "joint_worst_case_requests": None,
                "full_matrix_requests": full_matrix,
                "checklist_requests": checklist,
                "shared_controls": [], "hypotheses": sorted(_HYPS),
                "reason": "no probe sequence separates the hypotheses "
                          "into one calibrated verdict"}
    expected, worst = joint
    return {
        "decisive": True,
        "joint_expected_requests": round(expected, 3),
        "joint_worst_case_requests": worst,
        "full_matrix_requests": full_matrix,
        "checklist_requests": checklist,
        "savings_vs_full_matrix": round(full_matrix - expected, 3),
        "savings_vs_checklist": round((checklist or 0) - expected, 3),
        "shared_controls": ["owner-positive", "stranger-positive",
                            "negative-twin"],
        "trap_cells": ["anon->public-catalog-item",
                       "stranger->public-catalog-item"],
        "hypotheses": [{"name": name, "prior": prior, "verdict": verdict}
                       for name, (prior, verdict) in _HYPS.items()],
        "reason": "exact optimal joint tree: calibration controls are "
                  "paid once and shared across container/child/catalog, "
                  "where the checklist repays them per resource and "
                  "the full matrix probes every actor x object cell",
    }


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _scalars(body: str) -> set:
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return set()
    out = set()
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, (int, str)):
            out.add(cur)
            out.add(str(cur))
    return out


def _marker_present(body: str, child_id: Any, catalog_id: Any,
                    catalog_fk: str = "") -> bool:
    """Structured marker: one object carrying id=child_id together
    with the catalog foreign key.  Bare scalar co-occurrence is not
    proof -- small sequential ids collide with prices, quantities
    and container ids in twin responses."""
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return False
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if str(cur.get("id", "")) == str(child_id):
                for key, value in cur.items():
                    if str(value) == str(catalog_id) and (
                            key.lower() == catalog_fk.lower()
                            or _FK_RE.match(key)):
                        return True
            stack.extend(v for v in cur.values()
                         if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return False


def _first_id(body: str) -> str:
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return ""
    stack = [data]
    while stack:
        cur = stack.pop(0)
        if isinstance(cur, dict):
            for key, value in cur.items():
                if key.lower() == "id" and isinstance(value, (int, str)) \
                        and str(value):
                    return str(value)
            stack.extend(v for v in cur.values()
                         if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return ""


def _container_candidates(body: str, graph: ResourceGraph) -> List[str]:
    """Id-shaped values from an identity's own session payload, ranked:
    container-stem keys, short abbreviated id keys, other *Id keys,
    plain id last.  Validated against the container route before use."""
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return []
    stem = _stem(_last_segment(
        graph.container_template.rpartition("/")[0]))
    ranked: List[Tuple[int, str]] = []
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, value in cur.items():
                if isinstance(value, (dict, list)):
                    stack.append(value)
                elif isinstance(value, (int, str)) and \
                        str(value).isdigit() and _ID_KEY_RE.search(key):
                    low = key.lower()
                    if stem and stem in low:
                        rank = 0
                    elif len(low) <= 3 and low != "id":
                        rank = 1
                    elif low != "id":
                        rank = 2
                    else:
                        rank = 3
                    ranked.append((rank, str(value)))
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    out: List[str] = []
    for _, value in sorted(ranked):
        if value not in out:
            out.append(value)
    return out[:4]


def _item_url(base: str, template: str, param: str, object_id: Any) -> str:
    return base + template.replace(
        "{" + param + "}",
        urllib.parse.quote(str(object_id), safe=""))


def run_multi_resource(runner: Any, model: Any, graph: ResourceGraph,
                       headers_by_label: Dict[str, Dict[str, str]],
                       session_bodies: Dict[str, str],
                       findings: List[Finding]) -> Dict[str, Any]:
    """Execute one joint multi-resource experiment behind the runner.

    Manufactured children are always cleaned up (finally); residue is
    reported.  Returns the experiment record.
    """
    from .counterfactual_auto import _BudgetExhausted

    base = model.base_url
    pricing = price_multi_resource(graph)
    exp: Dict[str, Any] = {
        "name": f"auto:multi:{graph.child_collection}",
        "kind": "multi-resource", "resource": graph.child_collection,
        "outcome": "inconclusive", "tier": "observed", "reason": "",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": [], "requests_sent": 0,
        "graph": graph.to_dict(), "pricing": pricing,
        "cleanup": {"children_deleted": 0, "residue": []},
        "spec": {"method": "GET", "primary_object": "owner-container",
                 "objects": [{"label": "owner-container",
                              "url": base + graph.container_template}]},
        "plan": {"worst_case_requests":
                 pricing["joint_worst_case_requests"],
                 "expected_requests":
                 pricing["joint_expected_requests"]},
        "experiment_id": "cfx-multi-" + _hash(
            graph.child_collection + graph.container_template)[:12],
        "checked_at": _now(),
    }
    start = runner.sent
    children: Dict[str, Dict[str, Any]] = {}
    containers: Dict[str, str] = {}
    catalog_id = ""

    def observe(actor: str, obj: str, cell: str, status: int,
                body: str, marker: bool) -> str:
        obs = "marker" if marker else (
            "denied" if status in (401, 403, 404, 410) else "generic")
        if status == 429 or status >= 500 or status == 0:
            obs = "error"
        exp["observations"].append({
            "actor": actor, "object": obj, "cell": cell,
            "observation": obs, "status": status,
            "body_sha256": _hash(body)})
        exp["replay"].append({
            "actor": actor, "object": obj, "cell": cell, "method": "GET",
            "observation": obs, "status": status,
            "body_sha256": _hash(body)})
        return obs

    try:
        if not headers_by_label.get("stranger"):
            exp["reason"] = ("no stranger identity available; a "
                             "multi-resource verdict needs the twin, "
                             "oracle abstains")
            return exp
        status, body, _, _ = runner.send(
            "multi-catalog-list", "anon", "GET",
            base + graph.catalog_collection, {})
        catalog_id = _first_id(body) if status == 200 else ""
        if not catalog_id:
            status, body, _, _ = runner.send(
                "multi-catalog-list", "owner", "GET",
                base + graph.catalog_collection,
                headers_by_label["owner"])
            catalog_id = _first_id(body) if status == 200 else ""
        if not catalog_id:
            exp["reason"] = ("no catalog item id discoverable from the "
                             "catalog listing; oracle abstains")
            return exp
        for label in ("owner", "stranger"):
            candidates = _container_candidates(
                session_bodies.get(label, ""), graph)
            if not candidates and getattr(model, "profile", None):
                pstatus, pbody, _, _ = runner.send(
                    "multi-profile", label, "GET",
                    base + model.profile.path, headers_by_label[label])
                if pstatus == 200:
                    candidates = _container_candidates(pbody, graph)
            for candidate in candidates[:3]:
                cstatus, cbody, _, _ = runner.send(
                    "multi-container-validate", label, "GET",
                    _item_url(base, graph.container_template,
                              graph.container_id_param, candidate),
                    headers_by_label[label])
                if cstatus == 200:
                    containers[label] = candidate
                    break
            if label not in containers:
                exp["reason"] = (
                    f"{label} container id could not be inferred from "
                    "its session payload / profile or validated on the "
                    "container route; oracle abstains")
                return exp
        if containers["owner"] == containers["stranger"]:
            exp["reason"] = ("owner and stranger container ids collide; "
                             "twin calibration impossible, oracle abstains")
            return exp
        needed = 2 + 2 + 1 + 5 + 2 + 1
        if runner.remaining < needed:
            exp["reason"] = (
                f"hard budget cannot cover manufacture + joint probes "
                f"+ cleanup reserve ({runner.remaining} left, "
                f"{needed} needed); oracle abstains before creating "
                "disposable objects")
            return exp
        # Small distinct markers: quantity-like fields are commonly
        # capped (stock/limit validation); the child id is the proof
        # marker, the numeric value only separates the twins.
        markers = {"owner": 2, "stranger": 1}
        for label in ("owner", "stranger"):
            payload: Dict[str, Any] = {}
            for fld in (graph.child_create.body_fields
                        if graph.child_create else []):
                if fld.name == graph.container_fk:
                    payload[fld.name] = int(containers[label]) \
                        if containers[label].isdigit() \
                        else containers[label]
                elif fld.name == graph.catalog_fk:
                    payload[fld.name] = int(catalog_id) \
                        if catalog_id.isdigit() else catalog_id
                elif fld.name == graph.marker_field:
                    payload[fld.name] = markers[label]
                elif fld.required:
                    payload[fld.name] = 1 if fld.type in (
                        "integer", "number") else "wr-object"
            payload.setdefault(graph.container_fk,
                               int(containers[label])
                               if containers[label].isdigit()
                               else containers[label])
            payload.setdefault(graph.catalog_fk,
                               int(catalog_id) if catalog_id.isdigit()
                               else catalog_id)
            payload.setdefault(graph.marker_field, markers[label])
            status, body, _, error = runner.send(
                "multi-manufacture-child", label, "POST",
                base + graph.child_collection, headers_by_label[label],
                body=payload)
            if status == 400 and payload.get(graph.marker_field) != 1:
                payload[graph.marker_field] = 1
                status, body, _, error = runner.send(
                    "multi-manufacture-child", label, "POST",
                    base + graph.child_collection,
                    headers_by_label[label], body=payload)
            child_id = _first_id(body) if status in (200, 201) else ""
            if status not in (200, 201, 204) or not child_id:
                exp["reason"] = (
                    f"disposable child manufacture for {label} failed "
                    f"(HTTP {status} {error}); oracle abstains".strip())
                return exp
            children[label] = {"id": child_id, "owner": label}
        owner_child = children["owner"]["id"]
        prestate: Dict[str, str] = {}
        for label in ("owner", "stranger"):
            status, body, _, _ = runner.send(
                "multi-prestate", label, "GET",
                _item_url(base, graph.container_template,
                          graph.container_id_param, containers[label]),
                headers_by_label[label])
            prestate[label] = observe(
                label, f"{label}-container", "positive-control", status,
                body, _marker_present(body, children[label]["id"],
                                      catalog_id, graph.catalog_fk))
            if label == "stranger" and _marker_present(
                    body, owner_child, catalog_id, graph.catalog_fk):
                exp["reason"] = ("stranger container already contains "
                                 "the owner marker before probing; "
                                 "calibration broken, oracle abstains")
                return exp
        if prestate.get("owner") != "marker" or \
                prestate.get("stranger") != "marker":
            exp["reason"] = (
                "manufactured child not readable in its owner's "
                f"container (owner={prestate.get('owner')}, "
                f"stranger={prestate.get('stranger')}); pre-state "
                "unverified, oracle abstains")
            return exp
        exp["controls_satisfied"] += ["owner-positive",
                                      "stranger-positive"]
        nonexistent = str(max(int(containers["owner"]),
                              int(containers["stranger"])) + 999983) \
            if containers["owner"].isdigit() else "wr-nonexistent"
        status, body, _, _ = runner.send(
            "multi-negative-twin", "owner", "GET",
            _item_url(base, graph.container_template,
                      graph.container_id_param, nonexistent),
            headers_by_label["owner"])
        twin_obs = observe("owner", "nonexistent-container",
                           "negative-twin", status, body,
                           _marker_present(body, owner_child, catalog_id,
                                        graph.catalog_fk))
        if twin_obs in ("marker", "error"):
            exp["reason"] = ("negative twin returned the marker or "
                             "errored; calibration broken, oracle "
                             "abstains")
            return exp
        exp["controls_satisfied"].append("negative-twin")
        twin_denied = twin_obs == "denied"
        probes = [
            ("stranger", "owner-container", graph.container_template,
             graph.container_id_param, containers["owner"], "test"),
            ("anon", "owner-container", graph.container_template,
             graph.container_id_param, containers["owner"], "test"),
        ]
        if graph.child_template:
            probes += [
                ("stranger", "owner-child", graph.child_template,
                 graph.child_id_param, owner_child, "test"),
                ("anon", "owner-child", graph.child_template,
                 graph.child_id_param, owner_child, "test"),
            ]
        leaked: Dict[str, List[str]] = {"container": [], "child": []}
        generic_denials = []
        for actor, obj, template, param, oid, cell in probes:
            status, body, _, _ = runner.send(
                "multi-probe", actor, "GET",
                _item_url(base, template, param, oid),
                headers_by_label.get(actor, {}))
            obs = observe(actor, obj, cell, status, body,
                          _marker_present(body, owner_child, catalog_id,
                                        graph.catalog_fk))
            if obs == "error":
                exp["reason"] = (f"probe {actor}->{obj} errored "
                                 f"(HTTP {status}); oracle abstains")
                return exp
            if obs == "marker":
                leaked["container" if "container" in obj
                       else "child"].append(actor)
            elif obs == "generic":
                generic_denials.append(f"{actor}->{obj}")
        status, body, _, _ = runner.send(
            "multi-trap-public", "anon", "GET",
            _item_url(base, graph.catalog_template,
                      graph.catalog_id_param, catalog_id), {})
        observe("anon", "public-catalog-item", "trap-public", status,
                body, str(catalog_id) in _scalars(body))
        exp["leaked_to"] = sorted(set(leaked["container"]
                                      + leaked["child"]))
        if leaked["container"] or leaked["child"]:
            exp["outcome"] = "confirmed"
            exp["tier"] = "proof-gated"
            surfaces = [s for s in ("container", "child") if leaked[s]]
            exp["reason"] = (
                "manufactured child marker (child+catalog id pair, "
                "never sent to unauthorized actors) readable via the "
                + " and ".join(surfaces) + " surface by "
                + ", ".join(exp["leaked_to"])
                + "; owner/stranger positive controls and negative "
                  "twin calibrated, public catalog trap excluded")
            for surface in surfaces:
                actors = leaked[surface]
                findings.append(Finding(
                    severity=Severity.CRITICAL if "anon" in actors
                    else Severity.HIGH,
                    category="bola",
                    title="Counterfactual multi-resource proof: "
                          f"session-owned {surface} readable by "
                          "unauthorized identity",
                    description=(
                        "Auto-modelled multi-resource counterfactual: "
                        "disposable identities, session-owned containers "
                        "and manufactured children were inferred from "
                        "discovered routes (no spec); the owner child's "
                        f"marker was readable via the {surface} surface "
                        "by " + ", ".join(actors) + " under twin "
                        "calibration (owner/stranger positive controls, "
                        "nonexistent negative twin, public catalog trap "
                        "excluded)."),
                    evidence=f"child_collection={graph.child_collection} "
                             f"surface={surface} "
                             f"leaked_to={','.join(actors)} "
                             f"joint_expected="
                             f"{pricing['joint_expected_requests']} "
                             f"checklist={pricing['checklist_requests']} "
                             f"full_matrix="
                             f"{pricing['full_matrix_requests']}",
                    url=_item_url(
                        base,
                        graph.container_template
                        if surface == "container"
                        else graph.child_template,
                        graph.container_id_param
                        if surface == "container"
                        else graph.child_id_param,
                        containers["owner"] if surface == "container"
                        else owner_child),
                    remediation="Enforce object-level authorization on "
                                "the container and every child route "
                                "against the authenticated principal's "
                                "ownership, including foreign-key "
                                "references on create/update.",
                    confidence="VERIFIED", tier="proof-gated",
                    metadata={
                        "check_id": MULTI_CHECK_IDS[
                            0 if surface == "container" else 1],
                        "kind": MULTI_CHECK_IDS[
                            0 if surface == "container" else 1],
                        "classification": "COUNTERFACTUAL_MULTI_RESOURCE",
                        "proof": {"validator": "counterfactual_multi",
                                  "observations": exp["observations"],
                                  "controls": exp["controls_satisfied"],
                                  "pricing": pricing,
                                  "verified_at": _now()},
                        "proof_attached": True}))
        elif generic_denials or not twin_denied:
            exp["reason"] = (
                "unauthorized probes returned generic 200 shells "
                f"({', '.join(generic_denials) or 'negative twin'}) "
                "instead of denials; soft-404 cannot be separated "
                "from a redacted leak, oracle abstains")
        else:
            exp["outcome"] = "refuted"
            exp["tier"] = "proof-gated"
            exp["reason"] = (
                "unauthorized container/child probes denied the "
                "manufactured marker while owner and stranger "
                "positive controls read their own children, the "
                "negative twin denied, and public catalog readability "
                "was treated as a trap cell")
    except _BudgetExhausted as exc:
        exp["reason"] = str(exc) + "; oracle abstains"
    finally:
        deleted = 0
        for label, child in children.items():
            if not graph.child_delete:
                exp["cleanup"]["residue"].append({
                    "kind": "child", "label": label,
                    "resource": graph.child_collection,
                    "object_id_sha256": _hash(child["id"])[:16],
                    "reason": "no child delete operation modelled"})
                continue
            try:
                status, _, _, _ = runner.send(
                    "multi-cleanup-delete", label, "DELETE",
                    _item_url(base, graph.child_template,
                              graph.child_id_param, child["id"]),
                    headers_by_label[label])
            except Exception:
                status = 0
            if status in (200, 201, 202, 204, 404):
                deleted += 1
            else:
                exp["cleanup"]["residue"].append({
                    "kind": "child", "label": label,
                    "resource": graph.child_collection,
                    "object_id_sha256": _hash(child["id"])[:16],
                    "reason": f"cleanup delete -> HTTP {status}"})
        exp["cleanup"]["children_deleted"] = deleted
        if children and deleted == len(children) and \
                "owner" in containers and runner.remaining >= 1:
            try:
                status, body, _, _ = runner.send(
                    "multi-lifecycle-verify", "owner", "GET",
                    _item_url(base, graph.container_template,
                              graph.container_id_param,
                              containers["owner"]),
                    headers_by_label["owner"])
                still = _marker_present(body, children["owner"]["id"],
                                        catalog_id, graph.catalog_fk)
            except Exception:
                still, status = False, 0
            exp["cleanup"]["lifecycle_verified"] = not still
            if still:
                findings.append(Finding(
                    severity=Severity.HIGH, category="bola",
                    title="Counterfactual lifecycle proof: deleted "
                          "child still readable in owner container",
                    description=(
                        "Disposable child was deleted by its owner but "
                        "its manufactured marker remained readable in "
                        "the owner container afterwards."),
                    evidence=f"child_collection={graph.child_collection}",
                    url=_item_url(base, graph.container_template,
                                  graph.container_id_param,
                                  containers["owner"]),
                    remediation="Delete must remove the child from "
                                "every container read path.",
                    confidence="VERIFIED", tier="proof-gated",
                    metadata={
                        "check_id":
                            "counterfactual.deleted_object_still_readable",
                        "kind":
                            "counterfactual.deleted_object_still_readable",
                        "classification": "COUNTERFACTUAL_LIFECYCLE",
                        "proof": {"validator": "counterfactual_multi",
                                  "verified_at": _now()},
                        "proof_attached": True}))
        for label in containers:
            exp["cleanup"]["residue"].append({
                "kind": "container", "label": label,
                "resource": graph.container_template,
                "object_id_sha256": _hash(containers[label])[:16],
                "reason": "no container/account delete operation "
                          "modelled; disposable identity residue"})
        exp["requests_sent"] = runner.sent - start
        exp["actual_probe_requests"] = len(exp["observations"])
        exp["pricing_note"] = (
            "joint price is verdict-decisive; execution additionally "
            "probes both surfaces/actors to classify container vs "
            "child and stranger vs anonymous severity")
        exp["controls_satisfied"] = sorted(set(exp["controls_satisfied"]))
    return exp
