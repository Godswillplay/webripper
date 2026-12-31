"""Delete-operation auto-discovery for counterfactual experiments.

Wave 15 could prove a stranger/anonymous delete only when recon had
already modelled the exact REST shape ``DELETE /collection/{id}``.
Real surfaces spell deletion many ways, and empty-recon discovery
dropped most of them before modelling:

- ``DELETE /collection/{id}``            (exact REST)
- ``POST /collection/{id}/delete``       (action suffix; also
  ``remove`` / ``destroy``, any mutating method, GET form/link shape)
- ``POST /collection/delete/{id}``       (action prefix)
- ``POST /collection/delete`` + body id  (body-id; the id field must
  be modelled, a collection-wide delete with no id is never probed)

This module classifies those shapes against a modelled collection,
ranks them, and -- when discovery found none -- manufactures one
labelled REST-convention candidate (``DELETE /collection/{id}``,
source ``inferred-rest-delete``).  The candidate is a hypothesis, not
a discovery: the write lane's twin calibration (stranger-positive
delete of its own sacrificial twin + nonexistent-object negative
twin) must confirm the operation exists and works before any cell
verdict; an unsupported candidate (405/404 on the positive control)
abstains inconclusive, never "patched", never a finding.  Every
delete attempt in the lane targets a sacrificial disposable object
manufactured by the lane itself, so probing the candidate can never
destroy pre-existing data.

Account/admin/password/reset/debug/shutdown shapes are never delete
operations for an owned-object resource, however they are spelled.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Tuple

DELETE_VERBS = ("delete", "remove", "destroy")
_VERB_RE = re.compile(r"^(?:delete|remove|destroy)(?:\.\w+)?$", re.I)
# Segments that disqualify a path as an owned-object delete, whatever
# else it contains.  ``delete`` itself is obviously allowed here.
_FORBIDDEN_RE = re.compile(
    r"/(?:password|passwd|reset|admin|debug|createdb|seed|logout|"
    r"signout|oauth|mfa|otp|verify|confirm|shutdown|restart|"
    r"users?|accounts?|members?|auth|sessions?|tokens?)"
    r"(?:[/_\-.]|$)", re.I)
_ID_FIELD_RE = re.compile(
    r"^(?:id|slug|uuid|.*_id|.*_slug|.*_uuid|.*Id)$")
_MUTATING = ("POST", "PUT", "PATCH", "DELETE")

# Rank: lower is preferred.  Exact REST is the strongest evidence;
# a GET action link is the weakest discovered shape (still only ever
# probed against sacrificial objects under state-changing approval).
_SHAPE_RANK = {"exact-rest": 0, "action-suffix": 1, "action-prefix": 2,
               "body-id": 3, "action-get": 4, "inferred-rest": 5}


def _segments(path: str) -> List[str]:
    return [s for s in (path or "").split("/") if s]


def _is_param(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}")


def is_forbidden_delete_path(path: str) -> bool:
    return bool(_FORBIDDEN_RE.search(path or ""))


def is_delete_shaped(method: str, path: str,
                     field_names: Sequence[str] = ()) -> bool:
    """Admission test for recon/surface harvesting.

    True when the operation *could* be an owned-object delete worth
    modelling (never fetching): a DELETE method, or a delete-verb
    segment on a mutating/GET operation.  Forbidden account/admin
    shapes are excluded.  Modelling is not probing -- the resource
    builder still requires the shape to bind to a collection + id.
    """
    method = (method or "").upper()
    if is_forbidden_delete_path(path):
        return False
    if method == "DELETE":
        return bool(_segments(path))
    if method in _MUTATING or method == "GET":
        return any(_VERB_RE.match(seg) for seg in _segments(path))
    return False


def template_delete_path(path: str) -> str:
    """Template a concrete delete-shaped path's id segment.

    ``/notes/123/delete`` -> ``/notes/{id}/delete`` and
    ``/notes/delete/123`` -> ``/notes/delete/{id}``.  Only concrete
    segments adjacent to a delete verb are templated, and only when
    they look like ids (numeric, uuid-ish, or slug with a digit) or
    sit between a collection and the verb -- a literal sub-path such
    as ``/notes/archive/delete`` keeps its shape and simply will not
    bind to the ``/notes`` resource.
    """
    segs = _segments(path)
    out = list(segs)
    for i, seg in enumerate(segs):
        if not _VERB_RE.match(seg):
            continue
        # id before the verb: /collection/<id>/delete
        if i >= 2 and not _is_param(segs[i - 1]):
            cand = segs[i - 1]
            if cand.isdigit() or re.fullmatch(r"[0-9a-fA-F-]{16,}", cand) \
                    or re.search(r"\d", cand):
                out[i - 1] = "{id}"
        # id after the verb: /collection/delete/<id>
        if i + 1 < len(segs) and not _is_param(segs[i + 1]):
            cand = segs[i + 1]
            if cand.isdigit() or re.fullmatch(r"[0-9a-fA-F-]{16,}", cand) \
                    or re.search(r"\d", cand):
                out[i + 1] = "{id}"
    return "/" + "/".join(out)


def classify_delete_operation(op: Any, collection: str,
                              id_param: str) -> Optional[str]:
    """Shape name when ``op`` deletes one object of ``collection``.

    The id must bind: the path parameter (any name -- the modelled
    item parameter wins ties in ranking, not here) or a modelled
    body id field.  A delete with no id binding (collection-wide)
    returns None and is never probed.
    """
    method = (getattr(op, "method", "") or "").upper()
    path = getattr(op, "path", "") or ""
    coll = _segments(collection)
    if any(is_forbidden_delete_path("/" + seg) for seg in coll
           if not _is_param(seg)):
        return None
    segs = _segments(path)
    if segs[:len(coll)] != coll:
        return None
    rest = segs[len(coll):]
    if any(is_forbidden_delete_path("/" + seg) for seg in rest
           if not _VERB_RE.match(seg)):
        return None
    if method == "DELETE" and len(rest) == 1 and _is_param(rest[0]):
        return "exact-rest"
    if len(rest) == 2 and _is_param(rest[0]) and _VERB_RE.match(rest[1]):
        return "action-get" if method == "GET" else (
            "action-suffix" if method in _MUTATING else None)
    if len(rest) == 2 and _VERB_RE.match(rest[0]) and _is_param(rest[1]):
        return "action-get" if method == "GET" else (
            "action-prefix" if method in _MUTATING else None)
    if len(rest) == 1 and _VERB_RE.match(rest[0]) \
            and method in _MUTATING:
        fields = [f.name for f in getattr(op, "body_fields", []) or []]
        if any(_ID_FIELD_RE.match(f) or f == id_param for f in fields):
            return "body-id"
    return None


def find_delete_operation(operations: Sequence[Any], collection: str,
                          id_param: str) -> Tuple[Optional[Any], str]:
    """Best discovered delete operation for a collection, or (None, '')."""
    best: Optional[Any] = None
    best_key: Optional[Tuple[int, int, str]] = None
    best_shape = ""
    for op in operations:
        shape = classify_delete_operation(op, collection, id_param)
        if shape is None:
            continue
        params = [s[1:-1] for s in _segments(op.path) if _is_param(s)]
        # Prefer the modelled id parameter name, then shape rank.
        key = (_SHAPE_RANK[shape], 0 if id_param in params else 1,
               op.path)
        if best_key is None or key < best_key:
            best, best_key, best_shape = op, key, shape
    return best, best_shape


def infer_delete_operation(collection: str, id_param: str) -> Any:
    """REST-convention candidate when discovery found no delete op.

    Labelled ``inferred-rest-delete`` everywhere it surfaces; twin
    calibration in the write lane decides whether it exists.
    """
    from .counterfactual_auto import Operation
    return Operation(method="DELETE",
                     path=f"{collection}/{{{id_param}}}",
                     sources=["inferred-rest-delete"])


def effective_delete_operation(resource: Any) -> Tuple[Optional[Any], str]:
    """(operation, shape): discovered delete, else inferred candidate.

    Returns (None, '') only when the resource cannot carry a delete
    experiment at all (no collection/item template, or a forbidden
    account/admin collection).
    """
    delete = getattr(resource, "delete", None)
    shape = getattr(resource, "delete_shape", "") or ""
    if delete is not None:
        return delete, shape or classify_delete_operation(
            delete, resource.collection, resource.id_param) or "exact-rest"
    collection = getattr(resource, "collection", "") or ""
    id_param = getattr(resource, "id_param", "") or ""
    coll_segs = _segments(collection)
    if not collection or not id_param or not coll_segs or \
            any(is_forbidden_delete_path("/" + seg)
                for seg in coll_segs if not _is_param(seg)):
        return None, ""
    return infer_delete_operation(collection, id_param), "inferred-rest"


def delete_discovery(resource: Any) -> Dict[str, Any]:
    """Provenance record for reports/plans (no values, shapes only)."""
    op, shape = effective_delete_operation(resource)
    if op is None:
        return {"discovered": False, "inferred": False, "shape": "",
                "operation": "", "sources": []}
    inferred = shape == "inferred-rest"
    return {
        "discovered": not inferred,
        "inferred": inferred,
        "shape": shape,
        "operation": f"{op.method} {op.path}",
        "sources": list(getattr(op, "sources", []) or []),
        "basis": ("REST-convention candidate; existence unproven "
                  "until stranger-positive twin calibration"
                  if inferred else
                  "delete operation auto-discovered from the "
                  "modelled surface"),
    }


def delete_request(resource: Any, base_url: str,
                   object_id: str) -> Tuple[str, str, Optional[Dict[str, Any]], str]:
    """(method, url, body, content_type) deleting ``object_id``.

    Path parameters (whatever their name) are filled with the
    sacrificial object's id; a body-id shape sends the modelled id
    field (plus any other required fields filled inertly).
    """
    op, shape = effective_delete_operation(resource)
    if op is None:
        return "DELETE", base_url + getattr(resource, "item_template", ""), \
            None, "json"
    path = op.path
    for param in re.findall(r"\{([^{}]+)\}", path):
        path = path.replace("{" + param + "}",
                            urllib.parse.quote(str(object_id), safe=""))
    body: Optional[Dict[str, Any]] = None
    if shape == "body-id":
        body = {}
        for fld in getattr(op, "body_fields", []) or []:
            if _ID_FIELD_RE.match(fld.name) or \
                    fld.name == getattr(resource, "id_param", ""):
                # Numeric id fields get a numeric id when the object
                # id is numeric; otherwise the exact string id.
                body[fld.name] = int(object_id) \
                    if str(object_id).isdigit() and \
                    getattr(fld, "type", "") in ("integer", "number") \
                    else str(object_id)
            elif getattr(fld, "required", False):
                body[fld.name] = "wr-object"
        if not body:
            body = {"id": str(object_id)}
    return op.method.upper(), base_url + path, body, \
        getattr(op, "content_type", "json") or "json"


def price_delete_experiments(resource: Any, has_stranger: bool = True,
                             covered: bool = False) -> Dict[str, Any]:
    """Price stranger/anon delete cells vs the full delete matrix.

    Per cell worst case (6): manufacture + owner pre-state read +
    delete attempt + owner post-state read + collection-list verify
    + residue-sweep delete/verify share.  Controls (4): negative
    twin delete + stranger-positive manufacture/delete/read-back.
    Expected prices the anonymous severity split at a 0.5 prior (the
    stranger cell is decisive).  Full matrix: 3 actors x 4 objects
    (owner/stranger/public/nonexistent) x (delete + read-back),
    plus manufacture/cleanup of the four objects.  An inferred
    candidate adds no requests -- calibration is already priced --
    but its cells abstain if the positive control refutes existence.
    """
    discovery = delete_discovery(resource)
    cells: List[Dict[str, str]] = []
    if discovery["operation"] and not covered:
        if has_stranger:
            cells.append({"operation": "delete", "actor": "stranger"})
        cells.append({"operation": "delete", "actor": "anon"})
    controls = 4 if cells else 0
    worst = controls + 6 * len(cells)
    expected = controls + sum(
        6 * (1.0 if c["actor"] == "stranger" else 0.5) for c in cells)
    return {
        "cells": cells,
        "covered_by_multiop": bool(covered),
        "discovery": discovery,
        "expected_requests": round(expected, 1),
        "worst_case_requests": worst,
        "full_matrix_requests": 3 * 4 * 2 + 8,
        "control_requests": controls,
        "rollback_reserve": 3 if cells else 0,
        "basis": "sacrificial disposable object per cell; owner "
                 "pre-state + post-state read-back and collection "
                 "verify price the gone/survives verdict; expected "
                 "prices anonymous split at 0.5 prior; matrix is "
                 "actors x objects x (delete + read-back) plus "
                 "manufacture/cleanup",
    }
