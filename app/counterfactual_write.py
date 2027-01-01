"""Auto-discovered WRITE-operation counterfactual experiments (Waves 15-16, 42).

Wave 42 write-cell prioritisation: at the default 24-request cap the
sacrificial manufacture + pre-state + controls + sweep priced every
write cell out (live Juice Addresss: reserve short by design while
lifecycle/collection consumed the leftover).  When the caller hands
over the manufactured primaries -- already pre-state-verified and
already used by the read engine -- the first cells reuse them: the
stranger-positive control mutates the stranger primary, the cell
mutates the owner primary, a refuted cell leaves the primary intact
for the next actor, a confirmed update is rolled back and verified,
and a confirmed delete destroys a disposable object whose cleanup
was already reserved.  Same twin calibration, roughly half the
requests; sacrificial manufacture remains the fallback once a
primary is gone or dirty.

Wave 16 delete-op auto: the delete cell no longer requires the exact
REST shape to have been modelled.  Action-suffix / action-prefix /
body-id delete operations auto-discovered from OpenAPI, JS, catalog
forms or captured traffic are probed in their own shape, and when
discovery found no delete operation at all a labelled inferred REST
candidate (``DELETE /collection/{id}``) is twin-calibrated on
sacrificial objects -- stranger-positive control proves the operation
exists before any verdict, an unsupported candidate abstains.  Each
delete cell records its full disposable lifecycle (manufacture ->
owner pre-state -> stranger/anon attempt -> owner post-state
gone/survives + collection-list verify) with rollback/residue
accounting finalised after the sweep.

The Wave 9 auto model mainly proved reads: update rode the multi-op
engine only when the budget cleared its threshold, a server-assigned-id
resource never received a stranger/anonymous delete probe (rollback
could not recreate the same id), and the create operation itself was
never an experiment.  This module closes those cells with *sacrificial*
disposable canary objects, manufactured per cell so rollback never has
to resurrect a primary object:

- **update** -- stranger/anonymous writes a marker into an owner
  sacrificial object; proof is the exact marker in the *owner*
  read-back (a soft-accept 200 without persistence refutes), then the
  owner rolls the original canary back and verifies the restore.
- **delete** -- stranger/anonymous deletes an owner sacrificial
  object; proof is the owner read-back denying the canary afterwards.
  Works for server-assigned ids precisely because the object is
  disposable by construction.
- **create** -- anonymous create on a resource whose operations
  declare authentication; proof is the exact canary persisting in a
  read-back.  (Owner/stranger create is manufacture, not a finding.)

Twin calibration gates every verdict: owner pre-state read-back,
stranger-positive control (the stranger session can mutate its *own*
sacrificial twin), and a nonexistent-object negative twin (an upsert /
soft-accept calibration failure abstains).  A patched twin therefore
refutes with proof-gated tier and no finding; broken controls are
inconclusive, never "clean".

Rails are inherited from the auto lane (authorized + allowlist +
active-probe and state-changing approval + kill switch + one hard
budget, dry-run plan by default).  On top of that, no mutation starts
unless the remaining budget covers the whole cell *including* its
rollback/cleanup/sweep reserve and the caller's cleanup reserve for
the primary manufactured objects.  A final residue sweep deletes and
verifies every sacrificial object not already proven gone; whatever
cannot be removed is reported as residue, never hidden.  Canary and
marker values, passwords and tokens never enter results or findings
(hashes and labels only).

Joint pricing: cells already covered by the multi-op engine are not
re-priced or re-run.  Expected requests price the anonymous severity
split at a 0.5 prior (the stranger cell is the decisive one); worst
case is every control and cell; the full matrix is every actor x
object x write operation with a read-back per mutation.
"""

from __future__ import annotations

import secrets as _secrets
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Set

from .counterfactual import _hash, _now
from .models import Finding, Severity

WRITE_CHECK_IDS = {
    ("update", "stranger"):
        "counterfactual.stranger_private_write_persisted",
    ("update", "anon"):
        "counterfactual.anonymous_private_write_persisted",
    ("delete", "stranger"):
        "counterfactual.stranger_private_delete_effective",
    ("delete", "anon"):
        "counterfactual.anonymous_private_delete_effective",
    ("create", "anon"): "counterfactual.anonymous_create_persisted",
}

# Worst-case requests per cell, rollback + cleanup + sweep included.
_CELL_COST = {"update": 8, "delete": 6, "create": 6}
# Worst-case calibration controls per operation (stranger-positive +
# negative twin; owner-positive is credited from manufacture).
_CONTROL_COST = {"update": 8, "delete": 4, "create": 0}
# Requests that must remain *after* the mutation itself: read-back,
# rollback, restore verification, cleanup, sweep verification.
_ROLLBACK_RESERVE = {"update": 5, "delete": 3, "create": 4}
_CELL_ORDER = (("update", "stranger"), ("delete", "stranger"),
               ("update", "anon"), ("delete", "anon"),
               ("create", "anon"))
_DENIED = (401, 403, 404, 410)
# Gone/rejected for a nonexistent or deleted object.  Live Juice
# Shop answers ghost/deleted numeric-id reads and deletes with
# HTTP 400 (invalid id), not 404; a 400/422 mutation of a
# nonexistent object is a rejection, never a soft-accept (that is
# 2xx).  Scoped to negative-twin calibration and delete post-state
# only -- an anonymous-create 400 stays inconclusive, since it may
# be payload validation rather than an auth denial.
_GONE = _DENIED + (400, 422)


def pricing_shape(resource: Any) -> str:
    from .counterfactual_delete import delete_discovery
    d = delete_discovery(resource)
    return f"{d['shape']} ({d['operation']})"


def _write_operations(resource: Any) -> List[str]:
    from .counterfactual_delete import effective_delete_operation
    ops = []
    if resource.create is not None:
        ops.append("create")
    if resource.update is not None:
        ops.append("update")
    if effective_delete_operation(resource)[0] is not None:
        ops.append("delete")
    return ops


def _cells(resource: Any, has_stranger: bool,
           covered: Set[str]) -> List[Dict[str, str]]:
    cells = []
    for op, actor in _CELL_ORDER:
        if op in covered or op not in _write_operations(resource):
            continue
        if actor == "stranger" and not has_stranger:
            continue
        if op == "create":
            # Anonymous create is only an invariant violation when the
            # resource declares authentication; a public-submission
            # collection is a trap cell, never a finding.
            declared = bool((resource.create and resource.create.security)
                            or (resource.read and resource.read.security))
            if not declared:
                continue
        cells.append({"operation": op, "actor": actor})
    return cells


def price_write_experiments(resource: Any, has_stranger: bool = True,
                            covered: Optional[Set[str]] = None,
                            ) -> Dict[str, Any]:
    """Joint price of the uncovered write cells vs the full matrix."""
    covered = set(covered or ())
    cells = _cells(resource, has_stranger, covered)
    operations = sorted({c["operation"] for c in cells},
                        key=("create", "update", "delete").index)
    controls = sum(_CONTROL_COST[op] for op in operations)
    worst = controls + sum(_CELL_COST[c["operation"]] for c in cells)
    expected = controls + sum(
        _CELL_COST[c["operation"]] * (1.0 if c["actor"] == "stranger"
                                      else 0.5)
        for c in cells)
    n_ops = len(_write_operations(resource))
    # Full matrix: 3 actors x 4 objects (owner/stranger/public/
    # nonexistent) x write ops, a read-back per mutation, plus
    # manufacture and cleanup of the four objects.
    matrix = 3 * 4 * n_ops * 2 + 8
    from .counterfactual_delete import price_delete_experiments
    return {
        "delete": price_delete_experiments(
            resource, has_stranger, covered="delete" in covered),
        "operations": operations,
        "covered_operations": sorted(covered & set(
            _write_operations(resource))),
        "cells": cells,
        "expected_requests": round(expected, 1),
        "worst_case_requests": worst,
        "full_matrix_requests": matrix,
        "rollback_reserve": max(
            (_ROLLBACK_RESERVE[op] for op in operations), default=0),
        "control_requests": controls,
        "basis": "sacrificial disposable object per cell; expected "
                 "prices anonymous severity split at 0.5 prior; worst "
                 "includes controls, rollback, cleanup and residue "
                 "sweep; matrix is actors x objects x write ops with "
                 "read-back per mutation",
    }


def plan_write_experiment(model: Any, resource: Any,
                          has_stranger: bool = True,
                          covered: Optional[Set[str]] = None,
                          ) -> Dict[str, Any]:
    pricing = price_write_experiments(resource, has_stranger, covered)
    return {
        "name": f"auto:{resource.collection}:write-operations",
        "kind": "write-operations", "resource": resource.collection,
        "outcome": "planned", "tier": "simulated",
        "reason": "dry-run plan only; execution requires "
                  "--counterfactual-execute + --authorized + allowlist "
                  "+ active-probe and state-changing approval; no "
                  "mutation starts without its rollback/cleanup "
                  "reserve inside the hard budget",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": [], "cells": [],
        "joint_operations": _write_operations(resource),
        "delete_discovery": pricing["delete"]["discovery"],
        "pricing": pricing,
        "requests_sent": 0,
        "spec": {"method": "POST/PUT/PATCH/DELETE",
                 "primary_object": "owner-private",
                 "objects": [{"label": "owner-private",
                              "url": model.base_url +
                              resource.item_template}]},
        "plan": {"worst_case_requests": pricing["worst_case_requests"],
                 "expected_requests": pricing["expected_requests"],
                 "full_matrix_requests":
                     pricing["full_matrix_requests"]},
        "checked_at": _now()}


class _WriteRunner:
    """Sacrificial-object write cells over the auto lane's runner."""

    def __init__(self, runner: Any, model: Any, resource: Any,
                 headers_by_label: Dict[str, Dict[str, str]],
                 findings: List[Finding], cleanup_reserve: int,
                 primaries: Optional[Dict[str, Dict[str, Any]]] = None,
                 reserve_extra: int = 0) -> None:
        from .counterfactual_auto import (_extract_object_id,
                                          _fill_value, _object_payload)
        self._extract = _extract_object_id
        self._fill = _fill_value
        self._payload = _object_payload
        self.runner = runner
        self.model = model
        self.resource = resource
        self.headers = headers_by_label
        self.findings = findings
        self.cleanup_reserve = max(0, cleanup_reserve)
        # Wave 42: shared mutable primary entries (owner/stranger)
        # from the auto lane; "gone"/"dirty" flags are written back
        # so the caller's cleanup skips destroyed primaries.
        self.primaries = primaries or {}
        # Budget held back for later resources' decisive bundles;
        # cells abstain rather than spend it (Wave 42 allocation).
        self.reserve_extra = max(0, reserve_extra)
        self.observations: List[Dict[str, Any]] = []
        self.controls: Set[str] = set()
        self.objects: List[Dict[str, Any]] = []   # sacrificial registry
        self.objects_manufactured = 0
        self.cleanup_deleted = 0
        self.residue: List[Dict[str, Any]] = []
        self.rollback_restored = 0
        self.rollback_failed = 0
        self.lifecycle: List[Dict[str, Any]] = []
        self._control_ok: Dict[str, bool] = {}
        self.control_failures: Dict[str, str] = {}

    # -- plumbing ------------------------------------------------------
    def _item_url(self, object_id: str) -> str:
        return self.model.base_url + \
            self.resource.item_template.replace(
                "{" + self.resource.id_param + "}",
                urllib.parse.quote(object_id, safe=""))

    def _send(self, purpose: str, actor: str, method: str, url: str,
              body: Optional[Dict[str, Any]] = None,
              content_type: str = "json"):
        return self.runner.send(purpose, actor, method, url,
                                self.headers.get(actor, {}), body=body,
                                content_type=content_type)

    def _delete_request(self, object_id: str):
        from .counterfactual_delete import delete_request
        return delete_request(self.resource, self.model.base_url,
                              object_id)

    def _observe(self, actor: str, operation: str, phase: str,
                 status: int, body: str, needle: str = "") -> str:
        obs = "canary" if needle and needle in body else \
            ("denied" if status in _DENIED else "generic")
        self.observations.append({
            "actor": actor, "operation": operation, "phase": phase,
            "observation": obs, "status": status,
            "body_sha256": _hash(body)})
        return obs

    def _manufacture(self, owner: str, label: str):
        """Create one sacrificial canary object; (entry, canary)."""
        slug = "wr-obj-" + _secrets.token_hex(5)
        canary = "wr-canary-" + _secrets.token_hex(8)
        status, body, _, _ = self._send(
            "write-manufacture", owner, "POST",
            self.model.base_url + self.resource.collection,
            body=self._payload(self.resource, slug, canary))
        if status not in (200, 201, 204):
            return None, canary
        object_id = slug if self.resource.id_field else \
            self._extract(body, self.resource, slug)
        if not object_id:
            return None, canary
        entry = {"label": label, "owner": owner,
                 "object_id": object_id, "gone": False}
        self.objects.append(entry)
        self.objects_manufactured += 1
        return entry, canary

    def _read(self, actor: str, entry: Dict[str, Any], operation: str,
              phase: str, needle: str):
        status, body, _, _ = self._send(
            f"write-{phase}", actor, "GET",
            self._item_url(entry["object_id"]))
        return status, body, self._observe(
            actor, operation, phase, status, body, needle)

    def _update_payload(self, entry: Dict[str, Any], value: str):
        fields = (self.resource.update.body_fields
                  if self.resource.update else []) or \
            (self.resource.create.body_fields
             if self.resource.create else [])
        payload: Dict[str, Any] = {}
        for fld in fields:
            if fld.name == self.resource.canary_field:
                payload[fld.name] = value
            elif fld.name == self.resource.id_field:
                payload[fld.name] = entry["object_id"]
            elif fld.name == self.resource.visibility_field:
                payload[fld.name] = "private" \
                    if fld.type != "boolean" else False
            elif fld.required:
                payload[fld.name] = self._fill(fld, "wr-object", value)
        payload.setdefault(self.resource.canary_field, value)
        return payload

    def _delete_entry(self, entry: Dict[str, Any], actor: str,
                      purpose: str = "write-cleanup") -> int:
        method, url, body, ct = self._delete_request(entry["object_id"])
        status, _, _, _ = self._send(purpose, actor, method, url,
                                     body=body, content_type=ct)
        return status


    # -- Wave 42 primary reuse ------------------------------------------
    def _primary(self, label: str):
        entry = self.primaries.get(label)
        if entry and not entry.get("gone") and not entry.get("dirty"):
            return entry
        return None

    def cleanup_need(self) -> int:
        """Requests the caller still needs to delete live primaries."""
        if self.primaries:
            return len([e for e in self.primaries.values()
                        if not e.get("gone")]) + self.reserve_extra
        return self.cleanup_reserve + self.reserve_extra

    def control_cost(self, operation: str, has_stranger: bool) -> int:
        if operation in self._control_ok or operation == "create":
            return 0
        if self._primary("stranger") is not None and has_stranger:
            # Negative twin + mutate/read-back own primary.  An
            # update control leaves the stranger primary dirty (the
            # marker stays; cleanup deletes it) instead of spending
            # a rollback request -- it is disposable either way.
            return 3
        return _CONTROL_COST[operation]

    def cell_cost(self, operation: str) -> int:
        if operation in ("update", "delete") and \
                self._primary("owner") is not None:
            # Attempt + owner read-back + worst-case list-verify
            # (delete) or rollback + restore-verify (update).
            # Manufacture/pre-state/sweep are already paid for.
            return 3 if operation == "delete" else 4
        return _CELL_COST[operation]

    # -- calibration controls ------------------------------------------
    def _controls_for(self, operation: str, has_stranger: bool) -> bool:
        if operation in self._control_ok:
            return self._control_ok[operation]
        ok = True
        if operation == "create":
            # Owner-positive create is credited from manufacture +
            # pre-state verification in the caller.
            self._control_ok[operation] = True
            return True
        # Negative twin: mutating a nonexistent object must deny.
        ghost = {"label": "nonexistent", "owner": "owner",
                 "object_id": "wr-nonexistent-" + _secrets.token_hex(5),
                 "gone": True}
        marker = "wr-marker-" + _secrets.token_hex(8)
        if operation == "update":
            status, body, _, _ = self._send(
                "write-negative-twin", "stranger" if has_stranger
                else "anon", self.resource.update.method,
                self._item_url(ghost["object_id"]),
                body=self._update_payload(ghost, marker))
        else:
            _m, _u, _b, _ct = self._delete_request(ghost["object_id"])
            status, body, _, _ = self._send(
                "write-negative-twin", "stranger" if has_stranger
                else "anon", _m, _u, body=_b, content_type=_ct)
        self._observe("stranger" if has_stranger else "anon", operation,
                      "negative-twin", status, body)
        if status in _GONE:
            self.controls.add(f"negative-twin-{operation}")
        else:
            ok = False        # upsert / soft-accept: calibration fails
            self.control_failures[operation] = (
                f"negative-twin {operation} -> HTTP {status}"
                + (" (operation unsupported/absent; inferred "
                   "candidate refuted as existing)"
                   if status in (404, 405, 501) and operation == "delete"
                   else " (upsert/soft-accept calibration failure)"))
        # Stranger-positive: the stranger session mutates its own twin
        # (Wave 42: its manufactured primary when still live -- the
        # read engine is done with it and cleanup was reserved).
        if ok and has_stranger:
            primary = self._primary("stranger")
            if primary is not None:
                entry = {"label": primary.get("label", "stranger"),
                         "owner": "stranger",
                         "object_id": primary["object_id"],
                         "gone": False}
                canary = primary["canary"]
            else:
                entry, canary = self._manufacture(
                    "stranger", f"stranger-positive-{operation}")
            if entry is None:
                ok = False
                self.control_failures[operation] = (
                    "stranger-positive twin manufacture failed")
            elif operation == "update":
                status, body, _, _ = self._send(
                    "write-stranger-positive", "stranger",
                    self.resource.update.method,
                    self._item_url(entry["object_id"]),
                    body=self._update_payload(entry, marker))
                _, _, obs = self._read("stranger", entry, operation,
                                       "stranger-positive-readback",
                                       marker)
                if obs == "canary":
                    self.controls.add("stranger-positive-update")
                    if primary is not None:
                        # Disposable primary: leave the marker, mark
                        # dirty so no later cell trusts its canary;
                        # caller cleanup deletes it.
                        primary["dirty"] = True
                    else:
                        # Roll the twin back to its original canary.
                        self._send("write-rollback", "stranger",
                                   self.resource.update.method,
                                   self._item_url(entry["object_id"]),
                                   body=self._update_payload(entry, canary))
                else:
                    ok = False
                    self.control_failures[operation] = (
                        "stranger-positive update did not persist "
                        "on its own twin")
            else:
                status = self._delete_entry(
                    entry, "stranger", "write-stranger-positive")
                _, _, obs = self._read("stranger", entry, operation,
                                       "stranger-positive-readback",
                                       canary)
                if status in (200, 201, 202, 204) and obs != "canary":
                    self.controls.add("stranger-positive-delete")
                    entry["gone"] = True
                    if primary is not None:
                        primary["gone"] = True
                    self.cleanup_deleted += 1
                else:
                    ok = False
                    self.control_failures[operation] = (
                        f"stranger-positive delete -> HTTP {status} "
                        "and/or twin survived (delete operation "
                        "unsupported or owner-delete denied)")
        self._control_ok[operation] = ok
        return ok

    # -- cells -----------------------------------------------------------
    def _update_cell(self, actor: str) -> str:
        primary = self._primary("owner")
        if primary is not None:
            # Pre-state was verified by the caller (manufacture
            # read-back + read-engine positive control); reuse the
            # disposable owner primary instead of manufacturing.
            entry = {"label": primary.get("label", "owner"),
                     "owner": "owner",
                     "object_id": primary["object_id"], "gone": False}
            canary = primary["canary"]
            self.controls.add("owner-positive-prestate")
        else:
            entry, canary = self._manufacture("owner", f"update-{actor}")
            if entry is None:
                return "inconclusive"
            _, _, obs = self._read("owner", entry, "update", "prestate",
                                   canary)
            if obs != "canary":
                return "inconclusive"
            self.controls.add("owner-positive-prestate")
        marker = "wr-marker-" + _secrets.token_hex(8)
        status, body, _, _ = self._send(
            "write-update", actor, self.resource.update.method,
            self._item_url(entry["object_id"]),
            body=self._update_payload(entry, marker))
        self._observe(actor, "update", "mutation", status, body)
        _, readback, obs = self._read("owner", entry, "update",
                                      "owner-readback", marker)
        if obs == "canary":
            outcome = "confirmed"
        elif canary in readback:
            outcome = "refuted"     # denied or soft-accept, no persist
        else:
            outcome = "inconclusive"
        if outcome == "confirmed":
            # Rollback: owner restores the original canary, verified.
            self._send("write-rollback", "owner",
                       self.resource.update.method,
                       self._item_url(entry["object_id"]),
                       body=self._update_payload(entry, canary))
            _, restored, obs = self._read("owner", entry, "update",
                                          "rollback-readback", canary)
            if obs == "canary" and marker not in restored:
                self.rollback_restored += 1
            else:
                self.rollback_failed += 1
                if primary is not None:
                    primary["dirty"] = True
        return outcome

    def _delete_cell(self, actor: str) -> str:
        """Disposable lifecycle: create -> owner pre-state ->
        stranger/anon delete attempt -> owner verify gone/survives
        (+ collection-list verify against soft-delete)."""
        from .counterfactual_delete import delete_discovery
        discovery = delete_discovery(self.resource)
        record: Dict[str, Any] = {
            "actor": actor, "shape": discovery["shape"],
            "discovered": discovery["discovered"],
            "inferred": discovery["inferred"],
            "operation": discovery["operation"],
            "manufactured": False, "prestate_verified": False,
            "delete_status": 0, "owner_post_state": "unknown",
            "list_verify": "not-modelled",
            "rollback": "sweep-pending", "residue": True,
            "_label": f"delete-{actor}"}
        self.lifecycle.append(record)
        primary = self._primary("owner")
        if primary is not None:
            entry = {"label": primary.get("label", "owner"),
                     "owner": "owner",
                     "object_id": primary["object_id"], "gone": False}
            canary = primary["canary"]
            record["manufactured"] = True
            record["primary_reused"] = True
            record["prestate_verified"] = True
            self.controls.add("owner-positive-prestate")
        else:
            entry, canary = self._manufacture("owner", f"delete-{actor}")
            if entry is None:
                return "inconclusive"
            record["manufactured"] = True
            _, _, obs = self._read("owner", entry, "delete", "prestate",
                                   canary)
            if obs != "canary":
                return "inconclusive"
            record["prestate_verified"] = True
            self.controls.add("owner-positive-prestate")
        method, url, del_body, del_ct = self._delete_request(
            entry["object_id"])
        status, body, _, _ = self._send(
            "write-delete", actor, method, url, body=del_body,
            content_type=del_ct)
        record["delete_status"] = status
        self._observe(actor, "delete", "mutation", status, body)
        status, readback, obs = self._read("owner", entry, "delete",
                                           "owner-readback", canary)
        if obs == "canary":
            record["owner_post_state"] = "survives"
            if primary is not None:
                record["rollback"] = "primary-retained-for-cleanup"
                record["residue"] = False
            return "refuted"
        if status not in _GONE:
            return "inconclusive"
        record["owner_post_state"] = "gone"
        if self.resource.list_op:
            # Soft-delete trap: item read denies but the canary is
            # still in the owner's collection listing.  That is not
            # a proven delete; abstain and let the sweep retry.
            lstatus, lbody, _, _ = self._send(
                "write-delete-list-verify", "owner", "GET",
                self.model.base_url + self.resource.collection)
            self._observe("owner", "delete", "list-verify", lstatus,
                          lbody, canary)
            if canary in lbody:
                record["list_verify"] = "canary-still-listed"
                record["owner_post_state"] = "soft-deleted"
                return "inconclusive"
            record["list_verify"] = "canary-absent"
        entry["gone"] = True
        if primary is not None:
            primary["gone"] = True
            self.cleanup_deleted += 1
            record["rollback"] = "primary-destroyed"
        else:
            record["rollback"] = "sacrificial-destroyed"
        record["residue"] = False
        return "confirmed"

    def _create_cell(self) -> str:
        slug = "wr-obj-" + _secrets.token_hex(5)
        canary = "wr-canary-" + _secrets.token_hex(8)
        status, body, _, _ = self._send(
            "write-create-anon", "anon", "POST",
            self.model.base_url + self.resource.collection,
            body=self._payload(self.resource, slug, canary))
        self._observe("anon", "create", "mutation", status, body)
        if status in _DENIED:
            return "refuted"
        if status not in (200, 201, 204):
            return "inconclusive"
        object_id = slug if self.resource.id_field else \
            self._extract(body, self.resource, slug)
        if not object_id and self.resource.list_op:
            lstatus, lbody, _, _ = self._send(
                "write-create-lookup", "owner", "GET",
                self.model.base_url + self.resource.collection)
            if lstatus == 200 and canary in lbody:
                object_id = self._extract(lbody, self.resource, slug)
        if not object_id:
            # Accepted but unverifiable: residue may exist, proof may
            # not be claimed.
            self.residue.append({
                "kind": "object", "resource": self.resource.collection,
                "label": "create-anon", "object_id_sha256": "",
                "reason": "anonymous create accepted but object id "
                          "could not be discovered for read-back/cleanup"})
            return "inconclusive"
        entry = {"label": "create-anon", "owner": "anon",
                 "object_id": object_id, "gone": False}
        self.objects.append(entry)
        self.objects_manufactured += 1
        for actor in ("anon", "owner"):
            _, _, obs = self._read(actor, entry, "create",
                                   "create-readback", canary)
            if obs == "canary":
                return "confirmed"
        if self.resource.list_op:
            # Persistence may only be visible through the collection
            # (anonymous-owned objects often have no item read path).
            status, body, _, _ = self._send(
                "write-create-list-readback", "owner", "GET",
                self.model.base_url + self.resource.collection)
            if self._observe("owner", "create", "list-readback",
                             status, body, canary) == "canary":
                return "confirmed"
        return "inconclusive"

    # -- residue sweep ---------------------------------------------------
    def sweep(self) -> int:
        swept = 0
        for entry in self.objects:
            if entry["gone"]:
                continue
            from .counterfactual_delete import effective_delete_operation
            if effective_delete_operation(self.resource)[0] is None:
                self.residue.append({
                    "kind": "object",
                    "resource": self.resource.collection,
                    "label": entry["label"],
                    "object_id_sha256": _hash(entry["object_id"])[:16],
                    "reason": "no delete operation modelled or "
                              "inferable for this collection"})
                continue
            if self.runner.remaining <= self.cleanup_need():
                self.residue.append({
                    "kind": "object",
                    "resource": self.resource.collection,
                    "label": entry["label"],
                    "object_id_sha256": _hash(entry["object_id"])[:16],
                    "reason": "rollback/cleanup reserve exhausted "
                              "before residue sweep"})
                continue
            status = self._delete_entry(entry, entry["owner"],
                                        "write-residue-sweep")
            swept += 1
            if status not in (200, 201, 202, 204, 404) and \
                    entry["owner"] != "owner" and \
                    self.runner.remaining > self.cleanup_need():
                status = self._delete_entry(entry, "owner",
                                            "write-residue-sweep")
                swept += 1
            if status in (200, 201, 202, 204, 404):
                entry["gone"] = True
                self.cleanup_deleted += 1
                if self.runner.remaining > self.cleanup_need():
                    vstatus, _, _ = self._read(
                        "owner", entry, "delete", "sweep-verify", "")
                    if vstatus not in _GONE and vstatus != 0:
                        entry["gone"] = False
                        self.residue.append({
                            "kind": "object",
                            "resource": self.resource.collection,
                            "label": entry["label"],
                            "object_id_sha256":
                                _hash(entry["object_id"])[:16],
                            "reason": "sweep delete accepted but object "
                                      "still readable by owner"})
            else:
                self.residue.append({
                    "kind": "object",
                    "resource": self.resource.collection,
                    "label": entry["label"],
                    "object_id_sha256": _hash(entry["object_id"])[:16],
                    "reason": f"residue sweep delete -> HTTP {status}"})
        return swept

    # -- finding ---------------------------------------------------------
    def _finding(self, operation: str, actor: str) -> None:
        check_id = WRITE_CHECK_IDS[(operation, actor)]
        titles = {
            "update": "Counterfactual write proof: private disposable "
                      "object mutated by unauthorized identity, "
                      "persistence verified by owner read-back",
            "delete": "Counterfactual write proof: private disposable "
                      "object deleted by unauthorized identity, effect "
                      "verified by owner read-back",
            "create": "Counterfactual write proof: anonymous create "
                      "persisted a private canary object on an "
                      "authenticated resource",
        }
        self.findings.append(Finding(
            severity=Severity.CRITICAL if actor == "anon"
            else Severity.HIGH,
            category="bola", title=titles[operation],
            description=(
                "Auto-discovered counterfactual write experiment over "
                f"{self.resource.collection}: a sacrificial disposable "
                "canary object was manufactured, its pre-state verified "
                "by the owner, and the "
                f"{operation} operation by the {actor} identity was "
                "verified effective by exact-canary/marker owner "
                "read-back under stranger-positive and negative-twin "
                "calibration. Object-level authorization is not "
                "enforced on this write operation."
                + (f" Delete shape: "
                   f"{pricing_shape(self.resource)}."
                   if operation == "delete" else "")),
            evidence=f"resource={self.resource.collection} "
                     f"operation={operation} actor={actor}",
            url=self.model.base_url + self.resource.collection,
            remediation="Enforce object-level authorization on every "
                        "write operation against the authenticated "
                        "principal's ownership/sharing; anonymous "
                        "principals must not create owned objects.",
            confidence="VERIFIED", tier="proof-gated",
            metadata={
                "check_id": check_id, "kind": check_id,
                "classification": "COUNTERFACTUAL_WRITE",
                "proof": {"validator": "counterfactual_write",
                          "operation": operation, "actor": actor,
                          "observations": list(self.observations),
                          "verified_at": _now()},
                "proof_attached": True}))


def run_write_experiments(runner: Any, model: Any, resource: Any,
                          headers_by_label: Dict[str, Dict[str, str]],
                          findings: List[Finding],
                          covered: Optional[Set[str]] = None,
                          cleanup_reserve: int = 0,
                          primaries: Optional[Dict[str, Dict[str, Any]]]
                          = None,
                          reserve_extra: int = 0) -> Dict[str, Any]:
    """Run uncovered write cells; returns the experiment record.

    ``runner`` is the auto lane's gated runner (budget/kill/audit);
    ``covered`` names operations the multi-op engine already proved or
    refuted, which are neither re-run nor re-priced.
    """
    has_stranger = bool(headers_by_label.get("stranger"))
    pricing = price_write_experiments(resource, has_stranger, covered)
    exp: Dict[str, Any] = {
        "name": f"auto:{resource.collection}:write-operations",
        "kind": "write-operations", "resource": resource.collection,
        "outcome": "inconclusive", "tier": "observed", "reason": "",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": [], "cells": [],
        "joint_operations": _write_operations(resource),
        "delete_discovery": pricing["delete"]["discovery"],
        "lifecycle": [],
        "pricing": pricing, "requests_sent": 0,
        "cleanup": {"deleted": 0, "residue": [], "swept": 0},
        "objects_manufactured": 0,
        "rollback": {"reserve": pricing["rollback_reserve"],
                     "restored": 0, "failed": 0},
        "spec": {"method": "POST/PUT/PATCH/DELETE",
                 "primary_object": "owner-private",
                 "objects": [{"label": "owner-private",
                              "url": model.base_url +
                              resource.item_template}]},
        "plan": {"worst_case_requests": pricing["worst_case_requests"],
                 "expected_requests": pricing["expected_requests"],
                 "full_matrix_requests":
                     pricing["full_matrix_requests"]},
        "checked_at": _now()}
    if not pricing["cells"]:
        exp["reason"] = "no uncovered write-operation cells modelled " \
                        "(covered by the multi-operation engine or no " \
                        "authenticated write operation discovered)"
        return exp
    worker = _WriteRunner(runner, model, resource, headers_by_label,
                          findings, cleanup_reserve, primaries=primaries,
                          reserve_extra=reserve_extra)
    start = runner.sent
    skipped_reserve = 0
    try:
        for cell in pricing["cells"]:
            operation, actor = cell["operation"], cell["actor"]
            pending_sweep = 2 * len([o for o in worker.objects
                                     if not o["gone"]])
            # Wave 42 dynamic pricing: primary reuse and already-
            # destroyed primaries shrink the true worst case, so a
            # decisive cell fits the default cap instead of
            # abstaining on a sacrificial-object reserve.
            need = worker.cell_cost(operation) + worker.cleanup_need() \
                + pending_sweep + worker.control_cost(operation,
                                                      has_stranger)
            if operation == "delete":
                # Branch-aware cleanup: worst cases that cannot
                # co-occur must not both reserve.  A confirmed
                # delete pays the list-verify inside cell_cost and
                # the owner primary is gone (no cleanup delete); a
                # refuted delete skips list-verify and pays cleanup
                # instead -- either branch totals cell_cost beside
                # the other reserves, not cell_cost + 1.  Likewise
                # the stranger-positive delete control destroys the
                # stranger primary cleanup_need still counts.
                # Summing both over-reserved by 2 and starved the
                # funded lifecycle cell behind this bundle (Wave 42
                # Juice Cards: 53/58) even at a truthful price.
                if worker._primary("owner") is not None:
                    need -= 1
                if worker.control_cost(operation, has_stranger) \
                        and worker._primary("stranger") is not None:
                    need -= 1
            if runner.remaining < need:
                # Never start a mutation whose rollback/cleanup/sweep
                # reserve does not fit inside the hard budget.
                skipped_reserve += 1
                exp["cells"].append({**cell, "outcome": "inconclusive",
                                     "reason": "rollback reserve does "
                                               "not fit remaining budget"})
                continue
            if not worker._controls_for(operation, has_stranger):
                exp["cells"].append({
                    **cell, "outcome": "inconclusive",
                    "reason": "twin calibration failed: "
                              + worker.control_failures.get(
                                  operation, "stranger-positive or "
                                  "negative twin")
                              + "; oracle abstains (not clean)"})
                continue
            if operation == "update":
                outcome = worker._update_cell(actor)
            elif operation == "delete":
                outcome = worker._delete_cell(actor)
            else:
                outcome = worker._create_cell()
            exp["cells"].append({**cell, "outcome": outcome})
            if outcome == "confirmed":
                worker._finding(operation, actor)
                if actor not in exp["leaked_to"]:
                    exp["leaked_to"].append(actor)
    except Exception as exc:                       # budget/kill stop
        exp["reason"] = f"{exc}; oracle abstains"
    finally:
        try:
            swept = worker.sweep()
        except Exception:
            swept = 0
        exp["cleanup"] = {"deleted": worker.cleanup_deleted,
                          "residue": worker.residue, "swept": swept}
        gone_labels = {o["label"] for o in worker.objects if o["gone"]}
        for record in worker.lifecycle:
            label = record.pop("_label", "")
            if record.get("primary_reused") and \
                    record.get("rollback") in (
                        "primary-destroyed",
                        "primary-retained-for-cleanup"):
                record["residue"] = False
            elif label in gone_labels:
                record["residue"] = False
                if record["rollback"] == "sweep-pending":
                    record["rollback"] = "swept-by-owner"
            else:
                record["residue"] = True
        exp["lifecycle"] = worker.lifecycle
        exp["objects_manufactured"] = worker.objects_manufactured
        exp["observations"] = worker.observations
        exp["controls_satisfied"] = sorted(worker.controls)
        exp["rollback"] = {"reserve": pricing["rollback_reserve"],
                           "restored": worker.rollback_restored,
                           "failed": worker.rollback_failed}
        exp["requests_sent"] = runner.sent - start
    outcomes = [c["outcome"] for c in exp["cells"]]
    if "confirmed" in outcomes:
        exp["outcome"] = "confirmed"
        exp["tier"] = "proof-gated"
        exp["reason"] = ("unauthorized write verified effective by "
                         "exact canary/marker owner read-back under "
                         "twin calibration; sacrificial objects swept, "
                         "residue reported")
    elif outcomes and all(o == "refuted" for o in outcomes):
        exp["outcome"] = "refuted"
        exp["tier"] = "proof-gated"
        exp["reason"] = ("patched twin: every unauthorized write cell "
                         "denied or non-persisting on owner read-back, "
                         "with stranger-positive and negative-twin "
                         "controls calibrated")
    elif not exp["reason"]:
        exp["reason"] = (
            "rollback reserve / hard budget did not cover every write "
            "cell; unrun cells abstain (not clean)"
            if skipped_reserve else
            "write cells inconclusive under twin calibration; oracle "
            "abstains (not clean)")
    return exp
