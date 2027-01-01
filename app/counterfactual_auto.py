"""Counterfactual universe auto-discovery (Waves 9+13, 41-42).

Wave 42 (Juice write cells + Feedbacks FP guard): before any
confirmation, an anonymous-readability guard probes the owner canary
item + collection.  Anon-readable with no declared-private signal
(operation security, visibility field set private, secret-named
canary field) is public-by-design -- the oracle abstains for that
resource instead of confirming a private-object leak (live Juice
Feedbacks shape).  Declared-private contradicted by anon readability
still confirms.  Budget allocation reserves one decisive write cell
(primary-reuse pricing, app.counterfactual_write) ahead of the read
engine; lifecycle/collection run only on leftover budget, so write
cells are tested within the default 24-request cap.

Wave 7/8 priced and executed counterfactual experiments over a universe
the *operator* described in a JSON spec.  That left the flagship lane
dark on a cold scan: bare ``--counterfactual`` had no universe to plan
over.  This module manufactures the universe itself:

1. **Model** -- from a discovered OpenAPI document (JSON or YAML, fetched
   from well-known spec locations when execution is authorised and the
   already-discovered surface is insufficient) and/or the captured
   session / endpoint surface, model operations, auth flows and owned
   object resources (collection create + item read/update/delete, the
   canary-carrier field, client-chosen vs server-assigned ids, visibility
   fields).  Only field *names/types* are retained from captured traffic;
   captured values (secrets, passwords) never enter the model.
2. **Manufacture** -- register two disposable identities (or reuse the
   configured/captured identity_a/identity_b sessions), then create
   canaried disposable objects per resource: owner-private primary,
   stranger-private twin (stranger positive control), a public trap when
   the model has a visibility field, and a nonexistent negative twin.
   Pre-state is verified by owner/stranger read-back before any verdict
   is attempted; unverifiable manufacture abstains.
3. **Experiment** -- the manufactured spec is handed to the existing
   twin-calibrated engines (read, or multi-operation read/write/delete
   when the model supports rollback), which run the identity-swap /
   object-id-swap / negative-twin adaptive probe tree.  Two further
   auto experiments ride along: lifecycle replay (create -> read ->
   owner delete -> post-state reads must deny the canary) and the
   collection invariant (stranger/anonymous list must not contain the
   owner canary).  Outcomes are tiered exactly like the spec engines:
   exact canary + calibrated controls = proof-gated VERIFIED, anything
   weaker is observed/inconclusive, never "clean".

Rails: dry-run plan by default (zero requests, model + priced plan
only).  Execution requires ``--counterfactual-execute`` +
``--authorized`` + an explicit allowlist covering the target host +
active-probe *and* state-changing approval (manufacture mutates) + kill
switch checked before every request.  One hard budget covers *every*
request this lane sends -- spec fetch, registration, login,
manufacture, verification, probes, lifecycle, cleanup -- on top of
the global HTTP budget.  Wave 42 budget economy
(app.counterfactual_budget): ``--counterfactual-budget`` is the base
cap; experiment cells are priced and reserved before manufacture,
identity manufacture reuses the learned session recipe (encoding,
credential shape, hidden-field reuse, register-issued token) with
retries priced against the reserve, and the cap scales to the priced
modelled universe up to ``--counterfactual-budget-ceiling`` (an
operator-set budget stays a hard cap).  Cleanup deletes
manufactured objects when the model has a delete operation; residue
(objects/accounts that cannot be removed) is reported, never hidden.
Canary values, passwords and tokens never enter results, findings,
audit or replay records (hashes and labels only).
"""

from __future__ import annotations

import dataclasses
import json
import re
import secrets as _secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .approvals import ApprovalGate
from .counterfactual import _hash, _identity_headers, _now
from .http_budget import BudgetExceeded, acquire_budget
from .ledger import record_exchange, redact_url
from .live_redteam import TargetAllowlist
from .models import Finding, Severity
from .universal import AuditLog, KillSwitch

AUTO_CHECK_IDS = (
    "counterfactual.deleted_object_still_readable",
    "counterfactual.collection_canary_leak",
    # Wave 15 write-operation cells (app.counterfactual_write).
    "counterfactual.anonymous_create_persisted",
)

_SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs",
               "/api/openapi.json", "/api/swagger.json", "/openapi.yaml",
               "/openapi.yml", "/swagger.yaml", "/api/docs/openapi.json",
               "/.well-known/openapi.json")
_REGISTER_RE = re.compile(
    r"/(?:register|signup|sign-up)(?:\.\w+)?/?$", re.I)
_LOGIN_RE = re.compile(
    r"/(?:login|signin|sign-in|token)(?:\.\w+)?/?$", re.I)
_PROFILE_RE = re.compile(r"/(?:me|profile|whoami)/?$", re.I)
# Paths that must never become owned-object resources or mutation targets.
_DANGEROUS_RE = re.compile(
    r"/(?:password|passwd|reset|delete|admin|debug|createdb|seed|"
    r"logout|oauth|mfa|otp|verify|confirm)(?:/|$)", re.I)
_ACCOUNT_SEGMENTS = {"users", "user", "accounts", "account", "members",
                     "auth", "sessions", "tokens"}
_CANARY_FIELD_RE = re.compile(
    r"secret|private|content|body|description|note|text|message|detail",
    re.I)
_SECRET_FIELD_RE = re.compile(r"secret|private", re.I)
_ID_FIELD_RE = re.compile(r"^(?:id|slug|uuid|name|title|.*_id|.*_title|"
                          r".*_slug|.*_name)$", re.I)
_VISIBILITY_RE = re.compile(
    r"^(?:visibility|is_public|public|is_private|private|shared)$", re.I)
_PROFILE_PARENTS = {"profile", "account", "user", "users", "member",
                    "members", "me"}
_LITERAL_SEGMENTS = {"register", "login", "signup", "signin", "me",
                     "profile", "whoami", "_debug", "debug", "admin",
                     "health", "docs", "openapi.json", "swagger.json"}
_MAX_BODY = 512 * 1024
# Conventional string carriers tried (all at once) when a complete
# create/read/delete resource was discovered without any body fields.
_SYNTH_CANARY_FIELDS = ("secret", "comment", "message", "name",
                        "title", "description", "content", "text",
                        "note", "caption", "fullName",
                        "streetAddress", "city", "state", "country",
                        "address")
_SYNTH_FILLER_FIELDS = ("zipCode", "mobileNum", "phone")


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------

@dataclass
class Field:
    name: str
    type: str = "string"
    required: bool = False
    format: str = ""
    enum: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "type": self.type,
                "required": self.required, "format": self.format,
                "enum": list(self.enum)}


@dataclass
class Operation:
    method: str
    path: str                       # template, {param} placeholders
    body_fields: List[Field] = field(default_factory=list)
    path_params: List[str] = field(default_factory=list)
    security: bool = False
    sources: List[str] = field(default_factory=list)
    content_type: str = "json"

    @property
    def key(self) -> Tuple[str, str]:
        return (self.method.upper(), self.path)

    def to_dict(self) -> Dict[str, Any]:
        return {"method": self.method, "path": self.path,
                "body_fields": [f.to_dict() for f in self.body_fields],
                "path_params": list(self.path_params),
                "security": self.security, "sources": list(self.sources)}


@dataclass
class Resource:
    collection: str
    item_template: str
    id_param: str
    create: Optional[Operation] = None
    read: Optional[Operation] = None
    update: Optional[Operation] = None
    delete: Optional[Operation] = None
    delete_shape: str = ""           # discovered shape, "" = none found
    list_op: Optional[Operation] = None
    canary_field: str = ""
    id_field: str = ""              # client-chosen id field, "" = server
    visibility_field: str = ""
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return bool(self.create and self.read and self.canary_field)

    @property
    def invariants(self) -> List[Dict[str, Any]]:
        inv = [
            {"kind": "public-resource-guard",
             "statement": "anonymous identity must not read the owner "
                          "canary via item or collection unless the "
                          "resource is public by design, in which case "
                          "the oracle abstains and never confirms",
             "operation": f"GET {self.item_template}"},
            {"kind": "identity-swap-read",
             "statement": "stranger/anonymous identity must not read the "
                          "owner-private canary object",
             "operation": f"GET {self.item_template}"},
            {"kind": "object-swap-read",
             "statement": "swapping the object id to the stranger twin / "
                          "nonexistent id must not leak the owner canary; "
                          "owner and stranger each read only their own",
             "operation": f"GET {self.item_template}"},
            {"kind": "negative-twin",
             "statement": "a nonexistent object id is denied and never "
                          "echoes a canary (soft-404 calibration)",
             "operation": f"GET {self.item_template}"},
        ]
        if self.update:
            inv.append({
                "kind": "invariant-write",
                "statement": "stranger/anonymous write to the owner object "
                             "must not persist (owner read-back)",
                "operation": f"{self.update.method} {self.item_template}"})
        from .counterfactual_delete import effective_delete_operation
        delete_op, delete_shape = effective_delete_operation(self)
        if delete_op is not None:
            inv.append({
                "kind": "invariant-delete",
                "statement": "stranger/anonymous delete of the owner "
                             "object must not take effect"
                             + (" (delete operation is an inferred "
                                "REST candidate; twin calibration must "
                                "first prove it exists)"
                                if delete_shape == "inferred-rest"
                                else ""),
                "operation": f"{delete_op.method} {delete_op.path}"})
        if self.delete:
            inv.append({
                "kind": "lifecycle-replay",
                "statement": "after the owner deletes a disposable object, "
                             "pre-state reads succeed and post-state reads "
                             "deny the canary for every actor",
                "operation": f"{self.delete.method} {self.delete.path}"})
        if self.list_op:
            inv.append({
                "kind": "collection-invariant",
                "statement": "stranger/anonymous collection listing must "
                             "not contain the owner-private canary",
                "operation": f"GET {self.collection}"})
        return inv

    def to_dict(self) -> Dict[str, Any]:
        return {
            "collection": self.collection,
            "item_template": self.item_template,
            "id_param": self.id_param,
            "canary_field": self.canary_field,
            "id_field": self.id_field,
            "id_assignment": "client" if self.id_field else "server",
            "visibility_field": self.visibility_field,
            "operations": {
                name: (f"{op.method} {op.path}" if op else "")
                for name, op in (("create", self.create),
                                 ("read", self.read),
                                 ("update", self.update),
                                 ("delete", self.delete),
                                 ("list", self.list_op))},
            "delete_discovery": _delete_discovery(self),
            "score": round(self.score, 2),
            "reasons": list(self.reasons),
            "usable": self.usable,
            "invariants": self.invariants,
        }


@dataclass
class UniverseModel:
    base_url: str
    operations: List[Operation] = field(default_factory=list)
    register: Optional[Operation] = None
    login: Optional[Operation] = None
    profile: Optional[Operation] = None
    resources: List[Resource] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "base_url": redact_url(self.base_url),
            "sources": list(self.sources),
            "auth": {
                "register": (f"{self.register.method} {self.register.path}"
                             if self.register else ""),
                "login": (f"{self.login.method} {self.login.path}"
                          if self.login else ""),
                "profile": (f"{self.profile.method} {self.profile.path}"
                            if self.profile else ""),
            },
            "operations": [op.to_dict() for op in self.operations],
            "resources": [r.to_dict() for r in self.resources],
            "resource_graph": self._graph_dict(),
            "lesson": self._lesson_dict(),
            "identities": [
                {"label": "owner", "role": "owner", "source": "identity_a"},
                {"label": "stranger", "role": "stranger",
                 "source": "identity_b"},
                {"label": "anon", "role": "anonymous",
                 "source": "anonymous"}],
        }


    def _lesson_dict(self) -> Dict[str, Any]:
        try:
            from .counterfactual_lesson import infer_lesson_model
            lesson = infer_lesson_model(self)
        except Exception:
            lesson = None
        return lesson.to_dict() if lesson else {"usable": False}

    def _graph_dict(self) -> Dict[str, Any]:
        try:
            from .counterfactual_multi import infer_resource_graph
            graph = infer_resource_graph(self)
        except Exception:
            graph = None
        return graph.to_dict() if graph else {"usable": False}


def _norm_path(path: str) -> str:
    path = (path or "/").strip()
    if not path.startswith("/"):
        path = "/" + path
    # :param and <param> styles -> {param}
    path = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path)
    path = re.sub(r"<(?:[^:<>]+:)?([A-Za-z_][A-Za-z0-9_]*)>", r"{\1}", path)
    return path.rstrip("/") or "/"


def _path_params(path: str) -> List[str]:
    return re.findall(r"\{([^{}]+)\}", path)


def _merge_operations(ops: Sequence[Operation]) -> List[Operation]:
    merged: Dict[Tuple[str, str], Operation] = {}
    for op in ops:
        op.path = _norm_path(op.path)
        op.method = op.method.upper()
        op.path_params = _path_params(op.path)
        existing = merged.get(op.key)
        if existing is None:
            merged[op.key] = op
            continue
        existing.security = existing.security or op.security
        for src in op.sources:
            if src not in existing.sources:
                existing.sources.append(src)
        by_name = {f.name: f for f in existing.body_fields}
        for fld in op.body_fields:
            cur = by_name.get(fld.name)
            if cur is None:
                existing.body_fields.append(fld)
                by_name[fld.name] = fld
            else:
                cur.required = cur.required or fld.required
                if fld.enum and not cur.enum:
                    cur.enum = fld.enum
                if fld.format and not cur.format:
                    cur.format = fld.format
                if cur.type == "string" and fld.type != "string":
                    cur.type = fld.type
    return sorted(merged.values(), key=lambda o: (o.path, o.method))


def _build_model(base_url: str, ops: Sequence[Operation],
                 sources: Sequence[str]) -> UniverseModel:
    from .counterfactual_recon import infer_profile_item_operations
    inferred = infer_profile_item_operations(
        list(ops),
        lambda method, path, sources: Operation(
            method=method, path=path, sources=list(sources)))
    operations = _merge_operations(list(ops) + inferred)
    if inferred and "inferred-sibling" not in sources:
        sources = list(sources) + ["inferred-sibling"]
    # REST sibling inference: bundle/crawl discovery is lossy per run
    # (live Juice Shop run 3 lost POST /api/Addresss and
    # POST /api/Feedbacks while keeping list/item/delete).  A
    # collection with item operations but no create, or a create +
    # item delete but no item read, gets the missing REST sibling as
    # a labelled hypothesis; manufacture/positive-control calibration
    # abstains if it does not exist.
    _keys = {op.key for op in operations}
    _siblings: List[Operation] = []
    for op in list(operations):
        m = re.fullmatch(r"(.+)/\{([^{}]+)\}", op.path)
        if not m or _DANGEROUS_RE.search(op.path):
            continue
        collection, param = m.group(1), m.group(2)
        seg = [s for s in collection.split("/") if s]
        if not seg or seg[-1].lower() in _ACCOUNT_SEGMENTS:
            continue
        if len(seg) >= 2 and seg[-2].lower() in _ACCOUNT_SEGMENTS \
                and re.fullmatch(r"v\d+", seg[-1], re.I):
            # Versioned account collection (/users/v1): account
            # surface, never an owned-object create sibling.
            continue
        if op.method in ("GET", "PUT", "PATCH", "DELETE") and \
                ("POST", collection) not in _keys and \
                ("GET", collection) in _keys:
            _siblings.append(Operation(
                method="POST", path=collection,
                sources=["inferred-rest-create"]))
            _keys.add(("POST", collection))
        if op.method == "DELETE" and \
                ("GET", op.path) not in _keys and \
                ("POST", collection) in _keys:
            _siblings.append(Operation(
                method="GET", path=op.path,
                sources=["inferred-rest-read"]))
            _keys.add(("GET", op.path))
    if _siblings:
        operations = _merge_operations(operations + _siblings)
        sources = list(sources) + ["inferred-rest"]
    model = UniverseModel(base_url=(base_url or "").rstrip("/"),
                          operations=operations,
                          sources=sorted(set(sources)))
    def _auth_rank(op: Operation) -> Tuple[int, int, str]:
        # App-level auth is shallow and carries credential fields;
        # lesson-local login/register decoys nest under a lesson
        # prefix and must never manufacture the universe identities.
        segments = [seg for seg in op.path.split("/") if seg]
        names = {f.name.lower() for f in op.body_fields}
        quality = 0
        if any("pass" in n for n in names):
            quality += 2
        if names & {"username", "email", "user", "login", "name"}:
            quality += 2
        if any("matching" in n or "confirm" in n or "repeat" in n
               or "agree" in n for n in names):
            quality += 1
        return (len(segments), -quality, op.path)

    registers = [op for op in operations
                 if op.method in ("POST", "PUT")
                 and _REGISTER_RE.search(op.path)]
    logins = [op for op in operations
              if op.method in ("POST", "PUT")
              and _LOGIN_RE.search(op.path)]
    if registers:
        model.register = min(registers, key=_auth_rank)
    if logins:
        model.login = min(logins, key=_auth_rank)
    for op in operations:
        if op.method == "GET" and _PROFILE_RE.search(op.path) \
                and not op.path_params:
            model.profile = model.profile or op
    if model.register is None:
        # Account-collection create carrying a password + identity field
        # is registration even without a /register path (spec-less apps
        # commonly POST /api/<Accounts>).
        for op in operations:
            if op.method != "POST" or op.path_params:
                continue
            segments = [seg for seg in op.path.split("/") if seg]
            names = {f.name.lower() for f in op.body_fields}
            if segments and segments[-1].lower() in _ACCOUNT_SEGMENTS \
                    and any("pass" in n for n in names) \
                    and names & {"email", "username", "user", "login",
                                 "name"}:
                model.register = op
                break
    if model.register is None and model.login is not None:
        # JS-bundle-derived operations carry no body fields at all
        # (live Juice Shop: POST /api/Users + POST /rest/user/login,
        # both fieldless), so the credential-field test above can
        # never fire and the universe abstains.  An account-collection
        # create beside a modelled login is registration by shape;
        # the auth payload builder already defaults email/username/
        # password, and a wrong guess simply fails manufacture --
        # the twin oracle abstains, never confirms.
        for op in operations:
            if op.method != "POST" or op.path_params or op.body_fields:
                continue
            segments = [seg for seg in op.path.split("/") if seg]
            if segments and segments[-1].lower() in _ACCOUNT_SEGMENTS:
                op.sources = sorted(set(op.sources)
                                    | {"synthesized-register"})
                model.register = op
                break
    model.resources = _build_resources(operations)
    return model


def _build_resources(operations: List[Operation]) -> List[Resource]:
    by_key = {op.key: op for op in operations}
    resources: List[Resource] = []
    for create in operations:
        if create.method != "POST" or create.path_params:
            continue
        collection = create.path
        segments = [s for s in collection.split("/") if s]
        if not segments or _DANGEROUS_RE.search(collection):
            continue
        if _REGISTER_RE.search(collection) or _LOGIN_RE.search(collection):
            continue
        if segments[-1].lower() in _ACCOUNT_SEGMENTS:
            continue
        if len(segments) >= 2 \
                and segments[-2].lower() in _ACCOUNT_SEGMENTS \
                and re.fullmatch(r"v\d+", segments[-1], re.I):
            continue
        # Item operations: collection + /{param} exactly.
        item_ops: Dict[str, Operation] = {}
        id_param = ""
        for op in operations:
            if not op.path.startswith(collection + "/"):
                continue
            rest = op.path[len(collection) + 1:]
            m = re.fullmatch(r"\{([^{}]+)\}", rest)
            if not m:
                continue
            if _DANGEROUS_RE.search(op.path):
                continue
            id_param = id_param or m.group(1)
            if m.group(1) != id_param:
                continue
            item_ops.setdefault(op.method, op)
        read = item_ops.get("GET")
        if read is None:
            continue
        update = item_ops.get("PUT") or item_ops.get("PATCH")
        # Delete binds by shape, not only exact REST: action-suffix /
        # action-prefix / body-id operations discovered from OpenAPI,
        # JS, catalog forms or captured traffic all count; a
        # collection-wide delete with no id binding never does.
        from .counterfactual_delete import find_delete_operation
        delete, delete_shape = find_delete_operation(
            operations, collection, id_param)
        list_op = by_key.get(("GET", collection))
        fields = create.body_fields
        synthesized = False
        if not fields and (delete or list_op):
            # Fieldless JS-derived create (live Juice Shop
            # /api/Addresss, /api/BasketItems): no discovered string
            # field can carry the canary, so every resource was
            # unusable and the oracle abstained despite a complete
            # create/read/delete shape.  Synthesize conventional
            # carrier + filler fields; unknown fields are ignored by
            # typical CRUD APIs, every candidate carries the canary,
            # and the positive control (owner read-back must contain
            # it) abstains if the guess is wrong.
            fields = [Field(name=n, format="canary-candidate")
                      for n in _SYNTH_CANARY_FIELDS] + \
                     [Field(name=n, type="integer", required=True)
                      for n in _SYNTH_FILLER_FIELDS] + \
                     [Field(name="rating", type="integer",
                            required=True)]
            # A descriptive item param ({book_title}) is strong
            # evidence the create schema requires that exact field
            # as the client-chosen id; the generic carrier guess
            # alone 400s on such schemas (live VAmPI Wave 42:
            # book_title + secret required, neither was sent).
            # Bare {id}/{uuid} stays server-assigned: no field.
            if id_param and id_param.lower() not in (
                    "id", "uuid", "guid") and (
                    "_" in id_param
                    or re.search(r"title|slug|name", id_param, re.I)):
                fields = [f for f in fields if f.name != id_param]
                fields.insert(0, Field(name=id_param, required=True))
            create.body_fields = fields
            create.sources = sorted(set(create.sources)
                                    | {"synthesized-fields"})
            synthesized = True
        canary_field = _pick_canary_field(fields)
        id_field = _pick_id_field(fields, id_param)
        visibility_field = next(
            (f.name for f in fields if _VISIBILITY_RE.match(f.name)), "")
        score, reasons = 0.0, []
        if canary_field and synthesized:
            score += 1.0
            reasons.append("synthesized canary carrier candidates "
                           "(fieldless create; positive control "
                           "calibrates or abstains)")
        elif canary_field:
            score += 3.0
            reasons.append(f"canary carrier field {canary_field!r}")
            if _SECRET_FIELD_RE.search(canary_field):
                score += 2.0
                reasons.append("secret-named field: private by construction")
        else:
            reasons.append("no string field can carry a canary")
        if read.security or create.security:
            score += 2.0
            reasons.append("operations declare authentication")
        if id_field:
            score += 1.0
            reasons.append(f"client-chosen id field {id_field!r}")
        if update:
            score += 1.0
            reasons.append("update operation modelled")
        if delete:
            score += 1.0
            reasons.append(
                f"delete operation modelled ({delete_shape}: "
                f"{delete.method} {delete.path}; lifecycle/cleanup)")
        elif canary_field:
            reasons.append(
                "no delete operation discovered; inferred REST "
                "candidate DELETE " + f"{collection}/{{{id_param}}}"
                " will be twin-calibrated on sacrificial objects")
        if list_op:
            score += 0.5
            reasons.append("collection list modelled")
        if visibility_field:
            score += 0.5
            reasons.append(f"visibility field {visibility_field!r} "
                           "(public trap manufacturable)")
        resources.append(Resource(
            collection=collection,
            item_template=f"{collection}/{{{id_param}}}",
            id_param=id_param, create=create, read=read, update=update,
            delete=delete, delete_shape=delete_shape,
            list_op=list_op, canary_field=canary_field,
            id_field=id_field, visibility_field=visibility_field,
            score=score, reasons=reasons))
    resources.sort(key=lambda r: (-r.score, r.collection))
    return resources


def _delete_discovery(resource: Resource) -> Dict[str, Any]:
    from .counterfactual_delete import delete_discovery
    return delete_discovery(resource)


_NON_CANARY_RE = re.compile(
    r"^(?:quantity|qty|count|amount|units|rating|price|total|.*Id|.*_id)$",
    re.I)


def _pick_canary_field(fields: Sequence[Field]) -> str:
    strings = [f for f in fields if f.type in ("string", "")
               and not _NON_CANARY_RE.match(f.name)]
    for fld in strings:
        if _SECRET_FIELD_RE.search(fld.name):
            return fld.name
    for fld in strings:
        if _CANARY_FIELD_RE.search(fld.name) and \
                not _ID_FIELD_RE.match(fld.name):
            return fld.name
    for fld in strings:
        low = fld.name.lower()
        if low in ("password", "email", "username", "url", "uri") or \
                _ID_FIELD_RE.match(fld.name) or _VISIBILITY_RE.match(fld.name):
            continue
        return fld.name
    return ""


def _pick_id_field(fields: Sequence[Field], id_param: str) -> str:
    names = [f.name for f in fields]
    if id_param in names:
        return id_param
    # book_title field for {book_title} handled above; title/name for {id}
    # is a display field, not necessarily the id -- only trust it when the
    # param itself is title/slug/name-shaped.
    if re.search(r"title|slug|name", id_param, re.I):
        for cand in ("title", "name", "slug"):
            if cand in names:
                return cand
    return ""


# ---------------------------------------------------------------------------
# OpenAPI modelling (JSON dict / YAML text)
# ---------------------------------------------------------------------------

def _resolve_ref(doc: Any, node: Any, depth: int = 0) -> Any:
    if depth > 6 or not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        cur: Any = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(cur, dict) or part not in cur:
                return {}
            cur = cur[part]
        return _resolve_ref(doc, cur, depth + 1)
    return node


def _schema_fields(doc: Any, schema: Any, depth: int = 0) -> List[Field]:
    schema = _resolve_ref(doc, schema)
    if depth > 4 or not isinstance(schema, dict):
        return []
    fields: List[Field] = []
    required = {str(r) for r in schema.get("required") or []}
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, raw in props.items():
            sub = _resolve_ref(doc, raw)
            if not isinstance(sub, dict):
                sub = {}
            enum = tuple(str(e) for e in sub.get("enum") or [])
            fields.append(Field(
                name=str(name), type=str(sub.get("type") or "string"),
                required=str(name) in required,
                format=str(sub.get("format") or ""), enum=enum))
    for comb in ("allOf", "oneOf", "anyOf"):
        for entry in schema.get(comb) or []:
            for fld in _schema_fields(doc, entry, depth + 1):
                if fld.name not in {f.name for f in fields}:
                    fields.append(fld)
    return fields


def _ops_from_openapi_doc(doc: Dict[str, Any]) -> List[Operation]:
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return []
    prefix = ""
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and \
            isinstance(servers[0], dict):
        srv = str(servers[0].get("url") or "").strip()
        if srv.startswith("/"):
            prefix = srv.rstrip("/")
        elif srv.startswith(("http://", "https://")):
            prefix = urllib.parse.urlsplit(srv).path.rstrip("/")
    if isinstance(doc.get("basePath"), str):
        prefix = doc["basePath"].rstrip("/")
    global_security = bool(doc.get("security"))
    ops: List[Operation] = []
    for raw_path, item in paths.items():
        if not isinstance(raw_path, str) or not raw_path.startswith("/") \
                or raw_path.startswith("//") or ".." in raw_path.split("/"):
            continue
        item = _resolve_ref(doc, item)
        if not isinstance(item, dict):
            continue
        path = raw_path
        if prefix and prefix != "/" and not path.startswith(prefix + "/") \
                and path != prefix:
            path = prefix + path
        shared_params = item.get("parameters") or []
        for method in ("get", "post", "put", "patch", "delete", "head"):
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            fields: List[Field] = []
            body = _resolve_ref(doc, op.get("requestBody") or {})
            content = body.get("content") if isinstance(body, dict) else None
            if isinstance(content, dict):
                for media in content.values():
                    if isinstance(media, dict):
                        fields.extend(_schema_fields(
                            doc, media.get("schema") or {}))
                        break
            for param in list(shared_params) + list(op.get("parameters")
                                                    or []):
                param = _resolve_ref(doc, param)
                if not isinstance(param, dict):
                    continue
                if str(param.get("in") or "").lower() == "body":
                    fields.extend(_schema_fields(
                        doc, param.get("schema") or {}))
            seen = set()
            uniq = []
            for fld in fields:
                if fld.name not in seen:
                    seen.add(fld.name)
                    uniq.append(fld)
            ops.append(Operation(
                method=method.upper(), path=path, body_fields=uniq,
                security=bool(op.get("security")) or global_security,
                sources=["openapi"]))
    return ops


def _ops_from_openapi_yaml(text: str) -> List[Operation]:
    """Bounded indentation parser: paths/methods/security/body fields.

    Only what the universe model needs -- operation inventory, whether
    security is declared, path parameters, and requestBody property
    names/types/enums/required.  Response schemas are ignored.
    """
    lines: List[Tuple[int, str]] = []
    for raw in (text or "").splitlines()[:20000]:
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        lines.append((len(raw) - len(raw.lstrip(" ")), raw.strip()))
    ops: List[Operation] = []
    in_paths = False
    paths_indent = 0
    cur_path = ""
    path_indent: Optional[int] = None
    cur: Optional[Operation] = None
    method_indent: Optional[int] = None
    section = ""
    section_indent = 0
    props_indent: Optional[int] = None
    required_indent: Optional[int] = None
    last_field: Optional[Field] = None
    prefix = ""

    def flush() -> None:
        nonlocal cur
        if cur is not None and cur_path:
            path = cur_path
            if prefix and not path.startswith(prefix + "/") \
                    and path != prefix:
                path = prefix + path
            cur.path = path
            ops.append(cur)
        cur = None

    for indent, stripped in lines:
        if not in_paths:
            m = re.match(r"^-\s*url:\s*['\"]?([^'\"\s]+)", stripped)
            if m and m.group(1).startswith("/") and not prefix:
                prefix = m.group(1).rstrip("/")
            if re.match(r"^paths\s*:\s*$", stripped):
                in_paths, paths_indent = True, indent
            continue
        if indent <= paths_indent:
            flush()
            break
        m_path = re.match(r"^['\"]?(/[^'\":\s]*)['\"]?\s*:\s*$", stripped)
        if m_path and (path_indent is None or indent == path_indent) \
                and ".." not in m_path.group(1).split("/"):
            flush()
            path_indent = indent
            cur_path = m_path.group(1)
            method_indent = None
            section = ""
            continue
        if not cur_path or path_indent is None or indent <= path_indent:
            continue
        m_method = re.match(
            r"^(get|post|put|patch|delete|head)\s*:\s*$", stripped, re.I)
        if m_method and (method_indent is None or indent == method_indent):
            flush()
            method_indent = indent
            cur = Operation(method=m_method.group(1).upper(), path=cur_path,
                            sources=["openapi"])
            section = ""
            props_indent = required_indent = None
            last_field = None
            continue
        if cur is None or method_indent is None or indent <= method_indent:
            continue
        # Section keys sit one level under the method.
        m_key = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$", stripped)
        if indent == method_indent + 2 and m_key:
            section = m_key.group(1)
            section_indent = indent
            props_indent = required_indent = None
            last_field = None
            if section == "security":
                cur.security = True
            continue
        if section == "security":
            cur.security = True
            continue
        if section == "parameters":
            m_name = re.match(r"^-\s*name:\s*['\"]?([A-Za-z0-9_-]+)",
                              stripped)
            if m_name:
                last_field = Field(name=m_name.group(1))
            continue
        if section != "requestBody":
            continue
        if stripped == "properties:" and props_indent is None:
            props_indent = indent
            required_indent = None
            continue
        if stripped == "required:":
            required_indent = indent
            continue
        if required_indent is not None and indent > required_indent:
            m_req = re.match(r"^-\s*['\"]?([A-Za-z0-9_-]+)", stripped)
            if m_req:
                for fld in cur.body_fields:
                    if fld.name == m_req.group(1):
                        fld.required = True
                continue
        if props_indent is not None:
            if indent == props_indent + 2:
                m_field = re.match(r"^['\"]?([A-Za-z0-9_-]+)['\"]?\s*:\s*$",
                                   stripped)
                if m_field:
                    last_field = Field(name=m_field.group(1))
                    if last_field.name not in \
                            {f.name for f in cur.body_fields}:
                        cur.body_fields.append(last_field)
                    continue
            if last_field is not None and indent >= props_indent + 4:
                m_type = re.match(r"^type:\s*['\"]?([a-z]+)", stripped)
                if m_type:
                    last_field.type = m_type.group(1)
                m_fmt = re.match(r"^format:\s*['\"]?([A-Za-z0-9_-]+)",
                                 stripped)
                if m_fmt:
                    last_field.format = m_fmt.group(1)
                m_enum = re.match(r"^enum:\s*\[(.*)\]\s*$", stripped)
                if m_enum:
                    last_field.enum = tuple(
                        e.strip().strip("'\"") for e in
                        m_enum.group(1).split(",") if e.strip())
    flush()
    return ops


def model_from_openapi(doc: Any, base_url: str,
                       source: str = "openapi") -> UniverseModel:
    """Model a universe from an OpenAPI dict or JSON/YAML text."""
    ops: List[Operation] = []
    if isinstance(doc, str):
        text = doc.strip()
        if text.startswith("{"):
            try:
                doc = json.loads(text)
            except ValueError:
                doc = {}
        else:
            ops = _ops_from_openapi_yaml(text)
            doc = {}
    if isinstance(doc, dict) and doc:
        ops = _ops_from_openapi_doc(doc)
    for op in ops:
        op.sources = [source]
    return _build_model(base_url, ops, [source] if ops else [])


# ---------------------------------------------------------------------------
# Captured-session / endpoint-surface modelling
# ---------------------------------------------------------------------------

def _body_field_names(post_data: str) -> Tuple[List[str], Dict[str, Any]]:
    """Field names (and transient values for id-param naming) from a body.

    Values are returned only so the caller can match a concrete path
    segment to its field name; they are never stored in the model.
    """
    text = (post_data or "").strip()
    if not text:
        return [], {}
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            return [], {}
        if isinstance(data, dict):
            return [str(k) for k in data.keys()], data
        return [], {}
    parsed = urllib.parse.parse_qs(text)
    return list(parsed.keys()), {k: v[0] for k, v in parsed.items() if v}


def _strip_context(path: str, base_path: str) -> str:
    """Finding URLs are absolute; operation paths are relative to
    the modelled base (which may carry a servlet context path).
    Strip the context exactly once so requests never double it."""
    base_path = (base_path or "").rstrip("/")
    if base_path and (path == base_path
                      or path.startswith(base_path + "/")):
        return path[len(base_path):] or "/"
    return path


def _surface_operations(recon: Any, base_url: str) -> List[Operation]:
    ops: List[Operation] = []
    base_parts = urllib.parse.urlsplit(base_url)
    base_netloc = base_parts.netloc.lower()
    base_path = base_parts.path or ""
    # Endpoint findings (OpenAPI ingestion / crawl / JS extraction).
    for sr in getattr(recon, "scan_results", []) or []:
        for finding in getattr(sr, "findings", []) or []:
            if getattr(finding, "category", "") not in ("endpoints",
                                                        "paths"):
                continue
            meta = finding.metadata if isinstance(
                getattr(finding, "metadata", None), dict) else {}
            if meta.get("type") == "graphql_operation":
                continue
            url = getattr(finding, "url", "") or meta.get("full_url", "")
            if not url:
                continue
            parts = urllib.parse.urlsplit(url)
            if parts.netloc and base_netloc and \
                    parts.netloc.lower() != base_netloc:
                continue
            path = _strip_context(_norm_path(parts.path or "/"),
                                  base_path)
            method = str(meta.get("method", "GET") or "GET").upper()
            params = [p for p in (meta.get("params") or [])
                      if isinstance(p, str)]
            # Real spa_catalog emissions carry forms[] (action/method/
            # fields) on catalog-entry/content findings whose own
            # params are empty; consume the forms as operations too.
            for form in meta.get("forms") or []:
                if not isinstance(form, dict) or not form.get("action"):
                    continue
                fparts = urllib.parse.urlsplit(str(form["action"]))
                if fparts.netloc and base_netloc and \
                        fparts.netloc.lower() != base_netloc:
                    continue
                fpath = _strip_context(
                    _norm_path(fparts.path or "/"), base_path)
                from .counterfactual_delete import template_delete_path
                fpath = template_delete_path(fpath)
                ffields = [str(fld["name"]) for fld in
                           form.get("fields") or []
                           if isinstance(fld, dict) and fld.get("name")
                           and fld.get("type") not in
                           ("submit", "button", "reset", "image", "file")]
                ops.append(Operation(
                    method=str(form.get("method") or "POST").upper(),
                    path=fpath,
                    body_fields=[Field(name=n) for n in ffields],
                    sources=["spa-catalog"], content_type="form"))
                if fpath == path and not params:
                    params = ffields
            # Concrete item ids from crawl/JS/catalog findings
            # (/profile/12345) template to the item route; the twin
            # oracle calibrates the hypothesis, wrong shapes abstain.
            if method in ("GET", "PUT", "PATCH", "DELETE"):
                parent, _, seg = path.rpartition("/")
                parent_seg = parent.rsplit("/", 1)[-1].lower()
                if parent and seg and "{" not in seg and (
                        (seg.isdigit() and (len(seg) >= 3 or
                                            parent_seg in
                                            _PROFILE_PARENTS))
                        or re.fullmatch(r"[0-9a-fA-F-]{16,}", seg)
                        and "-" in seg):
                    param = "userId" if parent_seg in \
                        _PROFILE_PARENTS else "id"
                    path = f"{parent}/{{{param}}}"
            from .counterfactual_delete import template_delete_path
            path = template_delete_path(path)
            path_params = set(_path_params(path))
            body_fields = [Field(name=p) for p in params
                           if p not in path_params] \
                if method in ("POST", "PUT", "PATCH") else []
            source = "openapi" if "openapi" in str(
                meta.get("param_source", "")) else (
                "spa-catalog" if any(k in meta for k in
                                     ("catalog_service", "catalog_entry",
                                      "catalog_form", "catalog_link",
                                      "client_api_call"))
                else "endpoints")
            content_type = str(meta.get("content_type", "") or "")
            if content_type not in ("form", "json"):
                # Servlet/script endpoints and agree/matching-password
                # registration shapes are form-encoded even when the
                # discovery metadata omitted the encoding.
                lowered = {p.lower() for p in params}
                if re.search(r"\.(?:mvc|php|asp|aspx|jsp)$", path, re.I) \
                        or any("agree" in p or "matching" in p
                               for p in lowered):
                    content_type = "form"
                else:
                    content_type = "json"
            ops.append(Operation(
                method=method, path=path, body_fields=body_fields,
                sources=[source], content_type=content_type))
    # Captured session requests.
    rip = getattr(recon, "rip_report", None)
    captured = getattr(rip, "captured_requests", None) or \
        getattr(recon, "captured_requests", None) or []
    concrete: List[Tuple[str, str, List[str], Dict[str, Any]]] = []
    for req in captured:
        if not isinstance(req, dict) or not req.get("url"):
            continue
        parts = urllib.parse.urlsplit(str(req["url"]))
        if parts.netloc and base_netloc and \
                parts.netloc.lower() != base_netloc:
            continue
        method = str(req.get("method") or "GET").upper()
        names, values = _body_field_names(str(req.get("post_data") or ""))
        concrete.append((method, _strip_context(
            _norm_path(parts.path or "/"), base_path), names, values))
    ops.extend(_template_concrete(concrete, ops))
    return ops


def _template_concrete(
        concrete: List[Tuple[str, str, List[str], Dict[str, Any]]],
        known_ops: List[Operation]) -> List[Operation]:
    """Turn concrete captured URLs into item templates where justified.

    A concrete ``GET /api/notes/mine`` becomes ``/api/notes/{title}`` only
    when a create operation on the parent collection exists (captured or
    already known) or two distinct ids share the shape -- and the segment
    is not a literal sub-path.  The id parameter is named after the body
    field whose captured value equals the segment (value itself dropped).
    """
    collections = {op.path for op in known_ops if op.method == "POST"}
    collections |= {path for method, path, _, _ in concrete
                    if method == "POST" and "{" not in path}
    create_values: Dict[str, Dict[str, Any]] = {}
    for method, path, names, values in concrete:
        if method == "POST":
            create_values.setdefault(path, {}).update(values)
    shapes: Dict[Tuple[str, str], set] = {}
    for method, path, _, _ in concrete:
        parent, _, seg = path.rpartition("/")
        if parent and seg and seg.lower() not in _LITERAL_SEGMENTS:
            shapes.setdefault((method, parent), set()).add(seg)
    out: List[Operation] = []
    for method, path, names, values in concrete:
        if "{" in path:
            out.append(Operation(
                method=method, path=path,
                body_fields=[Field(name=n) for n in names]
                if method in ("POST", "PUT", "PATCH") else [],
                sources=["captured"]))
            continue
        parent, _, seg = path.rpartition("/")
        from .counterfactual_delete import template_delete_path
        templated = template_delete_path(path)
        if templated == path and parent and seg and \
                seg.lower() not in _LITERAL_SEGMENTS and \
                (parent in collections or
                 len(shapes.get((method, parent), ())) >= 2) and \
                method in ("GET", "PUT", "PATCH", "DELETE"):
            param = "id"
            for field_name, value in create_values.get(parent, {}).items():
                if str(value) == seg:
                    param = field_name
                    break
            templated = f"{parent}/{{{param}}}"
        out.append(Operation(
            method=method, path=templated,
            body_fields=[Field(name=n) for n in names]
            if method in ("POST", "PUT", "PATCH") else [],
            sources=["captured"]))
    return out


def model_from_surface(recon: Any, settings: Any) -> UniverseModel:
    base = str(getattr(settings, "url", "") or
               getattr(recon, "url", "") or "")
    ops = _surface_operations(recon, base)
    sources = sorted({s for op in ops for s in op.sources})
    return _build_model(base, ops, sources)


def discover_universe(recon: Any, settings: Any,
                      openapi_doc: Any = None) -> UniverseModel:
    """Merge every already-discovered source into one universe model.

    Pure/offline: no requests.  An explicitly supplied OpenAPI document
    (dict or JSON/YAML text) is merged over the endpoint/captured
    surface, preferring its field types/enums/security declarations.
    """
    base = str(getattr(settings, "url", "") or
               getattr(recon, "url", "") or "")
    ops = _surface_operations(recon, base)
    if openapi_doc is not None:
        doc_model = model_from_openapi(openapi_doc, base)
        ops.extend(doc_model.operations)
    sources = sorted({s for op in ops for s in op.sources})
    return _build_model(base, ops, sources)


# ---------------------------------------------------------------------------
# Execution: manufacture + experiments behind rails, one hard budget
# ---------------------------------------------------------------------------

class _BudgetExhausted(Exception):
    pass


class _Runner:
    """Counts and gates every request the auto lane sends."""

    def __init__(self, settings: Any, transport: Optional[Callable],
                 budget: int, audit: AuditLog, kill: KillSwitch) -> None:
        self.settings = settings
        self.transport = transport or _default_transport(settings)
        self.budget = max(0, int(budget or 0))
        self.sent = 0
        self.audit = audit
        self.kill = kill
        self.by_purpose: Dict[str, int] = {}

    @property
    def remaining(self) -> int:
        return max(0, self.budget - self.sent)

    def send(self, purpose: str, actor: str, method: str, url: str,
             headers: Optional[Dict[str, str]] = None,
             body: Optional[Dict[str, Any]] = None,
             content_type: str = "json",
             ) -> Tuple[int, str, Dict[str, str], str]:
        """One gated request.  Raises _BudgetExhausted before sending."""
        if self.kill.engaged:
            raise _BudgetExhausted("kill switch engaged")
        if self.sent >= self.budget:
            raise _BudgetExhausted(
                f"counterfactual hard budget exhausted ({self.budget})")
        try:
            acquire_budget("counterfactual-auto", settings=self.settings)
        except BudgetExceeded as exc:
            raise _BudgetExhausted(
                f"hard HTTP budget exhausted: {exc.reason}") from exc
        if body is None:
            raw_body = ""
        elif content_type == "form":
            raw_body = urllib.parse.urlencode(
                {k: v for k, v in body.items() if v is not None})
        else:
            raw_body = json.dumps(body)
        probe = {"actor": actor, "object": purpose, "method": method,
                 "url": url, "expected": "", "cell": purpose,
                 "content_type": content_type, "body": raw_body}
        started = time.perf_counter()
        try:
            raw = self.transport(probe, dict(headers or {}))
        except Exception as exc:                       # transport failure
            raw = (0, "", str(exc)[:200])
        if isinstance(raw, dict):
            status = int(raw.get("status", 0) or 0)
            resp_body = str(raw.get("body", "") or "")
            error = str(raw.get("error", "") or "")
            resp_headers = {str(k).lower(): str(v) for k, v in
                            (raw.get("headers") or {}).items()}
        else:
            status, resp_body, error = int(raw[0]), str(raw[1]), str(raw[2])
            resp_headers = {}
        self.sent += 1
        self.by_purpose[purpose] = self.by_purpose.get(purpose, 0) + 1
        record_exchange(
            method=method, url=url, status=status,
            source="counterfactual-auto", request_headers=headers or {},
            response_body=resp_body,
            elapsed_ms=(time.perf_counter() - started) * 1000, error=error)
        self.audit.record(f"counterfactual-auto:{purpose}",
                          mode="counterfactual", target=redact_url(url),
                          decision=str(status),
                          detail=f"actor={actor} method={method}")
        return status, resp_body, resp_headers, error

    def engine_transport(self, probe: Dict[str, Any],
                         headers: Dict[str, str]) -> Tuple[int, str, str]:
        """Transport adapter for the spec engines (same budget/kill)."""
        purpose = f"probe:{probe.get('cell', 'test')}"
        try:
            status, body, _, error = self.send(
                purpose, str(probe.get("actor", "")), probe["method"],
                probe["url"], headers,
                body=json.loads(probe["body"]) if probe.get("body") else None)
        except _BudgetExhausted as exc:
            return 0, "", str(exc)
        return status, body, error


def _default_transport(settings: Any) -> Callable:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def transport(probe: Dict[str, Any],
                  headers: Dict[str, str]) -> Dict[str, Any]:
        req_headers = {"User-Agent": getattr(settings, "user_agent", "")
                       or "WebRipper-Counterfactual/1.0",
                       "Accept": "*/*"}
        req_headers.update(headers)
        body = probe.get("body") or ""
        if body:
            req_headers.setdefault(
                "Content-Type",
                "application/x-www-form-urlencoded"
                if probe.get("content_type") == "form"
                else "application/json")
        if getattr(settings, "custom_headers", None):
            for key, value in settings.custom_headers.items():
                req_headers.setdefault(key, value)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None

        proxy = getattr(settings, "proxy", "") or ""
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx), _NoRedirect(),
            urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy} if proxy else {}))
        req = urllib.request.Request(
            probe["url"], headers=req_headers, method=probe["method"],
            data=body.encode("utf-8") if body else None)
        timeout = float(getattr(settings, "timeout", 10) or 10)
        delay = float(getattr(settings, "delay", 0.0) or 0.0)
        if delay > 0:
            time.sleep(delay)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return {"status": resp.status,
                        "body": resp.read(_MAX_BODY).decode("utf-8",
                                                            "ignore"),
                        "headers": dict(resp.headers), "error": ""}
        except urllib.error.HTTPError as exc:
            try:
                payload = exc.read(_MAX_BODY).decode("utf-8", "ignore")
            except Exception:
                payload = ""
            return {"status": exc.code, "body": payload,
                    "headers": dict(exc.headers or {}), "error": ""}
        except Exception as exc:
            return {"status": 0, "body": "", "headers": {},
                    "error": str(exc)[:200]}

    return transport


def _fill_value(fld: Field, slug: str, canary: str) -> Any:
    low = fld.name.lower()
    if fld.type == "integer":
        # Phone/mobile validators commonly enforce a minimum length
        # (live Juice Shop Addresss: mobileNum min failed on 1).
        return 1234567890 if ("mobile" in low or "phone" in low) else 1
    if fld.type == "number":
        return 1.0
    if fld.type == "boolean":
        return False
    if fld.type == "array":
        return []
    if fld.type == "object":
        return {}
    if fld.enum:
        return fld.enum[0]
    if "email" in low or fld.format == "email":
        return f"{slug}@example.invalid"
    if fld.format == "date-time":
        return "2026-01-01T00:00:00Z"
    if fld.format == "date":
        return "2026-01-01"
    if fld.format == "uuid":
        return "00000000-0000-4000-8000-" + _secrets.token_hex(6)
    if "url" in low or "uri" in low:
        return "https://example.invalid/" + slug
    return slug


def _object_payload(resource: Resource, slug: str, canary: str,
                    visibility: str = "private") -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    for fld in (resource.create.body_fields if resource.create else []):
        if fld.name == resource.canary_field \
                or fld.format == "canary-candidate":
            payload[fld.name] = canary
        elif fld.name == resource.id_field:
            payload[fld.name] = slug
        elif fld.name == resource.visibility_field:
            if fld.type == "boolean":
                payload[fld.name] = visibility == "public" \
                    if "public" in fld.name.lower() else \
                    visibility != "public"
            elif fld.enum:
                payload[fld.name] = visibility if visibility in fld.enum \
                    else fld.enum[0]
            else:
                payload[fld.name] = visibility
        elif fld.required or _ID_FIELD_RE.match(fld.name):
            payload[fld.name] = _fill_value(fld, slug, canary)
    payload.setdefault(resource.canary_field, canary)
    if resource.id_field:
        payload.setdefault(resource.id_field, slug)
    return payload


def _extract_object_id(body: str, resource: Resource,
                       slug: str) -> str:
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return ""
    wanted = [resource.id_param, "id", "slug", "uuid",
              f"{resource.collection.rstrip('/').rsplit('/', 1)[-1]}_id",
              "title", "name"]
    stack = [data]
    found: Dict[str, str] = {}
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, value in cur.items():
                if isinstance(value, (str, int)) and \
                        str(key).lower() in {w.lower() for w in wanted}:
                    found.setdefault(str(key).lower(), str(value))
            stack.extend(v for v in cur.values()
                         if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    for key in wanted:
        if found.get(key.lower()):
            return found[key.lower()]
    return ""


def _new_identity_credentials() -> Tuple[str, str, str]:
    suffix = _secrets.token_hex(5)
    username = f"webripper_{suffix}"
    return username, "Wr-" + _secrets.token_urlsafe(14) + "!9", \
        f"{username}@example.invalid"


def _auth_payload(fields: Sequence[Field], username: str, password: str,
                  email: str) -> Dict[str, Any]:
    from .scanners.auth_flow import _auth_payload as fill
    return fill([f.name for f in fields], username, password, email)


def _lesson(model: UniverseModel):
    try:
        from .counterfactual_lesson import infer_lesson_model
        return infer_lesson_model(model)
    except Exception:
        return None


def _planned_experiments(model: UniverseModel,
                         max_resources: int) -> List[Dict[str, Any]]:
    planned = []
    lesson = _lesson(model)
    if lesson is not None:
        from .counterfactual_lesson import price_lesson_experiment
        pricing = price_lesson_experiment(lesson)
        planned.append({
            "name": f"auto:lesson:{lesson.profile_template}",
            "kind": "lesson-profile", "resource": lesson.profile_template,
            "outcome": "planned", "tier": "simulated",
            "reason": "dry-run plan only; execution requires "
                      "--counterfactual-execute + --authorized + "
                      "allowlist + active-probe and state-changing "
                      "approval",
            "leaked_to": [], "observations": [], "replay": [],
            "controls_satisfied": [], "requests_sent": 0,
            "lesson": lesson.to_dict(), "pricing": pricing,
            "spec": {"method": "GET",
                     "primary_object": "owner-profile",
                     "objects": [{"label": "owner-profile",
                                  "url": model.base_url +
                                  lesson.profile_template}]},
            "plan": {"worst_case_requests":
                     pricing["worst_case_requests"],
                     "expected_requests":
                     pricing["expected_requests"]},
            "checked_at": _now()})
    try:
        from .counterfactual_multi import (infer_resource_graph,
                                           price_multi_resource)
        graph = infer_resource_graph(model)
    except Exception:
        graph = None
    if graph is not None and graph.usable:
        pricing = price_multi_resource(graph)
        planned.append({
            "name": f"auto:multi:{graph.child_collection}",
            "kind": "multi-resource", "resource": graph.child_collection,
            "outcome": "planned", "tier": "simulated",
            "reason": "dry-run plan only; execution requires "
                      "--counterfactual-execute + --authorized + "
                      "allowlist + active-probe and state-changing "
                      "approval",
            "leaked_to": [], "observations": [], "replay": [],
            "controls_satisfied": [], "requests_sent": 0,
            "graph": graph.to_dict(), "pricing": pricing,
            "spec": {"method": "GET",
                     "primary_object": "owner-container",
                     "objects": [{"label": "owner-container",
                                  "url": model.base_url +
                                  graph.container_template}]},
            "plan": {"worst_case_requests":
                     pricing["joint_worst_case_requests"],
                     "expected_requests":
                     pricing["joint_expected_requests"]},
            "checked_at": _now()})
    for resource in [r for r in model.resources if r.usable][:max_resources]:
        from .counterfactual_write import plan_write_experiment
        # Wave 42: write cells cover update/delete (primary reuse);
        # the multi-op engine no longer runs in the auto lane.
        covered = set()
        planned.append(plan_write_experiment(
            model, resource, has_stranger=True, covered=covered))
        for inv in resource.invariants:
            planned.append({
                "name": f"auto:{resource.collection}:{inv['kind']}",
                "kind": inv["kind"], "resource": resource.collection,
                "operation": inv["operation"],
                "statement": inv["statement"],
                "outcome": "planned", "tier": "simulated",
                "reason": "dry-run plan only; execution requires "
                          "--counterfactual-execute + --authorized + "
                          "allowlist + active-probe and state-changing "
                          "approval",
                "leaked_to": [], "observations": [], "replay": [],
                "controls_satisfied": [], "requests_sent": 0,
                "spec": {
                    "method": "GET", "primary_object": "owner-private",
                    "objects": [{"label": "owner-private",
                                 "url": model.base_url +
                                 resource.item_template}]},
                "plan": {"worst_case_requests": 6,
                         "expected_requests": 4},
                "checked_at": _now()})
    return planned


def _estimate_requests(model: UniverseModel, max_resources: int,
                       identities_to_manufacture: int) -> int:
    # register + login; form auth adds hidden-field page GETs
    per_identity = 4 if (model.register is not None
                         and model.register.content_type == "form") else 2
    total = identities_to_manufacture * per_identity
    lesson = _lesson(model)
    if lesson is not None:
        # lesson-profile tree; seeded fallback (priming + lesson
        # login + capped neighbour search + controls) prices higher
        total += 33 if lesson.lesson_login_path else 8
    for resource in [r for r in model.resources if r.usable][:max_resources]:
        total += 6                                  # create x2-3 + verify
        total += 2                                  # public guard probes
        total += 6                                  # decisive probe tree
        from .counterfactual_write import price_write_experiments
        # Primary-reuse write cells: decisive stranger cell +
        # controls ~8 expected, not the sacrificial worst case.
        total += min(8, int(round(price_write_experiments(
            resource, has_stranger=True)["expected_requests"])))
        if resource.delete:
            total += 4                              # lifecycle replay
        if resource.list_op:
            total += 2                              # collection invariant
        total += 3                                  # cleanup (effective
        # delete: discovered shape or inferred REST candidate)
    return total


def _resource_cells(resource: Resource,
                    has_stranger: bool = True) -> List[Dict[str, Any]]:
    """Priced experiment cells for one resource (Wave 42).

    The identity-swap read cell is mandatory and prices manufacture
    + pre-state verify + public-resource guard + probe tree +
    cleanup together, so reserving it reserves the whole decisive
    verdict.  Route pricing matches execution: the joint
    multi-operation tree prices at its full probe cost only where
    its exact-REST client-id delete can rollback-recreate (the
    shape it genuinely covers); elsewhere the read-only decisive
    tree prices at ~5 probes and the write cell prices one
    decisive primary-reuse bundle (controls + first stranger cell),
    with further actors and collection/lifecycle as leftovers.
    ``decisive_price`` is the cheapest decisive read verdict
    (read-only tree), what identity manufacture must reserve even
    when the joint tree does not fit."""
    from .counterfactual_budget import CELL_VALUES
    from .counterfactual_write import price_write_experiments
    objects = 2 + (1 if resource.visibility_field else 0)
    verify = objects - (1 if resource.visibility_field else 0)
    guard = 1 + (1 if resource.list_op else 0)
    multiop_eligible = bool(resource.delete and resource.id_field
                            and resource.delete_shape == "exact-rest")
    if multiop_eligible:
        engine = 6 + 10 * (1 + (1 if resource.update else 0))
    else:
        engine = 5
    # A lone uncovered delete control destroys the stranger primary,
    # so its cleanup delete is already paid for.
    cleanup = objects - 1 if (resource.delete and not resource.update
                              and not multiop_eligible
                              and has_stranger) else objects
    cells = [{
        "name": f"auto:{resource.collection}",
        "kind": "identity-swap-read", "resource": resource.collection,
        "price": objects + verify + guard + engine + cleanup,
        "decisive_price": objects + verify + guard + 5 + cleanup,
        "value": CELL_VALUES["identity-swap-read"], "mandatory": True}]
    if resource.list_op:
        # Stranger list + owner positive control.  The anonymous
        # list is not repaid here: the public-resource guard already
        # listed the collection anonymously against the same intact
        # owner canary, and the collection cell reuses that
        # observation (Wave 43: paying it twice per resource was
        # half of why the last lifecycle cell starved at 53/58).
        cells.append({
            "name": f"auto:{resource.collection}:collection-invariant",
            "kind": "collection-invariant",
            "resource": resource.collection, "price": 2,
            "value": CELL_VALUES["collection-invariant"],
            "mandatory": False})
    covered = ({"update"} if multiop_eligible and resource.update
               else set()) | ({"delete"} if multiop_eligible else set())
    write_cells = price_write_experiments(
        resource, has_stranger=has_stranger,
        covered=covered)["cells"]
    if write_cells:
        first_op = write_cells[0]["operation"]
        # Primary-reuse bundle as executed: twin controls (3 with a
        # stranger primary) + BOTH actor cells (stranger and anon,
        # 2 each: mutation attempt + owner read-back).  Pricing
        # only the first actor cell underfunded the universe by 1
        # per resource -- live Juice write bundles spent 7 against
        # a price of 6, and the unpriced anon cell ate the funded
        # Cards lifecycle cell (Wave 42: 53/58, abstained).  A
        # confirmed delete pays list-verify instead of the owner
        # cleanup already priced in the read cell, so 7 is also
        # the branch-worst total beside that cleanup.
        decisive = (3 if has_stranger else 0) + \
            {"update": 4, "delete": 4, "create": 6}[first_op]
        cells.append({
            "name": f"auto:{resource.collection}:write-operations",
            "kind": "write-operations", "resource": resource.collection,
            "price": decisive, "decisive_price": decisive,
            "value": CELL_VALUES["write-operations"],
            "mandatory": False})
    if resource.delete:
        cells.append({
            "name": f"auto:{resource.collection}:lifecycle-replay",
            "kind": "lifecycle-replay", "resource": resource.collection,
            "price": 6, "value": CELL_VALUES["lifecycle-replay"],
            "mandatory": False})
    return cells


def _select_candidates(model: UniverseModel, graph: Any, lesson: Any,
                       max_resources: int) -> List[Resource]:
    """Resources to manufacture, pricing-aware when truncated.

    Synthesized-field / inferred-sibling resources are a fallback
    for fieldless surfaces (Juice Shop): they must never preempt or
    consume budget beside a lesson profile, a multi-resource graph,
    or a real-field resource, whose shapes are modelled from
    evidence rather than convention.  When more candidates than
    ``max_resources`` remain, the highest value-density resources
    (priced cells) are selected; execution keeps model order."""
    def _synthesized(r: Resource) -> bool:
        srcs = set(r.create.sources if r.create else [])
        return bool(srcs & {"synthesized-fields",
                            "inferred-rest-create"})
    graph_collections = set()
    if graph is not None:
        graph_collections = {graph.child_collection,
                             graph.catalog_collection,
                             graph.container_collection}
    candidates = [r for r in model.resources
                  if r.usable and r.collection not in graph_collections]
    if lesson is not None or graph is not None or \
            any(not _synthesized(r) for r in candidates):
        candidates = [r for r in candidates if not _synthesized(r)]
    if len(candidates) > max_resources:
        def density(r: Resource) -> float:
            cells = _resource_cells(r)
            return sum(c["value"] for c in cells) / \
                max(1, sum(c["price"] for c in cells))
        ranked = sorted(candidates, key=density, reverse=True)
        chosen = {id(r) for r in ranked[:max_resources]}
        candidates = [r for r in candidates if id(r) in chosen]
    return candidates


def _cell_plan(model: UniverseModel, candidates: List[Resource],
               graph: Any, lesson: Any,
               has_stranger: bool = True) -> List[Dict[str, Any]]:
    """Every priced cell for the modelled universe, plan order."""
    import math

    from .counterfactual_budget import CELL_VALUES
    cells: List[Dict[str, Any]] = []
    if graph is not None:
        from .counterfactual_multi import price_multi_resource
        price = price_multi_resource(graph)["joint_expected_requests"]
        cells.append({
            "name": f"auto:multi:{graph.child_collection}",
            "kind": "multi-resource", "resource": graph.child_collection,
            "price": int(math.ceil(price)) if price else 12,
            "value": CELL_VALUES["multi-resource"], "mandatory": True})
    if lesson is not None:
        from .counterfactual_lesson import price_lesson_experiment
        pricing = price_lesson_experiment(lesson)
        seeded = pricing.get("seeded_lesson") or {}
        if seeded.get("decisive"):
            # Execution falls back to the seeded route whenever
            # manufactured pre-state is unverifiable (live WebGoat
            # shape), so the mandatory cell reserves that route's
            # worst case -- priming + lesson login + bounded
            # neighbour search + controls.  Pricing the ~7-request
            # identity-swap tree expectation "funded" a cell that
            # starved at 24/24 (Wave 42 integration).
            price = seeded["worst_case_requests"]
        else:
            price = pricing.get("worst_case_requests") or \
                pricing.get("expected_requests")
        price = int(math.ceil(price)) if price else 8
        cells.append({
            "name": f"auto:lesson:{lesson.profile_template}",
            "kind": "lesson-profile",
            "resource": lesson.profile_template,
            "price": price, "decisive_price": price,
            "value": CELL_VALUES["lesson-profile"], "mandatory": True})
    for resource in candidates:
        cells.extend(_resource_cells(resource, has_stranger))
    return cells


def _headers_to_settings_fields(headers: Dict[str, str]) -> Tuple[str, str]:
    cookie = headers.get("Cookie", "")
    auth = headers.get("Authorization", "")
    token = auth.removeprefix("Bearer ").strip() if auth else ""
    return cookie, token


def _spec_dict(model: UniverseModel, resource: Resource,
               objects: List[Dict[str, Any]], has_stranger: bool,
               multiop: bool) -> Dict[str, Any]:
    identities = [{"label": "owner", "role": "owner",
                   "source": "identity_a"}]
    if has_stranger:
        identities.append({"label": "stranger", "role": "stranger",
                           "source": "identity_b"})
    identities.append({"label": "anon", "role": "anonymous",
                       "source": "anonymous"})
    item_url = model.base_url + resource.item_template.replace(
        "{" + resource.id_param + "}", "{object_id}")
    spec: Dict[str, Any] = {
        "name": f"auto:{resource.collection}",
        "identities": identities, "objects": objects,
        "primary_object": "owner-private",
    }
    if not multiop:
        spec["operation"] = {"method": "GET", "url_template": item_url}
        return spec

    def body_template(marker: str) -> str:
        fields = (resource.update.body_fields if resource.update else []) \
            or (resource.create.body_fields if resource.create else [])
        payload: Dict[str, Any] = {}
        for fld in fields:
            if fld.name == resource.canary_field \
                    or fld.format == "canary-candidate":
                payload[fld.name] = marker
            elif fld.name == resource.id_field:
                payload[fld.name] = "{object_id}"
            elif fld.name == resource.visibility_field:
                payload[fld.name] = "private" if fld.type != "boolean" \
                    else False
            elif fld.required:
                payload[fld.name] = _fill_value(fld, "wr-object", marker)
        payload.setdefault(resource.canary_field, marker)
        return json.dumps(payload)

    operations: List[Dict[str, Any]] = [{
        "name": "read", "kind": "read", "method": "GET",
        "url_template": item_url}]
    if resource.update:
        operations.append({
            "name": "update", "kind": "write",
            "method": resource.update.method, "url_template": item_url,
            "body_template": body_template("{write_marker}"),
            "restore_body_template": body_template("{canary}"),
            "verify_operation": "read"})
    if resource.delete:
        # Rollback must *recreate* a deleted object.  A PUT/PATCH update
        # operation usually cannot (it 404s on a missing object, which
        # would leave the primary destroyed and poison every later
        # probe), so only a client-chosen id -- recreatable through the
        # collection create with the same id -- earns a delete operation.
        # Server-assigned-id resources keep the lifecycle-replay
        # experiment instead of a stranger-delete probe.
        if resource.id_field and resource.delete_shape == "exact-rest":
            restore_payload = _object_payload(
                resource, "{object_id}", "{canary}")
            restore = {
                "method": "POST",
                "url_template": model.base_url + resource.collection +
                                "?wr_restore={object_id}",
                "body_template": json.dumps(restore_payload)}
        else:
            restore = None
        if restore is not None:
            # The multi-op engine's delete kind is exact REST only;
            # action/body-id shapes are proven by the sacrificial
            # write cells instead (no rollback-recreate needed).
            operations.append({
                "name": "remove", "kind": "delete", "method": "DELETE",
                "url_template": item_url, "restore": restore,
                "verify_operation": "read"})
    spec["operations"] = operations
    return spec


def run_counterfactual_auto(recon: Any, settings: Any,
                            approval_gate: Any = None,
                            transport: Optional[Callable] = None,
                            openapi_doc: Any = None) -> Dict[str, Any]:
    """Plan (dry-run default) or execute auto-discovered experiments."""
    from .counterfactual import Identity

    model = discover_universe(recon, settings, openapi_doc=openapi_doc)
    max_resources = max(1, int(getattr(
        settings, "counterfactual_max_resources", 2) or 2))
    # Wave 42 budget economy: the operator budget is the base cap.
    # Cells are priced/reserved before manufacture and the effective
    # cap scales to the priced universe up to the hard ceiling; a
    # sub-default base is an operator tightening (hard cap).
    from .counterfactual_budget import (
        HARD_CEILING, adaptive_cap, allocate_cells,
        identity_attempt_prices, manufacture_allowance)
    base_budget = int(getattr(settings, "counterfactual_budget", 24)
                      or 0)
    budget_ceiling = int(getattr(
        settings, "counterfactual_budget_ceiling", HARD_CEILING)
        or HARD_CEILING)
    budget = base_budget
    budget_plan: Dict[str, Any] = {
        "base": base_budget, "ceiling": budget_ceiling,
        "effective": base_budget, "priced_need": 0,
        "identity_expected_requests": 0, "mandatory_reserve": 0,
        "manufacture": [], "identity_recipe": {}}
    allocation: List[Dict[str, Any]] = []
    candidates: List[Resource] = []
    execute = bool(getattr(settings, "counterfactual_execute", False))
    audit = AuditLog(path=getattr(settings, "audit_log_path", "") or "")
    kill = KillSwitch(path=getattr(settings, "kill_switch_file", "") or "",
                      engaged=bool(getattr(settings, "kill_switch", False)))
    owner_headers = _identity_headers(
        settings, Identity("owner", "owner", "identity_a"))
    stranger_headers = _identity_headers(
        settings, Identity("stranger", "stranger", "identity_b"))
    to_manufacture = (0 if owner_headers else 1) + \
        (0 if stranger_headers else 1)
    estimated = _estimate_requests(model, max_resources, to_manufacture)
    live_recon = bool(getattr(settings, "counterfactual_live_recon", True))

    def _sufficient(m) -> bool:
        try:
            from .counterfactual_multi import infer_resource_graph
            graph = infer_resource_graph(m)
            graph_ok = graph is not None and graph.usable
        except Exception:
            graph_ok = False
        universe = bool([r for r in m.resources if r.usable]
                        or graph_ok or _lesson(m) is not None)
        identities = bool((m.register and m.login)
                          or (owner_headers and stranger_headers))
        return universe and identities

    def _delete_sufficient(m) -> bool:
        # Recon may early-stop only once a delete operation is
        # discovered for a usable resource (or the universe shape --
        # lesson/graph -- has no owned-object delete cell).  Read
        # sufficiency alone no longer stops the walk: the delete op
        # may live in the spec/catalog phases not yet visited.
        try:
            from .counterfactual_multi import infer_resource_graph
            graph = infer_resource_graph(m)
            if graph is not None and graph.usable:
                return True
        except Exception:
            pass
        if _lesson(m) is not None:
            return True
        return any(r.usable and r.delete is not None
                   for r in m.resources)

    def _graph_lesson(m):
        try:
            from .counterfactual_multi import infer_resource_graph
            g = infer_resource_graph(m)
        except Exception:
            g = None
        return (g if g is not None and g.usable else None), _lesson(m)

    def _price_universe(sent: int, identities_remaining: int) -> None:
        """Price cells, allocate, and scale the cap (Wave 42).

        Runs before any manufacture (and again after live recon
        models the universe): mandatory decisive cells reserve
        first, optional cells fund by value density, and the
        effective cap is the priced need clamped to the ceiling."""
        nonlocal budget, allocation, candidates
        graph_now, lesson_now = _graph_lesson(model)
        candidates = _select_candidates(model, graph_now, lesson_now,
                                       max_resources)
        cells = _cell_plan(model, candidates, graph_now, lesson_now,
                           has_stranger=True)
        encoding = "form" if (model.register is not None
                              and model.register.content_type
                              == "form") else "json"
        prices = identity_attempt_prices(encoding)
        if model.register and model.login and identities_remaining:
            # First identity pays discovery (failed attempt +
            # compact retry); later identities reuse the learned
            # recipe.  Once a recipe is learned every remaining
            # identity prices at the recipe rate.
            if budget_plan["identity_recipe"]:
                identity_expected = identities_remaining * \
                    prices["recipe"]
            else:
                identity_expected = prices["discovery"] + \
                    (identities_remaining - 1) * prices["recipe"]
        else:
            identity_expected = 0
        priced_need = sent + identity_expected + \
            sum(c["price"] for c in cells)
        if not cells:
            priced_need = max(priced_need, estimated)
        # Scaling rescues decisive verdicts, it does not fund every
        # optional cell: when the decisive bundle (mandatory cells
        # at full route price + one prioritised write cell per
        # resource) fits the base budget, the cap stays at the base
        # and collection/lifecycle run as leftovers inside it (the
        # Juice default-24 shape).  When it cannot fit -- many
        # modelled resources, a priced multi-op tree, form-auth
        # manufacture beside decisive cells -- the cap scales to
        # the full priced universe under the ceiling.
        decisive_need = sent + identity_expected + sum(
            c["price"] for c in cells if c["mandatory"]) + sum(
            c.get("decisive_price", c["price"]) for c in cells
            if c["kind"] == "write-operations")
        cap_need = priced_need if (not cells
                                   or decisive_need > base_budget) \
            else base_budget
        budget = adaptive_cap(
            base_budget, cap_need, budget_ceiling,
            explicit=bool(getattr(
                settings, "counterfactual_budget_explicit", False)))
        allocation = allocate_cells(
            cells, available=budget - sent - identity_expected)
        budget_plan.update({
            "effective": budget, "priced_need": priced_need,
            "decisive_need": decisive_need,
            "identity_expected_requests": identity_expected,
            "mandatory_reserve": sum(
                c.get("decisive_price", c["price"])
                for c in allocation
                if c["mandatory"] and c["funded"])})

    from .counterfactual_recon import price_live_recon
    recon_stats: Dict[str, Any] = {
        "live": False, "sufficient": _sufficient(model), "requests": 0,
        "by_phase": {}, "operations_discovered": 0,
        "catalog_entries": 0, "content_fetched": 0, "js_fetched": 0,
        "spec_paths_tried": 0, "identity_manufactured": False,
        "pricing": price_live_recon(base_budget),
        "reason": ("captured surface already sufficient; live recon "
                   "not needed" if _sufficient(model) else
                   "live recon planned on execution" if live_recon else
                   "live recon disabled"),
    }
    if live_recon and not recon_stats["sufficient"]:
        estimated += recon_stats["pricing"]["expected_requests"]
    _price_universe(sent=0, identities_remaining=to_manufacture)

    def finish(experiments: List[Dict[str, Any]],
               findings: List[Finding], requests_sent: int,
               extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for exp in experiments:
            counts[exp.get("outcome", "inconclusive")] = \
                counts.get(exp.get("outcome", "inconclusive"), 0) + 1
        summary: Dict[str, Any] = {
            "mode": "auto", "execute": execute,
            "experiments": len(experiments), "outcomes": counts,
            "requests_sent": requests_sent, "budget": budget,
            "budget_base": base_budget,
            "budget_ceiling": budget_ceiling,
            "budget_plan": budget_plan,
            "estimated_requests": estimated,
            "findings": len(findings), "error": "",
            "resources_modelled": len([r for r in model.resources
                                       if r.usable]),
            "identities_manufactured": 0, "objects_manufactured": 0,
            "cleanup": {"deleted": 0, "residue": []},
            "allocation": allocation, "recon": recon_stats,
        }
        if extra:
            summary.update(extra)
        return {"summary": summary, "experiments": experiments,
                "model": model.to_dict(), "audit": audit.to_dict(),
                "findings": findings}

    usable = [r for r in model.resources if r.usable]
    if not execute:
        planned = _planned_experiments(model, max_resources)
        if not planned:
            planned = [{
                "name": "auto:discovery", "kind": "discovery",
                "resource": "", "outcome": "inconclusive",
                "tier": "observed",
                "reason": "no owned-object resource modelled from the "
                          "discovered OpenAPI/captured surface (need a "
                          "collection create + item read + canary-carrier "
                          "field); execution would run live recon "
                          "(shell/JS/catalog/content/OpenAPI, early-"
                          "stopped) inside the same budget+rails first"
                          if live_recon else
                          "no owned-object resource modelled from the "
                          "discovered OpenAPI/captured surface and live "
                          "recon is disabled",
                "leaked_to": [], "observations": [], "replay": [],
                "controls_satisfied": [], "requests_sent": 0,
                "spec": {}, "plan": {},
                "pricing": {"recon": recon_stats["pricing"]},
                "checked_at": _now()}]
        audit.record("counterfactual-auto:plan", mode="counterfactual",
                     target=redact_url(model.base_url), decision="planned",
                     detail=f"resources={len(usable)} "
                            f"estimated={estimated} budget={budget}")
        return finish(planned, [], 0)

    # -- rails: fail closed, zero requests on any denial ------------------
    allowlist = TargetAllowlist.parse(
        getattr(settings, "live_allowlist", "") or
        getattr(settings, "scope_hosts", "") or "")
    denial = ""
    if kill.engaged:
        denial = "kill switch engaged"
    elif not getattr(settings, "authorized", False):
        denial = "counterfactual auto-discovery execution requires " \
                 "--authorized"
    elif not model.base_url:
        denial = "no target URL for counterfactual auto-discovery"
    elif not allowlist:
        denial = "explicit target allowlist required " \
                 "(--live-allowlist or --scope-hosts)"
    elif not allowlist.matches_host(model.base_url):
        denial = "target host not in allowlist"
    elif budget <= 0:
        denial = "counterfactual request budget exhausted"
    gate = approval_gate or ApprovalGate(
        getattr(settings, "approval_policy", "") or None,
        decider=getattr(settings, "approval_decider", "operator"))
    if not denial and not gate.check("counterfactual", "active-probe"):
        denial = "active-probe approval gate denied"
    if not denial and not gate.check("counterfactual_auto",
                                     "state-changing"):
        denial = "state-changing approval gate denied (manufacturing " \
                 "disposable accounts/objects mutates target state)"
    if denial:
        experiments = _planned_experiments(model, max_resources) or [{
            "name": "auto:discovery", "kind": "discovery", "resource": "",
            "spec": {}, "plan": {}, "leaked_to": [], "observations": [],
            "replay": [], "controls_satisfied": [], "requests_sent": 0,
            "checked_at": _now()}]
        for exp in experiments:
            exp["outcome"] = "denied"
            exp["tier"] = "observed"
            exp["reason"] = denial
        audit.record("counterfactual-auto:execute", mode="counterfactual",
                     target=redact_url(model.base_url), decision="denied",
                     detail=denial)
        return finish(experiments, [], 0)

    # Live recon runs against the base cap (its own cap is half
    # the base); the effective cap is applied once the universe
    # is modelled and priced, before experiment manufacture.
    runner = _Runner(settings, transport,
                     budget if _sufficient(model) else base_budget,
                     audit, kill)
    findings: List[Finding] = []
    experiments: List[Dict[str, Any]] = []
    identities_manufactured = 0
    objects_manufactured = 0
    cleanup_deleted = 0
    residue: List[Dict[str, Any]] = []

    def inconclusive(name: str, kind: str, resource: str,
                     reason: str) -> Dict[str, Any]:
        return {"name": name, "kind": kind, "resource": resource,
                "outcome": "inconclusive", "tier": "observed",
                "reason": reason, "leaked_to": [], "observations": [],
                "replay": [], "controls_satisfied": [],
                "requests_sent": 0, "spec": {}, "plan": {},
                "checked_at": _now()}

    def _graph(m=None):
        try:
            from .counterfactual_multi import infer_resource_graph
            g = infer_resource_graph(m or model)
        except Exception:
            g = None
        return g if g is not None and g.usable else None

    from .scanners.auth_flow import extract_token

    def manufacture_identity(label: str, use_model=None,
                             reserve: int = 8):
        """Manufacture one disposable identity, budget-economised.

        Wave 42: retries are priced against ``reserve`` (the funded
        decisive cells reserved before manufacture) -- one cheapest
        attempt is always funded, further attempts spend only
        headroom above the reserve, so manufacture can never again
        burn the whole budget (WebGoat Wave 41: 24/24).  The first
        successful session recipe (encoding, compact credentials,
        hidden-field reuse, register-issued token) is learned and
        reused for the next identity instead of repaying discovery;
        a register response carrying a token skips login entirely,
        and form login first reuses the register page's hidden
        fields + cookie instead of paying a login-page GET."""
        nonlocal identities_manufactured
        m = use_model or model
        if not (m.register and m.login):
            return {}, ""
        modelled = m.register.content_type or "json"
        if modelled not in ("form", "json"):
            modelled = "json"
        alternate = "json" if modelled == "form" else "form"
        attempts = [(modelled, False), (modelled, True),
                    (alternate, True)]
        recipe = budget_plan["identity_recipe"]
        if recipe:
            learned = (recipe["encoding"], recipe["compact"])
            attempts = [learned] + [a for a in attempts
                                    if a != learned]
        min_attempt = identity_attempt_prices(modelled)["min"]
        allowance = manufacture_allowance(runner.remaining, reserve,
                                          min_attempt)
        start_sent = runner.sent
        record = {"label": label, "allowance": allowance,
                  "reserve": reserve, "spent": 0, "outcome": "failed"}
        budget_plan["manufacture"].append(record)

        def allowance_left() -> int:
            return allowance - (runner.sent - start_sent)

        def attempt_min(encoding: str) -> int:
            price = identity_attempt_prices(encoding)["min"]
            if recipe and encoding == recipe.get("encoding"):
                if recipe.get("register_token"):
                    return 1
                if encoding == "form" and                         recipe.get("hidden_field_reuse") is False:
                    return 4
            return price

        def hidden_fields(path: str, cookie: str):
            if allowance_left() < 1:
                # Allowance enforcement covers auth-page GETs too:
                # manufacture never spends the decisive reserve.
                return {}, cookie
            headers = {"Cookie": cookie} if cookie else {}
            try:
                status, body, resp_headers, _ = runner.send(
                    "auth-form", label, "GET",
                    m.base_url + path, headers)
            except _BudgetExhausted:
                return {}, cookie
            new_cookie = resp_headers.get(
                "set-cookie", "").split(";")[0].strip()
            if "=" in new_cookie:
                cookie = new_cookie
            hidden: Dict[str, Any] = {}
            if status == 200 and "<form" in body.lower():
                for tag in re.findall(r"<input[^>]*>", body, re.I):
                    if not re.search(r'type\s*=\s*["\']?hidden',
                                     tag, re.I):
                        continue
                    name = re.search(r'name\s*=\s*["\']([^"\']+)',
                                     tag, re.I)
                    value = re.search(r'value\s*=\s*["\']([^"\']*)',
                                      tag, re.I)
                    if name:
                        hidden[name.group(1)] = \
                            value.group(1) if value else ""
            return hidden, cookie

        def try_login(encoding, username, password, email,
                      hidden, cookie):
            """One login POST; (headers, body, cookie) or None."""
            if allowance_left() < 1:
                return None
            payload = _auth_payload(m.login.body_fields, username,
                                    password, email)
            for key, value in hidden.items():
                payload.setdefault(key, value)
            headers = {"Cookie": cookie} if cookie else {}
            try:
                status, body, resp_headers, _ = runner.send(
                    "login", label, m.login.method,
                    m.base_url + m.login.path, headers,
                    body=payload, content_type=encoding)
            except _BudgetExhausted:
                return None
            new_cookie = resp_headers.get(
                "set-cookie", "").split(";")[0].strip()
            if "=" in new_cookie:
                cookie = new_cookie
            if status not in (200, 201, 301, 302, 303):
                return None
            location = resp_headers.get("location", "")
            if status in (301, 302, 303) and _LOGIN_RE.search(
                    urllib.parse.urlsplit(location).path or ""):
                # Redirect back to the login page (possibly with
                # a fresh anonymous session cookie) is a failed
                # login, never a manufactured identity.
                return None
            if status == 200 and encoding == "form" and \
                    "<form" in body.lower() and \
                    "password" in body.lower():
                # Login form re-rendered with 200: failed login.
                return None
            token = extract_token(body)
            if token:
                return {"Authorization": f"Bearer {token}"}, body, cookie
            if "=" in cookie:
                return {"Cookie": cookie}, body, cookie
            return None

        try:
            for encoding, compact in attempts:
                if allowance_left() < attempt_min(encoding):
                    break
                if compact:
                    username = "wr" + _secrets.token_hex(4)
                    password = "Wr9!" + _secrets.token_hex(3)
                    email = f"{username}@example.invalid"
                else:
                    username, password, email = \
                        _new_identity_credentials()
                cookie = ""
                hidden: Dict[str, Any] = {}
                reg_payload = _auth_payload(
                    m.register.body_fields, username, password, email)
                if encoding == "form":
                    hidden, cookie = hidden_fields(
                        m.register.path, cookie)
                    for key, value in hidden.items():
                        reg_payload.setdefault(key, value)
                    reg_payload.setdefault("agree", "agree")
                    reg_payload.setdefault("terms", "on")
                if allowance_left() < 1:
                    break
                headers = {"Cookie": cookie} if cookie else {}
                try:
                    status, reg_body, resp_headers, _ = runner.send(
                        "register", label, m.register.method,
                        m.base_url + m.register.path, headers,
                        body=reg_payload, content_type=encoding)
                except _BudgetExhausted:
                    break
                new_cookie = resp_headers.get(
                    "set-cookie", "").split(";")[0].strip()
                if "=" in new_cookie:
                    cookie = new_cookie
                location = resp_headers.get("location", "")
                if status not in (200, 201, 204, 301, 302, 303) or \
                        "error" in location.lower():
                    continue
                token = extract_token(reg_body)
                if token:
                    # Register issued a session token: login would
                    # repay a request for the same session.
                    identities_manufactured += 1
                    residue.append({"kind": "account", "label": label,
                                    "username_sha256":
                                        _hash(username)[:16]})
                    recipe.update({"encoding": encoding,
                                   "compact": compact,
                                   "register_token": True,
                                   "hidden_field_reuse":
                                       recipe.get("hidden_field_reuse")})
                    record["outcome"] = "manufactured"
                    return {"Authorization": f"Bearer {token}"}, reg_body
                result = None
                hidden_reuse = None
                if encoding == "form" and not (
                        recipe
                        and recipe.get("hidden_field_reuse") is False
                        and encoding == recipe.get("encoding")):
                    result = try_login(encoding, username, password,
                                       email, hidden, cookie)
                    hidden_reuse = result is not None
                    if result is None and allowance_left() >= 2:
                        # Hidden-field reuse rejected (rotated CSRF
                        # / distinct login form): pay the classic
                        # login-page GET + POST once, and remember
                        # not to retry reuse for the next identity.
                        login_hidden, cookie = hidden_fields(
                            m.login.path, cookie)
                        result = try_login(encoding, username,
                                           password, email,
                                           login_hidden, cookie)
                else:
                    if encoding == "form" and allowance_left() >= 2:
                        # Login-page GET + login POST must both fit
                        # the allowance; with one request left, spend
                        # it on the login POST itself.
                        hidden, cookie = hidden_fields(
                            m.login.path, cookie)
                    result = try_login(encoding, username, password,
                                       email, hidden, cookie)
                    hidden_reuse = False if encoding == "form" else None
                if result is None:
                    continue
                headers_out, body, _cookie = result
                identities_manufactured += 1
                residue.append({"kind": "account", "label": label,
                                "username_sha256":
                                    _hash(username)[:16]})
                recipe.update({"encoding": encoding,
                               "compact": compact,
                               "register_token": False,
                               "hidden_field_reuse": hidden_reuse})
                record["outcome"] = "manufactured"
                return headers_out, body
            return {}, ""
        finally:
            record["spent"] = runner.sent - start_sent


    try:
        # -- live recon when the captured surface cannot build a
        # universe: walk shell/JS/catalog/content/OpenAPI inside the
        # same rails+budget, early-stopped, recon identity reused.
        recon_owner_body = ""
        if not _sufficient(model) and live_recon:
            from .counterfactual_recon import discover_live_surface
            result_recon = discover_live_surface(
                runner, model.base_url, list(model.operations),
                build_model=lambda ops: _build_model(
                    model.base_url, ops,
                    sorted({src for op in ops for src in op.sources})),
                is_sufficient=_sufficient,
                is_delete_sufficient=_delete_sufficient,
                manufacture_owner=lambda m: manufacture_identity(
                    "owner", use_model=m),
                owner_headers=owner_headers, budget=base_budget)
            recon_stats.update(result_recon.stats)
            if result_recon.owner_headers and not owner_headers:
                owner_headers = result_recon.owner_headers
                recon_owner_body = result_recon.owner_session_body
            model = _build_model(
                model.base_url, result_recon.operations,
                sorted({src for op in result_recon.operations
                        for src in op.sources}))
            usable = [r for r in model.resources if r.usable]
            estimated = _estimate_requests(
                model, max_resources,
                (0 if owner_headers else 1)
                + (0 if stranger_headers else 1))
            audit.record("counterfactual-auto:recon",
                         mode="counterfactual",
                         target=redact_url(model.base_url),
                         decision="sufficient" if
                         result_recon.sufficient else "insufficient",
                         detail=f"requests={result_recon.stats['requests']} "
                                f"ops={result_recon.stats['operations_discovered']} "
                                f"content={result_recon.stats['content_fetched']}/"
                                f"{result_recon.stats['catalog_entries']}")
        elif not _sufficient(model):
            # Live recon disabled: legacy spec-location fetch only.
            for spec_path in _SPEC_PATHS:
                if runner.remaining <= 8:
                    break
                try:
                    status, body, _, _ = runner.send(
                        "spec-fetch", "anon", "GET",
                        model.base_url + spec_path, {})
                except _BudgetExhausted:
                    break
                if status != 200 or not body:
                    continue
                fetched = model_from_openapi(
                    body, model.base_url, source="openapi-fetched")
                if not fetched.operations:
                    continue
                model = _build_model(
                    model.base_url,
                    list(model.operations) + list(fetched.operations),
                    list(model.sources) + ["openapi-fetched"])
                usable = [r for r in model.resources if r.usable]
                if _sufficient(model):
                    break
        graph = _graph()
        lesson = _lesson(model)
        if not usable and graph is None and lesson is None:
            experiments.append(inconclusive(
                "auto:discovery", "discovery", "",
                "no owned-object resource, resource graph or lesson "
                "profile modelled from OpenAPI/captured/catalog "
                "surface or fetched spec; oracle abstains (not clean)"))
            return finish(experiments, findings, runner.sent, {
                "by_purpose": runner.by_purpose})

        # -- price cells + reserve before manufacture (Wave 42) -------
        # The universe is modelled now (captured surface or live
        # recon): price every cell, reserve funded mandatory cells,
        # scale the cap to the priced need under the hard ceiling,
        # and only then manufacture identities against the reserve.
        _price_universe(
            sent=runner.sent,
            identities_remaining=(0 if owner_headers else 1)
            + (0 if stranger_headers else 1))
        runner.budget = max(runner.sent, budget)
        if budget != base_budget:
            audit.record(
                "counterfactual-auto:budget", mode="counterfactual",
                target=redact_url(model.base_url), decision="scaled",
                detail=f"base={base_budget} effective={budget} "
                       f"ceiling={budget_ceiling} "
                       f"priced_need={budget_plan['priced_need']} "
                       f"mandatory_reserve="
                       f"{budget_plan['mandatory_reserve']}")
        mandatory_reserve = budget_plan["mandatory_reserve"]
        if not mandatory_reserve and allocation:
            # Nothing funded (tight cap): still reserve the
            # cheapest decisive cell against manufacture retries,
            # or identity burn eats the whole budget before any
            # experiment cell is even attempted.
            mandatory_reserve = min(
                (c.get("decisive_price", c["price"])
                 for c in allocation if c["mandatory"]),
                default=0)
        encoding = "form" if (model.register is not None
                              and model.register.content_type
                              == "form") else "json"
        # Stranger reserve beside owner manufacture: the recipe
        # rate, since owner manufacture learns the session recipe
        # the stranger reuses (discovery is priced in the cap).
        identity_expected = identity_attempt_prices(
            encoding)["recipe"]

        def _later_mandatory(kind: str, resource_name: str = "") -> int:
            """Funded mandatory reserve still owed after this cell."""
            total = 0
            seen_self = False
            for cell in allocation:
                if cell["kind"] == kind and \
                        cell["resource"] == resource_name and \
                        not seen_self:
                    seen_self = True
                    continue
                if seen_self and cell["mandatory"] and cell["funded"]:
                    total += cell.get("decisive_price", cell["price"])
            return total

        def _cell_funded(kind: str, resource_name: str = "") -> bool:
            return any(c["kind"] == kind
                       and c["resource"] == resource_name
                       and c["funded"] for c in allocation)

        def _funded_after(kind: str, resource_name: str = "") -> int:
            """Priced total of funded cells after this one, plan order.

            Allocation is only real if execution reserves it: the
            write runner and lifecycle gate hold back every funded
            cell still owed (this resource's lifecycle, later
            resources' whole bundles), not just later mandatory
            reads -- otherwise an unpriced extra probe in an early
            cell silently spends a funded later cell (Wave 42
            Cards lifecycle).  Unfunded cells reserve nothing, so
            opportunistic leftovers still run when headroom exists."""
            total = 0
            seen_self = False
            for cell in allocation:
                if cell["kind"] == kind and \
                        cell["resource"] == resource_name and \
                        not seen_self:
                    seen_self = True
                    continue
                if seen_self and cell["funded"]:
                    total += cell["price"]
            return total

        # -- manufacture disposable identities ----------------------------
        session_bodies: Dict[str, str] = {"owner": recon_owner_body}
        if not owner_headers:
            owner_headers, session_bodies["owner"] = \
                manufacture_identity(
                    "owner",
                    reserve=mandatory_reserve
                    + (0 if stranger_headers else identity_expected))
            if owner_headers:
                # Wave 44 identity handoff: shared assignment/
                # tracker state is keyed to the first completing
                # identity, so downstream stateful assignment
                # proof for per-user profile resources must be
                # able to ride this disposable owner identity
                # instead of dying on the poisoned tracker.
                # Private settings attr only (never serialized,
                # like the approval gate); supplied identities
                # already ride identity_a/auth_cookie.
                try:
                    settings._counterfactual_owner_headers = \
                        dict(owner_headers)
                except Exception:
                    pass
        if owner_headers and not stranger_headers:
            # No stranger manufacture into an ownerless universe:
            # the decisive cells need the owner positive control.
            stranger_headers, session_bodies["stranger"] = \
                manufacture_identity("stranger",
                                     reserve=mandatory_reserve)
        if not owner_headers:
            experiments.append(inconclusive(
                "auto:identities", "identity-manufacture", "",
                "no owner session configured and disposable account "
                "registration/login could not be manufactured from the "
                "modelled auth flow"))
            return finish(experiments, findings, runner.sent, {
                "identities_manufactured": identities_manufactured,
                "by_purpose": runner.by_purpose,
                "cleanup": {"deleted": 0, "residue": residue}})
        if stranger_headers and stranger_headers == owner_headers:
            stranger_headers = {}
        headers_by_label = {"owner": owner_headers,
                            "stranger": stranger_headers, "anon": {}}

        # -- joint multi-resource experiment (container+child+catalog)
        graph_collections = set()
        if graph is not None:
            from .counterfactual_multi import run_multi_resource
            _cap = runner.budget
            runner.budget = max(
                runner.sent,
                _cap - _later_mandatory(
                    "multi-resource", graph.child_collection))
            try:
                multi_exp = run_multi_resource(
                    runner, model, graph, headers_by_label,
                    session_bodies, findings)
            finally:
                runner.budget = _cap
            experiments.append(multi_exp)
            objects_manufactured += \
                multi_exp["cleanup"]["children_deleted"] + \
                len([r for r in multi_exp["cleanup"]["residue"]
                     if r.get("kind") == "child"])
            cleanup_deleted += multi_exp["cleanup"]["children_deleted"]
            residue.extend(multi_exp["cleanup"]["residue"])
            graph_collections = {graph.child_collection,
                                 graph.catalog_collection,
                                 graph.container_collection}

        # -- lesson-profile experiment (catalog/content/profile shape)
        if lesson is not None:
            if runner.remaining - _later_mandatory(
                    "lesson-profile", lesson.profile_template) >= 6:
                from .counterfactual_lesson import run_lesson_experiment
                _cap = runner.budget
                runner.budget = max(
                    runner.sent,
                    _cap - _later_mandatory(
                        "lesson-profile", lesson.profile_template))
                try:
                    lesson_exp = run_lesson_experiment(
                        runner, model, lesson, headers_by_label,
                        findings)
                finally:
                    runner.budget = _cap
                experiments.append(lesson_exp)
                # Lesson residue (disposable profiles, lesson-local
                # session state) belongs in the summary cleanup too.
                residue.extend(
                    lesson_exp.get("cleanup", {}).get("residue", []))
                objects_manufactured += 2
            else:
                experiments.append(inconclusive(
                    f"auto:lesson:{lesson.profile_template}",
                    "lesson-profile", lesson.profile_template,
                    f"hard budget nearly exhausted "
                    f"({runner.sent}/{budget}); lesson oracle abstains"))

        # -- per-resource manufacture + experiments -----------------------
        # Candidates were selected pricing-aware in _price_universe
        # (synthesized-field fallback rule + value density when
        # truncated); each resource's optional cells are gated so a
        # funded later decisive read is never starved.  The priced
        # later_reserve replaces the flat per-resource holdback: at
        # the default cap an unfunded later read does not block the
        # first resource's decisive bundle, and a funded one is
        # preserved exactly.
        for resource in candidates:
            later_reserve = _later_mandatory(
                "identity-swap-read", resource.collection)
            created: List[Dict[str, Any]] = []   # label/owner/id/canary
            try:
                if runner.remaining < 10 or (
                        not _cell_funded("identity-swap-read",
                                         resource.collection)
                        and later_reserve
                        and runner.remaining - later_reserve < 10):
                    # Pricing selection: an unfunded read yields to
                    # a funded later decisive cell instead of
                    # burning its reserve on manufacture.
                    experiments.append(inconclusive(
                        f"auto:{resource.collection}", "identity-swap-read",
                        resource.collection,
                        f"hard budget nearly exhausted "
                        f"({runner.sent}/{budget}); resource skipped, "
                        "oracle abstains"))
                    continue
                plan_objects: List[Tuple[str, str, str]] = [
                    ("owner-private", "owner", "private")]
                if stranger_headers:
                    plan_objects.append(
                        ("stranger-private", "stranger", "private"))
                if resource.visibility_field:
                    plan_objects.append(("public", "owner", "public"))
                manufacture_error = ""
                for label, owner_label, visibility in plan_objects:
                    slug = "wr-obj-" + _secrets.token_hex(5)
                    canary = "wr-canary-" + _secrets.token_hex(8)
                    payload = _object_payload(resource, slug, canary,
                                              visibility)
                    status, body, _, error = runner.send(
                        "manufacture-object", owner_label, "POST",
                        model.base_url + resource.collection,
                        headers_by_label[owner_label], body=payload)
                    if status not in (200, 201, 204):
                        manufacture_error = (
                            f"create {label} object -> HTTP {status} "
                            f"{error}".strip())
                        break
                    object_id = slug if resource.id_field else \
                        _extract_object_id(body, resource, slug)
                    if not object_id and resource.list_op:
                        lstatus, lbody, _, _ = runner.send(
                            "manufacture-list-lookup", owner_label, "GET",
                            model.base_url + resource.collection,
                            headers_by_label[owner_label])
                        if lstatus == 200 and canary in lbody:
                            object_id = _extract_object_id(
                                lbody, resource, slug)
                    if not object_id:
                        manufacture_error = (
                            f"created {label} object but its id could not "
                            "be discovered from the create/list response")
                        break
                    created.append({"label": label, "owner": owner_label,
                                    "visibility": visibility,
                                    "object_id": object_id,
                                    "canary": canary})
                    objects_manufactured += 1
                if manufacture_error:
                    experiments.append(inconclusive(
                        f"auto:{resource.collection}", "manufacture",
                        resource.collection, manufacture_error +
                        "; oracle abstains"))
                    continue
                # Pre-state verification: owners read their own canary.
                verified = True
                for obj in created:
                    if obj["visibility"] == "public":
                        continue
                    url = model.base_url + resource.item_template.replace(
                        "{" + resource.id_param + "}",
                        urllib.parse.quote(obj["object_id"], safe=""))
                    status, body, _, _ = runner.send(
                        "verify-prestate", obj["owner"], "GET", url,
                        headers_by_label[obj["owner"]])
                    if status != 200 or obj["canary"] not in body:
                        verified = False
                        experiments.append(inconclusive(
                            f"auto:{resource.collection}",
                            "identity-swap-read", resource.collection,
                            f"manufactured {obj['label']} object not "
                            f"readable by its owner with canary "
                            f"(HTTP {status}); model/pre-state unverified, "
                            "oracle abstains"))
                        break
                if not verified:
                    continue

                # Wave 42 public-resource guard: anon-readable owner
                # canary with no declared-private signal means
                # public-by-design (Feedbacks); abstain for this
                # resource rather than confirm a private leak.  The
                # guard runs before any engine/write/collection/
                # lifecycle confirmation, whatever the budget route.
                guard_observations: List[Dict[str, Any]] = []
                guard_exp = _public_resource_guard(
                    runner, model, resource, created[0],
                    observations_out=guard_observations)
                if guard_exp is not None:
                    experiments.append(guard_exp)
                    continue

                # Wave 42 route selection (juice + budget economy):
                # the joint multi-operation tree only runs where its
                # exact-REST client-id delete can rollback-recreate
                # the primary (so it genuinely covers update/delete
                # invariant proof) AND its priced cost fits after
                # cleanup + later decisive reserve + funded optional
                # cells.  Everywhere else (server-assigned ids, the
                # Juice shape) the tree's dozens of control probes
                # starve the write cells, so the read-only decisive
                # tree runs capped and the primary-reuse write cells
                # below cover update/delete at a fraction of the
                # cost; the multi-op engine remains general for
                # operator-supplied specs.
                multiop_eligible = bool(
                    resource.delete and resource.id_field
                    and resource.delete_shape == "exact-rest")
                # True executed bundle: controls 3 + both actor
                # cells 2+2 (see _resource_cells pricing).
                write_reserve = 7
                if multiop_eligible:
                    _engine_price = 6 + 10 * (
                        (1 if resource.update else 0) + 1)
                    _optional_reserve = \
                        (6 if resource.delete else 0) + \
                        (2 if resource.list_op else 0)
                    if runner.remaining - _optional_reserve \
                            - len(created) - later_reserve \
                            < _engine_price:
                        # Optional cells never starve the decisive
                        # engine tree: they fund only from what the
                        # priced tree leaves behind.
                        _optional_reserve = 0
                    _tentative = max(
                        0, runner.remaining - _optional_reserve
                        - len(created) - later_reserve)
                    multiop = _tentative >= max(14, _engine_price)
                else:
                    multiop = False
                    _tentative = 0
                if multiop:
                    engine_budget = _tentative
                    # Write ops are covered by the joint tree; no
                    # separate write-cell reserve to protect.
                    write_reserve = 0
                else:
                    # Reserve cleanup + one decisive primary-reuse
                    # write cell ahead of the read engine; lifecycle
                    # and collection are opportunistic leftovers,
                    # no longer reserved ahead of write cells.
                    engine_budget = max(
                        0, runner.remaining - len(created)
                        - write_reserve - later_reserve)
                    # Cap the read tree (~5 decisive probes), floored
                    # at the decisive size when cleanup + the later
                    # reserve still fit: the write reserve is a
                    # worst case, and starving the read tree by one
                    # probe to protect it loses both verdicts.
                    engine_budget = min(
                        8, max(engine_budget,
                               min(5, runner.remaining
                                   - len(created) - later_reserve)))
                spec_objects = [{
                    "label": o["label"], "object_id": o["object_id"],
                    "owner": o["owner"], "visibility": o["visibility"],
                    "canary": o["canary"], "disposable": True,
                } for o in created]
                spec_objects.append({
                    "label": "nonexistent",
                    "object_id": "wr-nonexistent-" + _secrets.token_hex(5),
                    "owner": "owner", "visibility": "private",
                    "lifecycle": "nonexistent",
                    "canary": "wr-canary-" + _secrets.token_hex(8),
                    "disposable": True})
                spec = _spec_dict(model, resource, spec_objects,
                                  bool(stranger_headers), multiop)
                owner_cookie, owner_token = _headers_to_settings_fields(
                    owner_headers)
                stranger_cookie, stranger_token = \
                    _headers_to_settings_fields(stranger_headers)
                sub_settings = dataclasses.replace(
                    settings, counterfactual=True,
                    counterfactual_execute=True,
                    counterfactual_spec="",
                    counterfactual_spec_json=json.dumps(
                        {"experiments": [spec]}),
                    counterfactual_budget=engine_budget,
                    identity_a_cookie=owner_cookie,
                    identity_a_token=owner_token,
                    identity_b_cookie=stranger_cookie,
                    identity_b_token=stranger_token)
                from .counterfactual import run_counterfactual
                engine_result = run_counterfactual(
                    recon, sub_settings, approval_gate=gate,
                    transport=runner.engine_transport)
                findings.extend(engine_result.get("findings") or [])
                engine_exp: Dict[str, Any] = {}
                for exp in engine_result.get("experiments") or []:
                    exp["kind"] = "identity-swap-read"
                    exp["resource"] = resource.collection
                    exp["auto_discovered"] = True
                    exp["covers"] = ["object-swap-read", "negative-twin"] + \
                        (["invariant-write", "invariant-delete"]
                         if multiop else [])
                    exp["model_sources"] = list(model.sources)
                    # Multi-op controls are per-operation
                    # ("owner-positive:read"); expose unsuffixed aliases.
                    controls = list(exp.get("controls_satisfied") or [])
                    for control in list(controls):
                        base_control = control.split(":", 1)[0]
                        if base_control not in controls:
                            controls.append(base_control)
                    exp["controls_satisfied"] = sorted(controls)
                    experiments.append(exp)
                    engine_exp = exp

                owner_obj = created[0]
                # -- collection invariant (Wave 42 allocation) -----
                # Executed before the write cells while the owner
                # canary is intact, but funded only after them:
                # the decisive write-cell reserve, cleanup and the
                # funded later decisive reads must all survive it,
                # so collection can never again starve a write cell
                # (Wave 41 Juice).  Unfunded cells abstain honestly
                # instead of vanishing.
                if resource.list_op:
                    if runner.remaining >= len(created) + 2 \
                            + write_reserve + later_reserve:
                        guard_anon = next(
                            (o for o in guard_observations
                             if o.get("via") == "collection"), None)
                        experiments.append(_collection_experiment(
                            runner, model, resource, headers_by_label,
                            owner_obj, engine_exp, findings,
                            guard_anon=guard_anon))
                    else:
                        experiments.append(inconclusive(
                            f"auto:{resource.collection}"
                            ":collection-invariant",
                            "collection-invariant", resource.collection,
                            "collection cell not funded after write-"
                            "cell + cleanup + later decisive-cell "
                            "reserve "
                            f"({runner.sent}/{budget}); oracle abstains"))
                # -- write-operation cells the engine cannot cover ----
                # (server-assigned-id delete, anonymous create, and
                # update/delete when the multi-op route was not
                # eligible or not funded): primary-object reuse
                # first, sacrificial fallback, rollback reserve
                # checked before mutating, residue sweep inside.
                from .counterfactual_write import run_write_experiments
                covered = set()
                if multiop and resource.update:
                    covered.add("update")
                if multiop and resource.delete and resource.id_field \
                        and resource.delete_shape == "exact-rest":
                    covered.add("delete")
                cleanup_reserve = len(created)
                primaries = {o["owner"]: o for o in created
                             if o["label"] in ("owner-private",
                                               "stranger-private")}
                # reserve_extra carries every funded cell still
                # owed after the write bundle (this resource's
                # lifecycle + later resources) plus cleanup for
                # non-primary objects (the public trap): the write
                # runner's cell-need and sweep checks hold both
                # back exactly once, so no runner-cap shrink is
                # needed on top.  Reserving only later mandatory
                # reads let the anon write cell spend the funded
                # lifecycle cell (Wave 42 Cards, 53/58).
                write_exp = run_write_experiments(
                    runner, model, resource, headers_by_label, findings,
                    covered=covered, cleanup_reserve=cleanup_reserve,
                    primaries=primaries,
                    reserve_extra=_funded_after(
                        "write-operations", resource.collection)
                    + len(created) - len(primaries))
                experiments.append(write_exp)
                objects_manufactured += write_exp["objects_manufactured"]
                cleanup_deleted += write_exp["cleanup"]["deleted"]
                residue.extend(write_exp["cleanup"]["residue"])
                # -- lifecycle replay: pre/post delete state --------------
                # Preserve live-object cleanup + every funded cell
                # still owed after this one: lifecycle uses up to 6
                # requests and must not starve either (an unfunded
                # lifecycle yields to funded later cells; a funded
                # one was already protected by the write reserve).
                # Primaries destroyed by a write cell/control no
                # longer need cleanup deletes.
                live_created = len([o for o in created
                                    if not o.get("gone")])
                if resource.delete:
                    funded_later = _funded_after(
                        "lifecycle-replay", resource.collection)
                    if runner.remaining >= live_created + 6 \
                            + funded_later:
                        life_exp = _lifecycle_experiment(
                            runner, model, resource, headers_by_label,
                            engine_exp, findings,
                            cleanup_reserve=live_created
                            + funded_later)
                        experiments.append(life_exp)
                        residue.extend(life_exp.get("residue", []))
                        objects_manufactured += 1
                    else:
                        experiments.append(inconclusive(
                            f"auto:{resource.collection}"
                            ":lifecycle-replay",
                            "lifecycle-replay", resource.collection,
                            "lifecycle cell not funded after cleanup "
                            "+ later decisive-cell reserve "
                            f"({runner.sent}/{budget}); oracle abstains"))
            except _BudgetExhausted as exc:
                experiments.append(inconclusive(
                    f"auto:{resource.collection}", "identity-swap-read",
                    resource.collection, str(exc) + "; oracle abstains"))
            finally:
                # Cleanup manufactured objects (counts against budget;
                # residue is reported when it cannot run or fails).
                from .counterfactual_delete import delete_request
                for obj in created:
                    if obj.get("gone"):
                        continue  # destroyed by a write cell/control
                    method, url, del_body, del_ct = delete_request(
                        resource, model.base_url, obj["object_id"])
                    try:
                        status, _, _, _ = runner.send(
                            "cleanup-delete", obj["owner"], method, url,
                            headers_by_label[obj["owner"]],
                            body=del_body, content_type=del_ct)
                    except _BudgetExhausted:
                        status = 0
                    if status in (200, 201, 202, 204, 404):
                        cleanup_deleted += 1
                    else:
                        residue.append({
                            "kind": "object", "resource": resource.collection,
                            "label": obj["label"],
                            "object_id_sha256":
                                _hash(obj["object_id"])[:16],
                            "reason": f"cleanup delete "
                                      f"({resource.delete_shape or 'inferred-rest'}) "
                                      f"-> HTTP {status}"})
    except _BudgetExhausted as exc:
        experiments.append(inconclusive(
            "auto:budget", "budget", "", str(exc) + "; oracle abstains"))

    return finish(experiments, findings, runner.sent, {
        "identities_manufactured": identities_manufactured,
        "objects_manufactured": objects_manufactured,
        "by_purpose": runner.by_purpose,
        "cleanup": {"deleted": cleanup_deleted, "residue": residue},
    })


def _public_resource_guard(runner: _Runner, model: UniverseModel,
                           resource: Resource,
                           owner_obj: Dict[str, Any],
                           observations_out: Optional[
                               List[Dict[str, Any]]] = None,
                           ) -> Optional[Dict[str, Any]]:
    """Wave 42 FP guard: is this resource public by design?

    Probes anonymous readability of the owner canary via the item
    read and (when modelled) the collection list.  Returns an
    abstention experiment when the canary is anon-readable and no
    declared-private signal covers that surface -- operation
    ``security``, a visibility field (the primary was manufactured
    private), or a secret-named canary field.  A fieldless JS-derived
    surface (live Juice Feedbacks) declares none of these, so anon
    readability cannot be distinguished from public-by-design and
    must never confirm.  Declared-private contradicted by anon
    readability returns None: the engines confirm a real failure.
    """
    canary = owner_obj["canary"]
    # A synthesized secret-named carrier is our guess, not the
    # target's declaration: it must not defeat this guard.
    synthesized = "synthesized-fields" in (
        resource.create.sources if resource.create else [])
    secret_field = bool(_SECRET_FIELD_RE.search(resource.canary_field)) \
        and not synthesized
    declared_item = bool((resource.read and resource.read.security)
                         or resource.visibility_field or secret_field)
    declared_list = bool((resource.list_op
                          and resource.list_op.security)
                         or resource.visibility_field or secret_field)
    exp: Dict[str, Any] = {
        "name": f"auto:{resource.collection}:public-resource-guard",
        "kind": "public-resource-guard", "resource": resource.collection,
        "outcome": "inconclusive", "tier": "observed", "reason": "",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": ["owner-positive-prestate"],
        "requests_sent": 0, "spec": {}, "plan": {},
        "checked_at": _now()}
    start = runner.sent
    item_url = model.base_url + resource.item_template.replace(
        "{" + resource.id_param + "}",
        urllib.parse.quote(owner_obj["object_id"], safe=""))
    probes = [("item", item_url, declared_item)]
    if resource.list_op:
        probes.append(("collection", model.base_url + resource.collection,
                       declared_list))
    for via, url, declared in probes:
        status, body, _, _ = runner.send(
            f"public-guard-{via}", "anon", "GET", url, {})
        obs = "canary" if canary in body else \
            ("denied" if status in (401, 403, 404, 410) else "generic")
        observation = {
            "actor": "anon", "object": "owner-private", "via": via,
            "observation": obs, "status": status,
            "body_sha256": _hash(body)}
        exp["observations"].append(observation)
        if observations_out is not None:
            # The collection cell reuses the anon collection
            # observation instead of repaying the identical list
            # probe against the same intact owner canary.
            observations_out.append(observation)
        if obs != "canary":
            continue
        if declared:
            # Declared private yet anon-readable: a genuine auth
            # failure for the engines to confirm, not public design.
            return None
        exp["reason"] = (
            f"owner canary is anonymous-readable via the {via} with "
            "no declared-private signal (no operation security, "
            "visibility field, or secret-named canary field): "
            "public-by-design cannot be distinguished from missing "
            "authorization, so the oracle abstains for this resource "
            "and never confirms read/collection/write/delete cells")
        exp["requests_sent"] = runner.sent - start
        return exp
    return None


def _lifecycle_experiment(runner: _Runner, model: UniverseModel,
                          resource: Resource,
                          headers_by_label: Dict[str, Dict[str, str]],
                          engine_exp: Dict[str, Any],
                          findings: List[Finding],
                          cleanup_reserve: int = 0) -> Dict[str, Any]:
    slug = "wr-obj-" + _secrets.token_hex(5)
    canary = "wr-canary-" + _secrets.token_hex(8)
    exp: Dict[str, Any] = {
        "name": f"auto:{resource.collection}:lifecycle-replay",
        "kind": "lifecycle-replay", "resource": resource.collection,
        "outcome": "inconclusive", "tier": "observed", "reason": "",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": [], "requests_sent": 0,
        "spec": engine_exp.get("spec") or {},
        "plan": engine_exp.get("plan") or {},
        "experiment_id": engine_exp.get("experiment_id", ""),
        "residue": [], "checked_at": _now()}
    start = runner.sent
    lifecycle_id = [""]

    def sweep_residue(reason: str) -> None:
        if not lifecycle_id[0]:
            return
        from .counterfactual_delete import delete_request
        method, url, del_body, del_ct = delete_request(
            resource, model.base_url, lifecycle_id[0])
        if runner.remaining > cleanup_reserve:
            try:
                status, _, _, _ = runner.send(
                    "lifecycle-sweep-delete", "owner", method, url,
                    headers_by_label["owner"], body=del_body,
                    content_type=del_ct)
            except _BudgetExhausted:
                status = 0
            if status in (200, 201, 202, 204, 404):
                return
        exp["residue"].append({
            "kind": "object", "resource": resource.collection,
            "label": "lifecycle-object",
            "object_id_sha256": _hash(lifecycle_id[0])[:16],
            "reason": reason})

    def observe(actor: str, phase: str, status: int, body: str) -> str:
        obs = "canary" if canary in body else \
            ("denied" if status in (401, 403, 404, 410) else "generic")
        exp["observations"].append({
            "actor": actor, "object": "lifecycle-object", "phase": phase,
            "observation": obs, "status": status,
            "body_sha256": _hash(body)})
        return obs

    try:
        status, body, _, _ = runner.send(
            "lifecycle-create", "owner", "POST",
            model.base_url + resource.collection,
            headers_by_label["owner"],
            body=_object_payload(resource, slug, canary))
        object_id = slug if resource.id_field else \
            _extract_object_id(body, resource, slug)
        if status not in (200, 201, 204) or not object_id:
            exp["reason"] = f"lifecycle object manufacture failed " \
                            f"(HTTP {status}); oracle abstains"
            if status in (200, 201, 204):
                exp["residue"].append({
                    "kind": "object", "resource": resource.collection,
                    "label": "lifecycle-object", "object_id_sha256": "",
                    "reason": "lifecycle create accepted but object id "
                              "undiscovered; cannot sweep"})
            return exp
        lifecycle_id[0] = object_id
        url = model.base_url + resource.item_template.replace(
            "{" + resource.id_param + "}",
            urllib.parse.quote(object_id, safe=""))
        status, body, _, _ = runner.send(
            "lifecycle-pre-read", "owner", "GET", url,
            headers_by_label["owner"])
        if observe("owner", "pre-delete", status, body) != "canary":
            exp["reason"] = "pre-delete owner read did not return the " \
                            "canary; lifecycle pre-state unverified"
            sweep_residue("lifecycle object left after unverified "
                          "pre-state; sweep delete failed/unfunded")
            return exp
        exp["controls_satisfied"].append("owner-positive-prestate")
        from .counterfactual_delete import delete_request as _del_req
        _m, _u, _b, _ct = _del_req(resource, model.base_url, object_id)
        status, _, _, _ = runner.send(
            "lifecycle-delete", "owner", _m, _u,
            headers_by_label["owner"], body=_b, content_type=_ct)
        exp["observations"].append({
            "actor": "owner", "object": "lifecycle-object",
            "phase": "delete", "observation": "deleted"
            if status in (200, 201, 202, 204) else "delete-failed",
            "status": status, "body_sha256": _hash("")})
        if status not in (200, 201, 202, 204):
            exp["reason"] = f"owner delete -> HTTP {status}; lifecycle " \
                            "transition did not occur, oracle abstains"
            sweep_residue("lifecycle object survived owner delete; "
                          "sweep delete failed/unfunded")
            return exp
        leaked = []
        for actor in ("owner", "stranger", "anon"):
            if actor == "stranger" and not headers_by_label.get("stranger"):
                continue
            status, body, _, _ = runner.send(
                "lifecycle-post-read", actor, "GET", url,
                headers_by_label[actor])
            if observe(actor, "post-delete", status, body) == "canary":
                leaked.append(actor)
        exp["leaked_to"] = leaked
        if leaked:
            exp["outcome"] = "confirmed"
            exp["tier"] = "proof-gated"
            exp["reason"] = ("exact canary still readable after owner "
                             "delete by " + ", ".join(leaked) +
                             "; pre-state owner read calibrated")
            findings.append(Finding(
                severity=Severity.CRITICAL if "anon" in leaked
                else Severity.HIGH,
                category="bola",
                title="Counterfactual lifecycle proof: deleted canary "
                      "object still readable",
                description=(
                    "Auto-discovered counterfactual lifecycle replay: a "
                    "disposable canary object was created, read back by "
                    "its owner (pre-state), deleted by its owner, and "
                    "the exact canary was still readable afterwards by "
                    + ", ".join(leaked) +
                    ". Deletion does not revoke object access."),
                evidence=f"resource={resource.collection} "
                         f"leaked_to={','.join(leaked)} "
                         f"requests={runner.sent - start}",
                url=url,
                remediation="Delete must remove the object and revoke "
                            "every read path; post-delete reads must "
                            "return 404/403 for all actors.",
                confidence="VERIFIED", tier="proof-gated",
                metadata={
                    "check_id": AUTO_CHECK_IDS[0],
                    "kind": AUTO_CHECK_IDS[0],
                    "classification": "COUNTERFACTUAL_LIFECYCLE",
                    "proof": {"validator": "counterfactual_lifecycle",
                              "observations": exp["observations"],
                              "verified_at": _now()},
                    "proof_attached": True}))
        else:
            exp["outcome"] = "refuted"
            exp["tier"] = "proof-gated"
            exp["reason"] = ("post-delete reads denied the canary for "
                             "every actor; pre-state owner read "
                             "calibrated")
            exp["controls_satisfied"].append("post-delete-denied")
        if leaked:
            sweep_residue("deleted lifecycle object still readable; "
                          "sweep delete failed/unfunded")
    except _BudgetExhausted as exc:
        exp["reason"] = str(exc) + "; oracle abstains"
    finally:
        exp["requests_sent"] = runner.sent - start
    return exp


def _collection_experiment(runner: _Runner, model: UniverseModel,
                           resource: Resource,
                           headers_by_label: Dict[str, Dict[str, str]],
                           owner_obj: Dict[str, Any],
                           engine_exp: Dict[str, Any],
                           findings: List[Finding],
                           guard_anon: Optional[Dict[str, Any]] = None,
                           ) -> Dict[str, Any]:
    canary = owner_obj["canary"]
    exp: Dict[str, Any] = {
        "name": f"auto:{resource.collection}:collection-invariant",
        "kind": "collection-invariant", "resource": resource.collection,
        "outcome": "inconclusive", "tier": "observed", "reason": "",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": [], "requests_sent": 0,
        "spec": engine_exp.get("spec") or {},
        "plan": engine_exp.get("plan") or {},
        "experiment_id": engine_exp.get("experiment_id", ""),
        "checked_at": _now()}
    start = runner.sent
    url = model.base_url + resource.collection
    try:
        leaked = []
        for actor in ("stranger", "anon"):
            if actor == "stranger" and not headers_by_label.get("stranger"):
                continue
            if actor == "anon" and guard_anon is not None:
                # Reuse the public-guard anon list: same URL, same
                # intact owner canary, nothing mutated in between
                # (read engine probes are reads).  A canary there
                # only reaches this cell when private was declared,
                # so it confirms exactly as a fresh probe would.
                exp["observations"].append({
                    "actor": "anon", "object": "owner-private",
                    "observation": guard_anon["observation"],
                    "status": guard_anon["status"],
                    "body_sha256": guard_anon["body_sha256"],
                    "reused_from": "public-resource-guard"})
                if guard_anon["observation"] == "canary":
                    leaked.append("anon")
                continue
            status, body, _, _ = runner.send(
                "collection-list", actor, "GET", url,
                headers_by_label[actor])
            obs = "canary" if canary in body else \
                ("denied" if status in (401, 403, 404) else "generic")
            exp["observations"].append({
                "actor": actor, "object": "owner-private",
                "observation": obs, "status": status,
                "body_sha256": _hash(body)})
            if obs == "canary":
                leaked.append(actor)
        exp["leaked_to"] = leaked
        if leaked:
            exp["outcome"] = "confirmed"
            exp["tier"] = "proof-gated"
            exp["reason"] = ("owner-private canary present in the "
                             "collection listing for " +
                             ", ".join(leaked))
            findings.append(Finding(
                severity=Severity.CRITICAL if "anon" in leaked
                else Severity.HIGH,
                category="bola",
                title="Counterfactual collection proof: private canary "
                      "in unauthorized listing",
                description=(
                    "Auto-discovered counterfactual collection "
                    "invariant: a disposable owner-private canary object "
                    "appeared, canary included, in the collection "
                    "listing served to " + ", ".join(leaked) +
                    ". List endpoints must scope to the caller."),
                evidence=f"resource={resource.collection} "
                         f"leaked_to={','.join(leaked)}",
                url=url,
                remediation="Scope collection queries to objects the "
                            "authenticated principal owns or is shared; "
                            "never serialize private fields in listings.",
                confidence="VERIFIED", tier="proof-gated",
                metadata={
                    "check_id": AUTO_CHECK_IDS[1],
                    "kind": AUTO_CHECK_IDS[1],
                    "classification": "COUNTERFACTUAL_COLLECTION",
                    "proof": {"validator": "counterfactual_collection",
                              "observations": exp["observations"],
                              "verified_at": _now()},
                    "proof_attached": True}))
            return exp
        # Negative result needs the owner positive control: if even the
        # owner's listing omits the canary, absence proves nothing.
        status, body, _, _ = runner.send(
            "collection-list-owner", "owner", "GET", url,
            headers_by_label["owner"])
        exp["observations"].append({
            "actor": "owner", "object": "owner-private",
            "observation": "canary" if canary in body else "generic",
            "status": status, "body_sha256": _hash(body)})
        if status == 200 and canary in body:
            exp["outcome"] = "refuted"
            exp["tier"] = "proof-gated"
            exp["reason"] = ("owner listing contains the canary "
                             "(positive control) while stranger/anonymous "
                             "listings do not")
            exp["controls_satisfied"].append("owner-list-positive")
        else:
            exp["reason"] = ("owner listing does not expose the canary "
                             "field, so its absence from unauthorized "
                             "listings is not decisive; oracle abstains")
    except _BudgetExhausted as exc:
        exp["reason"] = str(exc) + "; oracle abstains"
    finally:
        exp["requests_sent"] = runner.sent - start
    return exp
