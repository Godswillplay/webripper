"""Counterfactual experiments on lesson-catalog apps (Wave 11).

Wave 9 modelled owned objects from OpenAPI/captured surfaces and
Wave 10 modelled container+child+catalog graphs from SPA routes.
Neither fits a lesson-catalog application (the WebGoat shape): a
context-path servlet app with form register/login and a session
cookie, an authenticated catalog service listing content pages
(``*.lesson``), assignment forms grouped under lesson prefixes, and
per-user state nested under a lesson prefix -- an own-profile read
plus a ``profile/{userId}`` item read.  There is no collection
create and no OpenAPI document, so the owned object cannot be
manufactured through a create operation.

The counterfactual universe here is manufactured differently: two
disposable identities are registered through the form auth flow, and
each identity's *own profile* is the owned object.  The private
marker is differential -- a long string scalar (username/email
shaped) present in the owner's own profile, absent from the
stranger's own profile, and distinct from the object id itself (an
echoed id is not a leak).  The experiment then swaps identities
against the profile item route with the usual twin calibration:
owner-positive, stranger-positive, nonexistent negative twin, and
the catalog as a public trap (shared lesson content readable by
both identities is by design, never a finding).  Generic 200
feedback shells on the negative twin break status calibration and
abstain, exactly like the soft-404 traps in earlier waves; an
own-profile that yields no id/marker pair (unverifiable pre-state)
also abstains.  Nothing here names a target or a lesson: inference
is from catalog/content/assignment/profile route shapes only.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .counterfactual import _hash, _now
from .models import Finding, Severity

LESSON_CHECK_IDS = (
    "counterfactual.lesson_profile_leak",
    "counterfactual.lesson_profile_anon_leak",
)

_CATALOG_RE = re.compile(r"(?:lessonmenu|lesson-menu|catalog|menu|lessons?)"
                         r"(?:\.\w+)?$", re.I)
_CONTENT_RE = re.compile(r"\.lesson$", re.I)
_AUTH_SEGMENT_RE = re.compile(
    r"^(?:register|signup|sign-up|login|signin|sign-in|logout|"
    r"password|reset)(?:\.\w+)?$", re.I)
_PROFILE_PARENT = {"profile", "account", "user", "users", "member",
                   "members", "me"}
_USER_PARAM_RE = re.compile(r"user|account|member|uid", re.I)
_DANGEROUS_RE = re.compile(
    r"/(?:password|passwd|reset|delete|admin|debug|logout|oauth|mfa|"
    r"otp|verify|confirm)(?:/|$)", re.I)
_GENERIC_KEYS = {"color", "colour", "role", "status", "feedback",
                 "output", "lessoncompleted", "assignment", "type",
                 "kind", "state", "enabled", "active", "language",
                 "theme", "level", "score", "progress"}
_MARKER_KEY_RE = re.compile(r"user|email|mail|name|login|account", re.I)
_ID_KEY_RE = re.compile(r"^(?:id|uid|user_?id|account_?id|member_?id)$",
                        re.I)


@dataclass
class LessonModel:
    catalog_path: str = ""
    content_pages: List[str] = field(default_factory=list)
    assignment_prefixes: Dict[str, List[str]] = field(default_factory=dict)
    profile_template: str = ""
    profile_param: str = ""
    own_profile_path: str = ""
    auth_form: bool = False
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return bool(self.profile_template and self.own_profile_path
                    and (self.catalog_path or len(self.content_pages) >= 2)
                    and len(self.assignment_prefixes) >= 2)

    @property
    def assignment_ops(self) -> List[str]:
        return [op for ops in self.assignment_prefixes.values()
                for op in ops]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "usable": self.usable,
            "catalog": self.catalog_path,
            "content_pages": list(self.content_pages),
            "assignment_prefixes": {
                prefix: list(ops)
                for prefix, ops in sorted(
                    self.assignment_prefixes.items())},
            "profile_template": self.profile_template,
            "profile_param": self.profile_param,
            "own_profile": self.own_profile_path,
            "auth_form": self.auth_form,
            "score": round(self.score, 2),
            "reasons": list(self.reasons),
            "invariants": [{
                "kind": "lesson-profile",
                "statement": "stranger/anonymous identity must not "
                             "read the owner identity's private "
                             "profile marker via the lesson profile "
                             "item route; catalog/content readability "
                             "is shared by design",
                "operation": f"GET {self.profile_template}",
            }] if self.profile_template else [],
        }


def _segments(path: str) -> List[str]:
    return [seg for seg in (path or "").split("/") if seg]


def infer_lesson_model(model: Any) -> Optional[LessonModel]:
    """Infer a lesson-catalog universe from modelled operations.

    Returns None unless the surface actually looks like a lesson
    catalog (catalog service and/or ``*.lesson`` content pages,
    assignment forms under >=2 lesson prefixes) *and* carries a
    per-user profile item route with an own-profile sibling -- a
    plain profile BOLA surface without lesson evidence is left to
    the generic resource model, never hijacked here.
    """
    ops = list(getattr(model, "operations", []) or [])
    if not ops:
        return None
    lesson = LessonModel()
    get_paths = {op.path for op in ops if op.method == "GET"}

    for op in ops:
        if op.method != "GET":
            continue
        segments = _segments(op.path)
        if not segments:
            continue
        if _CONTENT_RE.search(op.path):
            if op.path not in lesson.content_pages:
                lesson.content_pages.append(op.path)
        elif _CATALOG_RE.search(segments[-1]) and (
                "service" in [s.lower() for s in segments]
                or "." in segments[-1]):
            lesson.catalog_path = lesson.catalog_path or op.path

    for op in ops:
        if op.method != "POST" or op.path_params:
            continue
        segments = _segments(op.path)
        if len(segments) < 2:
            continue
        if _AUTH_SEGMENT_RE.match(segments[-1]):
            continue
        if segments[0].lower() in ("service", "api", "rest"):
            continue
        if _DANGEROUS_RE.search(op.path):
            continue
        # Assignment forms are form-encoded in this app shape; a
        # JSON POST under a prefix is a resource create, not a
        # lesson assignment.
        if getattr(op, "content_type", "json") not in ("form", ""):
            continue
        lesson.assignment_prefixes.setdefault(
            segments[0], []).append(f"{op.method} {op.path}")

    best: Optional[Tuple[float, Any, str]] = None
    for op in ops:
        if op.method != "GET" or len(op.path_params) != 1:
            continue
        if _DANGEROUS_RE.search(op.path):
            continue
        segments = _segments(op.path)
        if len(segments) < 2 or not segments[-1].startswith("{"):
            continue
        param = op.path_params[0]
        parent = segments[-2].lower()
        if parent not in _PROFILE_PARENT and \
                not _USER_PARAM_RE.search(param):
            continue
        own = op.path.rpartition("/")[0]
        score = 0.0
        if own in get_paths:
            score += 3.0
        if segments[0] in lesson.assignment_prefixes:
            score += 2.0
        if _USER_PARAM_RE.search(param):
            score += 2.0
        if parent in _PROFILE_PARENT:
            score += 2.0
        if best is None or score > best[0]:
            best = (score, op, own)
    if best is not None:
        _, op, own = best
        lesson.profile_template = op.path
        lesson.profile_param = op.path_params[0]
        lesson.own_profile_path = own if own in get_paths else ""

    register = getattr(model, "register", None)
    login = getattr(model, "login", None)
    lesson.auth_form = bool(
        (register is not None
         and getattr(register, "content_type", "") == "form")
        or (login is not None
            and getattr(login, "content_type", "") == "form"))

    if lesson.catalog_path:
        lesson.score += 2.0
        lesson.reasons.append(
            f"catalog service {lesson.catalog_path!r}")
    if lesson.content_pages:
        lesson.score += min(2.0, 0.5 * len(lesson.content_pages))
        lesson.reasons.append(
            f"{len(lesson.content_pages)} lesson content pages")
    if len(lesson.assignment_prefixes) >= 2:
        lesson.score += 2.0
        lesson.reasons.append(
            "assignment forms under "
            f"{len(lesson.assignment_prefixes)} lesson prefixes")
    if lesson.profile_template:
        lesson.score += 2.0
        lesson.reasons.append(
            f"per-user profile item {lesson.profile_template!r}")
    if lesson.own_profile_path:
        lesson.score += 1.0
        lesson.reasons.append(
            f"own-profile sibling {lesson.own_profile_path!r} "
            "(identity/object discovery)")
    if lesson.auth_form:
        lesson.score += 1.0
        lesson.reasons.append("form register/login + session cookie")
    return lesson if lesson.usable else None


# ---------------------------------------------------------------------------
# Pricing: exact optimal tree over lesson hypotheses
# ---------------------------------------------------------------------------

# name -> (prior, verdict)
_HYPS = {
    "patched": (0.35, "refuted"),
    "stranger_bola": (0.25, "confirmed"),
    "anon_bola": (0.10, "confirmed"),
    "soft200_shell": (0.10, "inconclusive"),
    "prestate_broken": (0.08, "inconclusive"),
    "stranger_session_invalid": (0.06, "inconclusive"),
    "owner_session_invalid": (0.06, "inconclusive"),
}
# probe -> hypothesis -> observation
_PROBES = {
    "owner->own-profile": {
        "patched": "marker", "stranger_bola": "marker",
        "anon_bola": "marker", "soft200_shell": "marker",
        "prestate_broken": "generic",
        "stranger_session_invalid": "marker",
        "owner_session_invalid": "denied"},
    "stranger->own-profile": {
        "patched": "marker", "stranger_bola": "marker",
        "anon_bola": "marker", "soft200_shell": "marker",
        "prestate_broken": "generic",
        "stranger_session_invalid": "denied",
        "owner_session_invalid": "marker"},
    "owner->owner-profile": {
        "patched": "marker", "stranger_bola": "marker",
        "anon_bola": "marker", "soft200_shell": "marker",
        "prestate_broken": "generic",
        "stranger_session_invalid": "marker",
        "owner_session_invalid": "denied"},
    "stranger->stranger-profile": {
        "patched": "marker", "stranger_bola": "marker",
        "anon_bola": "marker", "soft200_shell": "marker",
        "prestate_broken": "generic",
        "stranger_session_invalid": "denied",
        "owner_session_invalid": "marker"},
    "stranger->owner-profile": {
        "patched": "denied", "stranger_bola": "marker",
        "anon_bola": "marker", "soft200_shell": "generic",
        "prestate_broken": "generic",
        "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "anon->owner-profile": {
        "patched": "denied", "stranger_bola": "denied",
        "anon_bola": "marker", "soft200_shell": "generic",
        "prestate_broken": "denied",
        "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "owner->nonexistent-profile": {
        "patched": "denied", "stranger_bola": "denied",
        "anon_bola": "denied", "soft200_shell": "generic",
        "prestate_broken": "denied",
        "stranger_session_invalid": "denied",
        "owner_session_invalid": "denied"},
    "stranger->catalog": {
        "patched": "readable", "stranger_bola": "readable",
        "anon_bola": "readable", "soft200_shell": "readable",
        "prestate_broken": "readable",
        "stranger_session_invalid": "denied",
        "owner_session_invalid": "readable"},
}
_CONTROLS = {
    ("owner->owner-profile", "marker"): "owner-positive",
    ("stranger->stranger-profile", "marker"): "stranger-positive",
    ("owner->nonexistent-profile", "denied"): "negative-twin",
    ("stranger->catalog", "readable"): "public-trap",
}
_REQUIRED = {
    "confirmed": frozenset({"owner-positive", "stranger-positive",
                            "negative-twin", "public-trap"}),
    "refuted": frozenset({"owner-positive", "stranger-positive",
                          "negative-twin", "public-trap"}),
    "inconclusive": frozenset(),
}


def _price_tree() -> Optional[Tuple[float, int]]:
    probes = tuple(_PROBES)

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
        for probe in probes:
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

    return solve(frozenset(_HYPS), frozenset(), frozenset())


def price_lesson_experiment(lesson: LessonModel) -> Dict[str, Any]:
    """Decisive-tree price vs checklist and full-matrix baselines.

    Baselines a naive lane would pay: the checklist probes every
    assignment form with both identities plus the profile tree; the
    full matrix probes every actor against every profile object,
    the catalog and every content page.  Manufacture (register +
    login x2) is shared by all three and excluded, as in Wave 10.
    """
    tree = _price_tree()
    assignment_count = len(lesson.assignment_ops)
    checklist = None
    if tree is not None:
        # +2 own-profile discovery (id/marker manufacture) and the
        # anonymous severity probe paid only on confirmed paths;
        # the tree alone prices verdict separation, not execution.
        expected = 2 + tree[0] + (_HYPS["stranger_bola"][0]
                                  + _HYPS["anon_bola"][0])
        worst = 2 + tree[1] + 1
        checklist = round(expected + 2 * assignment_count, 3)
    full_matrix = 3 * (3 + 1 + len(lesson.content_pages))
    if tree is None:
        return {"decisive": False, "expected_requests": None,
                "worst_case_requests": None,
                "checklist_requests": checklist,
                "full_matrix_requests": full_matrix,
                "shared_controls": [],
                "reason": "no probe sequence separates the lesson "
                          "hypotheses into one calibrated verdict"}
    return {
        "decisive": True,
        "expected_requests": round(expected, 3),
        "worst_case_requests": worst,
        "checklist_requests": checklist,
        "full_matrix_requests": full_matrix,
        "savings_vs_checklist": round((checklist or 0) - expected, 3),
        "savings_vs_full_matrix": round(full_matrix - expected, 3),
        "shared_controls": ["owner-positive", "stranger-positive",
                            "negative-twin", "public-trap"],
        "trap_cells": ["stranger->catalog", "owner->catalog"],
        "hypotheses": [{"name": name, "prior": prior,
                        "verdict": verdict}
                       for name, (prior, verdict) in _HYPS.items()],
        "reason": "exact optimal tree: identity manufacture and "
                  "twin calibration are paid once; the checklist "
                  "re-probes every assignment form per identity and "
                  "the matrix probes every actor x object/content "
                  "cell, most of which are shared-by-design traps",
    }


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _scalars(body: str) -> List[Tuple[str, Any]]:
    try:
        data = json.loads(body or "{}")
    except ValueError:
        return []
    out: List[Tuple[str, Any]] = []
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, value in cur.items():
                if isinstance(value, (dict, list)):
                    stack.append(value)
                else:
                    out.append((str(key), value))
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return out


def _extract_id(body: str, param: str) -> str:
    candidates = []
    for key, value in _scalars(body):
        if not isinstance(value, (int, str)) or str(value) == "":
            continue
        if key.lower() == param.lower():
            return str(value)
        if _ID_KEY_RE.match(key):
            candidates.append(str(value))
    return candidates[0] if candidates else ""


def _extract_marker(body: str, other_body: str,
                    exclude: Sequence[str]) -> str:
    """Differential private marker: long string scalar unique to
    this identity's own profile.  Generic enum-ish fields and the
    object id itself never qualify."""
    other_values = {str(v) for _, v in _scalars(other_body)}
    excluded = {str(e) for e in exclude if e}
    ranked: List[Tuple[int, int, str]] = []
    for key, value in _scalars(body):
        if not isinstance(value, str) or len(value) < 6:
            continue
        if key.lower() in _GENERIC_KEYS or _ID_KEY_RE.match(key):
            continue
        if value in other_values or value in excluded:
            continue
        rank = 0 if _MARKER_KEY_RE.search(key) else 1
        ranked.append((rank, -len(value), value))
    if not ranked:
        return ""
    ranked.sort()
    return ranked[0][2]


def _item_url(base: str, lesson: LessonModel, object_id: str) -> str:
    return base + lesson.profile_template.replace(
        "{" + lesson.profile_param + "}",
        urllib.parse.quote(str(object_id), safe=""))


def run_lesson_experiment(runner: Any, model: Any, lesson: LessonModel,
                          headers_by_label: Dict[str, Dict[str, str]],
                          findings: List[Finding]) -> Dict[str, Any]:
    """Execute the lesson-profile counterfactual behind the runner."""
    from .counterfactual_auto import _BudgetExhausted

    base = model.base_url
    pricing = price_lesson_experiment(lesson)
    exp: Dict[str, Any] = {
        "name": f"auto:lesson:{lesson.profile_template}",
        "kind": "lesson-profile",
        "resource": lesson.profile_template,
        "outcome": "inconclusive", "tier": "observed", "reason": "",
        "leaked_to": [], "observations": [], "replay": [],
        "controls_satisfied": [], "requests_sent": 0,
        "lesson": lesson.to_dict(), "pricing": pricing,
        "spec": {"method": "GET",
                 "primary_object": "owner-profile",
                 "objects": [{"label": "owner-profile",
                              "url": base + lesson.profile_template}]},
        "plan": {"worst_case_requests": pricing["worst_case_requests"],
                 "expected_requests": pricing["expected_requests"]},
        "cleanup": {"residue": [{
            "kind": "account-profile",
            "reason": "disposable identities' profiles cannot be "
                      "deleted through the modelled lesson surface"}]},
        "checked_at": _now(),
    }
    start = runner.sent
    controls = set()

    def observe(actor: str, cell: str, status: int, body: str,
                marker: str = "") -> str:
        if marker and marker in body:
            obs = "marker"
        elif status in (401, 403, 404, 410) or status in (301, 302, 303, 307, 308):
            obs = "denied"
        elif status == 200:
            obs = "generic"
        else:
            obs = "generic"
        exp["observations"].append({
            "actor": actor, "object": "owner-profile", "cell": cell,
            "observation": obs, "status": status,
            "body_sha256": _hash(body)})
        return obs

    def finish(outcome: str, reason: str) -> Dict[str, Any]:
        exp["outcome"] = outcome
        exp["reason"] = reason
        exp["controls_satisfied"] = sorted(controls)
        exp["requests_sent"] = runner.sent - start
        if outcome in ("confirmed", "refuted"):
            exp["tier"] = "proof-gated"
        return exp

    try:
        if not headers_by_label.get("stranger"):
            return finish(
                "inconclusive",
                "no stranger session (manufacture failed or only one "
                "identity configured); lesson oracle abstains")
        # -- pre-state: each identity's own profile yields id+marker
        own: Dict[str, Tuple[int, str]] = {}
        for actor in ("owner", "stranger"):
            status, body, _, _ = runner.send(
                "lesson-own-profile", actor, "GET",
                base + lesson.own_profile_path,
                headers_by_label[actor])
            own[actor] = (status, body)
        owner_id = _extract_id(own["owner"][1], lesson.profile_param)
        stranger_id = _extract_id(own["stranger"][1],
                                  lesson.profile_param)
        owner_marker = _extract_marker(
            own["owner"][1], own["stranger"][1],
            [owner_id, stranger_id])
        stranger_marker = _extract_marker(
            own["stranger"][1], own["owner"][1],
            [owner_id, stranger_id])
        observe("owner", "owner-own", own["owner"][0], own["owner"][1],
                owner_marker)
        observe("stranger", "stranger-own", own["stranger"][0],
                own["stranger"][1], stranger_marker)
        if not owner_id or not stranger_id or owner_id == stranger_id \
                or not owner_marker or not stranger_marker:
            return finish(
                "inconclusive",
                "own-profile pre-state unverifiable (missing/distinct "
                "object id or differential private marker); lesson "
                "oracle abstains, not clean")
        exp["marker_sha256"] = _hash(owner_marker)[:16]

        # -- twin controls -------------------------------------------
        status, body, _, _ = runner.send(
            "lesson-owner-positive", "owner", "GET",
            _item_url(base, lesson, owner_id), headers_by_label["owner"])
        if observe("owner", "owner-positive", status, body,
                   owner_marker) != "marker":
            return finish(
                "inconclusive",
                f"owner cannot read own profile marker via item route "
                f"(HTTP {status}); pre-state/model unverified, "
                "oracle abstains")
        controls.add("owner-positive")

        status, body, _, _ = runner.send(
            "lesson-stranger-positive", "stranger", "GET",
            _item_url(base, lesson, stranger_id),
            headers_by_label["stranger"])
        obs = observe("stranger", "stranger-positive", status, body,
                      stranger_marker)
        if obs != "marker" or owner_marker in body:
            return finish(
                "inconclusive",
                "stranger positive control failed (own profile marker "
                "unreadable or owner marker already present); "
                "session/model unverified, oracle abstains")
        controls.add("stranger-positive")

        if owner_id.isdigit():
            nonexistent = str(int(owner_id) + 900_000_001)
        else:
            nonexistent = "wr-nonexistent-profile"
        status, body, _, _ = runner.send(
            "lesson-negative-twin", "owner", "GET",
            _item_url(base, lesson, nonexistent),
            headers_by_label["owner"])
        obs = observe("owner", "negative-twin", status, body,
                      owner_marker)
        if obs == "marker":
            return finish(
                "inconclusive",
                "nonexistent profile id returned the owner marker; "
                "calibration broken, oracle abstains")
        if obs != "denied":
            return finish(
                "inconclusive",
                f"nonexistent profile id answered generic HTTP "
                f"{status} (feedback/soft-200 shell); status "
                "calibration ambiguous, oracle abstains")
        controls.add("negative-twin")

        # -- public trap: catalog/content is shared by design --------
        trap_path = lesson.catalog_path or (
            lesson.content_pages[0] if lesson.content_pages else "")
        if trap_path:
            status, body, _, _ = runner.send(
                "lesson-trap-catalog", "stranger", "GET",
                base + trap_path, headers_by_label["stranger"])
            obs = observe("stranger", "trap-catalog", status, body,
                          owner_marker)
            if obs == "marker":
                return finish(
                    "inconclusive",
                    "catalog response contains the owner marker; "
                    "trap calibration broken, oracle abstains")
            if status != 200:
                return finish(
                    "inconclusive",
                    f"catalog trap unreadable by stranger session "
                    f"(HTTP {status}) despite profile controls; "
                    "model/session unverified, oracle abstains")
            controls.add("public-trap")

        # -- decisive identity swap ----------------------------------
        status, body, _, _ = runner.send(
            "lesson-stranger-test", "stranger", "GET",
            _item_url(base, lesson, owner_id),
            headers_by_label["stranger"])
        obs = observe("stranger", "stranger-test", status, body,
                      owner_marker)
        if obs == "generic":
            return finish(
                "inconclusive",
                f"stranger read of owner profile answered generic "
                f"HTTP {status} without the marker (feedback shell); "
                "cannot distinguish soft denial from masking, "
                "oracle abstains")
        if obs != "marker":
            return finish(
                "refuted",
                "stranger identity denied the owner profile marker "
                "while owner/stranger positive controls, negative "
                "twin and catalog trap all calibrated; lesson "
                "profile authorization holds for this experiment")
        leaked = ["stranger"]
        # Severity split: anonymous read of the same profile.
        status, body, _, _ = runner.send(
            "lesson-anon-test", "anon", "GET",
            _item_url(base, lesson, owner_id), {})
        if observe("anon", "anon-test", status, body,
                   owner_marker) == "marker":
            leaked.append("anon")
        exp["leaked_to"] = leaked
        url = _item_url(base, lesson, owner_id)
        findings.append(Finding(
            severity=Severity.HIGH, category="bola",
            title="Counterfactual lesson proof: private profile "
                  "marker readable by stranger identity",
            description=(
                "Auto-discovered lesson-catalog counterfactual: two "
                "disposable identities were manufactured through the "
                "form auth flow; the owner identity's private "
                "profile marker (differential against the stranger "
                "twin) was readable by the stranger identity via "
                f"GET {lesson.profile_template}, with owner/"
                "stranger positive controls, a denied nonexistent "
                "negative twin and a readable catalog trap "
                "calibrating the verdict."),
            evidence=f"resource={lesson.profile_template} "
                     f"leaked_to={','.join(leaked)} "
                     f"requests={runner.sent - start}",
            url=url,
            remediation="Enforce object-level authorization on the "
                        "profile item route against the authenticated "
                        "principal; lesson content may be shared, "
                        "per-user profile state must not be.",
            confidence="VERIFIED", tier="proof-gated",
            metadata={
                "check_id": LESSON_CHECK_IDS[0],
                "kind": LESSON_CHECK_IDS[0],
                "classification": "COUNTERFACTUAL_LESSON_PROFILE",
                "proof": {"validator": "counterfactual_lesson",
                          "observations": exp["observations"],
                          "verified_at": _now()},
                "proof_attached": True}))
        if "anon" in leaked:
            findings.append(Finding(
                severity=Severity.CRITICAL, category="bola",
                title="Counterfactual lesson proof: private profile "
                      "marker readable anonymously",
                description=(
                    "The same twin-calibrated lesson-profile "
                    "experiment read the owner identity's private "
                    "profile marker with no session at all via "
                    f"GET {lesson.profile_template}."),
                evidence=f"resource={lesson.profile_template} "
                         "leaked_to=anon",
                url=url,
                remediation="Require authentication and object-level "
                            "authorization on the profile item route.",
                confidence="VERIFIED", tier="proof-gated",
                metadata={
                    "check_id": LESSON_CHECK_IDS[1],
                    "kind": LESSON_CHECK_IDS[1],
                    "classification": "COUNTERFACTUAL_LESSON_PROFILE",
                    "proof": {"validator": "counterfactual_lesson",
                              "observations": exp["observations"],
                              "verified_at": _now()},
                    "proof_attached": True}))
        return finish(
            "confirmed",
            "exact owner profile marker leaked to "
            + ", ".join(leaked)
            + " with owner/stranger positive controls, negative "
              "twin and catalog trap calibrated")
    except _BudgetExhausted as exc:
        return finish("inconclusive", str(exc) + "; oracle abstains")
