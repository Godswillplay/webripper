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

Wave 12 (seeded lesson sessions): real lesson apps gate the profile
behind a *lesson-local* login whose demo credentials are documented
in the lesson content, assignment endpoints may 500 until the
content page is opened in-session (priming), and the victim profile
is a seeded object rather than a manufactured identity.  When the
manufactured-identity pre-state is unverifiable the engine primes
the lesson content in both disposable sessions, retries the
manufactured pre-state, then harvests documented credential pairs
from the primed content, lesson-logins, and discovers a seeded
neighbour profile within a bounded, priced id search.  Feedback
shells for own/nonexistent ids, the catalog trap and
anon/unprimed-stranger denials calibrate the marker leak; a patched
twin (every neighbour a shell) abstains, never refutes, because a
denied seeded object is indistinguishable from a nonexistent one.

Wave 43 (tracker-conflict twin): assignment-tracker state poisoned
by an earlier identity can make the lesson login and every item
read -- own id included -- answer HTTP 500 while the own-profile
read still yields id/marker.  The own-id item control is therefore
paid before the neighbour search: a 5xx there proves the item
route errors server-side for every id and abstains with zero
neighbour probes spent, instead of burning the search cap and
blaming it.  All-5xx neighbours under a calibrated own-id shell
likewise abstain for that proven reason.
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
    lesson_login_path: str = ""
    lesson_login_fields: List[str] = field(default_factory=list)
    priming_content_path: str = ""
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
            "lesson_login": self.lesson_login_path,
            "priming_content": self.priming_content_path,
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

    if lesson.profile_template:
        prefix = _segments(lesson.profile_template)[0]
        for op in ops:
            if op.method != "POST" or op.path_params:
                continue
            segments = _segments(op.path)
            if len(segments) < 2 or segments[0] != prefix:
                continue
            if not re.match(r"^(?:login|signin|sign-in)(?:\.\w+)?$",
                            segments[-1], re.I):
                continue
            fields = [f.name for f in getattr(op, "body_fields", [])]
            if fields and not any("pass" in f.lower() for f in fields):
                continue
            lesson.lesson_login_path = op.path
            lesson.lesson_login_fields = fields or ["username",
                                                   "password"]
            break
        for page in lesson.content_pages:
            stem = _segments(page)[-1].rsplit(".", 1)[0]
            if stem.lower() == prefix.lower():
                lesson.priming_content_path = page
                break
        if not lesson.priming_content_path and lesson.content_pages:
            lesson.priming_content_path = lesson.content_pages[0]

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


NEIGHBOR_OFFSETS = tuple(list(range(1, 9)) + list(range(-1, -9, -1)))
MAX_CREDENTIAL_PAIRS = 3


def _seeded_pricing(lesson: LessonModel) -> Dict[str, Any]:
    """Price the seeded-lesson fallback (priming + lesson login +
    bounded neighbour search + shell controls).  Manufacture of the
    two disposable app identities is shared and excluded, as above.
    Worst case pays every credential pair and the full search cap;
    a patched twin pays the full cap and abstains."""
    if not (lesson.lesson_login_path and lesson.priming_content_path):
        return {"decisive": False,
                "reason": "no lesson-local login + priming content "
                          "modelled; seeded fallback unavailable"}
    # 2 pre-state + 2 prime + 2 retry + login/verify per pair +
    # neighbour search + 5 controls (own-item, nonexistent,
    # catalog trap, anon, unprimed stranger)
    worst = 6 + 2 * MAX_CREDENTIAL_PAIRS + len(NEIGHBOR_OFFSETS) + 5
    expected = 6 + 2 + 5 + 5
    return {
        "decisive": True,
        "expected_requests": expected,
        "worst_case_requests": worst,
        "neighbor_search_cap": len(NEIGHBOR_OFFSETS),
        "neighbor_offsets": list(NEIGHBOR_OFFSETS),
        "max_credential_pairs": MAX_CREDENTIAL_PAIRS,
        "shared_controls": ["lesson-session", "owner-positive",
                            "negative-twin", "public-trap",
                            "anon-denied", "stranger-denied"],
        "reason": "priming and lesson-session manufacture are paid "
                  "once; the own-id item shell control is paid "
                  "before the search (a 5xx there proves a "
                  "server-side item-route conflict and abstains "
                  "with zero neighbour probes spent), the seeded "
                  "neighbour search is hard-capped and stops at "
                  "the first differential profile, shell controls "
                  "calibrate the leak",
    }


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
                "seeded_lesson": _seeded_pricing(lesson),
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
        "seeded_lesson": _seeded_pricing(lesson),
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


_CRED_PATTERNS = (
    # "id and password ... are 'ada' and 'wren'"
    re.compile(r"(?:id|username|user\s*name|login)\s+and\s+password"
               r"[^'\"<>]{0,80}?['\"]([\w.@-]{2,40})['\"]\s+and\s+"
               r"['\"]([^'\"\s<>]{2,60})['\"]", re.I),
    # "User Name is ada, password is wren" / "username: ada password: wren"
    re.compile(r"(?:user\s*name|username|login|id)\s*(?:is|:|=)\s*"
               r"['\"]?([\w.@-]{2,40})['\"]?[\s,;/]+password\s*"
               r"(?:is|:|=)\s*['\"]?([^\s'\"<>,;]{2,60})", re.I),
    # "password is wren ... user name is ada" (reversed)
    re.compile(r"password\s*(?:is|:|=)\s*['\"]?([^\s'\"<>,;]{2,60})"
               r"['\"]?[\s,;/]+(?:user\s*name|username|login|id)\s*"
               r"(?:is|:|=)\s*['\"]?([\w.@-]{2,40})", re.I),
)


def harvest_lesson_credentials(text: str) -> List[Tuple[str, str]]:
    """Documented demo credential pairs from lesson content text.

    Only explicit documentation patterns qualify -- never a wordlist,
    never guessing.  Bounded to MAX_CREDENTIAL_PAIRS, deduplicated,
    order-preserving.  Values are used for the lesson login only and
    never recorded in experiment output."""
    plain = re.sub(r"<[^>]+>", " ", text or "")
    plain = plain.replace("&quot;", '"').replace("&#39;", "'") \
        .replace("&apos;", "'")
    pairs: List[Tuple[str, str]] = []
    for idx, pattern in enumerate(_CRED_PATTERNS):
        for match in pattern.finditer(plain):
            user, password = match.group(1), match.group(2)
            if idx == 2:
                user, password = password, user
            password = password.rstrip(".")
            if user.lower() in ("password", "username") or \
                    password.lower() in ("password", "username"):
                continue
            if (user, password) not in pairs:
                pairs.append((user, password))
            if len(pairs) >= MAX_CREDENTIAL_PAIRS:
                return pairs
    return pairs


def _profile_fields(body: str) -> Dict[str, str]:
    """Profile field map from a JSON body and/or an AttackResult
    ``output`` map string (``{userId=1, name=X Y, color=brown}``)."""
    fields: Dict[str, str] = {}
    for key, value in _scalars(body):
        fields.setdefault(key, str(value))
    for match in re.finditer(r"[{,]\s*([\w-]+)=([^,{}]+)", body or ""):
        fields.setdefault(match.group(1), match.group(2).strip())
    return fields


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
        # -- pre-state: each identity's own profile yields id+marker.
        # Assignment endpoints may require the lesson content opened
        # in-session first (priming): on unverifiable pre-state,
        # prime both disposable sessions and retry once before
        # falling back to seeded lesson-session manufacture.
        primed_content = ""
        own: Dict[str, Tuple[int, str]] = {}
        owner_id = stranger_id = owner_marker = stranger_marker = ""
        for attempt in range(2):
            for actor in ("owner", "stranger"):
                status, body, _, _ = runner.send(
                    "lesson-own-profile", actor, "GET",
                    base + lesson.own_profile_path,
                    headers_by_label[actor])
                own[actor] = (status, body)
            owner_id = _extract_id(own["owner"][1],
                                   lesson.profile_param)
            stranger_id = _extract_id(own["stranger"][1],
                                      lesson.profile_param)
            owner_marker = _extract_marker(
                own["owner"][1], own["stranger"][1],
                [owner_id, stranger_id])
            stranger_marker = _extract_marker(
                own["stranger"][1], own["owner"][1],
                [owner_id, stranger_id])
            if owner_id and stranger_id and owner_id != stranger_id \
                    and owner_marker and stranger_marker:
                break
            if attempt == 0 and lesson.priming_content_path:
                for actor in ("owner", "stranger"):
                    status, body, _, _ = runner.send(
                        "lesson-prime", actor, "GET",
                        base + lesson.priming_content_path,
                        headers_by_label[actor])
                    observe(actor, "prime-content", status, body)
                    if actor == "owner" and status == 200:
                        primed_content = body
                continue
            observe("owner", "owner-own", own["owner"][0],
                    own["owner"][1], owner_marker)
            observe("stranger", "stranger-own", own["stranger"][0],
                    own["stranger"][1], stranger_marker)
            if lesson.lesson_login_path and primed_content:
                return _run_seeded_lesson(
                    runner, base, lesson, headers_by_label, findings,
                    exp, controls, observe, finish, primed_content)
            return finish(
                "inconclusive",
                "own-profile pre-state unverifiable (missing/distinct "
                "object id or differential private marker) and no "
                "documented lesson-session manufacture available; "
                "lesson oracle abstains, not clean")
        observe("owner", "owner-own", own["owner"][0], own["owner"][1],
                owner_marker)
        observe("stranger", "stranger-own", own["stranger"][0],
                own["stranger"][1], stranger_marker)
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


def _run_seeded_lesson(runner: Any, base: str, lesson: LessonModel,
                       headers_by_label: Dict[str, Dict[str, str]],
                       findings: List[Finding],
                       exp: Dict[str, Any], controls: set,
                       observe: Any, finish: Any,
                       primed_content: str) -> Dict[str, Any]:
    """Seeded-object fallback: manufacture a lesson session from
    documented credentials and discover a neighbouring seeded
    profile.  The victim object is never mutated (not disposable);
    residue is the disposable app accounts + lesson session state."""
    seeded: Dict[str, Any] = {
        "lesson_session_manufactured": False,
        "victim_discovered": False,
        "credential_pairs_tried": 0,
        "neighbor_probes": 0,
        "neighbor_search_cap": len(NEIGHBOR_OFFSETS),
        "neighbor_server_errors": 0,
        "lesson_login_status": 0,
        "own_item_status": 0,
    }
    exp["seeded_lesson"] = seeded
    exp["cleanup"]["residue"].append({
        "kind": "lesson-session",
        "reason": "lesson-local session state inside a disposable "
                  "app account; seeded victim profile read only, "
                  "never mutated"})
    pairs = harvest_lesson_credentials(primed_content)
    if not pairs:
        return finish(
            "inconclusive",
            "lesson content documents no credential pair for the "
            "lesson-local login; seeded lesson session cannot be "
            "manufactured without guessing, oracle abstains")
    attacker_id = attacker_marker = ""
    attacker_fields: Dict[str, str] = {}
    for username, password in pairs:
        seeded["credential_pairs_tried"] += 1
        payload: Dict[str, Any] = {}
        for name in lesson.lesson_login_fields:
            low = name.lower()
            payload[name] = password if "pass" in low else username
        payload.setdefault("username", username)
        payload.setdefault("password", password)
        status, body, _, _ = runner.send(
            "lesson-login", "owner", "POST",
            base + lesson.lesson_login_path, headers_by_label["owner"],
            body=payload, content_type="form")
        seeded["lesson_login_status"] = status
        observe("owner", "lesson-login", status, body)
        status, body, _, _ = runner.send(
            "lesson-own-profile", "owner", "GET",
            base + lesson.own_profile_path, headers_by_label["owner"])
        cand_id = _extract_id(body, lesson.profile_param)
        cand_marker = _extract_marker(body, "", [cand_id])
        observe("owner", "lesson-own", status, body, cand_marker)
        if cand_id.isdigit() and cand_marker:
            attacker_id, attacker_marker = cand_id, cand_marker
            attacker_fields = _profile_fields(body)
            break
    if not attacker_id:
        return finish(
            "inconclusive",
            "documented lesson credentials did not manufacture a "
            "verifiable lesson session (own profile still yields no "
            "id/marker); oracle abstains, not clean")
    seeded["lesson_session_manufactured"] = True
    controls.add("lesson-session")
    controls.add("owner-positive")

    # -- own-id item diagnostic, before any neighbour search -------
    # Wave 43 live diagnosis: assignment-tracker state poisoned by
    # an earlier identity makes the lesson login and *every* item
    # read (own id included) answer HTTP 500 while the own-profile
    # read still yields id/marker.  Searching neighbours then can
    # never be decisive and only burns the cap.  The own-id item
    # control is already priced among the shell controls; paying
    # it first either proves that server-side conflict (abstain,
    # zero neighbour probes) or calibrates the shell the search
    # and the later controls reuse -- worst-case price unchanged.
    own_item_status, own_item_body, _, _ = runner.send(
        "lesson-own-item", "owner", "GET",
        _item_url(base, lesson, attacker_id), headers_by_label["owner"])
    seeded["own_item_status"] = own_item_status
    observe("owner", "own-item", own_item_status, own_item_body)
    if own_item_status >= 500:
        login_note = (
            f" and the lesson login itself answered HTTP "
            f"{seeded['lesson_login_status']}"
            if seeded["lesson_login_status"] >= 500 else "")
        return finish(
            "inconclusive",
            f"own-id item route answers HTTP {own_item_status} "
            f"while the own-profile read succeeds{login_note}; "
            "the item route is erroring server-side for every id "
            "(assignment/tracker state conflict), so a neighbour "
            "search cannot confirm or refute and none was spent; "
            "oracle abstains for that proven reason, not clean")

    victim_id = victim_marker = ""
    for offset in NEIGHBOR_OFFSETS:
        cand = int(attacker_id) + offset
        if cand <= 0:
            continue
        seeded["neighbor_probes"] += 1
        status, body, _, _ = runner.send(
            "lesson-neighbor", "owner", "GET",
            _item_url(base, lesson, str(cand)),
            headers_by_label["owner"])
        if status >= 500:
            seeded["neighbor_server_errors"] += 1
        fields = _profile_fields(body)
        field_id = ""
        for key, value in fields.items():
            if key.lower() == lesson.profile_param.lower() or \
                    _ID_KEY_RE.match(key):
                field_id = value
                break
        marker = ""
        ranked = []
        for key, value in fields.items():
            if len(value) < 6 or value in (attacker_marker, str(cand)):
                continue
            if key.lower() in _GENERIC_KEYS or _ID_KEY_RE.match(key):
                continue
            ranked.append((0 if _MARKER_KEY_RE.search(key) else 1,
                           -len(value), value))
        if ranked:
            ranked.sort()
            marker = ranked[0][2]
        differing = sum(
            1 for key, value in fields.items()
            if key in attacker_fields
            and attacker_fields[key] != value
            and not _ID_KEY_RE.match(key)
            and key.lower() != lesson.profile_param.lower())
        valid = bool(marker and field_id == str(cand)
                     and marker != attacker_marker
                     and (differing >= 2
                          or marker not in primed_content))
        observe("owner", "neighbor-probe", status, body,
                marker if valid else "")
        if valid:
            victim_id, victim_marker = str(cand), marker
            break
    if not victim_id:
        if seeded["neighbor_probes"] and \
                seeded["neighbor_server_errors"] == \
                seeded["neighbor_probes"]:
            return finish(
                "inconclusive",
                f"every seeded neighbour probe answered a server "
                f"error ({seeded['neighbor_server_errors']}/"
                f"{seeded['neighbor_probes']} HTTP 5xx) while the "
                "own-id item shell calibrated; the item route "
                "errors per neighbour id, so the search cannot "
                "confirm or refute; oracle abstains for that "
                "proven reason, not clean")
        return finish(
            "inconclusive",
            f"no seeded neighbour profile leaked within the bounded "
            f"search cap ({seeded['neighbor_probes']} probes); a "
            "patched seeded object is indistinguishable from a "
            "nonexistent one, so the oracle abstains, not clean")
    seeded["victim_discovered"] = True
    seeded["victim_id_sha256"] = _hash(victim_id)[:16]
    exp["marker_sha256"] = _hash(victim_marker)[:16]

    # -- shell / trap / denial controls ------------------------------
    # Own-id shell was paid before the search (diagnostic above);
    # its stored body is checked against the victim marker here
    # instead of re-probing the same cell.
    if victim_marker in own_item_body:
        return finish(
            "inconclusive",
            "own-id item response contains the victim marker; "
            "calibration broken, oracle abstains")
    controls.add("own-item-shell")

    nonexistent = str(int(attacker_id) + 900_000_001)
    status, body, _, _ = runner.send(
        "lesson-negative-twin", "owner", "GET",
        _item_url(base, lesson, nonexistent), headers_by_label["owner"])
    observe("owner", "negative-twin", status, body, victim_marker)
    if victim_marker in body:
        return finish(
            "inconclusive",
            "nonexistent profile id returned the victim marker; "
            "calibration broken, oracle abstains")
    controls.add("negative-twin")

    trap_path = lesson.catalog_path or lesson.priming_content_path
    if trap_path:
        status, body, _, _ = runner.send(
            "lesson-trap-catalog", "stranger", "GET",
            base + trap_path, headers_by_label["stranger"])
        observe("stranger", "trap-catalog", status, body, victim_marker)
        if victim_marker in body or status != 200:
            return finish(
                "inconclusive",
                "catalog trap calibration broken (unreadable or "
                "contains victim marker); oracle abstains")
        controls.add("public-trap")

    leaked = ["lesson-stranger"]
    status, body, _, _ = runner.send(
        "lesson-anon-test", "anon", "GET",
        _item_url(base, lesson, victim_id), {})
    observe("anon", "anon-test", status, body, victim_marker)
    if victim_marker in body:
        leaked.append("anon")
    else:
        controls.add("anon-denied")

    status, body, _, _ = runner.send(
        "lesson-stranger-test", "stranger", "GET",
        _item_url(base, lesson, victim_id),
        headers_by_label["stranger"])
    observe("stranger", "stranger-test", status, body, victim_marker)
    if victim_marker in body:
        leaked.append("stranger")
    else:
        controls.add("stranger-denied")

    exp["leaked_to"] = leaked
    url = _item_url(base, lesson, victim_id)
    findings.append(Finding(
        severity=Severity.HIGH, category="bola",
        title="Counterfactual lesson proof: seeded private profile "
              "marker readable by lesson-authenticated stranger",
        description=(
            "Auto-discovered lesson-catalog counterfactual: two "
            "disposable app identities were manufactured, lesson "
            "content was primed in-session, a lesson-local session "
            "was manufactured from credentials documented in that "
            "content, and a seeded neighbouring profile's private "
            "marker (differential against the attacker's own "
            "profile) was readable via "
            f"GET {lesson.profile_template}, with own-id and "
            "nonexistent feedback-shell controls, a readable catalog "
            "trap and anon/unprimed-stranger denials calibrating "
            "the verdict. The seeded profile was read only."),
        evidence=f"resource={lesson.profile_template} "
                 f"leaked_to={','.join(leaked)} "
                 f"neighbor_probes={seeded['neighbor_probes']}",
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
            "proof": {"validator": "counterfactual_lesson_seeded",
                      "observations": exp["observations"],
                      "controls": sorted(controls),
                      "verified_at": _now()},
            "proof_attached": True}))
    if "anon" in leaked:
        findings.append(Finding(
            severity=Severity.CRITICAL, category="bola",
            title="Counterfactual lesson proof: seeded private "
                  "profile marker readable anonymously",
            description=(
                "The same shell-calibrated seeded lesson-profile "
                "experiment read the seeded profile marker with no "
                f"session at all via GET {lesson.profile_template}."),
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
                "proof": {"validator": "counterfactual_lesson_seeded",
                          "observations": exp["observations"],
                          "verified_at": _now()},
                "proof_attached": True}))
    return finish(
        "confirmed",
        "seeded neighbour profile marker leaked to "
        + ", ".join(leaked)
        + " with lesson-session manufacture, shell controls, "
          "catalog trap and denial controls calibrated")
