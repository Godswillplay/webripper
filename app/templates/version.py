"""
Clean-room version confirmation for declarative HTTP check templates.

Problem: CVE templates are surface fingerprints -- a patched product
serves the same sign-in page as a vulnerable one, so a fingerprint match
alone cannot tell them apart.  A template may therefore declare, next to
its matchers, where the product version is observable in the probe
response (a header, a body regex capture, a ``<meta>`` tag, or a JSON
path) and which versions are affected.  The runner then grades:

  - version observed and inside the affected range -> *confirmed*
    (higher confidence; VERIFIED when the negative control also passes)
  - version observed at/after the fixed release, or outside the
    affected range -> *refuted* (match suppressed, reason recorded)
  - no version observable (or sources disagree) -> *unobserved* /
    *conflict*: fingerprint-only, capped at POSSIBLE

Wave 27 accounts for the templates that fit none of that cleanly,
with three explicit modes instead of a misleading range:

  - ``mode: range`` (default) as above, plus an optional
    ``inconclusive:`` range for builds the vendor never evaluated
    (end-of-life trains, a train whose fixed build is not reliably
    known): observed there -> *inconclusive*, capped at POSSIBLE,
    never suppressed as patched and never confirmed;
  - ``mode: disclosure`` for templates whose finding *is* the
    disclosed version (nginx/Tomcat/WordPress banners): any observed
    version confirms, none observed stays POSSIBLE;
  - ``mode: unobservable`` for products whose version scheme cannot
    be graded from the probed surface (named release families with
    patch/hotfix/week qualifiers): a documented ``reason:`` is
    required, any build string found is recorded verbatim, and the
    match is always capped at POSSIBLE -- never VERIFIED, never
    suppressed.

Version comparison is semver-ish, not strict semver: dotted numeric
segments compare numerically (``2.4.9 < 2.4.49``), missing segments are
zero (``1.2 == 1.2.0``), a leading ``v`` and ``+build`` metadata are
ignored, prerelease markers (``alpha``/``beta``/``rc``/...) sort before
the release, and vendor post-release markers (``-h3`` hotfix, ``R2``
release train, ``U2`` update, ``p1`` patch) sort after it.  Affected
ranges support ``<``, ``<=``, ``>``, ``>=``, ``==``, ``!=``, bare
equality, ``1.2.x`` wildcards, ``a - b`` / ``a..b`` inclusive ranges,
comma/space AND clauses, and ``||`` OR groups (multi-branch fixes).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

_MAX_PATTERN_LEN = 1024
_MAX_HAYSTACK = 512_000
_MAX_VERSION_LEN = 64

_PRERELEASE_MARKERS = frozenset({
    "alpha", "beta", "rc", "pre", "preview", "dev", "snapshot",
    "milestone", "m", "a", "b", "ea", "nightly", "canary",
})
_POSTRELEASE_MARKERS = frozenset({
    "h", "hotfix", "p", "patch", "u", "update", "r", "sp", "sr",
    "build", "release", "final", "ga",
})
# Vendor spellings of the same post-release step must order identically:
# vCenter "8.0 Update 2d" == "8.0U2d", PAN-OS "11.1.2 hotfix 3" == "-h3".
_MARKER_ALIASES = {
    "update": "u", "hotfix": "h", "patch": "p", "release": "r",
    "final": "ga", "alpha": "a", "beta": "b",
}

_VERSION_CHARS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-_+ ]*$")
_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
_VERSION_TOKEN_RE = re.compile(
    r"[vV]?(\d+(?:\.\d+)*[A-Za-z]+\d+(?:\.\d+)*[A-Za-z]?"
    r"|\d+(?:\.\d+){1,}(?:[A-Za-z](?![0-9A-Za-z]))?"
    r"(?:[-_][A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?)"
)


def is_catastrophic_regex(pattern: str) -> bool:
    """Heuristic ReDoS screen for template-supplied version regexes.

    Refuses a quantified group whose body itself contains a quantifier
    or alternation (``(a+)+$`` shapes); bounded repeats stay allowed.
    """
    if not isinstance(pattern, str) or len(pattern) > _MAX_PATTERN_LEN:
        return True
    stack: List[bool] = []
    i, n, in_class = 0, len(pattern), False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            stack.append(False)
            if pattern.startswith("?", i + 1):
                j = i + 2
                while j < n and pattern[j] not in "):":
                    j += 1
                if j < n and pattern[j] == ")":
                    stack.pop()
                i = j
        elif ch == ")":
            inner_risky = stack.pop() if stack else False
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in ("+", "*") and inner_risky:
                return True
            if stack and (inner_risky or nxt in ("+", "*", "?", "{")):
                stack[-1] = True
        elif ch in ("+", "*", "?", "|"):
            if stack:
                stack[-1] = True
        elif ch == "{":
            if re.match(r"\{\d*(,\d*)?\}", pattern[i:]) and stack:
                stack[-1] = True
        i += 1
    return False


def _safe_search(pattern: str, haystack: str, flags: int = 0):
    if is_catastrophic_regex(pattern):
        return None
    try:
        return re.search(pattern, haystack[:_MAX_HAYSTACK], flags)
    except re.error:
        return None


# ---------------------------------------------------------------- versions

@dataclass(frozen=True)
class Version:
    """A parsed, comparable product version."""
    raw: str
    segments: Tuple[Tuple[int, int, str], ...]

    def __str__(self) -> str:
        return self.raw


def parse_version(value: Any) -> Optional[Version]:
    """Parse *value* into a comparable :class:`Version`, or ``None``."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip().strip("'\"")
    if not text or len(text) > _MAX_VERSION_LEN:
        return None
    if text[0] in "vV" and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    text = text.split("+", 1)[0].strip()  # build metadata never orders
    if not text or not _VERSION_CHARS_RE.match(text):
        return None
    tokens = _TOKEN_RE.findall(text)
    if not tokens or not any(t.isdigit() for t in tokens):
        return None
    # Reject prose: every separator-delimited chunk must hold a token and
    # the text must start with a digit (after the optional leading v).
    if not text[0].isdigit():
        return None
    segments: List[Tuple[int, int, str]] = []
    token_matches = list(_TOKEN_RE.finditer(text))
    numeric_seen = 0
    for idx, tok_match in enumerate(token_matches):
        tok = tok_match.group(0)
        if tok.isdigit():
            numeric_seen += 1
            segments.append((2, int(tok), ""))
        else:
            marker = _MARKER_ALIASES.get(tok.lower(), tok.lower())
            # A trailing patch letter glued to the last number
            # (OpenSSL 1.1.1q, vCenter 8.0U2d) is a post-release
            # increment, not a prerelease.
            attached_patch_letter = (
                len(tok) == 1 and idx == len(token_matches) - 1
                and numeric_seen >= 2 and idx > 0
                and token_matches[idx - 1].end() == tok_match.start()
                and token_matches[idx - 1].group(0).isdigit())
            if marker in _POSTRELEASE_MARKERS or attached_patch_letter:
                segments.append((3, 0, marker))
            else:
                # Prerelease and unknown alpha markers sort before the
                # plain release (1.0-rc1 < 1.0), never after it.
                segments.append((1, 0, marker))
    return Version(raw=str(value).strip(), segments=tuple(segments))


def compare_versions(a: Any, b: Any) -> Optional[int]:
    """Return -1/0/1 comparing two versions, ``None`` if unparseable."""
    va = a if isinstance(a, Version) else parse_version(a)
    vb = b if isinstance(b, Version) else parse_version(b)
    if va is None or vb is None:
        return None
    width = max(len(va.segments), len(vb.segments))
    pad = (2, 0, "")
    sa = va.segments + (pad,) * (width - len(va.segments))
    sb = vb.segments + (pad,) * (width - len(vb.segments))
    if sa < sb:
        return -1
    if sa > sb:
        return 1
    return 0


# ------------------------------------------------------------------- ranges

@dataclass(frozen=True)
class _Clause:
    op: str
    version: Version


_CLAUSE_RE = re.compile(
    r"(<=|>=|==|!=|<|>|=)?\s*"
    r"([vV]?\d+(?:\.\d+)*[A-Za-z]+\d+(?:\.\d+)*[A-Za-z]?"
    r"|[vV]?\d+(?:\.(?:\d+|[xX*]))*(?:[A-Za-z](?![0-9A-Za-z]))?"
    r"(?:[-_][A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?)"
)
_HYPHEN_RANGE_RE = re.compile(
    r"([vV]?\d[^\s,|]*)\s+-\s+([vV]?\d[^\s,|]*)")
_DOT_RANGE_RE = re.compile(r"([vV]?\d[^\s,|]*?)\.\.([vV]?\d[^\s,|]*)")


def _wildcard_clauses(token: str) -> Optional[List[_Clause]]:
    parts = token.lstrip("vV").split(".")
    if not any(p.lower() in ("x", "*") for p in parts):
        return None
    fixed: List[int] = []
    for part in parts:
        if part.lower() in ("x", "*"):
            break
        if not part.isdigit():
            return None
        fixed.append(int(part))
    if not fixed:
        return []  # bare "x" matches everything
    low = ".".join(str(n) for n in fixed)
    high_parts = fixed[:-1] + [fixed[-1] + 1]
    high = ".".join(str(n) for n in high_parts)
    return [_Clause(">=", parse_version(low)),  # type: ignore[arg-type]
            _Clause("<", parse_version(high))]  # type: ignore[arg-type]


def parse_affected_spec(spec: str) -> List[List[_Clause]]:
    """Parse an affected-range spec into OR groups of AND clauses.

    Raises ``ValueError`` on anything unparseable so template authors
    get a recorded skip reason instead of a silently ignored range.
    """
    text = str(spec or "").strip()
    if not text:
        raise ValueError("empty affected range")
    text = _HYPHEN_RANGE_RE.sub(r">=\1, <=\2", text)
    text = _DOT_RANGE_RE.sub(r">=\1, <=\2", text)
    groups: List[List[_Clause]] = []
    for group_text in text.split("||"):
        clauses: List[_Clause] = []
        pos = 0
        for match in _CLAUSE_RE.finditer(group_text):
            between = group_text[pos:match.start()].strip(" ,")
            if between:
                raise ValueError(
                    f"unparseable affected range near {between!r} in {spec!r}")
            pos = match.end()
            op = match.group(1) or "=="
            token = match.group(2)
            wild = _wildcard_clauses(token)
            if wild is not None:
                if op not in ("==", "="):
                    raise ValueError(
                        f"wildcard version {token!r} cannot take operator {op!r}")
                clauses.extend(wild)
                continue
            version = parse_version(token)
            if version is None:
                raise ValueError(f"unparseable version {token!r} in {spec!r}")
            clauses.append(_Clause("==" if op == "=" else op, version))
        tail = group_text[pos:].strip(" ,")
        if tail:
            raise ValueError(
                f"unparseable affected range near {tail!r} in {spec!r}")
        if not clauses:
            raise ValueError(f"empty clause group in affected range {spec!r}")
        groups.append(clauses)
    return groups


def _clause_holds(clause: _Clause, version: Version) -> bool:
    cmp = compare_versions(version, clause.version)
    if cmp is None:
        return False
    return {
        "<": cmp < 0, "<=": cmp <= 0, ">": cmp > 0, ">=": cmp >= 0,
        "==": cmp == 0, "!=": cmp != 0,
    }[clause.op]


def version_in_affected(version: Any, spec: str) -> Optional[bool]:
    """True iff *version* falls in affected-range *spec* (None: bad input)."""
    parsed = version if isinstance(version, Version) else parse_version(version)
    if parsed is None:
        return None
    try:
        groups = parse_affected_spec(spec)
    except ValueError:
        return None
    return any(all(_clause_holds(c, parsed) for c in group)
               for group in groups)


# --------------------------------------------------------------- extraction

def _capture(match: "re.Match", group: int) -> Optional[str]:
    if "version" in match.re.groupindex:
        value = match.group("version")
        if value:
            # Vendor build form split across the page, e.g. Citrix
            # "13.0 build 47.24": a (?P<build>...) group is appended as
            # further dotted segments (13.0.47.24) so it compares
            # against the fixed-build range.
            if "build" in match.re.groupindex:
                build = match.group("build")
                if build:
                    return f"{value}.{build.strip(' .-_')}"
            return value
    try:
        value = match.group(group)
    except IndexError:
        value = None
    if value is None and match.groups():
        value = match.group(1)
    if value is None:
        value = match.group(0)
    return value


def _version_from_text(text: str, regex: str, group: int) -> Optional[str]:
    if regex:
        match = _safe_search(regex, text, re.IGNORECASE)
        return _capture(match, group) if match else None
    match = _VERSION_TOKEN_RE.search(text or "")
    if match:
        return match.group(1)
    stripped = (text or "").strip()
    return stripped if parse_version(stripped) is not None else None


_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(
    r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")


def _meta_content(body: str, name: str) -> Optional[str]:
    wanted = name.strip().lower()
    for tag in _META_TAG_RE.finditer(body[:_MAX_HAYSTACK]):
        attrs = {}
        for attr in _ATTR_RE.finditer(tag.group(0)):
            value = attr.group(2)
            if value is None:
                value = attr.group(3)
            if value is None:
                value = attr.group(4)
            attrs[attr.group(1).lower()] = value or ""
        label = (attrs.get("name") or attrs.get("property") or "").lower()
        if label == wanted and attrs.get("content"):
            return attrs["content"]
    return None


def _json_path_value(body: str, path: str) -> Optional[str]:
    try:
        data = json.loads(body[:_MAX_HAYSTACK])
    except (ValueError, TypeError):
        return None
    current: Any = data
    for segment in [s for s in str(path).split(".") if s != ""]:
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list) and segment.isdigit() \
                and int(segment) < len(current):
            current = current[int(segment)]
        else:
            return None
    if isinstance(current, (str, int, float)) and not isinstance(current, bool):
        return str(current)
    return None


def extract_versions(check: Any, headers: Dict[str, str],
                     body: str,
                     keep_unparseable: bool = False) -> List[Dict[str, Any]]:
    """Extract every observable version from a probe response.

    *headers* keys are matched case-insensitively.  Returns one dict per
    source that produced a parseable version: ``version``, ``source``
    (human-readable provenance) and ``raw`` captured text.  With
    *keep_unparseable* (unobservable mode) a captured vendor build
    string is kept verbatim even though it cannot be ordered.
    """
    lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    observed: List[Dict[str, Any]] = []
    for source in getattr(check, "sources", []) or []:
        stype = str(getattr(source, "type", "") or "").lower()
        regex = str(getattr(source, "regex", "") or "")
        group = int(getattr(source, "group", 1) or 1)
        raw: Optional[str] = None
        provenance = stype
        if stype == "header":
            header_name = str(getattr(source, "header", "") or "")
            value = lower_headers.get(header_name.lower())
            provenance = f"header {header_name}"
            if value is not None:
                raw = _version_from_text(value, regex, group)
        elif stype == "body":
            provenance = "body"
            if regex:
                raw = _version_from_text(body or "", regex, group)
        elif stype == "meta":
            meta_name = str(getattr(source, "name", "") or "")
            provenance = f"meta {meta_name}"
            content = _meta_content(body or "", meta_name)
            if content is not None:
                raw = _version_from_text(content, regex, group)
        elif stype == "json":
            json_path = str(getattr(source, "path", "") or "")
            provenance = f"json {json_path}"
            value = _json_path_value(body or "", json_path)
            if value is not None:
                raw = _version_from_text(value, regex, group)
        if raw is None:
            continue
        if parse_version(raw) is None and not keep_unparseable:
            continue
        observed.append({
            "version": str(raw).strip(),
            "source": provenance,
            "raw": str(raw).strip(),
        })
    return observed


# ------------------------------------------------------------------ verdict

@dataclass
class VersionVerdict:
    """Outcome of confirming a fingerprint match against the version."""
    # confirmed | refuted | unobserved | conflict | inconclusive |
    # unobservable
    status: str = "unobserved"
    mode: str = "range"  # range | disclosure | unobservable
    product: str = ""
    affected: str = ""
    fixed_in: str = ""
    observed: List[Dict[str, Any]] = field(default_factory=list)
    reason: str = ""

    @property
    def observed_version(self) -> str:
        return self.observed[0]["version"] if self.observed else ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "mode": self.mode,
            "product": self.product,
            "affected": self.affected,
            "fixed_in": self.fixed_in,
            "observed": list(self.observed),
            "observed_version": self.observed_version,
            "reason": self.reason,
        }


def evaluate_version_check(check: Any, headers: Dict[str, str],
                           body: str) -> VersionVerdict:
    """Grade a matched fingerprint against its declared version check."""
    product = str(getattr(check, "product", "") or "product")
    affected = str(getattr(check, "affected", "") or "").strip()
    fixed_in = str(getattr(check, "fixed_in", "") or "").strip()
    inconclusive = str(getattr(check, "inconclusive", "") or "").strip()
    mode = str(getattr(check, "mode", "") or "range").strip().lower()
    if mode not in ("range", "disclosure", "unobservable"):
        mode = "range"
    note = str(getattr(check, "reason", "") or "").strip()

    if mode == "unobservable":
        # The version scheme cannot be graded from this surface; record
        # any build string verbatim and cap at POSSIBLE.  Never
        # confirm, never suppress -- a range here would mislead.
        observed = extract_versions(check, headers, body,
                                    keep_unparseable=True)
        verdict = VersionVerdict(
            status="unobservable", mode=mode, product=product,
            affected=affected, fixed_in=fixed_in, observed=observed)
        verdict.reason = (
            note or f"{product} version is not reliably observable or "
            "orderable from the probed surface")
        verdict.reason += "; fingerprint-only match, capped at POSSIBLE"
        if observed:
            builds = ", ".join(sorted({e["version"] for e in observed}))
            verdict.reason += f" (build string observed: {builds})"
        return verdict

    observed = extract_versions(check, headers, body)
    verdict = VersionVerdict(
        status="unobserved", mode=mode, product=product,
        affected=affected, fixed_in=fixed_in, observed=observed)

    if not observed:
        verdict.reason = (
            f"no {product} version observable in the probe response; "
            "fingerprint-only match, capped at POSSIBLE")
        return verdict

    versions = ", ".join(sorted({e["version"] for e in observed}))

    if mode == "disclosure":
        # The finding is the disclosed version itself; observing one
        # confirms it, whatever the number is.
        verdict.status = "confirmed"
        verdict.reason = f"observed {product} version {versions} disclosed"
        return verdict

    fixed_version = parse_version(fixed_in) if fixed_in else None
    # True: inside affected.  False: patched/outside.  None: vendor
    # never evaluated this train -- inconclusive, not patched.
    outcomes: List[Optional[bool]] = []
    for entry in observed:
        version = parse_version(entry["version"])
        if version is None:
            continue
        if inconclusive and version_in_affected(version, inconclusive):
            outcomes.append(None)
            continue
        if fixed_version is not None \
                and (compare_versions(version, fixed_version) or 0) >= 0:
            outcomes.append(False)
            continue
        if affected:
            inside = version_in_affected(version, affected)
            outcomes.append(bool(inside))
        elif fixed_version is not None:
            outcomes.append(True)  # below fixed-in, no narrower range
        else:
            outcomes.append(False)

    if outcomes and all(o is True for o in outcomes):
        verdict.status = "confirmed"
        rng = affected or f"<{fixed_in}"
        verdict.reason = (
            f"observed {product} {versions} inside affected range {rng}")
    elif outcomes and all(o is False for o in outcomes):
        verdict.status = "refuted"
        if fixed_in and all(
                (lambda c: c is not None and c >= 0)(
                    compare_versions(e["version"], fixed_in))
                for e in observed):
            verdict.reason = (
                f"observed {product} {versions} is at/after fixed-in "
                f"{fixed_in}; fingerprint match suppressed as patched")
        else:
            verdict.reason = (
                f"observed {product} {versions} is outside affected "
                f"range {affected or '<' + fixed_in}; fingerprint match "
                "suppressed")
    elif outcomes and all(o is None for o in outcomes):
        verdict.status = "inconclusive"
        verdict.reason = (
            f"observed {product} {versions} is in a range the vendor "
            f"did not evaluate for this issue ({inconclusive}); neither "
            "confirmed nor patched, capped at POSSIBLE")
    else:
        verdict.status = "conflict"
        verdict.reason = (
            f"version sources disagree for {product} ({versions}); "
            "fingerprint-only match, capped at POSSIBLE")
    return verdict
