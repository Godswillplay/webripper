"""Mandatory-literal prefilter for per-line regex detector batteries.

Several specialist lanes run ~100 regex patterns against every input
line.  Most patterns contain a literal keyword that any match must
contain (e.g. ``ssl[-_]?mode`` must contain ``mode``); when that
keyword is absent from the line the regex cannot match and running it
is pure waste.  This module extracts, from the regex AST, a set of
alternative literal substrings of which at least one must appear in
any match, and skips the regex when none appears in the
(case-folded) text.

Soundness rules (conservative -- anything doubtful yields no
prefilter, never a wrong skip):

* A sequence contributes the best candidate among its elements;
  adjacent literal characters merge into one longer literal.
* An alternation contributes the union of its branches' candidates,
  and only when *every* branch has one.
* A repeat contributes its body's candidate only when ``min >= 1``.
* Character classes, categories, anchors, lookarounds, backrefs and
  ``.`` contribute nothing.
* Candidates whose shortest alternative is under 2 characters are
  discarded (too weak to pay for the check).

Case handling: literals and text are both ``str.casefold()``-ed, with
dotless ``ı`` folded to ``i`` (``re.IGNORECASE`` equates them, and
casefold alone does not).  Kelvin sign / long-s / final-sigma are
already unified by casefold.  A case-sensitive pattern is still safe:
if the text contains the literal verbatim it contains its casefold.
"""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, Optional, Tuple

try:  # private but stable across CPython 3.11+; absence just disables us
    from re import _parser as _re_parser
except Exception:  # pragma: no cover
    _re_parser = None  # type: ignore[assignment]

_MIN_LITERAL = 2
_MAX_ALTERNATIVES = 64
_CACHE_LIMIT = 4096

# (pattern, flags) -> (compiled, required literals tuple or None).
# flags == -1 marks a mandatory-fragment entry (see may_match_fragment);
# its compiled pattern is the fragment itself and is never searched.
_cache: Dict[Tuple[str, int], Tuple["re.Pattern[str]", Optional[Tuple[str, ...]]]] = {}
# Single-entry fold cache: detector batteries run many patterns against
# the same line object consecutively.  Long texts (whole documents)
# additionally go in a small identity-checked dict so interleaved line
# scans do not force refolding a megabyte document.
_last_text: Optional[str] = None
_last_folded: str = ""
_long_fold_cache: Dict[int, Tuple[str, str]] = {}


def _fold(text: str) -> str:
    return text.casefold().replace("ı", "i")


def _folded(text: str) -> str:
    global _last_text, _last_folded
    if text is _last_text:
        return _last_folded
    if len(text) > 512:
        hit = _long_fold_cache.get(id(text))
        if hit is not None and hit[0] is text:
            _last_text, _last_folded = text, hit[1]
            return hit[1]
        folded = _fold(text)
        if len(_long_fold_cache) > 16:
            _long_fold_cache.clear()
        _long_fold_cache[id(text)] = (text, folded)
    else:
        folded = _fold(text)
    _last_text, _last_folded = text, folded
    return folded


def _required(node) -> Optional[FrozenSet[str]]:
    """Literals of which any match of ``node`` must contain at least one.

    ``node`` is a parsed subpattern (sequence of (op, arg) pairs).
    Returns None when no sound candidate exists.
    """
    best: Optional[FrozenSet[str]] = None
    best_score: Optional[Tuple[int, int]] = None

    def consider(cand: Optional[FrozenSet[str]]) -> None:
        nonlocal best, best_score
        if not cand:
            return
        score = (min(len(c) for c in cand), -len(cand))
        if best_score is None or score > best_score:
            best, best_score = cand, score

    run: list = []

    def flush_run() -> None:
        if run:
            consider(frozenset({_fold("".join(run))}))
            run.clear()

    for op, arg in node:
        name = getattr(op, "name", str(op))
        if name == "LITERAL":
            run.append(chr(arg))
            continue
        flush_run()
        if name == "BRANCH":
            union = set()
            for branch in arg[1]:
                req = _required(branch)
                if not req:
                    union = None
                    break
                union.update(req)
            consider(frozenset(union) if union else None)
        elif name == "SUBPATTERN":
            consider(_required(arg[-1]))
        elif name == "ATOMIC_GROUP":
            consider(_required(arg))
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            lo, _hi, inner = arg
            if lo >= 1:
                consider(_required(inner))
        elif name == "IN":
            chars = set()
            ok = True
            for sub_op, sub_arg in arg:
                sub_name = getattr(sub_op, "name", str(sub_op))
                if sub_name == "LITERAL":
                    chars.add(_fold(chr(sub_arg)))
                elif sub_name == "RANGE" and sub_arg[1] - sub_arg[0] <= 8:
                    chars.update(
                        _fold(chr(c)) for c in range(sub_arg[0], sub_arg[1] + 1))
                else:
                    ok = False
                    break
            if ok and chars:
                consider(frozenset(chars))
        # AT / ANY / CATEGORY / ASSERT / GROUPREF / NOT_LITERAL / ... :
        # no mandatory literal; contributes nothing.
    flush_run()
    return best


def _extract(pattern: str, flags: int) -> Optional[Tuple[str, ...]]:
    if _re_parser is None:
        return None
    try:
        req = _required(_re_parser.parse(pattern, flags))
    except Exception:
        return None
    if req and len(req) <= _MAX_ALTERNATIVES and \
            min(len(c) for c in req) >= _MIN_LITERAL:
        return tuple(sorted(req, key=len, reverse=True))
    return None


def _compiled(pattern: str, flags: int):
    key = (pattern, flags)
    hit = _cache.get(key)
    if hit is not None:
        return hit
    entry = (re.compile(pattern, flags), _extract(pattern, flags))
    if len(_cache) > _CACHE_LIMIT:
        _cache.clear()
    _cache[key] = entry
    return entry


def required_literals(pattern: str, flags: int = 0) -> Optional[FrozenSet[str]]:
    """Prefilter literals for ``pattern`` or None if none are sound/useful."""
    literals = _compiled(pattern, flags)[1]
    return frozenset(literals) if literals is not None else None


def search(pattern: str, text: str, flags: int = 0):
    """``re.search`` with compile cache + mandatory-literal prefilter."""
    hit = _cache.get((pattern, flags))
    if hit is None:
        hit = _compiled(pattern, flags)
    compiled, literals = hit
    if literals is not None:
        folded = _folded(text)
        for lit in literals:
            if lit in folded:
                break
        else:
            return None
    return compiled.search(text)


def match(pattern: str, text: str, flags: int = 0):
    """``re.match`` with compile cache + mandatory-literal prefilter."""
    hit = _cache.get((pattern, flags))
    if hit is None:
        hit = _compiled(pattern, flags)
    compiled, literals = hit
    if literals is not None:
        folded = _folded(text)
        for lit in literals:
            if lit in folded:
                break
        else:
            return None
    return compiled.match(text)


def sub(pattern: str, repl, text: str, count: int = 0, flags: int = 0) -> str:
    """``re.sub`` with compile cache + mandatory-literal prefilter."""
    hit = _cache.get((pattern, flags))
    if hit is None:
        hit = _compiled(pattern, flags)
    compiled, literals = hit
    if literals is not None:
        folded = _folded(text)
        for lit in literals:
            if lit in folded:
                break
        else:
            return text
    return compiled.sub(repl, text, count=count)


def may_match_fragment(pattern: str, text: str) -> bool:
    """False only when a mandatory fragment ``pattern`` cannot match ``text``.

    Sound when the fragment is a mandatory part of a larger regex
    (e.g. a key pattern followed by an on/off value): any match of the
    whole must contain one of the fragment's literals.
    """
    hit = _cache.get((pattern, -1))
    if hit is None:
        try:
            compiled = re.compile(pattern)
        except re.error:
            compiled = re.compile(r"(?!)")
        hit = (compiled, _extract(pattern, 0))
        if len(_cache) > _CACHE_LIMIT:
            _cache.clear()
        _cache[(pattern, -1)] = hit
    literals = hit[1]
    if literals is None:
        return True
    folded = _folded(text)
    for lit in literals:
        if lit in folded:
            return True
    return False
