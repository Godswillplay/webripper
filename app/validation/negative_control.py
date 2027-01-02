"""
Universal negative-control gate for WebRipper's truth kernel.

A proof-gated VERIFIED claim is a differential claim: the probe produced a
signal that a control -- benign value, random path, bogus credential,
unauthenticated actor, deleted/nonexistent object, patched twin -- did not.
This module is the single place that decides whether a finding carries such
a control and whether it stayed silent, whatever scanner or validator
produced the finding.

Canonical record (what new producers should attach, via
``silent_control`` / ``fired_control`` / ``attach_negative_control`` or
``BaseValidator.package_proof(negative_control=...)``)::

    {"kind": "benign_value", "status": "silent", "signal_present": False,
     ...observations...}

Legacy shapes already emitted across the tree are interpreted generically:
``negative_control`` / ``negative_controls`` dicts in metadata, proof, or
proof.extra (signal flags such as ``baseline_has_header: False``, explicit
status words, or a concrete control observation), template
``negative_control_matched`` / ``negative_control_status`` metadata,
counterfactual ``controls_satisfied`` entries and patched-``twin`` outcomes,
and captured baseline/control response bodies -- the last is checked
computably against the evidence quote, so a quote that also appears in the
baseline fires the control no matter what was claimed.

Verdicts: ``silent`` (VERIFIED may stand), ``fired`` / ``inconclusive`` /
``missing`` (VERIFIED downgrades to POSSIBLE in the receipt gate).
Contradictions resolve to ``fired``: the safest reading wins.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

SILENT = "silent"
FIRED = "fired"
INCONCLUSIVE = "inconclusive"
MISSING = "missing"

_REASON = {
    FIRED: "negative_control_fired",
    INCONCLUSIVE: "negative_control_inconclusive",
    MISSING: "missing_negative_control",
}

_SILENT_WORDS = {
    "silent", "passed", "pass", "refuted", "denied", "rejected",
    "not_matched", "no_match", "no_signal", "absent", "clean",
    "not_present", "blocked", "ok",
}
_FIRED_WORDS = {
    "fired", "matched", "matched_same_as_probe", "same_as_probe",
    "confirmed", "signal_present", "present", "leaked", "accepted",
    "allowed", "failed", "fail",
}
_INCONCLUSIVE_WORDS = {
    "inconclusive", "inconclusive_status", "error", "skipped",
    "skipped_scope_or_budget", "unknown", "not_run", "unavailable",
}
_MISSING_WORDS = {"not_configured", "missing", "none", ""}

# Boolean keys inside a control dict that report the *signal* in the
# control: True means the control fired, False means it stayed silent.
_SIGNAL_KEY = re.compile(
    r"(signal|matched|fired|present|contains|contained|has_|marker|"
    r"leaked|accepted|allowed|reflected|vulnerable)")
# Boolean keys reporting the control was *denied*: True is silent.
_DENIED_KEY = re.compile(r"(denied|rejected|blocked|refused|silent|passed|pass)$")
# Concrete observation keys: a control dict carrying one of these was
# actually run and observed (producers only emit VERIFIED when it stayed
# silent; any fired flag above still overrides).
_OBSERVATION_KEY = re.compile(
    r"(status|status_code|elapsed|fields_resolved|response|body|"
    r"length|count|denied|rejected)")
# controls_satisfied entries that are negative controls.
_NEGATIVE_CONTROL_NAME = re.compile(
    r"(negative|deleted|nonexistent|non-existent|bogus|garbage|"
    r"unauthenticated|denied|rejected|patched-twin|trap|"
    r"random-path|benign)")


def silent_control(kind: str = "negative_control", **observations: Any) -> Dict[str, Any]:
    """Canonical silent negative-control record for producers."""
    record: Dict[str, Any] = {
        "kind": kind, "status": SILENT, "signal_present": False}
    record.update(observations)
    return record


def fired_control(kind: str = "negative_control", **observations: Any) -> Dict[str, Any]:
    """Canonical fired negative-control record (never VERIFIED)."""
    record: Dict[str, Any] = {
        "kind": kind, "status": FIRED, "signal_present": True}
    record.update(observations)
    return record


def attach_negative_control(finding: Any, control: Dict[str, Any]) -> Dict[str, Any]:
    """Attach a canonical control record to a finding's proof + metadata."""
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        meta = {}
        finding.metadata = meta
    meta["negative_control"] = control
    proof = meta.get("proof")
    if isinstance(proof, dict):
        proof["negative_control"] = control
    return control


def _word_status(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    word = value.strip().lower().replace("-", "_").replace(" ", "_")
    if word in _SILENT_WORDS:
        return SILENT
    if word in _FIRED_WORDS:
        return FIRED
    if word in _INCONCLUSIVE_WORDS:
        return INCONCLUSIVE
    if word in _MISSING_WORDS:
        return MISSING
    return None


def _interpret_control(value: Any) -> Optional[str]:
    """Interpret one negative-control value; None = no usable evidence."""
    if value is None or value is False:
        return MISSING
    if value is True:
        return INCONCLUSIVE  # claimed, but signal state unstated
    if isinstance(value, str):
        return _word_status(value) or INCONCLUSIVE
    if isinstance(value, (list, tuple)):
        verdicts = [v for v in (_interpret_control(v) for v in value)
                    if v is not None]
        if not verdicts:
            return MISSING
        if FIRED in verdicts:
            return FIRED
        if all(v == SILENT for v in verdicts):
            return SILENT
        return INCONCLUSIVE
    if not isinstance(value, dict):
        return INCONCLUSIVE
    if not value:
        return MISSING

    fired = silent = inconclusive = False
    observed = False
    for key, val in value.items():
        k = str(key).lower()
        if k in ("status", "outcome", "result", "verdict", "state"):
            st = _word_status(val)
            if st == FIRED:
                fired = True
            elif st == SILENT:
                silent = True
            elif st in (INCONCLUSIVE, MISSING):
                inconclusive = True
            elif isinstance(val, int):
                observed = True  # HTTP status of the control response
            continue
        if isinstance(val, bool):
            if "confirmation" in k or "positive" in k:
                continue  # positive-control evidence, not the negative one
            if k.endswith("_success") and any(
                    neg in k for neg in (
                        "false", "garbage", "wrong", "benign",
                        "control", "escaped", "nonexistent")):
                # false/garbage/wrong-condition control succeeded.
                if val:
                    fired = True
                else:
                    silent = True
                continue
            if _DENIED_KEY.search(k):
                if val:
                    silent = True
                else:
                    fired = True
            elif _SIGNAL_KEY.search(k):
                if val:
                    fired = True
                else:
                    silent = True
            continue
        if k in ("negative_control", "negative_controls"):
            st = _interpret_control(val)
            fired = fired or st == FIRED
            silent = silent or st == SILENT
            inconclusive = inconclusive or st in (INCONCLUSIVE, MISSING)
            continue
        if _OBSERVATION_KEY.search(k) and val not in (None, "", {}, []):
            observed = True

    if fired:
        return FIRED
    if silent:
        return SILENT
    if inconclusive:
        return INCONCLUSIVE
    if observed:
        # A concrete control observation with no fired signal: the
        # producer ran the control and emitted VERIFIED only because it
        # stayed silent (graphql/access/auth-session shapes).
        return SILENT
    return INCONCLUSIVE


def _containers(finding: Any) -> List[Tuple[str, Dict[str, Any]]]:
    """Dicts that may carry control evidence, in trust order."""
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        return []
    out: List[Tuple[str, Dict[str, Any]]] = [("metadata", meta)]
    proof = meta.get("proof")
    if isinstance(proof, dict):
        out.append(("proof", proof))
        extra = proof.get("extra")
        if isinstance(extra, dict):
            out.append(("proof.extra", extra))
    extra = meta.get("extra")
    if isinstance(extra, dict):
        out.append(("metadata.extra", extra))
    return out


def _explicit_quote(finding: Any, containers) -> Optional[str]:
    for _name, box in containers:
        q = box.get("evidence_quote")
        if isinstance(q, str) and q:
            return q
    return None


def _baseline_blobs(containers) -> List[str]:
    blobs: List[str] = []
    for _name, box in containers:
        for key in ("baseline_response", "control_response",
                    "negative_control_response", "baseline", "control"):
            val = box.get(key)
            if isinstance(val, str) and val:
                blobs.append(val)
            elif isinstance(val, dict):
                for bkey in ("body", "body_snippet", "raw_body",
                             "raw_response"):
                    b = val.get(bkey)
                    if isinstance(b, str) and b:
                        blobs.append(b)
                headers = val.get("headers")
                if isinstance(headers, dict) and headers:
                    blobs.append("\n".join(
                        f"{k}: {v}" for k, v in headers.items()))
    return blobs


def evaluate_negative_control(
        finding: Any) -> Tuple[str, Optional[str], Dict[str, Any]]:
    """Return ``(status, downgrade_reason_or_None, canonical_record)``.

    Pure: never mutates the finding. ``status`` is one of silent / fired /
    inconclusive / missing.
    """
    containers = _containers(finding)
    verdicts: List[Tuple[str, str]] = []  # (status, source)

    # Computable check first: the evidence quote inside a captured
    # baseline/control body means the control fired, whatever was claimed.
    quote = _explicit_quote(finding, containers)
    blobs = _baseline_blobs(containers)
    if quote and blobs:
        if any(quote in blob for blob in blobs):
            verdicts.append((FIRED, "baseline_contains_quote"))
        else:
            verdicts.append((SILENT, "baseline_lacks_quote"))

    for name, box in containers:
        for key in ("negative_control", "negative_controls"):
            if key in box:
                st = _interpret_control(box[key])
                if st is not None:
                    verdicts.append((st, f"{name}.{key}"))
        if "negative_control_matched" in box:
            verdicts.append((
                FIRED if box["negative_control_matched"] else SILENT,
                f"{name}.negative_control_matched"))
        if "negative_control_status" in box:
            st = _word_status(box["negative_control_status"])
            if st is not None:
                verdicts.append((st, f"{name}.negative_control_status"))
        twin = box.get("twin")
        if isinstance(twin, dict) and twin:
            st = _word_status(twin.get("outcome"))
            if st is not None:
                verdicts.append((st, f"{name}.twin"))
        for key in ("controls_satisfied", "controls"):
            names = box.get(key)
            if isinstance(names, (list, tuple)) and any(
                    isinstance(n, str) and _NEGATIVE_CONTROL_NAME.search(n)
                    for n in names):
                verdicts.append((SILENT, f"{name}.{key}"))
            elif isinstance(names, dict) and names:
                # Assignment-style controls dict: concrete control
                # observations recorded by a differential producer.
                st = _interpret_control(names)
                if st is not None:
                    verdicts.append((st, f"{name}.{key}"))
        # Structured baseline/control signal flags outside a control dict
        # (e.g. extra={"baseline_contains_marker": False}).
        for key, val in box.items():
            k = str(key).lower()
            if isinstance(val, bool) and (
                    k.startswith(("baseline_", "control_"))
                    and _SIGNAL_KEY.search(k)
                    and "confirmation" not in k):
                verdicts.append((
                    FIRED if val else SILENT, f"{name}.{key}"))

    statuses = [s for s, _src in verdicts]
    if FIRED in statuses:
        status = FIRED
    elif SILENT in statuses:
        status = SILENT
    elif INCONCLUSIVE in statuses:
        status = INCONCLUSIVE
    else:
        status = MISSING
    record: Dict[str, Any] = {
        "status": status,
        "signal_present": True if status == FIRED else (
            False if status == SILENT else None),
        "sources": [src for _s, src in verdicts],
    }
    return status, _REASON.get(status), record
