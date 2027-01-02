"""
Receipt-verbatim evidence gate for WebRipper Recon (the truth kernel).

Enforces the invariants every proof-gated VERIFIED claim must satisfy,
whatever scanner or validator produced it:
  - its evidence quote appears as an exact (case-sensitive) substring of a
    captured response body or headers stored with the finding, and
  - a negative control ran and stayed silent (see
    ``app.validation.negative_control``): a benign/random/bogus/twin control
    must not have produced the signal.

Failures downgrade the finding to POSSIBLE with a machine-readable reason:
  - ``missing_proof``: VERIFIED without a non-empty proof artifact
  - ``missing_captured_response``: explicit evidence_quote without captured body/headers
  - ``evidence_not_verbatim``: quote is not an exact substring of captured body/headers
  - ``missing_negative_control``: no negative control recorded
  - ``negative_control_fired``: the control produced the signal too
  - ``negative_control_inconclusive``: control errored/skipped/unconfigured
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def _format_headers_blob(headers: Any) -> List[str]:
    """Serialize response headers into verbatim ``Name: Value`` lines."""
    blobs: List[str] = []
    if isinstance(headers, dict):
        lines: List[str] = []
        for k, v in headers.items():
            if isinstance(v, list):
                for item in v:
                    lines.append(f"{k}: {item}")
            else:
                lines.append(f"{k}: {v}")
        if lines:
            blobs.append("\n".join(lines))
    elif isinstance(headers, str) and headers.strip():
        blobs.append(headers)
    return blobs


def _extract_from_response_dict(resp: Dict[str, Any]) -> List[str]:
    """Extract captured body/header text blobs from a response dict."""
    blobs: List[str] = []
    for key in ("body", "body_snippet", "raw_body", "raw_response"):
        val = resp.get(key)
        if isinstance(val, str) and val:
            blobs.append(val)
    for hkey in ("raw_headers", "headers"):
        hval = resp.get(hkey)
        blobs.extend(_format_headers_blob(hval))
    return blobs


def extract_captured_blobs(finding: Any) -> List[str]:
    """Return all captured response body/header blobs stored with *finding*.

    Checks conventional storage keys on ``finding.metadata`` and inside
    ``finding.metadata['proof']`` (never synthesizes text from descriptions or
    validator summaries).
    """
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        return []

    blobs: List[str] = []

    # Direct metadata fields
    for key in ("response_body", "raw_response", "body_snippet"):
        val = meta.get(key)
        if isinstance(val, str) and val:
            blobs.append(val)
    for hkey in ("response_raw_headers", "response_headers"):
        hval = meta.get(hkey)
        blobs.extend(_format_headers_blob(hval))

    cap = meta.get("captured_response")
    if isinstance(cap, dict):
        blobs.extend(_extract_from_response_dict(cap))
    elif isinstance(cap, str) and cap:
        blobs.append(cap)

    # Inside proof artifact
    proof = meta.get("proof")
    if isinstance(proof, dict):
        p_cap = proof.get("captured_response")
        if isinstance(p_cap, dict):
            blobs.extend(_extract_from_response_dict(p_cap))
        elif isinstance(p_cap, str) and p_cap:
            blobs.append(p_cap)

        for rkey in ("response", "replay_response"):
            p_resp = proof.get(rkey)
            if isinstance(p_resp, dict):
                blobs.extend(_extract_from_response_dict(p_resp))

    return blobs


def _get_explicit_quote(finding: Any) -> Optional[str]:
    """Return explicit evidence_quote from metadata or proof, if set."""
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        return None
    q = meta.get("evidence_quote")
    if isinstance(q, str) and q:
        return q
    proof = meta.get("proof")
    if isinstance(proof, dict):
        pq = proof.get("evidence_quote")
        if isinstance(pq, str) and pq:
            return pq
    return None


def _has_proof_artifact(finding: Any) -> bool:
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        return False
    proof = meta.get("proof")
    if isinstance(proof, dict):
        return bool(proof)
    if isinstance(proof, str):
        return bool(proof.strip())
    return False


def verify_receipt_evidence(finding: Any) -> Tuple[bool, Optional[str]]:
    """Verify the receipt-verbatim evidence gate for a finding without mutating it.

    Returns ``(ok, reason)`` where:
      - ``ok=True, reason=None`` if the finding passes (or is not VERIFIED)
      - ``ok=False, reason=<str>`` if the VERIFIED finding must be downgraded to POSSIBLE
    """
    raw_conf = getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE"
    conf = (raw_conf.value if hasattr(raw_conf, "value") else str(raw_conf)).upper()
    if conf != "VERIFIED":
        return True, None
    # Proof is a feature, not a limiter: the gate applies only to
    # proof-gated claims. Simulated / observed / operator-confirmed
    # findings are reported as their tier and never downgraded here.
    tier = str(getattr(finding, "tier", "") or
               (finding.metadata.get("tier") if isinstance(
                   getattr(finding, "metadata", None), dict) else "") or "")
    if tier and tier.lower().replace("_", "-") != "proof-gated":
        return True, None

    if not _has_proof_artifact(finding):
        return False, "missing_proof"

    blobs = extract_captured_blobs(finding)
    explicit_quote = _get_explicit_quote(finding)

    if explicit_quote is not None:
        if not explicit_quote.strip():
            return False, "evidence_not_verbatim"
        if not blobs:
            return False, "missing_captured_response"
        if not any(explicit_quote in blob for blob in blobs):
            return False, "evidence_not_verbatim"
    else:
        # When no explicit evidence_quote is provided, check
        # finding.evidence verbatim whenever captured response material
        # is stored with the finding.
        evidence_str = str(getattr(finding, "evidence", "") or "")
        if blobs and evidence_str and not any(
                evidence_str in blob for blob in blobs):
            return False, "evidence_not_verbatim"

    # Universal negative control: VERIFIED is a differential claim, so a
    # control must have run and stayed silent. Missing, inconclusive, or
    # fired controls downgrade exactly like a failed receipt.
    from .negative_control import evaluate_negative_control
    _status, nc_reason, _record = evaluate_negative_control(finding)
    if nc_reason is not None:
        return False, nc_reason

    return True, None


def enforce_receipt_gate(finding: Any, mutate: bool = True) -> Tuple[str, Optional[str], bool]:
    """Check (and optionally mutate) a finding through the receipt-verbatim gate.

    Returns ``(effective_confidence, downgrade_reason, receipt_verified)``.
    ``receipt_verified`` is True only when a VERIFIED finding matched a verbatim
    quote inside captured response material stored with the finding.
    """
    raw_conf = getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE"
    conf = (raw_conf.value if hasattr(raw_conf, "value") else str(raw_conf)).upper()
    if conf != "VERIFIED":
        return conf, None, False
    tier = str(getattr(finding, "tier", "") or
               (finding.metadata.get("tier") if isinstance(
                   getattr(finding, "metadata", None), dict) else "") or "")
    if tier and tier.lower().replace("_", "-") != "proof-gated":
        return conf, None, False

    ok, reason = verify_receipt_evidence(finding)
    from .negative_control import evaluate_negative_control
    nc_status, _nc_reason, _nc_record = evaluate_negative_control(finding)
    blobs = extract_captured_blobs(finding)
    explicit_quote = _get_explicit_quote(finding)
    evidence_str = str(getattr(finding, "evidence", "") or "")
    checked_quote = bool(blobs and (explicit_quote or evidence_str))

    if not ok:
        if mutate:
            finding.confidence = "POSSIBLE"
            meta = getattr(finding, "metadata", None)
            if not isinstance(meta, dict):
                meta = {}
                finding.metadata = meta
            meta["downgraded_from"] = "VERIFIED"
            meta["downgrade_reason"] = reason
            meta["receipt_verified"] = False
            meta["negative_control_verdict"] = nc_status
            meta.setdefault("negative_control_status", nc_status)
            if reason == "missing_proof":
                meta["proof_attached"] = False
            meta["validation_note"] = (
                f"Downgraded from VERIFIED to POSSIBLE: {reason}."
            )
        return "POSSIBLE", reason, False

    if mutate:
        meta = getattr(finding, "metadata", None)
        if not isinstance(meta, dict):
            meta = {}
            finding.metadata = meta
        if checked_quote:
            meta["receipt_verified"] = True
        meta["negative_control_verdict"] = nc_status
        meta.setdefault("negative_control_status", nc_status)

    return "VERIFIED", None, checked_quote
