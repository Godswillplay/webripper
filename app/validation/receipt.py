"""
Receipt-verbatim evidence gate for WebRipper Recon (the truth kernel).

Enforces the invariants every proof-gated VERIFIED claim must satisfy,
whatever scanner or validator produced it:
  - its evidence quote appears as an exact (case-sensitive) substring of a
    captured response body or headers stored with the finding,
  - a negative control ran and stayed silent (see
    ``app.validation.negative_control``): a benign/random/bogus/twin control
    must not have produced the signal, and
  - when a traffic ledger is supplied, it binds to real ledger exchange
    IDs (exchange-bound evidence): its receipt quote verbatim in a bound
    exchange's snippet or response headers, or its captured response hash
    identical to a bound exchange's ``body_sha256``, or an exchange
    explicitly claimed by the producing lane that corroborates host/status
    (ledger snippets cap at 512 chars, so a deep quote can be verbatim in
    the captured receipt yet absent from the snippet).  A same-URL exchange
    alone never binds a VERIFIED claim.  Non-HTTP and non-proof-tier
    VERIFIED findings are exempt (``exchange_bound is None``); with no
    ledger supplied the binding is unverified, not silently implied.

Failures downgrade the finding to POSSIBLE with a machine-readable reason:
  - ``missing_proof``: VERIFIED without a non-empty proof artifact
  - ``missing_captured_response``: explicit evidence_quote without captured body/headers
  - ``evidence_not_verbatim``: quote is not an exact substring of captured body/headers
  - ``missing_negative_control``: no negative control recorded
  - ``negative_control_fired``: the control produced the signal too
  - ``negative_control_inconclusive``: control errored/skipped/unconfigured
  - ``unbound_exchange``: no ledger exchange carries the receipt / was claimed
  - ``unknown_exchange_id``: claimed exchange IDs are not in the ledger
  - ``evidence_not_in_bound_exchange``: claimed exchange exists but does
    not corroborate the receipt
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit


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


# ---------------------------------------------------------------------------
# Exchange-bound evidence
# ---------------------------------------------------------------------------

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_HASH_KEYS = {"body_hash", "response_body_hash", "probe_body_hash",
              "body_sha256", "response_body_sha256"}
_HASH_SKIP_MARKERS = ("baseline", "negative", "control")


def _conf_of(finding: Any) -> str:
    raw = getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE"
    return (raw.value if hasattr(raw, "value") else str(raw)).upper()


def _tier_of(finding: Any) -> str:
    meta = getattr(finding, "metadata", None)
    tier = str(getattr(finding, "tier", "") or
               (meta.get("tier") if isinstance(meta, dict) else "") or "")
    return tier.lower().replace("_", "-")


def _meta_of(finding: Any) -> Dict[str, Any]:
    meta = getattr(finding, "metadata", None)
    return meta if isinstance(meta, dict) else {}


def claimed_exchange_ids(finding: Any) -> List[str]:
    """Exchange IDs the producing lane claimed, normalized and deduped."""
    meta = _meta_of(finding)
    sources = [meta.get("exchange_ids"), meta.get("exchange_id")]
    proof = meta.get("proof")
    if isinstance(proof, dict):
        sources += [proof.get("exchange_ids"), proof.get("exchange_id")]
    out: List[str] = []
    for src in sources:
        if src is None:
            continue
        items = src if isinstance(src, (list, tuple, set)) else [src]
        for item in items:
            text = str(item or "").strip()
            if text and text not in out and len(out) < 20:
                out.append(text)
    return out


def _proof_request_url(finding: Any) -> str:
    proof = _meta_of(finding).get("proof")
    if isinstance(proof, dict):
        req = proof.get("request")
        if isinstance(req, dict) and req.get("url"):
            return str(req["url"])
        if proof.get("url"):
            return str(proof["url"])
    return ""


def exchange_binding_required(finding: Any) -> bool:
    """True when a finding must bind to ledger exchanges to stay VERIFIED.

    Proof-gated VERIFIED claims about HTTP traffic only: non-HTTP
    (file/whitebox) findings have no exchange to bind to, and
    simulated/observed/operator-confirmed tiers are reported as their
    tier, never downgraded by this gate.
    """
    if _conf_of(finding) != "VERIFIED":
        return False
    tier = _tier_of(finding)
    if tier and tier != "proof-gated":
        return False
    urls = [str(getattr(finding, "url", "") or ""), _proof_request_url(finding)]
    if any(u.startswith(("http://", "https://")) for u in urls):
        return True
    return bool(claimed_exchange_ids(finding))


def _normalize_rows(exchanges: Any) -> Optional[List[Dict[str, Any]]]:
    """Ledger rows as plain dicts; ``None`` when no ledger was supplied.

    Accepts a TrafficLedger, its ``to_dict()`` form, an id->row mapping,
    or an iterable of TrafficRow/dict rows.  An explicitly empty ledger
    is authoritative (``[]``), unlike ``None`` (not checked).
    """
    if exchanges is None:
        return None
    if isinstance(exchanges, dict):
        if "exchanges" in exchanges:
            exchanges = exchanges.get("exchanges") or []
        else:
            exchanges = list(exchanges.values())
    rows_attr = getattr(exchanges, "rows", None)
    if rows_attr is not None and not isinstance(exchanges, (list, tuple)):
        exchanges = rows_attr
    out: List[Dict[str, Any]] = []
    for row in exchanges or []:
        if isinstance(row, dict):
            get = row.get
            rid = get("id") or get("row_id") or ""
            out.append({
                "id": str(rid), "url": str(get("url") or ""),
                "status": get("status") or 0,
                "body_snippet": str(get("body_snippet") or ""),
                "body_sha256": str(get("body_sha256") or ""),
                "response_headers": get("response_headers") or {},
            })
        else:
            out.append({
                "id": str(getattr(row, "row_id", "") or getattr(row, "id", "")),
                "url": str(getattr(row, "url", "") or ""),
                "status": getattr(row, "status", 0) or 0,
                "body_snippet": str(getattr(row, "body_snippet", "") or ""),
                "body_sha256": str(getattr(row, "body_sha256", "") or ""),
                "response_headers": getattr(row, "response_headers", None) or {},
            })
    return [r for r in out if r["id"]]


def _host(url: str) -> str:
    try:
        return (urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def _candidate_body_hashes(finding: Any) -> set:
    """Response body hashes asserted by the finding (never baseline/control)."""
    hashes = set()

    def walk(node: Any, depth: int = 0) -> None:
        if depth > 6 or not isinstance(node, dict):
            return
        for key, val in node.items():
            name = str(key).lower()
            if any(m in name for m in _HASH_SKIP_MARKERS):
                continue
            if name in _HASH_KEYS and isinstance(val, str) and val.strip():
                hashes.add(val.strip().lower())
            elif isinstance(val, dict):
                walk(val, depth + 1)

    walk(_meta_of(finding))
    for blob in extract_captured_blobs(finding):
        hashes.add(hashlib.sha256(blob.encode("utf-8", "ignore")).hexdigest())
    hashes.discard(_EMPTY_SHA256)
    hashes.discard("")
    return hashes


def _quotable_quote(finding: Any) -> Optional[str]:
    explicit = _get_explicit_quote(finding)
    if explicit is not None:
        return explicit
    evidence = str(getattr(finding, "evidence", "") or "")
    if evidence and extract_captured_blobs(finding):
        return evidence
    return None


def _proof_response_status(finding: Any) -> int:
    meta = _meta_of(finding)
    proof = meta.get("proof")
    candidates = []
    if isinstance(proof, dict) and isinstance(proof.get("response"), dict):
        candidates.append(proof["response"].get("status"))
    candidates.append(meta.get("status_code"))
    for cand in candidates:
        try:
            if cand:
                return int(cand)
        except (TypeError, ValueError):
            continue
    return 0


def verify_exchange_binding(
        finding: Any, exchanges: Any,
) -> Tuple[Optional[bool], Optional[str], List[str], str]:
    """Check a VERIFIED finding's binding to ledger exchanges.

    Returns ``(bound, reason, exchange_ids, kind)`` where ``bound`` is
    True/False for findings that require binding, ``None`` when binding
    is not applicable or no ledger was supplied (kind distinguishes:
    ``not_applicable`` vs ``unverified_no_ledger``).  ``kind`` is
    ``receipt`` when the quote/hash is in a bound exchange itself and
    ``claimed`` when the producing lane claimed the exact exchange and
    it corroborates host/status (deep-quote / differential proofs).
    Never mutates the finding.
    """
    if not exchange_binding_required(finding):
        return None, None, [], "not_applicable"
    rows = _normalize_rows(exchanges)
    if rows is None:
        return None, "no_ledger", [], "unverified_no_ledger"

    claimed = claimed_exchange_ids(finding)
    by_id = {r["id"]: r for r in rows}
    claimed_rows = [by_id[c] for c in claimed if c in by_id]
    quote = _quotable_quote(finding)
    hashes = _candidate_body_hashes(finding)
    hosts = {h for h in (_host(str(getattr(finding, "url", "") or "")),
                         _host(_proof_request_url(finding))) if h}

    def receipt_match(row: Dict[str, Any]) -> bool:
        if row["body_sha256"] and row["body_sha256"].lower() in hashes:
            return True
        if not quote:
            return False
        if quote in row["body_snippet"]:
            return True
        return any(quote in blob
                   for blob in _format_headers_blob(row["response_headers"]))

    receipt_rows = []
    for row in rows:
        if not receipt_match(row):
            continue
        # A short generic quote auto-binding to an arbitrary exchange
        # proves little; unclaimed short quotes need a host match.
        # Hash matches and explicitly claimed rows are exempt.
        hash_match = bool(row["body_sha256"]
                          and row["body_sha256"].lower() in hashes)
        if (quote and len(quote) < 12 and not hash_match
                and row["id"] not in claimed and hosts
                and _host(row["url"]) not in hosts):
            continue
        receipt_rows.append(row)
    if receipt_rows:
        claimed_receipt = [r for r in receipt_rows if r["id"] in claimed]
        chosen = claimed_receipt or sorted(
            receipt_rows,
            key=lambda r: (_host(r["url"]) not in hosts if hosts else False))
        return True, None, [r["id"] for r in chosen[:5]], "receipt"

    if claimed_rows:
        status = _proof_response_status(finding)
        captured = extract_captured_blobs(finding)
        quote_in_captured = bool(
            quote and any(quote in blob for blob in captured))
        for row in claimed_rows:
            if hosts and _host(row["url"]) and _host(row["url"]) not in hosts:
                continue
            try:
                row_status = int(row["status"] or 0)
            except (TypeError, ValueError):
                row_status = 0
            if status and row_status and status != row_status:
                continue
            # No quotable receipt (differential/timing proof), or the
            # receipt is verbatim in the captured material and this
            # claimed exchange corroborates it.
            if quote is None or quote_in_captured:
                return True, None, [r["id"] for r in claimed_rows[:5]], "claimed"
        return False, "evidence_not_in_bound_exchange", [], "unbound"

    if claimed:
        return False, "unknown_exchange_id", [], "unbound"
    return False, "unbound_exchange", [], "unbound"


def enforce_exchange_binding(
        finding: Any, exchanges: Any, mutate: bool = True,
) -> Tuple[Optional[bool], Optional[str], List[str], str]:
    """Verify exchange binding; downgrade unbound VERIFIED to POSSIBLE.

    Mutating mode stamps ``exchange_bound``/``exchange_binding``/
    ``exchange_ids`` (and preserves forged IDs under
    ``invalid_exchange_ids``) on VERIFIED findings.  Non-VERIFIED
    findings are left untouched -- URL association for them is the
    ledger binder's job, not a proof claim.
    """
    bound, reason, ids, kind = verify_exchange_binding(finding, exchanges)
    if not mutate or _conf_of(finding) != "VERIFIED":
        return bound, reason, ids, kind
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        meta = {}
        finding.metadata = meta
    rows = _normalize_rows(exchanges)
    if rows is not None:
        known = {r["id"] for r in rows}
        invalid = [c for c in claimed_exchange_ids(finding) if c not in known]
        if invalid:
            meta["invalid_exchange_ids"] = invalid
    meta["exchange_bound"] = bound
    meta["exchange_binding"] = kind
    if bound:
        meta["exchange_ids"] = list(ids)
    elif bound is False:
        meta.pop("exchange_ids", None)
        finding.confidence = "POSSIBLE"
        meta["downgraded_from"] = "VERIFIED"
        meta["downgrade_reason"] = reason
        meta["validation_note"] = (
            f"Downgraded from VERIFIED to POSSIBLE: {reason}.")
    return bound, reason, ids, kind


class _VerifiedView:
    """Finding view claiming VERIFIED (binding check after downgrade)."""

    def __init__(self, finding: Any) -> None:
        self._finding = finding
        self.confidence = "VERIFIED"

    def __getattr__(self, name: str) -> Any:
        return getattr(self._finding, name)


def _exchange_gate(finding: Any, exchanges: Any) -> Tuple[bool, Optional[str]]:
    if exchanges is None:
        return True, None
    bound, reason, _ids, _kind = verify_exchange_binding(finding, exchanges)
    if bound is False:
        return False, reason
    return True, None


def verify_receipt_evidence(finding: Any, exchanges: Any = None) -> Tuple[bool, Optional[str]]:
    """Verify the receipt-verbatim evidence gate for a finding without mutating it.

    Returns ``(ok, reason)`` where:
      - ``ok=True, reason=None`` if the finding passes (or is not VERIFIED)
      - ``ok=False, reason=<str>`` if the VERIFIED finding must be downgraded to POSSIBLE

    A silent negative control is always required.  When ``exchanges``
    (a ledger, its dict form, or its rows) is given, exchange binding is
    enforced too; ``None`` skips only the binding check, for contexts
    with no ledger.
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

    # Exchange binding: with a ledger supplied, the receipt must also
    # bind to a real recorded exchange (see verify_exchange_binding).
    return _exchange_gate(finding, exchanges)


def enforce_receipt_gate(finding: Any, mutate: bool = True, exchanges: Any = None) -> Tuple[str, Optional[str], bool]:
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

    from .negative_control import evaluate_negative_control
    nc_status, _nc_reason, _nc_record = evaluate_negative_control(finding)
    ok, reason = verify_receipt_evidence(finding, exchanges=exchanges)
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
            if exchanges is not None:
                # Stamp binding flags (confidence already downgraded;
                # enforce on a VERIFIED view would re-downgrade, so set
                # the flags directly from the verifier).
                bound, _r, _ids, kind = verify_exchange_binding(
                    _VerifiedView(finding), exchanges)
                meta["exchange_bound"] = bound
                meta["exchange_binding"] = kind
                if bound is False:
                    rows = _normalize_rows(exchanges) or []
                    known = {r["id"] for r in rows}
                    invalid = [c for c in claimed_exchange_ids(finding)
                               if c not in known]
                    if invalid:
                        meta["invalid_exchange_ids"] = invalid
                    meta.pop("exchange_ids", None)
            if reason == "missing_proof":
                meta["proof_attached"] = False
            meta["validation_note"] = (
                f"Downgraded from VERIFIED to POSSIBLE: {reason}."
            )
        return "POSSIBLE", reason, False

    if mutate:
        if exchanges is not None:
            enforce_exchange_binding(finding, exchanges, mutate=True)
        meta = getattr(finding, "metadata", None)
        if not isinstance(meta, dict):
            meta = {}
            finding.metadata = meta
        if checked_quote:
            meta["receipt_verified"] = True
        meta["negative_control_verdict"] = nc_status
        meta.setdefault("negative_control_status", nc_status)

    return "VERIFIED", None, checked_quote
