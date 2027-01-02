"""
Recon report generator for WebRipper Recon.

Produces self-contained HTML and JSON reports summarizing all scan findings.
No redaction — all evidence shown in full for professional pentesting use.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import math
import os
import re
from datetime import date, datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

from . import __version__
from .anomalies import build_anomaly_summary
from .ledger import is_sensitive_name, redact_url, strip_controls
from .models import Finding, ReconReport, ScanResult, Severity, _format_size, resolve_output_dir
from .cvss import score_finding, CVSSScore
from .sarif import generate_sarif_report, save_sarif_report
from .validation.receipt import (
    claimed_exchange_ids, exchange_binding_required,
    extract_captured_blobs, verify_exchange_binding,
    verify_receipt_evidence,
)

# ---------------------------------------------------------------------------
# Color scheme
# ---------------------------------------------------------------------------

_SEVERITY_COLORS = {
    "CRITICAL": "#ff2222",
    "HIGH": "#ff6600",
    "MEDIUM": "#ffaa00",
    "LOW": "#44aa44",
    "INFO": "#4488ff",
}

_GRADE_COLORS = {
    "A": "#44aa44", "B": "#88cc44", "C": "#ffaa00", "D": "#ff6600", "F": "#ff2222",
}

_CONFIDENCE_ORDER = ("VERIFIED", "LIKELY", "POSSIBLE", "INFO")

_CONFIDENCE_COLORS = {
    "VERIFIED": "#22c55e",
    "LIKELY": "#f59e0b",
    "POSSIBLE": "#6b7280",
    "INFO": "#3b82f6",
}

_SEVERITY_WEIGHTS = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}


def _clean_text(value: Any) -> str:
    """Coerce to str that is safe to write as UTF-8 (no lone surrogates)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        try:
            text = str(value)
        except Exception:
            text = "<unprintable>"
    text = text.encode("utf-8", errors="backslashreplace").decode("utf-8")
    return strip_controls(text)


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(float(value)) if isinstance(value, str) and "." in value else int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return out if math.isfinite(out) else default


def _meta_dict(finding: Any) -> Dict[str, Any]:
    meta = getattr(finding, "metadata", None)
    return meta if isinstance(meta, dict) else {}


def _sev_value(finding_or_severity: Any) -> str:
    sev = getattr(finding_or_severity, "severity", finding_or_severity)
    val = sev.value if hasattr(sev, "value") else sev
    val = _clean_text(val).upper()
    return val if val in _SEVERITY_WEIGHTS else "INFO"


def _sev_weight(finding: Any) -> int:
    return _SEVERITY_WEIGHTS[_sev_value(finding)]


def _clip(value: Any, limit: int) -> str:
    """Truncate long evidence for display, saying so (full text in JSON)."""
    text = _clean_text(value)
    if len(text) <= limit:
        return text
    return text[:limit] + f"… [truncated, {len(text)} chars total; full text in JSON report]"


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _join_clean(values: Any, sep: str = ", ") -> str:
    if values is None:
        return ""
    if isinstance(values, (list, tuple, set)):
        return sep.join(_clean_text(v) for v in values)
    return _clean_text(values)


def _json_safe(value: Any, _seen: Optional[set] = None, _depth: int = 0) -> Any:
    """Recursively make *value* strictly-JSON-serializable.

    Handles the shapes target/scanner data actually arrives in: NaN and
    infinities (invalid strict JSON), bytes, sets, tuples, non-string
    dict keys, enums, dates, circular references and pathological depth.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        return value
    if isinstance(value, str):
        return _clean_text(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if hasattr(value, "value") and not isinstance(value, (dict, list)):
        return _json_safe(value.value, _seen, _depth)
    if _depth > 60:
        return "[truncated: max depth]"
    seen = _seen if _seen is not None else set()
    if isinstance(value, dict):
        if id(value) in seen:
            return "[circular reference]"
        seen.add(id(value))
        try:
            return {_clean_text(k): _json_safe(v, seen, _depth + 1)
                    for k, v in value.items()}
        finally:
            seen.discard(id(value))
    if isinstance(value, (list, tuple)):
        if id(value) in seen:
            return "[circular reference]"
        seen.add(id(value))
        try:
            return [_json_safe(v, seen, _depth + 1) for v in value]
        finally:
            seen.discard(id(value))
    if isinstance(value, (set, frozenset)):
        return [_json_safe(v, seen, _depth + 1)
                for v in sorted(value, key=repr)]
    if hasattr(value, "to_dict") and callable(value.to_dict):
        try:
            return _json_safe(value.to_dict(), seen, _depth + 1)
        except Exception:
            pass
    return _clean_text(value)


_SENSITIVE_SETTING_RE = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|token|cookie|"
    r"private[_-]?key|authorization|bearer|credential)")


def _strip_userinfo(url: Any) -> str:
    """URL for display: operator credentials in userinfo never shown."""
    text = _clean_text(url).strip()
    try:
        parts = urlsplit(text)
        if not parts.netloc or "@" not in parts.netloc:
            return text
        host = parts.hostname or ""
        netloc = f"[{host}]" if ":" in host else host
        try:
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
        except ValueError:
            pass
        return urlunsplit((parts.scheme, netloc, parts.path,
                           parts.query, parts.fragment))
    except ValueError:
        # Unparseable URL (e.g. invalid IPv6): strip userinfo textually
        # rather than echoing credentials back into the report.
        return re.sub(r"(://)[^/@\s]*@", r"\1", text)


def _redact_settings(value: Any, key: str = "") -> Any:
    """Redact operator credentials from a settings subtree.

    Finding evidence is shown in full by design; the operator's own
    auth tokens/cookies/proxy password are not evidence and must not
    ride along in a shareable report.
    """
    if key and _SENSITIVE_SETTING_RE.search(key):
        return "[redacted]" if value else value
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            name = _clean_text(k)
            if key.lower() in ("custom_headers", "headers",
                               "request_headers", "response_headers") and \
                    is_sensitive_name(name):
                out[name] = "[redacted]" if v else v
            else:
                out[name] = _redact_settings(v, name)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact_settings(v, key) for v in value]
    if isinstance(value, str):
        if key.lower() in ("proxy", "url", "multi_targets", "targets", "target"):
            return _strip_userinfo(value)
        if key.lower() in ("custom_headers", "headers",
                           "request_headers", "response_headers"):
            # List form: "Authorization: Bearer ..." strings.
            name, sep, _rest = value.partition(":")
            if sep and is_sensitive_name(name):
                return f"{name.strip()}: [redacted]"
    return value


def _dumps_strict(data: Any, indent: int = 2) -> str:
    """Strict JSON; fast path when data is already serializable."""
    try:
        return json.dumps(data, indent=indent, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return json.dumps(_json_safe(data), indent=indent, allow_nan=False)


# Per-report-generation cache for the receipt gate: a finding's effective
# confidence is asked for by the summary, verified section, scanner
# sections and badges, and re-verifying captured blobs each time is the
# dominant cost on reports with thousands of VERIFIED findings. The
# cache lives only for one generate_* call, so mutation between reports
# is always re-evaluated.
_CONFIDENCE_CACHE: contextvars.ContextVar = contextvars.ContextVar(
    "webripper_confidence_cache", default=None)


# Authoritative exchange rows for the report being generated, when the
# recon carries an exchange ledger.  ``None`` = no ledger to verify
# against (binding flagged unverified, confidence unchanged); a list
# (even empty) = binding enforced, unbound VERIFIED downgrades.
_EXCHANGE_ROWS: contextvars.ContextVar = contextvars.ContextVar(
    "webripper_exchange_rows", default=None)


def _ledger_rows(ledger: Any) -> Optional[List[Dict[str, Any]]]:
    if isinstance(ledger, dict):
        rows = ledger.get("exchanges")
        return rows if isinstance(rows, list) else None
    if isinstance(ledger, (list, tuple)):
        return list(ledger)
    rows = getattr(ledger, "rows", None)
    return list(rows) if rows is not None else None


@contextlib.contextmanager
def _exchange_context(ledger: Any = None) -> Iterator[None]:
    rows = _ledger_rows(ledger)
    if rows is None:
        yield
        return
    token = _EXCHANGE_ROWS.set(rows)
    try:
        yield
    finally:
        _EXCHANGE_ROWS.reset(token)


_BINDING_CACHE: contextvars.ContextVar = contextvars.ContextVar(
    "webripper_binding_cache", default=None)


@contextlib.contextmanager
def _confidence_cache() -> Iterator[None]:
    if _CONFIDENCE_CACHE.get() is not None:
        yield
        return
    token = _CONFIDENCE_CACHE.set({})
    binding_token = _BINDING_CACHE.set({})
    try:
        yield
    finally:
        _CONFIDENCE_CACHE.reset(token)
        _BINDING_CACHE.reset(binding_token)


# Offline EPSS/KEV enrichment cache, keyed by intel DB identity
# (resolved path + mtime + size) so a refreshed DB is picked up while a
# single report generation does one batch lookup. Read-only, no network.
_INTEL_CACHE: contextvars.ContextVar = contextvars.ContextVar(
    "webripper_intel_cache", default=None)


def _intel_identity() -> tuple:
    try:
        from .intelligence.updater import resolve_intel_db_path
        path = resolve_intel_db_path()
        stat = path.stat()
        # Date in the key so a long-lived process re-checks staleness daily.
        return (str(path), stat.st_mtime_ns, stat.st_size,
                datetime.now().date().isoformat())
    except Exception:
        return ("", 0, 0)


def _intel_ctx() -> Dict[str, Any]:
    identity = _intel_identity()
    ctx = _INTEL_CACHE.get()
    if ctx is None or ctx.get("identity") != identity:
        ctx = {"identity": identity, "map": {}, "loaded": set(), "status": None}
        _INTEL_CACHE.set(ctx)
    return ctx


def _intel_map_for(cve_ids: List[str]) -> Dict[str, Any]:
    ctx = _intel_ctx()
    missing = [c for c in cve_ids if c not in ctx["loaded"]]
    if missing:
        try:
            from .intelligence.enrichment import load_cve_intel
            ctx["map"].update(load_cve_intel(missing))
        except Exception:
            pass
        ctx["loaded"].update(missing)
    return ctx["map"]


def _intel_status() -> Dict[str, Any]:
    ctx = _intel_ctx()
    if ctx["status"] is None:
        try:
            from .intelligence.enrichment import intel_report_status
            ctx["status"] = intel_report_status()
        except Exception:
            ctx["status"] = {"stale": True, "warning": "Intel status unavailable."}
    return ctx["status"]


def _finding_intel(finding: Finding) -> Optional[Dict[str, Any]]:
    """EPSS/KEV annotation for a CVE finding, else None. Never mutates."""
    try:
        from .intelligence.enrichment import enrich_cve_ids, extract_cve_ids
        cve_ids = extract_cve_ids(finding)
        if not cve_ids:
            return None
        return enrich_cve_ids(cve_ids, _sev_value(finding), _intel_map_for(cve_ids))
    except Exception:
        return None


def _has_proof(finding: Finding) -> bool:
    """Return True when a finding carries a non-empty proof artifact in metadata."""
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict):
        return False
    proof = meta.get("proof")
    if isinstance(proof, dict):
        return bool(proof)
    if isinstance(proof, str):
        return bool(proof.strip())
    return False


def _effective_confidence_with_reason(finding: Finding) -> Tuple[str, bool, bool, Optional[str], Optional[bool]]:
    """Return ``(confidence, proof_attached, downgraded, reason, receipt_verified)``.

    Enforces both the proof mandate and the receipt-verbatim evidence gate
    without mutating the source ``Finding``.
    """
    cache = _CONFIDENCE_CACHE.get()
    if cache is not None and id(finding) in cache:
        return cache[id(finding)]
    result = _effective_confidence_uncached(finding)
    if cache is not None:
        cache[id(finding)] = result
    return result


def _effective_confidence_uncached(finding: Finding) -> Tuple[str, bool, bool, Optional[str], Optional[bool]]:
    raw = getattr(finding, "confidence", "POSSIBLE") or "POSSIBLE"
    conf = (raw.value if hasattr(raw, "value") else str(raw)).upper()
    if conf not in _CONFIDENCE_ORDER:
        conf = "POSSIBLE"
    proof_attached = _has_proof(finding)
    if conf == "VERIFIED":
        ok, reason = verify_receipt_evidence(finding)
        if not ok:
            return "POSSIBLE", proof_attached, True, reason, False
        rows = _EXCHANGE_ROWS.get()
        if rows is not None:
            bound, bind_reason, _ids, _kind = verify_exchange_binding(
                finding, rows)
            if bound is False:
                return "POSSIBLE", proof_attached, True, bind_reason, False
        meta = getattr(finding, "metadata", None)
        has_quote = False
        if isinstance(meta, dict):
            proof = meta.get("proof")
            explicit_q = meta.get("evidence_quote") or (proof.get("evidence_quote") if isinstance(proof, dict) else None)
            has_quote = bool(explicit_q) or bool(getattr(finding, "evidence", ""))
        receipt_checked = bool(extract_captured_blobs(finding) and has_quote)
        return "VERIFIED", True, False, None, (True if receipt_checked else None)
    return conf, proof_attached, False, None, None


def _effective_confidence(finding: Finding) -> Tuple[str, bool, bool]:
    """Return ``(confidence, proof_attached, downgraded)`` without mutating the finding.

    If a finding claims ``VERIFIED`` without a non-empty proof artifact or fails
    the receipt-verbatim evidence gate, downgrade its reported confidence to ``POSSIBLE``.
    """
    conf, proof_attached, downgraded, _reason, _rv = _effective_confidence_with_reason(finding)
    return conf, proof_attached, downgraded


def _binding_info(finding: Finding) -> Tuple[Optional[bool], str, List[str], List[str]]:
    cache = _BINDING_CACHE.get()
    if cache is not None and id(finding) in cache:
        return cache[id(finding)]
    result = _binding_info_uncached(finding)
    if cache is not None:
        cache[id(finding)] = result
    return result


def _binding_info_uncached(finding: Finding) -> Tuple[Optional[bool], str, List[str], List[str]]:
    """``(exchange_bound, kind, exchange_ids, invalid_ids)`` for reporting.

    With an authoritative ledger in context, IDs are validated against
    it (forged IDs dropped to ``invalid``); without one, a VERIFIED
    HTTP claim is flagged ``unverified_no_ledger`` rather than implied
    bound.  Never mutates the finding.
    """
    claimed = claimed_exchange_ids(finding)
    rows = _EXCHANGE_ROWS.get()
    meta = _meta_dict(finding)
    if rows is None:
        if exchange_binding_required(finding):
            return False, "unverified_no_ledger", claimed, []
        conf = str(getattr(finding, "confidence", "") or "").upper()
        if conf == "VERIFIED":
            return None, "not_applicable", claimed, []
        return bool(claimed), ("claimed" if claimed else "unbound"), claimed, []
    known = {str(r.get("id") or r.get("row_id") or "")
             if isinstance(r, dict) else
             str(getattr(r, "row_id", "") or getattr(r, "id", ""))
             for r in rows}
    invalid = [c for c in claimed if c not in known]
    bound, _reason, ids, kind = verify_exchange_binding(finding, rows)
    if bound is not None:
        return bound, kind, ids, invalid
    # Not required (non-VERIFIED or exempt): association only.
    valid = [c for c in claimed if c in known]
    conf = str(getattr(finding, "confidence", "") or "").upper()
    if conf == "VERIFIED":
        return None, "not_applicable", valid, invalid
    if valid:
        prior = str(meta.get("exchange_binding") or "")
        return True, prior if prior in ("url", "claimed", "receipt") else "claimed", valid, invalid
    return False, "unbound", [], invalid


def _normalize_finding_for_report(finding: Finding, evidence_max_len: int = 0) -> Dict[str, Any]:
    """Serialize a finding for HTML/JSON reporting while enforcing Proof Mandate & receipt gate.

    - Never mutates the source ``Finding``.
    - Downgrades ``VERIFIED`` findings without proof or with non-verbatim quotes
      to ``POSSIBLE`` and annotates ``downgraded_from`` / ``downgrade_reason``.
    - Ensures ``VERIFIED`` findings always carry non-empty ``evidence`` and ``proof``
      fields with ``proof_attached: True``.
    """
    eff_conf, proof_attached, downgraded, downgrade_reason, receipt_verified = (
        _effective_confidence_with_reason(finding)
    )
    meta = dict(finding.metadata or {}) if isinstance(getattr(finding, "metadata", None), dict) else {}
    proof = meta.get("proof")
    sev_val = _sev_value(finding)
    evidence_str = _clean_text(getattr(finding, "evidence", ""))

    if eff_conf == "VERIFIED" and not evidence_str:
        delta = proof.get("observed_delta") if isinstance(proof, dict) else proof
        if isinstance(delta, (dict, list)):
            evidence_str = json.dumps(_json_safe(delta))
        elif delta is not None and str(delta).strip():
            evidence_str = _clean_text(delta)
        else:
            evidence_str = json.dumps(_json_safe(proof))

    if evidence_max_len and evidence_max_len > 0 and len(evidence_str) > evidence_max_len:
        evidence_str = evidence_str[:evidence_max_len]

    if downgraded:
        reason_str = downgrade_reason or "missing_proof"
        meta["downgraded_from"] = "VERIFIED"
        meta["downgrade_reason"] = reason_str
        meta["proof_attached"] = proof_attached
        meta["receipt_verified"] = False
    else:
        meta["proof_attached"] = proof_attached
        if receipt_verified is True:
            meta["receipt_verified"] = True

    try:
        poc_curl = _clean_text(getattr(finding, "poc_curl", ""))
    except Exception:
        poc_curl = _clean_text(_meta_dict(finding).get("poc_curl", ""))
    item: Dict[str, Any] = {
        "severity": sev_val,
        "category": _clean_text(getattr(finding, "category", "")),
        "title": _clean_text(getattr(finding, "title", "")),
        "description": _clean_text(getattr(finding, "description", "")),
        "confidence": eff_conf,
        "tier": str(getattr(finding, "tier", "") or meta.get("tier") or
                    ("proof-gated" if eff_conf == "VERIFIED" else "observed")),
        "proof_attached": proof_attached,
        "evidence": evidence_str,
        "url": _clean_text(getattr(finding, "url", "")),
        "file_path": _clean_text(getattr(finding, "file_path", "")),
        "line_number": max(0, _safe_int(getattr(finding, "line_number", 0))),
        "remediation": _clean_text(getattr(finding, "remediation", "")),
        "poc_curl": poc_curl,
        "metadata": meta,
    }
    if proof_attached:
        item["proof"] = proof
    exchange_bound, exchange_binding, exchange_ids, invalid_ids = \
        _binding_info(finding)
    item["exchange_bound"] = exchange_bound
    item["exchange_binding"] = exchange_binding
    meta["exchange_bound"] = exchange_bound
    meta["exchange_binding"] = exchange_binding
    if exchange_ids:
        item["exchange_ids"] = [_clean_text(x) for x in exchange_ids]
        meta["exchange_ids"] = item["exchange_ids"]
    else:
        meta.pop("exchange_ids", None)
    if invalid_ids:
        item["invalid_exchange_ids"] = [_clean_text(x) for x in invalid_ids]
        meta["invalid_exchange_ids"] = item["invalid_exchange_ids"]
    intel = _finding_intel(finding)
    if intel is not None:
        item["intel"] = intel
        item["priority"] = intel["priority"]
    if receipt_verified is not None:
        item["receipt_verified"] = receipt_verified
    if downgraded:
        item["downgraded_from"] = "VERIFIED"
        item["downgrade_reason"] = downgrade_reason or "missing_proof"
    return item


def build_findings_summary(findings: List[Finding],
                           exchange_ledger: Any = None) -> Dict[str, Any]:
    """Build findings summary grouped by confidence (VERIFIED first).

    Within a confidence group, findings order by deterministic offline
    intel priority (severity + CISA KEV + EPSS), then severity, then
    title.  When ``exchange_ledger`` (or an enclosing report's ledger)
    is present, unbound VERIFIED claims downgrade; without one they
    are flagged ``unverified_no_ledger``.
    """
    if exchange_ledger is not None and _EXCHANGE_ROWS.get() is None:
        with _exchange_context(exchange_ledger), _confidence_cache():
            return build_findings_summary(findings)
    _sev_rank = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}
    groups: Dict[str, List[Dict[str, Any]]] = {c: [] for c in _CONFIDENCE_ORDER}
    downgraded_count = 0
    proof_attached_count = 0
    exchange_bound_count = 0
    exchange_unbound_count = 0
    exchange_unverified_count = 0
    intel_counts = {"cve_findings": 0, "kev": 0, "epss_scored": 0,
                    "ransomware": 0, "p1": 0}
    # One batch lookup for every CVE in the report.
    try:
        from .intelligence.enrichment import extract_cve_ids
        _intel_map_for(sorted({c for f in findings for c in extract_cve_ids(f)}))
    except Exception:
        pass

    for f in findings:
        norm = _normalize_finding_for_report(f)
        if norm["proof_attached"]:
            proof_attached_count += 1
        if norm.get("downgraded_from") == "VERIFIED":
            downgraded_count += 1
        entry: Dict[str, Any] = {
            "severity": norm["severity"],
            "confidence": norm["confidence"],
            "tier": norm.get("tier", "observed"),
            "category": norm["category"],
            "title": norm["title"],
            "url": norm["url"],
            "proof_attached": norm["proof_attached"],
            "evidence": norm["evidence"],
        }
        if "proof" in norm:
            entry["proof"] = norm["proof"]
        if norm.get("intel") is not None:
            entry["intel"] = norm["intel"]
            entry["priority"] = norm["priority"]
            intel_counts["cve_findings"] += 1
            if norm["intel"].get("kev"):
                intel_counts["kev"] += 1
            if norm["intel"].get("epss") is not None:
                intel_counts["epss_scored"] += 1
            if norm["intel"].get("ransomware"):
                intel_counts["ransomware"] += 1
            if norm["priority"].get("band") == "P1":
                intel_counts["p1"] += 1
        else:
            try:
                from .intelligence.enrichment import intel_priority
                entry["priority"] = intel_priority(norm["severity"], [])
            except Exception:
                entry["priority"] = {"score": 0, "band": "P4", "reasons": []}
        entry["exchange_bound"] = norm.get("exchange_bound")
        entry["exchange_binding"] = norm.get("exchange_binding", "unbound")
        if norm.get("exchange_bound") is True:
            exchange_bound_count += 1
        elif norm.get("exchange_binding") == "unverified_no_ledger":
            exchange_unverified_count += 1
        elif norm.get("downgrade_reason") in (
                "unbound_exchange", "unknown_exchange_id",
                "evidence_not_in_bound_exchange"):
            exchange_unbound_count += 1
        if norm.get("exchange_ids"):
            entry["exchange_ids"] = norm["exchange_ids"]
        if norm.get("invalid_exchange_ids"):
            entry["invalid_exchange_ids"] = norm["invalid_exchange_ids"]
        if norm.get("downgraded_from"):
            entry["downgraded_from"] = norm["downgraded_from"]
            entry["downgrade_reason"] = norm["downgrade_reason"]
        groups.setdefault(norm["confidence"], []).append(entry)

    for c in groups:
        groups[c].sort(key=lambda x: (
            -_safe_float(_as_dict(x.get("priority")).get("score")),
            -_sev_rank.get(x["severity"], 0), x["title"]))

    tier_counts: Dict[str, int] = {}
    for group in groups.values():
        for entry in group:
            tier_counts[entry.get("tier", "observed")] = \
                tier_counts.get(entry.get("tier", "observed"), 0) + 1
    return {
        "total": len(findings),
        "counts_by_tier": tier_counts,
        "confidence_order": list(_CONFIDENCE_ORDER),
        "counts_by_confidence": {c: len(groups[c]) for c in _CONFIDENCE_ORDER},
        "proof_attached_count": proof_attached_count,
        "downgraded_count": downgraded_count,
        "exchange_bound_count": exchange_bound_count,
        "exchange_unbound_count": exchange_unbound_count,
        "exchange_unverified_count": exchange_unverified_count,
        "intel_counts": intel_counts,
        "groups": groups,
    }


# ---------------------------------------------------------------------------
# Prioritization / risk scoring, executive summary, trend (round 9)
#
# One deterministic 0-100 priority score per finding, comparable across
# every lane (web scanners, specialist modules, external tools, live
# lanes): CVSS base, effective (post-gate) confidence, tier, known-
# exploited / EPSS / public-exploit signals, attack-chain membership,
# exposure, breadth and age. Every point is explained by a named factor
# so a human can audit the ranking; factor details are fixed strings and
# numbers only, never raw metadata values, so scoring cannot leak a
# credential that happened to ride in finding metadata.
# ---------------------------------------------------------------------------

_PRIORITY_BANDS = (  # (band, min score, remediation SLA days or None)
    ("P1", 75.0, 7), ("P2", 55.0, 30), ("P3", 35.0, 90),
    ("P4", 15.0, 180), ("P5", 0.0, None),
)
_CONFIDENCE_POINTS = {"VERIFIED": 15.0, "LIKELY": 8.0, "POSSIBLE": 2.0,
                      "INFO": 0.0}
_TIER_POINTS = {"proof-gated": 3.0, "operator-confirmed": 5.0,
                "observed": 0.0, "simulated": -5.0}
_SEVERITY_CVSS_FALLBACK = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0,
                           "LOW": 3.0, "INFO": 0.0}


def _truthy_signal(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return math.isfinite(value) and value != 0
    if isinstance(value, str):
        return value.strip().lower() in (
            "true", "yes", "y", "1", "listed", "known-exploited",
            "known_exploited", "kev", "public", "available", "functional",
            "weaponized", "high")
    if isinstance(value, (dict, list, tuple, set)):
        return bool(value)
    return False


def _signal(meta: Dict[str, Any], *keys: str) -> bool:
    return any(_truthy_signal(meta.get(k)) for k in keys if k in meta)


def _parse_moment(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = _clean_text(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.combine(date.fromisoformat(text[:10]),
                                      datetime.min.time())
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _finding_age_days(finding: Finding,
                      reference_time: Any = None) -> Optional[float]:
    meta = _meta_dict(finding)
    age = _safe_float(meta.get("age_days"), -1.0)
    if age >= 0:
        return age
    first_seen = _parse_moment(meta.get("first_seen"))
    if first_seen is None:
        return None
    ref = _parse_moment(reference_time) or datetime.now(timezone.utc)
    return max(0.0, (ref - first_seen).total_seconds() / 86400.0)


def score_finding_priority(finding: Finding, in_chain: bool = False,
                           reference_time: Any = None) -> Dict[str, Any]:
    """Deterministic cross-lane priority score (0-100) with rationale.

    Confidence is the *effective* confidence after the proof/receipt
    gate, so a finding claiming VERIFIED without proof scores exactly
    like the POSSIBLE finding it is reported as. Tier stays orthogonal:
    operator-confirmed adds, simulated subtracts.
    """
    meta = _meta_dict(finding)
    severity = _sev_value(finding)
    conf, _proof, downgraded = _effective_confidence(finding)
    tier = _clean_text(getattr(finding, "tier", "") or
                       meta.get("tier") or "observed").lower()
    if tier not in _TIER_POINTS or downgraded:
        tier = "observed" if downgraded else (
            "proof-gated" if conf == "VERIFIED" else "observed")
    try:
        cvss = float(score_finding(finding).score)
    except Exception:
        cvss = _SEVERITY_CVSS_FALLBACK[severity]
    if not math.isfinite(cvss) or not 0.0 <= cvss <= 10.0:
        cvss = _SEVERITY_CVSS_FALLBACK[severity]

    factors: List[Dict[str, Any]] = []

    def add(name: str, points: float, detail: str) -> None:
        if points:
            factors.append({"name": name, "points": round(points, 1),
                            "detail": detail})

    add("cvss", cvss * 6.0, f"CVSS {cvss:.1f} x 6")
    add("confidence", _CONFIDENCE_POINTS.get(conf, 0.0),
        f"effective confidence {conf}")
    add("tier", _TIER_POINTS.get(tier, 0.0), f"tier {tier}")
    if _signal(meta, "kev", "known_exploited", "cisa_kev", "in_kev",
               "kev_listed"):
        add("known_exploited", 15.0, "listed as known-exploited (KEV)")
    epss = _safe_float(meta.get("epss", meta.get("epss_score")), 0.0)
    if epss > 1.0:
        epss = epss / 100.0 if epss <= 100.0 else 0.0
    if epss > 0:
        add("epss", min(1.0, epss) * 10.0,
            f"EPSS {min(1.0, epss):.2f} x 10")
    if _signal(meta, "exploit_available", "public_exploit") or \
            _clean_text(meta.get("exploit_maturity")).lower() in (
                "functional", "weaponized", "high"):
        add("public_exploit", 8.0, "public/functional exploit signal")
    if in_chain:
        add("attack_chain", 8.0, "member of a correlated attack chain")
    exposure = _clean_text(meta.get("exposure")).lower()
    if exposure in ("internet", "internet-facing", "internet_facing",
                    "public", "external", "unauthenticated") or _signal(
            meta, "internet_facing", "publicly_exposed"):
        add("exposure", 5.0, "internet-facing / publicly exposed")
    if _signal(meta, "requires_auth", "authenticated_only", "auth_required"):
        add("auth_required", -3.0, "requires authentication")
    breadth = 0.0
    for key in ("affected_count", "affected_assets", "instance_count",
                "instances", "occurrences", "duplicate_count"):
        breadth = max(breadth, _safe_float(meta.get(key), 0.0))
    if breadth > 1:
        add("breadth", min(5.0, math.log2(breadth + 1)),
            f"{int(breadth)} affected instance(s)/asset(s)")
    age = _finding_age_days(finding, reference_time)
    if age is not None and age >= 7:
        add("age", min(5.0, age / 30.0),
            f"open for {int(age)} day(s)")

    score = round(max(0.0, min(100.0,
                                sum(f["points"] for f in factors))), 1)
    band, sla = "P5", None
    for name, floor, days in _PRIORITY_BANDS:
        if score >= floor:
            band, sla = name, days
            break
    return {"score": score, "band": band, "sla_days": sla,
            "cvss": round(cvss, 1), "severity": severity,
            "confidence": conf, "tier": tier,
            "age_days": (round(age, 1) if age is not None else None),
            "sla_breached": bool(sla is not None and age is not None
                                 and age > sla),
            "factors": factors}


def _redacted_text(value: Any, limit: int = 200) -> str:
    from .renderers import redact_text
    return _clip(redact_text(_clean_text(value)), limit)


def _chain_member_keys(report: Any) -> Tuple[set, set, Dict[Any, list]]:
    ids, keys, names = set(), set(), {}
    for chain in getattr(report, "attack_chains", None) or []:
        chain_name = _redacted_text(getattr(chain, "name", ""), 200)
        for step in getattr(chain, "steps", None) or []:
            member = getattr(step, "finding", None)
            if member is None:
                continue
            ids.add(id(member))
            key = (_clean_text(getattr(member, "category", "")).lower(),
                   _clean_text(getattr(member, "title", "")).lower(),
                   _clean_text(getattr(member, "url", "") or
                               getattr(member, "file_path", "")))
            keys.add(key)
            for ref in (id(member), key):
                if chain_name and chain_name not in names.setdefault(ref, []):
                    names[ref].append(chain_name)
    return ids, keys, names


def _lane_findings(report_or_findings: Any) -> List[Tuple[str, Finding]]:
    """(lane, finding) pairs for a ReconReport or a bare finding list."""
    scans = getattr(report_or_findings, "scan_results", None)
    if scans is None:
        return [(_clean_text(getattr(f, "category", "")) or "unknown", f)
                for f in (report_or_findings or [])]
    pairs = []
    for sr in scans or []:
        lane = _clean_text(getattr(sr, "scanner_name", "")) or "unknown"
        pairs.extend((lane, f) for f in (getattr(sr, "findings", None)
                                         or []))
    return pairs


def build_priority_queue(report_or_findings: Any,
                         limit: int = 100) -> Dict[str, Any]:
    """All findings from all lanes in one ranked remediation queue."""
    with _exchange_context(
            getattr(report_or_findings, "exchange_ledger", None)), \
            _confidence_cache():
        return _build_priority_queue(report_or_findings, limit)


def _build_priority_queue(report_or_findings: Any,
                          limit: int = 100) -> Dict[str, Any]:
    reference = (getattr(report_or_findings, "end_time", "") or
                 getattr(report_or_findings, "start_time", ""))
    chain_ids, chain_keys, chain_names = _chain_member_keys(
        report_or_findings)
    entries = []
    for lane, finding in _lane_findings(report_or_findings):
        key = (_clean_text(getattr(finding, "category", "")).lower(),
               _clean_text(getattr(finding, "title", "")).lower(),
               _clean_text(getattr(finding, "url", "") or
                           getattr(finding, "file_path", "")))
        in_chain = id(finding) in chain_ids or key in chain_keys
        scored = score_finding_priority(finding, in_chain=in_chain,
                                        reference_time=reference)
        meta = _meta_dict(finding)
        entries.append({
            "lane": lane,
            "category": _redacted_text(getattr(finding, "category", ""), 80),
            "title": _redacted_text(getattr(finding, "title", ""), 200),
            "url": redact_url(_strip_userinfo(
                getattr(finding, "url", ""))),
            "file_path": _redacted_text(
                getattr(finding, "file_path", ""), 200),
            "cwe": _redacted_text(meta.get("cwe", ""), 40),
            "remediation": _redacted_text(
                getattr(finding, "remediation", ""), 300),
            "in_attack_chain": in_chain,
            "attack_chains": sorted(set(
                chain_names.get(id(finding), [])
                + chain_names.get(key, []))),
            **scored,
        })
    # Deterministic total order: score, then severity/CVSS, then identity.
    entries.sort(key=lambda e: (-e["score"], -_SEVERITY_WEIGHTS[e["severity"]],
                                -e["cvss"], e["lane"], e["category"],
                                e["title"], e["url"], e["file_path"]))
    counts = {band: 0 for band, _floor, _days in _PRIORITY_BANDS}
    for entry in entries:
        counts[entry["band"]] += 1
    total = len(entries)
    capped = entries[:max(0, limit)] if limit else entries
    for rank, entry in enumerate(capped, 1):
        entry["rank"] = rank
    return {"total": total, "shown": len(capped),
            "truncated": len(capped) < total,
            "counts_by_band": counts,
            "sla_breached": sum(1 for e in entries if e["sla_breached"]),
            "entries": capped}


def _trend_finding_rows(rows: Any, limit: int = 20) -> List[Dict[str, Any]]:
    out = []
    for row in _as_list(rows)[:limit]:
        if not isinstance(row, dict):
            continue
        out.append({
            "title": _redacted_text(row.get("title", ""), 200),
            "severity": (_clean_text(row.get("severity", "")).upper()
                         if _clean_text(row.get("severity", "")).upper()
                         in _SEVERITY_WEIGHTS else "INFO"),
            "url": redact_url(_strip_userinfo(row.get("url", ""))),
        })
    return out


def build_trend_summary(engagement: Any) -> Dict[str, Any]:
    """Normalize an engagement record/diff into a report-ready trend.

    Direction weighs severity transitions as well as new/fixed counts:
    a persisting finding that escalated is a regression even when the
    finding count is flat.
    """
    engagement = _as_dict(engagement)
    diff = _as_dict(engagement.get("diff"))
    if not diff:
        return {"available": False, "direction": "unknown",
                "new": 0, "fixed": 0, "persisting": 0,
                "escalated": 0, "deescalated": 0,
                "new_findings": [], "fixed_findings": [],
                "severity_transitions": []}
    summary = _as_dict(diff.get("summary"))
    transitions = []
    escalated = deescalated = 0
    for row in _as_list(diff.get("severity_transitions")):
        if not isinstance(row, dict):
            continue
        frm = _clean_text(row.get("from", "")).upper()
        to = _clean_text(row.get("to", "")).upper()
        if frm not in _SEVERITY_WEIGHTS or to not in _SEVERITY_WEIGHTS:
            continue
        if _SEVERITY_WEIGHTS[to] > _SEVERITY_WEIGHTS[frm]:
            escalated += 1
        elif _SEVERITY_WEIGHTS[to] < _SEVERITY_WEIGHTS[frm]:
            deescalated += 1
        if len(transitions) < 20:
            transitions.append({
                "title": _redacted_text(row.get("title", ""), 200),
                "from": frm, "to": to,
                "url": redact_url(_strip_userinfo(row.get("url", "")))})
    new = _safe_int(summary.get("new", len(_as_list(diff.get("new_findings")))))
    fixed = _safe_int(summary.get(
        "fixed", len(_as_list(diff.get("fixed_findings")))))
    persisting = _safe_int(summary.get(
        "persisting", len(_as_list(diff.get("persisting_findings")))))
    if summary.get("first_run") or engagement.get("previous_run_id") is None \
            and "previous_run_id" in engagement:
        direction = "first-run"
    else:
        worse = new + escalated
        better = fixed + deescalated
        if worse and better:
            direction = "mixed"
        elif worse:
            direction = "worsening"
        elif better:
            direction = "improving"
        else:
            direction = "stable"
    trend = _as_dict(engagement.get("trend"))
    runs = [r for r in _as_list(trend.get("runs")) if isinstance(r, dict)]
    return {
        "available": True, "direction": direction,
        "run_id": engagement.get("run_id"),
        "previous_run_id": engagement.get("previous_run_id"),
        "new": new, "fixed": fixed, "persisting": persisting,
        "net_change": new - fixed,
        "escalated": escalated, "deescalated": deescalated,
        "new_surface": _safe_int(summary.get("new_surface", 0)),
        "removed_surface": _safe_int(summary.get("removed_surface", 0)),
        "new_findings": _trend_finding_rows(diff.get("new_findings")),
        "fixed_findings": _trend_finding_rows(diff.get("fixed_findings")),
        "severity_transitions": transitions,
        "runs": [_json_safe(r) for r in runs[-20:]],
    }


def build_executive_summary(report: ReconReport) -> Dict[str, Any]:
    """Deterministic executive summary: posture, narrative, top risks,
    remediation roadmap, coverage caveats and trend. No AI required;
    the optional AI narrative remains a separate, labelled section."""
    with _exchange_context(getattr(report, "exchange_ledger", None)), \
            _confidence_cache():
        return _build_executive_summary(report)


def _build_executive_summary(report: ReconReport,
                             queue: Optional[Dict[str, Any]] = None
                             ) -> Dict[str, Any]:
    pairs = _lane_findings(report)
    findings = [f for _lane, f in pairs]
    if queue is None:
        queue = _build_priority_queue(report, limit=0)
    entries = queue["entries"]
    severity_counts = _count_severities(findings)
    confidence_counts = {c: 0 for c in _CONFIDENCE_ORDER}
    downgraded = 0
    for finding in findings:
        conf, _proof, was_downgraded = _effective_confidence(finding)
        confidence_counts[conf] = confidence_counts.get(conf, 0) + 1
        downgraded += 1 if was_downgraded else 0
    lane_counts: Dict[str, int] = {}
    for lane, _finding in pairs:
        lane_counts[lane] = lane_counts.get(lane, 0) + 1
    lane_counts = dict(sorted(lane_counts.items(),
                              key=lambda kv: (-kv[1], kv[0])))
    bands = queue["counts_by_band"]
    unreachable = bool(getattr(report, "unreachable", False))
    if unreachable and not findings:
        posture = "inconclusive"
    elif bands["P1"]:
        posture = "critical"
    elif bands["P2"]:
        posture = "elevated"
    elif bands["P3"]:
        posture = "moderate"
    elif findings:
        posture = "low"
    else:
        posture = "no-findings"

    caveats: List[str] = []
    if unreachable:
        caveats.append("Target was unreachable; absence of findings is "
                       "not evidence of a clean result.")
    candidate = _as_dict(_as_dict(
        getattr(report, "candidate_queue", None)).get("summary"))
    if candidate and not candidate.get("complete", True):
        caveats.append(
            f"Candidate queue incomplete: "
            f"{_safe_int(candidate.get('incomplete', 0))} unresolved "
            f"lead(s); the result is not clean.")
    coverage = _as_dict(getattr(report, "specialist_coverage", None))
    if not coverage:
        try:
            from .specialist_registry import build_specialist_coverage
            coverage = build_specialist_coverage(report)
        except Exception:
            coverage = {}
    cov_summary = _as_dict(coverage.get("summary"))
    if _safe_int(cov_summary.get("skipped", 0)):
        caveats.append(
            f"{_safe_int(cov_summary.get('skipped', 0))} specialist "
            f"lane(s) were skipped; those areas were not assessed.")
    if downgraded:
        caveats.append(
            f"{downgraded} finding(s) claimed VERIFIED without valid "
            f"proof and were downgraded to POSSIBLE; they are scored "
            f"and counted as POSSIBLE.")
    template_truncated = False
    for sr in getattr(report, "scan_results", []) or []:
        meta = _as_dict(getattr(sr, "metadata", None))
        if meta.get("budget_exhausted"):
            template_truncated = True
            caveats.append(
                "Template budget exhausted: executed "
                f"{_safe_int(meta.get('executed_templates', 0))} of "
                f"{_safe_int(meta.get('selected_templates', 0))} "
                "selected templates; template coverage is a "
                "truncated prefix, not full coverage -- raise "
                "--template-budget.")
            break
    anomaly_count = len(getattr(report, "all_anomalies", []) or [])
    if anomaly_count:
        caveats.append(
            f"{anomaly_count} operational anomaly(ies) recorded "
            f"separately; anomalies are never counted as findings.")
    coverage_complete = not (unreachable or template_truncated or
                             (candidate and
                              not candidate.get("complete", True)) or
                             _safe_int(cov_summary.get("skipped", 0)))

    target = redact_url(_strip_userinfo(getattr(report, "url", "")))
    total = len(findings)
    if posture == "inconclusive":
        headline = (f"Inconclusive: target unreachable, no findings "
                    f"could be recorded for {target or 'the target'}.")
    elif total == 0:
        headline = ("No findings recorded"
                    + ("" if coverage_complete else
                       ", but coverage was incomplete")
                    + f" for {target or 'the target'}.")
    else:
        headline = (f"{posture.capitalize()} posture: {total} finding(s) "
                    f"({severity_counts.get('CRITICAL', 0)} critical, "
                    f"{severity_counts.get('HIGH', 0)} high) across "
                    f"{len(lane_counts)} lane(s); {bands['P1']} require "
                    f"P1 remediation within 7 days.")
    sentences = [headline]
    if total:
        sentences.append(
            f"Confidence: {confidence_counts['VERIFIED']} verified, "
            f"{confidence_counts['LIKELY']} likely, "
            f"{confidence_counts['POSSIBLE']} possible. "
            f"Priority bands: " + ", ".join(
                f"{band}={bands[band]}" for band in bands) + ".")
        if entries:
            top = entries[0]
            sentences.append(
                f"Top risk: \"{top['title']}\" ({top['severity']}, "
                f"{top['confidence']}, priority {top['score']:.0f}/100 "
                f"{top['band']}, lane {top['lane']}).")
        chains = getattr(report, "attack_chains", None) or []
        if chains:
            sentences.append(
                f"{len(chains)} attack chain(s) correlate individual "
                f"findings into multi-step paths; chain members are "
                f"boosted in the priority queue.")
        if queue["sla_breached"]:
            sentences.append(
                f"{queue['sla_breached']} finding(s) are past their "
                f"remediation SLA based on first-seen age.")
    trend = build_trend_summary(getattr(report, "engagement", None))
    if trend["available"] and trend["direction"] != "first-run":
        sentences.append(
            f"Versus the previous run: {trend['new']} new, "
            f"{trend['fixed']} fixed, {trend['persisting']} persisting, "
            f"{trend['escalated']} escalated ({trend['direction']}).")
    elif trend["available"]:
        sentences.append("First recorded run for this target; no "
                         "previous run to trend against.")
    roadmap = []
    for band, _floor, sla in _PRIORITY_BANDS:
        band_entries = [e for e in entries if e["band"] == band]
        roadmap.append({
            "band": band, "count": len(band_entries), "sla_days": sla,
            "action": (f"Remediate within {sla} day(s)" if sla else
                       "Review next cycle"),
            "examples": [e["title"] for e in band_entries[:3]],
        })
    try:
        grade = _clean_text(report.risk_score) or "?"
    except Exception:
        grade = "?"
    return {
        "target": target, "posture": posture, "grade": grade,
        "headline": headline, "narrative": " ".join(sentences),
        "total_findings": total,
        "counts_by_severity": severity_counts,
        "counts_by_confidence": confidence_counts,
        "counts_by_lane": lane_counts,
        "counts_by_band": bands,
        "top_risks": entries[:5],
        "remediation_roadmap": roadmap,
        "attack_chains": len(getattr(report, "attack_chains", None) or []),
        "downgraded_count": downgraded,
        "anomaly_count": anomaly_count,
        "sla_breached": queue["sla_breached"],
        "coverage_complete": coverage_complete,
        "caveats": caveats,
        "trend": trend,
    }


def _render_priority_queue_html(queue: Dict[str, Any]) -> str:
    queue = _as_dict(queue)
    entries = [e for e in _as_list(queue.get("entries"))
               if isinstance(e, dict)]
    if not entries:
        return ""
    rows = ""
    for e in entries:
        factors = "; ".join(
            f"{_esc(f.get('name', ''))} {float(f.get('points', 0)):+.0f}"
            for f in _as_list(e.get("factors")) if isinstance(f, dict))
        sla = (f"{_esc(e.get('sla_days'))}d" if e.get("sla_days")
               else "next cycle")
        if e.get("sla_breached"):
            sla += " (BREACHED)"
        rows += (
            f"<tr><td>{_esc(e.get('rank', ''))}</td>"
            f"<td><strong>{_esc(e.get('band', ''))}</strong> "
            f"{_safe_float(e.get('score')):.0f}/100</td>"
            f"<td>{_esc(e.get('severity', ''))}</td>"
            f"<td>{_esc(e.get('confidence', ''))}</td>"
            f"<td class='mono'>{_esc(e.get('lane', ''))}</td>"
            f"<td><strong>{_esc(e.get('title', ''))}</strong>"
            f"<br><span class='mono dim' style='font-size:11px'>"
            f"{_esc(e.get('url') or e.get('file_path', ''))}</span></td>"
            f"<td>{sla}</td><td class='dim'>{factors}</td></tr>\n")
    truncated = (f"<p class='dim'>Showing {len(entries)} of "
                 f"{_safe_int(queue.get('total', 0))} findings; full "
                 f"queue in the JSON report.</p>"
                 if queue.get("truncated") else "")
    return (
        '<section id="priority-queue">\n<h2>Remediation Priority Queue</h2>\n'
        '<p class="section-note">Every finding from every lane in one '
        'ranked queue. Score = CVSS, effective confidence, tier, '
        'known-exploited/EPSS/exploit signals, attack-chain membership, '
        'exposure, breadth and age; each factor is shown.</p>\n'
        '<table class="wide-table"><thead><tr><th>#</th><th>Priority</th>'
        '<th>Severity</th><th>Confidence</th><th>Lane</th><th>Finding</th>'
        '<th>SLA</th><th>Score factors</th></tr></thead><tbody>\n'
        f"{rows}</tbody></table>\n{truncated}</section>\n")


def _render_trend_html(trend: Dict[str, Any]) -> str:
    trend = _as_dict(trend)
    if not trend.get("available"):
        return ""
    out = ('<section id="trend">\n<h2>Trend vs Previous Run</h2>\n'
           f"<p>Direction: <strong>{_esc(trend.get('direction', ''))}</strong> "
           f"— {_esc(trend.get('new', 0))} new, "
           f"{_esc(trend.get('fixed', 0))} fixed, "
           f"{_esc(trend.get('persisting', 0))} persisting, "
           f"{_esc(trend.get('escalated', 0))} escalated, "
           f"{_esc(trend.get('deescalated', 0))} de-escalated; surface "
           f"+{_esc(trend.get('new_surface', 0))}/"
           f"-{_esc(trend.get('removed_surface', 0))}.</p>\n")
    for label, key in (("New findings", "new_findings"),
                       ("Fixed findings", "fixed_findings")):
        rows = [r for r in _as_list(trend.get(key)) if isinstance(r, dict)]
        if rows:
            out += f"<h3>{label}</h3><ul>\n" + "".join(
                f"<li>[{_esc(r.get('severity', ''))}] "
                f"<strong>{_esc(r.get('title', ''))}</strong> "
                f"<span class='mono dim'>{_esc(r.get('url', ''))}</span></li>\n"
                for r in rows) + "</ul>\n"
    transitions = [t for t in _as_list(trend.get("severity_transitions"))
                   if isinstance(t, dict)]
    if transitions:
        out += "<h3>Severity transitions</h3><ul>\n" + "".join(
            f"<li><strong>{_esc(t.get('title', ''))}</strong>: "
            f"{_esc(t.get('from', ''))} → {_esc(t.get('to', ''))}</li>\n"
            for t in transitions) + "</ul>\n"
    runs = [r for r in _as_list(trend.get("runs")) if isinstance(r, dict)]
    if len(runs) > 1:
        out += ('<table class="wide-table"><thead><tr><th>Run</th>'
                '<th>Recorded</th><th>Findings</th><th>Risk weight</th>'
                '</tr></thead><tbody>\n' + "".join(
                    f"<tr><td>{_esc(r.get('run_id', ''))}</td>"
                    f"<td class='mono'>{_esc(r.get('recorded_at', ''))}</td>"
                    f"<td>{_esc(r.get('finding_count', 0))}</td>"
                    f"<td>{_esc(r.get('risk_weight', 0))}</td></tr>\n"
                    for r in runs) + "</tbody></table>\n")
    return out + "</section>\n"


def _render_executive_summary_html(executive: Dict[str, Any]) -> str:
    executive = _as_dict(executive)
    if not executive:
        return ""
    out = (f"<p><strong>{_esc(executive.get('headline', ''))}</strong></p>\n"
           f"<p>{_esc(executive.get('narrative', ''))}</p>\n")
    roadmap = [r for r in _as_list(executive.get("remediation_roadmap"))
               if isinstance(r, dict) and _safe_int(r.get("count", 0))]
    if roadmap:
        out += ('<table class="wide-table"><thead><tr><th>Band</th>'
                '<th>Findings</th><th>Action</th><th>Examples</th></tr>'
                '</thead><tbody>\n' + "".join(
                    f"<tr><td><strong>{_esc(r.get('band', ''))}</strong></td>"
                    f"<td>{_esc(r.get('count', 0))}</td>"
                    f"<td>{_esc(r.get('action', ''))}</td>"
                    "<td>" + _esc("; ".join(
                        _clean_text(x)
                        for x in _as_list(r.get("examples"))))
                    + "</td></tr>\n"
                    for r in roadmap) + "</tbody></table>\n")
    caveats = _as_list(executive.get("caveats"))
    if caveats:
        out += ('<p class="section-note">Coverage caveats:</p><ul>\n'
                + "".join(f"<li>{_esc(c)}</li>\n" for c in caveats)
                + "</ul>\n")
    return out


def _render_findings_summary_html(summary: Dict[str, Any]) -> str:
    """Render top-level HTML findings summary grouped by confidence (VERIFIED first)."""
    summary = _as_dict(summary)
    counts = _as_dict(summary.get("counts_by_confidence"))
    groups = _as_dict(summary.get("groups"))
    downgraded_count = _safe_int(summary.get("downgraded_count", 0))
    total = _safe_int(summary.get("total", 0))

    pills = "".join(
        f'<span class="badge" style="background:{_CONFIDENCE_COLORS.get(c, "#6b7280")}">'
        f'{c}: {_esc(counts.get(c, 0))}</span>'
        for c in _CONFIDENCE_ORDER
    )
    proof_pill = (
        f'<span class="badge" style="background:#0f766e">'
        f'PROOF ATTACHED: {_esc(summary.get("proof_attached_count", 0))}/{total}</span>'
    )

    downgrade_note = ""
    if downgraded_count > 0:
        downgrade_note = (
            f'<p class="section-note">⚠️ {downgraded_count} finding(s) claimed VERIFIED without valid '
            f'verbatim proof and were downgraded to POSSIBLE in this report.</p>\n'
        )

    out = (
        '<section id="findings-summary">\n'
        '<h2>Findings Summary by Confidence</h2>\n'
        f'<div class="severity-badges">{pills}{proof_pill}</div>\n'
        f'{downgrade_note}'
    )

    if total == 0:
        out += '<p class="dim">No findings recorded.</p>\n</section>\n'
        return out

    for conf in _CONFIDENCE_ORDER:
        items = [i for i in _as_list(groups.get(conf)) if isinstance(i, dict)]
        if not items:
            continue
        color = _CONFIDENCE_COLORS.get(conf, "#6b7280")
        heading_label = f"✓ {conf}" if conf == "VERIFIED" else conf
        out += (
            f'<h3 style="color:{color};margin-top:16px">'
            f'{heading_label} ({len(items)})</h3>\n'
            '<table class="wide-table">\n'
            '<thead><tr><th>Severity</th><th>Confidence</th><th>Proof Attached</th>'
            '<th>Category</th><th>Finding</th><th>Evidence</th></tr></thead>\n<tbody>\n'
        )
        for item in items:
            sev = item["severity"]
            sev_color = _SEVERITY_COLORS.get(sev, "#666")
            if item["proof_attached"]:
                proof_badge = (
                    '<span class="meta-badge" style="background:#16a34a;color:#fff;'
                    'padding:2px 6px;border-radius:3px;font-size:11px;font-weight:bold">'
                    '✓ Proof Attached</span>'
                )
            else:
                proof_badge = (
                    '<span class="meta-badge" style="background:#334155;color:#cbd5e1;'
                    'padding:2px 6px;border-radius:3px;font-size:11px">'
                    'No Proof</span>'
                )
            intel_tag = ""
            _intel = _as_dict(item.get("intel"))
            if _intel:
                _prio = _as_dict(item.get("priority"))
                _bits = [f"{_esc(_prio.get('band', ''))} priority"]
                if _intel.get("kev"):
                    _bits.append("CISA KEV")
                if _intel.get("ransomware"):
                    _bits.append("ransomware")
                if _intel.get("epss") is not None:
                    _bits.append(f"EPSS {_safe_float(_intel.get('epss')):.3f}")
                intel_tag = (
                    " <span class='meta-badge' style='background:#7f1d1d;color:#fecaca;"
                    "padding:1px 6px;border-radius:3px;font-size:10px'>"
                    + _esc(" · ".join(_bits)) + "</span>"
                )
            downgrade_tag = ""
            if item.get("downgraded_from"):
                reason_lbl = _esc(item.get("downgrade_reason") or "missing_proof")
                downgrade_tag = (
                    " <span class='meta-badge' style='background:#92400e;color:#fde68a;"
                    "padding:1px 6px;border-radius:3px;font-size:10px'>"
                    f"Downgraded from VERIFIED ({reason_lbl})</span>"
                )
            url_line = (
                f"<br><span class='mono dim' style='font-size:11px'>{_esc(item['url'])}</span>"
                if item.get("url") else ""
            )
            _ev = _clean_text(item.get("evidence"))
            ev_preview = _ev[:160] + ("…" if len(_ev) > 160 else "")
            conf_label = f"✓ {conf}" if conf == "VERIFIED" else conf
            out += (
                f"<tr>"
                f"<td><span class='sev-tag' style='background:{sev_color}'>{_esc(sev)}</span></td>"
                f"<td><span class='conf-badge' style='background:{color};color:#fff;"
                f"padding:2px 6px;border-radius:3px;font-size:0.7em;font-weight:bold'>{_esc(conf_label)}</span></td>"
                f"<td>{proof_badge}</td>"
                f"<td class='mono'>{_esc(item['category'])}</td>"
                f"<td><strong>{_esc(item['title'])}</strong>{intel_tag}{downgrade_tag}{url_line}</td>"
                f"<td><code class='evidence'>{_esc(ev_preview)}</code></td>"
                f"</tr>\n"
            )
        out += "</tbody></table>\n"

    out += "</section>\n"
    return out


def _render_ledger_sections_html(report: ReconReport) -> str:
    """Render exchange-ledger summary and coverage outcomes (incl. negatives)."""
    exchange = _as_dict(getattr(report, "exchange_ledger", None))
    coverage = _as_dict(getattr(report, "coverage_ledger", None))
    if not exchange and not coverage:
        return ""
    out = '<section id="ledgers">\n<h2>Exchange &amp; Coverage Ledgers</h2>\n'
    summary = _as_dict(exchange.get("summary"))
    if summary:
        by_source = ", ".join(
            f"{_esc(k)}: {_esc(v)}" for k, v in _as_dict(summary.get("by_source")).items())
        by_status = ", ".join(
            f"{_esc(k)}: {_esc(v)}" for k, v in _as_dict(summary.get("by_status")).items())
        out += (
            f"<p>Recorded exchanges: <strong>{_esc(summary.get('total', 0))}</strong> "
            f"(cap {_esc(summary.get('cap', 0))}, dropped {_esc(summary.get('dropped_over_cap', 0))}); "
            f"request bytes {_esc(summary.get('request_bytes', 0))}, "
            f"response bytes {_esc(summary.get('response_bytes', 0))}.</p>\n"
            f"<p class='dim'>By source: {by_source or '—'}<br>By status: {by_status or '—'}</p>\n"
        )
        rows = [r for r in _as_list(exchange.get("exchanges")) if isinstance(r, dict)][:100]
        if rows:
            out += ('<table class="wide-table"><thead><tr><th>ID</th><th>Source</th>'
                    '<th>Method</th><th>URL</th><th>Status</th><th>Resp bytes</th>'
                    '<th>Body SHA-256</th></tr></thead><tbody>\n')
            for r in rows:
                out += (
                    f"<tr><td class='mono'>{_esc(r.get('id', ''))}</td>"
                    f"<td>{_esc(r.get('source', ''))}</td><td>{_esc(r.get('method', ''))}</td>"
                    f"<td class='mono'>{_esc(r.get('url', ''))}</td><td>{_esc(r.get('status', 0))}</td>"
                    f"<td>{_esc(r.get('response_bytes', 0))}</td>"
                    f"<td class='mono'>{_esc(str(r.get('body_sha256', ''))[:16])}</td></tr>\n")
            out += "</tbody></table>\n"
    cov = _as_dict(coverage.get("summary"))
    if cov:
        counts = _as_dict(cov.get("counts"))
        pills = "".join(
            f'<span class="badge" style="background:#334155">{_esc(k)}: {_esc(counts.get(k, 0))}</span>'
            for k in ("tested-clean", "finding", "inconclusive", "skipped"))
        out += (
            f"<h3>Coverage</h3><p>{_esc(cov.get('endpoints', 0))} endpoints × "
            f"{len(_as_list(cov.get('check_families')))} check families = "
            f"{_esc(cov.get('total_pairs', 0))} pairs; tested {_esc(cov.get('tested_pairs', 0))} "
            f"({_esc(cov.get('coverage_percent', 0))}%).</p>"
            f'<div class="severity-badges">{pills}</div>\n')
        outcomes = [o for o in _as_list(coverage.get("outcomes")) if isinstance(o, dict)]
        negatives = [o for o in outcomes if o.get("outcome") == "tested-clean"][:100]
        if negatives:
            out += ("<h4>Negative results (tested, nothing found)</h4>"
                    '<table class="wide-table"><thead><tr><th>Endpoint</th>'
                    '<th>Check family</th><th>Outcome</th><th>Exchanges</th></tr></thead><tbody>\n')
            for o in negatives:
                out += (
                    f"<tr><td class='mono'>{_esc(o.get('endpoint', ''))}</td>"
                    f"<td>{_esc(o.get('check_family', ''))}</td>"
                    f"<td>{_esc(o.get('outcome', ''))}</td>"
                    f"<td class='mono'>{_esc(_join_clean(o.get('exchange_ids')))}</td></tr>\n")
            out += "</tbody></table>\n"
    out += "</section>\n"
    return out


def _render_hypothesis_section_html(report: ReconReport) -> str:
    """Render the hypothesis ledger: ranked expectations and outcomes."""
    ledger = _as_dict(getattr(report, "hypothesis_ledger", None))
    summary = _as_dict(ledger.get("summary"))
    hyps = [h for h in _as_list(ledger.get("hypotheses")) if isinstance(h, dict)]
    if not summary or not hyps:
        return ""
    counts = _as_dict(summary.get("counts"))
    pills = "".join(
        f'<span class="badge" style="background:#334155">{_esc(k)}: {_esc(counts.get(k, 0))}</span>'
        for k in ("confirmed", "refuted", "inconclusive", "skipped", "pending"))
    budget = _as_dict(summary.get("budget"))
    budget_line = (
        f"Planned requests: {_esc(summary.get('estimated_requests', 0))}"
        + (f" / budget {budget['request_budget']}" if budget.get("request_budget") else "")
        + (f"; time budget {budget['time_budget_seconds']}s" if budget.get("time_budget_seconds") else "")
        + f"; cap {_esc(summary.get('cap', 0))} (dropped {_esc(summary.get('dropped_over_cap', 0))}).")
    out = (
        '<section id="hypotheses">\n<h2>Hypothesis Ledger</h2>\n'
        '<p class="section-note">Ranked, priced expectations generated from the '
        'discovered surface. Confirmed requires a matching finding; refuted '
        'entries are negative results (tested, nothing found).</p>\n'
        f'<div class="severity-badges">{pills}</div>\n'
        f"<p>{_esc(budget_line)}</p>\n"
        '<table class="wide-table"><thead><tr><th>ID</th><th>Priority</th>'
        '<th>Check</th><th>Endpoint</th><th>Signals</th><th>Est. req</th>'
        '<th>State</th><th>Outcome</th></tr></thead><tbody>\n'
    )
    for h in hyps[:100]:
        out += (
            f"<tr><td class='mono'>{_esc(h.get('id', ''))}</td>"
            f"<td>{_safe_float(h.get('priority', 0)):.0f}</td>"
            f"<td>{_esc(h.get('check_family', ''))}</td>"
            f"<td class='mono'>{_esc(h.get('method', ''))} {_esc(h.get('endpoint', ''))}</td>"
            f"<td>{_esc(_join_clean(h.get('signals'), '; '))}</td>"
            f"<td>{_esc(h.get('estimated_requests', 0))}</td>"
            f"<td>{_esc(h.get('state', ''))}</td>"
            f"<td>{_esc(h.get('outcome_reason', ''))}</td></tr>\n")
    out += "</tbody></table>\n</section>\n"
    return out

def _render_counterfactual_section_html(report: ReconReport) -> str:
    """Render twin-calibrated counterfactual experiments incl. negatives."""
    data = _as_dict(getattr(report, "counterfactual_experiments", None))
    experiments = [e for e in _as_list(data.get("experiments"))
                   if isinstance(e, dict)]
    if not experiments:
        return ""
    summary = _as_dict(data.get("summary"))
    model = _as_dict(data.get("model"))
    auto_html = ""
    if model:
        resources = [r for r in _as_list(model.get("resources"))
                     if isinstance(r, dict)]
        cleanup = _as_dict(summary.get("cleanup"))
        auth = _as_dict(model.get("auth"))
        auto_html = (
            '<p class="section-note">Universe auto-discovered from '
            f"{_esc(_join_clean(model.get('sources')) or 'surface')} "
            f"(register={_esc(auth.get('register', ''))}, "
            f"login={_esc(auth.get('login', ''))}); identities "
            f"manufactured: {_esc(summary.get('identities_manufactured', 0))}"
            f", objects manufactured: "
            f"{_esc(summary.get('objects_manufactured', 0))}, cleanup "
            f"deleted: {_esc(cleanup.get('deleted', 0))}, residue: "
            f"{_esc(len(_as_list(cleanup.get('residue'))))} item(s).</p>\n"
            '<table class="wide-table"><thead><tr><th>Modelled resource'
            '</th><th>Item</th><th>Canary field</th><th>Id</th>'
            '<th>Operations</th><th>Invariants</th></tr></thead>'
            '<tbody>\n')
        for res in resources[:20]:
            ops = _as_dict(res.get("operations"))
            invariants = [i.get("kind", "")
                          for i in _as_list(res.get("invariants"))
                          if isinstance(i, dict)]
            id_cell = _esc(res.get("id_assignment", ""))
            if res.get("id_field"):
                id_cell += f" ({_esc(res.get('id_field', ''))})"
            auto_html += (
                f"<tr><td class='mono'>{_esc(res.get('collection', ''))}</td>"
                f"<td class='mono'>{_esc(res.get('item_template', ''))}</td>"
                f"<td>{_esc(res.get('canary_field', ''))}</td>"
                f"<td>{id_cell}</td>"
                f"<td class='mono'>{_esc(_join_clean([v for v in ops.values() if v], '; '))}</td>"
                f"<td>{_esc(_join_clean(invariants, '; '))}</td></tr>\n")
        auto_html += "</tbody></table>\n"
    out = (
        '<section id="counterfactual">\n'
        '<h2>Counterfactual Authorization Experiments</h2>\n'
        '<p class="section-note">Ground truth manufactured from a '
        'disposable identity universe (owner/stranger/anonymous x private '
        'twin/shared/public/deleted canary objects); the cheapest decisive '
        'adaptive probe tree was priced over patched/bypass/invalid-'
        'session/soft-404 hypotheses and executed behind rails. '
        'Confirmed requires an exact canary leak with owner positive '
        'control and deleted negative twin calibrated; refuted requires '
        'the stranger positive control too, so an expired session never '
        'reads as patched. Shared/public trap cells cannot become '
        'findings.</p>\n'
        f"<p>Experiments: {_esc(summary.get('experiments', len(experiments)))}; "
        f"requests sent: {_esc(summary.get('requests_sent', 0))} / budget "
        f"{_esc(summary.get('budget', ''))}; outcomes: "
        f"{_esc(summary.get('outcomes', {}))}.</p>\n"
        + auto_html +
        '<table class="wide-table"><thead><tr><th>Experiment</th>'
        '<th>Outcome</th><th>Tier</th><th>Leaked to</th><th>Requests</th>'
        '<th>Priced expected / worst / full matrix</th><th>Controls</th>'
        '<th>Reason</th></tr></thead><tbody>\n')
    for exp in experiments[:50]:
        plan = _as_dict(exp.get("plan"))
        baselines = _as_dict(plan.get("baselines"))
        full_matrix = plan.get("full_matrix_requests") or baselines.get(
            "full_matrix_requests", "")
        op_outcomes = _as_dict(exp.get("operation_outcomes"))
        outcome = exp.get("outcome", "")
        if op_outcomes:
            outcome = f"{outcome} ({_join_clean([f'{k}={v}' for k, v in op_outcomes.items()], '; ')})"
        cleanup = _as_dict(exp.get("cleanup"))
        reason = exp.get("reason", "")
        if cleanup:
            reason = f"{reason} Cleanup: {cleanup.get('status', '')}."
        out += (
            f"<tr><td class='mono'>{_esc(exp.get('name', ''))}<br>"
            f"{_esc(exp.get('experiment_id', ''))}</td>"
            f"<td>{_esc(outcome)}</td>"
            f"<td>{_esc(exp.get('tier', ''))}</td>"
            f"<td>{_esc(_join_clean(exp.get('leaked_to')))}</td>"
            f"<td>{_esc(exp.get('requests_sent', 0))}</td>"
            f"<td>{_esc(plan.get('expected_requests', ''))} / "
            f"{_esc(plan.get('worst_case_requests', ''))} / "
            f"{_esc(full_matrix)}</td>"
            f"<td>{_esc(_join_clean(exp.get('controls_satisfied'), '; '))}</td>"
            f"<td>{_esc(reason)}</td></tr>\n")
    out += "</tbody></table>\n</section>\n"
    return out


def _render_candidate_queue_html(report: ReconReport) -> str:
    """Render candidate reconciliation queue and white-box summary."""
    queue = _as_dict(getattr(report, "candidate_queue", None))
    summary = _as_dict(queue.get("summary"))
    candidates = [c for c in _as_list(queue.get("candidates")) if isinstance(c, dict)]
    whitebox = _as_dict(getattr(report, "whitebox", None))
    if not summary and not whitebox:
        return ""
    out = '<section id="candidate-queue">\n<h2>Candidate Reconciliation Queue</h2>\n'
    if whitebox:
        wb = _as_dict(whitebox.get("summary"))
        out += (
            f"<p>White-box lane: {_esc(whitebox.get('files_scanned', 0))} source file(s), "
            f"{_esc(wb.get('routes', 0))} route(s) "
            f"({_esc(wb.get('guarded_routes', 0))} guarded, {_esc(wb.get('unguarded_routes', 0))} "
            f"without a visible guard), {_esc(wb.get('candidates', 0))} static candidate(s). "
            "Static evidence is capped at POSSIBLE until dynamically confirmed.</p>\n"
        )
    if summary:
        counts = _as_dict(summary.get("counts"))
        pills = "".join(
            f'<span class="badge" style="background:#334155">{_esc(state)}: {_esc(counts.get(state, 0))}</span>'
            for state in ("queued", "testing", "exploited-or-confirmed", "blocked", "discarded", "reported-unconfirmed"))
        status = "complete" if summary.get("complete") else "INCOMPLETE — not a clean result"
        out += (
            '<p class="section-note">Static, template, scanner and hypothesis leads '
            'reconciled into one queue. Incomplete candidates are not clean.</p>\n'
            f'<div class="severity-badges">{pills}</div>\n'
            f"<p>Queue status: <strong>{_esc(status)}</strong> "
            f"({_esc(summary.get('incomplete', 0))} incomplete of {_esc(summary.get('total', 0))}; "
            f"CI exit code {_esc(summary.get('ci_exit_code', 0))} when incomplete).</p>\n"
        )
        if candidates:
            out += (
                '<table class="wide-table"><thead><tr><th>ID</th><th>Priority</th>'
                '<th>Family</th><th>Candidate</th><th>Location</th><th>Sources</th>'
                '<th>State</th><th>Reason</th></tr></thead><tbody>\n'
            )
            for item in candidates[:100]:
                location = item.get("endpoint") or (
                    f"{item.get('file_path', '')}:{item.get('line_number', 0)}"
                    if item.get("file_path") else "")
                out += (
                    f"<tr><td class='mono'>{_esc(item.get('id', ''))}</td>"
                    f"<td>{_safe_float(item.get('priority', 0)):.0f}</td>"
                    f"<td>{_esc(item.get('family', ''))}</td>"
                    f"<td><strong>{_esc(item.get('title', ''))}</strong></td>"
                    f"<td class='mono'>{_esc(location)}</td>"
                    f"<td>{_esc(_join_clean(item.get('sources')))}</td>"
                    f"<td>{_esc(item.get('state', ''))}</td>"
                    f"<td>{_esc(item.get('reason', ''))}</td></tr>\n")
            out += "</tbody></table>\n"
    out += "</section>\n"
    return out


def _render_orchestration_html(report: ReconReport) -> str:
    """Specialist lanes, dual-graph coverage and leased objective queue."""
    orch = _as_dict(getattr(report, "specialist_orchestration", None))
    graph = _as_dict(getattr(report, "asset_graph", None))
    leases = _as_dict(getattr(report, "task_leases", None))
    coverage = _as_dict(getattr(report, "specialist_coverage", None))
    if not coverage:
        try:
            from .specialist_registry import build_specialist_coverage
            coverage = build_specialist_coverage(report)
        except Exception:
            coverage = {}
    cov_summary = _as_dict(coverage.get("summary"))
    cov_relevant = bool(cov_summary.get("ran") or cov_summary.get("skipped"))
    if not orch and not graph and not leases and not cov_relevant:
        return ""
    out = '<section id="orchestration">\n<h2>Specialist Orchestration &amp; Graphs</h2>\n'
    if cov_relevant:
        out += (
            "<h3>Specialist Module Coverage</h3>"
            f"<p>{_esc(cov_summary.get('ran', 0))} ran, "
            f"{_esc(cov_summary.get('skipped', 0))} skipped, "
            f"{_esc(cov_summary.get('no-input', 0))} no-input "
            f"(of {_esc(cov_summary.get('total', 0))} specialist modules).</p>\n"
            '<table class="wide-table"><thead><tr><th>Module</th>'
            "<th>Status</th><th>Findings</th><th>Detail</th></tr></thead>"
            "<tbody>\n")
        for row in _as_list(coverage.get("modules")):
            if not isinstance(row, dict):
                continue
            out += (
                f"<tr><td><strong>{_esc(row.get('id', ''))}</strong></td>"
                f"<td>{_esc(row.get('status', ''))}</td>"
                f"<td>{_esc(row.get('findings', 0))}</td>"
                f"<td>{_esc(row.get('reason', ''))}</td></tr>\n")
        out += "</tbody></table>\n"
    summary = _as_dict(orch.get("summary"))
    lanes = _as_dict(summary.get("lanes"))
    if lanes:
        out += (
            '<p class="section-note">Deterministic lane dispatch from the '
            'hypothesis ledger. Each check family is owned by exactly one '
            'lane; over-budget objectives are skipped with the reason '
            'recorded. Results merge through the proof gate.</p>\n'
            '<table class="wide-table"><thead><tr><th>Lane</th>'
            '<th>Families</th><th>Objectives</th><th>Outcomes</th>'
            '<th>Planned req</th><th>Budget</th><th>Actual req (attributed)</th>'
            '<th>Findings</th></tr></thead><tbody>\n')
        for name in ("auth", "api", "injection", "client", "business", "infra"):
            lane = _as_dict(lanes.get(name))
            if not lane:
                continue
            outcomes = ", ".join(
                f"{_esc(k)}: {_esc(v)}" for k, v in _as_dict(lane.get("outcomes")).items())
            out += (
                f"<tr><td><strong>{_esc(name)}</strong></td>"
                f"<td>{_esc(_join_clean(lane.get('families')))}</td>"
                f"<td>{_esc(lane.get('objectives', 0))}</td>"
                f"<td>{outcomes or '—'}</td>"
                f"<td>{_esc(lane.get('planned_requests', 0))}</td>"
                f"<td>{lane.get('request_budget') or '—'}</td>"
                f"<td>{_esc(lane.get('actual_requests_attributed', 0))}</td>"
                f"<td>{_esc(lane.get('findings', 0))}</td></tr>\n")
        out += "</tbody></table>\n"
        if summary.get("skipped_objectives"):
            reasons = ", ".join(
                f"{_esc(k)} ({_esc(v)})"
                for k, v in _as_dict(summary.get("skipped_reasons")).items())
            out += f"<p>Skipped objectives: {summary['skipped_objectives']} — {reasons}</p>\n"
    gsummary = _as_dict(graph.get("summary"))
    if gsummary:
        coverage = _as_dict(gsummary.get("coverage"))
        nodes = ", ".join(
            f"{_esc(k)}: {_esc(v)}" for k, v in _as_dict(gsummary.get("nodes")).items())
        edges = ", ".join(
            f"{_esc(k)}: {_esc(v)}" for k, v in _as_dict(gsummary.get("edges")).items())
        out += (
            f"<h3>Asset &amp; Exploration Graphs</h3>"
            f"<p>{_esc(gsummary.get('total_nodes', 0))} nodes ({nodes}); "
            f"{_esc(gsummary.get('total_edges', 0))} edges ({edges}). "
            f"Graph coverage: {_esc(coverage.get('endpoints_with_settled_objective', 0))}"
            f"/{_esc(coverage.get('asset_endpoints', 0))} endpoints with a settled "
            f"objective ({_esc(coverage.get('coverage_percent', 0))}%); "
            f"{_esc(coverage.get('objectives', 0))} objectives, "
            f"{_esc(coverage.get('anchors', 0))} anchors.</p>\n")
    lsummary = _as_dict(leases.get("summary"))
    if lsummary:
        counts = _as_dict(lsummary.get("counts"))
        pills = "".join(
            f'<span class="badge" style="background:#334155">{_esc(k)}: {_esc(counts.get(k, 0))}</span>'
            for k in ("queued", "leased", "completed", "failed", "cancelled"))
        out += (
            f"<h3>Leased Objective Queue</h3>"
            f'<div class="severity-badges">{pills}</div>\n'
            f"<p>{_esc(lsummary.get('total', 0))} work items, "
            f"{_esc(lsummary.get('attempts', 0))} attempts, "
            f"{_esc(lsummary.get('reclaims', 0))} expired-lease reclaims; "
            f"queue {'complete' if lsummary.get('complete') else 'incomplete'}"
            f"{' (persisted, resumable)' if lsummary.get('persisted') else ''}.</p>\n")
    out += "</section>\n"
    return out


def _render_anomalies_section_html(anomaly_summary: Dict[str, Any]) -> str:
    """Render operational anomalies section (separate from vulnerabilities)."""
    anomaly_summary = _as_dict(anomaly_summary)
    total = _safe_int(anomaly_summary.get("total", 0))
    if total == 0:
        return ""
    by_kind = _as_dict(anomaly_summary.get("counts_by_kind"))
    items = [i for i in _as_list(anomaly_summary.get("items")) if isinstance(i, dict)]
    pills = (
        f'<span class="badge" style="background:#475569">5xx: {_safe_int(by_kind.get("http_5xx", 0))}</span>'
        f'<span class="badge" style="background:#6d28d9">Stack Traces: {_safe_int(by_kind.get("stack_trace", 0))}</span>'
    )
    out = (
        '<section id="anomalies">\n'
        f'<h2>Operational Anomalies ({total})</h2>\n'
        '<p class="section-note">ℹ️ Recorded during probing (HTTP 5xx responses and stack-trace-like bodies). '
        'Reported separately and <strong>never counted as vulnerabilities</strong>.</p>\n'
        f'<div class="severity-badges">{pills}</div>\n'
        '<table class="wide-table">\n'
        '<thead><tr><th>Kind</th><th>Status</th><th>Scanner</th><th>Signature</th><th>URL</th><th>Snippet</th></tr></thead>\n<tbody>\n'
    )
    for item in items[:200]:
        out += (
            f"<tr>"
            f"<td class='mono'>{_esc(item.get('kind', ''))}</td>"
            f"<td class='mono'>{_esc(item.get('status_code', ''))}</td>"
            f"<td class='mono'>{_esc(item.get('scanner', ''))}</td>"
            f"<td class='mono'>{_esc(item.get('signature', ''))}</td>"
            f"<td class='mono'>{_esc(item.get('url', ''))}</td>"
            f"<td><code class='evidence'>{_esc(str(item.get('snippet', ''))[:200])}</code></td>"
            f"</tr>\n"
        )
    out += "</tbody></table>\n"
    if len(items) > 200:
        out += f"<p class='dim'>… and {len(items) - 200} more anomalies (full list in JSON report).</p>\n"
    out += "</section>\n"
    return out


def _render_scan_plan_html(scan_plan: Dict[str, Any]) -> str:
    """Render compact Estimated vs Actual scan plan table per scanner family."""
    if not isinstance(scan_plan, dict) or not scan_plan:
        return ""
    est = _as_dict(scan_plan.get("estimate"))
    act = _as_dict(scan_plan.get("actual"))
    est_fams = _as_dict(est.get("by_family"))
    act_fams = _as_dict(act.get("by_family"))
    if not est_fams and not act_fams:
        return ""
    families = list(dict.fromkeys(list(est_fams.keys()) + list(act_fams.keys())))
    rows = ""
    for fam in families:
        e = _as_dict(est_fams.get(fam))
        a = _as_dict(act_fams.get(fam))
        rows += (
            f"<tr>"
            f"<td class='mono'>{_esc(fam)}</td>"
            f"<td>{_safe_int(e.get('estimated_requests', 0))}</td>"
            f"<td>{_safe_float(e.get('estimated_time_seconds', 0.0)):.2f}s</td>"
            f"<td>{_safe_int(a.get('actual_requests', 0))}</td>"
            f"<td>{_safe_float(a.get('actual_time_seconds', 0.0)):.2f}s</td>"
            f"</tr>\n"
        )
    rows += (
        f"<tr>"
        f"<td><strong>TOTAL</strong></td>"
        f"<td><strong>{_safe_int(est.get('total_requests', 0))}</strong></td>"
        f"<td><strong>{_safe_float(est.get('total_time_seconds', 0.0)):.2f}s</strong></td>"
        f"<td><strong>{_safe_int(act.get('total_requests', 0))}</strong></td>"
        f"<td><strong>{_safe_float(act.get('total_time_seconds', 0.0)):.2f}s</strong></td>"
        f"</tr>\n"
    )
    return (
        '<section id="scan-plan">\n'
        '<h2>Scan Plan (Estimated vs Actual)</h2>\n'
        '<table class="wide-table">\n'
        '<thead><tr><th>Scanner Family</th><th>Est. Requests</th><th>Est. Time</th>'
        '<th>Actual Requests</th><th>Actual Time</th></tr></thead>\n'
        f'<tbody>\n{rows}</tbody></table>\n</section>\n'
    )


def _render_controls_html(report: ReconReport) -> str:
    """Noise profile, approval decisions, imported-surface summary."""
    noise = _as_dict(getattr(report, "noise_profile", None))
    gates = _as_dict(getattr(report, "approval_gates", None))
    imported = _as_dict(getattr(report, "imported_surface", None))
    if not noise and not gates and not imported:
        return ""
    out = '<section id="controls">\n<h2>Run Controls</h2>\n'
    if noise:
        out += (
            f"<p>Noise profile: <strong>{_esc(noise.get('name', ''))}</strong> "
            f"(effective delay {_esc(noise.get('effective_delay_seconds', 0))}s, "
            f"workers {_esc(noise.get('effective_workers', 0))}, "
            f"jitter ±{int(_safe_float(noise.get('jitter_fraction', 0)) * 100)}%, "
            f"UA rotation {'on' if noise.get('ua_rotation') else 'off'}).</p>\n")
    if gates:
        policy = _as_dict(gates.get("policy"))
        summary = _as_dict(gates.get("summary"))
        out += (
            "<p>Approval policy: "
            + _esc(", ".join(f"{k}={v}" for k, v in policy.items()))
            + f" — {_esc(summary.get('approved', 0))} approved, "
              f"{_esc(summary.get('denied', 0))} denied.</p>\n")
        decisions = [d for d in _as_list(gates.get("decisions")) if isinstance(d, dict)]
        if decisions:
            out += ('<table class="wide-table"><thead><tr><th>Action</th>'
                    '<th>Class</th><th>Policy</th><th>Decision</th>'
                    '<th>Decider</th><th>At</th></tr></thead><tbody>\n')
            for d in decisions[:100]:
                out += (
                    f"<tr><td class='mono'>{_esc(d.get('action', ''))}</td>"
                    f"<td>{_esc(d.get('action_class', ''))}</td>"
                    f"<td>{_esc(d.get('policy', ''))}</td>"
                    f"<td>{_esc(d.get('decision', ''))}</td>"
                    f"<td>{_esc(d.get('decider', ''))}</td>"
                    f"<td class='mono'>{_esc(d.get('at', ''))}</td></tr>\n")
            out += "</tbody></table>\n"
    if imported:
        summary = _as_dict(imported.get("summary"))
        out += (
            f"<p>Imported traffic: {_esc(summary.get('exchanges', 0))} exchange(s), "
            f"{_esc(summary.get('endpoints', 0))} endpoint(s), "
            f"{_esc(summary.get('forms', 0))} form(s) "
            f"(credentials redacted, names only).</p>\n")
    out += "</section>\n"
    return out


def _render_universal_html(report: ReconReport) -> str:
    """Per-mode universal toolkit section: tiers, denials, audit log."""
    universal = _as_dict(getattr(report, "universal", None))
    mode = getattr(report, "mode", "scanner") or "scanner"
    if not universal and mode == "scanner":
        return ""
    tiers = _as_dict(universal.get("tiers"))
    out = '<section id="universal">\n'
    out += f"<h2>Universal Toolkit — mode: {_esc(mode)}</h2>\n"
    out += ("<p>Proof is a feature, not a limiter: proof-gated findings "
            "passed the receipt gate; observed / simulated / "
            "operator-confirmed findings are reported as their tier.</p>\n")
    if tiers:
        out += "<p>" + _esc(", ".join(f"{k}: {v}" for k, v in tiers.items())) + "</p>\n"
    for denied in _as_list(universal.get("denied")):
        out += f"<p>Denied: {_esc(denied)}</p>\n"
    live = _as_dict(universal.get("live_redteam"))
    if live:
        out += "<h3>Live-execution red-team core</h3>\n"
        out += (f"<p>{'EXECUTE' if live.get('execute') else 'DRY-RUN'} "
                f"mode; {len(_as_list(live.get('actions')))} action(s); "
                f"cleanup: {_esc(_as_dict(live.get('cleanup')).get('counts') or {})}</p>\n")
        actions = [a for a in _as_list(live.get("actions")) if isinstance(a, dict)]
        if actions:
            out += ('<table class="wide-table"><thead><tr><th>At</th>'
                    '<th>Action</th><th>Target</th><th>Status</th>'
                    '<th>Detail</th><th>Cleanup</th></tr></thead><tbody>\n')
            for a in actions[:200]:
                out += (f"<tr><td class='mono'>{_esc(a.get('at', ''))}</td>"
                        f"<td class='mono'>{_esc(a.get('action', ''))}</td>"
                        f"<td class='mono'>{_esc(a.get('target', ''))}</td>"
                        f"<td>{_esc(a.get('status', ''))}</td>"
                        f"<td>{_esc(a.get('detail', ''))}</td>"
                        f"<td class='mono'>{_esc(a.get('cleanup_id', ''))}</td></tr>\n")
            out += "</tbody></table>\n"
    audit = [e for e in _as_list(_as_dict(universal.get("audit_log")).get("entries")) if isinstance(e, dict)]
    if audit:
        out += ('<table class="wide-table"><thead><tr><th>At</th><th>Action</th>'
                '<th>Mode</th><th>Decision</th><th>Decider</th><th>Detail</th>'
                '</tr></thead><tbody>\n')
        for e in audit[:200]:
            out += (f"<tr><td class='mono'>{_esc(e.get('at', ''))}</td>"
                    f"<td class='mono'>{_esc(e.get('action', ''))}</td>"
                    f"<td>{_esc(e.get('mode', ''))}</td>"
                    f"<td>{_esc(e.get('decision', ''))}</td>"
                    f"<td>{_esc(e.get('decider', ''))}</td>"
                    f"<td>{_esc(e.get('detail', ''))}</td></tr>\n")
        out += "</tbody></table>\n"
    out += "</section>\n"
    return out


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

def generate_html_report(report: ReconReport) -> str:
    """Generate a complete, self-contained HTML recon report with full detail."""
    with _exchange_context(getattr(report, "exchange_ledger", None)), \
            _confidence_cache():
        return _generate_html_report(report)


# Scanners with a bespoke detail section below; anything else (jwt,
# oauth, access, business_logic, stored_xss, universal/live lanes, and
# future scanners) gets the generic detail section so its findings'
# description/remediation/evidence are never silently dropped.
_BESPOKE_SCANNERS = {
    "headers", "tech", "secrets", "paths", "endpoints", "bola", "graphql",
    "llmapp", "mcptarget", "cors", "javascript", "forms", "tls", "cookies",
    "subdomains", "portscan", "waf", "dns", "emails", "screenshots",
    "github_dork", "zap", "nmap", "nikto", "nuclei", "gobuster", "sslscan",
    "external_tools", "vulns", "cves", "scenarios",
}


def _fallback_scanners(scans: Dict[str, ScanResult]) -> List[Tuple[str, str, ScanResult]]:
    out = []
    for name, sr in scans.items():
        if name not in _BESPOKE_SCANNERS and sr.findings:
            slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "scanner"
            out.append((name, f"scanner-{len(out)}-{slug}", sr))
    return out


def _generate_html_report(report: ReconReport) -> str:
    findings = report.all_findings
    severity_counts = _count_severities(findings)
    findings_summary = build_findings_summary(findings)
    priority_queue = _build_priority_queue(report)
    executive = _build_executive_summary(report, queue=priority_queue)
    anomaly_summary = build_anomaly_summary(getattr(report, "all_anomalies", []) or [])
    all_verified = [
        f for f in findings
        if _effective_confidence(f)[0] == "VERIFIED"
    ]

    scans: Dict[str, ScanResult] = {}
    for sr in report.scan_results or []:
        name = _clean_text(getattr(sr, "scanner_name", "")) or "unknown"
        sr_findings = list(getattr(sr, "findings", None) or [])
        if name not in scans:
            scans[name] = ScanResult(
                scanner_name=name,
                description=_clean_text(getattr(sr, "description", "")),
                scan_time=_safe_float(getattr(sr, "scan_time", 0)),
                findings=sr_findings,
                metadata=dict(sr.metadata) if isinstance(
                    getattr(sr, "metadata", None), dict) else {},
            )
        else:
            scans[name].findings.extend(sr_findings)
            scans[name].scan_time += _safe_float(getattr(sr, "scan_time", 0))
    fallback = _fallback_scanners(scans)
    fallback_nav = "".join(
        f'<a href="#{section_id}">{_esc(name)} ({len(sr.findings)})</a>'
        for name, section_id, sr in fallback)
    # Both lanes: strip userinfo (cleaned) AND redact credential-looking
    # query values / drop fragment (access_token etc.) via redact_url.
    display_url = redact_url(_strip_userinfo(getattr(report, "url", "")))
    try:
        grade = _clean_text(report.risk_score) or "?"
    except Exception:
        grade = "?"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WebRipper Recon Report — {_esc(display_url)}</title>
<style>
{_CSS}
</style>
</head>
<body>
<nav class="sidebar">
  <div class="nav-title">SECTIONS</div>
  <a href="#summary">Executive Summary</a>
  <a href="#findings-summary">Findings Summary</a>
  {"<a href='#priority-queue'>Priority Queue</a>" if priority_queue["entries"] else ""}
  {"<a href='#trend'>Trend vs Previous Run</a>" if executive["trend"]["available"] else ""}
  {"<a href='#anomalies' style='color:#94a3b8'>⚠️ Anomalies (" + str(anomaly_summary["total"]) + ")</a>" if anomaly_summary["total"] else ""}
  {"<a href='#verified-proofs' style='color:#22c55e;font-weight:bold'>🛡️ Verified Proofs</a>" if all_verified else ""}
  {"<a href='#chains'>⚡ Attack Chains</a>" if report.attack_chains else ""}
  {"<a href='#headers'>Security Headers</a>" if "headers" in scans else ""}
  {"<a href='#tech'>Tech Stack</a>" if "tech" in scans else ""}
  {"<a href='#secrets'>Secrets</a>" if "secrets" in scans else ""}
  {"<a href='#paths'>Exposed Paths</a>" if "paths" in scans else ""}
  {"<a href='#endpoints'>API Endpoints</a>" if "endpoints" in scans else ""}
  {"<a href='#cors'>CORS</a>" if "cors" in scans else ""}
  {"<a href='#javascript'>JavaScript</a>" if "javascript" in scans else ""}
  {"<a href='#forms'>Forms</a>" if "forms" in scans else ""}
  {"<a href='#tls'>TLS/SSL</a>" if "tls" in scans else ""}
  {"<a href='#cookies'>Cookies</a>" if "cookies" in scans else ""}
  {"<a href='#subdomains'>Subdomains</a>" if "subdomains" in scans else ""}
  {"<a href='#portscan'>Port Scan</a>" if "portscan" in scans else ""}
  {"<a href='#waf'>WAF</a>" if "waf" in scans else ""}
  {"<a href='#dns'>DNS</a>" if "dns" in scans else ""}
  {"<a href='#emails'>Emails</a>" if "emails" in scans else ""}
  {"<a href='#screenshots'>📸 Screenshots</a>" if "screenshots" in scans else ""}
  {"<a href='#github_dork'>🐙 GitHub</a>" if "github_dork" in scans else ""}
  {"<a href='#vulns' style='color:#dc2626'>⚡ Active Vulns</a>" if "vulns" in scans and scans["vulns"].findings else ""}
  {"<a href='#cves'>🔍 CVEs</a>" if "cves" in scans and scans["cves"].findings else ""}
  {"<a href='#scenarios' style='color:#a78bfa'>🎯 Scenario Intel</a>" if "scenarios" in scans and scans["scenarios"].findings else ""}
  {"<a href='#bola'>🔐 BOLA / BFLA</a>" if "bola" in scans and scans["bola"].findings else ""}
  {"<a href='#graphql'>◈ GraphQL</a>" if "graphql" in scans and scans["graphql"].findings else ""}
  {"<a href='#llmapp'>🤖 AI / LLM</a>" if "llmapp" in scans and scans["llmapp"].findings else ""}
  {"<a href='#mcptarget'>🔌 MCP Surface</a>" if "mcptarget" in scans and scans["mcptarget"].findings else ""}
  {"<a href='#zap'>🛡️ OWASP ZAP</a>" if "zap" in scans and scans["zap"].findings else ""}
  {"<a href='#tools'>🔧 Tools</a>" if report.tool_status else ""}
  {fallback_nav}
  <a href="#compliance">📋 OWASP Compliance</a>
  <a href="#attack-graph">🕸️ Attack Graph</a>
  <a href="#assets">Asset Inventory</a>
</nav>
<main>

<!-- Header -->
<header>
<pre class="ascii-art">
 █     █░▓█████  ▄▄▄▄    ██▀███   ██▓ ██▓███   ██▓███  ▓█████  ██▀███
▓█░ █ ░█░▓█   ▀ ▓█████▄ ▓██ ▒ ██▒▓██▒▓██░  ██▒▓██░  ██▒▓█   ▀ ▓██ ▒ ██▒
▒█░ █ ░█ ▒███   ▒██▒ ▄██▓██ ░▄█ ▒▒██▒▓██░ ██▓▒▓██░ ██▓▒▒███   ▓██ ░▄█ ▒
░█░ █ ░█ ▒▓█  ▄ ▒██░█▀  ▒██▀▀█▄  ░██░▒██▄█▓▒ ▒▒██▄█▓▒ ▒▒▓█  ▄ ▒██▀▀█▄
░░██▒██▓ ░▒████▒░▓█  ▀█▓░██▓ ▒██▒░██░▒██▒ ░  ░▒██▒ ░  ░░▒████▒░██▓ ▒██▒
░ ▓░▒ ▒  ░░ ▒░ ░░▒▓███▀▒░ ▒▓ ░▒▓░░▓  ▒▓▒░ ░  ░▒▓▒░ ░  ░░░ ▒░ ░░ ▒▓ ░▒▓░
  ▒ ░ ░   ░ ░  ░▒░▒   ░   ░▒ ░ ▒░ ▒ ░░▒ ░     ░▒ ░      ░ ░  ░  ░▒ ░ ▒░
            R   E   C   O   N
</pre>
<div class="header-info">
  <div class="target">Target: <span class="mono">{_esc(display_url)}</span></div>
  <div class="timestamp">Scan: {_esc(report.start_time)} → {_esc(report.end_time)}</div>
  <div class="grade" style="background: {_GRADE_COLORS.get(grade, '#666')}">
    {_esc(grade)}
  </div>
</div>
</header>

<!-- Executive Summary -->
<section id="summary">
<h2>Executive Summary</h2>
<div class="severity-badges">
  {_badge("CRITICAL", severity_counts.get("CRITICAL", 0))}
  {_badge("HIGH", severity_counts.get("HIGH", 0))}
  {_badge("MEDIUM", severity_counts.get("MEDIUM", 0))}
  {_badge("LOW", severity_counts.get("LOW", 0))}
  {_badge("INFO", severity_counts.get("INFO", 0))}
</div>
<div class="stats-grid">
  <div class="stat"><div class="stat-num">{_esc(report.rip_report.pages_crawled) if report.rip_report else 0}</div><div class="stat-label">Pages Crawled</div></div>
  <div class="stat"><div class="stat-num">{_esc(report.rip_report.total_downloaded) if report.rip_report else 0}</div><div class="stat-label">Files Downloaded</div></div>
  <div class="stat"><div class="stat-num">{_format_size(_safe_int(report.rip_report.total_size)) if report.rip_report else "0 B"}</div><div class="stat-label">Total Size</div></div>
  <div class="stat"><div class="stat-num">{len(report.scan_results or [])}</div><div class="stat-label">Scans Run</div></div>
  <div class="stat"><div class="stat-num">{len(findings)}</div><div class="stat-label">Total Findings</div></div>
  <div class="stat"><div class="stat-num">{len(report.attack_chains or [])}</div><div class="stat-label">Attack Chains</div></div>
  <div class="stat"><div class="stat-num">{anomaly_summary["total"]}</div><div class="stat-label">Anomalies (Non-Vuln)</div></div>
</div>
{_render_executive_summary_html(executive)}
{f'''
<div class="ai-summary-card" style="margin-top: 1.5rem; padding: 1.2rem; background: rgba(0, 255, 170, 0.05); border-left: 4px solid #00ffaa; border-radius: 4px;">
  <h3 style="color: #00ffaa; margin-top: 0; display: flex; align-items: center; gap: 8px;">
    🤖 AI Security Analyst — Executive Narrative & Threat Assessment
  </h3>
  <div style="line-height: 1.6; font-size: 0.95rem; color: #ddd;">
    {_esc(report.ai_summary).replace(chr(10), "<br>")}
  </div>
</div>
''' if getattr(report, "ai_summary", "") else ""}
</section>
"""

    # Intel freshness banner: stale/corrupt local intel must be visible in
    # the artifact itself, not only on scan stderr.
    _intel_status_now = _intel_status()
    if _intel_status_now.get("stale") and _intel_status_now.get("warning"):
        html += (
            '<section id="intel-status"><p class="section-note">⚠️ '
            + _esc(_intel_status_now["warning"]) + "</p></section>\n"
        )

    # Findings Summary grouped by confidence (VERIFIED first) with proof attached indicator
    html += _render_priority_queue_html(priority_queue)
    html += _render_trend_html(executive["trend"])
    html += _render_findings_summary_html(findings_summary)
    html += _render_hypothesis_section_html(report)
    html += _render_counterfactual_section_html(report)
    html += _render_orchestration_html(report)
    html += _render_candidate_queue_html(report)
    html += _render_universal_html(report)
    html += _render_controls_html(report)
    html += _render_ledger_sections_html(report)

    # Scan Plan (Estimated vs Actual) when recorded
    if getattr(report, "scan_plan", None):
        html += _render_scan_plan_html(report.scan_plan)

    # Verified Findings & Machine-Checkable Proofs Section
    if all_verified:
        html += f"""
<section id="verified-proofs" style="border:2px solid #22c55e;border-radius:8px;padding:20px;margin:24px 0;background:#064e3b12">
<h2 style="color:#22c55e">🛡️ Verified Security Findings ({len(all_verified)} Machine-Checkable Proofs Attached)</h2>
<p style="color:#94a3b8">Each finding below was confirmed with a deterministic differential probe or DOM execution proof. Zero heuristic speculation.</p>
<table class="wide-table">
<thead><tr><th>Severity</th><th>Confidence</th><th>Category</th><th>Finding / Target</th><th>Observed Delta & Proof Artifact</th><th>Remediation</th></tr></thead>
<tbody>
"""
        for f in sorted(all_verified, key=_sev_weight, reverse=True):
            proof_box = _render_proof_artifact(f)
            dedup_badges = _dedup_badges(f)
            url_line = f"<br><span class='mono dim' style='font-size:11px'>{_esc(f.url)}</span>" if f.url else ""
            desc_str = _clip(f.description, 200)
            html += (
                f"<tr>"
                f"<td>{_sev_badge(f.severity)}</td>"
                f"<td>{_conf_badge(f)}</td>"
                f"<td class='mono'>{_esc(f.category)}</td>"
                f"<td><strong>{_esc(f.title)}</strong>{dedup_badges}<br><span class='dim'>{_esc(desc_str)}</span>{url_line}</td>"
                f"<td>{proof_box}</td>"
                f"<td class='remediation'>{_esc(_clip(f.remediation, 1000))}</td>"
                f"</tr>\n"
            )
        html += "</tbody></table></section>\n"

    # Security Headers section
    if "headers" in scans:
        sr = scans["headers"]
        grade = _clean_text(_as_dict(sr.metadata).get("overall_grade", "N/A")) or "N/A"
        grade_str = _esc(grade)
        html += f"""
<section id="headers">
<h2>Security Headers <span class="grade-inline" style="background:{_GRADE_COLORS.get(grade, '#666')}">{grade_str}</span></h2>
<table>
<thead><tr><th>Severity</th><th>Header / Issue</th><th>Details</th><th>Remediation</th></tr></thead>
<tbody>
"""
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            evidence_html = f"<code>{_esc(_clip(f.evidence, 2000))}</code>" if f.evidence else ""
            html += f"<tr><td>{_sev_badge(f.severity)}</td><td><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}</td><td>{_esc(f.description)}{' — ' + evidence_html if evidence_html else ''}</td><td class='remediation'>{_esc(f.remediation)}</td></tr>\n"
        html += "</tbody></table></section>\n"

    # Tech Stack section
    if "tech" in scans:
        sr = scans["tech"]
        html += '<section id="tech"><h2>Technology Stack</h2><div class="tech-grid">\n'
        by_cat: Dict[str, List[Finding]] = {}
        for f in sr.findings:
            cat = _meta_dict(f).get("category", "Other")
            by_cat.setdefault(cat, []).append(f)
        for cat in sorted(by_cat.keys()):
            html += f'<div class="tech-category"><h3>{_esc(cat)}</h3><ul>'
            for f in by_cat[cat]:
                icon = "⚠️ " if _sev_value(f) != "INFO" else ""
                evidence_text = _clip(f.evidence, 1000)
                html += f"<li>{icon}<strong>{_esc(f.title)}</strong><br><code class='evidence'>{_esc(evidence_text)}</code></li>"
            html += "</ul></div>"
        html += "</div></section>\n"

    # Secrets section — FULL DETAIL, NO REDACTION
    if "secrets" in scans:
        sr = scans["secrets"]
        html += f"""
<section id="secrets">
<h2>Secrets & Leaks ({len(sr.findings)})</h2>
<p class="section-note">⚠️ All evidence shown unredacted for pentesting use. Handle this report securely.</p>
<table class="wide-table">
<thead><tr><th>Severity</th><th>Type</th><th>File</th><th>Line</th><th>Evidence</th><th>Context</th><th>Remediation</th></tr></thead>
<tbody>
"""
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            fname = os.path.basename(_clean_text(f.file_path)) if f.file_path else ""
            full_path = _clean_text(f.file_path)
            context = _clean_text(_meta_dict(f).get("context"))
            html += (
                f"<tr>"
                f"<td>{_sev_badge(f.severity)}</td>"
                f"<td>{_esc(f.title)}{_dedup_badges(f)}</td>"
                f"<td class='mono' title='{_esc(full_path)}'>{_esc(fname)}</td>"
                f"<td>{_safe_int(f.line_number)}</td>"
                f"<td><code class='evidence'>{_esc(_clip(f.evidence, 2000))}</code></td>"
                f"<td class='mono context-cell'>{_esc(_clip(context, 200))}</td>"
                f"<td class='remediation'>{_esc(f.remediation)}</td>"
                f"</tr>\n"
            )
        html += "</tbody></table></section>\n"

    # Exposed Paths section — FULL URLs, status, content-type, size, remediation
    if "paths" in scans:
        sr = scans["paths"]
        html += f"""
<section id="paths">
<h2>Exposed Paths ({len(sr.findings)})</h2>
<table class="wide-table">
<thead><tr><th>Severity</th><th>Path</th><th>Full URL</th><th>Status</th><th>Content-Type</th><th>Size</th><th>Description</th><th>Remediation</th></tr></thead>
<tbody>
"""
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            meta = _meta_dict(f)
            status = meta.get("status_code", "")
            ct = meta.get("content_type", "")
            cl = meta.get("content_length", 0)
            full_url = f.url or ""
            try:
                cl_int = int(cl) if cl not in (None, "") else 0
            except (TypeError, ValueError):
                cl_int = 0
            size_str = _format_size(cl_int) if cl_int > 0 else ""
            redir = meta.get("response_url", "")
            desc = _clean_text(f.description)
            if redir:
                desc += f" → Redirects to: {redir}"
            html += (
                f"<tr>"
                f"<td>{_sev_badge(f.severity)}</td>"
                f"<td class='mono'><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}</td>"
                f"<td class='mono'><a href='{_safe_href(full_url)}' target='_blank' rel='noopener noreferrer'>{_esc(full_url)}</a></td>"
                f"<td class='status-{_esc(status)}'>{_esc(status)}</td>"
                f"<td class='mono'>{_esc(ct)}</td>"
                f"<td>{size_str}</td>"
                f"<td>{_esc(_clip(desc, 1000))}</td>"
                f"<td class='remediation'>{_esc(f.remediation)}</td>"
                f"</tr>\n"
            )
        html += "</tbody></table></section>\n"

    # API Endpoints section — full detail
    if "endpoints" in scans:
        sr = scans["endpoints"]
        html += f"""
<section id="endpoints">
<h2>API Endpoints ({len(sr.findings)})</h2>
<table class="wide-table">
<thead><tr><th>Method</th><th>Path / URL</th><th>Source File(s)</th><th>Evidence</th></tr></thead>
<tbody>
"""
        for f in sr.findings:
            meta = _meta_dict(f)
            method = str(meta.get("method") or "UNKNOWN")
            sources = meta.get("source_files")
            if isinstance(sources, str):
                sources = [sources]
            elif not isinstance(sources, (list, tuple)):
                sources = []
            sources_str = ", ".join(
                os.path.basename(_clean_text(src)) for src in sources[:5])
            if len(sources) > 5:
                sources_str += f" +{len(sources) - 5} more"
            method_class = f"method-{method.lower()}" if method in ("GET", "POST", "PUT", "DELETE", "PATCH") else ""
            evidence = _clip(f.evidence, 150)
            html += (
                f"<tr>"
                f"<td><span class='method {method_class}'>{_esc(method)}</span></td>"
                f"<td class='mono'><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}</td>"
                f"<td class='mono'>{_esc(sources_str)}</td>"
                f"<td class='mono evidence-cell'><code>{_esc(evidence)}</code></td>"
                f"</tr>\n"
            )
        html += "</tbody></table></section>\n"

    # Asset Inventory — show full file paths
    if report.rip_report and report.rip_report.files:
        by_type: Dict[str, List] = {}
        for f in report.rip_report.files:
            if getattr(f, "error", ""):
                continue
            ext = os.path.splitext(
                _clean_text(getattr(f, "local_path", ""))
                or _clean_text(getattr(f, "url", "")))[1].lower() or ".other"
            by_type.setdefault(ext, []).append(f)

        html += """
<section id="assets">
<h2>Asset Inventory</h2>
"""
        for ext in sorted(by_type.keys()):
            files = by_type[ext]
            total = sum(_safe_int(getattr(f, "size", 0)) for f in files)
            html += f"""<details><summary>{_esc(ext)} — {len(files)} files ({_format_size(total)})</summary><table class="asset-table">
<thead><tr><th>File</th><th>URL</th><th>Size</th><th>Content-Type</th></tr></thead><tbody>"""
            for f in files[:100]:
                fname = os.path.basename(
                    _clean_text(getattr(f, "local_path", ""))
                    or _clean_text(getattr(f, "url", "")))
                f_url = _clean_text(getattr(f, "url", ""))
                f_ct = _clean_text(getattr(f, "content_type", ""))
                html += (
                    f"<tr>"
                    f"<td class='mono'>{_esc(fname)}</td>"
                    f"<td class='mono'><a href='{_safe_href(f_url)}' target='_blank' rel='noopener noreferrer'>{_esc(f_url[:80])}</a></td>"
                    f"<td>{_format_size(_safe_int(getattr(f, 'size', 0)))}</td>"
                    f"<td class='mono'>{_esc(f_ct[:40])}</td>"
                    f"</tr>\n"
                )
            if len(files) > 100:
                html += f"<tr><td colspan='4' class='dim'>... and {len(files) - 100} more files</td></tr>"
            html += "</tbody></table></details>\n"
        html += "</section>\n"

    # Generic scanner sections for new v4.0 and v5.0 scanners
    for scanner_name, section_id, section_title in [
        ("bola", "bola", "Broken Object & Function Level Authorization (BOLA/BFLA)"),
        ("graphql", "graphql", "GraphQL Reconnaissance & Authorization"),
        ("llmapp", "llmapp", "AI & LLM Application Security"),
        ("mcptarget", "mcptarget", "Model Context Protocol (MCP) Surface Audit"),
        ("cors", "cors", "CORS Misconfiguration"),
        ("javascript", "javascript", "JavaScript Security"),
        ("forms", "forms", "Form Vulnerabilities"),
        ("tls", "tls", "TLS/SSL Analysis"),
        ("cookies", "cookies", "Cookie Security"),
        ("subdomains", "subdomains", "Subdomain Discovery"),
        ("portscan", "portscan", "Port Scan"),
        ("waf", "waf", "Web Application Firewall (WAF)"),
        ("dns", "dns", "DNS & Domain Intelligence"),
        ("emails", "emails", "Harvested Email Addresses"),
        ("screenshots", "screenshots", "Captured Screenshots"),
        ("github_dork", "github_dork", "GitHub Recon & Leaks"),
        ("zap", "zap", "OWASP ZAP Passive Findings"),
        ("nmap", "nmap", "nmap Results"),
        ("nikto", "nikto", "nikto Results"),
        ("nuclei", "nuclei", "nuclei Results"),
        ("gobuster", "gobuster", "gobuster Results"),
        ("sslscan", "sslscan", "sslscan Results"),
        ("external_tools", "ext-tools", "External Tool Findings"),
    ]:
        if scanner_name in scans:
            sr = scans[scanner_name]
            if not sr.findings:
                continue
            html += f'<section id="{section_id}"><h2>{_esc(section_title)} ({len(sr.findings)})</h2>\n'
            html += '<table class="wide-table"><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>How an Attacker Exploits This</th><th>Impact</th><th>Remediation</th><th>Ref</th></tr></thead><tbody>\n'
            for f in sorted(sr.findings, key=_sev_weight, reverse=True):
                meta = _meta_dict(f)
                exploit_text = _clip(meta.get("exploit"), 400)
                impact_text = _clip(meta.get("impact"), 200)
                cwe = meta.get("cwe", "")
                owasp = meta.get("owasp", "")
                desc_str = _clip(f.description, 200)
                ev_str = _clip(f.evidence, 300)
                ref_parts = []
                if cwe:
                    ref_parts.append(_esc(cwe))
                if owasp:
                    ref_parts.append(_esc(owasp))
                ref_str = "<br>".join(ref_parts)
                html += (
                    f"<tr>"
                    f"<td>{_sev_badge(f.severity)}</td>"
                    f"<td><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}<br><span class='dim'>{_esc(desc_str)}</span></td>"
                    f"<td><code class='evidence'>{_esc(ev_str)}</code></td>"
                    f"<td class='exploit-cell'>{_esc(exploit_text)}</td>"
                    f"<td class='impact-cell'>{_esc(impact_text)}</td>"
                    f"<td class='remediation'>{_esc(f.remediation)}</td>"
                    f"<td class='dim mono' style='font-size:10px'>{ref_str}</td>"
                    f"</tr>\n"
                )
            html += '</tbody></table></section>\n'

    # Verified Vulnerabilities — special highlighted section
    if "vulns" in scans and scans["vulns"].findings:
        sr = scans["vulns"]
        _confs = [_effective_confidence(f)[0] for f in sr.findings]
        verified_count = _confs.count('VERIFIED')
        likely_count = _confs.count('LIKELY')
        html += f"""
<section id="vulns" style="border:2px solid #dc2626;border-radius:8px;padding:16px;margin:20px 0">
<h2 style="color:#dc2626">⚡ Active Vulnerability Testing ({len(sr.findings)} found: {verified_count} verified, {likely_count} likely)</h2>
<p style="color:#9ca3af">These findings were confirmed by sending actual payloads and analyzing the server's response.</p>
<table class="wide-table">
<thead><tr><th>Severity</th><th>Confidence</th><th>CVSS</th><th>Vulnerability</th><th>Parameter</th><th>Evidence</th><th>Exploit Steps</th><th>Remediation</th></tr></thead>
<tbody>
"""
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            meta = _meta_dict(f)
            param = str(meta.get("parameter") or "")
            exploit_text = _clip(meta.get("exploit"), 400)
            desc_str = _clip(f.description, 200)
            ev_str = _clip(f.evidence, 300)
            proof_box = _render_proof_artifact(f) if _effective_confidence(f)[0] == "VERIFIED" else ""
            html += (
                f"<tr>"
                f"<td>{_sev_badge(f.severity)}</td>"
                f"<td>{_conf_badge(f)}</td>"
                f"<td>{_cvss_badge(f)}</td>"
                f"<td><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}<br><span class='dim'>{_esc(desc_str)}</span></td>"
                f"<td class='mono'>{_esc(param)}</td>"
                f"<td><code class='evidence'>{_esc(ev_str)}</code>{proof_box}</td>"
                f"<td class='exploit-cell'>{_esc(exploit_text)}</td>"
                f"<td class='remediation'>{_esc(f.remediation)}</td>"
                f"</tr>\n"
            )
        html += '</tbody></table></section>\n'

    # Known CVEs section
    if "cves" in scans and scans["cves"].findings:
        sr = scans["cves"]
        html += f"""
<section id="cves">
<h2>🔍 Known CVEs ({len(sr.findings)})</h2>
<p style="color:#9ca3af">Libraries with known vulnerabilities detected in the target's codebase.</p>
<table class="wide-table">
<thead><tr><th>Severity</th><th>CVSS</th><th>CVE ID</th><th>Library</th><th>Description</th><th>Fix</th></tr></thead>
<tbody>
"""
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            meta = _meta_dict(f)
            fix_ver = meta.get("fix_version", "")
            lib = meta.get("library", "")
            det_ver = meta.get("detected_version", "")
            cve_id = str(f.title or "").split(":")[0] if ":" in str(f.title or "") else str(f.title or "")
            cve_href = quote(cve_id.strip(), safe="")
            desc_str = _clip(f.description, 200)
            html += (
                f"<tr>"
                f"<td>{_sev_badge(f.severity)}</td>"
                f"<td>{_cvss_badge(f)}</td>"
                f"<td class='mono'><a href='https://nvd.nist.gov/vuln/detail/{cve_href}' target='_blank' rel='noopener noreferrer'>{_esc(cve_id)}</a></td>"
                f"<td class='mono'>{_esc(lib)} {_esc(det_ver)}</td>"
                f"<td>{_esc(desc_str)}</td>"
                f"<td class='mono' style='color:#22c55e'>→ {_esc(fix_ver)}</td>"
                f"</tr>\n"
            )
        html += '</tbody></table></section>\n'

    # Scenario Intelligence section (Scanner #21)
    if "scenarios" in scans and scans["scenarios"].findings:
        sr = scans["scenarios"]
        html += f"""
<section id="scenarios" style="border:2px solid #8b5cf6;border-radius:8px;padding:16px;margin:20px 0;background:#0f172a">
<h2 style="color:#a78bfa">🎯 Scenario Intelligence & Real-World Precedents ({len(sr.findings)})</h2>
<p style="color:#94a3b8">Targeted verification probes matching detected technology fingerprints, cross-referenced with 30,000+ HackerOne disclosures and CISA KEV active exploits.</p>
<table class="wide-table">
<thead><tr><th>Severity</th><th>CVSS</th><th>Scenario / ID</th><th>Precedent & Payout</th><th>Target Probe</th><th>Author Insight</th><th>Remediation</th><th>PoC cURL</th></tr></thead>
<tbody>
"""
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            meta = _meta_dict(f)
            bounty_ref = meta.get("bounty_reference", "")
            sc_id = meta.get("scenario_id", "")
            insight = _clip(meta.get("author_insight") or f.description, 300)
            try:
                poc_curl = _clip(getattr(f, "poc_curl", ""), 2000)
            except Exception:
                poc_curl = _clip(_meta_dict(f).get("poc_curl", ""), 2000)
            curl_cell = f"<details><summary style='cursor:pointer;color:#a78bfa'>PoC Command</summary><pre class='cmd-block' style='font-size:11px;margin-top:4px'>{_esc(poc_curl)}</pre></details>" if poc_curl else ""
            sc_badge = f"<br><span class='dim mono' style='font-size:10px'>{_esc(sc_id)}</span>" if sc_id else ""
            html += (
                f"<tr>"
                f"<td>{_sev_badge(f.severity)}</td>"
                f"<td>{_cvss_badge(f)}</td>"
                f"<td><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}{sc_badge}</td>"
                f"<td><span style='color:#38bdf8'>{_esc(bounty_ref)}</span></td>"
                f"<td class='mono'><a href='{_safe_href(f.url)}' target='_blank' rel='noopener noreferrer'>{_esc(f.url)}</a></td>"
                f"<td class='exploit-cell'>{_esc(insight)}</td>"
                f"<td class='remediation'>{_esc(f.remediation)}</td>"
                f"<td>{curl_cell}</td>"
                f"</tr>\n"
            )
        html += '</tbody></table></section>\n'

    # Generic detail sections for scanners without a bespoke section
    for scanner_name, section_id, sr in fallback:
        html += f'<section id="{section_id}"><h2>{_esc(scanner_name)} ({len(sr.findings)})</h2>\n'
        if sr.description:
            html += f'<p class="dim">{_esc(_clip(sr.description, 500))}</p>\n'
        html += ('<table class="wide-table"><thead><tr><th>Severity</th>'
                 '<th>Confidence</th><th>Finding</th><th>URL</th><th>Evidence</th>'
                 '<th>Remediation</th></tr></thead><tbody>\n')
        for f in sorted(sr.findings, key=_sev_weight, reverse=True):
            html += (
                f"<tr><td>{_sev_badge(f.severity)}</td>"
                f"<td>{_conf_badge(f)}</td>"
                f"<td><strong>{_esc(f.title)}</strong>{_dedup_badges(f)}"
                f"<br><span class='dim'>{_esc(_clip(f.description, 1000))}</span></td>"
                f"<td class='mono'><a href='{_safe_href(f.url)}' target='_blank' "
                f"rel='noopener noreferrer'>{_esc(_clip(f.url, 300))}</a></td>"
                f"<td><code class='evidence'>{_esc(_clip(f.evidence, 1000))}</code></td>"
                f"<td class='remediation'>{_esc(_clip(f.remediation, 1000))}</td></tr>\n")
        html += '</tbody></table></section>\n'

    # Attack Chains section
    if report.attack_chains:
        html += '<section id="chains"><h2>⚡ Attack Chains</h2>\n'
        html += '<p class="section-note">These are multi-step attack paths detected by correlating findings across all scanners. Each chain shows how individual vulnerabilities combine into a more dangerous attack.</p>\n'
        for i, chain in enumerate(report.attack_chains, 1):
            conf_str = getattr(chain, "confidence", None)
            conf_val = conf_str.value if hasattr(conf_str, "value") else str(conf_str or "")
            hypo = _meta_dict(chain).get("hypothetical", True)
            badge = "<span style='background:#16a34a;color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:bold'>✓ VERIFIED CHAIN</span>" if not hypo and conf_val == "VERIFIED" else "<span style='background:#ca8a04;color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:bold'>⚠ HYPOTHETICAL CHAIN</span>"
            html += f'<div class="chain-card"><div class="chain-header"><span class="chain-num">CHAIN #{i}</span> {_sev_badge(chain.severity)} {badge} <strong>{_esc(chain.name)}</strong></div>\n'
            html += '<div class="chain-steps">\n'
            for j, step in enumerate(getattr(chain, "steps", None) or [], 1):
                source_tag = f" <span class='dim'>[{_esc(step.source)}]</span>" if step.source else ""
                html += f'<div class="chain-step"><span class="step-num">{j}</span> {_esc(step.description)}{source_tag}</div>\n'
                if step.command:
                    html += f'<div class="chain-cmd"><code>{_esc(step.command)}</code></div>\n'
            html += '</div>\n'
            _cmeta = _meta_dict(chain)
            if _cmeta.get("family"):
                _weak = _as_dict(_cmeta.get("weakest_hop"))
                _lanes = " → ".join(
                    _clean_text(x) for x in (_cmeta.get("lanes") or []))
                html += (
                    '<div class="chain-meta"><strong>Cross-lane:</strong> '
                    f'{_esc(_lanes)} · weakest hop '
                    f'{_esc(_clean_text(_weak.get("check_id")))} '
                    f'({_esc(_clean_text(_weak.get("severity")))}, '
                    f'{_esc(_clean_text(_weak.get("confidence")))}, '
                    f'tier {_esc(_clean_text(_cmeta.get("tier")))}) — '
                    'chain severity/confidence/tier never exceed the '
                    'weakest hop.</div>\n')
            html += f'<div class="chain-meta"><strong>Impact:</strong> {_esc(chain.impact)}</div>\n'
            html += f'<div class="chain-meta"><strong>Time to exploit:</strong> {_esc(chain.time_to_exploit)}</div>\n'
            html += f'<div class="chain-meta"><strong>Fix:</strong> {_esc(chain.remediation)}</div>\n'
            html += '</div>\n'
        html += '</section>\n'

    # Tool Status & Commands section
    if report.tool_status:
        html += '<section id="tools"><h2>🔧 External Tools</h2>\n'
        html += '<table><thead><tr><th>Tool</th><th>Status</th><th>Version</th><th>Path</th></tr></thead><tbody>\n'
        for t in report.tool_status:
            t_reason = getattr(t, "reason", "") or ""
            reason_html = f" <span class='dim'>({_esc(t_reason)})</span>" if (not t.installed and t_reason) else ""
            status_str = f"<span style='color:#44aa44'>● INSTALLED</span>" if t.installed else f"<span style='color:#ff6600'>○ Not installed</span>{reason_html}{' (downloadable)' if t.installable else ''}"
            t_path = _clip(getattr(t, "path", ""), 80)
            html += f"<tr><td><strong>{_esc(t.name)}</strong></td><td>{status_str}</td><td class='mono'>{_esc(t.version)}</td><td class='mono dim'>{_esc(t_path)}</td></tr>\n"
        html += '</tbody></table>\n'

        if report.tool_commands:
            html += '<h3 style="margin-top:20px">Manual Commands (copy & paste)</h3>\n'
            html += '<p class="dim">These commands are auto-generated based on scan findings. Run them manually for deeper analysis.</p>\n'
            for tool_name, cmd in _as_dict(report.tool_commands).items():
                html += f'<details><summary>{_esc(tool_name)}</summary><pre class="cmd-block">{_esc(cmd)}</pre></details>\n'
        html += '</section>\n'

    # OWASP Top 10 Compliance Dashboard
    html += _build_owasp_compliance(findings)

    # Operational Anomalies (never counted as vulnerabilities)
    html += _render_anomalies_section_html(anomaly_summary)

    # D3.js Interactive Attack Graph
    html += _build_attack_graph(findings, report.attack_chains)

    html += f"""
<!-- PDF Export Button -->
<button id="pdf-btn" onclick="window.print()" title="Export as PDF">
  📄 Export PDF
</button>

<footer>
  <p>Generated by WebRipper Recon {__version__} — Active/passive reconnaissance & attack surface analysis</p>
  <p class="dim">⚠️ This report contains unredacted security findings. Handle with appropriate care.</p>
</footer>
</main>
</body>
</html>"""

    return html


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def generate_json_report(report: ReconReport) -> str:
    """Generate JSON report with confidence-grouped summary, proof enforcement, and anomalies."""
    with _exchange_context(getattr(report, "exchange_ledger", None)), \
            _confidence_cache():
        return _generate_json_report(report)


def _generate_json_report(report: ReconReport) -> str:
    findings_summary = build_findings_summary(report.all_findings)
    priority_queue = _build_priority_queue(report)
    executive = _build_executive_summary(report, queue=priority_queue)
    anomaly_summary = build_anomaly_summary(getattr(report, "all_anomalies", []) or [])
    try:
        raw = report.to_dict()
        if not isinstance(raw, dict):
            raw = {}
    except Exception:
        raw = {}
    normalized_scans = []
    for sr in report.scan_results or []:
        try:
            sr_dict = sr.to_dict()
            if not isinstance(sr_dict, dict):
                sr_dict = {}
        except Exception:
            sr_dict = {}
        sr_dict["scanner_name"] = _clean_text(
            sr_dict.get("scanner_name") or getattr(sr, "scanner_name", ""))
        sr_dict["scan_time"] = round(_safe_float(sr_dict.get("scan_time")), 2)
        sr_dict["findings"] = [
            _normalize_finding_for_report(f)
            for f in (getattr(sr, "findings", None) or [])]
        normalized_scans.append(sr_dict)
    # Operator traffic/settings inside the crawl record get the same
    # credential scrub as top-level settings.
    crawl = _redact_settings(_as_dict(raw.get("crawl")))

    data = {
        "url": _strip_userinfo(raw.get("url") or getattr(report, "url", "")),
        "start_time": raw.get("start_time", ""),
        "end_time": raw.get("end_time", ""),
        "risk_score": raw.get("risk_score", "A"),
        "executive_summary": executive,
        "priority_queue": priority_queue,
        "trend": executive["trend"],
        "findings_summary": findings_summary,
        "intel": _intel_status(),
        "anomaly_summary": anomaly_summary,
        "anomalies": anomaly_summary["items"],
        "settings": _redact_settings(raw.get("settings", {})),
        "crawl": crawl,
        "scans": normalized_scans,
        "attack_chains": raw.get("attack_chains", []),
        "tool_status": raw.get("tool_status", []),
        "tool_commands": raw.get("tool_commands", {}),
        "ai_summary": raw.get("ai_summary", ""),
        "exchange_ledger": raw.get("exchange_ledger", {}),
        "coverage_ledger": raw.get("coverage_ledger", {}),
        "hypothesis_ledger": raw.get("hypothesis_ledger", {}),
        "counterfactual_experiments": raw.get("counterfactual_experiments", {}),
        "candidate_queue": raw.get("candidate_queue", {}),
        "whitebox": raw.get("whitebox", {}),
        "engagement": raw.get("engagement", getattr(report, "engagement", {})),
        "noise_profile": raw.get("noise_profile", {}),
        "approval_gates": raw.get("approval_gates", {}),
        "imported_surface": raw.get("imported_surface", {}),
        "specialist_orchestration": raw.get("specialist_orchestration", {}),
        "asset_graph": raw.get("asset_graph", {}),
        "task_leases": raw.get("task_leases", {}),
        "universal": raw.get("universal", {}),
        "mode": raw.get("mode", "scanner"),
    }
    # Specialist sections + coverage come from the unified registry so no
    # lane (cloud/mobile/network_ad/crypto_tls/supply_chain/container_k8s
    # were missing here) is dropped from JSON report data.
    from .specialist_registry import SPECIALIST_MODULES, build_specialist_coverage
    for _m in SPECIALIST_MODULES:
        data[_m.report_field] = raw.get(
            _m.report_field, getattr(report, _m.report_field, {}) or {})
    data["specialist_coverage"] = (
        raw.get("specialist_coverage")
        or getattr(report, "specialist_coverage", None)
        or build_specialist_coverage(report))
    if raw.get("unreachable"):
        data["unreachable"] = True
    if raw.get("scan_plan"):
        data["scan_plan"] = raw["scan_plan"]
    return _dumps_strict(data, indent=2)


# ---------------------------------------------------------------------------
# Save reports
# ---------------------------------------------------------------------------

def save_report(report: ReconReport, output_dir: str) -> Tuple[str, str]:
    """Save HTML and JSON reports to the output directory.

    Empty *output_dir* means the default output directory, not cwd.
    """
    output_dir = resolve_output_dir(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    html_path = os.path.join(output_dir, "recon_report.html")
    json_path = os.path.join(output_dir, "recon_report.json")

    html_text = generate_html_report(report)
    json_text = generate_json_report(report)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_text)
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(json_text)

    return html_path, json_path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

import html


def _esc(text: Any) -> str:
    """HTML-escape a string, escaping quotes for attribute safety."""
    return html.escape(_clean_text(text), quote=True)


def _safe_href(url: Optional[str]) -> str:
    """Ensure URL uses http/https scheme before placing in an href attribute.

    Browsers strip tabs/newlines while parsing URLs, so controls and
    spaces are removed/encoded rather than left to reinterpretation.
    """
    if not url:
        return "#"
    clean = re.sub(r"[\x00-\x20\x7f]", lambda m: "%20" if m.group() == " " else "",
                   _clean_text(url).strip())
    if clean.lower().startswith(("http://", "https://")):
        return _esc(clean)
    return "#"


def _count_severities(findings: List[Finding]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for f in findings:
        sev = _sev_value(f)
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _badge(severity: str, count: int) -> str:
    color = _SEVERITY_COLORS.get(severity, "#666")
    return f'<span class="badge" style="background:{color}">{severity}: {count}</span>'


def _sev_badge(severity: Any) -> str:
    sev_val = _sev_value(severity)
    color = _SEVERITY_COLORS.get(sev_val, "#666")
    return f'<span class="sev-tag" style="background:{color}">{_esc(sev_val)}</span>'


def _cvss_badge(finding: Finding) -> str:
    """Generate a CVSS score badge for a finding."""
    try:
        cs = score_finding(finding)
        score = _safe_float(getattr(cs, "score", 0))
    except Exception:
        return ""
    cs = type("S", (), {"score": score})()
    if cs.score >= 9.0:
        cls = "cvss-critical"
    elif cs.score >= 7.0:
        cls = "cvss-high"
    elif cs.score >= 4.0:
        cls = "cvss-medium"
    elif cs.score > 0:
        cls = "cvss-low"
    else:
        return ""
    return f'<span class="cvss-badge {cls}">{cs.score}</span>'


def _conf_badge(finding: Finding) -> str:
    """Generate a confidence badge (VERIFIED/LIKELY/POSSIBLE/INFO), honoring proof mandate."""
    conf_str, _, downgraded = _effective_confidence(finding)
    color = _CONFIDENCE_COLORS.get(conf_str, "#6b7280")
    label = f"✓ {conf_str}" if conf_str == "VERIFIED" else conf_str
    title_attr = " title='Downgraded from VERIFIED (missing proof)'" if downgraded else ""
    return (
        f'<span class="conf-badge"{title_attr} style="background:{color};color:#fff;'
        f'padding:2px 6px;border-radius:3px;font-size:0.7em;font-weight:bold">{_esc(label)}</span>'
    )


def _dedup_badges(finding: Finding) -> str:
    """Render cluster/dedup and submission readiness metadata badges when present."""
    meta = getattr(finding, "metadata", None)
    if not isinstance(meta, dict) or not meta:
        return ""
    badges: List[str] = []

    grouped = meta.get("grouped_locations")
    cluster_size = meta.get("cluster_size")
    loc_count = 0
    if isinstance(cluster_size, int) and cluster_size > 1:
        loc_count = cluster_size
    elif isinstance(grouped, list) and len(grouped) > 1:
        loc_count = len(grouped)
    if meta.get("systemic"):
        affected = meta.get("affected_urls")
        if isinstance(affected, str):
            affected = [affected]
        elif not isinstance(affected, (list, tuple)):
            affected = []
        aff_count = _safe_int(meta.get("affected_count"), len(affected)) or len(affected)
        aff_preview = ", ".join(str(u) for u in affected[:10])
        title_attr = f" title='{_esc(aff_preview)}'" if aff_preview else ""
        badges.append(
            f"<span class='meta-badge' style='background:#0369a1;color:#e0f2fe;padding:1px 6px;border-radius:3px;font-size:10px;margin-left:6px'{title_attr}>"
            f"Systemic ({aff_count} URLs)</span>"
        )
    elif loc_count > 1:
        loc_preview = ""
        if isinstance(grouped, list):
            parts = []
            for item in grouped[:5]:
                if isinstance(item, dict):
                    parts.append(str(item.get("url") or item.get("file_path") or ""))
                else:
                    parts.append(str(item))
            loc_preview = ", ".join(p for p in parts if p)
        title_attr = f" title='{_esc(loc_preview)}'" if loc_preview else ""
        badges.append(
            f"<span class='meta-badge' style='background:#334155;color:#e2e8f0;padding:1px 6px;border-radius:3px;font-size:10px;margin-left:6px'{title_attr}>"
            f"Grouped ({loc_count})</span>"
        )

    dup_risk = meta.get("duplicate_risk")
    if isinstance(dup_risk, dict) and dup_risk.get("risk_level"):
        level = str(dup_risk.get("risk_level")).upper()
        risk_color = {"HIGH": "#dc2626", "MEDIUM": "#d97706", "LOW": "#2563eb"}.get(level, "#475569")
        badges.append(
            f"<span class='meta-badge' style='background:{risk_color};color:#fff;padding:1px 6px;border-radius:3px;font-size:10px;margin-left:4px'>"
            f"Dup Risk: {_esc(level)}</span>"
        )

    if "submission_ready" in meta:
        if meta.get("submission_ready"):
            badges.append(
                "<span class='meta-badge' style='background:#16a34a;color:#fff;padding:1px 6px;border-radius:3px;font-size:10px;margin-left:4px'>"
                "Submission Ready</span>"
            )
        else:
            flags = meta.get("submission_flags") or []
            flags_str = ", ".join(str(fl) for fl in flags[:3]) if isinstance(flags, list) else str(flags)
            title_attr = f" title='{_esc(flags_str)}'" if flags_str else ""
            badges.append(
                f"<span class='meta-badge' style='background:#92400e;color:#fde68a;padding:1px 6px;border-radius:3px;font-size:10px;margin-left:4px'{title_attr}>"
                f"Needs Review</span>"
            )

    return "".join(badges)


def _render_proof_artifact(finding: Finding) -> str:
    """Render machine-checkable proof artifact HTML for verified findings."""
    proof = _meta_dict(finding).get("proof")
    if not proof or not isinstance(proof, dict):
        return ""

    validator = _esc(str(proof.get("validator", "validator")))
    timestamp = _esc(str(proof.get("verified_at", "")))
    def _dump(value: Any) -> str:
        if isinstance(value, (dict, list)):
            return _clip(json.dumps(_json_safe(value), indent=2), 4000)
        return _clip(value, 4000)

    delta_str = _dump(proof.get("observed_delta", ""))
    req_str = _dump(proof.get("request", {}))
    resp_str = _dump(proof.get("response", {}))
    bound, kind, ids, _invalid = _binding_info(finding)
    bound_label = ("bound" if bound is True else
                   "not applicable" if bound is None else "UNBOUND")
    exchange_line = (
        f"Exchange-bound evidence: {_esc(bound_label)} "
        f"({_esc(kind)})"
        + (f" — {_esc(', '.join(ids))}" if ids else ""))

    return f"""
<div class="proof-card" style="margin-top:8px;padding:8px 10px;background:#0f172a;border:1px solid #22c55e;border-radius:6px;font-size:11px">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
    <span style="color:#22c55e;font-weight:bold">🔬 Machine-Checkable Proof ({validator})</span>
    <span class="dim" style="font-size:10px">{timestamp}</span>
  </div>
  <div style="background:#1e293b;border-left:3px solid #22c55e;padding:4px 8px;margin-bottom:6px;color:#f1f5f9;font-size:11px">
    <strong>Observed Delta:</strong> {_esc(delta_str)}
  </div>
  <div class="dim" style="font-size:10px;margin-bottom:6px">{exchange_line}</div>
  <details style="margin-top:4px">
    <summary style="cursor:pointer;color:#38bdf8;font-size:10px">Inspect Raw Proof Artifact (Request & Response Hash)</summary>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-top:4px">
      <div>
        <span class="dim" style="font-size:10px">Probe Request:</span>
        <pre style="background:#090d16;padding:4px 6px;border-radius:4px;overflow-x:auto;font-size:10px;color:#94a3b8;margin:2px 0">{_esc(req_str)}</pre>
      </div>
      <div>
        <span class="dim" style="font-size:10px">Probe Response / Hash:</span>
        <pre style="background:#090d16;padding:4px 6px;border-radius:4px;overflow-x:auto;font-size:10px;color:#94a3b8;margin:2px 0">{_esc(resp_str)}</pre>
      </div>
    </div>
  </details>
</div>
"""


def _build_owasp_compliance(findings: List[Finding]) -> str:
    """Build OWASP Top 10 (2021) compliance dashboard section."""
    owasp_map = {
        "A01:2021": {"name": "Broken Access Control", "findings": [], "rec": "Enforce least privilege, implement proper access controls, deny by default"},
        "A02:2021": {"name": "Cryptographic Failures", "findings": [], "rec": "Use strong encryption, enforce HTTPS, secure key management"},
        "A03:2021": {"name": "Injection", "findings": [], "rec": "Use parameterized queries, validate/sanitize all input, escape output"},
        "A04:2021": {"name": "Insecure Design", "findings": [], "rec": "Use threat modeling, secure design patterns, reference architecture"},
        "A05:2021": {"name": "Security Misconfiguration", "findings": [], "rec": "Harden configs, remove defaults, automate security configuration"},
        "A06:2021": {"name": "Vulnerable Components", "findings": [], "rec": "Inventory components, monitor CVEs, update regularly"},
        "A07:2021": {"name": "Auth Failures", "findings": [], "rec": "Implement MFA, rate limiting, credential stuffing protection"},
        "A08:2021": {"name": "Software Integrity", "findings": [], "rec": "Use digital signatures, verify integrity, secure CI/CD pipeline"},
        "A09:2021": {"name": "Logging & Monitoring", "findings": [], "rec": "Log security events, implement alerting, establish incident response"},
        "A10:2021": {"name": "SSRF", "findings": [], "rec": "Validate URLs server-side, use allowlists, segment network access"},
    }
    for f in findings:
        owasp = _meta_dict(f).get("owasp", "")
        for code in owasp_map:
            if code in str(owasp):
                owasp_map[code]["findings"].append(f)

    html = '<section id="compliance">\n<h2>OWASP Top 10 Compliance</h2>\n'
    html += '<table class="compliance-table">\n'
    html += '<tr><th>Category</th><th>Status</th><th>Findings</th><th>Worst</th><th>Recommendation</th></tr>\n'
    pass_count = 0
    for code, info in owasp_map.items():
        count = len(info["findings"])
        if count == 0:
            status = '<span class="compliance-status status-pass">PASS</span>'
            worst = "-"
            pass_count += 1
        else:
            worst_sev = _sev_value(max(info["findings"], key=_sev_weight))
            if worst_sev in ("CRITICAL", "HIGH"):
                status = '<span class="compliance-status status-fail">FAIL</span>'
            else:
                status = '<span class="compliance-status status-warn">WARN</span>'
            worst = f'<span class="sev-tag" style="background:{_SEVERITY_COLORS.get(worst_sev, "#666")};font-size:11px">{_esc(worst_sev)}</span>'
        html += f'<tr><td><strong>{_esc(code)}</strong> {_esc(info["name"])}</td><td>{status}</td>'
        html += f'<td>{count}</td><td>{worst}</td><td class="dim">{_esc(info["rec"])}</td></tr>\n'
    total = len(owasp_map)
    pct = int(pass_count / total * 100)
    color = "#44aa44" if pct >= 70 else ("#ffaa00" if pct >= 40 else "#ff4444")
    html += f'</table>\n<div style="text-align:center;margin:16px 0;font-size:18px;font-weight:700">'
    html += f'OWASP Score: <span style="color:{color}">{pct}%</span> ({pass_count}/{total} passing)</div>\n'

    # PCI DSS 4.0 compliance
    pci_map = {
        "1": {"name": "Network Security Controls", "cats": ["portscan", "waf", "subdomains"], "rec": "Install and maintain network security controls (firewalls, WAF)"},
        "2": {"name": "Secure Configurations", "cats": ["headers", "paths", "tls", "graphql", "mcptarget"], "rec": "Apply secure configurations to all system components"},
        "3": {"name": "Protect Stored Data", "cats": ["secrets"], "rec": "Protect stored account data with encryption"},
        "4": {"name": "Encrypt Transmissions", "cats": ["tls", "cookies"], "rec": "Protect cardholder data with strong cryptography during transmission"},
        "5": {"name": "Malware Protection", "cats": ["tech", "cves"], "rec": "Protect systems from malware with regularly updated anti-malware"},
        "6": {"name": "Secure Development", "cats": ["forms", "endpoints", "javascript", "cors", "vulns", "cves", "scenarios", "graphql", "llmapp", "mcptarget"], "rec": "Develop and maintain secure systems and software"},
        "7": {"name": "Restrict Access", "cats": ["paths", "endpoints", "bola", "bfla"], "rec": "Restrict access to cardholder data by business need-to-know"},
        "8": {"name": "Identify & Auth Users", "cats": ["secrets", "cookies", "bola", "bfla"], "rec": "Identify users and authenticate access to system components"},
    }
    html += '<h3 style="margin-top:24px">PCI DSS 4.0 Compliance</h3>\n'
    html += '<table class="compliance-table">\n'
    html += '<tr><th>Req</th><th>Status</th><th>Findings</th><th>Worst</th><th>Recommendation</th></tr>\n'
    pci_pass = 0
    for req, info in pci_map.items():
        matched = [f for f in findings if str(getattr(f, "category", "") or "").lower() in info["cats"]]
        count = len(matched)
        if count == 0:
            status = '<span class="compliance-status status-pass">PASS</span>'
            worst = "-"
            pci_pass += 1
        else:
            ws = _sev_value(max(matched, key=_sev_weight))
            status = '<span class="compliance-status status-fail">FAIL</span>' if ws in ("CRITICAL","HIGH") else '<span class="compliance-status status-warn">WARN</span>'
            worst = f'<span class="sev-tag" style="background:{_SEVERITY_COLORS.get(ws,"#666")};font-size:11px">{_esc(ws)}</span>'
        html += f'<tr><td><strong>Req {req}</strong> {_esc(info["name"])}</td><td>{status}</td>'
        html += f'<td>{count}</td><td>{worst}</td><td class="dim">{_esc(info["rec"])}</td></tr>\n'
    pci_total = len(pci_map)
    pci_pct = int(pci_pass / pci_total * 100)
    pci_color = "#44aa44" if pci_pct >= 70 else ("#ffaa00" if pci_pct >= 40 else "#ff4444")
    html += f'</table>\n<div style="text-align:center;margin:16px 0;font-size:18px;font-weight:700">'
    html += f'PCI DSS Score: <span style="color:{pci_color}">{pci_pct}%</span> ({pci_pass}/{pci_total} passing)</div>\n'
    html += '</section>\n'
    return html


def _build_attack_graph(findings: List[Finding], attack_chains: list) -> str:
    """Build D3.js interactive attack graph section with identity mapping and referential integrity."""
    import json as _json
    import re as _re

    sev_colors = {"CRITICAL": "#ff2222", "HIGH": "#ff6600", "MEDIUM": "#ffaa00", "LOW": "#44aa44", "INFO": "#4488ff"}
    nodes = []
    node_ids = set()
    node_map = {}

    for i, f in enumerate(findings):
        title = _clean_text(getattr(f, "title", ""))
        category = _clean_text(getattr(f, "category", "")) or "finding"
        clean_cat = _re.sub(r'[^a-zA-Z0-9_]', '_', category)
        nid = f"n_{i}_{clean_cat}"
        node_map[id(f)] = nid
        node_ids.add(nid)
        sev = _sev_value(f)
        nodes.append({
            "id": nid,
            "label": title[:40],
            "severity": sev,
            "color": sev_colors.get(sev, "#666"),
            "size": _sev_weight(f) or 10,
            "title": _clip(title, 300),
            "category": category,
        })

    links = []
    seen_links = set()
    if attack_chains:
        for chain in attack_chains:
            cf = [step.finding for step in getattr(chain, "steps", []) if getattr(step, "finding", None) is not None]
            for j in range(len(cf) - 1):
                f1, f2 = cf[j], cf[j + 1]
                src_id = node_map.get(id(f1))
                tgt_id = node_map.get(id(f2))
                if src_id and tgt_id and src_id != tgt_id and (src_id, tgt_id) not in seen_links:
                    seen_links.add((src_id, tgt_id))
                    links.append({"source": src_id, "target": tgt_id})

    # Preserve attack chain participants when truncating large node sets (>100)
    chain_node_ids = {l["source"] for l in links} | {l["target"] for l in links}
    if len(nodes) > 100:
        so = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        chain_nodes = [n for n in nodes if n["id"] in chain_node_ids]
        other_nodes = [n for n in nodes if n["id"] not in chain_node_ids]
        other_nodes.sort(key=lambda n: so.get(n["severity"], 5))
        remaining_slots = max(0, 100 - len(chain_nodes))
        nodes = chain_nodes + other_nodes[:remaining_slots]

    # Always enforce strict referential integrity
    valid_ids = {n["id"] for n in nodes}
    links = [l for l in links if l["source"] in valid_ids and l["target"] in valid_ids and l["source"] != l["target"]]

    gd = _json.dumps(_json_safe({"nodes": nodes, "links": links}))
    # Safe JSON-in-script escaping: unicode-escape <, > and & so a title
    # like "<!--<script>" can neither close the element nor push the
    # parser into script-data-escaped states that swallow the page.
    gd_safe = (
        gd.replace("<", "\\u003c")
          .replace(">", "\\u003e")
          .replace("&", "\\u0026")
          .replace("\u2028", "\\u2028")
          .replace("\u2029", "\\u2029")
    )

    return f'''<section id="attack-graph">
<h2>Attack Graph</h2>
<p class="dim">Interactive visualization — nodes colored by severity, connected by attack chains. Drag to rearrange, hover for details.</p>
<div id="attack-graph-canvas"></div>
<script src="https://d3js.org/d3.v7.min.js"></script>
<script>
(function(){{
  function escHtml(str){{
    if(!str) return '';
    return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  }}
  function sanitizeColor(c){{
    return (/^#[0-9a-fA-F]{{3,8}}$/.test(c)) ? c : '#666';
  }}
  const d={gd_safe};
  if(!d.nodes.length)return;
  const c=document.getElementById('attack-graph-canvas'),w=c.clientWidth||900,h=500;
  if(typeof d3 === 'undefined'){{
    const ns='http://www.w3.org/2000/svg';
    const svg=document.createElementNS(ns,'svg');
    svg.setAttribute('width',String(w));
    svg.setAttribute('height',String(h));
    svg.style.background='#0d1117';
    const pos={{}};
    const cols=Math.max(1,Math.ceil(Math.sqrt(d.nodes.length)));
    const rows=Math.max(1,Math.ceil(d.nodes.length/cols));
    d.nodes.forEach((n,idx)=>{{
      const col=idx%cols,row=Math.floor(idx/cols);
      const x=Math.round((col+0.5)*(w/cols));
      const y=Math.round((row+0.5)*(h/rows));
      pos[n.id]={{x,y,node:n}};
    }});
    d.links.forEach((l)=>{{
      const a=pos[l.source],b=pos[l.target];
      if(!a||!b)return;
      const line=document.createElementNS(ns,'line');
      line.setAttribute('x1',String(a.x));line.setAttribute('y1',String(a.y));
      line.setAttribute('x2',String(b.x));line.setAttribute('y2',String(b.y));
      line.setAttribute('stroke','#475569');line.setAttribute('stroke-width','1.5');
      svg.appendChild(line);
    }});
    d.nodes.forEach((n)=>{{
      const p=pos[n.id];
      const circ=document.createElementNS(ns,'circle');
      circ.setAttribute('cx',String(p.x));circ.setAttribute('cy',String(p.y));
      circ.setAttribute('r',String(Math.max(6,(n.size||10)/3)));
      circ.setAttribute('fill',sanitizeColor(n.color));
      circ.setAttribute('stroke','#fff');circ.setAttribute('stroke-width','1');
      const titleEl=document.createElementNS(ns,'title');
      titleEl.textContent=String(n.severity||'')+': '+String(n.title||'');
      circ.appendChild(titleEl);
      svg.appendChild(circ);
      const txt=document.createElementNS(ns,'text');
      txt.setAttribute('x',String(p.x+10));txt.setAttribute('y',String(p.y+4));
      txt.setAttribute('font-size','9px');txt.setAttribute('fill','#94a3b8');
      txt.textContent=n.label.length>20?n.label.substring(0,20)+'...':n.label;
      svg.appendChild(txt);
    }});
    c.appendChild(svg);
    return;
  }}
  const s=d3.select('#attack-graph-canvas').append('svg').attr('width',w).attr('height',h).style('background','#0d1117');
  const sim=d3.forceSimulation(d.nodes).force('link',d3.forceLink(d.links).id(n=>n.id).distance(80)).force('charge',d3.forceManyBody().strength(-200)).force('center',d3.forceCenter(w/2,h/2)).force('collision',d3.forceCollide().radius(n=>Math.max(8,n.size/2+5)));
  const lnk=s.append('g').selectAll('line').data(d.links).join('line').attr('stroke','#333').attr('stroke-width',1.5);
  const nd=s.append('g').selectAll('circle').data(d.nodes).join('circle').attr('r',n=>Math.max(6,n.size/3)).attr('fill',n=>n.color).attr('stroke','#fff').attr('stroke-width',1).style('cursor','pointer').call(d3.drag().on('start',(e)=>{{if(!e.active)sim.alphaTarget(.3).restart();e.subject.fx=e.subject.x;e.subject.fy=e.subject.y}}).on('drag',(e)=>{{e.subject.fx=e.x;e.subject.fy=e.y}}).on('end',(e)=>{{if(!e.active)sim.alphaTarget(0);e.subject.fx=null;e.subject.fy=null}}));
  const lb=s.append('g').selectAll('text').data(d.nodes).join('text').text(n=>n.label.length>20?n.label.substring(0,20)+'...':n.label).attr('font-size','9px').attr('fill','#888').attr('dx',12).attr('dy',4);
  const tt=d3.select('body').append('div').attr('class','graph-tooltip').style('opacity',0);
  nd.on('mouseover',function(e,n){{
    tt.transition().duration(200).style('opacity',1);
    tt.html('<strong style="color:'+sanitizeColor(n.color)+'">'+escHtml(n.severity)+'</strong> '+escHtml(n.title)+'<br><span style="color:#888">'+escHtml(n.category)+'</span>').style('left',(e.pageX+10)+'px').style('top',(e.pageY-10)+'px');
  }}).on('mouseout',function(){{
    tt.transition().duration(300).style('opacity',0);
  }});
  sim.on('tick',()=>{{lnk.attr('x1',d=>d.source.x).attr('y1',d=>d.source.y).attr('x2',d=>d.target.x).attr('y2',d=>d.target.y);nd.attr('cx',d=>d.x=Math.max(10,Math.min(w-10,d.x))).attr('cy',d=>d.y=Math.max(10,Math.min(h-10,d.y)));lb.attr('x',d=>d.x).attr('y',d=>d.y)}});
}})();
</script>
</section>
'''


# ---------------------------------------------------------------------------
# Embedded CSS
# ---------------------------------------------------------------------------

_CSS = """
:root {
  --bg: #0a0a0a;
  --bg2: #111;
  --bg3: #1a1a1a;
  --fg: #e0e0e0;
  --fg2: #999;
  --border: #2a2a2a;
  --accent: #4488ff;
}

* { margin:0; padding:0; box-sizing:border-box; }

body {
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  font-size: 14px;
  line-height: 1.6;
  display: flex;
}

.sidebar {
  position: fixed;
  top: 0; left: 0;
  width: 200px;
  height: 100vh;
  background: var(--bg2);
  border-right: 1px solid var(--border);
  padding: 20px 0;
  overflow-y: auto;
  z-index: 10;
}

.nav-title {
  padding: 8px 16px;
  font-size: 11px;
  letter-spacing: 2px;
  color: var(--fg2);
  text-transform: uppercase;
}

.sidebar a {
  display: block;
  padding: 8px 16px;
  color: var(--fg);
  text-decoration: none;
  border-left: 3px solid transparent;
  transition: all 0.2s;
}

.sidebar a:hover {
  background: var(--bg3);
  border-left-color: var(--accent);
  color: white;
}

main {
  margin-left: 200px;
  padding: 40px;
  max-width: 1400px;
  width: 100%;
}

header { margin-bottom: 40px; }

.ascii-art {
  color: var(--accent);
  font-size: 8px;
  line-height: 1.1;
  margin-bottom: 20px;
  overflow-x: auto;
}

.header-info {
  display: flex;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
}

.target { font-size: 18px; font-weight: 600; }
.timestamp { color: var(--fg2); font-size: 13px; }

.grade {
  font-size: 36px;
  font-weight: 800;
  width: 60px;
  height: 60px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 12px;
  color: #fff;
  margin-left: auto;
}

.grade-inline {
  font-size: 14px;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 4px;
  color: #fff;
  vertical-align: middle;
}

section {
  margin-bottom: 40px;
  padding-bottom: 20px;
  border-bottom: 1px solid var(--border);
}

.section-note {
  color: #ff6600;
  font-size: 12px;
  margin-bottom: 12px;
  padding: 6px 10px;
  background: rgba(255, 102, 0, 0.1);
  border-left: 3px solid #ff6600;
  border-radius: 2px;
}

h2 {
  font-size: 20px;
  font-weight: 600;
  margin-bottom: 16px;
  color: white;
}

h3 {
  font-size: 14px;
  font-weight: 600;
  margin-bottom: 8px;
  color: var(--accent);
  text-transform: uppercase;
  letter-spacing: 1px;
}

.severity-badges {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 20px;
}

.badge {
  padding: 6px 14px;
  border-radius: 6px;
  font-weight: 700;
  font-size: 13px;
  color: #fff;
}

.sev-tag {
  padding: 2px 8px;
  border-radius: 3px;
  font-size: 11px;
  font-weight: 700;
  color: #fff;
  white-space: nowrap;
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 16px;
  margin-top: 16px;
}

.stat {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px;
  text-align: center;
}

.stat-num { font-size: 28px; font-weight: 700; color: white; }
.stat-label { font-size: 12px; color: var(--fg2); margin-top: 4px; }

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.wide-table {
  display: block;
  overflow-x: auto;
  white-space: nowrap;
}

thead th {
  text-align: left;
  padding: 10px;
  background: var(--bg2);
  border-bottom: 2px solid var(--border);
  font-weight: 600;
  color: var(--fg2);
  text-transform: uppercase;
  font-size: 11px;
  letter-spacing: 1px;
  position: sticky;
  top: 0;
}

tbody td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  max-width: 400px;
  white-space: normal;
  word-break: break-all;
}

tbody tr:hover { background: var(--bg3); }

.mono { font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 12px; }
.dim { color: var(--fg2); }

code.evidence {
  background: var(--bg3);
  padding: 2px 6px;
  border-radius: 3px;
  color: #ff6600;
  font-size: 12px;
  word-break: break-all;
  white-space: pre-wrap;
}

.context-cell {
  max-width: 300px;
  overflow: hidden;
  text-overflow: ellipsis;
  font-size: 11px;
  color: var(--fg2);
}

.evidence-cell {
  max-width: 250px;
}

.remediation {
  font-size: 12px;
  color: var(--fg2);
  max-width: 250px;
}

.status-200 { color: #44aa44; font-weight: 700; }
.status-301, .status-302, .status-307, .status-308 { color: #ffaa00; }
.status-403 { color: #ff6600; }
.status-404 { color: var(--fg2); }

a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }

.method {
  padding: 2px 6px;
  border-radius: 3px;
  font-weight: 700;
  font-size: 11px;
  background: var(--bg2);
  border: 1px solid var(--border);
}

.method-get { color: #44aa44; border-color: #44aa44; }
.method-post { color: #4488ff; border-color: #4488ff; }
.method-put { color: #ffaa00; border-color: #ffaa00; }
.method-delete { color: #ff2222; border-color: #ff2222; }
.method-patch { color: #aa44ff; border-color: #aa44ff; }

.tech-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 16px;
}

.tech-category {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px;
}

.tech-category ul { list-style: none; }
.tech-category li { padding: 4px 0; }
.tech-category small { color: var(--fg2); }

details {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 8px;
  margin-bottom: 8px;
}

summary {
  padding: 10px 16px;
  cursor: pointer;
  font-weight: 600;
  color: white;
}

summary:hover { background: var(--bg3); }

.asset-table {
  font-size: 12px;
  margin: 0 16px 12px;
}

.asset-table td { padding: 4px 8px; }

.file-list {
  list-style: none;
  padding: 0 16px 12px;
  max-height: 300px;
  overflow-y: auto;
}

.file-list li { padding: 2px 0; font-size: 12px; }

footer {
  text-align: center;
  padding: 40px 0;
  color: var(--fg2);
  font-size: 12px;
}

.exploit-cell {
  max-width: 350px;
  font-size: 12px;
  color: #ff8844;
  white-space: normal;
  word-break: break-word;
}

.impact-cell {
  max-width: 200px;
  font-size: 12px;
  color: #ffaa00;
}

.chain-card {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-left: 4px solid #ff2222;
  border-radius: 8px;
  padding: 20px;
  margin-bottom: 16px;
}

.chain-header {
  margin-bottom: 12px;
  font-size: 16px;
}

.chain-num {
  color: var(--fg2);
  font-size: 12px;
  margin-right: 8px;
  letter-spacing: 1px;
}

.chain-steps { margin: 12px 0; }

.chain-step {
  padding: 8px 12px 8px 40px;
  position: relative;
  border-left: 2px solid var(--border);
  margin-left: 12px;
}

.chain-step::before {
  content: '';
  position: absolute;
  left: -6px;
  top: 12px;
  width: 10px;
  height: 10px;
  background: var(--accent);
  border-radius: 50%;
}

.step-num {
  position: absolute;
  left: -30px;
  top: 8px;
  color: var(--fg2);
  font-size: 11px;
  font-weight: 700;
}

.chain-cmd {
  margin: 4px 0 4px 52px;
  padding: 6px 10px;
  background: var(--bg3);
  border-radius: 4px;
  font-size: 11px;
  overflow-x: auto;
}

.chain-cmd code { color: #44aa44; white-space: pre-wrap; }

.chain-meta {
  font-size: 13px;
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px solid var(--border);
}

.cmd-block {
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 12px;
  font-size: 12px;
  overflow-x: auto;
  margin: 8px 16px 12px;
  color: #44aa44;
  white-space: pre-wrap;
}

@media print {
  .sidebar { display: none; }
  main { margin-left: 0; }
  body { background: #fff; color: #000; }
  .badge, .sev-tag, .grade, .grade-inline { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
  section { break-inside: avoid; }
  #pdf-btn { display: none; }
  #attack-graph-canvas { display: none; }
  .compliance-table { font-size: 11px; }
}

@media (max-width: 768px) {
  .sidebar { display: none; }
  main { margin-left: 0; padding: 20px; }
}

/* PDF button */
#pdf-btn {
  position: fixed; bottom: 24px; right: 24px; z-index: 1000;
  background: #44aa44; color: #fff; border: none; border-radius: 8px;
  padding: 12px 20px; font-size: 14px; font-weight: 700; cursor: pointer;
  box-shadow: 0 4px 16px rgba(0,0,0,0.5); transition: all 0.2s;
}
#pdf-btn:hover { background: #55cc55; transform: translateY(-2px); }

/* OWASP Compliance */
.compliance-table { width: 100%; border-collapse: collapse; margin: 16px 0; }
.compliance-table th { text-align: left; padding: 10px; background: var(--bg3); border-bottom: 2px solid var(--border); font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
.compliance-table td { padding: 10px; border-bottom: 1px solid var(--border); font-size: 13px; }
.compliance-status { padding: 3px 10px; border-radius: 4px; font-weight: 700; font-size: 11px; }
.status-pass { background: #1a4a1a; color: #44aa44; }
.status-warn { background: #4a3a1a; color: #ffaa00; }
.status-fail { background: #4a1a1a; color: #ff4444; }

/* CVSS */
.cvss-badge { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }
.cvss-critical { background: #990000; color: #fff; }
.cvss-high { background: #cc3300; color: #fff; }
.cvss-medium { background: #cc7700; color: #fff; }
.cvss-low { background: #2266aa; color: #fff; }

/* Attack graph */
#attack-graph-canvas { width: 100%; height: 500px; background: var(--bg2); border-radius: 8px; border: 1px solid var(--border); }
.graph-tooltip { position: absolute; background: var(--bg3); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 12px; pointer-events: none; max-width: 300px; z-index: 100; }
"""
