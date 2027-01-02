"""
SARIF 2.1.0 exporter for WebRipper Recon.

Maps findings to SARIF 2.1.0 with severity/confidence mapping and consistent
proof & receipt-verbatim gate enforcement:
  - By default (``include_all=False``), exports only ``VERIFIED`` and ``LIKELY``
    findings (after proof and receipt-verbatim gate checks).
  - With ``include_all=True``, exports all findings including ``POSSIBLE`` and ``INFO``.
  - Operational anomalies (5xx / stack traces) are recorded in ``runs[0].properties``
    and are NEVER emitted as SARIF vulnerability ``results``.

SARIF is the format most likely to leave the machine (GitHub code
scanning upload), so unlike the local HTML/JSON reports it is redacted:
credentials in URLs, evidence and messages are scrubbed, locations are
valid URI references, and text fields are capped so a huge scan cannot
produce an unuploadable file.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

from . import __version__
from .anomalies import build_anomaly_summary
from .cvss import score_finding
from .ledger import redact_url
from .models import Finding, ReconReport
from .renderers import redact_text

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
DEFAULT_EXPORT_CONFIDENCES = ("VERIFIED", "LIKELY")

_SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

_SEVERITY_DEFAULT_SCORE = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 2.5,
    "INFO": 0.0,
}

_CONFIDENCE_TO_PRECISION = {
    "VERIFIED": "very-high",
    "LIKELY": "high",
    "POSSIBLE": "medium",
    "INFO": "low",
}

_MAX_LOCATIONS = 100
_MAX_ANOMALY_ITEMS = 100


def _clean(value: Any) -> str:
    if value is None:
        return ""
    text = value.decode("utf-8", errors="replace") if isinstance(
        value, bytes) else str(value)
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _clip(value: Any, limit: int) -> str:
    # Window first: redacting a multi-MB evidence blob just to keep
    # 500 chars is wasted work; the extra margin lets secret patterns
    # that start before the cut still match and be scrubbed.
    text = redact_text(_clean(value)[:limit + 1024])
    if len(text) <= limit:
        return text
    return text[:limit] + "… [truncated]"


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _slugify(text: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", _clean(text).lower()).strip("-")
    if not slug:
        slug = "finding"
    return slug[:max_len].strip("-") or "finding"


def _rule_identity(finding: Finding, norm: Dict[str, Any]) -> Tuple[str, str]:
    meta = norm.get("metadata") or {}
    canonical = meta.get("systemic_issue") or meta.get("canonical_issue") or ""
    return (_clean(norm.get("category")) or "general",
            _clean(canonical) or _clean(norm.get("title")) or "finding")


def _base_rule_id(identity: Tuple[str, str]) -> str:
    category, name = identity
    return (f"webripper/{_slugify(category, max_len=24)}/"
            f"{_slugify(name, max_len=48)}")


def _rule_name(title: Any, category: Any) -> str:
    """SARIF rule name: a single PascalCase token, never empty."""
    words = re.findall(r"[A-Za-z0-9]+", _clean(title))[:8]
    name = "".join(w[:1].upper() + w[1:] for w in words)[:80]
    if not name:
        words = re.findall(r"[A-Za-z0-9]+", _clean(category))[:4]
        name = "".join(w[:1].upper() + w[1:] for w in words) + "Finding"
    if name[:1].isdigit():
        name = "Finding" + name
    return name or "Finding"


def _security_severity_str(finding: Finding, sev_val: str) -> str:
    score = 0.0
    try:
        cvss = score_finding(finding)
        score = float(cvss.score)
    except Exception:
        score = 0.0
    if not (score > 0) or score != score:  # zero, negative or NaN
        score = _SEVERITY_DEFAULT_SCORE.get(sev_val, 0.0)
    return f"{min(10.0, max(0.0, score)):.1f}"


@functools.lru_cache(maxsize=4096)
def _sarif_uri_cached(text: str, is_file: bool) -> str:
    """A valid, credential-free URI reference for artifactLocation.

    Absolute URLs keep their (redacted) form; non-http(s) schemes such
    as ``javascript:``/``data:`` are dropped to ``unknown``; file paths
    lose Windows drive/backslashes. Spaces and controls are encoded.
    """
    text = re.sub(r"[\x00-\x1f\x7f]", "", text).strip()
    if not text:
        return "unknown"
    if not is_file and re.match(r"(?i)https?://", text):
        uri = redact_url(text).replace("[redacted]", "REDACTED")
        return quote(uri, safe=":/?#[]@!$&'()*+,;=~%-._") or "unknown"
    if not is_file and re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", text) and \
            not re.match(r"^[A-Za-z]:[\\/]", text):
        return "unknown"
    path = text.replace("\\", "/")
    path = re.sub(r"^[A-Za-z]:", "", path)
    if not is_file:
        # Relative URL: still scrub credential-looking query values.
        path = redact_url(path).replace("[redacted]", "REDACTED")
    return quote(path, safe="/?#[]@!$&'()*+,;=~%-._") or "unknown"


def _sarif_uri(raw: Any, *, is_file: bool = False) -> str:
    return _sarif_uri_cached(_clean(raw), is_file)


def _affected_urls(meta: Dict[str, Any]) -> List[str]:
    affected = meta.get("affected_urls")
    if isinstance(affected, str):
        affected = [affected]
    elif not isinstance(affected, (list, tuple)):
        return []
    return [_sarif_uri(u) for u in affected[:_MAX_LOCATIONS]]


def _build_locations(finding: Finding, norm: Dict[str, Any]) -> List[Dict[str, Any]]:
    meta = norm.get("metadata") or {}
    line_num = _safe_int(norm.get("line_number"))
    locations: List[Dict[str, Any]] = []
    seen_uris = set()

    def _add_uri(uri: str, use_line: bool = False) -> None:
        if not uri or uri in seen_uris or len(locations) >= _MAX_LOCATIONS:
            return
        seen_uris.add(uri)
        phys: Dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if use_line and 0 < line_num <= 10_000_000:
            phys["region"] = {"startLine": line_num}
        locations.append({"physicalLocation": phys})

    if norm.get("url"):
        _add_uri(_sarif_uri(norm["url"]))
    elif norm.get("file_path"):
        _add_uri(_sarif_uri(norm["file_path"], is_file=True), use_line=True)
    for uri in _affected_urls(meta):
        _add_uri(uri)

    if not locations:
        locations.append({"physicalLocation": {"artifactLocation": {"uri": "unknown"}}})
    return locations


def _fingerprint(rule_id: str, norm: Dict[str, Any],
                 locations: List[Dict[str, Any]]) -> str:
    meta = norm.get("metadata") or {}
    uri = locations[0]["physicalLocation"]["artifactLocation"]["uri"]
    identity = "|".join([
        rule_id, uri, str(_safe_int(norm.get("line_number"))),
        _clean(norm.get("title")),
        _clean(meta.get("parameter") or meta.get("param") or ""),
    ])
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _sanitize_anomaly_summary(summary: Dict[str, Any]) -> Dict[str, Any]:
    """Counts in full; items capped, redacted, metadata dropped."""
    out = dict(summary or {})
    items = []
    for item in (summary.get("items") or [])[:_MAX_ANOMALY_ITEMS]:
        if not isinstance(item, dict):
            continue
        items.append({
            "kind": _clean(item.get("kind")),
            "url": _sarif_uri(item.get("url")),
            "status_code": _safe_int(item.get("status_code")),
            "scanner": _clean(item.get("scanner")),
            "signature": _clip(item.get("signature"), 200),
            "snippet": _clip(item.get("snippet"), 300),
        })
    out["items"] = items
    if len(summary.get("items") or []) > _MAX_ANOMALY_ITEMS:
        out["items_truncated"] = len(summary["items"]) - _MAX_ANOMALY_ITEMS
    out["affected_urls"] = [
        _sarif_uri(u) for u in (summary.get("affected_urls") or [])[:_MAX_LOCATIONS]]
    return out


def _tag(value: Any) -> str:
    text = re.sub(r"\s+", "-", _clean(value).strip())[:64]
    return text if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._\-/:]*", text or "") else ""


def build_sarif_dict(report: ReconReport, include_all: bool = False) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 document dict from a :class:`ReconReport`."""
    from .report import _confidence_cache, _exchange_context
    with _exchange_context(getattr(report, "exchange_ledger", None)), \
            _confidence_cache():
        return _build_sarif_dict(report, include_all=include_all)


def _build_sarif_dict(report: ReconReport, include_all: bool = False) -> Dict[str, Any]:
    from .report import _normalize_finding_for_report

    entries = []
    filtered_out = 0
    for finding in report.all_findings:
        norm = _normalize_finding_for_report(finding)
        if not include_all and norm["confidence"] not in DEFAULT_EXPORT_CONFIDENCES:
            filtered_out += 1
            continue
        entries.append((finding, norm, _rule_identity(finding, norm)))

    # Slug truncation can collide distinct issues onto one rule id;
    # colliding identities each get a stable hash suffix so results are
    # never attributed to another issue's rule description.
    identities_by_base: Dict[str, set] = {}
    for _f, _n, identity in entries:
        identities_by_base.setdefault(_base_rule_id(identity), set()).add(identity)

    def rule_id_for(identity: Tuple[str, str]) -> str:
        base = _base_rule_id(identity)
        if len(identities_by_base.get(base, ())) > 1:
            digest = hashlib.sha256(
                "|".join(identity).encode("utf-8")).hexdigest()[:8]
            return f"{base}-{digest}"
        return base

    rules_by_id: Dict[str, Dict[str, Any]] = {}
    rule_index: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []

    for finding, norm, identity in entries:
        eff_conf = norm["confidence"]
        sev_val = norm["severity"]
        level = _SEVERITY_TO_SARIF_LEVEL.get(sev_val, "warning")
        sec_sev = _security_severity_str(finding, sev_val)
        precision = _CONFIDENCE_TO_PRECISION.get(eff_conf, "medium")
        rule_id = rule_id_for(identity)
        meta = norm.get("metadata") or {}
        title = _clip(norm.get("title"), 300) or \
            f"{_clean(norm.get('category')) or 'security'} finding"
        description = _clip(norm.get("description"), 2000)

        if rule_id not in rules_by_id:
            tags: List[str] = ["security",
                               f"category/{_slugify(norm['category'], max_len=32)}",
                               f"confidence/{eff_conf.lower()}"]
            for key in ("cwe", "owasp"):
                tag = _tag(meta.get(key))
                if tag:
                    tags.append(tag)
            rule_obj: Dict[str, Any] = {
                "id": rule_id,
                "name": _rule_name(norm.get("title"), norm.get("category")),
                "shortDescription": {"text": title},
                "fullDescription": {"text": description or title},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": tags,
                    "precision": precision,
                    "security-severity": sec_sev,
                },
            }
            if norm.get("remediation"):
                rule_obj["help"] = {"text": _clip(norm["remediation"], 2000)}
            rule_index[rule_id] = len(rules_by_id)
            rules_by_id[rule_id] = rule_obj

        locations = _build_locations(finding, norm)
        res_props: Dict[str, Any] = {
            "severity": sev_val,
            "confidence": eff_conf,
            "precision": precision,
            "security-severity": sec_sev,
            "category": _clean(norm["category"]),
            "proofAttached": bool(norm["proof_attached"]),
        }
        if "receipt_verified" in meta:
            res_props["receiptVerified"] = bool(meta["receipt_verified"])
        if norm.get("exchange_bound") is not None:
            res_props["exchangeBound"] = bool(norm["exchange_bound"])
            res_props["exchangeBinding"] = _clean(
                norm.get("exchange_binding"))
        if norm.get("exchange_ids"):
            res_props["exchangeIds"] = [
                _clean(x) for x in norm["exchange_ids"]]
        if norm.get("downgraded_from"):
            res_props["downgradedFrom"] = norm["downgraded_from"]
            res_props["downgradeReason"] = _clean(norm.get("downgrade_reason"))
        if norm.get("evidence"):
            res_props["evidence"] = _clip(norm["evidence"], 500)
        if meta.get("systemic"):
            affected = _affected_urls(meta)
            res_props["systemic"] = True
            res_props["affectedUrls"] = affected
            res_props["affectedCount"] = _safe_int(
                meta.get("affected_count"), len(affected)) or len(affected)

        msg_text = f"{title}: {description}" if description else title
        if len(msg_text) > 1000:
            msg_text = msg_text[:1000] + "… [truncated]"

        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": level,
            "message": {"text": msg_text},
            "locations": locations,
            "partialFingerprints": {
                "webripper/v1": _fingerprint(rule_id, norm, locations)},
            "properties": res_props,
        })

    anomaly_summary = _sanitize_anomaly_summary(
        build_anomaly_summary(getattr(report, "all_anomalies", []) or []))

    try:
        risk = _clean(report.risk_score)
    except Exception:
        risk = ""
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebRipper",
                        "version": __version__,
                        "informationUri": "https://github.com/webripper",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": {
                    "target": _sarif_uri(getattr(report, "url", "")),
                    "startTime": _clean(getattr(report, "start_time", "")),
                    "endTime": _clean(getattr(report, "end_time", "")),
                    "riskScore": risk,
                    "includeAll": bool(include_all),
                    "filteredOutCount": filtered_out,
                    "anomalySummary": anomaly_summary,
                },
            }
        ],
    }


def generate_sarif_report(report: ReconReport, include_all: bool = False, indent: int = 2) -> str:
    """Serialize a :class:`ReconReport` as a SARIF 2.1.0 JSON string."""
    from .report import _dumps_strict
    return _dumps_strict(
        build_sarif_dict(report, include_all=include_all), indent=indent)


def save_sarif_report(report: ReconReport, output_path: str, include_all: bool = False) -> str:
    """Write a SARIF 2.1.0 report to *output_path* and return the path."""
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    text = generate_sarif_report(report, include_all=include_all)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(text)
    return output_path
