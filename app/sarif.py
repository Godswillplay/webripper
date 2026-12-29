"""
SARIF 2.1.0 exporter for WebRipper Recon.

Maps findings to SARIF 2.1.0 with severity/confidence mapping and consistent
proof & receipt-verbatim gate enforcement:
  - By default (``include_all=False``), exports only ``VERIFIED`` and ``LIKELY``
    findings (after proof and receipt-verbatim gate checks).
  - With ``include_all=True``, exports all findings including ``POSSIBLE`` and ``INFO``.
  - Operational anomalies (5xx / stack traces) are recorded in ``runs[0].properties``
    and are NEVER emitted as SARIF vulnerability ``results``.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from .anomalies import build_anomaly_summary
from .cvss import score_finding
from .models import Finding, ReconReport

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


def _slugify(text: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    if not slug:
        slug = "finding"
    return slug[:max_len].strip("-") or "finding"


def _rule_id_for_finding(finding: Finding) -> str:
    meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
    cat = _slugify(getattr(finding, "category", "general") or "general", max_len=24)
    canonical = meta.get("systemic_issue") or meta.get("canonical_issue") or ""
    if canonical:
        return f"webripper/{cat}/{_slugify(str(canonical), max_len=48)}"
    return f"webripper/{cat}/{_slugify(getattr(finding, 'title', 'finding'), max_len=48)}"


def _security_severity_str(finding: Finding, sev_val: str) -> str:
    try:
        cvss = score_finding(finding)
        if cvss.score > 0:
            return f"{cvss.score:.1f}"
    except Exception:
        pass
    return f"{_SEVERITY_DEFAULT_SCORE.get(sev_val, 0.0):.1f}"


def _build_locations(finding: Finding) -> List[Dict[str, Any]]:
    meta = finding.metadata if isinstance(getattr(finding, "metadata", None), dict) else {}
    line_num = int(getattr(finding, "line_number", 0) or 0)
    locations: List[Dict[str, Any]] = []
    seen_uris = set()

    def _add_uri(uri: str, use_line: bool = False) -> None:
        clean = str(uri or "").strip()
        if not clean or clean in seen_uris:
            return
        seen_uris.add(clean)
        phys: Dict[str, Any] = {"artifactLocation": {"uri": clean}}
        if use_line and line_num > 0:
            phys["region"] = {"startLine": line_num}
        locations.append({"physicalLocation": phys})

    primary_url = getattr(finding, "url", "") or ""
    primary_file = getattr(finding, "file_path", "") or ""
    if primary_url:
        _add_uri(primary_url, use_line=False)
    elif primary_file:
        _add_uri(primary_file, use_line=True)

    affected = meta.get("affected_urls")
    if isinstance(affected, list):
        for u in affected:
            _add_uri(str(u), use_line=False)

    if not locations:
        locations.append({"physicalLocation": {"artifactLocation": {"uri": "unknown"}}})
    return locations


def build_sarif_dict(report: ReconReport, include_all: bool = False) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 document dict from a :class:`ReconReport`."""
    from .report import _normalize_finding_for_report

    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    filtered_out = 0

    for finding in report.all_findings:
        norm = _normalize_finding_for_report(finding)
        eff_conf = norm["confidence"]
        if not include_all and eff_conf not in DEFAULT_EXPORT_CONFIDENCES:
            filtered_out += 1
            continue

        sev_val = norm["severity"]
        level = _SEVERITY_TO_SARIF_LEVEL.get(sev_val, "warning")
        sec_sev = _security_severity_str(finding, sev_val)
        precision = _CONFIDENCE_TO_PRECISION.get(eff_conf, "medium")
        rule_id = _rule_id_for_finding(finding)
        meta = norm.get("metadata") or {}

        if rule_id not in rules_by_id:
            tags: List[str] = ["security", f"category/{norm['category']}", f"confidence/{eff_conf.lower()}"]
            cwe = meta.get("cwe")
            if cwe:
                tags.append(str(cwe))
            owasp = meta.get("owasp")
            if owasp:
                tags.append(str(owasp))
            rule_obj: Dict[str, Any] = {
                "id": rule_id,
                "name": str(norm["title"])[:120],
                "shortDescription": {"text": str(norm["title"])},
                "fullDescription": {"text": str(norm["description"] or norm["title"])},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": tags,
                    "precision": precision,
                    "security-severity": sec_sev,
                },
            }
            if norm.get("remediation"):
                rule_obj["help"] = {"text": str(norm["remediation"])}
            rules_by_id[rule_id] = rule_obj

        res_props: Dict[str, Any] = {
            "severity": sev_val,
            "confidence": eff_conf,
            "precision": precision,
            "security-severity": sec_sev,
            "category": norm["category"],
            "proofAttached": bool(norm["proof_attached"]),
        }
        if "receipt_verified" in meta:
            res_props["receiptVerified"] = bool(meta["receipt_verified"])
        if norm.get("downgraded_from"):
            res_props["downgradedFrom"] = norm["downgraded_from"]
            res_props["downgradeReason"] = norm.get("downgrade_reason", "")
        if norm.get("evidence"):
            res_props["evidence"] = str(norm["evidence"])[:500]
        if meta.get("systemic"):
            res_props["systemic"] = True
            res_props["affectedUrls"] = list(meta.get("affected_urls") or [])
            res_props["affectedCount"] = int(meta.get("affected_count") or len(res_props["affectedUrls"]))

        msg_text = str(norm["title"])
        if norm.get("description"):
            msg_text = f"{msg_text}: {norm['description']}"

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg_text},
            "locations": _build_locations(finding),
            "properties": res_props,
        })

    anomaly_summary = build_anomaly_summary(getattr(report, "all_anomalies", []) or [])

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebRipper",
                        "version": "5.0",
                        "informationUri": "https://github.com/webripper",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": {
                    "target": report.url,
                    "startTime": report.start_time,
                    "endTime": report.end_time,
                    "riskScore": report.risk_score,
                    "includeAll": bool(include_all),
                    "filteredOutCount": filtered_out,
                    "anomalySummary": anomaly_summary,
                },
            }
        ],
    }


def generate_sarif_report(report: ReconReport, include_all: bool = False, indent: int = 2) -> str:
    """Serialize a :class:`ReconReport` as a SARIF 2.1.0 JSON string."""
    return json.dumps(build_sarif_dict(report, include_all=include_all), indent=indent, default=str)


def save_sarif_report(report: ReconReport, output_path: str, include_all: bool = False) -> str:
    """Write a SARIF 2.1.0 report to *output_path* and return the path."""
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(generate_sarif_report(report, include_all=include_all))
    return output_path
