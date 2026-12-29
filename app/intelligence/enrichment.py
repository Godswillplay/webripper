"""Offline EPSS/KEV enrichment and deterministic finding prioritization.

Strictly local: reads the bundled / operator intel.db read-only (SQLite
``mode=ro``, never creates the file) and never touches the network. Scans
and reports stay deterministic for a given intel DB snapshot; enrichment
only annotates and orders findings — it never changes severity, confidence
or proof tier.
"""

from __future__ import annotations

import math
import os
import re
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

_SEVERITY_POINTS = {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 18, "LOW": 8, "INFO": 2}


def is_valid_cve_id(value: Any) -> bool:
    return bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", str(value or "").strip(), re.IGNORECASE))


def extract_cve_ids(finding: Any) -> List[str]:
    """CVE IDs for a finding: explicit metadata first, then title scan.

    Deterministic order, de-duplicated, upper-cased. Metadata keys checked:
    cve_id, cve, cve_ids, cves, vuln_id, rule_id.
    """
    out: List[str] = []
    seen = set()

    def _add(raw: Any) -> None:
        for match in CVE_RE.findall(str(raw or "")):
            cve = match.upper()
            if cve not in seen:
                seen.add(cve)
                out.append(cve)

    meta = getattr(finding, "metadata", None)
    if isinstance(meta, dict):
        for key in ("cve_id", "cve", "cve_ids", "cves", "vuln_id", "rule_id"):
            value = meta.get(key)
            if isinstance(value, (list, tuple, set)):
                for item in value:
                    _add(item)
            elif value:
                _add(value)
    _add(getattr(finding, "title", ""))
    return out


def _resolve_db(db_path: Optional[Union[str, Path]]) -> Path:
    from .updater import resolve_intel_db_path
    return resolve_intel_db_path(db_path)


def _valid_score(value: Any) -> Optional[float]:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(score) or not (0.0 <= score <= 1.0):
        return None
    return score


def _valid_date(value: Any) -> Optional[str]:
    text = str(value or "").strip()[:10]
    try:
        date.fromisoformat(text)
    except ValueError:
        return None
    return text


def load_cve_intel(
    cve_ids: Iterable[str],
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Batch KEV/EPSS lookup for *cve_ids* from the local intel DB.

    Returns ``{cve_id: {...}}`` only for CVEs with a KEV and/or EPSS row.
    Missing/corrupt DB or missing tables (legacy DBs without EPSS) degrade
    to whatever is available — never raises, never creates the file.
    """
    wanted = sorted({str(c).strip().upper() for c in cve_ids if is_valid_cve_id(c)})
    if not wanted:
        return {}
    resolved = _resolve_db(db_path)
    if not resolved.is_file():
        return {}
    result: Dict[str, Dict[str, Any]] = {}
    try:
        conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=5.0)
    except sqlite3.Error:
        return {}
    try:
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        placeholders = ",".join("?" for _ in wanted)
        if "cisa_kev" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(cisa_kev)")}
            due = "due_date" if "due_date" in cols else "''"
            ransom = "ransomware" if "ransomware" in cols else "''"
            try:
                rows = conn.execute(
                    f"SELECT cve_id, vendor, product, date_added, {due}, {ransom} "
                    f"FROM cisa_kev WHERE UPPER(cve_id) IN ({placeholders})",
                    wanted,
                ).fetchall()
            except sqlite3.Error:
                rows = []
            for cve_id, vendor, product, date_added, due_date, ransomware in rows:
                entry = result.setdefault(str(cve_id).upper(), {})
                entry.update({
                    "kev": True,
                    "kev_vendor": str(vendor or ""),
                    "kev_product": str(product or ""),
                    "kev_date_added": _valid_date(date_added),
                    "kev_due_date": _valid_date(due_date),
                    "ransomware": str(ransomware or "").strip().lower() == "known",
                })
        if "epss_scores" in tables:
            try:
                rows = conn.execute(
                    "SELECT cve_id, epss, percentile, score_date FROM epss_scores "
                    f"WHERE UPPER(cve_id) IN ({placeholders})",
                    wanted,
                ).fetchall()
            except sqlite3.Error:
                rows = []
            for cve_id, epss, percentile, score_date in rows:
                score = _valid_score(epss)
                if score is None:
                    continue  # corrupt row: ignore rather than mis-prioritize
                entry = result.setdefault(str(cve_id).upper(), {})
                entry.update({
                    "epss": score,
                    "epss_percentile": _valid_score(percentile),
                    "epss_date": _valid_date(score_date),
                })
    except sqlite3.Error:
        return result
    finally:
        conn.close()
    for entry in result.values():
        entry.setdefault("kev", False)
        entry.setdefault("ransomware", False)
    return result


def intel_priority(severity: Any, intel_entries: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Deterministic 0-100 remediation priority from severity + KEV/EPSS.

    Severity is the base; known exploitation (KEV, ransomware use) and
    EPSS exploitation probability add on top. Pure function of its inputs
    (no clock), so report ordering is reproducible offline.
    """
    sev = str(getattr(severity, "value", severity) or "INFO").upper()
    score = float(_SEVERITY_POINTS.get(sev, 2))
    reasons = [f"severity {sev}"]
    entries = list(intel_entries or [])
    if any(e.get("kev") for e in entries):
        score += 35
        reasons.append("CISA KEV (known exploited)")
    if any(e.get("ransomware") for e in entries):
        score += 10
        reasons.append("known ransomware campaign use")
    epss_values = [e["epss"] for e in entries if _valid_score(e.get("epss")) is not None]
    if epss_values:
        epss = max(epss_values)
        score += round(epss * 15, 2)
        reasons.append(f"EPSS {epss:.3f}")
    score = max(0.0, min(100.0, score))
    band = "P1" if score >= 75 else "P2" if score >= 50 else "P3" if score >= 25 else "P4"
    return {"score": round(score, 2), "band": band, "reasons": reasons}


def enrich_cve_ids(
    cve_ids: List[str],
    severity: Any,
    intel_map: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Per-finding intel annotation, or None when the finding has no CVE."""
    if not cve_ids:
        return None
    entries = [intel_map[c] for c in cve_ids if c in intel_map]
    epss_values = [e["epss"] for e in entries if e.get("epss") is not None]
    pct_values = [e["epss_percentile"] for e in entries if e.get("epss_percentile") is not None]
    due_dates = sorted(e["kev_due_date"] for e in entries if e.get("kev_due_date"))
    return {
        "cve_ids": list(cve_ids),
        "kev": any(e.get("kev") for e in entries),
        "kev_cves": [c for c in cve_ids if intel_map.get(c, {}).get("kev")],
        "ransomware": any(e.get("ransomware") for e in entries),
        "kev_due_date": due_dates[0] if due_dates else None,
        "epss": max(epss_values) if epss_values else None,
        "epss_percentile": max(pct_values) if pct_values else None,
        "epss_date": max((e["epss_date"] for e in entries if e.get("epss_date")), default=None),
        "priority": intel_priority(severity, entries),
    }


def intel_report_status(
    db_path: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
    max_age_days: int = 14,
) -> Dict[str, Any]:
    """Shareable intel status for reports: freshness + coverage, no local paths."""
    from .updater import check_intel_freshness

    freshness = check_intel_freshness(db_path=db_path, max_age_days=max_age_days, now=now)
    resolved = _resolve_db(db_path)
    kev_count = epss_count = 0
    if resolved.is_file():
        try:
            conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=5.0)
            try:
                tables = {r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if "cisa_kev" in tables:
                    kev_count = conn.execute("SELECT COUNT(*) FROM cisa_kev").fetchone()[0]
                if "epss_scores" in tables:
                    epss_count = conn.execute("SELECT COUNT(*) FROM epss_scores").fetchone()[0]
            finally:
                conn.close()
        except sqlite3.Error:
            pass
    return {
        "database": resolved.name,
        "stale": bool(freshness.get("stale")),
        "age_days": freshness.get("age_days"),
        "max_age_days": freshness.get("max_age_days"),
        "data_as_of": freshness.get("data_as_of"),
        "kev_version": freshness.get("kev_version"),
        "kev_count": kev_count,
        "epss_count": epss_count,
        "epss_latest_date": freshness.get("epss_latest_date"),
        "epss_stale": bool(freshness.get("epss_stale")),
        "warning": freshness.get("warning"),
        "refresh_command": freshness.get("refresh_command"),
        "checked_at": (now or datetime.now(timezone.utc)).isoformat(),
    }
