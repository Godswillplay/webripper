"""
Template selection filters by tags, severity, and local CISA KEV CVE IDs.

Strictly offline: reads only from the local SQLite intelligence database or
bundled `app/intelligence/data/cisa_kev.json`. Never makes network requests.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable, List, Optional, Set, Union

from .models import Template

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _normalize_str_set(raw: Optional[Union[str, Iterable[str]]]) -> Set[str]:
    if raw is None:
        return set()
    if isinstance(raw, str):
        return {item.strip().lower() for item in raw.split(",") if item.strip()}
    out: Set[str] = set()
    for entry in raw:
        if not entry:
            continue
        for item in str(entry).split(","):
            norm = item.strip().lower()
            if norm:
                out.add(norm)
    return out


def extract_template_cves(template: Template) -> Set[str]:
    """Return all uppercase CVE IDs associated with *template*."""
    cves: Set[str] = set()
    for cid in getattr(template.info, "cve_ids", None) or []:
        if cid:
            cves.add(str(cid).upper())
    for m in _CVE_RE.findall(template.id or ""):
        cves.add(m.upper())
    for tag in getattr(template.info, "tags", None) or []:
        for m in _CVE_RE.findall(str(tag)):
            cves.add(m.upper())
    return cves


def load_kev_cve_ids(
    intel_engine: Optional[Any] = None,
    kev_json_path: Optional[str] = None,
) -> Set[str]:
    """Load Known Exploited Vulnerability CVE IDs from local intel only."""
    cve_ids: Set[str] = set()

    # 1. Try local SQLite intel DB via ScenarioEngine
    try:
        engine = intel_engine
        if engine is None:
            from ..intelligence.engine import get_engine
            engine = get_engine()
        get_conn = getattr(engine, "_get_connection", None)
        close_conn = getattr(engine, "_close_conn", None)
        if callable(get_conn):
            conn = get_conn()
            try:
                cur = conn.cursor()
                cur.execute("SELECT DISTINCT cve_id FROM cisa_kev")
                for row in cur.fetchall():
                    if row and row[0]:
                        cve_ids.add(str(row[0]).strip().upper())
            finally:
                if callable(close_conn):
                    close_conn(conn)
    except Exception:
        pass

    if cve_ids:
        return cve_ids

    # 2. Fallback to bundled cisa_kev.json
    json_path = kev_json_path or str(
        Path(__file__).resolve().parent.parent / "intelligence" / "data" / "cisa_kev.json"
    )
    if json_path and os.path.isfile(json_path):
        try:
            with open(json_path, "r", encoding="utf-8", errors="ignore") as fh:
                payload = json.load(fh)
            vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else []
            for entry in vulns or []:
                if isinstance(entry, dict) and entry.get("cveID"):
                    cve_ids.add(str(entry["cveID"]).strip().upper())
        except Exception:
            pass

    return cve_ids


def filter_templates(
    templates: Iterable[Template],
    *,
    tags: Optional[Union[str, Iterable[str]]] = None,
    severity: Optional[Union[str, Iterable[str]]] = None,
    kev_only: bool = False,
    cve_ids: Optional[Union[str, Iterable[str]]] = None,
    kev_cve_ids: Optional[Set[str]] = None,
    intel_engine: Optional[Any] = None,
) -> List[Template]:
    """Filter parsed templates by tags, severity, explicit CVE IDs, and/or local KEV membership."""
    tag_filter = _normalize_str_set(tags)
    sev_filter = _normalize_str_set(severity)
    cve_filter = {c.upper() for c in _normalize_str_set(cve_ids)}

    kev_set: Optional[Set[str]] = None
    if kev_only:
        if kev_cve_ids is not None:
            kev_set = {c.strip().upper() for c in kev_cve_ids if c and c.strip()}
        else:
            kev_set = load_kev_cve_ids(intel_engine=intel_engine)

    selected: List[Template] = []
    for tmpl in templates:
        if tag_filter:
            tmpl_tags = {t.strip().lower() for t in (tmpl.info.tags or []) if t}
            if not (tmpl_tags & tag_filter):
                continue

        if sev_filter:
            tmpl_sev = (tmpl.info.severity or "info").strip().lower()
            if tmpl_sev not in sev_filter:
                continue

        if cve_filter:
            tmpl_cves = extract_template_cves(tmpl)
            if not (tmpl_cves & cve_filter):
                continue

        if kev_set is not None:
            tmpl_cves = extract_template_cves(tmpl)
            if not (tmpl_cves & kev_set):
                continue

        selected.append(tmpl)

    return selected
