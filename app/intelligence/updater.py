"""
WebRipper Intelligence Feed Updater & Delta Ingestion Engine.

Implements the logic behind `webripper intel update`:
1. Live Environment:
   - Fetches delta updates for CISA Known Exploited Vulnerabilities (KEV).
   - Fetches delta updates for HackerOne bug bounty disclosed reports.
   - Fetches delta updates for Nuclei community templates and canaries.
   - Provides safe offline fallback on network errors or timeouts.
2. Offline / Test Mode:
   - Safely updates and rebuilds metadata without network operations.
   - Stamps database version, per-table record counts, and last_updated timestamp.
3. Database Versioning:
   - Manages versioning and per-table audit tables (`intel_version`, `intel_metadata`) in intel.db.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import sqlite3
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from urllib.error import HTTPError, URLError

from .. import __version__

try:
    from .builder import _TECH_PATTERNS, _classify_tech, _classify_cwe
except ImportError:
    # Heuristic classification fallbacks if builder is not importable
    _TECH_PATTERNS = {
        "nextjs": [r"\bnext\.?js\b", r"\bnext\b", r"/_next/"],
        "react": [r"\breact\b", r"\breactjs\b"],
        "vue": [r"\bvue\b", r"\bvuejs\b", r"\bnuxt\b"],
        "angular": [r"\bangular\b", r"\bangularjs\b"],
        "wordpress": [r"\bwordpress\b", r"\bwp-", r"\bxmlrpc\b"],
        "spring": [r"\bspring\b", r"\bspringboot\b", r"\bactuator\b"],
        "graphql": [r"\bgraphql\b", r"\bapollo\b"],
        "aws": [r"\baws\b", r"\bamazon\b", r"\bs3\b"],
    }

    import re

    def _classify_tech(text: str) -> List[str]:
        text_lower = (text or "").lower()
        matched = set()
        for tech, patterns in _TECH_PATTERNS.items():
            for pat in patterns:
                if re.search(pat, text_lower):
                    matched.add(tech)
                    break
        return sorted(matched)

    def _classify_cwe(vuln_type: str, title: str) -> str:
        return "CWE-200"


_DEFAULT_INTEL_DB = Path(__file__).resolve().parent / "intel.db"

CISA_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HACKERONE_FEED_URL = "https://raw.githubusercontent.com/webripper/intel-feed/main/h1_disclosures.json"
NUCLEI_FEED_URL = "https://raw.githubusercontent.com/webripper/intel-feed/main/nuclei_templates.json"
# FIRST EPSS API (refresh-time only; scans/reports never fetch it).
EPSS_FEED_URL = "https://api.first.org/data/v1/epss?limit=100000"

CORE_TABLES = [
    "scenarios",
    "h1_disclosures",
    "cisa_kev",
    "takeovers",
    "nuclei_templates",
    "portswigger_research",
    "epss_scores",
]

# The official CISA KEV catalog and FIRST EPSS feed are full snapshots,
# not deltas. A payload at least this large is treated as a full
# snapshot (removed KEV entries / older-dated EPSS scores are pruned);
# smaller payloads are ingested as deltas and never prune, so a partial
# or test payload cannot wipe the local tables.
_FULL_SNAPSHOT_MIN_ROWS = 100


def resolve_intel_db_path(custom_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve target intel.db path from parameter, env var, or package default."""
    if custom_path:
        return Path(custom_path).expanduser().resolve()
    env_path = os.environ.get("WEBRIPPER_INTEL_DB")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return _DEFAULT_INTEL_DB.resolve()


def kev_snapshot_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Bundled KEV JSON snapshot that accompanies an intel DB.

    For the default DB this is ``app/intelligence/data/cisa_kev.json``
    (the offline fallback for template KEV selection and the freshness
    fallback header). Custom DBs keep their snapshot alongside them.
    """
    return resolve_intel_db_path(db_path).parent / "data" / "cisa_kev.json"


def _read_kev_snapshot_header(path: Path) -> Dict[str, Any]:
    """Read catalogVersion/dateReleased/count from a KEV snapshot header.

    Only the head of the file is read; missing/unparseable fields come
    back as None. Never raises.
    """
    header: Dict[str, Any] = {
        "catalog_version": None, "date_released": None, "count": None}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            head = fh.read(4096)
    except OSError:
        return header
    ver_m = re.search(r'"catalogVersion"\s*:\s*"([^"]+)"', head)
    if ver_m:
        header["catalog_version"] = ver_m.group(1).strip()
    rel_m = re.search(r'"dateReleased"\s*:\s*"([^"]+)"', head)
    if rel_m:
        header["date_released"] = rel_m.group(1).strip()
    count_m = re.search(r'"count"\s*:\s*(\d+)', head)
    if count_m:
        header["count"] = int(count_m.group(1))
    return header


def _write_kev_snapshot(db_path: Path, raw_data: Any,
                        vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Atomically rewrite the bundled cisa_kev.json from a fetched catalog.

    Keeps the snapshot (offline fallback + freshness header) in sync with
    the DB rows ingested from the same payload; previously the DB was
    refreshed while the JSON header lagged months behind. The official
    header fields are preserved; ``count`` is reconciled to the actual
    list length. Raises OSError on write failure (caller records it).
    """
    if isinstance(raw_data, dict):
        payload = dict(raw_data)
        payload["vulnerabilities"] = vulnerabilities
    else:
        dates = sorted(
            d for d in (_clean_date(v.get("dateAdded") or v.get("date_added"))
                        for v in vulnerabilities if isinstance(v, dict)) if d)
        latest = dates[-1] if dates else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        payload = {
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": latest.replace("-", "."),
            "dateReleased": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z"),
            "vulnerabilities": vulnerabilities,
        }
    # Header first, count reconciled to the payload actually written.
    ordered: Dict[str, Any] = {}
    for key in ("title", "catalogVersion", "dateReleased"):
        if key in payload:
            ordered[key] = payload.pop(key)
    ordered["count"] = len(vulnerabilities)
    payload.pop("count", None)
    ordered.update(payload)

    target = kev_snapshot_path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(ordered, fh, indent=4)
        fh.write("\n")
    os.replace(tmp, target)
    return {"status": "written", "path": f"data/{target.name}",
            "count": len(vulnerabilities),
            "catalog_version": ordered.get("catalogVersion"),
            "date_released": ordered.get("dateReleased")}


def ensure_intel_schema(conn: sqlite3.Connection) -> None:
    """Ensure all core tables, indices, and version metadata tables exist without erasing data."""
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scenarios (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                tech_stack TEXT NOT NULL,
                category TEXT NOT NULL,
                cwe TEXT NOT NULL,
                cvss_vector TEXT NOT NULL,
                probe_method TEXT NOT NULL,
                probe_path TEXT NOT NULL,
                probe_headers TEXT NOT NULL,
                probe_body TEXT NOT NULL,
                match_status TEXT NOT NULL,
                match_regex TEXT NOT NULL,
                negative_regex TEXT NOT NULL,
                bounty_reference TEXT NOT NULL,
                author_insight TEXT NOT NULL,
                remediation TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scenarios_cat ON scenarios(category)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS h1_disclosures (
                id TEXT PRIMARY KEY,
                program TEXT NOT NULL,
                title TEXT NOT NULL,
                link TEXT NOT NULL,
                upvotes INTEGER NOT NULL,
                bounty REAL NOT NULL,
                vuln_type TEXT NOT NULL,
                cwe TEXT NOT NULL,
                tech_stack TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_h1_prog ON h1_disclosures(program)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_h1_vuln ON h1_disclosures(vuln_type)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS cisa_kev (
                cve_id TEXT PRIMARY KEY,
                vendor TEXT NOT NULL,
                product TEXT NOT NULL,
                vuln_name TEXT NOT NULL,
                short_description TEXT NOT NULL,
                required_action TEXT NOT NULL,
                notes TEXT NOT NULL,
                cwes TEXT NOT NULL,
                date_added TEXT NOT NULL,
                tech_stack TEXT NOT NULL,
                due_date TEXT NOT NULL DEFAULT '',
                ransomware TEXT NOT NULL DEFAULT ''
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cisa_vendor ON cisa_kev(vendor)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cisa_product ON cisa_kev(product)")
        kev_cols = {r[1] for r in conn.execute("PRAGMA table_info(cisa_kev)")}
        if "due_date" not in kev_cols:
            conn.execute("ALTER TABLE cisa_kev ADD COLUMN due_date TEXT NOT NULL DEFAULT ''")
        if "ransomware" not in kev_cols:
            conn.execute("ALTER TABLE cisa_kev ADD COLUMN ransomware TEXT NOT NULL DEFAULT ''")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS epss_scores (
                cve_id TEXT PRIMARY KEY,
                epss REAL NOT NULL,
                percentile REAL NOT NULL,
                score_date TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS takeovers (
                service TEXT PRIMARY KEY,
                cnames TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                nxdomain INTEGER NOT NULL,
                status TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS nuclei_templates (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                tags TEXT NOT NULL,
                cwe TEXT NOT NULL,
                cvss TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                matcher TEXT NOT NULL,
                status INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                tech_stack TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_nuclei_sev ON nuclei_templates(severity)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS portswigger_research (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                cwe TEXT NOT NULL,
                cvss_vector TEXT NOT NULL,
                attack_vector TEXT NOT NULL,
                detection_probe TEXT NOT NULL,
                impact TEXT NOT NULL,
                author_reference TEXT NOT NULL,
                remediation TEXT NOT NULL,
                tech_stack TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS intel_version (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                version TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                table_counts TEXT NOT NULL,
                source_status TEXT NOT NULL,
                details TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS intel_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        try:
            conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS scenarios_fts USING fts5(
                    id UNINDEXED,
                    title,
                    tech_stack,
                    bounty_reference,
                    author_insight,
                    remediation,
                    cwe
                )
            """)
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS intel_fts USING fts5(
                    source UNINDEXED,
                    ref_id UNINDEXED,
                    title,
                    content,
                    tech_stack,
                    vuln_type,
                    cwe
                )
            """)
        except sqlite3.OperationalError:
            pass


def count_table_rows(conn: sqlite3.Connection) -> Dict[str, int]:
    """Count rows across all security intelligence tables."""
    counts: Dict[str, int] = {}
    for table in CORE_TABLES:
        try:
            cur = conn.execute(f"SELECT COUNT(*) FROM {table}")
            counts[table] = cur.fetchone()[0]
        except sqlite3.Error:
            counts[table] = 0
    return counts


_NON_REFRESH_STATUSES = {"offline_sync", "fallback_offline"}


def _previous_data_as_of(conn: sqlite3.Connection) -> Optional[str]:
    """Best known 'data current as of' before a new stamp: explicit metadata,
    else the latest stamp that actually refreshed data (legacy DBs)."""
    try:
        row = conn.execute(
            "SELECT value FROM intel_metadata WHERE key='data_as_of'").fetchone()
        if row and str(row[0]).strip():
            return str(row[0]).strip()
    except sqlite3.Error:
        pass
    try:
        rows = conn.execute(
            "SELECT updated_at, source_status FROM intel_version ORDER BY id DESC"
        ).fetchall()
        for updated_at, status in rows:
            if status not in _NON_REFRESH_STATUSES and updated_at:
                return str(updated_at)
    except sqlite3.Error:
        pass
    return None


def stamp_intel_version(
    conn: sqlite3.Connection,
    version: Optional[str] = None,
    source_status: str = "ok",
    details: Optional[Dict[str, Any]] = None,
    data_as_of: Optional[str] = None,
) -> Dict[str, Any]:
    """Record DB version, per-table counts and timestamp.

    ``data_as_of`` is when the *data* was last actually refreshed, as
    opposed to when this stamp was written. Offline/fallback stamps (and
    an explicit ``data_as_of=""``) preserve the previous value instead of
    advancing it, so re-stamping stale data cannot make it look fresh.
    """
    ensure_intel_schema(conn)

    timestamp = datetime.now(timezone.utc).isoformat()
    if data_as_of is None:
        data_as_of = ("" if source_status in _NON_REFRESH_STATUSES else timestamp)
    if not data_as_of:
        data_as_of = _previous_data_as_of(conn)
    if not version:
        version = f"{__version__}-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"

    counts = count_table_rows(conn)
    details_dict = details or {}
    total_records = sum(counts.values())

    with conn:
        conn.execute("""
            INSERT INTO intel_version (version, updated_at, table_counts, source_status, details)
            VALUES (?, ?, ?, ?, ?)
        """, (version, timestamp, json.dumps(counts), source_status, json.dumps(details_dict)))

        meta_entries = [
            ("version", version),
            ("last_updated", timestamp),
            ("data_as_of", data_as_of or ""),
            ("source_status", source_status),
            ("table_counts", json.dumps(counts)),
            ("total_records", str(total_records)),
        ]
        for tbl, cnt in counts.items():
            meta_entries.append((f"{tbl}_count", str(cnt)))

        for k, v in meta_entries:
            conn.execute("""
                INSERT OR REPLACE INTO intel_metadata (key, value, updated_at)
                VALUES (?, ?, ?)
            """, (k, v, timestamp))

    return {
        "version": version,
        "updated_at": timestamp,
        "data_as_of": data_as_of,
        "table_counts": counts,
        "total_records": total_records,
        "source_status": source_status,
        "details": details_dict,
    }


def get_intel_metadata(db_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Read version, timestamp, and record counts from intel.db metadata tables.

    Read-only and total: missing/corrupt DBs and malformed JSON metadata
    return a status dict instead of raising (freshness checks and report
    generation must degrade to a warning, never crash a scan).
    """
    resolved_path = resolve_intel_db_path(db_path)
    base = {
        "version": "uninitialized",
        "updated_at": None,
        "data_as_of": None,
        "table_counts": {},
        "total_records": 0,
        "source_status": "missing_database",
        "details": {},
        "database_path": str(resolved_path),
    }
    if not resolved_path.is_file():
        return base
    try:
        conn = sqlite3.connect(f"file:{resolved_path}?mode=ro", uri=True, timeout=10.0)
    except sqlite3.Error:
        return {**base, "version": "unreadable", "source_status": "corrupt_database"}
    try:
        data_as_of = None
        try:
            row = conn.execute(
                "SELECT value FROM intel_metadata WHERE key='data_as_of'").fetchone()
            if row and str(row[0]).strip():
                data_as_of = str(row[0]).strip()
        except sqlite3.Error:
            pass
        try:
            row = conn.execute(
                "SELECT version, updated_at, table_counts, source_status, details "
                "FROM intel_version ORDER BY id DESC LIMIT 1"
            ).fetchone()
        except sqlite3.Error:
            row = None
        if row:
            try:
                counts = json.loads(row[2]) if row[2] else {}
                if not isinstance(counts, dict):
                    counts = {}
            except (ValueError, TypeError):
                counts = {}
            counts = {str(k): int(v) for k, v in counts.items()
                      if isinstance(v, (int, float)) and not isinstance(v, bool)}
            try:
                details = json.loads(row[4]) if row[4] else {}
                if not isinstance(details, dict):
                    details = {}
            except (ValueError, TypeError):
                details = {}
            if data_as_of is None and row[3] in _NON_REFRESH_STATUSES:
                # Legacy DB re-stamped offline before data_as_of existed:
                # the stamp time is not a refresh time.
                try:
                    prev = conn.execute(
                        "SELECT updated_at FROM intel_version "
                        "WHERE source_status NOT IN ('offline_sync', 'fallback_offline') "
                        "ORDER BY id DESC LIMIT 1").fetchone()
                    if prev and prev[0]:
                        data_as_of = str(prev[0])
                except sqlite3.Error:
                    pass
            return {
                "version": row[0],
                "updated_at": row[1],
                "data_as_of": data_as_of,
                "table_counts": counts,
                "total_records": sum(counts.values()),
                "source_status": row[3],
                "details": details,
                "database_path": str(resolved_path),
            }
        # No version row: distinguish a readable unversioned DB from garbage.
        try:
            conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
        except sqlite3.Error:
            return {**base, "version": "unreadable", "source_status": "corrupt_database"}
        counts = count_table_rows(conn)
        return {
            "version": f"{__version__}-unversioned",
            "updated_at": None,
            "data_as_of": data_as_of,
            "table_counts": counts,
            "total_records": sum(counts.values()),
            "source_status": "unversioned",
            "details": {},
            "database_path": str(resolved_path),
        }
    finally:
        conn.close()


def check_intel_freshness(
    db_path: Optional[Union[str, Path]] = None,
    max_age_days: int = 14,
    now: Optional[datetime] = None,
    kev_json_path: Optional[Union[str, Path]] = None,
    refresh_command: str = "py -m app.main intel update",
) -> Dict[str, Any]:
    """Check whether local intelligence data is older than ``max_age_days``.

    Strictly offline — never downloads feeds. Prefers the ``data_as_of``
    refresh timestamp (offline re-stamps do not advance it), falling back to
    ``intel_version.updated_at``, the newest ``cisa_kev.date_added`` row, and
    (when available) the bundled ``cisa_kev.json`` snapshot header. Future
    timestamps and corrupt/missing databases are unverifiable (stale), and
    EPSS scores older than the limit also mark the intel stale.
    """
    resolved_db = resolve_intel_db_path(db_path)
    is_default_db = resolved_db == _DEFAULT_INTEL_DB.resolve()
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    meta = get_intel_metadata(resolved_db)
    last_updated = meta.get("updated_at")
    data_as_of = meta.get("data_as_of")
    source_status = meta.get("source_status")
    kev_latest_date: Optional[str] = None
    epss_latest_date: Optional[str] = None
    kev_version: Optional[str] = None
    kev_date_released: Optional[str] = None
    kev_json_count: Optional[int] = None
    kev_db_count: Optional[int] = None

    if resolved_db.is_file():
        try:
            conn = sqlite3.connect(f"file:{resolved_db}?mode=ro", uri=True, timeout=5.0)
            try:
                for sql, attr in (("SELECT MAX(date_added) FROM cisa_kev", "kev"),
                                  ("SELECT MAX(score_date) FROM epss_scores", "epss"),
                                  ("SELECT COUNT(*) FROM cisa_kev", "kev_count")):
                    try:
                        row = conn.execute(sql).fetchone()
                    except sqlite3.Error:
                        row = None
                    if row and row[0] is not None and str(row[0]).strip() != "":
                        if attr == "kev":
                            kev_latest_date = str(row[0]).strip()
                        elif attr == "kev_count":
                            kev_db_count = int(row[0])
                        else:
                            epss_latest_date = str(row[0]).strip()
            finally:
                conn.close()
        except sqlite3.Error:
            pass

    json_candidate: Optional[Path] = None
    if kev_json_path is not None:
        json_candidate = Path(kev_json_path)
    elif is_default_db:
        json_candidate = _DEFAULT_INTEL_DB.resolve().parent / "data" / "cisa_kev.json"
    else:
        # Custom DBs keep their snapshot alongside them (see
        # kev_snapshot_path); read it when present for drift checks.
        sibling = kev_snapshot_path(resolved_db)
        if sibling.is_file():
            json_candidate = sibling

    if json_candidate is not None and json_candidate.is_file():
        header = _read_kev_snapshot_header(json_candidate)
        kev_version = header["catalog_version"]
        kev_date_released = header["date_released"]
        kev_json_count = header["count"]

    # Snapshot/DB drift: the bundled JSON lagging (or leading) the DB
    # means its header must not be presented as the DB's KEV version.
    kev_json_drift: Optional[bool] = None
    if kev_json_count is not None and kev_db_count is not None:
        kev_json_drift = kev_json_count != kev_db_count

    def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        raw = str(value).strip()
        if not raw:
            return None
        try:
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d", "%Y.%m.%d"):
            try:
                return datetime.strptime(raw[:10], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    # Primary freshness timestamp: when data was actually refreshed.
    # An offline/fallback stamp with KEV rows but no refresh record falls
    # back to KEV dates rather than trusting the re-stamp time.
    checked_source = "data_as_of"
    checked_dt = _parse_iso_dt(data_as_of)
    if checked_dt is None and not (
            source_status in _NON_REFRESH_STATUSES and kev_latest_date):
        checked_source = "intel_version.updated_at"
        checked_dt = _parse_iso_dt(last_updated)
    if checked_dt is None and kev_latest_date:
        checked_source = "cisa_kev.date_added"
        checked_dt = _parse_iso_dt(kev_latest_date)
    if checked_dt is None and kev_date_released:
        checked_source = "cisa_kev.json.dateReleased"
        checked_dt = _parse_iso_dt(kev_date_released)
    if checked_dt is None and kev_version:
        checked_source = "cisa_kev.json.catalogVersion"
        checked_dt = _parse_iso_dt(kev_version)

    # A drifted snapshot header is not the DB's catalog version; label
    # warnings with the newest KEV row actually in the DB instead.
    kev_label = (kev_latest_date or kev_version or "") if kev_json_drift \
        else (kev_version or kev_latest_date or "")
    age_days: Optional[int] = None
    stale = False
    warning: Optional[str] = None
    epss_dt = _parse_iso_dt(epss_latest_date)
    epss_age_days: Optional[int] = None
    epss_stale = False
    if epss_dt is not None:
        epss_age_days = max(0, int((ref_now - epss_dt).total_seconds() / 86400.0))
        epss_stale = (ref_now - epss_dt).total_seconds() / 86400.0 > float(max_age_days)

    if source_status == "corrupt_database":
        stale = True
        warning = (
            "Intel database is unreadable/corrupt; enrichment is unavailable. "
            f"Run 'py -m app.main intel verify' to inspect it and '{refresh_command}' "
            "to refresh (no auto-download during scans)."
        )
    elif checked_dt is not None and (checked_dt - ref_now).total_seconds() > 86400.0:
        stale = True
        warning = (
            f"Intel data timestamp is in the future ({checked_dt.strftime('%Y-%m-%d')}); "
            "freshness cannot be verified (clock skew or tampered metadata). "
            f"Run '{refresh_command}' to refresh (no auto-download during scans)."
        )
    elif checked_dt is None:
        stale = True
        kev_part = f", CISA KEV {kev_label}" if kev_label else ""
        warning = (
            f"Intel data freshness could not be verified (missing/unversioned metadata{kev_part}). "
            f"Run '{refresh_command}' to refresh (no auto-download during scans)."
        )
    else:
        delta_days = (ref_now - checked_dt).total_seconds() / 86400.0
        age_days = max(0, int(delta_days))
        if delta_days > float(max_age_days):
            stale = True
            date_str = checked_dt.strftime("%Y-%m-%d")
            kev_part = f", CISA KEV {kev_label}" if kev_label else ""
            warning = (
                f"Intel data is stale ({age_days} days old, max recommended {max_age_days} days; "
                f"last updated {date_str}{kev_part}). "
                f"Run '{refresh_command}' to refresh (no auto-download during scans)."
            )

    if epss_stale:
        stale = True
        epss_part = (f"EPSS scores are stale ({epss_age_days} days old, "
                     f"latest {epss_latest_date}). "
                     f"Run '{refresh_command}' to refresh (no auto-download during scans).")
        warning = f"{warning} {epss_part}" if warning else f"Intel data is stale: {epss_part}"

    return {
        "stale": stale,
        "age_days": age_days,
        "max_age_days": max_age_days,
        "last_updated": last_updated,
        "data_as_of": data_as_of,
        "source_status": source_status,
        "epss_latest_date": epss_latest_date,
        "epss_age_days": epss_age_days,
        "epss_stale": epss_stale,
        "checked_source": checked_source if checked_dt is not None else "missing",
        "kev_version": kev_version,
        "kev_latest_date": kev_latest_date,
        "kev_date_released": kev_date_released,
        "kev_json_count": kev_json_count,
        "kev_db_count": kev_db_count,
        "kev_json_drift": kev_json_drift,
        "refresh_command": refresh_command,
        "database_path": str(resolved_db),
        "warning": warning,
    }


_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _clean_date(value: Any) -> str:
    text = str(value or "").strip()[:10]
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        return ""
    return text


def ingest_cisa_kev_delta(conn: sqlite3.Connection, vulnerabilities: List[Dict[str, Any]]) -> int:
    """Ingest CISA KEV entries into cisa_kev and FTS index.

    Rows with a malformed CVE ID are skipped and duplicates within the
    payload counted once, so a corrupt feed cannot poison prioritization.
    ``dueDate`` / ``knownRansomwareCampaignUse`` are preserved.
    """
    ensure_intel_schema(conn)
    cur = conn.cursor()
    count = 0
    seen = set()
    for v in vulnerabilities or []:
        if not isinstance(v, dict):
            continue
        cve_id = str(v.get("cveID") or v.get("cve_id") or "").strip().upper()
        if not _CVE_ID_RE.fullmatch(cve_id) or cve_id in seen:
            continue
        seen.add(cve_id)

        vendor = str(v.get("vendorProject") or v.get("vendor") or "").strip()
        product = str(v.get("product") or "").strip()
        vuln_name = str(v.get("vulnerabilityName") or v.get("vuln_name") or "").strip()
        short_desc = str(v.get("shortDescription") or v.get("short_description") or "").strip()
        action = str(v.get("requiredAction") or v.get("required_action") or "").strip()
        notes = str(v.get("notes") or "").strip()
        date_added = _clean_date(v.get("dateAdded") or v.get("date_added"))
        due_date = _clean_date(v.get("dueDate") or v.get("due_date"))
        ransomware = str(
            v.get("knownRansomwareCampaignUse") or v.get("ransomware") or ""
        ).strip()

        cwes_raw = v.get("cwes", [])
        if isinstance(cwes_raw, list):
            cwes = ", ".join(str(x).strip() for x in cwes_raw if x)
        else:
            cwes = str(cwes_raw or "").strip()

        tech_text = f"{vendor} {product} {vuln_name} {short_desc}"
        tech_stack = _classify_tech(tech_text)
        if vendor and vendor.lower() not in tech_stack:
            tech_stack.append(vendor.lower())

        cur.execute("""
            INSERT OR REPLACE INTO cisa_kev
            (cve_id, vendor, product, vuln_name, short_description, required_action, notes, cwes, date_added, tech_stack, due_date, ransomware)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (cve_id, vendor, product, vuln_name, short_desc, action, notes, cwes, date_added, json.dumps(tech_stack), due_date, ransomware))

        try:
            cur.execute("DELETE FROM intel_fts WHERE source = ? AND ref_id = ?", ("cisa_kev", cve_id))
            cur.execute("""
                INSERT INTO intel_fts (source, ref_id, title, content, tech_stack, vuln_type, cwe)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                "cisa_kev",
                cve_id,
                f"{cve_id}: {vuln_name}",
                f"Vendor: {vendor} {product} | {short_desc} | Action: {action}",
                " ".join(tech_stack) + f" {vendor.lower()} {product.lower()}",
                "Known Exploited Vulnerability",
                cwes or "CWE-Unknown",
            ))
        except sqlite3.OperationalError:
            pass
        count += 1
    return count


def ingest_epss_delta(conn: sqlite3.Connection, rows: List[Dict[str, Any]]) -> int:
    """Ingest FIRST EPSS scores (refresh-time only).

    Accepts API rows ``{cve, epss, percentile, date}`` (strings or numbers).
    Malformed CVE IDs, non-finite/out-of-range scores and bad dates are
    skipped; duplicates keep the highest score deterministically.
    """
    ensure_intel_schema(conn)
    best: Dict[str, tuple] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        cve_id = str(row.get("cve") or row.get("cve_id") or row.get("cveID") or "").strip().upper()
        if not _CVE_ID_RE.fullmatch(cve_id):
            continue
        try:
            epss = float(row.get("epss"))
            percentile = float(row.get("percentile"))
        except (TypeError, ValueError):
            continue
        if not (0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0):
            continue  # also rejects NaN/inf (comparisons are False)
        score_date = _clean_date(row.get("date") or row.get("score_date"))
        if not score_date:
            continue
        candidate = (score_date, epss, percentile)
        if cve_id not in best or candidate > best[cve_id]:
            best[cve_id] = candidate
    cur = conn.cursor()
    for cve_id in sorted(best):
        score_date, epss, percentile = best[cve_id]
        cur.execute(
            "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile, score_date) "
            "VALUES (?, ?, ?, ?)", (cve_id, epss, percentile, score_date))
    return len(best)


def _parse_epss_payload(raw: Any) -> List[Dict[str, Any]]:
    """Normalize EPSS feed payloads: API dict, bare list, or CSV text."""
    if isinstance(raw, dict):
        for key in ("data", "scores", "epss", "results"):
            if isinstance(raw.get(key), list):
                return raw[key]
        return []
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str):
        rows = []
        for line in raw.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4 and _CVE_ID_RE.fullmatch(parts[0]):
                rows.append({"cve": parts[0], "epss": parts[1],
                             "percentile": parts[2], "date": parts[3]})
        return rows
    return []


def ingest_h1_delta(conn: sqlite3.Connection, reports: List[Dict[str, Any]]) -> int:
    """Ingest new or updated HackerOne disclosures into h1_disclosures and FTS search index."""
    cur = conn.cursor()
    count = 0
    for r in reports:
        report_id = str(r.get("id") or "").strip()
        if not report_id:
            continue

        program = (r.get("program") or "").strip()
        title = (r.get("title") or "").strip()
        link = (r.get("link") or "").strip()
        try:
            upvotes = int(float(r.get("upvotes") or 0))
        except (ValueError, TypeError):
            upvotes = 0
        try:
            bounty = float(r.get("bounty") or 0.0)
        except (ValueError, TypeError):
            bounty = 0.0
        vuln_type = (r.get("vuln_type") or "").strip()
        cwe = (r.get("cwe") or _classify_cwe(vuln_type, title)).strip()

        tech_stack_raw = r.get("tech_stack", [])
        if isinstance(tech_stack_raw, str):
            try:
                tech_stack = json.loads(tech_stack_raw)
            except Exception:
                tech_stack = _classify_tech(f"{program} {title} {vuln_type}")
        else:
            tech_stack = list(tech_stack_raw) if tech_stack_raw else _classify_tech(f"{program} {title} {vuln_type}")

        cur.execute("""
            INSERT OR REPLACE INTO h1_disclosures
            (id, program, title, link, upvotes, bounty, vuln_type, cwe, tech_stack)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (report_id, program, title, link, upvotes, bounty, vuln_type, cwe, json.dumps(tech_stack)))

        try:
            cur.execute("DELETE FROM intel_fts WHERE source = ? AND ref_id = ?", ("hackerone", report_id))
            cur.execute("""
                INSERT INTO intel_fts (source, ref_id, title, content, tech_stack, vuln_type, cwe)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                "hackerone",
                report_id,
                title,
                f"Program: {program} | Bounty: ${bounty:,.2f} | Vulnerability: {vuln_type}",
                " ".join(tech_stack),
                vuln_type,
                cwe,
            ))
        except sqlite3.OperationalError:
            pass
        count += 1
    return count


def ingest_nuclei_delta(conn: sqlite3.Connection, templates: List[Dict[str, Any]]) -> int:
    """Ingest new or updated Nuclei templates into nuclei_templates and FTS search index."""
    cur = conn.cursor()
    count = 0
    for t in templates:
        t_id = (t.get("id") or "").strip()
        if not t_id:
            continue

        name = (t.get("name") or "").strip()
        severity = (t.get("severity") or "info").strip().lower()
        description = (t.get("description") or "").strip()
        tags = (t.get("tags") or "").strip()
        cwe = (t.get("cwe") or "CWE-200").strip()
        cvss = (t.get("cvss") or "").strip()
        method = (t.get("method") or "GET").strip().upper()
        path = (t.get("path") or "").strip()
        matcher = (t.get("matcher") or "").strip()
        try:
            status = int(t.get("status") or 200)
        except (ValueError, TypeError):
            status = 200
        file_path = (t.get("file_path") or "").strip()

        tech_stack_raw = t.get("tech_stack", [])
        if isinstance(tech_stack_raw, str):
            try:
                tech_stack = json.loads(tech_stack_raw)
            except Exception:
                tech_stack = _classify_tech(f"{name} {tags} {path}")
        else:
            tech_stack = list(tech_stack_raw) if tech_stack_raw else _classify_tech(f"{name} {tags} {path}")

        cur.execute("""
            INSERT OR REPLACE INTO nuclei_templates
            (id, name, severity, description, tags, cwe, cvss, method, path, matcher, status, file_path, tech_stack)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (t_id, name, severity, description, tags, cwe, cvss, method, path, matcher, status, file_path, json.dumps(tech_stack)))

        try:
            cur.execute("DELETE FROM intel_fts WHERE source = ? AND ref_id = ?", ("nuclei", t_id))
            cur.execute("""
                INSERT INTO intel_fts (source, ref_id, title, content, tech_stack, vuln_type, cwe)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                "nuclei",
                t_id,
                f"Nuclei: {name}",
                f"ID: {t_id} | Path: {path} | Tags: {tags} | Description: {description}",
                " ".join(tech_stack),
                severity,
                cwe,
            ))
        except sqlite3.OperationalError:
            pass

        if (method == "GET" and path.startswith("{{BaseURL}}/")
                and matcher and len(matcher) >= 4 and "{" not in matcher
                and severity in ("critical", "high", "medium")):
            clean_path = path.replace("{{BaseURL}}", "").strip()
            if clean_path and "{" not in clean_path:
                canary_id = f"NUC-{t_id}"
                cat = "cves" if "cve" in t_id.lower() else "paths"
                cvss_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                bounty_ref = f"Nuclei Template ({t_id}) - Severity: {severity.upper()}"
                insight_text = description or f"Automated verification probe from Nuclei template {t_id}"
                remed_text = "Restrict unauthorized public access and apply vendor patches."
                cur.execute("""
                    INSERT OR REPLACE INTO scenarios
                    (id, title, tech_stack, category, cwe, cvss_vector, probe_method,
                     probe_path, probe_headers, probe_body, match_status, match_regex,
                     negative_regex, bounty_reference, author_insight, remediation)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    canary_id,
                    name[:120],
                    json.dumps(tech_stack),
                    cat,
                    cwe or "CWE-200",
                    cvss_vec,
                    "GET",
                    clean_path,
                    json.dumps({}),
                    "",
                    json.dumps([status]),
                    re.escape(matcher),
                    "",
                    bounty_ref,
                    insight_text,
                    remed_text,
                ))
                try:
                    cur.execute("DELETE FROM scenarios_fts WHERE id = ?", (canary_id,))
                    cur.execute("""
                        INSERT INTO scenarios_fts (id, title, tech_stack, bounty_reference, author_insight, remediation, cwe)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        canary_id,
                        name[:120],
                        " ".join(tech_stack),
                        bounty_ref,
                        insight_text,
                        remed_text,
                        cwe or "CWE-200",
                    ))
                except sqlite3.OperationalError:
                    pass
        count += 1
    return count


def _default_http_fetch(url: str, timeout: float = 5.0) -> Any:
    """Safely fetch and parse remote JSON payload with strict timeout."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "WebRipper-IntelUpdate/6.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        content = resp.read().decode("utf-8", errors="ignore")
        return json.loads(content)


def update_intel(
    db_path: Optional[Union[str, Path]] = None,
    offline: bool = False,
    version: Optional[str] = None,
    custom_fetcher: Optional[Callable[[str], Any]] = None,
    sources: Optional[List[str]] = None,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """
    Execute intelligence database update.

    - If offline=True:
      Safely updates metadata, counts rows in all tables, and stamps database version.
    - If offline=False:
      Fetches delta updates for CISA KEV, HackerOne disclosures, and Nuclei templates
      using custom_fetcher (if provided) or HTTP fetch with safe offline fallback.
      Stamps updated version and per-table counts.
    """
    target_db = resolve_intel_db_path(db_path)
    target_db.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(target_db), timeout=15.0)
    try:
        ensure_intel_schema(conn)

        source_report: Dict[str, Any] = {}
        delta_counts: Dict[str, int] = {}

        if not offline:
            selected_sources = sources or ["cisa_kev", "hackerone", "nuclei", "epss"]

            def _invoke_fetch(url: str) -> Any:
                if custom_fetcher is None:
                    return _default_http_fetch(url, timeout=timeout)
                try:
                    sig = inspect.signature(custom_fetcher)
                    if "timeout" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        return custom_fetcher(url, timeout=timeout)
                except (TypeError, ValueError):
                    pass
                return custom_fetcher(url)

            # 1. Update CISA KEV
            if "cisa_kev" in selected_sources:
                try:
                    raw_data = _invoke_fetch(CISA_KEV_FEED_URL)
                    if isinstance(raw_data, dict):
                        vulns = raw_data.get("vulnerabilities", [])
                    elif isinstance(raw_data, list):
                        vulns = raw_data
                    else:
                        vulns = []

                    if not vulns:
                        raise ValueError("empty CISA KEV payload")
                    removed = 0
                    with conn:
                        added = ingest_cisa_kev_delta(conn, vulns)
                        if len(vulns) >= _FULL_SNAPSHOT_MIN_ROWS:
                            # Full catalog snapshot: entries CISA removed
                            # must not linger in the DB or FTS index.
                            keep = {
                                str(v.get("cveID") or v.get("cve_id") or "")
                                .strip().upper()
                                for v in vulns if isinstance(v, dict)}
                            keep = {c for c in keep if _CVE_ID_RE.fullmatch(c)}
                            stale_ids = [r[0] for r in conn.execute(
                                "SELECT cve_id FROM cisa_kev") if r[0] not in keep]
                            for cve_id in stale_ids:
                                conn.execute(
                                    "DELETE FROM cisa_kev WHERE cve_id = ?",
                                    (cve_id,))
                                try:
                                    conn.execute(
                                        "DELETE FROM intel_fts WHERE source = ? "
                                        "AND ref_id = ?", ("cisa_kev", cve_id))
                                except sqlite3.OperationalError:
                                    pass
                            removed = len(stale_ids)
                    delta_counts["cisa_kev"] = added
                    source_report["cisa_kev"] = {
                        "status": "updated", "records_processed": added,
                        "removed_stale": removed}
                    # Keep the bundled JSON snapshot in sync with the DB
                    # (offline fallback + freshness header). A write
                    # failure does not fail the DB refresh, but is
                    # recorded and surfaced by `intel verify` drift.
                    try:
                        source_report["cisa_kev"]["snapshot"] = \
                            _write_kev_snapshot(target_db, raw_data, vulns)
                    except OSError as exc:
                        source_report["cisa_kev"]["snapshot"] = {
                            "status": "write_failed", "error": str(exc)}
                except Exception as e:
                    source_report["cisa_kev"] = {"status": "offline_fallback", "error": str(e), "records_processed": 0}

            # 2. Update HackerOne Disclosures
            if "hackerone" in selected_sources:
                try:
                    raw_data = _invoke_fetch(HACKERONE_FEED_URL)
                    if isinstance(raw_data, dict):
                        reports = raw_data.get("reports", [])
                    elif isinstance(raw_data, list):
                        reports = raw_data
                    else:
                        reports = []

                    with conn:
                        added = ingest_h1_delta(conn, reports)
                    delta_counts["h1_disclosures"] = added
                    source_report["hackerone"] = {"status": "updated", "records_processed": added}
                except Exception as e:
                    source_report["hackerone"] = {"status": "offline_fallback", "error": str(e), "records_processed": 0}

            # 3. Update Nuclei Community Templates
            if "nuclei" in selected_sources:
                try:
                    raw_data = _invoke_fetch(NUCLEI_FEED_URL)
                    if isinstance(raw_data, dict):
                        templates = raw_data.get("templates", [])
                    elif isinstance(raw_data, list):
                        templates = raw_data
                    else:
                        templates = []

                    with conn:
                        added = ingest_nuclei_delta(conn, templates)
                    delta_counts["nuclei_templates"] = added
                    source_report["nuclei"] = {"status": "updated", "records_processed": added}
                except Exception as e:
                    source_report["nuclei"] = {"status": "offline_fallback", "error": str(e), "records_processed": 0}

            # 4. Update FIRST EPSS scores (prioritization enrichment)
            if "epss" in selected_sources:
                try:
                    rows = _parse_epss_payload(_invoke_fetch(EPSS_FEED_URL))
                    if not rows:
                        raise ValueError("empty EPSS payload")
                    pruned = 0
                    with conn:
                        added = ingest_epss_delta(conn, rows)
                        if len(rows) >= _FULL_SNAPSHOT_MIN_ROWS:
                            # Full daily snapshot: scores dated before the
                            # feed's latest date belong to CVEs that fell
                            # out of the feed; keeping them lets stale
                            # scores accumulate behind a fresh MAX(date).
                            feed_dates = sorted(
                                d for d in (_clean_date(
                                    r.get("date") or r.get("score_date"))
                                    for r in rows if isinstance(r, dict)) if d)
                            if feed_dates:
                                pruned = conn.execute(
                                    "DELETE FROM epss_scores "
                                    "WHERE score_date < ?",
                                    (feed_dates[-1],)).rowcount
                    delta_counts["epss_scores"] = added
                    source_report["epss"] = {
                        "status": "updated", "records_processed": added,
                        "pruned_stale": pruned}
                except Exception as e:
                    source_report["epss"] = {"status": "offline_fallback", "error": str(e), "records_processed": 0}

        # Determine overall source status
        if offline:
            overall_status = "offline_sync"
        elif any(s.get("status") == "updated" for s in source_report.values()):
            overall_status = "live_updated"
        else:
            overall_status = "fallback_offline"

        details = {
            "offline_mode": offline,
            "sources": source_report,
            "delta_counts": delta_counts,
        }

        # Stamp version and per-table record counts. data_as_of only
        # advances when the KEV catalog itself was actually refreshed;
        # offline/fallback/partial updates preserve the previous value.
        kev_refreshed = source_report.get("cisa_kev", {}).get("status") == "updated"
        meta = stamp_intel_version(
            conn=conn,
            version=version,
            source_status=overall_status,
            details=details,
            data_as_of=None if kev_refreshed else "",
        )

        # Reclaim freelist pages from replace/prune churn so the bundled
        # DB does not grow on every refresh. Best-effort maintenance.
        try:
            conn.execute("VACUUM")
        except sqlite3.Error:
            pass

        return {
            "status": "success",
            "offline_mode": offline,
            "version": meta["version"],
            "updated_at": meta["updated_at"],
            "data_as_of": meta.get("data_as_of"),
            "table_counts": meta["table_counts"],
            "total_records": meta["total_records"],
            "deltas": delta_counts,
            "sources": source_report,
            "database_path": str(target_db),
        }
    finally:
        conn.close()


_REQUIRED_COLUMNS = {
    "scenarios": {"id", "title", "tech_stack", "category", "cwe"},
    "h1_disclosures": {"id", "program", "title"},
    "cisa_kev": {"cve_id", "vendor", "product", "date_added"},
    "takeovers": {"service", "cnames", "fingerprint"},
    "nuclei_templates": {"id", "name", "severity"},
    "portswigger_research": {"id", "title"},
    "intel_version": {"version", "updated_at", "table_counts", "source_status"},
    "intel_metadata": {"key", "value"},
    "epss_scores": {"cve_id", "epss", "percentile", "score_date"},
}
_FTS_SOURCE_TABLES = {
    "cisa_kev": "cisa_kev", "hackerone": "h1_disclosures",
    "nuclei": "nuclei_templates", "portswigger": "portswigger_research",
    "takeover": "takeovers",
}


def verify_intel_db(
    db_path: Optional[Union[str, Path]] = None,
    max_age_days: int = 14,
    now: Optional[datetime] = None,
    deep: bool = False,
) -> Dict[str, Any]:
    """Offline integrity check of the local intel DB (read-only, no network).

    Checks SQLite integrity, required tables/columns, row-level sanity
    (CVE IDs, dates, EPSS ranges, scenario JSON), FTS-vs-base drift,
    metadata count drift and freshness. ``ok`` is False only on
    error-severity issues; legacy DBs without EPSS warn instead.
    """
    resolved = resolve_intel_db_path(db_path)
    issues: List[Dict[str, str]] = []

    def issue(severity: str, check: str, message: str) -> None:
        issues.append({"severity": severity, "check": check, "message": message})

    freshness = check_intel_freshness(db_path=resolved, max_age_days=max_age_days, now=now)
    result: Dict[str, Any] = {
        "ok": False, "database_path": str(resolved), "deep": deep,
        "counts": {}, "issues": issues, "freshness": freshness,
    }
    if not resolved.is_file():
        issue("error", "missing_database", f"intel DB not found: {resolved}")
        return result
    try:
        conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=10.0)
    except sqlite3.Error as exc:
        issue("error", "open_failed", str(exc))
        return result
    try:
        try:
            pragma = "integrity_check" if deep else "quick_check"
            rows = [r[0] for r in conn.execute(f"PRAGMA {pragma}").fetchall()]
            if rows != ["ok"]:
                issue("error", "integrity_check", "; ".join(rows[:5]))
        except sqlite3.Error as exc:
            issue("error", "integrity_check", f"unreadable database: {exc}")
            return result

        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for table, required in _REQUIRED_COLUMNS.items():
            if table not in tables:
                if table == "epss_scores":
                    issue("warning", "epss_missing",
                          "no epss_scores table (legacy DB); EPSS prioritization unavailable")
                else:
                    issue("error", "missing_table", f"required table missing: {table}")
                continue
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            missing = sorted(required - cols)
            if missing:
                issue("error", "missing_column", f"{table} missing columns: {missing}")
            if table == "cisa_kev" and not {"due_date", "ransomware"} <= cols:
                issue("warning", "kev_columns_missing",
                      "cisa_kev lacks due_date/ransomware (legacy DB)")

        counts = {}
        for table in CORE_TABLES:
            if table in tables:
                try:
                    counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                except sqlite3.Error as exc:
                    issue("error", "count_failed", f"{table}: {exc}")
        result["counts"] = counts

        # Metadata count drift (warning: manual ingest without a stamp)
        meta = get_intel_metadata(resolved)
        for table, recorded in (meta.get("table_counts") or {}).items():
            if table in counts and counts[table] != recorded:
                issue("warning", "count_drift",
                      f"{table}: metadata records {recorded}, actual {counts[table]}")

        # Bundled KEV JSON snapshot drift (warning: DB refreshed without
        # resyncing data/cisa_kev.json, so the offline fallback and the
        # freshness fallback header lag the DB).
        snapshot = kev_snapshot_path(resolved)
        if snapshot.is_file() and "cisa_kev" in counts:
            header = _read_kev_snapshot_header(snapshot)
            if header["count"] is not None and header["count"] != counts["cisa_kev"]:
                issue("warning", "kev_json_drift",
                      f"cisa_kev.json snapshot records {header['count']} KEV "
                      f"entries (catalog {header['catalog_version'] or '?'}) but "
                      f"the DB holds {counts['cisa_kev']}; run "
                      "'py -m app.main intel update' to resync the snapshot")

        ref_now = now or datetime.now(timezone.utc)
        if "cisa_kev" in tables:
            bad = conn.execute(
                "SELECT COUNT(*) FROM cisa_kev WHERE vendor='' OR product=''").fetchone()[0]
            invalid = future = 0
            for cve_id, date_added in conn.execute("SELECT cve_id, date_added FROM cisa_kev"):
                if not _CVE_ID_RE.fullmatch(str(cve_id or "")):
                    invalid += 1
                cleaned = _clean_date(date_added)
                if date_added and not cleaned:
                    invalid += 1
                elif cleaned and cleaned > (ref_now.date().isoformat()):
                    # allow one day of timezone slack via string compare on +1d
                    from datetime import timedelta as _td
                    if cleaned > (ref_now.date() + _td(days=1)).isoformat():
                        future += 1
            if bad or invalid or future:
                issue("error", "kev_rows",
                      f"cisa_kev: {bad} empty vendor/product, {invalid} invalid cve/date, "
                      f"{future} future-dated")
        if "epss_scores" in tables:
            bad = 0
            for cve_id, epss, percentile, score_date in conn.execute(
                    "SELECT cve_id, epss, percentile, score_date FROM epss_scores"):
                try:
                    ok_row = (bool(_CVE_ID_RE.fullmatch(str(cve_id or "")))
                              and 0.0 <= float(epss) <= 1.0
                              and 0.0 <= float(percentile) <= 1.0
                              and bool(_clean_date(score_date)))
                except (TypeError, ValueError):
                    ok_row = False
                if not ok_row:
                    bad += 1
            if bad:
                issue("error", "epss_range", f"epss_scores: {bad} invalid row(s)")
        if "scenarios" in tables:
            bad = 0
            for tech_stack, headers, statuses in conn.execute(
                    "SELECT tech_stack, probe_headers, match_status FROM scenarios"):
                for value in (tech_stack, headers, statuses):
                    try:
                        json.loads(value)
                    except (ValueError, TypeError):
                        bad += 1
            if bad:
                issue("error", "scenario_json", f"scenarios: {bad} invalid JSON field(s)")

        # FTS drift: indexed rows must match base tables per source
        if "intel_fts" in tables:
            try:
                fts_counts = dict(conn.execute(
                    "SELECT source, COUNT(*) FROM intel_fts GROUP BY source").fetchall())
                for source, table in _FTS_SOURCE_TABLES.items():
                    if table in counts and fts_counts.get(source, 0) != counts[table]:
                        issue("error", "fts_drift",
                              f"intel_fts[{source}]={fts_counts.get(source, 0)} "
                              f"but {table}={counts[table]}")
            except sqlite3.Error as exc:
                issue("error", "fts_drift", f"intel_fts unreadable: {exc}")
        else:
            issue("warning", "fts_missing", "intel_fts table missing; unified search degraded")
        if "scenarios_fts" in tables and "scenarios" in counts:
            try:
                fts_n = conn.execute("SELECT COUNT(*) FROM scenarios_fts").fetchone()[0]
                if fts_n != counts["scenarios"]:
                    issue("error", "fts_drift",
                          f"scenarios_fts={fts_n} but scenarios={counts['scenarios']}")
            except sqlite3.Error as exc:
                issue("error", "fts_drift", f"scenarios_fts unreadable: {exc}")
    finally:
        conn.close()

    if freshness.get("stale"):
        issue("warning", "stale_intel", freshness.get("warning") or "intel data is stale")
    result["ok"] = not any(i["severity"] == "error" for i in issues)
    return result


def run_intel_update(
    db_path: Optional[Union[str, Path]] = None,
    offline: bool = False,
    version: Optional[str] = None,
    custom_fetcher: Optional[Callable[[str], Any]] = None,
    sources: Optional[List[str]] = None,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Alias wrapper for update_intel() invoked by CLI `intel update`."""
    return update_intel(
        db_path=db_path,
        offline=offline,
        version=version,
        custom_fetcher=custom_fetcher,
        sources=sources,
        timeout=timeout,
    )


def main_update_cli(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for `webripper intel update`."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="webripper intel update",
        description="Update WebRipper security intelligence database (CISA KEV, HackerOne, Nuclei).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Rebuild metadata and stamp versions offline without network requests",
    )
    parser.add_argument(
        "--db",
        type=str,
        default=None,
        help="Custom path to intel.db SQLite database",
    )
    parser.add_argument(
        "--version-tag",
        type=str,
        default=None,
        help="Custom version tag to stamp into database",
    )
    args = parser.parse_args(argv)

    print(f"[*] Executing WebRipper intelligence update (mode: {'offline' if args.offline else 'live'})...")
    result = update_intel(
        db_path=args.db,
        offline=args.offline,
        version=args.version_tag,
    )

    print(f"[+] Intelligence Database Updated: Version {result['version']}")
    print(f"    Timestamp: {result['updated_at']}")
    for name, report in (result.get("sources") or {}).items():
        line = (f"    Source {name}: {report.get('status')} "
                f"({report.get('records_processed', 0):,} records)")
        if report.get("error"):
            line += f" — {report['error']}"
        snapshot = report.get("snapshot") or {}
        if snapshot.get("status") == "written":
            line += (f"; cisa_kev.json snapshot synced "
                     f"({snapshot.get('count', 0):,} entries, "
                     f"catalog {snapshot.get('catalog_version') or '?'})")
        elif snapshot.get("status") == "write_failed":
            line += f"; cisa_kev.json snapshot write failed — {snapshot.get('error')}"
        print(line)
    print("    Indexed Records by Dataset:")
    for tbl, count in result["table_counts"].items():
        print(f"      - {tbl}: {count:,}")
    print(f"    Total Security Artifacts: {result['total_records']:,}")

    return 0


if __name__ == "__main__":
    sys.exit(main_update_cli(sys.argv[1:]))
