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
import io
import json
import os
import re
import sqlite3
import sys
import urllib.request
import zipfile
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
# HackerOne public hacktivity GraphQL (unauthenticated, read-only POST;
# newest disclosed reports first). The previous raw.githubusercontent.com
# "webripper/intel-feed" URLs pointed at a repository that does not exist
# (404), so those sources could never refresh.
HACKERONE_FEED_URL = "https://hackerone.com/graphql"
# ProjectDiscovery's official nuclei-templates archive (full snapshot of
# YAML templates, parsed locally into the bundled catalog schema).
NUCLEI_FEED_URL = ("https://codeload.github.com/projectdiscovery/"
                   "nuclei-templates/zip/refs/heads/main")
# FIRST EPSS API (refresh-time only; scans/reports never fetch it).
# The API caps `limit` at 10,000 and defaults to CVE-ID order, so an
# unsorted oversized limit silently stored an arbitrary first page
# (min EPSS ~0.0005). Sort descending so the stored page is the
# highest-EPSS 10,000 scores, which is what prioritization needs.
EPSS_FEED_URL = "https://api.first.org/data/v1/epss?limit=10000&sort=-epss"

# Per-source fetch timeouts (seconds) when the caller does not pin one.
# The old flat 5s default timed out on multi-MB feeds (KEV catalog,
# nuclei archive) on slow links and masked real errors as fallbacks.
_SOURCE_TIMEOUTS = {
    "cisa_kev": 30.0,
    "hackerone": 20.0,   # per hacktivity page
    "nuclei": 90.0,      # full template archive download
    "epss": 30.0,
}
# Download caps: a feed larger than this is treated as a fetch failure
# (offline fallback), never partially ingested.
_MAX_JSON_FEED_BYTES = 32 * 1024 * 1024
_MAX_NUCLEI_ARCHIVE_BYTES = 96 * 1024 * 1024
_MAX_NUCLEI_TEMPLATE_BYTES = 1024 * 1024
_MAX_NUCLEI_TOTAL_BYTES = 256 * 1024 * 1024
_MAX_NUCLEI_ENTRIES = 30000
# A nuclei archive with at least this many parsed templates and zero
# parse failures is a full snapshot: templates upstream removed are
# pruned. Smaller/partial payloads are deltas and never prune.
_NUCLEI_FULL_SNAPSHOT_MIN_ROWS = 1000
# Hacktivity delta window: newest disclosed reports per refresh.
_H1_PAGE_SIZE = 100
_H1_MAX_PAGES = 20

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


def _fts_delete_many(conn: sqlite3.Connection, source: str,
                     ref_ids: List[str]) -> None:
    """Delete intel_fts rows for many refs in chunked scans.

    ``source``/``ref_id`` are UNINDEXED FTS5 columns, so a per-row
    DELETE scans the whole index; ingesting a full nuclei archive
    (12k templates) that way took minutes. Chunked IN deletes scan
    once per chunk instead. Missing FTS table is tolerated (legacy DB).
    """
    ids = [ref_id for ref_id in dict.fromkeys(ref_ids) if ref_id]
    try:
        for start in range(0, len(ids), 400):
            chunk = ids[start:start + 400]
            placeholders = ",".join("?" * len(chunk))
            conn.execute(
                f"DELETE FROM intel_fts WHERE source = ? "
                f"AND ref_id IN ({placeholders})", (source, *chunk))
    except sqlite3.OperationalError:
        pass


def _scenarios_fts_delete_many(conn: sqlite3.Connection,
                               canary_ids: List[str]) -> None:
    ids = [cid for cid in dict.fromkeys(canary_ids) if cid]
    try:
        for start in range(0, len(ids), 400):
            chunk = ids[start:start + 400]
            placeholders = ",".join("?" * len(chunk))
            conn.execute(
                f"DELETE FROM scenarios_fts WHERE id IN ({placeholders})",
                tuple(chunk))
    except sqlite3.OperationalError:
        pass


def ingest_cisa_kev_delta(conn: sqlite3.Connection, vulnerabilities: List[Dict[str, Any]]) -> int:
    """Ingest CISA KEV entries into cisa_kev and FTS index.

    Rows with a malformed CVE ID are skipped and duplicates within the
    payload counted once, so a corrupt feed cannot poison prioritization.
    ``dueDate`` / ``knownRansomwareCampaignUse`` are preserved.
    """
    ensure_intel_schema(conn)
    _fts_delete_many(conn, "cisa_kev", [
        str(v.get("cveID") or v.get("cve_id") or "").strip().upper()
        for v in vulnerabilities or [] if isinstance(v, dict)])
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
    _fts_delete_many(conn, "hackerone", [
        str(r.get("id") or "").strip()
        for r in reports or [] if isinstance(r, dict)])
    cur = conn.cursor()
    count = 0
    seen = set()
    for r in reports or []:
        if not isinstance(r, dict):
            continue
        report_id = str(r.get("id") or "").strip()
        if not report_id or report_id in seen:
            continue
        seen.add(report_id)

        program = str(r.get("program") or "").strip()
        title = str(r.get("title") or "").strip()
        link = str(r.get("link") or "").strip()
        try:
            upvotes = int(float(r.get("upvotes") or 0))
        except (ValueError, TypeError):
            upvotes = 0
        try:
            bounty = float(str(r.get("bounty") or 0.0).replace("$", "").replace(",", ""))
        except (ValueError, TypeError):
            bounty = 0.0
        vuln_type = str(r.get("vuln_type") or "").strip()
        cwe = str(r.get("cwe") or _classify_cwe(vuln_type, title)).strip()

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


def _nuclei_canary_eligible(template: Dict[str, Any]) -> bool:
    """Whether a catalog template becomes a scenario canary probe.

    GET with a clean {{BaseURL}} path and a non-trivial literal matcher,
    medium severity or above (same gate the bundled builder used).
    """
    path = str(template.get("path") or "")
    matcher = str(template.get("matcher") or "")
    return (
        str(template.get("method") or "GET").upper() == "GET"
        and path.startswith("{{BaseURL}}/")
        and len(matcher) >= 4 and "{" not in matcher
        and "{" not in path[len("{{BaseURL}}"):]
        and str(template.get("severity") or "").lower()
        in ("critical", "high", "medium"))


def ingest_nuclei_delta(conn: sqlite3.Connection, templates: List[Dict[str, Any]]) -> int:
    """Ingest new or updated Nuclei templates into nuclei_templates and FTS search index."""
    _fts_delete_many(conn, "nuclei", [
        str(t.get("id") or "").strip()
        for t in templates or [] if isinstance(t, dict)])
    # Only canaries that will be re-inserted below: deleting FTS rows
    # for now-ineligible templates would orphan their scenario rows
    # (scenarios/scenarios_fts drift, caught by intel verify --deep).
    _scenarios_fts_delete_many(conn, [
        f"NUC-{str(t.get('id') or '').strip()}"
        for t in templates or []
        if isinstance(t, dict) and _nuclei_canary_eligible(t)])
    cur = conn.cursor()
    count = 0
    seen = set()
    for t in templates or []:
        if not isinstance(t, dict):
            continue
        t_id = str(t.get("id") or "").strip()
        if not t_id or t_id in seen:
            continue
        seen.add(t_id)

        name = str(t.get("name") or "").strip()
        severity = str(t.get("severity") or "info").strip().lower()
        description = str(t.get("description") or "").strip()
        tags_raw = t.get("tags") or ""
        tags = (",".join(str(x).strip() for x in tags_raw if str(x).strip())
                if isinstance(tags_raw, (list, tuple))
                else str(tags_raw).strip())
        cwe = str(t.get("cwe") or "CWE-200").strip()
        cvss = str(t.get("cvss") or "").strip()
        method = str(t.get("method") or "GET").strip().upper()
        path = str(t.get("path") or "").strip()
        matcher = str(t.get("matcher") or "").strip()
        try:
            status = int(t.get("status") or 200)
        except (ValueError, TypeError):
            status = 200
        file_path = str(t.get("file_path") or "").strip()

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

        if _nuclei_canary_eligible(t):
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


def _read_capped(resp: Any, max_bytes: int, url: str) -> bytes:
    body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError(f"feed exceeds {max_bytes} byte cap: {url}")
    return body


def _default_http_fetch(url: str, timeout: float = 30.0) -> Any:
    """Fetch and parse a remote JSON payload with timeout and size cap."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "WebRipper-IntelUpdate/6.0",
                 "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        content = _read_capped(resp, _MAX_JSON_FEED_BYTES, url)
        return json.loads(content.decode("utf-8", errors="ignore"))


def _default_http_fetch_bytes(url: str, timeout: float,
                              max_bytes: int) -> bytes:
    """Fetch a binary feed (nuclei archive) with timeout and size cap."""
    req = urllib.request.Request(
        url, headers={"User-Agent": "WebRipper-IntelUpdate/6.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return _read_capped(resp, max_bytes, url)


def _default_http_post_json(url: str, payload: Dict[str, Any],
                            timeout: float) -> Any:
    """POST a JSON body and parse the JSON response (H1 GraphQL)."""
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"User-Agent": "WebRipper-IntelUpdate/6.0",
                 "Content-Type": "application/json",
                 "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        content = _read_capped(resp, _MAX_JSON_FEED_BYTES, url)
        return json.loads(content.decode("utf-8", errors="ignore"))


def _as_text(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _first_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _as_text(item)
            if text:
                return text
        return ""
    return _as_text(value)


# --- HackerOne hacktivity feed -------------------------------------------
# Public, unauthenticated, read-only GraphQL search behind
# hackerone.com/hacktivity. Only disclosed-report metadata is requested
# (title/program/weakness/votes/bounty); no credentials are ever sent.
_H1_HACKTIVITY_QUERY = """
query HacktivitySearchQuery($queryString: String!, $from: Int, $size: Int,
                            $sort: SortInput!) {
  search(index: CompleteHacktivityReportIndex, query_string: $queryString,
         from: $from, size: $size, sort: $sort) {
    total_count
    nodes {
      ... on HacktivityDocument {
        cwe
        votes
        total_awarded_amount
        team { handle name }
        report { title url disclosed_at }
      }
    }
  }
}
"""


def _h1_node_to_report(node: Any) -> Optional[Dict[str, Any]]:
    """Map one hacktivity GraphQL node to the h1_disclosures schema.

    IDs use the bundled ``H1-<report id>`` form so refreshed rows replace
    bundled rows instead of duplicating them.
    """
    if not isinstance(node, dict):
        return None
    report = node.get("report") or {}
    if not isinstance(report, dict):
        return None
    url = _as_text(report.get("url"))
    title = _as_text(report.get("title"))
    match = re.search(r"/reports/(\d+)", url)
    if not match or not title:
        return None
    team = node.get("team") or {}
    if not isinstance(team, dict):
        team = {}
    cwe_raw = _as_text(node.get("cwe"))
    cwe_match = re.search(r"CWE-\d+", cwe_raw, re.IGNORECASE)
    vuln_type = re.sub(r"^CWE-\d+\s*[:\-]?\s*", "", cwe_raw,
                       flags=re.IGNORECASE).strip() or "Generic"
    return {
        "id": f"H1-{match.group(1)}",
        "program": _as_text(team.get("name")) or _as_text(team.get("handle")),
        "title": title,
        "link": url,
        "upvotes": node.get("votes") or 0,
        "bounty": node.get("total_awarded_amount") or 0,
        "vuln_type": vuln_type,
        "cwe": cwe_match.group(0).upper() if cwe_match else "",
    }


def _parse_h1_payload(raw: Any) -> List[Dict[str, Any]]:
    """Normalize H1 payloads: GraphQL response, or legacy report lists."""
    nodes: Any = None
    if isinstance(raw, dict):
        if isinstance(raw.get("reports"), list):
            return [r for r in raw["reports"] if isinstance(r, dict)]
        search = ((raw.get("data") or {}).get("search")
                  if isinstance(raw.get("data"), dict) else None)
        if isinstance(search, dict):
            nodes = search.get("nodes")
        elif isinstance(raw.get("search"), dict):
            nodes = raw["search"].get("nodes")
        elif isinstance(raw.get("nodes"), list):
            nodes = raw["nodes"]
    elif isinstance(raw, list):
        nodes = raw
    if not isinstance(nodes, list):
        return []
    reports = []
    for node in nodes:
        if isinstance(node, dict) and isinstance(node.get("report"), dict):
            mapped = _h1_node_to_report(node)
            if mapped:
                reports.append(mapped)
        elif isinstance(node, dict):
            reports.append(node)  # legacy flat report row
    return reports


def _fetch_h1_reports(timeout: float) -> List[Dict[str, Any]]:
    """Fetch the newest disclosed H1 reports, page by page (delta)."""
    reports: List[Dict[str, Any]] = []
    seen = set()
    for page in range(_H1_MAX_PAGES):
        payload = {
            "operationName": "HacktivitySearchQuery",
            "query": _H1_HACKTIVITY_QUERY,
            "variables": {
                "queryString": "disclosed:true",
                "from": page * _H1_PAGE_SIZE,
                "size": _H1_PAGE_SIZE,
                "sort": {"field": "latest_disclosable_activity_at",
                         "direction": "DESC"},
            },
        }
        raw = _default_http_post_json(HACKERONE_FEED_URL, payload,
                                      timeout=timeout)
        if isinstance(raw, dict) and raw.get("errors") and not raw.get("data"):
            raise ValueError(
                f"HackerOne GraphQL errors: {str(raw['errors'])[:200]}")
        batch = _parse_h1_payload(raw)
        if not batch:
            if page == 0:
                raise ValueError("empty HackerOne hacktivity payload")
            break
        new = [r for r in batch
               if _as_text(r.get("id")) not in seen]
        for report in new:
            seen.add(_as_text(report.get("id")))
        reports.extend(new)
        if len(batch) < _H1_PAGE_SIZE or not new:
            break
    return reports


# --- Nuclei templates archive --------------------------------------------

def _nuclei_template_from_yaml(doc: Any,
                               file_path: str) -> Optional[Dict[str, Any]]:
    """Map one parsed nuclei YAML template to the catalog schema."""
    if not isinstance(doc, dict):
        return None
    template_id = _as_text(doc.get("id"))
    info = doc.get("info") or {}
    if not template_id or not isinstance(info, dict):
        return None
    name = _as_text(info.get("name"))
    if not name:
        return None
    classification = info.get("classification") or {}
    if not isinstance(classification, dict):
        classification = {}
    cwe_raw = _first_text(classification.get("cwe-id")
                          or classification.get("cwe_id"))
    cwe_match = re.search(r"CWE-\d+", cwe_raw, re.IGNORECASE)
    if cwe_match:
        cwe = cwe_match.group(0).upper()
    elif cwe_raw.isdigit():
        cwe = f"CWE-{cwe_raw}"
    else:
        cwe = ""
    cvss = (_as_text(classification.get("cvss-metrics"))
            or _as_text(classification.get("cvss-score")))

    method, path, matcher, status = "GET", "", "", 200
    requests = doc.get("http") or doc.get("requests") or []
    if isinstance(requests, dict):
        requests = [requests]
    if isinstance(requests, list):
        for request in requests:
            if not isinstance(request, dict):
                continue
            raw_request = _first_text(request.get("raw"))
            if raw_request:
                first_line = raw_request.splitlines()[0].split()
                if len(first_line) >= 2:
                    method = first_line[0].upper()
                    path = first_line[1]
            else:
                method = (_as_text(request.get("method")) or "GET").upper()
                path = _first_text(request.get("path"))
            matchers = request.get("matchers") or []
            if isinstance(matchers, list):
                for entry in matchers:
                    if not isinstance(entry, dict):
                        continue
                    matcher_type = _as_text(entry.get("type")).lower()
                    if matcher_type == "word" and not matcher:
                        matcher = _first_text(entry.get("words"))
                    elif matcher_type == "regex" and not matcher:
                        matcher = _first_text(entry.get("regex"))
                    elif matcher_type == "status":
                        status_text = _first_text(entry.get("status"))
                        if status_text.isdigit():
                            status = int(status_text)
            break  # first request defines the catalog probe shape
    if path.startswith("/"):
        path = "{{BaseURL}}" + path
    tags_raw = info.get("tags") or ""
    tags = (",".join(_as_text(t) for t in tags_raw if _as_text(t))
            if isinstance(tags_raw, (list, tuple)) else _as_text(tags_raw))
    return {
        "id": template_id,
        "name": name,
        "severity": (_as_text(info.get("severity")) or "info").lower(),
        "description": _as_text(info.get("description"))[:2000],
        "tags": tags,
        "cwe": cwe,
        "cvss": cvss,
        "method": method,
        "path": path,
        "matcher": matcher,
        "status": status,
        "file_path": file_path,
    }


def _nuclei_template_fallback(text: str,
                              file_path: str) -> Optional[Dict[str, Any]]:
    """Catalog row from a template header when full YAML parsing fails.

    The safe YAML subset parser rejects a handful of upstream templates
    (deep sequence indentation, >2MB files, ...). Their id/info header
    is still plain ``key: value`` lines, enough for search intel; with
    no path/matcher they never become canary probes. Returns None when
    the file has no template header (non-template YAML).
    """
    head = text[:65536].lstrip("\ufeff")
    id_match = re.search(r"^id:\s*(\S+)\s*$", head, re.MULTILINE)
    if not id_match:
        return None
    info_match = re.search(r"^info:\s*$", head, re.MULTILINE)
    scope = head[info_match.end():] if info_match else head

    def _field(name: str) -> str:
        match = re.search(rf"^\s{{2}}{name}:\s*(.+?)\s*$", scope,
                          re.MULTILINE)
        if not match:
            return ""
        value = match.group(1).strip().strip("'\"")
        return "" if value in ("|", ">", "|-", ">-") else value

    name = _field("name")
    if not name:
        return None
    severity = _field("severity").lower()
    if severity not in ("critical", "high", "medium", "low", "info",
                        "unknown"):
        severity = "info"
    cwe_match = re.search(r"cwe-id:\s*(CWE-\d+)", scope, re.IGNORECASE)
    cvss_match = re.search(r"cvss-score:\s*([0-9.]+)", scope)
    return {
        "id": id_match.group(1).strip("'\""),
        "name": name[:300],
        "severity": severity,
        "description": _field("description")[:2000],
        "tags": _field("tags"),
        "cwe": cwe_match.group(1).upper() if cwe_match else "",
        "cvss": cvss_match.group(1) if cvss_match else "",
        "method": "GET", "path": "", "matcher": "", "status": 200,
        "file_path": file_path,
    }


def _templates_from_nuclei_archive(raw: bytes) -> Tuple[List[Dict[str, Any]],
                                                        Dict[str, Any]]:
    """Parse the nuclei-templates zip archive into catalog rows.

    Skips repo plumbing (``.github``/``helpers``/``profiles``), caps
    entry/file/total sizes against zip bombs, and counts YAML parse
    failures instead of failing the whole refresh on one bad template.
    """
    from ..templates.yaml_loader import load_yaml

    stats: Dict[str, Any] = {"full_snapshot": True, "parse_failures": 0,
                             "parse_failure_paths": [],
                             "fallback_parsed": 0,
                             "skipped_non_template": 0,
                             "duplicates": 0, "entries": 0}
    if len(raw) > _MAX_NUCLEI_ARCHIVE_BYTES:
        raise ValueError(
            f"nuclei archive exceeds {_MAX_NUCLEI_ARCHIVE_BYTES} byte cap")
    templates: List[Dict[str, Any]] = []
    seen = set()
    total_bytes = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = [i for i in archive.infolist() if not i.is_dir()]
        if len(infos) > _MAX_NUCLEI_ENTRIES:
            raise ValueError(
                f"nuclei archive has {len(infos)} entries "
                f"(cap {_MAX_NUCLEI_ENTRIES})")
        for info in infos:
            parts = [p for p in info.filename.split("/") if p]
            if not parts or not parts[-1].lower().endswith((".yaml", ".yml")):
                continue
            # Strip the archive top folder (nuclei-templates-main/).
            rel_parts = parts[1:] if len(parts) > 1 else parts
            if (not rel_parts or rel_parts[0] in (".github", "helpers",
                                                  "profiles")
                    or rel_parts[0].startswith(".")):
                continue
            rel_path = "/".join(rel_parts)
            if ".." in rel_parts:
                stats["parse_failures"] += 1
                if len(stats["parse_failure_paths"]) < 10:
                    stats["parse_failure_paths"].append(rel_path)
                continue
            total_bytes += info.file_size
            if total_bytes > _MAX_NUCLEI_TOTAL_BYTES:
                raise ValueError("nuclei archive uncompressed size cap exceeded")
            stats["entries"] += 1
            template = None
            if info.file_size <= _MAX_NUCLEI_TEMPLATE_BYTES:
                text = archive.read(info).decode("utf-8-sig",
                                                  errors="ignore")
                try:
                    template = _nuclei_template_from_yaml(
                        load_yaml(text), rel_path)
                except Exception:
                    template = None
                if template is None:
                    # YAML-subset rejection or missing id/info: try the
                    # plain header; no header means non-template YAML
                    # (mapping/config files), which is skipped, not a
                    # parse failure.
                    template = _nuclei_template_fallback(text, rel_path)
                    if template is not None:
                        stats["fallback_parsed"] += 1
                    elif re.search(r"^id:\s*\S+", text[:65536],
                                   re.MULTILINE):
                        stats["parse_failures"] += 1
                        if len(stats["parse_failure_paths"]) < 10:
                            stats["parse_failure_paths"].append(rel_path)
                        continue
                    else:
                        stats["skipped_non_template"] += 1
                        continue
            else:
                # Oversized template (e.g. wordpress-plugin-detect):
                # header-only catalog row from the first chunk.
                with archive.open(info) as fh:
                    head = fh.read(65536).decode("utf-8-sig",
                                                  errors="ignore")
                template = _nuclei_template_fallback(head, rel_path)
                if template is None:
                    stats["parse_failures"] += 1
                    if len(stats["parse_failure_paths"]) < 10:
                        stats["parse_failure_paths"].append(rel_path)
                    continue
                stats["fallback_parsed"] += 1
            if template["id"] in seen:
                stats["duplicates"] += 1
                continue
            seen.add(template["id"])
            templates.append(template)
    return templates, stats


def _parse_nuclei_payload(raw: Any) -> Tuple[List[Dict[str, Any]],
                                              Dict[str, Any]]:
    """Normalize nuclei payloads: archive bytes, or legacy template lists."""
    if isinstance(raw, (bytes, bytearray)):
        return _templates_from_nuclei_archive(bytes(raw))
    if isinstance(raw, dict) and isinstance(raw.get("templates"), list):
        raw = raw["templates"]
    if isinstance(raw, list):
        return [t for t in raw if isinstance(t, dict)], {
            "full_snapshot": False, "parse_failures": 0,
            "duplicates": 0, "entries": len(raw)}
    return [], {"full_snapshot": False, "parse_failures": 0,
                "duplicates": 0, "entries": 0}



def update_intel(
    db_path: Optional[Union[str, Path]] = None,
    offline: bool = False,
    version: Optional[str] = None,
    custom_fetcher: Optional[Callable[[str], Any]] = None,
    sources: Optional[List[str]] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Execute intelligence database update.

    - If offline=True:
      Safely updates metadata, counts rows in all tables, and stamps database version.
    - If offline=False:
      Fetches CISA KEV, HackerOne hacktivity disclosures, the Nuclei
      templates archive, and FIRST EPSS top scores using custom_fetcher
      (if provided) or HTTP fetch with safe offline fallback per source.
      Stamps updated version and per-table counts. ``timeout=None``
      uses per-source timeouts (see _SOURCE_TIMEOUTS); an explicit
      timeout is applied to every source fetch.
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

            def _source_timeout(source: str) -> float:
                return timeout if timeout else _SOURCE_TIMEOUTS[source]

            def _invoke_fetch(url: str, source: str) -> Any:
                fetch_timeout = _source_timeout(source)
                if custom_fetcher is None:
                    return _default_http_fetch(url, timeout=fetch_timeout)
                try:
                    sig = inspect.signature(custom_fetcher)
                    if "timeout" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        return custom_fetcher(url, timeout=fetch_timeout)
                except (TypeError, ValueError):
                    pass
                return custom_fetcher(url)

            # 1. Update CISA KEV
            if "cisa_kev" in selected_sources:
                try:
                    raw_data = _invoke_fetch(CISA_KEV_FEED_URL, "cisa_kev")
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
                            _fts_delete_many(conn, "cisa_kev", stale_ids)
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

            # 2. Update HackerOne Disclosures (hacktivity delta)
            if "hackerone" in selected_sources:
                try:
                    if custom_fetcher is None:
                        reports = _fetch_h1_reports(
                            timeout=_source_timeout("hackerone"))
                    else:
                        reports = _parse_h1_payload(
                            _invoke_fetch(HACKERONE_FEED_URL, "hackerone"))
                    if not reports:
                        raise ValueError("empty HackerOne payload")
                    with conn:
                        added = ingest_h1_delta(conn, reports)
                    if not added:
                        raise ValueError("no valid HackerOne reports in payload")
                    delta_counts["h1_disclosures"] = added
                    source_report["hackerone"] = {"status": "updated", "records_processed": added}
                except Exception as e:
                    source_report["hackerone"] = {"status": "offline_fallback", "error": str(e), "records_processed": 0}

            # 3. Update Nuclei Community Templates (upstream archive)
            if "nuclei" in selected_sources:
                try:
                    if custom_fetcher is None:
                        raw_data = _default_http_fetch_bytes(
                            NUCLEI_FEED_URL,
                            timeout=_source_timeout("nuclei"),
                            max_bytes=_MAX_NUCLEI_ARCHIVE_BYTES)
                    else:
                        raw_data = _invoke_fetch(NUCLEI_FEED_URL, "nuclei")
                    templates, feed_stats = _parse_nuclei_payload(raw_data)
                    if not templates:
                        raise ValueError("empty Nuclei templates payload")
                    removed = 0
                    with conn:
                        added = ingest_nuclei_delta(conn, templates)
                        if (feed_stats.get("full_snapshot")
                                and not feed_stats.get("parse_failures")
                                and len(templates)
                                >= _NUCLEI_FULL_SNAPSHOT_MIN_ROWS):
                            # Full archive snapshot with every template
                            # parsed: upstream-removed templates (and
                            # their canaries) must not linger. Any parse
                            # failure disables pruning so a parser gap
                            # cannot delete known intel.
                            keep = {str(t.get("id") or "").strip()
                                    for t in templates}
                            stale_ids = [r[0] for r in conn.execute(
                                "SELECT id FROM nuclei_templates")
                                if r[0] not in keep]
                            for template_id in stale_ids:
                                conn.execute(
                                    "DELETE FROM nuclei_templates "
                                    "WHERE id = ?", (template_id,))
                            _fts_delete_many(conn, "nuclei", stale_ids)
                            # Canaries for removed or no-longer-eligible
                            # templates are stale probes.
                            eligible = {
                                f"NUC-{str(t.get('id') or '').strip()}"
                                for t in templates
                                if _nuclei_canary_eligible(t)}
                            stale_canaries = [r[0] for r in conn.execute(
                                "SELECT id FROM scenarios "
                                "WHERE id LIKE 'NUC-%'")
                                if r[0] not in eligible]
                            for canary_id in stale_canaries:
                                conn.execute(
                                    "DELETE FROM scenarios WHERE id = ?",
                                    (canary_id,))
                            _scenarios_fts_delete_many(
                                conn, stale_canaries)
                            removed = len(stale_ids)
                    if not added:
                        raise ValueError(
                            "no valid Nuclei templates in payload")
                    delta_counts["nuclei_templates"] = added
                    source_report["nuclei"] = {
                        "status": "updated", "records_processed": added,
                        "removed_stale": removed,
                        "parse_failures": feed_stats.get("parse_failures", 0),
                        "parse_failure_paths": feed_stats.get(
                            "parse_failure_paths", []),
                        "fallback_parsed": feed_stats.get(
                            "fallback_parsed", 0),
                        "duplicates": feed_stats.get("duplicates", 0)}
                except Exception as e:
                    source_report["nuclei"] = {"status": "offline_fallback", "error": str(e), "records_processed": 0}

            # 4. Update FIRST EPSS scores (prioritization enrichment)
            if "epss" in selected_sources:
                try:
                    rows = _parse_epss_payload(_invoke_fetch(EPSS_FEED_URL, "epss"))
                    if not rows:
                        raise ValueError("empty EPSS payload")
                    pruned = 0
                    with conn:
                        added = ingest_epss_delta(conn, rows)
                        if not added:
                            raise ValueError(
                                "no valid EPSS scores in payload")
                        if added >= _FULL_SNAPSHOT_MIN_ROWS:
                            # Snapshot page (top-10,000 by EPSS): scores
                            # for CVEs no longer in the page are stale,
                            # including same-date rows from an earlier
                            # unsorted page; prune to the keep set so
                            # stale scores cannot accumulate behind a
                            # fresh MAX(date). Small deltas never prune.
                            keep = {
                                str(r.get("cve") or r.get("cve_id")
                                    or r.get("cveID") or "")
                                .strip().upper()
                                for r in rows if isinstance(r, dict)}
                            keep = {c for c in keep
                                    if _CVE_ID_RE.fullmatch(c)}
                            stale_ids = [r[0] for r in conn.execute(
                                "SELECT cve_id FROM epss_scores")
                                if r[0] not in keep]
                            for cve_id in stale_ids:
                                conn.execute(
                                    "DELETE FROM epss_scores "
                                    "WHERE cve_id = ?", (cve_id,))
                            pruned = len(stale_ids)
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
    timeout: Optional[float] = None,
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
        description="Update WebRipper security intelligence database (CISA KEV, HackerOne hacktivity, Nuclei templates, FIRST EPSS).",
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
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Per-source fetch timeout in seconds (default: per-source "
             "timeouts, 20-90s depending on feed size)",
    )
    parser.add_argument(
        "--sources",
        type=str,
        default=None,
        help="Comma-separated sources to refresh "
             "(cisa_kev,hackerone,nuclei,epss; default: all)",
    )
    args = parser.parse_args(argv)
    sources = None
    if args.sources:
        sources = [part.strip() for part in args.sources.split(",")
                   if part.strip()]
        unknown = [src for src in sources if src not in _SOURCE_TIMEOUTS]
        if unknown:
            parser.error(f"unknown intel source(s): {', '.join(unknown)}")

    print(f"[*] Executing WebRipper intelligence update (mode: {'offline' if args.offline else 'live'})...")
    result = update_intel(
        db_path=args.db,
        offline=args.offline,
        version=args.version_tag,
        sources=sources,
        timeout=args.timeout,
    )

    print(f"[+] Intelligence Database Updated: Version {result['version']}")
    print(f"    Timestamp: {result['updated_at']}")
    for name, report in (result.get("sources") or {}).items():
        line = (f"    Source {name}: {report.get('status')} "
                f"({report.get('records_processed', 0):,} records)")
        if report.get("error"):
            line += f" — {report['error']}"
        for extra in ("removed_stale", "pruned_stale", "parse_failures"):
            if report.get(extra):
                line += f"; {extra}={report[extra]:,}"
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
