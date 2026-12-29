"""
Resumable scan session persistence for WebRipper Recon.

Stores scan state (discovered surface, completed scanner families, findings,
anomalies, scan plan, and arbitrary ledgers) in a local SQLite database with
WAL mode so interrupted scans can resume without redoing completed families.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse

from .models import Anomaly, FileResult, Finding, RipReport, ScanResult, Severity


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_dumps(value: Any) -> str:
    return json.dumps(
        value,
        default=lambda o: o.value if hasattr(o, "value") else (o.to_dict() if hasattr(o, "to_dict") else str(o)),
    )


def _safe_json_loads(raw: Any, default: Any = None) -> Any:
    """Parse JSON defensively so a single corrupted checkpoint row cannot abort resume."""
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return default


def compute_session_id(target_url: str, profile: str = "standard") -> str:
    """Return a deterministic, filesystem-safe session ID for a target + profile."""
    parsed = urlparse((target_url or "").strip())
    host = (parsed.hostname or "target").lower()
    port = f"_{parsed.port}" if parsed.port else ""
    digest = hashlib.sha256(f"{(target_url or '').strip()}|{(profile or '').strip().lower()}".encode("utf-8")).hexdigest()[:12]
    safe_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in f"{host}{port}").strip("_") or "target"
    return f"{safe_host}_{digest}"


def _finding_from_dict(data: Dict[str, Any]) -> Finding:
    sev_raw = str(data.get("severity", "INFO") or "INFO").upper()
    try:
        sev = Severity[sev_raw]
    except KeyError:
        sev = Severity.INFO
    meta = data.get("metadata")
    return Finding(
        severity=sev,
        category=str(data.get("category", "") or ""),
        title=str(data.get("title", "") or ""),
        description=str(data.get("description", "") or ""),
        evidence=str(data.get("evidence", "") or ""),
        file_path=str(data.get("file_path", "") or ""),
        line_number=int(data.get("line_number", 0) or 0),
        url=str(data.get("url", "") or ""),
        remediation=str(data.get("remediation", "") or ""),
        confidence=str(data.get("confidence", "POSSIBLE") or "POSSIBLE"),
        metadata=dict(meta) if isinstance(meta, dict) else {},
    )


def _anomaly_from_dict(data: Dict[str, Any]) -> Anomaly:
    meta = data.get("metadata")
    return Anomaly(
        kind=str(data.get("kind", "") or ""),
        url=str(data.get("url", "") or ""),
        status_code=int(data.get("status_code", 0) or 0),
        scanner=str(data.get("scanner", "") or ""),
        snippet=str(data.get("snippet", "") or ""),
        signature=str(data.get("signature", "") or ""),
        timestamp=str(data.get("timestamp", "") or ""),
        metadata=dict(meta) if isinstance(meta, dict) else {},
    )


class ScanSessionStore:
    """SQLite-backed persistent store for resumable WebRipper scans."""

    def __init__(self, db_path: str) -> None:
        if not db_path:
            raise ValueError("db_path must be a non-empty path")
        if os.path.isdir(db_path):
            db_path = os.path.join(db_path, "webripper_session.db")
        self.db_path = os.path.abspath(db_path)
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                try:
                    conn.execute("PRAGMA journal_mode = WAL")
                except sqlite3.OperationalError:
                    pass
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS sessions (
                            session_id TEXT PRIMARY KEY,
                            target_url TEXT NOT NULL,
                            profile TEXT NOT NULL DEFAULT 'standard',
                            status TEXT NOT NULL DEFAULT 'running',
                            settings_json TEXT NOT NULL DEFAULT '{}',
                            scan_plan_json TEXT NOT NULL DEFAULT '{}',
                            surface_meta_json TEXT NOT NULL DEFAULT '{}',
                            created_at TEXT NOT NULL,
                            updated_at TEXT NOT NULL,
                            last_error TEXT NOT NULL DEFAULT ''
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS surface_files (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            session_id TEXT NOT NULL,
                            url TEXT NOT NULL,
                            status INTEGER NOT NULL DEFAULT 0,
                            size INTEGER NOT NULL DEFAULT 0,
                            content_type TEXT NOT NULL DEFAULT '',
                            local_path TEXT NOT NULL DEFAULT '',
                            error TEXT NOT NULL DEFAULT '',
                            response_headers_json TEXT NOT NULL DEFAULT '{}',
                            UNIQUE(session_id, url),
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS surface_pages (
                            session_id TEXT NOT NULL,
                            url TEXT NOT NULL,
                            PRIMARY KEY(session_id, url),
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS captured_requests (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            session_id TEXT NOT NULL,
                            request_json TEXT NOT NULL,
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS completed_scanners (
                            session_id TEXT NOT NULL,
                            scanner_name TEXT NOT NULL,
                            family TEXT NOT NULL DEFAULT 'other',
                            description TEXT NOT NULL DEFAULT '',
                            scan_time REAL NOT NULL DEFAULT 0.0,
                            metadata_json TEXT NOT NULL DEFAULT '{}',
                            completed_at TEXT NOT NULL,
                            PRIMARY KEY(session_id, scanner_name),
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS completed_families (
                            session_id TEXT NOT NULL,
                            family TEXT NOT NULL,
                            completed_at TEXT NOT NULL,
                            PRIMARY KEY(session_id, family),
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS findings (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            session_id TEXT NOT NULL,
                            scanner_name TEXT NOT NULL,
                            finding_json TEXT NOT NULL,
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_session_findings ON findings(session_id, scanner_name)")
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS anomalies (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            session_id TEXT NOT NULL,
                            scanner_name TEXT NOT NULL,
                            anomaly_json TEXT NOT NULL,
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS ledgers (
                            session_id TEXT NOT NULL,
                            ledger_key TEXT NOT NULL,
                            value_json TEXT NOT NULL,
                            updated_at TEXT NOT NULL,
                            PRIMARY KEY(session_id, ledger_key),
                            FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                        )
                    """)
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------

    def create_or_load(
        self,
        session_id: str,
        target_url: str,
        *,
        profile: str = "standard",
        settings_dict: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Create a new session record or load an existing one by session_id."""
        now = _utc_now()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "SELECT session_id, target_url, profile, status, settings_json, scan_plan_json, surface_meta_json, created_at, updated_at, last_error FROM sessions WHERE session_id = ?",
                    (session_id,),
                )
                row = cur.fetchone()
                if row:
                    return self._row_to_session(row)
                with conn:
                    conn.execute(
                        """
                        INSERT INTO sessions (session_id, target_url, profile, status, settings_json, scan_plan_json, surface_meta_json, created_at, updated_at, last_error)
                        VALUES (?, ?, ?, 'running', ?, '{}', '{}', ?, ?, '')
                        """,
                        (session_id, target_url, profile, _json_dumps(settings_dict or {}), now, now),
                    )
                return {
                    "session_id": session_id,
                    "target_url": target_url,
                    "profile": profile,
                    "status": "running",
                    "settings": dict(settings_dict or {}),
                    "scan_plan": {},
                    "surface_meta": {},
                    "created_at": now,
                    "updated_at": now,
                    "last_error": "",
                }
            finally:
                conn.close()

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT session_id, target_url, profile, status, settings_json, scan_plan_json, surface_meta_json, created_at, updated_at, last_error FROM sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                return self._row_to_session(row) if row else None
            finally:
                conn.close()

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT session_id, target_url, profile, status, settings_json, scan_plan_json, surface_meta_json, created_at, updated_at, last_error FROM sessions ORDER BY updated_at DESC"
                ).fetchall()
                return [self._row_to_session(r) for r in rows]
            finally:
                conn.close()

    def set_status(self, session_id: str, status: str, last_error: str = "") -> None:
        now = _utc_now()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        "UPDATE sessions SET status = ?, last_error = ?, updated_at = ? WHERE session_id = ?",
                        (status, last_error or "", now, session_id),
                    )
            finally:
                conn.close()

    @staticmethod
    def _row_to_session(row: tuple) -> Dict[str, Any]:
        def _parse(raw: str) -> dict:
            try:
                val = json.loads(raw or "{}")
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}

        return {
            "session_id": row[0],
            "target_url": row[1],
            "profile": row[2],
            "status": row[3],
            "settings": _parse(row[4]),
            "scan_plan": _parse(row[5]),
            "surface_meta": _parse(row[6]),
            "created_at": row[7],
            "updated_at": row[8],
            "last_error": row[9],
        }

    # ------------------------------------------------------------------
    # Discovered surface
    # ------------------------------------------------------------------

    def save_surface(self, session_id: str, rip_report: RipReport) -> None:
        """Persist crawl surface (files, pages, captured requests, totals) for resume."""
        now = _utc_now()
        surface_meta = {
            "url": rip_report.url,
            "start_time": rip_report.start_time,
            "end_time": rip_report.end_time,
            "settings": rip_report.settings,
            "total_downloaded": rip_report.total_downloaded,
            "total_failed": rip_report.total_failed,
            "total_size": rip_report.total_size,
            "pages_crawled": rip_report.pages_crawled,
            "errors": list(rip_report.errors),
            "unreachable": bool(getattr(rip_report, "unreachable", False)),
        }
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        "UPDATE sessions SET surface_meta_json = ?, updated_at = ? WHERE session_id = ?",
                        (_json_dumps(surface_meta), now, session_id),
                    )
                    conn.execute("DELETE FROM surface_files WHERE session_id = ?", (session_id,))
                    conn.executemany(
                        """
                        INSERT OR REPLACE INTO surface_files
                            (session_id, url, status, size, content_type, local_path, error, response_headers_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                session_id,
                                f.url,
                                int(f.status or 0),
                                int(f.size or 0),
                                f.content_type or "",
                                f.local_path or "",
                                f.error or "",
                                _json_dumps(f.response_headers or {}),
                            )
                            for f in (rip_report.files or [])
                        ],
                    )
                    conn.execute("DELETE FROM surface_pages WHERE session_id = ?", (session_id,))
                    conn.executemany(
                        "INSERT OR IGNORE INTO surface_pages (session_id, url) VALUES (?, ?)",
                        [(session_id, p) for p in (rip_report.pages or []) if p],
                    )
                    conn.execute("DELETE FROM captured_requests WHERE session_id = ?", (session_id,))
                    conn.executemany(
                        "INSERT INTO captured_requests (session_id, request_json) VALUES (?, ?)",
                        [(session_id, _json_dumps(r)) for r in (rip_report.captured_requests or [])],
                    )
            finally:
                conn.close()

    def load_surface(self, session_id: str) -> Optional[RipReport]:
        """Reconstruct a RipReport from persisted crawl surface, or None if not saved."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT target_url, surface_meta_json FROM sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                if not row:
                    return None
                meta = _safe_json_loads(row[1], {}) if row[1] else {}
                if not isinstance(meta, dict) or not meta:
                    return None

                file_rows = conn.execute(
                    """
                    SELECT url, status, size, content_type, local_path, error, response_headers_json
                    FROM surface_files WHERE session_id = ? ORDER BY id
                    """,
                    (session_id,),
                ).fetchall()
                files = [
                    FileResult(
                        url=fr[0],
                        status=fr[1],
                        size=fr[2],
                        content_type=fr[3],
                        local_path=fr[4],
                        error=fr[5],
                        response_headers=hdrs if isinstance((hdrs := _safe_json_loads(fr[6], {})), dict) else {},
                    )
                    for fr in file_rows
                ]
                pages = [
                    pr[0]
                    for pr in conn.execute(
                        "SELECT url FROM surface_pages WHERE session_id = ? ORDER BY rowid",
                        (session_id,),
                    ).fetchall()
                ]
                captured = []
                for cr in conn.execute(
                    "SELECT request_json FROM captured_requests WHERE session_id = ? ORDER BY id",
                    (session_id,),
                ).fetchall():
                    parsed_req = _safe_json_loads(cr[0], None)
                    if isinstance(parsed_req, dict):
                        captured.append(parsed_req)
                return RipReport(
                    url=meta.get("url") or row[0],
                    start_time=meta.get("start_time", ""),
                    end_time=meta.get("end_time", ""),
                    settings=meta.get("settings") or {},
                    files=files,
                    total_downloaded=int(meta.get("total_downloaded", len(files)) or 0),
                    total_failed=int(meta.get("total_failed", 0) or 0),
                    total_size=int(meta.get("total_size", 0) or 0),
                    pages_crawled=int(meta.get("pages_crawled", len(pages)) or 0),
                    pages=pages,
                    errors=list(meta.get("errors") or []),
                    captured_requests=captured,
                    unreachable=bool(meta.get("unreachable", False)),
                )
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Scanner results, completed families, findings, anomalies
    # ------------------------------------------------------------------

    def save_scanner_result(
        self,
        session_id: str,
        result: ScanResult,
        *,
        family: Optional[str] = None,
    ) -> None:
        """Persist a completed scanner's metadata, findings, and anomalies atomically."""
        now = _utc_now()
        scanner_name = (result.scanner_name or "").strip().lower()
        fam = (family or "other").strip().lower()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO completed_scanners
                            (session_id, scanner_name, family, description, scan_time, metadata_json, completed_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            session_id,
                            scanner_name,
                            fam,
                            result.description or "",
                            float(result.scan_time or 0.0),
                            _json_dumps(result.metadata or {}),
                            now,
                        ),
                    )
                    conn.execute(
                        "DELETE FROM findings WHERE session_id = ? AND scanner_name = ?",
                        (session_id, scanner_name),
                    )
                    if result.findings:
                        conn.executemany(
                            "INSERT INTO findings (session_id, scanner_name, finding_json) VALUES (?, ?, ?)",
                            [(session_id, scanner_name, _json_dumps(f.to_dict())) for f in result.findings],
                        )
                    conn.execute(
                        "DELETE FROM anomalies WHERE session_id = ? AND scanner_name = ?",
                        (session_id, scanner_name),
                    )
                    if getattr(result, "anomalies", None):
                        conn.executemany(
                            "INSERT INTO anomalies (session_id, scanner_name, anomaly_json) VALUES (?, ?, ?)",
                            [(session_id, scanner_name, _json_dumps(a.to_dict())) for a in result.anomalies],
                        )
                    conn.execute(
                        "UPDATE sessions SET updated_at = ? WHERE session_id = ?",
                        (now, session_id),
                    )
            finally:
                conn.close()

    def mark_family_completed(self, session_id: str, family: str) -> None:
        now = _utc_now()
        fam = (family or "").strip().lower()
        if not fam:
            return
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO completed_families (session_id, family, completed_at) VALUES (?, ?, ?)",
                        (session_id, fam, now),
                    )
                    conn.execute(
                        "UPDATE sessions SET updated_at = ? WHERE session_id = ?",
                        (now, session_id),
                    )
            finally:
                conn.close()

    def get_completed_families(self, session_id: str) -> Set[str]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT family FROM completed_families WHERE session_id = ?",
                    (session_id,),
                ).fetchall()
                return {r[0] for r in rows if r[0]}
            finally:
                conn.close()

    def get_completed_scanners(self, session_id: str) -> Set[str]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT scanner_name FROM completed_scanners WHERE session_id = ?",
                    (session_id,),
                ).fetchall()
                return {r[0] for r in rows if r[0]}
            finally:
                conn.close()

    def load_scan_results(self, session_id: str) -> List[ScanResult]:
        with self._lock:
            conn = self._connect()
            try:
                scanner_rows = conn.execute(
                    """
                    SELECT scanner_name, description, scan_time, metadata_json
                    FROM completed_scanners WHERE session_id = ? ORDER BY completed_at, scanner_name
                    """,
                    (session_id,),
                ).fetchall()
                results: List[ScanResult] = []
                for name, desc, stime, meta_raw in scanner_rows:
                    f_rows = conn.execute(
                        "SELECT finding_json FROM findings WHERE session_id = ? AND scanner_name = ? ORDER BY id",
                        (session_id, name),
                    ).fetchall()
                    a_rows = conn.execute(
                        "SELECT anomaly_json FROM anomalies WHERE session_id = ? AND scanner_name = ? ORDER BY id",
                        (session_id, name),
                    ).fetchall()
                    findings = []
                    for r in f_rows:
                        parsed_f = _safe_json_loads(r[0], None)
                        if isinstance(parsed_f, dict):
                            findings.append(_finding_from_dict(parsed_f))
                    anomalies = []
                    for r in a_rows:
                        parsed_a = _safe_json_loads(r[0], None)
                        if isinstance(parsed_a, dict):
                            anomalies.append(_anomaly_from_dict(parsed_a))
                    meta = _safe_json_loads(meta_raw, {}) if meta_raw else {}
                    results.append(ScanResult(
                        scanner_name=name,
                        description=desc or "",
                        scan_time=float(stime or 0.0),
                        findings=findings,
                        metadata=meta if isinstance(meta, dict) else {},
                        anomalies=anomalies,
                    ))
                return results
            finally:
                conn.close()

    def load_findings(self, session_id: str) -> List[Finding]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT finding_json FROM findings WHERE session_id = ? ORDER BY id",
                    (session_id,),
                ).fetchall()
                findings: List[Finding] = []
                for r in rows:
                    parsed_f = _safe_json_loads(r[0], None)
                    if isinstance(parsed_f, dict):
                        findings.append(_finding_from_dict(parsed_f))
                return findings
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Scan plan & ledgers
    # ------------------------------------------------------------------

    def save_scan_plan(self, session_id: str, plan: Dict[str, Any]) -> None:
        now = _utc_now()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        "UPDATE sessions SET scan_plan_json = ?, updated_at = ? WHERE session_id = ?",
                        (_json_dumps(plan or {}), now, session_id),
                    )
            finally:
                conn.close()

    def load_scan_plan(self, session_id: str) -> Dict[str, Any]:
        sess = self.get_session(session_id)
        return dict(sess.get("scan_plan") or {}) if sess else {}

    def save_ledger(self, session_id: str, key: str, value: Any) -> None:
        now = _utc_now()
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO ledgers (session_id, ledger_key, value_json, updated_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (session_id, key, _json_dumps(value), now),
                    )
                    conn.execute(
                        "UPDATE sessions SET updated_at = ? WHERE session_id = ?",
                        (now, session_id),
                    )
            finally:
                conn.close()

    def load_ledger(self, session_id: str, key: str, default: Any = None) -> Any:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT value_json FROM ledgers WHERE session_id = ? AND ledger_key = ?",
                    (session_id, key),
                ).fetchone()
                if not row:
                    return default
                return _safe_json_loads(row[0], default)
            finally:
                conn.close()

    def load_all_ledgers(self, session_id: str) -> Dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT ledger_key, value_json FROM ledgers WHERE session_id = ? ORDER BY ledger_key",
                    (session_id,),
                ).fetchall()
                out: Dict[str, Any] = {}
                sentinel = object()
                for k, v in rows:
                    parsed = _safe_json_loads(v, sentinel)
                    if parsed is not sentinel:
                        out[k] = parsed
                return out
            finally:
                conn.close()
