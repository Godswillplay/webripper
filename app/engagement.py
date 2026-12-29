"""Per-target engagement memory.

A local SQLite store of what each run saw for a target: surface items
(endpoints/pages), findings, and hypothesis outcomes. Recording a run diffs
it against the previous run for the same target (new / fixed / persisting
findings, surface changes, hypothesis outcome changes).

Nothing secret is persisted: auth headers, cookies, tokens, passwords, JWTs,
bearer values, URL userinfo, and credential-shaped query parameters are
redacted before anything reaches the database.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}")
_SECRET_KEY_RE = re.compile(
    r"(?i)(authorization|cookie|token|secret|password|passwd|api[_-]?key|"
    r"session|credential|private[_-]?key|client_secret)"
)
_SENSITIVE_PARAMS = frozenset({
    "token", "access_token", "id_token", "refresh_token", "code", "password",
    "secret", "api_key", "apikey", "auth", "session", "key",
})

_lock = threading.Lock()


def default_db_path() -> str:
    override = os.environ.get("WEBRIPPER_ENGAGEMENT_DB", "").strip()
    if override:
        return override
    from .history import _get_history_dir
    return os.path.join(_get_history_dir(), "engagement.db")


def redact_url(url: str) -> str:
    try:
        p = urlparse(url or "")
    except Exception:
        return "<redacted-url>"
    if not p.netloc:
        return _JWT_RE.sub("<redacted-jwt>", url or "")
    netloc = p.hostname or ""
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    try:
        if p.port:
            netloc += f":{p.port}"
    except ValueError:
        pass
    params = [
        (k, "<redacted>" if k.lower() in _SENSITIVE_PARAMS else v)
        for k, v in parse_qsl(p.query)
    ]
    return urlunparse(p._replace(netloc=netloc, query=urlencode(params), fragment=""))


def redact_value(value: Any, key: str = "") -> Any:
    """Recursively redact secret-shaped keys and token-shaped strings."""
    if key and _SECRET_KEY_RE.search(key):
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    if isinstance(value, str):
        out = _JWT_RE.sub("<redacted-jwt>", value)
        out = _BEARER_RE.sub("Bearer <redacted>", out)
        if out.startswith(("http://", "https://")):
            out = redact_url(out)
        return out
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_value(str(value))


def target_key(target_url: str) -> str:
    p = urlparse(target_url or "")
    if p.netloc:
        return f"{p.scheme.lower()}://{p.netloc.lower()}"
    return (target_url or "unknown").strip().lower()


def finding_fingerprint(finding: Dict[str, Any]) -> str:
    category = str(finding.get("category") or "").strip().lower()
    title = str(finding.get("title") or "").strip().lower()
    url = redact_url(str(finding.get("url") or ""))
    # Query values churn between runs; identity is category+title+path.
    p = urlparse(url)
    path = f"{p.scheme}://{p.netloc}{p.path}" if p.netloc else url
    raw = f"{category}|{title}|{path}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _surface_items(report: Dict[str, Any]) -> List[str]:
    items = set()
    crawl = report.get("crawl") or {}
    for page in crawl.get("pages") or []:
        items.add(redact_url(str(page)))
    for f in crawl.get("files") or []:
        if isinstance(f, dict) and f.get("url"):
            items.add(redact_url(str(f["url"])))
    for scan in report.get("scans") or []:
        for finding in (scan or {}).get("findings") or []:
            if isinstance(finding, dict) and finding.get("url"):
                items.add(redact_url(str(finding["url"])))
    return sorted(i for i in items if i)


def _findings(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for scan in report.get("scans") or []:
        for finding in (scan or {}).get("findings") or []:
            if isinstance(finding, dict):
                out.append(finding)
    if not out and isinstance(report.get("findings"), list):
        out = [f for f in report["findings"] if isinstance(f, dict)]
    return out


def _hypotheses(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    ledger = report.get("hypothesis_ledger") or {}
    hyps = ledger.get("hypotheses") if isinstance(ledger, dict) else None
    return [h for h in hyps or [] if isinstance(h, dict)]


def _hypothesis_key(h: Dict[str, Any]) -> str:
    raw = "|".join(str(h.get(k) or "") for k in
                   ("check_family", "endpoint", "method", "param"))
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


_SEVERITY_WEIGHTS = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10,
                     "LOW": 3, "INFO": 0}


def _severity_of(detail: Dict[str, Any]) -> str:
    sev = str(detail.get("severity") or "INFO").upper()
    return sev if sev in _SEVERITY_WEIGHTS else "INFO"


def _by_severity(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Most severe first (hash order told the reader nothing)."""
    return sorted(rows, key=lambda r: (
        -_SEVERITY_WEIGHTS[_severity_of(r)],
        str(r.get("title") or "").lower(), str(r.get("url") or "")))


class EngagementStore:
    """SQLite-backed per-target run memory with diffing."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or default_db_path()
        parent = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(parent, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with _lock, self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_key TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    started_at TEXT,
                    recorded_at TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    surface_count INTEGER NOT NULL,
                    hypothesis_count INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target_key, id);
                CREATE TABLE IF NOT EXISTS surface_items (
                    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    item TEXT NOT NULL,
                    PRIMARY KEY (run_id, item)
                );
                CREATE TABLE IF NOT EXISTS run_findings (
                    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    fingerprint TEXT NOT NULL,
                    category TEXT, title TEXT, severity TEXT,
                    confidence TEXT, url TEXT, detail_json TEXT,
                    PRIMARY KEY (run_id, fingerprint)
                );
                CREATE TABLE IF NOT EXISTS run_hypotheses (
                    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    hyp_key TEXT NOT NULL,
                    check_family TEXT, endpoint TEXT, state TEXT,
                    detail_json TEXT,
                    PRIMARY KEY (run_id, hyp_key)
                );
            """)

    # -- recording --------------------------------------------------------
    def record_run(self, report: Any, target_url: str = "") -> Dict[str, Any]:
        """Persist one run (ReconReport or dict) and diff vs previous run."""
        data = report.to_dict() if hasattr(report, "to_dict") else dict(report or {})
        target = target_url or str(data.get("url") or "")
        key = target_key(target)
        surface = _surface_items(data)
        findings = _findings(data)
        hypotheses = _hypotheses(data)
        recorded_at = datetime.now(timezone.utc).isoformat()

        with _lock, self._connect() as conn:
            prev = conn.execute(
                "SELECT id FROM runs WHERE target_key = ? ORDER BY id DESC LIMIT 1",
                (key,),
            ).fetchone()
            prev_id = int(prev["id"]) if prev else None
            cur = conn.execute(
                "INSERT INTO runs (target_key, target_url, started_at, recorded_at,"
                " finding_count, surface_count, hypothesis_count)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key, redact_url(target), str(data.get("start_time") or ""),
                 recorded_at, len(findings), len(surface), len(hypotheses)),
            )
            run_id = int(cur.lastrowid)
            conn.executemany(
                "INSERT OR IGNORE INTO surface_items (run_id, item) VALUES (?, ?)",
                [(run_id, item) for item in surface],
            )
            seen_fp = set()
            for finding in findings:
                fp = finding_fingerprint(finding)
                if fp in seen_fp:
                    continue
                seen_fp.add(fp)
                detail = redact_value({
                    "category": finding.get("category"),
                    "title": finding.get("title"),
                    "severity": finding.get("severity"),
                    "confidence": finding.get("confidence"),
                    "url": redact_url(str(finding.get("url") or "")),
                    "evidence": str(finding.get("evidence") or "")[:500],
                })
                conn.execute(
                    "INSERT OR IGNORE INTO run_findings (run_id, fingerprint,"
                    " category, title, severity, confidence, url, detail_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (run_id, fp, detail["category"], detail["title"],
                     detail["severity"], detail["confidence"], detail["url"],
                     json.dumps(detail)),
                )
            for hyp in hypotheses:
                detail = redact_value({
                    "check_family": hyp.get("check_family"),
                    "endpoint": redact_url(str(hyp.get("endpoint") or "")),
                    "method": hyp.get("method"),
                    "state": hyp.get("state"),
                    "priority": hyp.get("priority"),
                })
                conn.execute(
                    "INSERT OR IGNORE INTO run_hypotheses (run_id, hyp_key,"
                    " check_family, endpoint, state, detail_json)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (run_id, _hypothesis_key(hyp), detail["check_family"],
                     detail["endpoint"], detail["state"], json.dumps(detail)),
                )
            diff = self._diff_locked(conn, prev_id, run_id)
        return {
            "run_id": run_id, "target": redact_url(target), "target_key": key,
            "recorded_at": recorded_at, "previous_run_id": prev_id,
            "finding_count": len(findings), "surface_count": len(surface),
            "hypothesis_count": len(hypotheses), "diff": diff,
            "trend": self.trend(target),
        }

    # -- diffing ----------------------------------------------------------
    def _run_sets(self, conn: sqlite3.Connection, run_id: Optional[int]):
        if run_id is None:
            return {}, set(), {}
        findings = {
            row["fingerprint"]: json.loads(row["detail_json"] or "{}")
            for row in conn.execute(
                "SELECT fingerprint, detail_json FROM run_findings WHERE run_id = ?",
                (run_id,))
        }
        surface = {row["item"] for row in conn.execute(
            "SELECT item FROM surface_items WHERE run_id = ?", (run_id,))}
        hyps = {
            row["hyp_key"]: json.loads(row["detail_json"] or "{}")
            for row in conn.execute(
                "SELECT hyp_key, detail_json FROM run_hypotheses WHERE run_id = ?",
                (run_id,))
        }
        return findings, surface, hyps

    def _diff_locked(self, conn, prev_id, run_id) -> Dict[str, Any]:
        old_f, old_s, old_h = self._run_sets(conn, prev_id)
        new_f, new_s, new_h = self._run_sets(conn, run_id)
        outcome_changes = []
        for key in sorted(set(old_h) & set(new_h)):
            if old_h[key].get("state") != new_h[key].get("state"):
                outcome_changes.append({
                    "check_family": new_h[key].get("check_family"),
                    "endpoint": new_h[key].get("endpoint"),
                    "from": old_h[key].get("state"),
                    "to": new_h[key].get("state"),
                })
        transitions = []
        for key in sorted(set(old_f) & set(new_f)):
            frm, to = _severity_of(old_f[key]), _severity_of(new_f[key])
            conf_from = str(old_f[key].get("confidence") or "")
            conf_to = str(new_f[key].get("confidence") or "")
            if frm != to or conf_from != conf_to:
                transitions.append({
                    "title": new_f[key].get("title"),
                    "category": new_f[key].get("category"),
                    "url": new_f[key].get("url"),
                    "from": frm, "to": to,
                    "confidence_from": conf_from,
                    "confidence_to": conf_to,
                })
        transitions.sort(key=lambda t: (
            -abs(_SEVERITY_WEIGHTS[t["to"]] - _SEVERITY_WEIGHTS[t["from"]]),
            str(t.get("title") or "").lower()))
        diff = {
            "new_findings": _by_severity(
                [new_f[k] for k in set(new_f) - set(old_f)]),
            "fixed_findings": _by_severity(
                [old_f[k] for k in set(old_f) - set(new_f)]),
            "persisting_findings": _by_severity(
                [new_f[k] for k in set(new_f) & set(old_f)]),
            "severity_transitions": transitions,
            "new_surface": sorted(new_s - old_s),
            "removed_surface": sorted(old_s - new_s),
            "hypothesis_outcome_changes": outcome_changes,
            "new_hypotheses": [new_h[k] for k in sorted(set(new_h) - set(old_h))],
        }
        diff["summary"] = {
            "new": len(diff["new_findings"]),
            "fixed": len(diff["fixed_findings"]),
            "persisting": len(diff["persisting_findings"]),
            "new_surface": len(diff["new_surface"]),
            "removed_surface": len(diff["removed_surface"]),
            "hypothesis_outcome_changes": len(outcome_changes),
            "escalated": sum(
                1 for t in transitions
                if _SEVERITY_WEIGHTS[t["to"]] > _SEVERITY_WEIGHTS[t["from"]]),
            "deescalated": sum(
                1 for t in transitions
                if _SEVERITY_WEIGHTS[t["to"]] < _SEVERITY_WEIGHTS[t["from"]]),
            "first_run": prev_id is None,
        }
        return diff

    def diff_latest(self, target_url: str) -> Optional[Dict[str, Any]]:
        key = target_key(target_url)
        with _lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id FROM runs WHERE target_key = ? ORDER BY id DESC LIMIT 2",
                (key,)).fetchall()
            if not rows:
                return None
            run_id = int(rows[0]["id"])
            prev_id = int(rows[1]["id"]) if len(rows) > 1 else None
            return {"run_id": run_id, "previous_run_id": prev_id,
                    "diff": self._diff_locked(conn, prev_id, run_id)}

    # -- trend ------------------------------------------------------------
    def trend(self, target_url: str, limit: int = 20) -> Dict[str, Any]:
        """Multi-run trend: per-run severity mix and risk weight.

        Risk weight is the sum of severity weights, so a run that trades
        three lows for one critical trends worse even though its finding
        count fell. Direction compares the latest run with the one
        before it (count and weight together).
        """
        key = target_key(target_url)
        with _lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, recorded_at, finding_count, surface_count"
                " FROM runs WHERE target_key = ? ORDER BY id DESC LIMIT ?",
                (key, max(1, limit))).fetchall()
            runs = []
            for row in reversed(rows):
                counts = {sev: 0 for sev in _SEVERITY_WEIGHTS}
                for detail_row in conn.execute(
                        "SELECT detail_json FROM run_findings"
                        " WHERE run_id = ?", (row["id"],)):
                    detail = json.loads(detail_row["detail_json"] or "{}")
                    counts[_severity_of(detail)] += 1
                runs.append({
                    "run_id": int(row["id"]),
                    "recorded_at": row["recorded_at"],
                    "finding_count": int(row["finding_count"]),
                    "surface_count": int(row["surface_count"]),
                    "severity_counts": counts,
                    "risk_weight": sum(
                        _SEVERITY_WEIGHTS[sev] * n
                        for sev, n in counts.items()),
                })
        if not runs:
            return {"available": False, "direction": "unknown", "runs": []}
        if len(runs) == 1:
            direction = "first-run"
        else:
            prev, latest = runs[-2], runs[-1]
            worse = (latest["risk_weight"] > prev["risk_weight"]
                     or latest["finding_count"] > prev["finding_count"])
            better = (latest["risk_weight"] < prev["risk_weight"]
                      or latest["finding_count"] < prev["finding_count"])
            direction = ("mixed" if worse and better else
                         "worsening" if worse else
                         "improving" if better else "stable")
        return {"available": True, "direction": direction, "runs": runs}

    # -- history ----------------------------------------------------------
    def history(self, target_url: str = "", limit: int = 20) -> List[Dict[str, Any]]:
        with _lock, self._connect() as conn:
            if target_url:
                rows = conn.execute(
                    "SELECT * FROM runs WHERE target_key = ? ORDER BY id DESC LIMIT ?",
                    (target_key(target_url), max(1, limit))).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM runs ORDER BY id DESC LIMIT ?",
                    (max(1, limit),)).fetchall()
            return [dict(row) for row in rows]

    def targets(self) -> List[Dict[str, Any]]:
        with _lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT target_key, COUNT(*) AS runs, MAX(recorded_at) AS last_run"
                " FROM runs GROUP BY target_key ORDER BY last_run DESC").fetchall()
            return [dict(row) for row in rows]
