"""Leased work queue for specialist dispatch.

Clean-room design: every unit of planned work is a row with a
deterministic id, a priority, and a lease.  A worker claims an item
for a bounded time, heartbeats to extend, and completes it
idempotently -- completing twice, or re-enqueueing the same objective
after a restart, never resurrects or duplicates work.  Leases that
expire without a heartbeat are reclaimed automatically, so a crashed
or interrupted run resumes exactly where the durable queue says it
stopped instead of relying on in-memory state.

The store is plain SQLite (file-backed for resumability, ``:memory:``
for ephemeral runs) with an injectable clock so expiry behaviour is
testable without sleeping.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

STATES = ("queued", "leased", "completed", "failed", "cancelled")
_TERMINAL = frozenset({"completed", "failed", "cancelled"})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS work_items (
    item_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    lane TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    priority REAL NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'queued',
    owner TEXT NOT NULL DEFAULT '',
    lease_expires_at REAL NOT NULL DEFAULT 0,
    heartbeat_at REAL NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    reclaims INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_work_items_state
    ON work_items(state, priority DESC);
"""


@dataclass
class WorkItem:
    item_id: str
    kind: str
    lane: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    priority: float = 0.0
    state: str = "queued"
    owner: str = ""
    lease_expires_at: float = 0.0
    heartbeat_at: float = 0.0
    attempts: int = 0
    reclaims: int = 0
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    @property
    def terminal(self) -> bool:
        return self.state in _TERMINAL

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.item_id, "kind": self.kind, "lane": self.lane,
            "priority": round(self.priority, 2), "state": self.state,
            "owner": self.owner, "attempts": self.attempts,
            "reclaims": self.reclaims,
            "lease_expires_at": self.lease_expires_at or None,
            "heartbeat_at": self.heartbeat_at or None,
            "payload": dict(self.payload),
            "result": dict(self.result), "error": self.error,
        }


class TaskLeaseStore:
    """Durable, lease-based work queue with idempotent completion."""

    def __init__(self, path: str = ":memory:",
                 clock: Optional[Callable[[], float]] = None) -> None:
        self.path = path or ":memory:"
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False,
                                     isolation_level=None, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 30000")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)

    # -- internals ---------------------------------------------------------

    def _now(self, now: Optional[float] = None) -> float:
        return float(self._clock() if now is None else now)

    @staticmethod
    def _row_to_item(row: sqlite3.Row) -> WorkItem:
        def _loads(text: str) -> Dict[str, Any]:
            try:
                value = json.loads(text or "{}")
                return value if isinstance(value, dict) else {}
            except (ValueError, TypeError, RecursionError):
                return {}
        return WorkItem(
            item_id=row["item_id"], kind=row["kind"], lane=row["lane"],
            payload=_loads(row["payload_json"]),
            priority=float(row["priority"]), state=row["state"],
            owner=row["owner"],
            lease_expires_at=float(row["lease_expires_at"]),
            heartbeat_at=float(row["heartbeat_at"]),
            attempts=int(row["attempts"]), reclaims=int(row["reclaims"]),
            result=_loads(row["result_json"]), error=row["error"],
        )

    def _get_row(self, item_id: str) -> Optional[sqlite3.Row]:
        return self._conn.execute(
            "SELECT * FROM work_items WHERE item_id = ?",
            (item_id,)).fetchone()

    # -- queue operations --------------------------------------------------

    def enqueue(self, item_id: str, kind: str, *, lane: str = "",
                payload: Optional[Dict[str, Any]] = None,
                priority: float = 0.0,
                now: Optional[float] = None) -> WorkItem:
        """Insert a work item idempotently.

        Re-enqueueing an existing id (same objective after a restart or
        a planner re-ingest) returns the stored item unchanged -- in
        particular a completed item is never resurrected.
        """
        stamp = self._now(now)
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO work_items "
                "(item_id, kind, lane, payload_json, priority, state, "
                " created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)",
                (str(item_id), str(kind), str(lane or ""),
                 json.dumps(payload or {}, default=str), float(priority),
                 stamp, stamp))
            row = self._get_row(str(item_id))
            assert row is not None
            return self._row_to_item(row)

    def reclaim_expired(self, now: Optional[float] = None) -> int:
        """Return expired leases to the queue; returns reclaim count."""
        stamp = self._now(now)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE work_items SET state='queued', owner='', "
                "lease_expires_at=0, reclaims=reclaims+1, updated_at=? "
                "WHERE state='leased' AND lease_expires_at > 0 "
                "AND lease_expires_at <= ?",
                (stamp, stamp))
            return int(cur.rowcount or 0)

    def claim(self, owner: str, *, lease_seconds: float = 300.0,
              lane: str = "", kinds: Sequence[str] = (),
              now: Optional[float] = None) -> Optional[WorkItem]:
        """Atomically lease the highest-priority queued item.

        Expired leases are reclaimed first, so a dead owner's work is
        picked up by the next claimant without operator intervention.
        """
        stamp = self._now(now)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self.reclaim_expired(stamp)
                query = ("SELECT * FROM work_items WHERE state='queued'")
                params: List[Any] = []
                if lane:
                    query += " AND lane = ?"
                    params.append(lane)
                if kinds:
                    query += " AND kind IN (%s)" % ",".join("?" * len(kinds))
                    params.extend(str(k) for k in kinds)
                query += " ORDER BY priority DESC, created_at ASC, item_id ASC LIMIT 1"
                row = self._conn.execute(query, params).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                expires = stamp + max(1.0, float(lease_seconds))
                self._conn.execute(
                    "UPDATE work_items SET state='leased', owner=?, "
                    "lease_expires_at=?, heartbeat_at=?, attempts=attempts+1, "
                    "updated_at=? WHERE item_id=? AND state='queued'",
                    (str(owner), expires, stamp, stamp, row["item_id"]))
                claimed = self._get_row(row["item_id"])
                self._conn.execute("COMMIT")
                return self._row_to_item(claimed) if claimed else None
            except Exception:
                if self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.OperationalError:
                        pass
                raise

    def claim_item(self, item_id: str, owner: str, *,
                   lease_seconds: float = 300.0,
                   now: Optional[float] = None) -> Optional[WorkItem]:
        """Lease one specific item (dispatch already chose the objective).

        Returns None when the item is terminal, missing, or held under
        a live lease by another owner.  Re-claiming your own live lease
        acts as a heartbeat.
        """
        stamp = self._now(now)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self.reclaim_expired(stamp)
                row = self._get_row(str(item_id))
                if row is None or row["state"] in _TERMINAL:
                    self._conn.execute("COMMIT")
                    return None
                if row["state"] == "leased" and row["owner"] != str(owner):
                    self._conn.execute("COMMIT")
                    return None
                expires = stamp + max(1.0, float(lease_seconds))
                attempts = int(row["attempts"]) + (0 if row["state"] == "leased" else 1)
                self._conn.execute(
                    "UPDATE work_items SET state='leased', owner=?, "
                    "lease_expires_at=?, heartbeat_at=?, attempts=?, updated_at=? "
                    "WHERE item_id=?",
                    (str(owner), expires, stamp, attempts, stamp, str(item_id)))
                claimed = self._get_row(str(item_id))
                self._conn.execute("COMMIT")
                return self._row_to_item(claimed) if claimed else None
            except Exception:
                if self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.OperationalError:
                        pass
                raise

    def heartbeat(self, item_id: str, owner: str, *,
                  lease_seconds: float = 300.0,
                  now: Optional[float] = None) -> bool:
        """Extend a live lease.  Zombies (expired lease) are refused."""
        stamp = self._now(now)
        with self._lock:
            row = self._get_row(str(item_id))
            if row is None or row["state"] != "leased" \
                    or row["owner"] != str(owner) \
                    or float(row["lease_expires_at"]) <= stamp:
                return False
            self._conn.execute(
                "UPDATE work_items SET lease_expires_at=?, heartbeat_at=?, "
                "updated_at=? WHERE item_id=?",
                (stamp + max(1.0, float(lease_seconds)), stamp, stamp,
                 str(item_id)))
            return True

    def complete(self, item_id: str, owner: str, *,
                 result: Optional[Dict[str, Any]] = None,
                 now: Optional[float] = None) -> bool:
        """Complete a leased item idempotently.

        A second completion is a no-op that keeps the first result.
        Completion by a non-owner, or after the lease expired (the work
        may already have been reclaimed), is refused.
        """
        stamp = self._now(now)
        with self._lock:
            row = self._get_row(str(item_id))
            if row is None:
                return False
            if row["state"] == "completed":
                return True  # idempotent: first result stands
            if row["state"] != "leased" or row["owner"] != str(owner) \
                    or float(row["lease_expires_at"]) <= stamp:
                return False
            self._conn.execute(
                "UPDATE work_items SET state='completed', result_json=?, "
                "error='', updated_at=? WHERE item_id=?",
                (json.dumps(result or {}, default=str), stamp, str(item_id)))
            return True

    def fail(self, item_id: str, owner: str, *, error: str = "",
             retry: bool = True, max_attempts: int = 3,
             now: Optional[float] = None) -> bool:
        """Release a leased item after failure; requeue while attempts allow."""
        stamp = self._now(now)
        with self._lock:
            row = self._get_row(str(item_id))
            if row is None or row["state"] in _TERMINAL:
                return row is not None and row["state"] == "failed"
            if row["state"] != "leased" or row["owner"] != str(owner) \
                    or float(row["lease_expires_at"]) <= stamp:
                return False
            exhausted = not retry or int(row["attempts"]) >= max(1, int(max_attempts))
            state = "failed" if exhausted else "queued"
            self._conn.execute(
                "UPDATE work_items SET state=?, owner='', lease_expires_at=0, "
                "error=?, updated_at=? WHERE item_id=?",
                (state, str(error or "")[:512], stamp, str(item_id)))
            return True

    def cancel(self, item_id: str, *, reason: str = "",
               now: Optional[float] = None) -> bool:
        """Terminally cancel queued/leased work (e.g. budget-skipped).

        Idempotent for already-terminal items: their recorded outcome
        is never rewritten.
        """
        stamp = self._now(now)
        with self._lock:
            row = self._get_row(str(item_id))
            if row is None:
                return False
            if row["state"] in _TERMINAL:
                return True
            self._conn.execute(
                "UPDATE work_items SET state='cancelled', owner='', "
                "lease_expires_at=0, error=?, updated_at=? WHERE item_id=?",
                (str(reason or "")[:512], stamp, str(item_id)))
            return True

    # -- reads -------------------------------------------------------------

    def get(self, item_id: str) -> Optional[WorkItem]:
        with self._lock:
            row = self._get_row(str(item_id))
            return self._row_to_item(row) if row else None

    def items(self, *, state: str = "", lane: str = "",
              limit: int = 1000) -> List[WorkItem]:
        query = "SELECT * FROM work_items WHERE 1=1"
        params: List[Any] = []
        if state:
            query += " AND state = ?"
            params.append(state)
        if lane:
            query += " AND lane = ?"
            params.append(lane)
        query += " ORDER BY priority DESC, created_at ASC, item_id ASC LIMIT ?"
        params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
            return [self._row_to_item(r) for r in rows]

    def summary(self, now: Optional[float] = None) -> Dict[str, Any]:
        with self._lock:
            self.reclaim_expired(now)
            counts = {name: 0 for name in STATES}
            by_lane: Dict[str, Dict[str, int]] = {}
            attempts = reclaims = 0
            for row in self._conn.execute(
                    "SELECT state, lane, attempts, reclaims FROM work_items"):
                counts[row["state"]] = counts.get(row["state"], 0) + 1
                lane_counts = by_lane.setdefault(row["lane"] or "(none)", {})
                lane_counts[row["state"]] = lane_counts.get(row["state"], 0) + 1
                attempts += int(row["attempts"])
                reclaims += int(row["reclaims"])
            total = sum(counts.values())
            return {
                "total": total, "counts": counts,
                "by_lane": dict(sorted(by_lane.items())),
                "attempts": attempts, "reclaims": reclaims,
                "complete": total > 0 and counts.get("queued", 0) == 0
                            and counts.get("leased", 0) == 0,
                "persisted": self.path != ":memory:",
            }

    def to_dict(self, *, limit: int = 200) -> Dict[str, Any]:
        return {"summary": self.summary(),
                "items": [i.to_dict() for i in self.items(limit=limit)]}

    def close(self) -> None:
        with self._lock:
            self._conn.close()
