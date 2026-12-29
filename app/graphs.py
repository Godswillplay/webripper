"""Asset graph + exploration graph, persisted and exportable.

Clean-room design with two linked graphs instead of one bag of URLs:

* The **asset graph** is what exists: hosts, endpoints, parameters,
  identities, addressable objects and findings, joined by ``discovered``
  edges.  Keys are redacted identities (parameter *names*, never values;
  identity *labels*, never credentials), so the graph is safe to export.
* The **exploration graph** is what was done about it: one objective
  node per hypothesis, ``anchored`` to the asset endpoint it concerns,
  with a ``tested`` / ``confirmed`` / ``refuted`` edge recording the
  outcome.  Skipped and inconclusive objectives stay visible as tested
  edges with their state in attributes -- absence of testing is data,
  not a silent gap.

Coverage is computed from the graph itself (endpoints with at least
one settled exploration edge over all asset endpoints), which makes
the denominator auditable: every endpoint in it is a node you can
inspect.  Both graphs persist in SQLite and export as JSON or GraphML.
Ingestion is idempotent, so re-running or resuming never duplicates
nodes or edges.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit
from xml.sax.saxutils import escape as _xml_escape, quoteattr as _xml_quote

from .ledger import redact_url

GRAPHS = ("asset", "exploration")
NODE_KINDS = ("host", "endpoint", "param", "identity", "object",
              "finding", "objective")
EDGE_TYPES = ("discovered", "anchored", "tested", "confirmed", "refuted")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS graph_nodes (
    node_id TEXT PRIMARY KEY,
    graph TEXT NOT NULL,
    kind TEXT NOT NULL,
    node_key TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    attrs_json TEXT NOT NULL DEFAULT '{}',
    first_seen REAL NOT NULL DEFAULT 0,
    last_seen REAL NOT NULL DEFAULT 0,
    UNIQUE(graph, kind, node_key)
);
CREATE TABLE IF NOT EXISTS graph_edges (
    edge_id TEXT PRIMARY KEY,
    graph TEXT NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    attrs_json TEXT NOT NULL DEFAULT '{}',
    first_seen REAL NOT NULL DEFAULT 0,
    last_seen REAL NOT NULL DEFAULT 0,
    UNIQUE(graph, src, dst, edge_type)
);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_kind ON graph_nodes(graph, kind);
CREATE INDEX IF NOT EXISTS idx_graph_edges_src ON graph_edges(src);
CREATE INDEX IF NOT EXISTS idx_graph_edges_dst ON graph_edges(dst);
"""

_MAX_NODES = 20000
_MAX_EDGES = 60000


def _node_id(graph: str, kind: str, key: str) -> str:
    digest = hashlib.sha256(f"{graph}\0{kind}\0{key}".encode()).hexdigest()
    return f"{kind}-{digest[:16]}"


def _edge_id(graph: str, src: str, dst: str, edge_type: str) -> str:
    digest = hashlib.sha256(
        f"{graph}\0{src}\0{dst}\0{edge_type}".encode()).hexdigest()
    return f"edge-{digest[:16]}"


def endpoint_key(url: str) -> str:
    """Redacted endpoint identity: origin + path + parameter names only."""
    clean = redact_url(str(url or ""))
    try:
        parts = urlsplit(clean)
    except ValueError:
        return clean[:512]
    if not parts.netloc:
        return clean[:512]
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    base = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
    return base + (("?" + "&".join(names)) if names else "")


class DualGraphStore:
    """SQLite-backed asset + exploration graphs with anchors."""

    def __init__(self, path: str = ":memory:") -> None:
        self.path = path or ":memory:"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False,
                                     isolation_level=None, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        self.dropped_nodes = 0
        self.dropped_edges = 0
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 30000")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)

    # -- primitives --------------------------------------------------------

    def upsert_node(self, graph: str, kind: str, key: str, *,
                    label: str = "",
                    attrs: Optional[Dict[str, Any]] = None) -> str:
        if graph not in GRAPHS or kind not in NODE_KINDS or not key:
            raise ValueError(f"invalid node {graph}/{kind}")
        node_id = _node_id(graph, kind, key)
        now = time.time()
        with self._lock:
            existing = self._conn.execute(
                "SELECT attrs_json FROM graph_nodes WHERE node_id = ?",
                (node_id,)).fetchone()
            if existing is None:
                count = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM graph_nodes").fetchone()["c"]
                if count >= _MAX_NODES:
                    self.dropped_nodes += 1
                    return node_id
                self._conn.execute(
                    "INSERT INTO graph_nodes (node_id, graph, kind, node_key,"
                    " label, attrs_json, first_seen, last_seen)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (node_id, graph, kind, key[:1024], (label or key)[:512],
                     json.dumps(attrs or {}, default=str), now, now))
            else:
                merged = {}
                try:
                    merged = json.loads(existing["attrs_json"] or "{}")
                except ValueError:
                    merged = {}
                merged.update(attrs or {})
                self._conn.execute(
                    "UPDATE graph_nodes SET attrs_json = ?, last_seen = ?"
                    " WHERE node_id = ?",
                    (json.dumps(merged, default=str), now, node_id))
        return node_id

    def add_edge(self, graph: str, src: str, dst: str, edge_type: str, *,
                 attrs: Optional[Dict[str, Any]] = None) -> str:
        if graph not in GRAPHS or edge_type not in EDGE_TYPES:
            raise ValueError(f"invalid edge {graph}/{edge_type}")
        edge_id = _edge_id(graph, src, dst, edge_type)
        now = time.time()
        with self._lock:
            existing = self._conn.execute(
                "SELECT attrs_json FROM graph_edges WHERE edge_id = ?",
                (edge_id,)).fetchone()
            if existing is None:
                count = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM graph_edges").fetchone()["c"]
                if count >= _MAX_EDGES:
                    self.dropped_edges += 1
                    return edge_id
                self._conn.execute(
                    "INSERT INTO graph_edges (edge_id, graph, src, dst,"
                    " edge_type, attrs_json, first_seen, last_seen)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (edge_id, graph, src, dst, edge_type,
                     json.dumps(attrs or {}, default=str), now, now))
            else:
                merged = {}
                try:
                    merged = json.loads(existing["attrs_json"] or "{}")
                except ValueError:
                    merged = {}
                merged.update(attrs or {})
                self._conn.execute(
                    "UPDATE graph_edges SET attrs_json = ?, last_seen = ?"
                    " WHERE edge_id = ?",
                    (json.dumps(merged, default=str), now, edge_id))
        return edge_id

    # -- ingestion ---------------------------------------------------------

    def _asset_endpoint(self, url: str, *, method: str = "",
                        origin: str = "") -> Optional[str]:
        clean = redact_url(str(url or ""))
        parts = urlsplit(clean) if clean else None
        if parts is None or parts.scheme.lower() not in ("http", "https") \
                or not parts.netloc:
            return None
        host_key = f"{parts.scheme}://{parts.netloc}"
        host_id = self.upsert_node("asset", "host", host_key, label=parts.netloc)
        key = endpoint_key(clean)
        endpoint_id = self.upsert_node(
            "asset", "endpoint", key, label=parts.path or "/",
            attrs={"method": method.upper()} if method else {})
        self.add_edge("asset", host_id, endpoint_id, "discovered",
                      attrs={"origin": origin} if origin else {})
        for name, _value in parse_qsl(parts.query, keep_blank_values=True):
            param_id = self.upsert_node(
                "asset", "param", f"{key}#{name}", label=name)
            self.add_edge("asset", endpoint_id, param_id, "discovered")
            if name.lower() == "id" or name.lower().endswith("_id"):
                object_id = self.upsert_node(
                    "asset", "object", f"{key}#{name}",
                    label=f"object via {name}",
                    attrs={"via_param": name})
                self.add_edge("asset", endpoint_id, object_id, "discovered")
        segments = [s for s in parts.path.split("/") if s]
        if any(s.isdigit() for s in segments):
            object_id = self.upsert_node(
                "asset", "object", f"{key}#path-segment",
                label="object via numeric path segment",
                attrs={"via_param": "path-segment"})
            self.add_edge("asset", endpoint_id, object_id, "discovered")
        return endpoint_id

    def ingest_recon(self, recon: Any, *, traffic_ledger: Any = None,
                     hypotheses: Sequence[Any] = ()) -> Dict[str, Any]:
        """Fold a finished (or in-progress) recon into both graphs.

        Idempotent: the same recon ingested twice yields the same graph.
        No credential values are stored -- identities are labels only,
        endpoint keys carry parameter names only.
        """
        target = str(getattr(recon, "url", "") or "")
        self._asset_endpoint(target, origin="target")

        rip = getattr(recon, "rip_report", None)
        if rip is not None:
            for page in getattr(rip, "pages", []) or []:
                self._asset_endpoint(str(page), origin="crawl")
            for f in getattr(rip, "files", []) or []:
                self._asset_endpoint(str(getattr(f, "url", "") or ""),
                                     origin="crawl")
            for req in getattr(rip, "captured_requests", []) or []:
                if isinstance(req, dict):
                    endpoint_id = self._asset_endpoint(
                        str(req.get("url", "") or ""),
                        method=str(req.get("method", "GET")), origin="captured")
                    if endpoint_id:
                        key = endpoint_key(str(req.get("url", "") or ""))
                        for field_name in ("params", "body_params",
                                           "form_fields", "json_keys"):
                            value = req.get(field_name)
                            names = list(value) if isinstance(
                                value, (dict, list, tuple)) else []
                            for name in names:
                                param_id = self.upsert_node(
                                    "asset", "param", f"{key}#{name}",
                                    label=str(name))
                                self.add_edge("asset", endpoint_id, param_id,
                                              "discovered",
                                              attrs={"origin": "captured"})
        if traffic_ledger is not None:
            for row in getattr(traffic_ledger, "rows", []) or []:
                self._asset_endpoint(str(getattr(row, "url", "") or ""),
                                     method=str(getattr(row, "method", "")),
                                     origin=str(getattr(row, "source", "")))

        # Identities: labels only, derived from configuration presence.
        settings = getattr(recon, "settings", None) or {}
        identity_labels: List[str] = []
        if isinstance(settings, dict):
            if settings.get("auth_context_name"):
                identity_labels.append(str(settings["auth_context_name"]))
            if settings.get("identity_a_cookie") or settings.get("identity_a_token"):
                identity_labels.append("identity-a")
            if settings.get("identity_b_cookie") or settings.get("identity_b_token"):
                identity_labels.append("identity-b")
            if settings.get("auth_cookie") or settings.get("auth_token"):
                identity_labels.append("authenticated")
        host_parts = urlsplit(redact_url(target)) if target else None
        if host_parts is not None and host_parts.netloc:
            host_id = self.upsert_node(
                "asset", "host",
                f"{host_parts.scheme}://{host_parts.netloc}",
                label=host_parts.netloc)
            for label in dict.fromkeys(identity_labels):
                identity_id = self.upsert_node(
                    "asset", "identity", f"{host_parts.netloc}#{label}",
                    label=label)
                self.add_edge("asset", host_id, identity_id, "discovered")

        # Findings as asset nodes anchored to their endpoint.
        for result in getattr(recon, "scan_results", []) or []:
            scanner = str(getattr(result, "scanner_name", "") or "")
            for finding in getattr(result, "findings", []) or []:
                url = str(getattr(finding, "url", "") or "")
                endpoint_id = self._asset_endpoint(url, origin=scanner)
                title = str(getattr(finding, "title", "") or "")[:200]
                severity = getattr(finding, "severity", "")
                severity = severity.value if hasattr(severity, "value") \
                    else str(severity)
                confidence = getattr(finding, "confidence", "")
                confidence = confidence.value if hasattr(confidence, "value") \
                    else str(confidence)
                finding_key = f"{endpoint_key(url) if url else target}|{scanner}|{title}"
                finding_id = self.upsert_node(
                    "asset", "finding", finding_key, label=title,
                    attrs={"scanner": scanner, "severity": severity,
                           "confidence": confidence,
                           "category": str(getattr(finding, "category", ""))})
                if endpoint_id:
                    self.add_edge("asset", endpoint_id, finding_id, "discovered",
                                  attrs={"scanner": scanner})

        # Exploration: one objective per hypothesis, anchored to its asset.
        for hyp in hypotheses or ():
            endpoint = str(getattr(hyp, "endpoint", "") or "")
            endpoint_id = self._asset_endpoint(
                endpoint, method=str(getattr(hyp, "method", "GET")),
                origin="hypothesis")
            family = str(getattr(hyp, "check_family", "") or "")
            param = str(getattr(hyp, "param", "") or "")
            objective_key = "|".join([
                endpoint_key(endpoint), str(getattr(hyp, "method", "GET")).upper(),
                family, param.lower()])
            state = str(getattr(hyp, "state", "pending") or "pending")
            objective_id = self.upsert_node(
                "exploration", "objective", objective_key,
                label=str(getattr(hyp, "title", "") or objective_key)[:200],
                attrs={"check_family": family,
                       "scanner": str(getattr(hyp, "scanner", "") or ""),
                       "state": state,
                       "priority": float(getattr(hyp, "priority", 0.0) or 0.0),
                       "hypothesis_id": str(getattr(hyp, "hyp_id", "") or ""),
                       "evidence_refs": list(getattr(hyp, "evidence_refs", []) or []),
                       "outcome_reason": str(getattr(hyp, "outcome_reason", "") or "")})
            if endpoint_id:
                # Anchor: exploration node pinned to its asset node.
                self.add_edge("exploration", objective_id, endpoint_id,
                              "anchored",
                              attrs={"check_family": family, "state": state})
                edge_type = {"confirmed": "confirmed",
                             "refuted": "refuted"}.get(state, "tested")
                self.add_edge("exploration", objective_id, endpoint_id,
                              edge_type,
                              attrs={"check_family": family, "state": state})
                if param:
                    key = endpoint_key(endpoint)
                    param_id = self.upsert_node(
                        "asset", "param", f"{key}#{param}", label=param)
                    self.add_edge("asset", endpoint_id, param_id, "discovered")
        return self.summary()

    # -- reads / coverage / export ------------------------------------------

    def nodes(self, *, graph: str = "", kind: str = "",
              limit: int = 5000) -> List[Dict[str, Any]]:
        query = "SELECT * FROM graph_nodes WHERE 1=1"
        params: List[Any] = []
        if graph:
            query += " AND graph = ?"
            params.append(graph)
        if kind:
            query += " AND kind = ?"
            params.append(kind)
        query += " ORDER BY graph, kind, node_key LIMIT ?"
        params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [{"id": r["node_id"], "graph": r["graph"], "kind": r["kind"],
                 "key": r["node_key"], "label": r["label"],
                 "attrs": json.loads(r["attrs_json"] or "{}")}
                for r in rows]

    def edges(self, *, graph: str = "", edge_type: str = "",
              limit: int = 10000) -> List[Dict[str, Any]]:
        query = "SELECT * FROM graph_edges WHERE 1=1"
        params: List[Any] = []
        if graph:
            query += " AND graph = ?"
            params.append(graph)
        if edge_type:
            query += " AND edge_type = ?"
            params.append(edge_type)
        query += " ORDER BY graph, edge_type, src, dst LIMIT ?"
        params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [{"id": r["edge_id"], "graph": r["graph"], "src": r["src"],
                 "dst": r["dst"], "type": r["edge_type"],
                 "attrs": json.loads(r["attrs_json"] or "{}")}
                for r in rows]

    def coverage(self) -> Dict[str, Any]:
        """Coverage computed from the graph, with an auditable denominator."""
        with self._lock:
            endpoints = [r["node_id"] for r in self._conn.execute(
                "SELECT node_id FROM graph_nodes "
                "WHERE graph='asset' AND kind='endpoint'")]
            settled_dst = set()
            tested_dst = set()
            outcome_counts: Dict[str, int] = {}
            for row in self._conn.execute(
                    "SELECT dst, edge_type, attrs_json FROM graph_edges "
                    "WHERE graph='exploration' AND edge_type IN "
                    "('tested', 'confirmed', 'refuted')"):
                tested_dst.add(row["dst"])
                state = ""
                try:
                    state = str(json.loads(row["attrs_json"] or "{}")
                                .get("state", ""))
                except ValueError:
                    state = ""
                outcome_counts[state or row["edge_type"]] = \
                    outcome_counts.get(state or row["edge_type"], 0) + 1
                if row["edge_type"] in ("confirmed", "refuted") \
                        or state in ("inconclusive",):
                    settled_dst.add(row["dst"])
            objectives = self._conn.execute(
                "SELECT COUNT(*) AS c FROM graph_nodes "
                "WHERE graph='exploration' AND kind='objective'"
            ).fetchone()["c"]
            anchors = self._conn.execute(
                "SELECT COUNT(*) AS c FROM graph_edges "
                "WHERE graph='exploration' AND edge_type='anchored'"
            ).fetchone()["c"]
        total = len(endpoints)
        covered = len([e for e in endpoints if e in settled_dst])
        touched = len([e for e in endpoints if e in tested_dst])
        return {
            "asset_endpoints": total,
            "endpoints_with_settled_objective": covered,
            "endpoints_touched": touched,
            "coverage_percent": round(100.0 * covered / total, 1) if total else 0.0,
            "objectives": int(objectives),
            "anchors": int(anchors),
            "objective_outcomes": dict(sorted(outcome_counts.items())),
        }

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            node_counts: Dict[str, int] = {}
            for row in self._conn.execute(
                    "SELECT graph, kind, COUNT(*) AS c FROM graph_nodes "
                    "GROUP BY graph, kind"):
                node_counts[f"{row['graph']}:{row['kind']}"] = int(row["c"])
            edge_counts: Dict[str, int] = {}
            for row in self._conn.execute(
                    "SELECT graph, edge_type, COUNT(*) AS c FROM graph_edges "
                    "GROUP BY graph, edge_type"):
                edge_counts[f"{row['graph']}:{row['edge_type']}"] = int(row["c"])
        return {
            "nodes": node_counts, "edges": edge_counts,
            "total_nodes": sum(node_counts.values()),
            "total_edges": sum(edge_counts.values()),
            "dropped_nodes": self.dropped_nodes,
            "dropped_edges": self.dropped_edges,
            "coverage": self.coverage(),
            "persisted": self.path != ":memory:",
        }

    def to_dict(self, *, node_limit: int = 500,
                edge_limit: int = 1000) -> Dict[str, Any]:
        return {"summary": self.summary(),
                "nodes": self.nodes(limit=node_limit),
                "edges": self.edges(limit=edge_limit)}

    def export_json(self) -> str:
        return json.dumps(
            {"summary": self.summary(),
             "nodes": self.nodes(limit=_MAX_NODES),
             "edges": self.edges(limit=_MAX_EDGES)},
            indent=2, default=str)

    def export_graphml(self) -> str:
        """GraphML export (both graphs, graph/kind/type as attributes)."""
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
            '  <key id="graph" for="node" attr.name="graph" attr.type="string"/>',
            '  <key id="kind" for="node" attr.name="kind" attr.type="string"/>',
            '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
            '  <key id="key" for="node" attr.name="key" attr.type="string"/>',
            '  <key id="egraph" for="edge" attr.name="graph" attr.type="string"/>',
            '  <key id="etype" for="edge" attr.name="type" attr.type="string"/>',
            '  <graph id="webripper" edgedefault="directed">',
        ]
        for node in self.nodes(limit=_MAX_NODES):
            lines.append(f'    <node id={_xml_quote(node["id"])}>')
            for attr in ("graph", "kind", "label", "key"):
                lines.append(
                    f'      <data key="{attr}">'
                    f'{_xml_escape(str(node[attr]))}</data>')
            lines.append("    </node>")
        for edge in self.edges(limit=_MAX_EDGES):
            lines.append(
                f'    <edge id={_xml_quote(edge["id"])} '
                f'source={_xml_quote(edge["src"])} '
                f'target={_xml_quote(edge["dst"])}>')
            lines.append(
                f'      <data key="egraph">{_xml_escape(edge["graph"])}</data>')
            lines.append(
                f'      <data key="etype">{_xml_escape(edge["type"])}</data>')
            lines.append("    </edge>")
        lines.append("  </graph>")
        lines.append("</graphml>")
        return "\n".join(lines) + "\n"

    def save_exports(self, json_path: str = "", graphml_path: str = "") -> Dict[str, str]:
        written: Dict[str, str] = {}
        if json_path:
            with open(json_path, "w", encoding="utf-8") as fh:
                fh.write(self.export_json())
            written["json"] = json_path
        if graphml_path:
            with open(graphml_path, "w", encoding="utf-8") as fh:
                fh.write(self.export_graphml())
            written["graphml"] = graphml_path
        return written

    def close(self) -> None:
        with self._lock:
            self._conn.close()
