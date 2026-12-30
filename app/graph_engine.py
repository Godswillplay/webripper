"""Reusable typed graph engine (Wave 1, v1).

One deterministic, bounded, dependency-free graph for every lane that
reasons about relationships: AD attack paths first, then cloud IAM,
K8s RBAC, DB privileges and network reachability (specialist plan
§5/§7.2).  Lanes emit typed nodes/edges with a citation per edge (the
source object/record the edge was read from); the engine answers
shortest-path, reachability and choke-point (removal-impact) queries.

Determinism: adjacency is always traversed in sorted (kind, dst)
order and every result list is sorted, so identical input yields
identical output.  Bounds: node/edge caps with a ``truncated`` flag
and dropped counters -- a lane that hits a cap says so instead of
silently analysing a partial graph.  No I/O, no network, no deps.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_MAX_NODES = 20000
DEFAULT_MAX_EDGES = 100000
_MAX_CHOKE_CANDIDATES = 50


@dataclass
class Node:
    id: str
    type: str = "unknown"
    label: str = ""
    attrs: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "type": self.type,
                "label": self.label or self.id, "attrs": dict(self.attrs)}


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: str
    attrs: Tuple[Tuple[str, Any], ...] = ()
    citation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"from": self.src, "edge": self.kind, "to": self.dst,
                "citation": self.citation, "attrs": dict(self.attrs)}


@dataclass(frozen=True)
class Path:
    """One directed path: nodes[0] -edges[0]-> nodes[1] ... -> nodes[-1]."""
    nodes: Tuple[str, ...]
    edges: Tuple[Edge, ...] = ()

    @property
    def length(self) -> int:
        return len(self.edges)

    @property
    def source(self) -> str:
        return self.nodes[0] if self.nodes else ""

    @property
    def target(self) -> str:
        return self.nodes[-1] if self.nodes else ""

    def to_text(self) -> str:
        if not self.nodes:
            return ""
        out = [self.nodes[0]]
        for edge in self.edges:
            out.append(f"-[{edge.kind}]-> {edge.dst}")
        return " ".join(out)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source, "target": self.target,
            "length": self.length, "path": self.to_text(),
            "nodes": list(self.nodes),
            "steps": [e.to_dict() for e in self.edges],
        }


class Graph:
    """Bounded typed directed graph with deterministic queries."""

    def __init__(self, *, max_nodes: int = DEFAULT_MAX_NODES,
                 max_edges: int = DEFAULT_MAX_EDGES) -> None:
        self.max_nodes = max(1, int(max_nodes))
        self.max_edges = max(1, int(max_edges))
        self.nodes: Dict[str, Node] = {}
        self.edges: List[Edge] = []
        self._edge_keys: Set[Tuple[str, str, str]] = set()
        self._out: Dict[str, List[Edge]] = defaultdict(list)
        self._in: Dict[str, List[Edge]] = defaultdict(list)
        self.truncated = False
        self.dropped_nodes = 0
        self.dropped_edges = 0
        self._sorted_cache: Dict[Tuple[str, str], List[Edge]] = {}

    # -- construction -----------------------------------------------------

    def add_node(self, node_id: Any, *, type: str = "unknown",
                 label: str = "",
                 attrs: Optional[Dict[str, Any]] = None) -> Optional[Node]:
        """Add (or enrich) a node.  Returns None when the cap drops it."""
        nid = str(node_id or "").strip()
        if not nid:
            return None
        existing = self.nodes.get(nid)
        if existing is not None:
            if type and existing.type == "unknown":
                existing.type = str(type)
            if label and not existing.label:
                existing.label = str(label)
            for key, value in (attrs or {}).items():
                existing.attrs.setdefault(key, value)
            return existing
        if len(self.nodes) >= self.max_nodes:
            self.truncated = True
            self.dropped_nodes += 1
            return None
        node = Node(id=nid, type=str(type or "unknown"),
                    label=str(label or ""), attrs=dict(attrs or {}))
        self.nodes[nid] = node
        return node

    def add_edge(self, src: Any, dst: Any, kind: Any, *,
                 attrs: Optional[Dict[str, Any]] = None,
                 citation: str = "") -> Optional[Edge]:
        """Add a typed edge; endpoints auto-created (type ``unknown``).

        Self-loops and exact duplicates are ignored.  Returns None when
        a cap drops the edge (``truncated`` is set).
        """
        s, d, k = str(src or "").strip(), str(dst or "").strip(), \
            str(kind or "").strip()
        if not s or not d or not k or s == d:
            return None
        key = (s, k, d)
        if key in self._edge_keys:
            return None
        if len(self.edges) >= self.max_edges:
            self.truncated = True
            self.dropped_edges += 1
            return None
        if self.add_node(s) is None or self.add_node(d) is None:
            self.dropped_edges += 1
            return None
        edge = Edge(src=s, dst=d, kind=k,
                    attrs=tuple(sorted((attrs or {}).items(),
                                       key=lambda kv: str(kv[0]))),
                    citation=str(citation or ""))
        self._edge_keys.add(key)
        self.edges.append(edge)
        self._out[s].append(edge)
        self._in[d].append(edge)
        self._sorted_cache.clear()
        return edge

    # -- adjacency (sorted views; the determinism contract) ---------------

    def out_edges(self, node_id: str) -> List[Edge]:
        key = ("out", node_id)
        cached = self._sorted_cache.get(key)
        if cached is None:
            cached = sorted(self._out.get(node_id, ()),
                            key=lambda e: (e.kind, e.dst))
            self._sorted_cache[key] = cached
        return cached

    def in_edges(self, node_id: str) -> List[Edge]:
        key = ("in", node_id)
        cached = self._sorted_cache.get(key)
        if cached is None:
            cached = sorted(self._in.get(node_id, ()),
                            key=lambda e: (e.kind, e.src))
            self._sorted_cache[key] = cached
        return cached

    # -- reachability -------------------------------------------------------

    def reachable_from(self, src: str, *,
                       max_depth: Optional[int] = None) -> Set[str]:
        """Nodes reachable from *src* (excluding *src* itself)."""
        if src not in self.nodes:
            return set()
        seen: Set[str] = set()
        queue: deque = deque([(src, 0)])
        visited = {src}
        while queue:
            current, depth = queue.popleft()
            if max_depth is not None and depth >= max_depth:
                continue
            for edge in self.out_edges(current):
                if edge.dst not in visited:
                    visited.add(edge.dst)
                    seen.add(edge.dst)
                    queue.append((edge.dst, depth + 1))
        return seen

    def reachable_to(self, dst: str, *,
                     max_depth: Optional[int] = None) -> Set[str]:
        """Nodes that can reach *dst* (excluding *dst* itself)."""
        if dst not in self.nodes:
            return set()
        seen: Set[str] = set()
        queue: deque = deque([(dst, 0)])
        visited = {dst}
        while queue:
            current, depth = queue.popleft()
            if max_depth is not None and depth >= max_depth:
                continue
            for edge in self.in_edges(current):
                if edge.src not in visited:
                    visited.add(edge.src)
                    seen.add(edge.src)
                    queue.append((edge.src, depth + 1))
        return seen

    def can_reach(self, src: str, dst: str, *,
                  max_depth: Optional[int] = None) -> bool:
        if src == dst:
            return src in self.nodes
        return dst in self.reachable_from(src, max_depth=max_depth)

    # -- shortest paths -----------------------------------------------------

    def _distances_to(self, targets: Sequence[str], *,
                      banned: Optional[str] = None,
                      max_depth: Optional[int] = None,
                      ) -> Dict[str, Tuple[int, str, Optional[Edge]]]:
        """Multi-source reverse BFS: node -> (dist, next_hop, edge)."""
        dist: Dict[str, Tuple[int, str, Optional[Edge]]] = {}
        queue: deque = deque()
        for target in sorted(set(targets)):
            if target in self.nodes and target != banned \
                    and target not in dist:
                dist[target] = (0, "", None)
                queue.append(target)
        while queue:
            current = queue.popleft()
            depth = dist[current][0]
            if max_depth is not None and depth >= max_depth:
                continue
            for edge in self.in_edges(current):
                pred = edge.src
                if pred == banned or pred in dist:
                    continue
                dist[pred] = (depth + 1, current, edge)
                queue.append(pred)
        return dist

    @staticmethod
    def _materialise(source: str,
                     dist: Dict[str, Tuple[int, str, Optional[Edge]]],
                     ) -> Path:
        nodes, edges, cursor = [source], [], source
        while dist[cursor][0] > 0:
            _, nxt, edge = dist[cursor]
            assert edge is not None
            edges.append(edge)
            nodes.append(nxt)
            cursor = nxt
        return Path(nodes=tuple(nodes), edges=tuple(edges))

    def shortest_paths(self, src: str, targets: Iterable[str], *,
                       max_depth: Optional[int] = None,
                       max_paths: int = 10) -> List[Path]:
        """Shortest path(s) from *src* to the nearest of *targets*.

        Returns up to ``max_paths`` distinct shortest paths (all of the
        same minimal length), deterministically ordered.  Empty when
        unreachable within ``max_depth``.
        """
        target_set = {t for t in targets if t in self.nodes}
        if src not in self.nodes or not target_set or max_paths < 1:
            return []
        if src in target_set:
            return [Path(nodes=(src,))]
        dist = self._distances_to(sorted(target_set), max_depth=max_depth)
        if src not in dist:
            return []
        best = dist[src][0]
        # Enumerate shortest paths by walking only edges that strictly
        # decrease the distance-to-target; bounded by max_paths.
        results: List[Path] = []

        def walk(node: str, nodes: List[str], edges: List[Edge]) -> None:
            if len(results) >= max_paths:
                return
            if node in target_set and len(edges) == best:
                results.append(Path(nodes=tuple(nodes),
                                    edges=tuple(edges)))
                return
            if len(edges) >= best:
                return
            for edge in self.out_edges(node):
                nxt = edge.dst
                if nxt in dist and dist[nxt][0] == dist[node][0] - 1:
                    walk(nxt, nodes + [nxt], edges + [edge])
                    if len(results) >= max_paths:
                        return

        walk(src, [src], [])
        results.sort(key=lambda p: p.to_text())
        return results

    def paths_to_targets(self, targets: Iterable[str], *,
                         sources: Optional[Iterable[str]] = None,
                         max_depth: Optional[int] = None,
                         max_paths: Optional[int] = None,
                         max_steps: Optional[int] = None) -> List[Path]:
        """One shortest path per source to its nearest target.

        Single reverse BFS (O(N+E)) regardless of source count -- the
        attack-path shape.  Sorted by (length, source).  ``max_paths``
        / ``max_steps`` bound materialisation; callers compare against
        :meth:`reachable_to` counts to flag truncation.
        """
        target_list = sorted({t for t in targets if t in self.nodes})
        if not target_list:
            return []
        dist = self._distances_to(target_list, max_depth=max_depth)
        if sources is None:
            chosen = [n for n in dist if dist[n][0] > 0]
        else:
            chosen = [s for s in dict.fromkeys(sources)
                      if s in dist and dist[s][0] > 0]
        chosen.sort(key=lambda s: (dist[s][0], s))
        paths: List[Path] = []
        steps_used = 0
        for source in chosen:
            if max_paths is not None and len(paths) >= max_paths:
                break
            if max_steps is not None \
                    and steps_used + dist[source][0] > max_steps:
                break
            steps_used += dist[source][0]
            paths.append(self._materialise(source, dist))
        return paths

    # -- choke points ---------------------------------------------------------

    def choke_points(self, targets: Iterable[str], *,
                     sources: Optional[Iterable[str]] = None,
                     max_candidates: int = _MAX_CHOKE_CANDIDATES,
                     min_paths_through: int = 2,
                     max_depth: Optional[int] = None,
                     max_steps: int = 200000,
                     ) -> List[Dict[str, Any]]:
        """Removal-impact choke points on shortest paths to *targets*.

        Candidates are intermediates on >= ``min_paths_through``
        shortest paths (top ``max_candidates`` by through-count); each
        is verified by re-running reachability with the node banned
        and counting sources that lose every path.  Bounded work:
        O(max_candidates * (N+E)).
        """
        target_list = sorted({t for t in targets if t in self.nodes})
        if not target_list:
            return []
        dist = self._distances_to(target_list, max_depth=max_depth)
        if sources is None:
            reachable = sorted(n for n in dist if dist[n][0] > 0)
        else:
            reachable = sorted({s for s in sources
                                if s in dist and dist[s][0] > 0})
        through: Counter = Counter()
        steps_used = 0
        for source in sorted(reachable,
                             key=lambda n: (dist[n][0], n)):
            if steps_used + dist[source][0] > max_steps:
                break
            steps_used += dist[source][0]
            path = self._materialise(source, dist)
            for node in path.nodes[1:-1]:
                through[node] += 1
        candidates = [node for node, count in sorted(
            through.items(), key=lambda kv: (-kv[1], kv[0]))
            if count >= min_paths_through][:max(0, max_candidates)]
        target_set = set(target_list)
        out: List[Dict[str, Any]] = []
        for node in candidates:
            without = self._distances_to(target_list, banned=node,
                                         max_depth=max_depth)
            disconnected = sorted(
                s for s in reachable
                if s != node and s not in target_set
                and (s not in without or without[s][0] == 0))
            out.append({
                "node": node,
                "paths_through": through[node],
                "sources_disconnected_if_removed": len(disconnected),
                "disconnected_sources": disconnected[:15],
            })
        out.sort(key=lambda c: (-c["sources_disconnected_if_removed"],
                                -c["paths_through"], c["node"]))
        return out

    # -- rendering / summary --------------------------------------------------

    def summary(self) -> Dict[str, Any]:
        return {
            "nodes": len(self.nodes), "edges": len(self.edges),
            "node_types": dict(sorted(Counter(
                n.type for n in self.nodes.values()).items())),
            "edge_kinds": dict(sorted(Counter(
                e.kind for e in self.edges).items())),
            "truncated": self.truncated,
            "dropped_nodes": self.dropped_nodes,
            "dropped_edges": self.dropped_edges,
            "max_nodes": self.max_nodes, "max_edges": self.max_edges,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": [self.nodes[n].to_dict() for n in sorted(self.nodes)],
            "edges": [e.to_dict() for e in sorted(
                self.edges, key=lambda e: (e.src, e.kind, e.dst))],
            "summary": self.summary(),
        }
