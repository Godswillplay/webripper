"""
WebRipper Recon 5.0 — Finding Clustering Engine.

Clusters findings with SimHash Hamming distance <= 4.
Groups near-duplicate findings into a single representative finding.
The representative finding retains its primary details and accumulates
metadata["grouped_locations"] with details of all clustered instances.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple
from .simhash import (
    compute_finding_simhash,
    extract_endpoint_shape,
    simhash_hamming_distance,
)


_CONFIDENCE_RANK = {
    "VERIFIED": 3,
    "LIKELY": 2,
    "POSSIBLE": 1,
    "INFO": 0,
}


def _rep_rank(f: Any) -> Tuple[int, int, int, int]:
    """Rank cluster candidate representatives: VERIFIED > proof_attached > severity > confidence."""
    conf = str(getattr(f, "confidence", "") or "").strip().upper()
    is_verified = 1 if conf == "VERIFIED" else 0
    meta = getattr(f, "metadata", {}) if isinstance(getattr(f, "metadata", None), dict) else {}
    has_proof = 1 if (meta.get("proof_attached") is True or bool(meta.get("proof"))) else 0
    sev = getattr(f, "severity", None)
    sev_weight = getattr(sev, "weight", 0) if sev is not None else 0
    conf_tier = _CONFIDENCE_RANK.get(conf, 1)
    return (is_verified, has_proof, sev_weight, conf_tier)


class _FindingCluster:
    """Internal cluster container."""

    def __init__(self, rep: Any, rep_hash: int, shape: str, category: str):
        self.rep = rep
        self.rep_hash = rep_hash
        self.shape = shape
        self.category = category
        self.members: List[Any] = [rep]
        self.member_hashes: List[int] = [rep_hash]


def _extract_location(f: Any) -> Dict[str, Any]:
    """Extract location dictionary from finding."""
    url = getattr(f, "url", "")
    metadata = getattr(f, "metadata", {}) if isinstance(getattr(f, "metadata", None), dict) else {}
    method = metadata.get("method", "GET")

    # Try attribute, then metadata
    param = getattr(f, "parameter", None)
    if param is None:
        param = metadata.get("parameter", "")
    if param is None:
        param = ""

    evidence = getattr(f, "evidence", "")
    return {
        "url": url,
        "method": method,
        "parameter": param,
        "evidence": evidence,
    }


def cluster_findings(
    findings: List[Any],
    max_distance: int = 4,
) -> List[Any]:
    """
    Cluster findings using 64-bit SimHash locality-sensitive fingerprints.

    Findings with Hamming distance <= max_distance (default 4) are grouped
    into a single representative finding. The representative finding keeps
    its primary details and accumulates:
      metadata["grouped_locations"] = [
          {"url": f.url, "method": f.metadata.get("method", "GET"), "parameter": f.parameter, "evidence": f.evidence},
          ...
      ]

    Returns deduplicated list of representative findings.
    """
    if not findings:
        return []

    clusters: List[_FindingCluster] = []

    for f in findings:
        url = getattr(f, "url", "")
        category = getattr(f, "category", "")
        title = getattr(f, "title", "")
        evidence = getattr(f, "evidence", "")

        shape = extract_endpoint_shape(url)
        f_hash = compute_finding_simhash(
            category=category,
            title=title,
            endpoint_shape=shape,
            evidence=evidence,
        )

        # Store simhash in metadata if finding has metadata
        if hasattr(f, "metadata") and isinstance(f.metadata, dict):
            f.metadata["simhash"] = f_hash
            f.metadata["endpoint_shape"] = shape

        # Find best matching cluster within max_distance
        best_cluster: Optional[_FindingCluster] = None
        best_dist = max_distance + 1

        cat_norm = (category or "").lower().strip()
        for c in clusters:
            if c.category != cat_norm:
                continue
            # Check distance to representative
            dist = simhash_hamming_distance(f_hash, c.rep_hash)
            # Also check if matching any member
            if dist > max_distance:
                min_member_dist = min(simhash_hamming_distance(f_hash, mh) for mh in c.member_hashes)
                if min_member_dist <= max_distance:
                    dist = min_member_dist

            if dist <= max_distance and dist < best_dist:
                best_dist = dist
                best_cluster = c

        if best_cluster is not None:
            best_cluster.members.append(f)
            best_cluster.member_hashes.append(f_hash)
        else:
            clusters.append(_FindingCluster(rep=f, rep_hash=f_hash, shape=shape, category=cat_norm))

    # Assemble deduplicated findings
    deduplicated: List[Any] = []
    for c in clusters:
        rep = max(c.members, key=_rep_rank)
        if not hasattr(rep, "metadata") or not isinstance(rep.metadata, dict):
            rep.metadata = {}

        # Collect and deduplicate all locations from cluster members
        locations: List[Dict[str, Any]] = []
        seen_locs: Set[Tuple[str, str, str, str]] = set()
        for m in c.members:
            m_meta = getattr(m, "metadata", {}) if isinstance(getattr(m, "metadata", None), dict) else {}
            if "grouped_locations" in m_meta and isinstance(m_meta["grouped_locations"], list):
                member_locs = m_meta["grouped_locations"]
            else:
                member_locs = [_extract_location(m)]
            for loc in member_locs:
                if not isinstance(loc, dict):
                    continue
                loc_key = (
                    str(loc.get("url", "")),
                    str(loc.get("method", "GET")),
                    str(loc.get("parameter", "")),
                    str(loc.get("evidence", "")),
                )
                if loc_key not in seen_locs:
                    seen_locs.add(loc_key)
                    locations.append(loc)

        if len(c.members) > 1 or len(locations) > 1:
            rep.metadata["grouped_locations"] = locations
            rep.metadata["cluster_size"] = len(locations)

        # Store parameter info cleanly in metadata (without monkey-patching Finding attributes)
        params = sorted({str(loc["parameter"]) for loc in locations if loc.get("parameter")})
        if params:
            if not rep.metadata.get("parameter"):
                rep.metadata["parameter"] = params[0]
            rep.metadata["parameters"] = params

        deduplicated.append(rep)

    return deduplicated
