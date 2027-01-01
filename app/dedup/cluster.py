"""
WebRipper Recon 6.5 — Finding Clustering Engine.

Clusters findings with SimHash Hamming distance <= 4.
Groups near-duplicate findings into a single representative finding.
The representative finding retains its primary details and accumulates
metadata["grouped_locations"] with details of all clustered instances.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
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
    meta = getattr(f, "metadata", None)
    has_proof = 1 if isinstance(meta, dict) and (
        meta.get("proof_attached") is True or meta.get("proof")) else 0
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
        # Unique member hashes, rep first.  Duplicates cannot change
        # the minimum distance to the cluster, so they are not kept.
        self.member_hashes: List[int] = [rep_hash]
        self._member_hash_set: Set[int] = {rep_hash}
        # Max Hamming distance from rep_hash to any member hash.
        # Triangle inequality: no member can be closer to a query
        # than dist(query, rep) - radius, which prunes the member
        # scan for far-away candidate clusters.
        self.radius = 0

    def add_member(self, f: Any, f_hash: int) -> None:
        self.members.append(f)
        if f_hash not in self._member_hash_set:
            self._member_hash_set.add(f_hash)
            self.member_hashes.append(f_hash)
            dist = (f_hash ^ self.rep_hash).bit_count()
            if dist > self.radius:
                self.radius = dist


def _extract_location(f: Any) -> Dict[str, Any]:
    """Extract location dictionary from finding."""
    url = getattr(f, "url", "")
    metadata = getattr(f, "metadata", None)
    if not isinstance(metadata, dict):
        metadata = {}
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


# ---------------------------------------------------------------------------
# Exact Hamming index selection
# ---------------------------------------------------------------------------
# Simhashes from one scan are strongly correlated: shared
# title/category/evidence features make many fingerprint bits
# constant across the batch and the rest biased, so a fixed
# contiguous chunking (the wave-22 index) puts most member hashes
# in a few huge buckets and candidate distance checks dominate
# cluster_findings.  For large batches we therefore choose the
# index from the batch itself:
#
#   * Bits constant across the batch never affect any pairwise
#     distance inside it, so they are dropped (compressed out).
#   * The remaining bits are partitioned into m chunks balancing
#     per-bit discrimination (-log(p^2+(1-p)^2)); any partition is
#     exact by the pigeonhole principle: hashes within
#     max_distance agree within floor(max_distance/m) bits on at
#     least one chunk, so enumerating chunk values within that
#     radius cannot miss a match.
#   * m is chosen by an explicit cost model (variant lookups +
#     expected candidate checks from per-bit flip probabilities +
#     insertion), so uniform hashes keep the cheap exact-chunk
#     index (m = max_distance+1, radius 0) while correlated hashes
#     get wider chunks with radius >= 1 and far smaller buckets.
#
# The choice affects only speed: clustering semantics (rep-distance
# definition, tie-breaking by lowest cluster index) are unchanged
# and pinned against a brute-force reference in tests.

_BIT_TABLES = tuple(
    bytes(1 if (b >> k) & 1 else 0 for b in range(256)) for k in range(8))
_ADAPTIVE_MIN_FINDINGS = 256


def _legacy_chunk_specs(max_distance: int):
    """Fixed contiguous chunks, radius 0 (small batches)."""
    num_chunks = max(5, max_distance + 1)
    specs = []
    base_width = 64 // num_chunks
    rem = 64 % num_chunks
    shift = 0
    for idx in range(num_chunks):
        width = base_width + (1 if idx < rem else 0)
        specs.append((shift, (1 << width) - 1, (0,)))
        shift += width
    return specs


def _adaptive_index(hashes, cat_counts, max_distance):
    """Return (chunk_specs, transform_tables, single_cluster_per_cat).

    chunk_specs: list of (shift, mask, flip_masks) over compressed
    hashes; transform_tables maps raw hash bytes to compressed
    hashes.  single_cluster_per_cat is True when max_distance
    covers every varying bit, so each category forms one cluster.
    """
    from itertools import combinations
    from math import comb, log

    n = len(hashes)
    data = b"".join(h.to_bytes(8, "little") for h in hashes)
    varying = []  # (bit, discrimination weight, flip probability)
    for pos in range(8):
        column = data[pos::8]
        for k in range(8):
            count = sum(column.translate(_BIT_TABLES[k]))
            if 0 < count < n:
                p = count / n
                varying.append((pos * 8 + k,
                                -log(p * p + (1.0 - p) * (1.0 - p)),
                                2.0 * p * (1.0 - p)))
    width_total = len(varying)
    if max_distance >= width_total:
        return None, None, True

    # Expected earlier same-category members per query.
    avg_inserted = sum(c * (c - 1) for c in cat_counts.values()) / (2.0 * n)
    candidates = {max_distance + 1, max_distance // 2 + 1}
    candidates.update(m for m in range(1, 17)
                      if max_distance // m >= 2)
    ordered = sorted(varying, key=lambda item: item[1], reverse=True)

    best = None  # (cost, chunks, radius)
    for m in sorted(candidates):
        if m < 1 or m > width_total:
            continue
        radius = max_distance // m
        chunks: List[List[int]] = [[] for _ in range(m)]
        chunk_flips: List[List[float]] = [[] for _ in range(m)]
        scores = [0.0] * m
        for bit, weight, flip_p in ordered:
            ci = min(range(m), key=scores.__getitem__)
            chunks[ci].append(bit)
            chunk_flips[ci].append(flip_p)
            scores[ci] += weight
        lookups = sum(
            sum(comb(len(ch), k)
                for k in range(min(radius, len(ch)) + 1))
            for ch in chunks)
        if lookups > 512:
            continue
        pool = 0.0
        for flips in chunk_flips:
            # Distribution of chunk Hamming distance between two
            # random batch hashes, capped at radius.
            dist = [1.0]
            for s in flips:
                nd = [0.0] * min(len(dist) + 1, radius + 1)
                for k, v in enumerate(dist):
                    nd[k] += v * (1.0 - s)
                    if k + 1 <= radius:
                        nd[k + 1] += v * s
                dist = nd
            pool += sum(dist)
        cost = lookups + 0.9 * avg_inserted * pool + 0.6 * m
        if best is None or cost < best[0]:
            best = (cost, chunks, radius)
    if best is None:
        return _legacy_chunk_specs(max_distance), None, False

    _cost, chunks, radius = best
    specs = []
    compressed_pos: Dict[int, int] = {}
    shift = 0
    for ch in chunks:
        w = len(ch)
        for j, bit in enumerate(ch):
            compressed_pos[bit] = shift + j
        flips = [0]
        for k in range(1, radius + 1):
            for combo in combinations(range(w), k):
                mask = 0
                for j in combo:
                    mask |= 1 << j
                flips.append(mask)
        specs.append((shift, (1 << w) - 1, tuple(flips)))
        shift += w

    tables = []
    for pos in range(8):
        contrib = []
        for k in range(8):
            cpos = compressed_pos.get(pos * 8 + k)
            contrib.append(1 << cpos if cpos is not None else 0)
        table = [0] * 256
        for b in range(1, 256):
            lsb = b & -b
            table[b] = table[b ^ lsb] | contrib[lsb.bit_length() - 1]
        tables.append(tuple(table))
    return specs, tuple(tables), False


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

    # Precompute hashes/shapes/categories: the adaptive index needs
    # the whole batch's bit distribution before clustering starts.
    # Sequential semantics are preserved -- findings are still
    # clustered in input order against earlier members only.
    hashes: List[int] = []
    shapes: List[str] = []
    cat_norms: List[str] = []
    cat_norm_cache: Dict[Any, str] = {}
    _extract_shape = extract_endpoint_shape
    _compute_simhash = compute_finding_simhash
    for f in findings:
        category = getattr(f, "category", "")
        shape = _extract_shape(getattr(f, "url", ""))
        f_hash = _compute_simhash(
            category=category,
            title=getattr(f, "title", ""),
            endpoint_shape=shape,
            evidence=getattr(f, "evidence", ""),
        )
        metadata = getattr(f, "metadata", None)
        if isinstance(metadata, dict):
            metadata["simhash"] = f_hash
            metadata["endpoint_shape"] = shape
        hashes.append(f_hash)
        shapes.append(shape)
        if isinstance(category, str) or category is None:
            cat_norm = cat_norm_cache.get(category)
            if cat_norm is None:
                cat_norm = (category or "").lower().strip()
                cat_norm_cache[category] = cat_norm
        else:
            cat_norm = (category or "").lower().strip()
        cat_norms.append(cat_norm)

    use_index = 0 <= max_distance <= 15
    single_per_cat = False
    specs = None
    if use_index and len(findings) >= _ADAPTIVE_MIN_FINDINGS:
        cat_counts: Dict[str, int] = {}
        for cat_norm in cat_norms:
            cat_counts[cat_norm] = cat_counts.get(cat_norm, 0) + 1
        specs, tables, single_per_cat = _adaptive_index(
            hashes, cat_counts, max_distance)
        if tables is not None:
            t0, t1, t2, t3, t4, t5, t6, t7 = tables
            hashes = [
                t0[h & 0xFF] | t1[(h >> 8) & 0xFF]
                | t2[(h >> 16) & 0xFF] | t3[(h >> 24) & 0xFF]
                | t4[(h >> 32) & 0xFF] | t5[(h >> 40) & 0xFF]
                | t6[(h >> 48) & 0xFF] | t7[(h >> 56) & 0xFF]
                for h in hashes
            ]
    elif use_index:
        specs = _legacy_chunk_specs(max_distance)

    clusters: List[_FindingCluster] = []
    # Per category: (chunk buckets, member hash -> cluster indices).
    # Buckets store (cluster index, member hash): an identical hash
    # can belong to several clusters in one category, because the
    # effective distance to a cluster containing it is the rep
    # distance (when the rep matches), which another cluster can
    # beat -- so a hash must not be resolved to a single cluster.
    cat_states: Dict[str, Tuple[
        List[Tuple[Dict[int, List[Tuple[int, int]]], int, int,
                   Tuple[int, ...]]],
        Dict[int, List[int]]]] = {}
    cat_clusters: Dict[str, List[int]] = {}

    for f, f_hash, shape, cat_norm in zip(
            findings, hashes, shapes, cat_norms):
        best_cluster_idx = -1
        best_dist = max_distance + 1

        if single_per_cat:
            existing = cat_clusters.get(cat_norm)
            if existing:
                best_cluster_idx = existing[0]
        elif use_index:
            state = cat_states.get(cat_norm)
            if state is not None:
                indexes, hash_to_clusters = state
                exact_idxs = hash_to_clusters.get(f_hash)
                if exact_idxs:
                    # Effective distance is rep_dist when the rep
                    # matches, else the closest member distance.
                    # An exact member therefore gives effective
                    # distance 0 only when rep_dist is 0 or
                    # > max_distance; if some cluster containing
                    # this hash has effective distance 0 it cannot
                    # be beaten (ties keep the lowest index), so
                    # the candidate scan can be skipped.  Otherwise
                    # another cluster may beat rep_dist.
                    for cl_idx in exact_idxs:
                        rep_dist = (f_hash
                                    ^ clusters[cl_idx].rep_hash) \
                            .bit_count()
                        if rep_dist == 0 or rep_dist > max_distance:
                            if best_cluster_idx < 0 or \
                                    cl_idx < best_cluster_idx:
                                best_cluster_idx = cl_idx
                                best_dist = 0
                if best_cluster_idx < 0:
                    closest: Dict[int, int] = {}
                    for bucket, shift, mask, flips in indexes:
                        chunk_val = (f_hash >> shift) & mask
                        for flip in flips:
                            members = bucket.get(chunk_val ^ flip)
                            if members:
                                for cl_idx, mh in members:
                                    d = (f_hash ^ mh).bit_count()
                                    if d <= max_distance and d < \
                                            closest.get(cl_idx, 99):
                                        closest[cl_idx] = d
                    for cl_idx, min_m in closest.items():
                        rep_dist = (f_hash
                                    ^ clusters[cl_idx].rep_hash).bit_count()
                        dist = rep_dist if rep_dist <= max_distance \
                            else min_m
                        if dist < best_dist or (
                                dist == best_dist
                                and cl_idx < best_cluster_idx):
                            best_dist = dist
                            best_cluster_idx = cl_idx
        else:
            for cl_idx in cat_clusters.get(cat_norm, []):
                if best_dist == 0:
                    break  # ascending order: ties keep lowest index
                c = clusters[cl_idx]
                dist = (f_hash ^ c.rep_hash).bit_count()
                if dist > max_distance:
                    if dist - c.radius >= best_dist:
                        continue
                    min_m = max_distance + 1
                    for mh in c.member_hashes[1:]:
                        d = (f_hash ^ mh).bit_count()
                        if d < min_m:
                            min_m = d
                            if min_m == 0:
                                break
                    if min_m <= max_distance:
                        dist = min_m
                if dist <= max_distance and dist < best_dist:
                    best_dist = dist
                    best_cluster_idx = cl_idx

        if best_cluster_idx >= 0:
            c = clusters[best_cluster_idx]
            is_new_hash = f_hash not in c._member_hash_set
            c.add_member(f, f_hash)
            if use_index and not single_per_cat and is_new_hash:
                indexes, hash_to_clusters = cat_states[cat_norm]
                hash_to_clusters.setdefault(
                    f_hash, []).append(best_cluster_idx)
                entry = (best_cluster_idx, f_hash)
                for bucket, shift, mask, _flips in indexes:
                    bucket.setdefault(
                        (f_hash >> shift) & mask, []).append(entry)
        else:
            new_idx = len(clusters)
            clusters.append(_FindingCluster(
                rep=f, rep_hash=f_hash, shape=shape, category=cat_norm))
            cat_clusters.setdefault(cat_norm, []).append(new_idx)
            if use_index and not single_per_cat:
                state = cat_states.get(cat_norm)
                if state is None:
                    state = ([({}, shift, mask, flips)
                              for shift, mask, flips in specs], {})
                    cat_states[cat_norm] = state
                indexes, hash_to_clusters = state
                hash_to_clusters.setdefault(f_hash, []).append(new_idx)
                entry = (new_idx, f_hash)
                for bucket, shift, mask, _flips in indexes:
                    bucket.setdefault(
                        (f_hash >> shift) & mask, []).append(entry)

    # Assemble deduplicated findings
    deduplicated: List[Any] = []
    for c in clusters:
        if len(c.members) == 1:
            rep = c.members[0]
            if not hasattr(rep, "metadata") \
                    or not isinstance(rep.metadata, dict):
                rep.metadata = {}
            meta = rep.metadata
            if not isinstance(meta.get("grouped_locations"), list):
                # Singleton with no pre-grouped locations: no
                # grouped_locations/cluster_size, only parameter
                # info from its single location.
                param = getattr(rep, "parameter", None)
                if param is None:
                    param = meta.get("parameter", "")
                if param:
                    param_str = str(param)
                    if not meta.get("parameter"):
                        meta["parameter"] = param_str
                    meta["parameters"] = [param_str]
                deduplicated.append(rep)
                continue
        else:
            rep = max(c.members, key=_rep_rank)
            if not hasattr(rep, "metadata") \
                    or not isinstance(rep.metadata, dict):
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


# ---------------------------------------------------------------------------
# Cross-scanner security-header & cookie deduplication
# ---------------------------------------------------------------------------

_RE_COOKIE_NAME_QUOTED = re.compile(r"""cookie\s+['"]([^'"]+)['"]""", re.IGNORECASE)
_RE_COOKIE_NAME_EV = re.compile(r"""^\s*(?:set-cookie\s*:\s*)?([A-Za-z0-9_.\-$]+)\s*=""", re.IGNORECASE)


def _normalize_dedup_url(url: str) -> str:
    """Normalize a URL for exact same-URL cross-scanner deduplication."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        return raw.rstrip("/").lower() or "/"
    path = parsed.path or "/"
    if path != "/":
        path = path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}{query}"


def _extract_cookie_name_for_dedup(f: Any) -> str:
    """Extract the cookie name from a cookie-related finding's title or evidence."""
    meta = getattr(f, "metadata", None)
    if isinstance(meta, dict):
        cn = meta.get("cookie_name")
        if isinstance(cn, str) and cn.strip():
            return cn.strip().lower()
    title = str(getattr(f, "title", "") or "")
    m = _RE_COOKIE_NAME_QUOTED.search(title)
    if m:
        return m.group(1).strip().lower()
    evidence = str(getattr(f, "evidence", "") or "")
    m_ev = _RE_COOKIE_NAME_EV.match(evidence)
    if m_ev:
        return m_ev.group(1).strip().lower()
    return ""


def _canonical_header_cookie_issue(f: Any) -> Optional[str]:
    """Return a canonical issue key for security-header / cookie findings, or None."""
    cat = str(getattr(f, "category", "") or "").strip().lower()
    title = str(getattr(f, "title", "") or "").strip().lower()
    if not title:
        return None

    # Cookie flag issues (emitted by headers, cookies, zap, etc.)
    if "cookie" in title or cat == "cookies":
        cname = _extract_cookie_name_for_dedup(f)
        if "samesite=none" in title and "without secure" in title:
            return f"cookie_samesite_none_insecure:{cname}"
        if ("missing secure" in title or "without secure" in title) and "samesite" not in title:
            return f"cookie_missing_secure:{cname}"
        if "missing httponly" in title or "without httponly" in title or "no httponly" in title:
            return f"cookie_missing_httponly:{cname}"
        if "missing samesite" in title or "without samesite" in title or "no samesite" in title:
            return f"cookie_missing_samesite:{cname}"
        if "broad domain" in title or "domain scope" in title:
            return f"cookie_broad_domain:{cname}"
        if "samesite=none" in title:
            return f"cookie_samesite_none:{cname}"
        if "low-entropy" in title or "low entropy" in title:
            return f"cookie_low_entropy:{cname}"

    # INFO inventory floods: the same exposed-email / example-
    # credential observation repeated per crawled page is one
    # systemic note with affected URLs, not N findings.
    if cat == "emails" and "email" in title:
        return "email_address_exposed"
    if cat == "secrets" and title.startswith(
            "example / documentation credential"):
        return "example_documentation_credential"

    # Passive form observations repeat per form/page: the same
    # missing-CSRF / login-over-HTTP / autocomplete note on every
    # form of one origin is one systemic finding with affected
    # locations, not N POSSIBLE findings. VERIFIED/proof findings
    # never collapse into (or absorb) these.
    conf = str(getattr(f, "confidence", "") or "").strip().upper()
    # VERIFIED never collapses; proof-attached LIKELY (e.g. rate
    # limit absence) still collapses -- per-instance proof is kept
    # in per_url_details.
    if conf != "VERIFIED":
        if cat == "forms":
            if "missing csrf" in title or "no anti-csrf" in title \
                    or "csrf token" in title and "missing" in title:
                return "form_missing_csrf_token"
            if "login form submits over http" in title or \
                    ("password" in title and "over http" in title):
                return "login_form_over_http"
            if "password field allows autocomplete" in title:
                return "password_autocomplete"
        if cat == "api_security" and title.startswith(
                "rate limit absent"):
            # Login rate-limiting is its own systemic issue; the
            # per-content-page repeats collapse together.
            if "login" in title:
                return "rate_limit_absent_login"
            return "rate_limit_absent_api"

    # JWT passive observations repeat per seeded URL for the same token;
    # collapse per origin + token fingerprint (distinct tokens stay apart).
    if cat == "jwt":
        meta = getattr(f, "metadata", None)
        fp = ""
        if isinstance(meta, dict):
            fp = str(meta.get("token_fingerprint", "") or "")
        if "missing expiry" in title or "no expiry" in title:
            return f"jwt_missing_expiry:{fp}"
        if "missing signature" in title:
            return f"jwt_missing_signature:{fp}"
        if "alg=none" in title or "alg: none" in title:
            return f"jwt_alg_none:{fp}"

    # Security header & CORS wildcard issues (emitted by headers, cors, zap, etc.)
    if cat in ("headers", "cors", "zap", "tls", "security_headers"):
        if "cors" in title and "null" in title:
            return "cors_null_origin"
        if "cors" in title and "reflect" in title:
            return "cors_reflects_origin"
        if "cors" in title and "subdomain" in title:
            return "cors_trusts_subdomains"
        if "oversized" in title and "content-security-policy" in title:
            return "header_oversized_csp"
        is_missing = ("missing" in title) or ("not set" in title) or ("absent" in title)
        if is_missing and ("strict-transport-security" in title or "hsts" in title):
            return "header_missing_hsts"
        if "weak" in title and "hsts" in title:
            return "header_weak_hsts"
        if "hsts" in title and "includesubdomains" in title:
            return "header_hsts_subdomains"
        if is_missing and ("content-security-policy" in title or re.search(r"\bcsp\b", title)):
            return "header_missing_csp"
        if "csp" in title and "unsafe-inline" in title:
            return "header_csp_unsafe_inline"
        if "csp" in title and "unsafe-eval" in title:
            return "header_csp_unsafe_eval"
        if "csp" in title and "wildcard" in title:
            return "header_csp_wildcard"
        if is_missing and ("x-frame-options" in title or "anti-clickjacking" in title or "clickjacking" in title):
            return "header_missing_xfo"
        if "weak" in title and "x-frame-options" in title:
            return "header_weak_xfo"
        if is_missing and ("x-content-type-options" in title or "nosniff" in title):
            return "header_missing_xcto"
        if is_missing and "referrer-policy" in title:
            return "header_missing_referrer_policy"
        if is_missing and "permissions-policy" in title:
            return "header_missing_permissions_policy"
        if is_missing and "cross-origin-opener-policy" in title:
            return "header_missing_coop"
        if is_missing and "cross-origin-embedder-policy" in title:
            return "header_missing_coep"
        if is_missing and "cross-origin-resource-policy" in title:
            return "header_missing_corp"
        if is_missing and "x-xss-protection" in title:
            return "header_missing_xxp"
        if "server" in title and ("version" in title or "disclosure" in title or "leaks" in title):
            return "header_server_disclosure"
        if "x-powered-by" in title and ("disclosure" in title or "leaks" in title):
            return "header_x_powered_by_disclosure"
        if "x-generator" in title and ("disclosure" in title or "leaks" in title):
            return "header_x_generator_disclosure"
        if "wildcard cors" in title or "cors wildcard" in title:
            return "header_wildcard_cors"

    return None


def _header_cookie_rep_rank(f: Any, issue_key: str) -> Tuple[int, int, int, int, int]:
    """Rank representative for merged header/cookie findings."""
    base = _rep_rank(f)
    cat = str(getattr(f, "category", "") or "").strip().lower()
    if issue_key.startswith("cookie_"):
        pref = 2 if cat == "cookies" else (1 if cat == "headers" else 0)
    else:
        pref = 2 if cat == "headers" else (1 if cat == "cors" else 0)
    return (*base, pref)


def _merge_header_cookie_group(members: List[Any], issue_key: str) -> Any:
    """Merge duplicate security-header/cookie findings into one with combined evidence."""
    rep = max(members, key=lambda m: _header_cookie_rep_rank(m, issue_key))
    if not hasattr(rep, "metadata") or not isinstance(rep.metadata, dict):
        rep.metadata = {}

    if len(members) == 1:
        return rep

    combined_ev_entries: List[Tuple[str, str, List[str]]] = []  # (ev_norm, raw_ev, [sources])
    ev_index: Dict[str, int] = {}
    sources: List[str] = []
    seen_sources: Set[str] = set()
    merged_titles: List[str] = []
    seen_titles: Set[str] = set()

    for m in members:
        cat = str(getattr(m, "category", "") or "").strip().lower()
        if cat and cat not in seen_sources:
            seen_sources.add(cat)
            sources.append(cat)
        m_meta = getattr(m, "metadata", None)
        if isinstance(m_meta, dict):
            for ds in (m_meta.get("dedup_sources") or []):
                dsl = str(ds).strip().lower()
                if dsl and dsl not in seen_sources:
                    seen_sources.add(dsl)
                    sources.append(dsl)
        title = str(getattr(m, "title", "") or "").strip()
        if title and title not in seen_titles:
            seen_titles.add(title)
            merged_titles.append(title)
        ev = str(getattr(m, "evidence", "") or "").strip()
        if ev:
            ev_norm = re.sub(r"\s+", " ", ev).lower()
            if ev_norm not in ev_index:
                ev_index[ev_norm] = len(combined_ev_entries)
                combined_ev_entries.append((ev_norm, ev, [cat] if cat else []))
            else:
                entry_srcs = combined_ev_entries[ev_index[ev_norm]][2]
                if cat and cat not in entry_srcs:
                    entry_srcs.append(cat)

    if combined_ev_entries:
        rendered: List[str] = []
        for _norm, raw_ev, entry_srcs in combined_ev_entries:
            if raw_ev.startswith("[") or not entry_srcs:
                rendered.append(raw_ev)
            else:
                rendered.append(f"[{', '.join(entry_srcs)}] {raw_ev}")
        # Systemic groups can carry dozens of form snippets; the
        # full per-instance evidence lives in per_url_details, the
        # representative keeps a readable sample.
        if len(rendered) > 8:
            rendered = rendered[:8] + [
                f"+{len(rendered) - 8} more instances "
                f"(see per_url_details)"]
        rep.evidence = "\n".join(rendered)
    if sources:
        rep.metadata["dedup_sources"] = sorted(sources)
    rep.metadata["dedup_count"] = len(members)
    rep.metadata["canonical_issue"] = issue_key
    if len(merged_titles) > 1:
        rep.metadata["merged_titles"] = merged_titles
    return rep


def deduplicate_header_cookie_findings(findings: List[Any]) -> List[Any]:
    """
    Deduplicate security-header and cookie findings emitted for the same URL+issue
    into a single finding with combined evidence.

    Non-header/non-cookie findings pass through untouched in their original order.
    """
    if not findings:
        return []

    output: List[Any] = []
    group_index: Dict[Tuple[str, str], int] = {}
    group_members: Dict[Tuple[str, str], List[Any]] = {}

    for f in findings:
        issue_key = _canonical_header_cookie_issue(f)
        if not issue_key:
            output.append(f)
            continue
        norm_url = _normalize_dedup_url(str(getattr(f, "url", "") or ""))
        dedup_key = (norm_url, issue_key)
        if dedup_key not in group_index:
            group_index[dedup_key] = len(output)
            group_members[dedup_key] = [f]
            output.append(f)
        else:
            group_members[dedup_key].append(f)

    for dedup_key, members in group_members.items():
        if len(members) > 1:
            output[group_index[dedup_key]] = _merge_header_cookie_group(members, dedup_key[1])

    return output


def deduplicate_scan_results(scan_results: List[Any]) -> int:
    """
    Deduplicate security-header/cookie findings across ScanResult objects in place.

    The merged representative stays in its originating ScanResult; absorbed
    duplicates are removed from the other ScanResult.findings lists.
    Returns the number of duplicate findings removed.
    """
    if not scan_results:
        return 0

    # Gather (sr_idx, finding_idx, finding) for every security-header/cookie finding
    groups: Dict[Tuple[str, str], List[Tuple[int, int, Any]]] = {}
    for sr_idx, sr in enumerate(scan_results):
        findings = getattr(sr, "findings", None) or []
        for f_idx, f in enumerate(findings):
            issue_key = _canonical_header_cookie_issue(f)
            if not issue_key:
                continue
            norm_url = _normalize_dedup_url(str(getattr(f, "url", "") or ""))
            groups.setdefault((norm_url, issue_key), []).append((sr_idx, f_idx, f))

    remove_map: Dict[int, Set[int]] = {}
    removed_count = 0

    for (_norm_url, issue_key), entries in groups.items():
        if len(entries) <= 1:
            continue
        members = [e[2] for e in entries]
        rep = _merge_header_cookie_group(members, issue_key)
        for sr_idx, f_idx, finding in entries:
            if finding is not rep:
                remove_map.setdefault(sr_idx, set()).add(f_idx)
                removed_count += 1

    for sr_idx, idxs in remove_map.items():
        sr = scan_results[sr_idx]
        sr.findings = [f for i, f in enumerate(sr.findings) if i not in idxs]

    return removed_count


# ---------------------------------------------------------------------------
# Systemic finding collapse (same issue across many URLs -> one finding)
# ---------------------------------------------------------------------------

def _origin_for_systemic(url: str) -> str:
    """Return normalized ``scheme://netloc`` origin, or empty string if relative/absent."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return ""


def _per_url_detail(f: Any) -> Dict[str, Any]:
    """Capture compact per-URL detail dict for a collapsed systemic finding."""
    sev = getattr(f, "severity", None)
    sev_val = sev.value if hasattr(sev, "value") else str(sev or "")
    conf = getattr(f, "confidence", "POSSIBLE")
    conf_val = conf.value if hasattr(conf, "value") else str(conf or "")
    meta = getattr(f, "metadata", None) if isinstance(getattr(f, "metadata", None), dict) else {}
    compact_meta: Dict[str, Any] = {}
    for k in ("method", "cookie_name", "status_code", "header", "header_value", "dedup_sources", "form_action", "form_method", "field_name", "proof", "proof_attached"):
        if k in meta:
            compact_meta[k] = meta[k]
    detail: Dict[str, Any] = {
        "url": str(getattr(f, "url", "") or ""),
        "title": str(getattr(f, "title", "") or ""),
        "category": str(getattr(f, "category", "") or ""),
        "severity": sev_val,
        "confidence": conf_val,
        "evidence": str(getattr(f, "evidence", "") or ""),
    }
    if compact_meta:
        detail["metadata"] = compact_meta
    return detail


def _instance_key(detail: Dict[str, Any]) -> Tuple[str, ...]:
    """Identity of one affected instance of a systemic issue.

    Page URL alone is not enough: one lesson page carries several
    distinct forms (distinct actions), each an affected instance,
    while the same form seen via crawl + catalog provenance is one.
    """
    meta = detail.get("metadata") or {}
    form_action = str(meta.get("form_action", "") or "").lower()
    # Distinct forms on one page often share an empty/self action;
    # their field sets distinguish them. Same form via crawl +
    # catalog provenance may extract slightly different sets --
    # overcounting instances inside one systemic finding is the
    # lesser evil vs silently dropping affected forms.
    fields = ""
    if form_action:
        evidence = str(detail.get("evidence", "") or "")
        names = set(re.findall(
            r"""name\s*=\s*["']?([\w\-]+)""", evidence, re.IGNORECASE))
        m = re.search(r"fields=\[([^\]]*)\]", evidence)
        if m:
            names.update(re.findall(r"'([^']+)'", m.group(1)))
        fields = ",".join(sorted(n.lower() for n in names if n))
    return (
        _normalize_dedup_url(str(detail.get("url", "") or "")),
        form_action,
        str(meta.get("field_name", "") or "").lower(),
        fields,
    )


def _collapse_systemic_group(members: List[Any], issue_key: str) -> Any:
    """Collapse findings sharing the same canonical issue across multiple URLs."""
    # Distinct affected instances across members (including
    # previously collapsed ones): (page, form action, field).
    details: List[Dict[str, Any]] = []
    seen_instances: Set[Tuple[str, ...]] = set()

    for m in members:
        m_meta = getattr(m, "metadata", None) if isinstance(getattr(m, "metadata", None), dict) else {}
        existing_details = m_meta.get("per_url_details")
        if isinstance(existing_details, list) and existing_details:
            member_details = [dict(d) for d in existing_details
                              if isinstance(d, dict)]
        else:
            member_details = [_per_url_detail(m)]
        for d in member_details:
            key = _instance_key(d)
            if key not in seen_instances:
                seen_instances.add(key)
                details.append(d)

    rep = _merge_header_cookie_group(members, issue_key)
    if not hasattr(rep, "metadata") or not isinstance(rep.metadata, dict):
        rep.metadata = {}

    affected_urls = sorted(
        {str(d.get("url", "") or "") for d in details if d.get("url")},
        key=lambda x: x.lower())
    per_url_details = sorted(
        details,
        key=lambda d: (str(d.get("url", "")).lower(),
                       str((d.get("metadata") or {}).get(
                           "form_action", "")).lower()))

    if len(per_url_details) > 1:
        # Representative evidence is a summary + one sample; full
        # per-instance evidence stays in per_url_details. A wall of
        # merged form snippets also trips downstream entropy-based
        # confidence heuristics into inflating POSSIBLE -> LIKELY.
        if len(per_url_details) > 8 or issue_key in (
                "form_missing_csrf_token", "password_autocomplete",
                "login_form_over_http"):
            sample = str(per_url_details[0].get("evidence", "") or "")
            rep.evidence = (
                f"{len(per_url_details)} instances across "
                f"{len(affected_urls)} URLs; e.g. "
                f"{per_url_details[0].get('url', '')}: {sample[:300]}")
        rep.metadata["systemic"] = True
        rep.metadata["systemic_issue"] = issue_key
        rep.metadata["affected_urls"] = affected_urls
        rep.metadata["affected_count"] = len(affected_urls)
        rep.metadata["instance_count"] = len(per_url_details)
        rep.metadata["per_url_details"] = per_url_details
        rep.metadata["grouped_locations"] = [
            {
                "url": d.get("url", ""),
                "method": (d.get("metadata") or {}).get("method", "GET"),
                "parameter": "",
                "evidence": d.get("evidence", ""),
            }
            for d in per_url_details
        ]
        rep.metadata["cluster_size"] = len(per_url_details)

    return rep


def collapse_systemic_findings(findings: List[Any]) -> List[Any]:
    """Collapse identical systemic issues (e.g. missing header, cookie flag) across URLs.

    Groups findings sharing the same ``(origin, canonical_issue)`` into a single
    representative finding listing ``metadata["affected_urls"]``,
    ``metadata["affected_count"]``, and ``metadata["per_url_details"]``.
    Single-URL issues and non-systemic findings pass through untouched.
    """
    if not findings:
        return []

    output: List[Any] = []
    group_index: Dict[Tuple[str, str], int] = {}
    group_members: Dict[Tuple[str, str], List[Any]] = {}

    for f in findings:
        issue_key = _canonical_header_cookie_issue(f)
        if not issue_key:
            output.append(f)
            continue
        origin = _origin_for_systemic(str(getattr(f, "url", "") or ""))
        sys_key = (origin, issue_key)
        if sys_key not in group_index:
            group_index[sys_key] = len(output)
            group_members[sys_key] = [f]
            output.append(f)
        else:
            group_members[sys_key].append(f)

    for sys_key, members in group_members.items():
        if len(members) > 1:
            output[group_index[sys_key]] = _collapse_systemic_group(members, sys_key[1])

    return output


def collapse_systemic_scan_results(scan_results: List[Any]) -> int:
    """Collapse systemic findings across URLs across all ``ScanResult`` objects in place.

    The representative finding stays in its originating ``ScanResult``; absorbed
    duplicates from the same or other ``ScanResult`` objects are removed.
    Returns the number of duplicate findings collapsed.
    """
    if not scan_results:
        return 0

    groups: Dict[Tuple[str, str], List[Tuple[int, int, Any]]] = {}
    for sr_idx, sr in enumerate(scan_results):
        findings = getattr(sr, "findings", None) or []
        for f_idx, f in enumerate(findings):
            issue_key = _canonical_header_cookie_issue(f)
            if not issue_key:
                continue
            origin = _origin_for_systemic(str(getattr(f, "url", "") or ""))
            groups.setdefault((origin, issue_key), []).append((sr_idx, f_idx, f))

    remove_map: Dict[int, Set[int]] = {}
    removed_count = 0

    for (_origin, issue_key), entries in groups.items():
        if len(entries) <= 1:
            continue
        members = [e[2] for e in entries]
        rep = _collapse_systemic_group(members, issue_key)
        for sr_idx, f_idx, finding in entries:
            if finding is not rep:
                remove_map.setdefault(sr_idx, set()).add(f_idx)
                removed_count += 1

    for sr_idx, idxs in remove_map.items():
        sr = scan_results[sr_idx]
        sr.findings = [f for i, f in enumerate(sr.findings) if i not in idxs]

    return removed_count


# ---------------------------------------------------------------------------
# Identical content-finding collapse (same title+evidence across URLs)
# ---------------------------------------------------------------------------

# Content-derived categories: the finding describes bytes shipped to
# the browser (an inline-script sink, a secret value, a hardcoded
# key), so byte-identical evidence on N crawled pages is one finding
# served N times, not N findings. Active-probe categories are excluded:
# the same payload succeeding on two endpoints is two instances.
_IDENTICAL_CONTENT_CATEGORIES = frozenset({
    "javascript", "secrets", "client_discovery", "emails",
})


def _identical_content_key(f: Any) -> Optional[Tuple[str, str, str, str]]:
    cat = str(getattr(f, "category", "") or "").strip().lower()
    if cat not in _IDENTICAL_CONTENT_CATEGORIES:
        return None
    title = str(getattr(f, "title", "") or "").strip().lower()
    evidence = re.sub(
        r"\s+", " ", str(getattr(f, "evidence", "") or "")).strip()
    if not title or not evidence:
        return None
    sev = getattr(f, "severity", None)
    sev_val = str(getattr(sev, "value", sev) or "").upper()
    return (
        cat,
        title,
        sev_val,
        hashlib.sha256(evidence.encode("utf-8", "ignore")).hexdigest(),
    )


def _merge_identical_content_group(members: List[Any]) -> Any:
    rep = max(members, key=_rep_rank)
    if not hasattr(rep, "metadata") or not isinstance(rep.metadata, dict):
        rep.metadata = {}
    if len(members) == 1:
        return rep
    occurrences = 0
    urls: Set[str] = set()
    locations: List[Dict[str, Any]] = []
    seen_loc_urls: Set[str] = set()
    for m in members:
        meta = getattr(m, "metadata", None)
        meta = meta if isinstance(meta, dict) else {}
        try:
            occurrences += max(1, int(meta.get("occurrences", 1)))
        except (TypeError, ValueError):
            occurrences += 1
        for u in meta.get("affected_urls") or []:
            if isinstance(u, str) and u:
                urls.add(u.split("#", 1)[0])
        url = str(getattr(m, "url", "") or "")
        page_url = url.split("#", 1)[0]
        if page_url:
            urls.add(page_url)
        if page_url and page_url not in seen_loc_urls:
            seen_loc_urls.add(page_url)
            if len(locations) < 10:
                locations.append(_extract_location(m))
    rep.metadata["occurrences"] = occurrences
    rep.metadata["dedup_count"] = len(members)
    rep.metadata["affected_count"] = len(urls)
    rep.metadata["affected_urls"] = sorted(urls)[:10]
    if locations:
        rep.metadata["grouped_locations"] = locations
        rep.metadata["cluster_size"] = len(urls)
    return rep


def collapse_identical_content_findings(findings: List[Any]) -> List[Any]:
    """Collapse identical title+evidence content findings across URLs.

    Representative keeps ``metadata["occurrences"]`` (total repeats),
    ``affected_count`` and an ``affected_urls`` sample (max 10).
    Non-content categories and distinct evidence pass through in order.
    """
    if not findings:
        return []
    output: List[Any] = []
    group_index: Dict[Tuple[str, str, str, str], int] = {}
    group_members: Dict[Tuple[str, str, str, str], List[Any]] = {}
    for f in findings:
        key = _identical_content_key(f)
        if key is None:
            output.append(f)
            continue
        if key not in group_index:
            group_index[key] = len(output)
            group_members[key] = [f]
            output.append(f)
        else:
            group_members[key].append(f)
    for key, members in group_members.items():
        if len(members) > 1:
            output[group_index[key]] = _merge_identical_content_group(members)
    return output


def collapse_identical_content_scan_results(
        scan_results: List[Any]) -> int:
    """Cross-scanner version of :func:`collapse_identical_content_findings`.

    The representative stays in its originating ScanResult; absorbed
    duplicates are removed. Returns the number removed.
    """
    if not scan_results:
        return 0
    groups: Dict[Tuple[str, str, str, str],
                 List[Tuple[int, int, Any]]] = {}
    for sr_idx, sr in enumerate(scan_results):
        for f_idx, f in enumerate(getattr(sr, "findings", None) or []):
            key = _identical_content_key(f)
            if key is not None:
                groups.setdefault(key, []).append((sr_idx, f_idx, f))
    remove_map: Dict[int, Set[int]] = {}
    removed = 0
    for entries in groups.values():
        if len(entries) <= 1:
            continue
        rep = _merge_identical_content_group([e[2] for e in entries])
        for sr_idx, f_idx, finding in entries:
            if finding is not rep:
                remove_map.setdefault(sr_idx, set()).add(f_idx)
                removed += 1
    for sr_idx, idxs in remove_map.items():
        sr = scan_results[sr_idx]
        sr.findings = [f for i, f in enumerate(sr.findings)
                       if i not in idxs]
    return removed


# ---------------------------------------------------------------------------
# BFLA-vs-exposure duplicate removal
# ---------------------------------------------------------------------------

_EXPOSURE_CATEGORIES = frozenset({
    "templates", "paths", "api_security", "access", "endpoints",
})
_EXPOSURE_TITLE_HINTS = (
    "metrics", "exposed", "exposure", "unauthenticated", "missing authentication",
    "openapi", "swagger", "user list", "directory listing",
)


def _origin_path_key(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if not parsed.netloc:
        return ""
    path = (parsed.path or "/").rstrip("/") or "/"
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path.lower()}"


def deduplicate_bfla_exposure_duplicates(scan_results: List[Any]) -> int:
    """Drop BFLA findings that duplicate an exposure finding on the same URL.

    A bare /metrics (or /users/v1/admin) reachable anonymously is one
    exposure observation; reporting it again as CRITICAL BFLA inflates
    severity and double-counts. The exposure finding survives and notes
    the absorbed duplicate. A BFLA finding with no exposure twin on the
    same origin+path is untouched.
    """
    if not scan_results:
        return 0
    exposure_by_key: Dict[str, Any] = {}
    for sr in scan_results:
        for f in getattr(sr, "findings", None) or []:
            cat = str(getattr(f, "category", "") or "").lower()
            title = str(getattr(f, "title", "") or "").lower()
            if cat == "bfla" or "bfla" in title or \
                    "broken function level" in title:
                continue
            if cat in _EXPOSURE_CATEGORIES or any(
                    hint in title for hint in _EXPOSURE_TITLE_HINTS):
                key = _origin_path_key(str(getattr(f, "url", "") or ""))
                if key and key not in exposure_by_key:
                    exposure_by_key[key] = f
    if not exposure_by_key:
        return 0
    removed = 0
    for sr in scan_results:
        kept = []
        for f in getattr(sr, "findings", None) or []:
            cat = str(getattr(f, "category", "") or "").lower()
            title = str(getattr(f, "title", "") or "").lower()
            is_bfla = cat == "bfla" or "broken function level" in title
            key = _origin_path_key(str(getattr(f, "url", "") or ""))
            twin = exposure_by_key.get(key) if is_bfla and key else None
            if twin is not None and twin is not f:
                removed += 1
                if isinstance(getattr(twin, "metadata", None), dict):
                    absorbed = twin.metadata.setdefault(
                        "also_reported_as", [])
                    if isinstance(absorbed, list):
                        absorbed.append({
                            "category": cat,
                            "title": str(getattr(f, "title", "") or ""),
                            "severity": str(getattr(
                                getattr(f, "severity", None), "value",
                                getattr(f, "severity", "")) or ""),
                        })
                continue
            kept.append(f)
        sr.findings = kept
    return removed
