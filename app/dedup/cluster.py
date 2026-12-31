"""
WebRipper Recon 6.1 — Finding Clustering Engine.

Clusters findings with SimHash Hamming distance <= 4.
Groups near-duplicate findings into a single representative finding.
The representative finding retains its primary details and accumulates
metadata["grouped_locations"] with details of all clustered instances.
"""

from __future__ import annotations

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
    # Exact multi-index hashing (pigeonhole principle) for 64-bit
    # Hamming <= max_distance: with more chunks than max_distance, two
    # hashes within max_distance share at least one identical chunk.
    # The index is at member-hash level (not cluster level): a query
    # only distance-checks member hashes sharing a chunk, instead of
    # scanning every member of every candidate cluster -- correlated
    # simhashes (shared title/evidence features) make cluster buckets
    # huge and member scans quadratic in practice.
    use_lsh_index = 0 <= max_distance <= 15
    num_chunks = max(5, max_distance + 1) if use_lsh_index else 0
    # Chunk (shift, mask) specs, widest-first split of the 64 bits.
    chunk_specs: List[Tuple[int, int]] = []
    if use_lsh_index:
        base_width = 64 // num_chunks
        rem = 64 % num_chunks
        shift = 0
        for idx in range(num_chunks):
            width = base_width + (1 if idx < rem else 0)
            chunk_specs.append((shift, (1 << width) - 1))
            shift += width
    # buckets[cat_norm] -> list of dicts[chunk_val, list[(cluster_idx, hash)]]
    cat_buckets: Dict[str, List[Dict[int, List[Tuple[int, int]]]]] = {}
    cat_clusters: Dict[str, List[int]] = {}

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
        best_cluster_idx = -1
        best_dist = max_distance + 1

        cat_norm = (category or "").lower().strip()
        chunks: List[int] = []
        if use_lsh_index:
            chunks = [(f_hash >> shift) & mask
                      for shift, mask in chunk_specs]
            buckets = cat_buckets.get(cat_norm)
            if buckets is not None:
                # Closest member distance per candidate cluster.  Any
                # member within max_distance shares a chunk with the
                # query, so it is examined here; members not examined
                # are > max_distance away and cannot affect the result.
                closest: Dict[int, int] = {}
                for c_idx, c_val in enumerate(chunks):
                    for cl_idx, mh in buckets[c_idx].get(c_val, ()):
                        d = (f_hash ^ mh).bit_count()
                        if d <= max_distance and d < closest.get(cl_idx, 99):
                            closest[cl_idx] = d
                for cl_idx, min_m in closest.items():
                    c = clusters[cl_idx]
                    rep_dist = (f_hash ^ c.rep_hash).bit_count()
                    # Preserve original distance definition: rep
                    # distance when the rep itself matches, else the
                    # closest member distance.
                    dist = rep_dist if rep_dist <= max_distance else min_m
                    if dist < best_dist or (
                            dist == best_dist and cl_idx < best_cluster_idx):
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
            if use_lsh_index and is_new_hash:
                buckets = cat_buckets[cat_norm]
                for c_idx, c_val in enumerate(chunks):
                    buckets[c_idx].setdefault(c_val, []).append(
                        (best_cluster_idx, f_hash))
        else:
            new_idx = len(clusters)
            clusters.append(_FindingCluster(rep=f, rep_hash=f_hash, shape=shape, category=cat_norm))
            cat_clusters.setdefault(cat_norm, []).append(new_idx)
            if use_lsh_index:
                buckets = cat_buckets.get(cat_norm)
                if buckets is None:
                    buckets = [{} for _ in range(num_chunks)]
                    cat_buckets[cat_norm] = buckets
                for c_idx, c_val in enumerate(chunks):
                    buckets[c_idx].setdefault(c_val, []).append(
                        (new_idx, f_hash))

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
