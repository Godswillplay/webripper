"""
WebRipper Recon 6.2 — 64-bit SimHash Locality-Sensitive Hashing.

Computes 64-bit SimHash fingerprints over finding titles, normalized evidence,
and parameterized endpoint shapes for near-duplicate clustering.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import List, Tuple
from urllib.parse import parse_qsl, urlparse

# 64 little-endian 16-bit counter lanes of the packed accumulator.
_LANES = struct.Struct("<64H")

_RE_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_RE_HASH = re.compile(r"^[0-9a-f]{16,64}$", re.IGNORECASE)
_RE_INT = re.compile(r"^\d+$")


_RE_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")
_RE_URL_UNSAFE = re.compile(r"[\x00-\x20\x7f\\]")


def _shape_segment(seg: str) -> str:
    if seg.isascii():
        if seg.isdigit():
            return "{id}"
        if len(seg) == 36 and seg.count("-") == 4 and _RE_UUID.match(seg):
            return "{uuid}"
        if 16 <= len(seg) <= 64 and _RE_HASH.match(seg):
            return "{hash}"
        return seg.lower()
    if _RE_INT.match(seg):
        return "{id}"
    if _RE_UUID.match(seg):
        return "{uuid}"
    if _RE_HASH.match(seg):
        return "{hash}"
    return seg.lower()


# Pure-function memo: the same URL recurs across findings from
# different scanners, and shape extraction was a measurable slice
# of cluster_findings on large sets.
_SHAPE_URL_CACHE: dict = {}
_SHAPE_URL_CACHE_LIMIT = 65536


def extract_endpoint_shape(url: str) -> str:
    if not url:
        return "root"
    if isinstance(url, str):
        cached = _SHAPE_URL_CACHE.get(url)
        if cached is not None:
            return cached
        shape = _compute_endpoint_shape(url)
        if len(_SHAPE_URL_CACHE) > _SHAPE_URL_CACHE_LIMIT:
            _SHAPE_URL_CACHE.clear()
        _SHAPE_URL_CACHE[url] = shape
        return shape
    return _compute_endpoint_shape(url)


def _compute_endpoint_shape(url: str) -> str:
    """
    Normalize a URL into its structural endpoint shape for clustering.

    Collapses:
      - integer IDs in path segments to {id}
      - UUIDs to {uuid}
      - hexadecimal hashes (16-64 chars) to {hash}
      - query parameters sorted deterministically by key name
    """
    if not url:
        return "root"

    # Fast path for ordinary scheme://netloc/path?query URLs:
    # urlparse+parse_qsl per finding was a measurable slice of
    # cluster_findings.  Anything urlparse treats specially
    # (whitespace/control stripping, backslashes, ;-params in the
    # path, %- or +-encoded query keys, missing scheme) falls back
    # to the urlparse implementation below, unchanged.
    scheme_end = url.find("://")
    if scheme_end > 0 and _RE_SCHEME.match(url[:scheme_end]) \
            and url.isascii() and not _RE_URL_UNSAFE.search(url):
        rest = url[scheme_end + 3:]
        # netloc ends at the first /, ? or #
        cut = len(rest)
        for sep in "/?#":
            pos = rest.find(sep)
            if 0 <= pos < cut:
                cut = pos
        netloc, tail = rest[:cut], rest[cut:]
        fragment_pos = tail.find("#")
        if fragment_pos >= 0:
            tail = tail[:fragment_pos]
        query_pos = tail.find("?")
        if query_pos >= 0:
            path, query = tail[:query_pos], tail[query_pos + 1:]
        else:
            path, query = tail, ""
        if ";" not in path and "%" not in query and "+" not in query:
            shape_segments = [_shape_segment(s)
                              for s in path.split("/") if s]
            path_shape = "/" + "/".join(shape_segments) \
                if shape_segments else "/"
            if query:
                query_keys = sorted(
                    part.split("=", 1)[0].lower()
                    for part in query.split("&") if part)
                query_shape = ("?" + "&".join(query_keys)) \
                    if query_keys else ""
            else:
                query_shape = ""
            return f"{netloc.lower()}{path_shape}{query_shape}"

    parsed = urlparse(url)
    segments = [s for s in parsed.path.split("/") if s]
    shape_segments = [_shape_segment(s) for s in segments]

    path_shape = "/" + "/".join(shape_segments) if shape_segments else "/"

    if parsed.query:
        query_keys = sorted(k.lower() for k, _ in parse_qsl(parsed.query, keep_blank_values=True))
        query_shape = ("?" + "&".join(query_keys)) if query_keys else ""
    else:
        query_shape = ""

    netloc = parsed.netloc.lower()
    return f"{netloc}{path_shape}{query_shape}"


def _fnv64(token: str) -> int:
    """Deterministic 64-bit unsigned integer hash derived from SHA-256."""
    digest = hashlib.sha256(token.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=False)


# One combined pass instead of three sequential subs.  Alternation
# order gives UUID > hash > integer priority at any start position,
# matching the sequential version: replacements contain no digits or
# hex runs, so no replacement can create or destroy another match.
_RE_NORMALIZE_INLINE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b[0-9a-f]{16,64}\b"
    r"|\b\d+\b",
    re.IGNORECASE,
)


def _normalize_repl(m: "re.Match[str]") -> str:
    s = m.group(0)
    if "-" in s:
        return " _uuid_ "
    if len(s) >= 16:
        return " _hash_ "
    return " _id_ "


# Fast-path guards for _normalize_text_for_simhash: a UUID needs a
# hyphen, a hash needs 16 consecutive hex chars.  When neither can
# be present the combined pattern can only match standalone
# integers, so a plain-string int substitution (no Python callback
# per match) is exactly equivalent.
_RE_HEX16 = re.compile(r"[0-9a-f]{16}")
_RE_UUID_INLINE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_RE_INT_INLINE = re.compile(r"\b\d+\b")


def _normalize_text_for_simhash(text: str) -> str:
    """Collapse UUIDs, hex hashes, and standalone integer IDs inside titles/evidence."""
    lowered = (text or "").lower()
    if _RE_HEX16.search(lowered) is None and (
            "-" not in lowered
            or _RE_UUID_INLINE.search(lowered) is None):
        return _RE_INT_INLINE.sub(" _id_ ", lowered)
    return _RE_NORMALIZE_INLINE.sub(_normalize_repl, lowered)


_RE_WORD = re.compile(r"\w+")
_RE_WS = re.compile(r"\s+")
_SHA256 = hashlib.sha256
# 256-entry table packing each byte's 8 bits into 16-bit counter lanes (little-endian bit order)
_BYTE_TO_PACKED = tuple(
    sum(((b >> k) & 1) << (k * 16) for k in range(8))
    for b in range(256)
)

# Feature -> packed-lane cache.  Findings in one scan share most
# title/evidence/category features, so re-hashing every feature of
# every finding (SHA-256 + lane packing) dominated cluster_findings
# on large diverse sets.  Values are pure functions of the feature
# string, so caching cannot change any fingerprint.
_FEATURE_PACKED_CACHE: dict = {}
_FEATURE_CACHE_LIMIT = 65536


def _feature_packed(feat: str) -> int:
    packed = _FEATURE_PACKED_CACHE.get(feat)
    if packed is None:
        d = _SHA256(feat.encode("utf-8")).digest()
        bp = _BYTE_TO_PACKED
        packed = (
            bp[d[7]]
            | (bp[d[6]] << 128)
            | (bp[d[5]] << 256)
            | (bp[d[4]] << 384)
            | (bp[d[3]] << 512)
            | (bp[d[2]] << 640)
            | (bp[d[1]] << 768)
            | (bp[d[0]] << 896)
        )
        if len(_FEATURE_PACKED_CACHE) > _FEATURE_CACHE_LIMIT:
            _FEATURE_PACKED_CACHE.clear()
        _FEATURE_PACKED_CACHE[feat] = packed
    return packed


# --- 8-bit lane fast path -------------------------------------------------
# When total feature weight < 256 every counter lane fits in one
# byte (lane sum <= total weight), so the accumulator is a 512-bit
# int with one byte per fingerprint bit instead of 1024-bit with
# 16-bit lanes: cheaper adds, and the fingerprint is a byte-wise
# threshold (bytes.translate) plus a SWAR gather of the 0/1 bytes.
# Feature contributions are cached already weighted, per namespace,
# keyed by the raw token/shape/shingle instead of a formatted
# feature string.  Category+title is cached as a partial sum:
# scanner titles repeat across endpoints, so most findings skip
# title tokenisation entirely.  All cached values are pure
# functions of their keys; fingerprints are unchanged (pinned by
# equivalence tests against the wide implementation).
def _build_lane8_tables():
    tables = []
    for pos in range(8):  # digest byte pos; d[0] is most significant
        # Hash bit (7-pos)*8+k lives in lane (7-pos)*8+k.
        contrib = [1 << (8 * ((7 - pos) * 8 + k)) for k in range(8)]
        table = [0] * 256
        for b in range(1, 256):
            lsb = b & -b
            table[b] = table[b ^ lsb] | contrib[lsb.bit_length() - 1]
        tables.append(tuple(table))
    return tuple(tables)


_LANE8_TABLES = _build_lane8_tables()
# Gather bits at byte positions 0..7 (values 0/1) into one byte:
# the multiplier's set bits are spaced so each product term lands
# in a distinct position and the top byte is the packed bits.
_GATHER_MAGIC = 0x0102040810204080
_THRESH_TABLES: dict = {}
_RE_WS_BAD = re.compile(r"[^\S ]|\s\s")

_CAT_TITLE_CACHE: dict = {}
_TITLE_TOKEN_CACHE: dict = {}
_SHAPE_FEATURE_CACHE: dict = {}
_EV_SHINGLE_CACHE: dict = {}
_CAT_TITLE_CACHE_LIMIT = 16384


def _packed8(feat: str, weight: int) -> int:
    d = _SHA256(feat.encode("utf-8")).digest()
    t = _LANE8_TABLES
    packed = (t[0][d[0]] | t[1][d[1]] | t[2][d[2]] | t[3][d[3]]
              | t[4][d[4]] | t[5][d[5]] | t[6][d[6]] | t[7][d[7]])
    return packed * weight if weight != 1 else packed


def compute_finding_simhash(
    category: str,
    title: str,
    endpoint_shape: str,
    evidence: str,
) -> int:
    """
    Compute a deterministic 64-bit SimHash locality-sensitive fingerprint.

    Weights:
      - title tokens (ID/UUID/hash normalized): 3
      - endpoint shape: 3
      - category: 2
      - evidence 3-gram shingles (ID/UUID/hash & whitespace normalized, truncated to 200 chars): 1
    """
    if (category and not isinstance(category, str)) or (
            endpoint_shape and not isinstance(endpoint_shape, str)):
        return _compute_finding_simhash_wide(
            category, title, endpoint_shape, evidence)

    norm_title = _normalize_text_for_simhash(title)
    key = (category, norm_title)
    partial = _CAT_TITLE_CACHE.get(key)
    if partial is None:
        if category:
            acc = _packed8(f"cat:{category.lower().strip()}", 2)
        else:
            acc = _packed8("cat:general", 2)
        total_w = 2
        token_cache = _TITLE_TOKEN_CACHE
        for tok in _RE_WORD.findall(norm_title):
            pw = token_cache.get(tok)
            if pw is None:
                pw = _packed8(f"title:{tok}", 3)
                if len(token_cache) > _FEATURE_CACHE_LIMIT:
                    token_cache.clear()
                token_cache[tok] = pw
            acc += pw
            total_w += 3
        partial = (acc, total_w)
        if total_w < 256:
            if len(_CAT_TITLE_CACHE) > _CAT_TITLE_CACHE_LIMIT:
                _CAT_TITLE_CACHE.clear()
            _CAT_TITLE_CACHE[key] = partial
    acc, total_w = partial

    clean_ev = _normalize_text_for_simhash(evidence).strip()
    if _RE_WS_BAD.search(clean_ev):
        clean_ev = _RE_WS.sub(" ", clean_ev)
    words = clean_ev.split() if len(clean_ev) <= 200 \
        else clean_ev[:200].split()
    n_shingles = len(words) - 2
    if n_shingles < 0:
        n_shingles = 0
    total_w += (3 if endpoint_shape else 0) + n_shingles
    if total_w >= 256:
        # 8-bit lanes could overflow; wide path is exact there.
        return _compute_finding_simhash_wide(
            category, title, endpoint_shape, evidence)

    if endpoint_shape:
        pw = _SHAPE_FEATURE_CACHE.get(endpoint_shape)
        if pw is None:
            pw = _packed8(f"shape:{endpoint_shape}", 3)
            if len(_SHAPE_FEATURE_CACHE) > _FEATURE_CACHE_LIMIT:
                _SHAPE_FEATURE_CACHE.clear()
            _SHAPE_FEATURE_CACHE[endpoint_shape] = pw
        acc += pw
    ev_cache = _EV_SHINGLE_CACHE
    for a, b, c in zip(words, words[1:], words[2:]):
        shingle = (a, b, c)
        pw = ev_cache.get(shingle)
        if pw is None:
            pw = _packed8(f"ev:{a}_{b}_{c}", 1)
            if len(ev_cache) > _FEATURE_CACHE_LIMIT:
                ev_cache.clear()
            ev_cache[shingle] = pw
        acc += pw

    # v[i] > 0  <==>  lane[i] > total_w // 2 (as in the wide path).
    thresh = total_w >> 1
    table = _THRESH_TABLES.get(thresh)
    if table is None:
        table = bytes(1 if byte > thresh else 0 for byte in range(256))
        _THRESH_TABLES[thresh] = table
    gathered = int.from_bytes(
        acc.to_bytes(64, "little").translate(table), "little")
    fingerprint = 0
    for chunk in range(8):
        fingerprint |= (
            ((gathered >> (64 * chunk)) & 0xFFFFFFFFFFFFFFFF)
            * _GATHER_MAGIC >> 56 & 0xFF) << (8 * chunk)
    return fingerprint


def _compute_finding_simhash_wide(
    category: str,
    title: str,
    endpoint_shape: str,
    evidence: str,
) -> int:
    """Original 16-bit-lane implementation (fallback for huge weights).

    Compute a deterministic 64-bit SimHash locality-sensitive fingerprint.

    Weights:
      - title tokens (ID/UUID/hash normalized): 3
      - endpoint shape: 3
      - category: 2
      - evidence 3-gram shingles (ID/UUID/hash & whitespace normalized, truncated to 200 chars): 1
    """
    features: List[Tuple[str, int]] = []

    # Category weight = 2
    if category:
        features.append((f"cat:{category.lower().strip()}", 2))
    else:
        features.append(("cat:general", 2))

    # Title tokens weight = 3 (normalize IDs/UUIDs/hashes in title too)
    norm_title = _normalize_text_for_simhash(title)
    for tok in _RE_WORD.findall(norm_title):
        features.append((f"title:{tok}", 3))

    # Endpoint shape weight = 3
    if endpoint_shape:
        features.append((f"shape:{endpoint_shape}", 3))

    # Evidence shingle features weight = 1 (normalized, truncated to 200 chars)
    clean_ev = _RE_WS.sub(" ", _normalize_text_for_simhash(evidence).strip())[:200]
    words = clean_ev.split()
    for i in range(len(words) - 2):
        features.append((f"ev:{words[i]}_{words[i+1]}_{words[i+2]}", 1))

    if not features:
        features.append(("empty", 1))

    total_w = sum(w for _, w in features)
    if total_w < 65535:
        acc = 0
        cache = _FEATURE_PACKED_CACHE
        for feat, weight in features:
            packed = cache.get(feat)
            if packed is None:
                packed = _feature_packed(feat)
            acc += packed * weight
        # v[i] = 2 * ones[i] - total_w > 0  <==>  ones[i] > (total_w // 2)
        thresh = total_w >> 1
        fingerprint = 0
        for i, lane in enumerate(_LANES.unpack(acc.to_bytes(128, "little"))):
            if lane > thresh:
                fingerprint |= (1 << i)
        return fingerprint

    v = [0] * 64
    for feat, weight in features:
        h = _fnv64(feat)
        for i in range(64):
            if (h >> i) & 1:
                v[i] += weight
            else:
                v[i] -= weight

    fingerprint = 0
    for i in range(64):
        if v[i] > 0:
            fingerprint |= (1 << i)

    return fingerprint


def simhash_hamming_distance(hash1: int, hash2: int) -> int:
    """
    Calculate Hamming distance between two 64-bit fingerprints using bit_count().
    """
    return (hash1 ^ hash2).bit_count()


def simhash_similarity(hash1: int, hash2: int) -> float:
    """
    Calculate normalized similarity [0.0, 1.0] between two 64-bit SimHashes.
    """
    dist = simhash_hamming_distance(hash1, hash2)
    return round((64 - dist) / 64.0, 4)
