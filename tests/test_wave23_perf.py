"""Wave 23 perf: adaptive exact Hamming index + simhash fast path.

The cluster perf bound (2002 findings < 0.5s) had ~1.2x margin and
failed under full-suite load.  Fixes are algorithmic and exact:
constant-bit compression + entropy-balanced chunk partition chosen
by a cost model (any partition is exact by pigeonhole), bare-hash
buckets, 8-bit-lane simhash accumulator with per-namespace weighted
feature caches and a category+title partial-sum cache, endpoint
shape memo.  These tests pin semantics against brute-force /
wide-lane references; timing bounds live in test_performance.py.
"""
import random

import app.dedup.cluster as cluster_mod
from app.dedup.cluster import cluster_findings
from app.dedup.simhash import (
    _compute_finding_simhash_wide,
    compute_finding_simhash,
    extract_endpoint_shape,
)
from app.models import Finding, Severity


def _finding(category, title, evidence, url):
    return Finding(severity=Severity.LOW, category=category,
                   title=title, description="test",
                   evidence=evidence, url=url)


def _brute_force_sizes(findings, max_distance):
    """Original clustering semantics, no index."""
    clusters = []  # [rep_hash, [member_hashes], count, category]
    for f in findings:
        h = compute_finding_simhash(
            f.category, f.title, extract_endpoint_shape(f.url),
            f.evidence)
        cat = f.category.lower().strip()
        best, best_dist = -1, max_distance + 1
        for ci, (rep_hash, members, _n, ccat) in enumerate(clusters):
            if ccat != cat:
                continue
            dist = (h ^ rep_hash).bit_count()
            if dist > max_distance:
                closest = min((h ^ mh).bit_count() for mh in members)
                if closest <= max_distance:
                    dist = closest
            if dist <= max_distance and dist < best_dist:
                best, best_dist = ci, dist
        if best >= 0:
            clusters[best][1].append(h)
            clusters[best][2] += 1
        else:
            clusters.append([h, [h], 1, cat])
    return sorted(c[2] for c in clusters)


def _sizes(out):
    return sorted(f.metadata.get("cluster_size", 1) for f in out)


def _diverse_findings(n=800):
    return [
        _finding("endpoints",
                 f"Unique alpha beta gamma delta endpoint number {i}",
                 f"GET /api/v1/resource{i}/detail response body "
                 f"sample text ok {i}",
                 f"http://127.0.0.1:8000/api/v1/resource{i}/detail")
        for i in range(n)
    ]


def _correlated_findings(n=600):
    rng = random.Random(7)
    return [
        _finding(rng.choice(["endpoints", "endpoints", "vulns"]),
                 f"Unique alpha beta gamma delta endpoint "
                 f"number {i % 60}",
                 f"GET /api/v1/resource{i % 60}/detail response "
                 f"ok {i}",
                 f"http://127.0.0.1:8000/api/v1/resource{i % 60}"
                 f"/detail")
        for i in range(n)
    ]


def test_cluster_adaptive_index_matches_brute_force():
    # n >= 256 exercises the adaptive index (constant-bit
    # compression, balanced partition, radius >= 1 variants).
    for make in (_diverse_findings, _correlated_findings):
        for max_distance in (0, 1, 2, 3, 4, 5, 8, 15, 20, -1):
            # Fresh findings per distance: cluster_findings
            # annotates metadata (grouped_locations) in place.
            findings = make()
            out = cluster_findings(list(findings),
                                   max_distance=max_distance)
            assert _sizes(out) == _brute_force_sizes(
                findings, max_distance), (make.__name__, max_distance)


def test_cluster_small_batch_matches_brute_force():
    # Below the adaptive threshold the legacy index is used.
    for max_distance in (0, 4, 8):
        findings = _correlated_findings(120)
        out = cluster_findings(list(findings),
                               max_distance=max_distance)
        assert _sizes(out) == _brute_force_sizes(
            findings, max_distance), max_distance


def _crafted(monkeypatch, hashes_by_title):
    monkeypatch.setattr(
        cluster_mod, "compute_finding_simhash",
        lambda category, title, endpoint_shape, evidence:
        hashes_by_title[title])
    monkeypatch.setattr(
        cluster_mod, "extract_endpoint_shape", lambda url: "shape")


def test_exact_member_joins_cluster_despite_rep_distance(monkeypatch):
    # Cluster A: rep at distance 4 from member B.  Query Q == B
    # exactly; effective distance is rep_dist=4 (still within
    # max_distance), so Q joins A.
    hashes = {"A": 0b1111, "B": 0, "Q": 0}
    _crafted(monkeypatch, hashes)
    findings = [_finding("cat", t, "ev", f"http://h/{t}")
                for t in ("A", "B", "Q")]
    out = cluster_findings(findings, max_distance=4)
    assert len(out) == 1
    assert out[0].metadata["cluster_size"] == 3


def test_exact_rep_match_wins(monkeypatch):
    hashes = {"A": 0b1010, "B": 0b1011, "Q": 0b1010}
    _crafted(monkeypatch, hashes)
    findings = [_finding("cat", t, "ev", f"http://h/{t}")
                for t in ("A", "B", "Q")]
    out = cluster_findings(findings, max_distance=4)
    assert len(out) == 1
    assert out[0].metadata["cluster_size"] == 3


def test_identical_hash_can_belong_to_multiple_clusters(monkeypatch):
    # Effective distance to a cluster containing an identical hash
    # is the rep distance when the rep matches, so the same hash
    # can join a second cluster that beats it.  Buckets must not
    # resolve a hash to a single cluster: here H ends up in both
    # A and B, and Q (distance 6 from H, reps far) ties at
    # effective distance 6 in both, so lowest index A must win.
    def bits(*positions):
        value = 0
        for pos in positions:
            value |= 1 << pos
        return value

    hashes = {
        "A": bits(0, 1, 2, 3, 4),          # rep, dist 5 from H
        "B": bits(10, 11, 12, 13, 14, 15, 16, 17, 18),  # rep
        "H": 0,                            # joins A (eff 5)
        "M": bits(10, 11, 12),             # joins B (eff 6 < 8)
        "H2": 0,                           # joins B (eff 3 via M)
        "Q": bits(20, 21, 22, 23, 24, 25),  # ties A/B at eff 6
    }
    _crafted(monkeypatch, hashes)
    findings = [_finding("cat", t, "ev", f"http://h/{t}")
                for t in ("A", "B", "H", "M", "H2", "Q")]
    out = cluster_findings(findings, max_distance=8)
    assert _sizes(out) == [3, 3]


def test_max_distance_covering_varying_bits_one_cluster_per_cat(
        monkeypatch):
    # >= 256 findings so the adaptive path runs; hashes vary in
    # only 3 bits, max_distance=4 covers them all: one cluster per
    # category, categories stay separate.
    hashes = {}
    findings = []
    for i in range(300):
        title = f"t{i}"
        hashes[title] = i % 8
        findings.append(_finding(
            "even" if i % 2 == 0 else "odd", title, "ev",
            f"http://h/{i}"))
    _crafted(monkeypatch, hashes)
    out = cluster_findings(findings, max_distance=4)
    assert len(out) == 2
    assert _sizes(out) == [150, 150]


def test_simhash_fast_path_matches_wide_reference():
    rng = random.Random(5)
    words = ["alpha", "beta", "user", "123", "deadbeefdeadbeef",
             "550e8400-e29b-41d4-a716-446655440000", "x" * 70,
             "42", "api", "v1", "token=abc123", "ünïcode", "a-b",
             "1.5", "abcdef0123456789abcdef01"]
    for trial in range(2000):
        category = rng.choice(
            ["endpoints", "vulns", "", None, " Headers "])
        title = " ".join(rng.choices(words, k=rng.randint(0, 12)))
        if trial % 500 == 0:
            title = " ".join(rng.choices(words, k=120))  # wide path
        shape = rng.choice(["h/api/{id}", "h/", "",
                            "EXAMPLE.com/a/b?x"])
        evidence = " ".join(rng.choices(words, k=rng.randint(0, 30)))
        if trial % 7 == 0:
            evidence = evidence.replace(" ", "\t  \n")
        if trial % 500 == 1:
            evidence = " ".join(rng.choices(words, k=200))
        assert compute_finding_simhash(
            category, title, shape, evidence) == \
            _compute_finding_simhash_wide(
                category, title, shape, evidence), trial


def test_simhash_repeated_title_cache_consistent():
    args = ("endpoints", "Missing header 123", "h/api/{id}",
            "response had no header value 456")
    first = compute_finding_simhash(*args)
    for _ in range(5):
        assert compute_finding_simhash(*args) == first
    assert first == _compute_finding_simhash_wide(*args)


def test_endpoint_shape_memo_consistent():
    url = "https://EXAMPLE.com/A/123?B=2&a=1#frag"
    assert extract_endpoint_shape(url) == \
        extract_endpoint_shape(url) == "example.com/a/{id}?a&b"
