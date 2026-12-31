"""Wave 22 perf-bound root fixes: equivalence regressions.

The fixes are algorithmic (mandatory-literal regex prefilter, indexed
import resolution, member-level simhash index, feature-hash cache,
endpoint-shape fast path); these tests pin that results are identical
to the straightforward implementations, including the awkward cases
(unicode case folding, tie-breaking, rep-distance definition).
Timing bounds themselves live in the pre-existing perf tests.
"""
import hashlib
import random
import re
from urllib.parse import parse_qsl, urlparse

from app import regex_prefilter as rp
from app.dedup.cluster import cluster_findings
from app.dedup.simhash import (
    _normalize_text_for_simhash,
    compute_finding_simhash,
    extract_endpoint_shape,
)
from app.models import Finding, Severity
from app.supply_reachability import ImportGraph

# ---------------------------------------------------------------- prefilter

_PATTERNS = [
    r"(?i)ssl[-_]?mode\s*[:=]\s*(?:disable|off)\b",
    r"(?i)(?:cctv|camera|nvr|dvr|video[_ -]?surveillance)[\w.\[\]-]*?(?:auth|login)",
    r"(?i)bind(?:-address|ip)?\s*[:=]\s*(?:0\.0\.0\.0|::|\*)",
    r"(?im)^\s*(?:local|host|hostssl)\s+\S+",
    r"[:=]\s*(.+)$",
    r"(?i)retention",
    r"(?i)wiegand[^\n]*26|26[- ]?bit[^\n]*(?:wiegand|credential)",
    r"(?i)(?:^|;)\s*(?:server|data source)\s*=",
    r"a{2,3}b(?:cd)?e[fg]h",
    r"(?i)osdp(?=[\s_:=.,-]|$)",
]
_LINES = [
    "ssl_mode = disable", "SSL-MODE: OFF", "cctv camera 3 default password",
    "bind-address: 0.0.0.0", "bınd = true", "KELVIN ſsl mode",
    "local all all trust", "hostssl db user 0.0.0.0/0 md5",
    "retention_days: 7", "wiegand 26-bit credential format",
    "server = db1; password = x", "aabcefh", "osdp secure channel",
    "", "nothing relevant here", "İıſKςσ ß",
]


def test_prefilter_search_match_sub_equivalent_to_re():
    for pattern in _PATTERNS:
        for line in _LINES:
            for fn, ref in ((rp.search, re.search), (rp.match, re.match)):
                got, want = fn(pattern, line), ref(pattern, line)
                assert bool(got) == bool(want), (pattern, line)
                if got is not None:
                    assert got.span() == want.span(), (pattern, line)
            assert rp.sub(pattern, "X", line) == re.sub(pattern, "X", line)


def test_prefilter_fragment_never_false_negative():
    # Fragment is a mandatory part of the larger regex; whenever the
    # whole matches, may_match_fragment must be True.
    fragment = r"(?:cctv|camera|nvr)[\w.\[\]-]*?(?:auth|login)"
    whole = re.compile(rf"(?i){fragment}[\w-]*\s*(?:[:=]|is)\s*(?:disabled|off)\b")
    for line in _LINES + ["camera.auth = disabled", "nvr login: off",
                          "cctv-authentication is disabled"]:
        if whole.search(line):
            assert rp.may_match_fragment(fragment, line), line


def test_prefilter_no_literal_patterns_not_skipped():
    assert rp.required_literals(r"[:=]\s*(.+)$") is None
    assert rp.search(r"[:=]\s*(.+)$", "k = v").group(1) == "v"


# ---------------------------------------------------------------- simhash

def _reference_simhash(category, title, shape, evidence):
    feats = [(f"cat:{category.lower().strip() if category else 'general'}", 2)]
    feats += [(f"title:{t}", 3)
              for t in re.findall(r"\w+", _normalize_text_for_simhash(title))]
    if shape:
        feats.append((f"shape:{shape}", 3))
    words = re.sub(r"\s+", " ",
                   _normalize_text_for_simhash(evidence).strip())[:200].split()
    feats += [(f"ev:{words[i]}_{words[i + 1]}_{words[i + 2]}", 1)
              for i in range(len(words) - 2)]
    v = [0] * 64
    for feat, w in feats:
        h = int.from_bytes(hashlib.sha256(feat.encode()).digest()[:8], "big")
        for i in range(64):
            v[i] += w if (h >> i) & 1 else -w
    return sum(1 << i for i in range(64) if v[i] > 0)


def test_normalize_combined_pass_equivalent():
    def sequential(text):
        norm = (text or "").lower()
        norm = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            " _uuid_ ", norm, flags=re.I)
        norm = re.sub(r"\b[0-9a-f]{16,64}\b", " _hash_ ", norm, flags=re.I)
        return re.sub(r"\b\d+\b", " _id_ ", norm)

    rng = random.Random(3)
    cases = ["user 12345 id abcdef0123456789abcdef01 x",
             "550e8400-e29b-41d4-a716-446655440000", "a" * 64, "a" * 65,
             "1" * 20, "deadbeef" * 8, "abcdefab-cdef-abcd-efab-cdefabcdefab",
             "no digits here", "1234567890123456", "123456789012345"]
    for _ in range(2000):
        parts = []
        for _ in range(rng.randint(1, 5)):
            kind = rng.randint(0, 3)
            if kind == 0:
                parts.append("".join(rng.choices(
                    "0123456789abcdef",
                    k=rng.choice([4, 8, 12, 16, 20, 32, 64, 65]))))
            elif kind == 1:
                parts.append("-".join(
                    "".join(rng.choices("0123456789abcdef", k=n))
                    for n in (8, 4, 4, 4, 12)))
            elif kind == 2:
                parts.append(str(rng.randint(0, 10 ** rng.randint(1, 18))))
            else:
                parts.append(rng.choice(["user", "/api/v1/", "token=", " ", "_", "."]))
        cases.append(" ".join(parts))
    for case in cases:
        assert _normalize_text_for_simhash(case) == sequential(case), case


def test_simhash_unchanged_by_feature_cache():
    cases = [
        ("endpoints", "Unique alpha 123", "h/api/{id}", "GET /api 123 ok fine"),
        ("", "", "", ""),
        ("vulns", "SQLi: id @ /api/users/10", "h/api/users/{id}",
         "Payload ' OR 1=1-- error for user 10"),
        ("headers", "Missing CSP", "h/", "no content security policy header"),
    ]
    for case in cases:
        # twice: second run is served from the feature cache
        assert compute_finding_simhash(*case) == _reference_simhash(*case)
        assert compute_finding_simhash(*case) == _reference_simhash(*case)


def _reference_shape(url):
    if not url:
        return "root"
    p = urlparse(url)
    segs = []
    for s in [s for s in p.path.split("/") if s]:
        if re.match(r"^\d+$", s):
            segs.append("{id}")
        elif re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", s, re.I):
            segs.append("{uuid}")
        elif re.match(r"^[0-9a-f]{16,64}$", s, re.I):
            segs.append("{hash}")
        else:
            segs.append(s.lower())
    path_shape = "/" + "/".join(segs) if segs else "/"
    keys = sorted(k.lower() for k, _ in parse_qsl(p.query, keep_blank_values=True))
    query_shape = ("?" + "&".join(keys)) if keys else ""
    return f"{p.netloc.lower()}{path_shape}{query_shape}"


def test_endpoint_shape_fast_path_equivalent():
    rng = random.Random(11)
    seg_pool = ["api", "v1", "users", "123",
                "550e8400-e29b-41d4-a716-446655440000",
                "abcdef0123456789", "Resource9", "a;b", "x%20y", "",
                "²³", "deadbeef" * 4, "UPPER"]
    queries = ["", "a=1", "B=2&a=1", "a", "=x", "a=1&&b=2", "a+b=1",
               "a%20b=1", "x=1;y=2", "A=1&a=2"]
    urls = ["", "http://h", "http://h?x=1", "//h/p", "h/p", "mailto:a@b",
            "http://user@H:8080/P", "http://h/p;q=1?x=1#f",
            "http://h/p\tath", " http://h/p ", "http://h\\p",
            "https://EXAMPLE.com/A/1?B=2&a=1#frag"]
    for _ in range(2000):
        scheme = rng.choice(["http", "https", "ftp", "ws", "a+b-c.d"])
        host = rng.choice(["h", "EXAMPLE.com", "127.0.0.1:8000",
                           "user@h:9", "[::1]:8080"])
        path = "/".join(rng.choices(seg_pool, k=rng.randint(0, 4)))
        q = rng.choice(queries)
        frag = rng.choice(["", "#f", "#a/b?c"])
        urls.append(f"{scheme}://{host}/{path}"
                    + (f"?{q}" if q else "") + frag)
    for url in urls:
        assert extract_endpoint_shape(url) == _reference_shape(url), url


# ---------------------------------------------------------------- clustering

def _brute_force_cluster_sizes(findings, max_distance):
    """Original clustering semantics, no index: rep distance when the
    rep matches, else closest member; ties keep lowest cluster index."""
    clusters = []  # [rep_hash, [member_hashes], count, category]
    for f in findings:
        h = compute_finding_simhash(
            f.category, f.title, extract_endpoint_shape(f.url), f.evidence)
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


def _correlated_findings(n=400):
    # Near-duplicate titles/evidence: hashes are correlated, clusters
    # actually form and member/tie paths are exercised.
    rng = random.Random(7)
    findings = []
    for i in range(n):
        findings.append(Finding(
            severity=Severity.LOW,
            category=rng.choice(["endpoints", "endpoints", "vulns"]),
            title=f"Unique alpha beta gamma delta endpoint number {i % 60}",
            description="test",
            evidence=f"GET /api/v1/resource{i % 60}/detail response ok {i}",
            url=f"http://127.0.0.1:8000/api/v1/resource{i % 60}/detail",
        ))
    return findings


def test_cluster_findings_matches_brute_force():
    for max_distance in (0, 2, 4, 8, 15, 20):
        # fresh findings each time: cluster_findings annotates metadata
        findings = _correlated_findings()
        out = cluster_findings(list(findings), max_distance=max_distance)
        assert len(out) == len(
            _brute_force_cluster_sizes(findings, max_distance)), max_distance


def test_cluster_findings_exact_sizes_unique_urls():
    findings = []
    for i in range(300):
        findings.append(Finding(
            severity=Severity.LOW, category="endpoints",
            title=f"Unique alpha beta gamma delta endpoint number {i % 40}",
            description="test",
            evidence=f"GET /api/v1/resource{i}/detail response body ok {i}",
            url=f"http://127.0.0.1:8000/api/v1/resource{i}/detail",
        ))
    out = cluster_findings(list(findings), max_distance=4)
    sizes = sorted(f.metadata.get("cluster_size", 1) for f in out)
    assert sizes == _brute_force_cluster_sizes(findings, 4)


# ---------------------------------------------------------------- supply

def test_import_graph_indexed_resolution():
    files = {
        "src/pkg/__init__.py": "from pkg import core\n",
        "src/pkg/core.py": "import os\nfrom pkg.util import helper\n",
        "src/pkg/util.py": "def helper():\n    pass\n",
        "app/main.py": "import pkg.core\nfrom . import sibling\n",
        "app/sibling.py": "import pkg\n",
        "app/__init__.py": "",
        # duplicate module name: first path in sorted order must win
        "aaa/dup.py": "import pkg.core\n",
        "src/aaa/dup.py": "import os\n",
    }
    graph = ImportGraph(files)
    assert "src/pkg/core.py" in graph.edges["app/main.py"]
    assert "app/sibling.py" in graph.edges["app/main.py"]
    assert "src/pkg/__init__.py" in graph.edges["app/sibling.py"]
    assert "src/pkg/util.py" in graph.edges["src/pkg/core.py"]
    # 'aaa.dup' resolves to aaa/dup.py (sorted first), not src/aaa/dup.py
    graph2 = ImportGraph({**files, "zzz.py": "import aaa.dup\n"})
    assert graph2.edges["zzz.py"] == {"aaa/dup.py"}


def test_import_graph_many_identical_imports():
    files = {f"src/mod{i}.py": "import os\n" * 50 for i in range(50)}
    graph = ImportGraph(files)
    assert all(edges == set() for edges in graph.edges.values())
