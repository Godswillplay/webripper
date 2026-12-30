"""Wave8 PERF: seeded multi-URL same-origin wall time + request economy.

Local fixture only (127.0.0.1 ephemeral). The seeded bottleneck measured
on Juice Shop (300s timeout at target 8/11, /api/Products/ alone 115.6s)
is per-URL full rescan: crawl + discovery + every active scanner
re-testing the whole accumulated surface for each seeded URL. These
tests pin the fix: shared crawl, scanner memoization by
(origin, path-shape, surface), candidate-level dedup, early budget
termination, and no detection loss vs the uncached run.
"""
from __future__ import annotations

import collections
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

INDEX = """<html><head><title>shop</title><script src="/main.js"></script></head>
<body><a href="/api/Products/">products</a><a href="/api/Users/">users</a>
<a href="/ftp/">ftp</a>
<form action="/rest/products/search" method="GET"><input name="q"></form>
<form action="/rest/user/login" method="POST">
<input name="email"><input name="password" type="password"></form>
</body></html>"""
MAIN_JS = """
const a=fetch('/rest/products/search?q='+q);
const b=fetch('/api/Products/'); const c=fetch('/api/Users/');
const d=fetch(`/rest/basket/${id}`); const e=fetch('/api/Feedbacks/');
var apiKey="AKIAIOSFODNN7EXAMPLE";
"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = None
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def handle_error(self, request, client_address):
        pass  # connection resets from probe teardown are expected

    def _go(self):
        p = urlparse(self.path)
        with self.lock:
            self.hits[(self.command, p.path)] += 1
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        q = parse_qs(p.query)
        if p.path == "/":
            status, body, ctype = 200, INDEX, "text/html"
        elif p.path == "/main.js":
            status, body, ctype = 200, MAIN_JS, "text/javascript"
        elif p.path == "/rest/products/search":
            term = q.get("q", [""])[0]
            status, ctype = 200, "application/json"
            body = json.dumps({"data": [{"name": "apple " + term}]})
        elif p.path.startswith(("/api/", "/rest/")):
            status, ctype = 200, "application/json"
            body = json.dumps({"data": [{"id": 1, "name": "widget",
                                          "email": "a@x.local"}]})
        elif p.path == "/ftp/":
            status, body, ctype = 200, "<html>ftp listing</html>", "text/html"
        elif p.path == "/robots.txt":
            status, body, ctype = 200, "User-agent: *\n", "text/plain"
        else:
            status, body, ctype = 404, json.dumps({"error": "nf"}), \
                "application/json"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "nginx/1.25.0")
        self.send_header("Set-Cookie", "session=abc123; Path=/")
        if self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin",
                             self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = \
        do_PATCH = _go


@pytest.fixture()
def server():
    _Handler.hits = collections.Counter()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _run_seeded(base, tmp_path, name, *, cache=True, budget=0):
    from app.models import RipperSettings
    from app.worker import RipperWorker

    seeded = [base + p for p in
              ("/", "/api/Products/", "/api/Users/", "/ftp/")]
    settings = RipperSettings(
        url=seeded[0], multi_targets=seeded,
        output_dir=str(tmp_path / name),
        profile="standard", depth=2, timeout=5, dynamic_capture=False,
        use_external_tools=False, enable_zap=False,
        template_corpus=True, template_budget=60,
        scan_bola=True, scan_access=True, scan_business_logic=True,
        scan_api_security=True, authorized=True,
        auth_token="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
        seeded_perf_cache=cache,
        hypothesis_request_budget=budget,
    )
    worker = RipperWorker(settings)
    start = time.perf_counter()
    worker.run()
    elapsed = time.perf_counter() - start
    return worker, elapsed


def _unique_findings(worker):
    """(issue, url) pairs; issue title with endpoint-path suffix stripped
    (dedup clustering groups e.g. /api/users under /api/Users/ and
    retains the location in grouped_locations)."""
    import re
    out = set()
    for sr in worker.report.scan_results:
        for f in sr.findings:
            issue = re.sub(r": /\S*$", "", f.title)
            out.add((issue, f.url))
            for loc in (f.metadata or {}).get("grouped_locations") or []:
                if isinstance(loc, dict) and loc.get("url"):
                    out.add((issue, loc["url"]))
    return out


# ---------------------------------------------------------------------------
# Unit: path shape + surface fingerprint + candidate filter
# ---------------------------------------------------------------------------

def test_path_shape_normalizes_ids_keeps_param_names():
    from app.perf_cache import path_shape

    assert path_shape("http://h/api/Users/42") == "/api/Users/{id}"
    assert path_shape("http://h/api/Users/7") == "/api/Users/{id}"
    assert path_shape(
        "http://h/x/550e8400-e29b-41d4-a716-446655440000") == "/x/{id}"
    assert path_shape("http://h/rest/basket/1") != \
        path_shape("http://h/api/Products/")
    assert path_shape("http://h/search?q=apple") == "/search?q"
    assert path_shape("http://h/search?q=banana") == "/search?q"
    assert path_shape("http://h/search?q=a&page=2") == "/search?page&q"


def test_candidate_filter_marks_and_rolls_back():
    from app.perf_cache import SeededPerfCache

    cache = SeededPerfCache()
    kept, skipped = cache.filter_candidates(
        "vulns", ["a", "b", "a"], key=lambda x: x)
    assert kept == ["a", "b"] and skipped == 1
    kept, skipped = cache.filter_candidates(
        "vulns", ["a", "c"], key=lambda x: x)
    assert kept == ["c"] and skipped == 1
    # A different scanner has its own seen-set.
    kept, _ = cache.filter_candidates("cors", ["a"], key=lambda x: x)
    assert kept == ["a"]
    # Rollback (budget denial / scanner error) un-marks only new keys.
    snap = cache.snapshot_candidates("vulns")
    cache.filter_candidates("vulns", ["d"], key=lambda x: x)
    cache.rollback_candidates("vulns", snap)
    kept, _ = cache.filter_candidates("vulns", ["d"], key=lambda x: x)
    assert kept == ["d"]
    assert cache.stats["candidates_skipped"] >= 2


def test_capped_candidate_filter_marks_only_tested():
    """Candidates beyond a sub-check cap stay unmarked for later
    seeded URLs (regression: rate-limit cap starved /api/users)."""
    from app.perf_cache import SeededPerfCache

    cache = SeededPerfCache()
    kept, _ = cache.filter_candidates_capped(
        "api_security", ["a", "b", "c", "d"], key=lambda x: x, cap=2)
    assert kept == ["a", "b"]
    kept, skipped = cache.filter_candidates_capped(
        "api_security", ["a", "b", "c", "d"], key=lambda x: x, cap=2)
    assert kept == ["c", "d"] and skipped == 2


def test_template_parse_cache_reuses_parsed_corpus(tmp_path):
    from app.templates import builtin_corpus_dir
    from app.templates.parser import load_templates_from_dir

    first, _ = load_templates_from_dir(builtin_corpus_dir())
    start = time.perf_counter()
    second, _ = load_templates_from_dir(builtin_corpus_dir())
    elapsed = time.perf_counter() - start
    assert [t.id for t in first] == [t.id for t in second]
    assert len(first) > 50
    # Cached load is a fingerprint check, not a re-parse of the corpus.
    assert elapsed < 0.5, f"cached template load took {elapsed:.2f}s"


# ---------------------------------------------------------------------------
# Integration: seeded A/B, cache off vs on, same fixture
# ---------------------------------------------------------------------------

def test_seeded_cache_cuts_requests_and_wall_without_detection_loss(
        server, tmp_path):
    _Handler.hits.clear()
    off_worker, off_time = _run_seeded(server, tmp_path, "off", cache=False)
    off_hits = sum(_Handler.hits.values())
    off_unique = _unique_findings(off_worker)
    del off_worker

    _Handler.hits.clear()
    on_worker, on_time = _run_seeded(server, tmp_path, "on", cache=True)
    on_hits = sum(_Handler.hits.values())
    on_unique = _unique_findings(on_worker)

    print(f"\nseeded 4-target: off {off_time:.1f}s/{off_hits} req, "
          f"on {on_time:.1f}s/{on_hits} req, "
          f"unique findings off={len(off_unique)} on={len(on_unique)}")
    # No detection loss: every issue title from the uncached run is
    # still produced. (Title,url) attribution of systemic surface
    # findings (emails/CORS) may point at the first seeded surface
    # instead of each seeded URL -- those per-URL copies were the
    # duplicate inflation this lane removes, not distinct detections.
    off_titles = {t for t, _ in off_unique}
    on_titles = {t for t, _ in on_unique}
    assert not (off_titles - on_titles), \
        f"detection loss: {sorted(off_titles - on_titles)[:10]}"
    missing = off_unique - on_unique
    assert all(t in on_titles for t, _ in missing), \
        f"detection loss: {sorted(missing)[:10]}"
    # Request economy + wall time: repeats are the bulk of seeded cost.
    assert on_hits < off_hits * 0.55, (on_hits, off_hits)
    assert on_time < off_time * 0.7, (on_time, off_time)

    stats = on_worker.report.seeded_perf
    assert stats["enabled"] is True
    assert stats["crawl_reused"] >= 2, stats
    assert stats["scanner_skipped"] >= 5, stats
    assert stats["candidates_skipped"] >= 10, stats
    # Surface scanners ran once (file-only) or twice (discovery-fed,
    # once before/after the discovered surface settles), never once
    # per seeded URL.
    names = [sr.scanner_name for sr in on_worker.report.scan_results]
    for once in ("secrets", "client_discovery", "emails"):
        assert names.count(once) == 1, (once, names)
    for twice in ("forms", "endpoints", "scenarios"):
        assert names.count(twice) <= 2, (twice, names)


def test_seeded_mini_crawl_fetches_new_seeded_page_once(server, tmp_path):
    """A seeded URL outside the first crawl surface is fetched (mini
    crawl) and merged; it is not a full origin re-crawl."""
    from app.models import RipperSettings
    from app.worker import RipperWorker

    seeded = [server + "/", server + "/api/Challenges/",
              server + "/api/Challenges/"]
    settings = RipperSettings(
        url=seeded[0], multi_targets=seeded,
        output_dir=str(tmp_path / "mini"),
        profile="standard", depth=2, timeout=5, dynamic_capture=False,
        use_external_tools=False, enable_zap=False,
        active_scanners=["headers", "endpoints"],
    )
    _Handler.hits.clear()
    worker = RipperWorker(settings)
    worker.run()
    assert worker.report is not None
    # Root page fetched by the first crawl only (plus header probes).
    assert _Handler.hits[("GET", "/")] <= 3, dict(_Handler.hits)
    stats = worker.report.seeded_perf
    assert stats["crawl_mini"] >= 1, stats
    assert stats["crawl_reused"] >= 1, stats


def test_hard_budget_early_termination_caps_server_hits(server, tmp_path):
    """Hard budget: server never sees more than the cap, scan still
    finalizes a report instead of grinding through every seeded URL."""
    _Handler.hits.clear()
    worker, elapsed = _run_seeded(server, tmp_path, "budget",
                                   cache=True, budget=120)
    hits = sum(_Handler.hits.values())
    print(f"\nbudget=120: server hits={hits} wall={elapsed:.1f}s "
          f"budget={worker.report.http_budget}")
    assert hits <= 120, hits
    assert worker.report is not None
    assert worker.report.http_budget["requests_used"] <= 120
    assert worker.report.http_budget["requests_denied"] > 0
    assert worker.report.seeded_perf["budget_early_terminations"] >= 1
