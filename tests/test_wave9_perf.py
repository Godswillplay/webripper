"""Wave9 PERF: Juice Shop seeded bottleneck profile + fixes.

Measured (rerun3-wave8 + local timed single-target profile):
/api/Products/ seeded 115.5s, scanners only 13.6s of it. The rest is
crawl: recursive crawl ~71s + asset download ~58s. Root cause chain:
product descriptions embed <a href="https://..."> inside JSON, so HTML
parsing yields href='\\"https://...\\"' which normalized to the garbage
same-origin path /api/Products/"https:/host/... -> HTTP 500 per link.
AutoThrottle treated each 500 as exponential domain backoff
(delay 1 -> 1.5 -> 2.25 ... capped 30s), serialized by the per-domain
pacing lock across crawl AND download phases.

Second bug: CLI --urls loops _scan_target with a fresh worker per URL
and never sets multi_targets, so the wave8 SeededPerfCache /
origin-passive dedup (worker-side, multi_targets-gated) never engaged
via the CLI at all -- every seeded URL paid full crawl + origin checks.
"""
from __future__ import annotations

import collections
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Garbage extracted URLs (JSON-escaped hrefs)
# ---------------------------------------------------------------------------

def test_normalize_url_recovers_json_escaped_absolute_href():
    from app.ripper import _normalize_url

    base = "http://127.0.0.1:3011/api/Products/"
    # Exactly what BeautifulSoup extracts from the Juice Shop JSON body.
    href = '\\"https://steamcommunity.com/sharedfiles/filedetails/?id=1969196030\\"'
    assert _normalize_url(href, base) == \
        "https://steamcommunity.com/sharedfiles/filedetails/?id=1969196030"
    href2 = '\\"/#recycle\\"'
    assert _normalize_url(href2, base) == "http://127.0.0.1:3011/"


def test_normalize_url_rejects_quote_and_scheme_in_path_garbage():
    from app.ripper import _normalize_url

    base = "http://127.0.0.1:3011/api/Products/"
    for garbage in (
        '"https:/steamcommunity.com/sharedfiles/filedetails/?id=1"',
        '/api/Products/"https:/example.com/x"',
        'foo"bar',
        "<script>",
        "https://example.com/a b",
    ):
        assert _normalize_url(garbage, base) is None, garbage
    # Legit URLs still pass, incl. encoded quotes and query strings.
    assert _normalize_url("/api/Users/?q=%22x%22", base) == \
        "http://127.0.0.1:3011/api/Users/?q=%22x%22"
    assert _normalize_url("/rest/products/search?q=apple", base) == \
        "http://127.0.0.1:3011/rest/products/search?q=apple"


# ---------------------------------------------------------------------------
# AutoThrottle: a path-level 500 is not domain rate-limiting
# ---------------------------------------------------------------------------

def test_throttle_repeated_500s_do_not_exponentially_pace_domain():
    from app.stealth import AutoThrottle

    t = AutoThrottle(start_delay=0.0, max_delay=30.0, target_concurrency=3)
    for _ in range(11):  # the 11 garbage links on /api/Products/
        t.record_response("127.0.0.1:3011", latency=0.01, status_code=500)
    assert t.get_delay("127.0.0.1:3011") <= 1.0


def test_throttle_429_still_backs_off_exponentially():
    from app.stealth import AutoThrottle

    t = AutoThrottle(start_delay=0.0, max_delay=30.0, target_concurrency=3)
    t.record_response("h", latency=0.01, status_code=429)
    first = t.get_delay("h")
    t.record_response("h", latency=0.01, status_code=429)
    assert first >= 2.0
    assert t.get_delay("h") >= first * 1.5


# ---------------------------------------------------------------------------
# CLI seeded wiring: shared state across --urls targets
# ---------------------------------------------------------------------------

INDEX = """<html><head><title>shop</title><script src="/main.js"></script></head>
<body><a href="/api/Products/">products</a><a href="/api/Users/">users</a>
</body></html>"""
PRODUCTS = json.dumps({"data": [{
    "id": 1, "name": "widget",
    "description": 'see <a href="https://example.com/x?id=1">x</a> '
                   '<a href="https://example.org/y?id=2">y</a>',
}]})


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = None
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def handle_error(self, request, client_address):
        pass

    def _go(self):
        p = urlparse(self.path)
        with self.lock:
            self.hits[(self.command, p.path)] += 1
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if p.path == "/":
            status, body, ctype = 200, INDEX, "text/html"
        elif p.path == "/main.js":
            status, body, ctype = 200, "fetch('/api/Products/')", \
                "text/javascript"
        elif p.path == "/api/Products/":
            status, body, ctype = 200, PRODUCTS, "application/json"
        elif p.path.startswith("/api/"):
            status, ctype = 200, "application/json"
            body = json.dumps({"data": [{"id": 1}]})
        elif p.path == "/robots.txt":
            status, body, ctype = 200, "User-agent: *\n", "text/plain"
        elif '"' in p.path or "https:" in p.path:
            status, body, ctype = 500, "boom", "text/plain"
        else:
            status, body, ctype = 404, "nf", "text/plain"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = \
        do_PATCH = _go


def test_cli_urls_shares_seeded_state_and_skips_garbage(server, tmp_path):
    """End-to-end CLI --urls: garbage hrefs never fetched, and the
    seeded cache/origin dedup actually engages across CLI targets
    (second target reuses crawl surface instead of full rescan)."""
    import time

    from app.cli import run_cli as main

    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("\n".join(
        server + p for p in ("/", "/api/Products/", "/api/Users/")) + "\n")
    _Handler.hits.clear()
    start = time.perf_counter()
    rc = main([
        "--urls", str(urls_file),
        "--profile", "aggressive",
        "--no-tools", "--no-zap",
        "--template-corpus", "--template-budget", "60",
        "--bola", "--access", "--business-logic", "--api-security",
        "--out-dir", str(tmp_path / "out"),
        "--json", str(tmp_path / "seeded.json"),
    ])
    elapsed = time.perf_counter() - start
    assert rc in (0, 2), rc
    garbage = [k for k in _Handler.hits if '"' in k[1] or "https:" in k[1]]
    assert not garbage, dict(_Handler.hits)
    # Origin-level work once: root page + bundle fetched by first crawl
    # only (small allowance for scanner probes of /).
    assert _Handler.hits[("GET", "/main.js")] <= 2, dict(_Handler.hits)
    assert elapsed < 60, f"seeded CLI run took {elapsed:.1f}s"
    # Per-target JSONs still written for all 3 seeded URLs.
    written = sorted(tmp_path.glob("seeded_*.json"))
    assert len(written) == 3, written


import pytest  # noqa: E402


@pytest.fixture()
def server():
    _Handler.hits = collections.Counter()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
