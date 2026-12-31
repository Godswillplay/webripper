"""Wave15 VulnerableApp runtime: request-economy / wall-time cuts.

Profile (cold standard scan, local VulnerableApp): asset download
phase owned ~81s of ~146s wall. Root cause chain: AutoThrottle
imposed an absolute 0.25s domain pacing floor after any single
path-level 400/405/500, the per-domain pacing lock sleeps inside
the lock, so ~200 discovered endpoint-assets (many answering
400/405/500 to a bare GET) serialized at ~0.4s each regardless of
download workers. Vulns matrix also burned hundreds of probes on
405-dead targets, and the access SSRF canary waited the full 5s
even when every probe endpoint was dead.

Fixtures are generic local servers only; secure controls must stay
silent and a live async SSRF fetch must still be caught.
"""
from __future__ import annotations

import asyncio
import http.server
import threading
import time
import urllib.request
from urllib.parse import parse_qs, urlparse

from app.models import RipperSettings


class _FixtureServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # Default listen backlog is 5; the SSRF check fires 6 concurrent
    # probes (candidate + path hypotheses), so under full-suite load a
    # starved accept thread resets a probe connection and the canary
    # is never fetched (the Wave15/16 load flake). Size the backlog
    # for the burst instead of relying on accept-thread scheduling.
    request_queue_size = 128


def _serve(handler):
    srv = _FixtureServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ---------------------------------------------------------------------------
# AutoThrottle: path-level errors are not domain rate-limiting
# ---------------------------------------------------------------------------

def test_throttle_single_path_error_imposes_no_absolute_floor():
    from app.stealth import AutoThrottle

    for status in (400, 405, 410, 500, 502):
        t = AutoThrottle(start_delay=0.0, max_delay=30.0,
                         target_concurrency=3)
        t.record_response("h", latency=0.01, status_code=status)
        assert t.get_delay("h") <= 0.02, (status, t.get_delay("h"))


def test_throttle_mixed_endpoint_assets_stay_fast():
    """Download-phase mix: 200s interleaved with 400/405/500 bare-GET
    endpoint answers must not pace the domain at ~0.25s/request."""
    from app.stealth import AutoThrottle

    t = AutoThrottle(start_delay=0.0, max_delay=30.0,
                     target_concurrency=12)
    statuses = [200, 405, 200, 400, 500, 200, 404, 405] * 25
    worst = 0.0
    for status in statuses:
        t.record_response("127.0.0.1:9015", latency=0.01,
                          status_code=status)
        worst = max(worst, t.get_delay("127.0.0.1:9015"))
    assert worst <= 0.05, worst


def test_throttle_block_signals_still_back_off():
    from app.stealth import AutoThrottle

    for status in (403, 429, 503):
        t = AutoThrottle(start_delay=0.0, max_delay=30.0,
                         target_concurrency=3)
        t.record_response("h", latency=0.01, status_code=status)
        assert t.get_delay("h") >= 2.0, status


def test_throttle_operator_floor_still_wins():
    from app.stealth import AutoThrottle

    t = AutoThrottle(start_delay=0.25, max_delay=30.0,
                     target_concurrency=3)
    for _ in range(20):
        t.record_response("h", latency=0.001, status_code=200,
                          floor=0.25)
    assert t.get_delay("h", floor=0.25) >= 0.25


# ---------------------------------------------------------------------------
# Download concurrency: loopback labs widen, remote/operator caps hold
# ---------------------------------------------------------------------------

def test_download_concurrency_loopback_and_caps():
    from app.perf_cache import download_concurrency

    cfg = RipperSettings(url="http://127.0.0.1:9015/VulnerableApp/")
    assert download_concurrency(cfg, cfg.url) == 12

    cfg = RipperSettings(url="https://example.com/")
    assert download_concurrency(cfg, cfg.url) == cfg.workers

    cfg = RipperSettings(url="http://127.0.0.1:9015/", workers=1)
    assert download_concurrency(cfg, cfg.url) == 1

    # Operator pacing delay: never widen past the configured workers
    # (the pacing lock still enforces the delay between starts).
    cfg = RipperSettings(url="http://127.0.0.1:9015/", delay=0.25)
    assert download_concurrency(cfg, cfg.url) == cfg.workers

    cfg = RipperSettings(url="http://127.0.0.1:9015/",
                         proxy="http://127.0.0.1:8080")
    assert download_concurrency(cfg, cfg.url) == cfg.workers

    cfg = RipperSettings(url="https://example.com/", workers=10)
    assert download_concurrency(cfg, cfg.url) == 10


def test_download_all_mixed_status_assets_not_serialized(tmp_path):
    """60 assets answering 200/400/405/500 must not take ~0.25s each."""
    import aiohttp

    from app.ripper import WebRipper

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            idx = int(urlparse(self.path).path.rsplit("/", 1)[-1])
            status = (200, 405, 400, 500)[idx % 4]
            body = b"<html>ok</html>" if status == 200 else b"err"
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/", output_dir=str(tmp_path))
        ripper = WebRipper(cfg, lambda event: None)
        urls = [f"{base}/asset/{i}" for i in range(60)]

        async def _run():
            async with aiohttp.ClientSession() as session:
                await ripper._download_all(session, urls)

        t0 = time.time()
        asyncio.run(_run())
        elapsed = time.time() - t0
        assert ripper._downloaded_count == 15
        assert elapsed < 4.0, elapsed
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# Vulns matrix: 405-dead targets get one baseline, not the full matrix
# ---------------------------------------------------------------------------

def test_vulns_dead_method_target_skips_matrix():
    from app.scanners.vulns import VulnScanner

    counts = {"dead": 0, "live": 0, "secure": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/dead":
                counts["dead"] += 1
                body = b"method not allowed"
                self.send_response(405)
            elif path == "/secure":
                counts["secure"] += 1
                body = b"<html>encoded &lt;input&gt;</html>"
                self.send_response(200)
            else:
                counts["live"] += 1
                body = b"<html>hello test</html>"
                self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/", authorized=True)
        scanner = VulnScanner(None, cfg, lambda event: None)
        targets = [
            {"base_url": f"{base}/dead", "param": "id",
             "original": "1", "all_params": {"id": "1"},
             "method": "GET", "content_type": "query"},
            {"base_url": f"{base}/live", "param": "id",
             "original": "1", "all_params": {"id": "1"},
             "method": "GET", "content_type": "query"},
            {"base_url": f"{base}/secure", "param": "name",
             "original": "test", "all_params": {"name": "test"},
             "method": "GET", "content_type": "query"},
        ]
        asyncio.run(scanner._run_tests(targets))
        # Baseline + unredirected confirm prove the method is dead;
        # no family payload can reflect/error/diverge through a 405.
        assert counts["dead"] <= 2, counts
        assert counts["live"] > 5, counts
        assert not [f for f in scanner._findings
                    if "/secure" in (f.url or "")
                    and f.confidence in ("VERIFIED", "LIKELY")]
        assert not [f for f in scanner._findings
                    if "/dead" in (f.url or "")]
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# Access SSRF canary: dead probes end the wait, async fetch still caught
# ---------------------------------------------------------------------------

def test_access_ssrf_dead_probes_skip_canary_wait():
    from app.scanners.access import AccessScanner

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/")
        scanner = AccessScanner(None, cfg, lambda event: None)

        async def _run():
            import aiohttp
            async with aiohttp.ClientSession() as session:
                await scanner._check_ssrf_params(session, [])

        t0 = time.time()
        asyncio.run(_run())
        assert time.time() - t0 < 2.5
        assert scanner._findings == []
    finally:
        srv.shutdown()


def test_access_ssrf_async_fetch_still_caught():
    """A live endpoint that fetches the canary asynchronously after
    responding must still be VERIFIED (wait is not shortened away
    for non-dead probes)."""
    from app.scanners.access import AccessScanner

    fetch_errors = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/fetch":
                target = parse_qs(parsed.query)["url"][0]

                def _later():
                    time.sleep(0.4)
                    try:
                        # No env proxies: earlier tests mutate
                        # HTTP_PROXY/NO_PROXY process-wide, and the
                        # simulated server-side fetch must not inherit
                        # that shared state.
                        opener = urllib.request.build_opener(
                            urllib.request.ProxyHandler({}))
                        opener.open(target, timeout=5).read()
                    except Exception as exc:  # surfaced in assert below
                        fetch_errors.append(repr(exc))

                threading.Thread(target=_later, daemon=True).start()
                body = b"queued"
                self.send_response(200)
            else:
                body = b"not found"
                self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/")
        scanner = AccessScanner(None, cfg, lambda event: None)

        async def _run():
            import aiohttp
            async with aiohttp.ClientSession() as session:
                await scanner._check_ssrf_params(
                    session, [f"{base}/fetch?url=test"])

        t0 = time.time()
        asyncio.run(_run())
        elapsed = time.time() - t0
        assert any(f.confidence == "VERIFIED"
                   for f in scanner._findings), (
            scanner._findings, fetch_errors)
        # Proof ends the wait: dead hypothesis probes must not force
        # the full 5s canary wait after the live fetch lands (~0.4s).
        assert elapsed < 4.0, elapsed
    finally:
        srv.shutdown()



def test_access_ssrf_probe_retry_after_dropped_connection():
    """First probe connection dropped (load reset): the retry with the
    same token must still land and verify. Also pins canary backlog
    above the max concurrent probe count."""
    from app.scanners.access import AccessScanner, _CanaryServer
    from app.scanners.access import _MAX_SSRF_PARAMS

    assert _CanaryServer.request_queue_size > _MAX_SSRF_PARAMS
    state = {"fetch_hits": 0}
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/fetch":
                with lock:
                    state["fetch_hits"] += 1
                    hit = state["fetch_hits"]
                if hit == 1:
                    self.connection.close()  # dropped, no response
                    return
                target = parse_qs(parsed.query)["url"][0]
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}))
                try:
                    opener.open(target, timeout=5).read()
                except Exception:
                    pass
                body = b"fetched"
                self.send_response(200)
            else:
                body = b"not found"
                self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/")
        scanner = AccessScanner(None, cfg, lambda event: None)

        async def _run():
            import aiohttp
            async with aiohttp.ClientSession() as session:
                await scanner._check_ssrf_params(
                    session, [f"{base}/fetch?url=test"])

        asyncio.run(_run())
        assert state["fetch_hits"] >= 2, state
        assert any(f.confidence == "VERIFIED"
                   for f in scanner._findings), scanner._findings
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# XXE proof: attempted-fetch differential must survive slow controls
# ---------------------------------------------------------------------------

def _xxe_finding(base):
    from app.models import Finding, Severity
    return Finding(
        severity=Severity.HIGH, category="vulns",
        title="XXE: xml @ /xml", description="", evidence="",
        url=f"{base}/xml", confidence="LIKELY",
        metadata={"vuln_type": "XXE (XML External Entity)",
                  "parameter": "__xml__", "method": "POST",
                  "content_type": "xml",
                  "xml_elements": ["book", "name", "author"]})


def test_xxe_attempted_fetch_proof_with_slow_controls():
    """Controls answering in ~1s (loaded lab) must not void the
    attempted-fetch proof: the param-entity probe still burns the
    full timeout while controls completed. Hardened parsers reject
    the param-entity probe fast (secure control below)."""
    from app.validation.file_ssrf import XXEValidator

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(
                int(self.headers.get("Content-Length") or 0)).decode()
            if "% dtd SYSTEM" in body:
                time.sleep(6)  # parser hangs attempting the fetch
                payload = b"{}"
            elif "<!ENTITY a1" in body:
                payload = b'{"content":{"name":"wr"},"isValid":true}'
            elif "&wrxxe;" in body:
                time.sleep(1.0)
                # Echo the declared canary like an expanding parser.
                import re
                canary = re.search(
                    r'<!ENTITY wrxxe "([^"]+)"', body).group(1)
                payload = ('{"content":{"name":"%s"}}'
                           % canary).encode()
            else:
                time.sleep(1.0)
                payload = b'{"content":{"name":"wrbenign123"}}'
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/")
        finding = _xxe_finding(base)
        t0 = time.time()
        XXEValidator(cfg).validate(finding)
        elapsed = time.time() - t0
        assert finding.confidence == "VERIFIED", finding.metadata
        # Probe timeout is bounded well under the old 4s burn.
        assert elapsed < 7.0, elapsed
    finally:
        srv.shutdown()


def test_xxe_hardened_parser_stays_possible():
    from app.validation.file_ssrf import XXEValidator

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(
                int(self.headers.get("Content-Length") or 0)).decode()
            if "&wrxxe;" in body and "% dtd" not in body:
                import re
                canary = re.search(
                    r'<!ENTITY wrxxe "([^"]+)"', body).group(1)
                payload = ('{"content":{"name":"%s"}}'
                           % canary).encode()
            elif "% dtd SYSTEM" in body or "<!ENTITY a1" in body:
                payload = b'{"content":null,"isValid":false}'
            else:
                payload = b'{"content":{"name":"wrbenign123"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv, base = _serve(Handler)
    try:
        cfg = RipperSettings(url=base + "/")
        finding = _xxe_finding(base)
        XXEValidator(cfg).validate(finding)
        assert finding.confidence == "POSSIBLE", finding.metadata
    finally:
        srv.shutdown()
