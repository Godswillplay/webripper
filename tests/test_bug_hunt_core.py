"""Regression tests from adversarial bug hunt in core worker/crawler/scanners.

Every test uses strictly local fixtures (loopback HTTP servers, temp files,
or in-memory objects) and makes zero external network calls.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.server
import json
import socketserver
import threading
import time
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

import aiohttp
import pytest

from app.models import FileResult, Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity
from app.ripper import WebRipper
from app.scanners.access import AccessScanner
from app.scanners.bola import BOLAScanner
from app.scanners.business import BusinessLogicScanner, _Candidate
from app.scanners.jwt import JWTScanner
from app.scanners.oauth import OAuthScanner
from app.scanners.vulns import VulnScanner
from app.worker import RipperWorker


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_hs256_jwt(payload: Dict[str, Any], secret: str = "secret") -> str:
    hdr = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pl = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64url(hmac.new(secret.encode(), f"{hdr}.{pl}".encode(), hashlib.sha256).digest())
    return f"{hdr}.{pl}.{sig}"


# ---------------------------------------------------------------------------
# 1. Worker: chain verification Cookie header prefix stripping
# ---------------------------------------------------------------------------

def test_worker_chain_verification_strips_cookie_prefix(tmp_path):
    """Worker must strip leading 'Cookie:' prefix when assembling chain_headers['Cookie']."""
    captured_headers: Dict[str, Any] = {}

    def _fake_verify_attack_chains(chains, base_url="", timeout=5.0, custom_headers=None, auth_cookie="", custom_cookies="", **kwargs):
        captured_headers.update(custom_headers or {})
        return chains

    settings = RipperSettings(
        url="http://127.0.0.1:9999",
        output_dir=str(tmp_path),
        use_external_tools=False,
        enable_zap=False,
        enable_ai=False,
        enable_dedup=False,
        auth_cookie="Cookie: sid=alpha",
        custom_cookies="cookie: theme=dark;",
        custom_headers={"Cookie": "Cookie: csrftoken=xyz"},
        scan_secrets=False,
        scan_headers=False,
        scan_tech=False,
        scan_endpoints=False,
        scan_paths=False,
        scan_cors=False,
        scan_access=False,
        scan_javascript=False,
        scan_client_discovery=False,
        scan_forms=False,
        scan_tls=False,
        scan_cookies=False,
        scan_subdomains=False,
        scan_ports=False,
        scan_waf=False,
        scan_dns=False,
        scan_emails=False,
        scan_screenshots=False,
        scan_github_dork=False,
        scan_cves=False,
        scan_vulns=False,
        scan_scenarios=False,
        scan_jwt=False,
        scan_oauth=False,
    )

    fake_rip = RipReport(
        url="http://127.0.0.1:9999",
        pages_crawled=1,
        total_downloaded=1,
        files=[FileResult(url="http://127.0.0.1:9999/", status=200, size=10, local_path=str(tmp_path / "i.html"))],
        pages=["http://127.0.0.1:9999/"],
    )

    async def _fake_run():
        return fake_rip

    worker = RipperWorker(settings)
    with patch("app.worker.WebRipper") as mock_ripper_cls, \
         patch("app.correlator.correlate", return_value=[{"name": "chain"}]), \
         patch("app.chains.verify_attack_chains", new=_fake_verify_attack_chains), \
         patch("app.report.save_report"):
        mock_ripper_cls.return_value.run = _fake_run
        worker.run()

    cookie_val = captured_headers.get("Cookie", "")
    assert "Cookie:" not in cookie_val and "cookie:" not in cookie_val, (
        f"Malformed nested Cookie prefix in chain_headers: {cookie_val!r}"
    )
    assert "csrftoken=xyz" in cookie_val
    assert "sid=alpha" in cookie_val
    assert "theme=dark" in cookie_val


# ---------------------------------------------------------------------------
# 2. Ripper: _recursive_crawl must not double-count redirect to visited URL
# ---------------------------------------------------------------------------

def test_ripper_recursive_crawl_skips_redirect_to_already_visited_page(tmp_path):
    """If /alias redirects to / (already fetched as root), / must not be crawled twice."""

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path == "/":
                body = b'<html><body><a href="/alias">Home Alias</a><a href="/about">About</a></body></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/alias":
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
            elif self.path == "/about":
                body = b"<html><body>About page</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    srv = _ThreadedServer(("127.0.0.1", 0), _RedirectHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_url = f"http://127.0.0.1:{port}/"
        settings = RipperSettings(
            url=base_url,
            output_dir=str(tmp_path),
            depth=2,
            workers=2,
            delay=0.0,
            respect_robots=False,
            dynamic_capture=False,
        )
        ripper = WebRipper(settings=settings, progress_callback=lambda e: None)
        report = asyncio.run(ripper.run())
        assert report.pages.count(base_url) == 1, f"Root URL duplicated in pages: {report.pages}"
        assert report.pages_crawled == 2, f"Expected 2 unique pages (/, /about), got {report.pages_crawled}: {report.pages}"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 3. Ripper: _extract_page_links respects <base href="...">
# ---------------------------------------------------------------------------

def test_ripper_extract_page_links_respects_base_href(tmp_path):
    """_extract_page_links must resolve relative <a> links against <base href>."""
    settings = RipperSettings(url="http://example.local/app/index.html", output_dir=str(tmp_path))
    ripper = WebRipper(settings=settings, progress_callback=lambda e: None)
    html = """
    <html>
      <head><base href="/docs/v2/"></head>
      <body><a href="guide.html">Guide</a></body>
    </html>
    """
    links = ripper._extract_page_links(html, "http://example.local/app/index.html")
    assert "http://example.local/docs/v2/guide.html" in links
    assert "http://example.local/app/guide.html" not in links


# ---------------------------------------------------------------------------
# 4. VulnScanner: _collect_targets enforces same_origin_only scope
# ---------------------------------------------------------------------------

def test_vuln_scanner_collect_targets_enforces_scope(tmp_path):
    """Out-of-scope URLs from crawled files, HTML forms, captured requests, and recon must be excluded."""
    html_file = tmp_path / "page.html"
    html_file.write_text(
        """
        <html><body>
          <form action="http://external.example.com/submit" method="POST">
            <input type="text" name="ext_field" value="1">
          </form>
          <form action="/local-submit" method="POST">
            <input type="text" name="local_field" value="1">
          </form>
        </body></html>
        """,
        encoding="utf-8",
    )

    settings = RipperSettings(
        url="http://127.0.0.1:8000",
        output_dir=str(tmp_path),
        same_origin_only=True,
        include_external=False,
    )
    report = RipReport(
        url="http://127.0.0.1:8000",
        files=[
            FileResult(url="http://127.0.0.1:8000/page.html", status=200, content_type="text/html", local_path=str(html_file)),
            FileResult(url="http://thirdparty.example.com/search?q=hello", status=200, content_type="text/html"),
            FileResult(url="http://127.0.0.1:8000/search?q=hello", status=200, content_type="text/html"),
        ],
        captured_requests=[
            {"url": "http://analytics.example.com/track?uid=123", "method": "GET"},
        ],
    )
    recon = ReconReport(
        url="http://127.0.0.1:8000",
        scan_results=[
            ScanResult(
                scanner_name="endpoints",
                description="test",
                findings=[
                    Finding(
                        severity=Severity.INFO,
                        category="endpoints",
                        title="http://evil-cdn.example.com/api?id=1",
                        description="ext",
                        url="http://evil-cdn.example.com/api?id=1",
                    ),
                ],
            )
        ],
    )

    targets = VulnScanner(report, settings, recon=recon)._collect_targets()
    hosts = {t["base_url"] for t in targets}
    assert all(u.startswith("http://127.0.0.1:8000") for u in hosts), f"Out-of-scope targets leaked: {hosts}"
    params = {t["param"] for t in targets}
    assert "local_field" in params
    assert "q" in params


# ---------------------------------------------------------------------------
# 5. VulnScanner: _test_xss must not be masked by an earlier encoded reflection
# ---------------------------------------------------------------------------

def test_vuln_scanner_xss_detects_unencoded_second_reflection():
    """If canary appears HTML-encoded first and executable/unencoded second, classify as LIKELY/HIGH."""

    class _DoubleReflectHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            import html as html_mod
            safe_q = html_mod.escape(q)
            body = f"<html><head><title>{safe_q}</title></head><body><div>{q}</div></body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedServer(("127.0.0.1", 0), _DoubleReflectHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/search"
        settings = RipperSettings(url=f"http://127.0.0.1:{port}", timeout=5, delay=0.0)
        scanner = VulnScanner(RipReport(url=settings.url), settings)
        scanner._requests_sent = 0
        target = {"base_url": url, "param": "q", "original": "test", "all_params": {"q": "test"}, "method": "GET", "content_type": "query"}

        async def _run():
            async with aiohttp.ClientSession() as session:
                await scanner._test_xss(session, asyncio.Semaphore(1), target, None)

        asyncio.run(_run())
        assert len(scanner._findings) == 1
        f = scanner._findings[0]
        assert f.confidence == "LIKELY", f"Expected LIKELY for unencoded second reflection, got {f.confidence}"
        assert f.severity == Severity.HIGH, f"Expected HIGH for unencoded second reflection, got {f.severity}"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 6. VulnScanner: _test_redirect detects explicit-port external Location
# ---------------------------------------------------------------------------

def test_vuln_scanner_open_redirect_with_explicit_port():
    """Location: https://evil.com:443/path must be detected as an open redirect."""

    class _PortRedirectHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "https://evil.com:443/phish")
            self.end_headers()

    srv = _ThreadedServer(("127.0.0.1", 0), _PortRedirectHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/go"
        settings = RipperSettings(url=f"http://127.0.0.1:{port}", timeout=5, delay=0.0)
        scanner = VulnScanner(RipReport(url=settings.url), settings)
        scanner._requests_sent = 0
        target = {"base_url": url, "param": "next", "original": "/home", "all_params": {"next": "/home"}, "method": "GET", "content_type": "query"}

        async def _run():
            async with aiohttp.ClientSession() as session:
                await scanner._test_redirect(session, asyncio.Semaphore(1), target, None)

        asyncio.run(_run())
        assert len(scanner._findings) == 1
        assert "Open Redirect" in scanner._findings[0].title
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 7. BOLAScanner: _build_identity_headers("A") preserves Cookie/Auth from custom_headers
# ---------------------------------------------------------------------------

def test_bola_identity_a_preserves_custom_header_auth():
    """When credentials are passed only via custom_headers, Identity A must retain them."""
    settings = RipperSettings(
        url="http://127.0.0.1:8000",
        custom_headers={
            "Authorization": "Bearer custom-tok-a",
            "Cookie": "sid=custom-cookie-a",
        },
    )
    scanner = BOLAScanner(RipReport(url=settings.url), settings)
    cfg = scanner._get_identity_configs()
    assert scanner._has_identity_a(cfg) is True

    headers_a = scanner._build_identity_headers("A")
    assert headers_a.get("Authorization") == "Bearer custom-tok-a"
    assert headers_a.get("Cookie") == "sid=custom-cookie-a"

    headers_anon = scanner._build_identity_headers("ANON")
    assert "Authorization" not in headers_anon
    assert "Cookie" not in headers_anon


# ---------------------------------------------------------------------------
# 8a & 8b. AccessScanner: per-instance canary state & netloc-aware dedup
# ---------------------------------------------------------------------------

def test_access_scanner_multi_target_same_path_not_dropped():
    """In multi_targets scans, identical paths on two different hosts must both be tested."""
    seen_a: List[str] = []
    seen_b: List[str] = []

    def _make_handler(seen_list, label: bytes):
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                seen_list.append(self.path)
                if self.headers.get("X-Forwarded-For") == "127.0.0.1":
                    body = b"secret-admin-panel-" + label
                    self.send_response(200)
                else:
                    body = b"forbidden"
                    self.send_response(403)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        return _H

    srv_a = _ThreadedServer(("127.0.0.1", 0), _make_handler(seen_a, b"A"))
    srv_b = _ThreadedServer(("127.0.0.1", 0), _make_handler(seen_b, b"B"))
    url_a = f"http://127.0.0.1:{srv_a.server_address[1]}/admin"
    url_b = f"http://127.0.0.1:{srv_b.server_address[1]}/admin"
    ta = threading.Thread(target=srv_a.serve_forever, daemon=True)
    tb = threading.Thread(target=srv_b.serve_forever, daemon=True)
    ta.start()
    tb.start()
    try:
        settings = RipperSettings(
            url=url_a,
            multi_targets=[url_a, url_b],
            timeout=5,
            delay=0.0,
        )
        res = AccessScanner(RipReport(url=url_a), settings).scan()
        found_urls = {f.url for f in res.findings if "Forwarding-header" in f.title}
        assert url_a in found_urls and url_b in found_urls, f"Expected both hosts in findings, got {found_urls}"
    finally:
        srv_a.shutdown(); srv_a.server_close(); ta.join(timeout=2.0)
        srv_b.shutdown(); srv_b.server_close(); tb.join(timeout=2.0)


def test_access_scanner_ssrf_canary_isolated_per_instance():
    """Concurrent AccessScanner SSRF checks must not wipe each other's canary hits."""
    import urllib.request

    class _SlowFetchHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            target = (qs.get("url") or [""])[0]
            if target.startswith("http://127.0.0.1:"):
                try:
                    urllib.request.urlopen(target, timeout=2).read()
                except Exception:
                    pass
            body = b"fetched"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedServer(("127.0.0.1", 0), _SlowFetchHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        report = RipReport(url=base, captured_requests=[{"url": f"{base}/fetch?url=http://example.invalid"}])

        # Verify each _CanaryServer instance uses instance-level state rather than shared class list
        from app.scanners.access import _CanaryHandler, _CanaryServer
        assert not hasattr(_CanaryHandler, "hits") or _CanaryServer is None, (
            "_CanaryHandler should not rely on a shared class-level 'hits' list"
        )
        settings = RipperSettings(url=base, timeout=5, delay=0.0)
        res = AccessScanner(report, settings).scan()
        assert any("SSRF" in f.title for f in res.findings)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 9. BusinessLogicScanner: _send preserves URL query string on GET with empty params
# ---------------------------------------------------------------------------

def test_business_logic_send_preserves_query_on_empty_get():
    """GET baseline/follow-up with empty params must not strip existing URL query parameters."""
    received_paths: List[str] = []

    class _ProfileHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            received_paths.append(self.path)
            body = b'{"role":"user","is_admin":false}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedServer(("127.0.0.1", 0), _ProfileHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/api/profile?user_id=42"
        settings = RipperSettings(url=f"http://127.0.0.1:{port}", timeout=5, delay=0.0, auth_token="tok")
        scanner = BusinessLogicScanner(RipReport(url=settings.url), settings)
        cand = _Candidate(method="GET", url=url, params={}, content_type="query")

        async def _run():
            timeout = aiohttp.ClientTimeout(total=5)
            async with scanner._session(timeout) as session:
                await scanner._send(session, cand, {}, method="GET")

        asyncio.run(_run())
        assert received_paths == ["/api/profile?user_id=42"], f"Query string stripped: {received_paths}"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 10. JWTScanner & OAuthScanner: inspect response_body / response_preview / post_data
# ---------------------------------------------------------------------------

def test_jwt_scanner_collects_tokens_from_captured_response_and_post_data():
    """JWTScanner must inspect NetworkRecorder keys (response_body, response_preview, post_data)."""
    tok_resp = _make_hs256_jwt({"sub": "alice", "exp": int(time.time()) + 3600}, secret="secret")
    tok_post = _make_hs256_jwt({"sub": "bob", "exp": int(time.time()) + 3600}, secret="secret")
    settings = RipperSettings(url="http://127.0.0.1:8000", authorized=False)
    report = RipReport(
        url=settings.url,
        captured_requests=[
            {
                "url": "http://127.0.0.1:8000/api/login",
                "method": "POST",
                "response_body": json.dumps({"access_token": tok_resp}),
                "response_preview": json.dumps({"access_token": tok_resp}),
                "post_data": json.dumps({"id_token": tok_post}),
            }
        ],
    )
    res = JWTScanner(report, settings).scan()
    assert res.metadata["tokens_inspected"] == 2, f"Expected 2 tokens, got {res.metadata}"


def test_oauth_scanner_collects_authorize_urls_from_captured_response_and_post_data():
    """OAuthScanner must inspect response_body, response_preview, and post_data in captured_requests."""
    auth_url = "https://idp.example.com/oauth/authorize?response_type=code&client_id=abc&redirect_uri=https://app.example.com/cb"
    settings = RipperSettings(url="http://127.0.0.1:8000", authorized=False)
    report = RipReport(
        url=settings.url,
        captured_requests=[
            {
                "url": "http://127.0.0.1:8000/api/config",
                "method": "GET",
                "response_body": json.dumps({"login_url": auth_url}),
                "response_preview": json.dumps({"login_url": auth_url}),
            }
        ],
    )
    res = OAuthScanner(report, settings).scan()
    assert res.metadata["authorize_urls"] == 1, f"Expected 1 authorize URL, got {res.metadata}"
