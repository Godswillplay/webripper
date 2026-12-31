"""Wave11 held-out regression: sitemap + hub-link discovery.

Found on a held-out local target whose entire attack surface is listed in
a homepage-linked sitemap.xml / sitemap.html under a context path
(/VulnerableApp/...): the crawler probed /sitemap.xml at the host root
only, never parsed any sitemap, never recorded <a href> links as
discovered endpoints, and discarded links extracted at max crawl depth.
Result: 3 pages crawled, ~0 of 157 ground-truth vulns reachable.
Fixtures below are generic (any context-path app with a sitemap).
"""
from __future__ import annotations

import asyncio
import http.server
import threading

from app.models import RipperSettings
from app.ripper import WebRipper, parse_sitemap_xml, sitemap_candidates
from app.scanners.endpoints import extract_required_params, parse_endpoint_response


def test_extract_required_params_spring_error():
    body = (
        '{"type":"about:blank","title":"Bad Request","status":400,'
        '"detail":"Required parameter \'ipaddress\' is not present."}'
    )
    assert extract_required_params(body) == ["ipaddress"]
    body2 = "Required request parameter 'returnTo' for method parameter type String is not present"
    assert extract_required_params(body2) == ["returnTo"]


def test_parse_endpoint_response_mines_error_params():
    parsed = parse_endpoint_response(
        b'{"detail":"Required parameter \'carId\' is not present."}',
        "http://127.0.0.1:9/app/item",
        content_type="application/problem+json",
    )
    assert "carId" in parsed["params"]
    assert parsed["param_sources"]["carId"] == "error_message"


def test_parse_sitemap_urlset():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>http://127.0.0.1:9/app/a?x=1&amp;y=2</loc></url>
      <url><loc>
        http://127.0.0.1:9/app/b
      </loc></url>
    </urlset>"""
    pages, children = parse_sitemap_xml(xml)
    assert pages == [
        "http://127.0.0.1:9/app/a?x=1&y=2",
        "http://127.0.0.1:9/app/b",
    ]
    assert children == []


def test_parse_sitemap_index():
    xml = """<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap><loc>http://127.0.0.1:9/sitemap-1.xml</loc></sitemap>
      <sitemap><loc>http://127.0.0.1:9/sitemap-2.xml</loc></sitemap>
    </sitemapindex>"""
    pages, children = parse_sitemap_xml(xml)
    assert pages == []
    assert children == [
        "http://127.0.0.1:9/sitemap-1.xml",
        "http://127.0.0.1:9/sitemap-2.xml",
    ]


def test_sitemap_candidates_include_context_path():
    cands = sitemap_candidates("http://127.0.0.1:9/VulnerableApp/")
    assert "http://127.0.0.1:9/sitemap.xml" in cands
    assert "http://127.0.0.1:9/VulnerableApp/sitemap.xml" in cands
    assert "http://127.0.0.1:9/VulnerableApp/sitemap_index.xml" in cands


class _SitemapAppHandler(http.server.BaseHTTPRequestHandler):
    def _send(self, body: bytes, ct: str = "text/html"):
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_port
        if self.path in ("/app", "/app/"):
            self._send(
                b'<html><body><a href="/app/sitemap.xml">sitemap</a>'
                b'<a href="/app/sitemap.html">index</a></body></html>'
            )
        elif self.path == "/app/sitemap.xml":
            locs = "".join(
                f"<url><loc>http://127.0.0.1:{port}/app/item/LEVEL_{i}</loc></url>"
                for i in (1, 2, 3)
            )
            self._send(
                f'<?xml version="1.0"?><urlset>{locs}</urlset>'.encode(),
                "application/xml",
            )
        elif self.path == "/app/sitemap.html":
            links = "".join(
                f'<a href="/app/item/LEVEL_{i}">l{i}</a>' for i in (1, 2, 3)
            )
            self._send(f"<html><body>{links}</body></html>".encode())
        elif self.path.startswith("/app/item/"):
            self._send(b'{"ok": true}', "application/json")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, *args):
        pass


def test_error_status_crawled_urls_are_endpoints():
    """400 (required param) / 405 (POST-only) endpoints are real surface;
    discarding them because the bare GET errored loses the most
    testable endpoints. 404s stay noise."""
    from app.models import FileResult, RipReport
    from app.scanners.endpoints import EndpointScanner

    report = RipReport(url="http://127.0.0.1:9/app/")
    report.files = [
        FileResult(url="http://127.0.0.1:9/app/cmd/LEVEL_1", status=400,
                   error="HTTP 400"),
        FileResult(url="http://127.0.0.1:9/app/xxe/LEVEL_1", status=405,
                   error="HTTP 405"),
        FileResult(url="http://127.0.0.1:9/app/nope", status=404,
                   error="HTTP 404"),
    ]
    res = EndpointScanner(
        report, RipperSettings(url="http://127.0.0.1:9/app/")).scan()
    urls = {f.url for f in res.findings}
    assert "http://127.0.0.1:9/app/cmd/LEVEL_1" in urls
    assert "http://127.0.0.1:9/app/xxe/LEVEL_1" in urls
    assert "http://127.0.0.1:9/app/nope" not in urls


def test_crawler_ingests_context_path_sitemap(tmp_path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SitemapAppHandler)
    port = srv.server_port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        settings = RipperSettings(
            url=f"http://127.0.0.1:{port}/app/",
            output_dir=str(tmp_path),
            timeout=5,
            depth=2,
            dynamic_capture=False,
        )
        ripper = WebRipper(settings, lambda e: None)
        report = asyncio.run(ripper.run())
        known = set(ripper._discovered) | {f.url for f in report.files}
        for i in (1, 2, 3):
            assert f"http://127.0.0.1:{port}/app/item/LEVEL_{i}" in known
    finally:
        srv.shutdown()
        srv.server_close()
