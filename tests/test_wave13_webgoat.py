"""Wave13: full-scan integration determinism.

Root cause of 1 vs 15 lesson VERIFIED across identical fresh-DB
full scans: ``resp.content.read(n)`` in aiohttp returns one buffered
chunk, not n bytes. Catalog/content bodies truncated wherever TCP
chunking happened to split, so assignment forms late in a lesson
page were discovered only sometimes. Bodies must be read to EOF
(bounded), deterministically.

Generic shapes only: context-path SPA, catalog service, content
pages whose forms sit throughout a large body, drip-fed in small
chunks the way a loaded server delivers them.
"""
from __future__ import annotations

import http.server
import json
import threading
import time

from app.models import ReconReport, RipperSettings, RipReport

CATALOG = [
    {"name": "Cat A", "children": [
        {"name": "Alpha Lesson", "link": "#lesson/Alpha.lesson/0"},
        {"name": "Beta Lesson", "link": "#lesson/Beta.lesson/0"},
    ]},
]

# Six assignment forms spread through ~120KB of filler: the last
# forms only exist in the tail chunks of the response.
_FORMS = "".join(
    f'<form method="POST" action="Alpha/attack{i}">'
    f'<input name="field{i}" type="text"><input type="submit"></form>'
    + ("<!-- filler -->" * 1400)
    for i in range(6))
LESSON = f"<html><body>{_FORMS}</body></html>"


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_drip(self, body, ctype="text/html", chunk=4096):
        """Chunked encoding, small writes with pauses: a reader that
        takes a single buffered chunk sees only the head."""
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for i in range(0, len(raw), chunk):
            part = raw[i:i + chunk]
            self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.flush()
            time.sleep(0.01)
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/ctx", "/ctx/"):
            return self._send(
                200, '<html><script src="js/app.js"></script></html>')
        if p == "/ctx/js/app.js":
            return self._send(
                200, "var m={url:'service/catalog.mvc'};",
                "application/javascript")
        if p == "/ctx/service/catalog.mvc":
            return self._send_drip(json.dumps(CATALOG),
                                   "application/json", chunk=64)
        if p in ("/ctx/Alpha.lesson", "/ctx/Beta.lesson"):
            return self._send_drip(LESSON)
        return self._send(404, "nope")


def _serve():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_catalog_content_body_read_to_eof_not_first_chunk():
    from app.scanners.spa_catalog import SpaCatalogScanner

    srv = _serve()
    try:
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, auth_cookie="session=ok",
                                  authorized=True, timeout=10)
        scanner = SpaCatalogScanner(RipReport(url=base), settings)
        scanner._recon = ReconReport(url=base)
        result = scanner.scan()
        urls = {f.url for f in result.findings}
        # Every form on the content pages, including tail-chunk ones.
        for i in range(6):
            assert f"{base}/Alpha/attack{i}" in urls, sorted(urls)
        assert result.metadata["forms_discovered"] >= 12
        assert result.metadata["catalog_entries"] >= 2
    finally:
        srv.shutdown(); srv.server_close()


def test_read_body_capped_bounds_and_completes():
    """Shared helper: full body up to the cap, never first-chunk."""
    import asyncio

    import aiohttp

    from app.scanners.base import read_body_capped

    srv = _serve()
    try:
        async def go():
            async with aiohttp.ClientSession() as session:
                async with session.get(
                        f"http://127.0.0.1:{srv.server_port}"
                        "/ctx/Alpha.lesson") as resp:
                    return await read_body_capped(resp, 1_048_576)

        body = asyncio.run(go())
        assert body.decode().count("<form") == 6
    finally:
        srv.shutdown(); srv.server_close()
