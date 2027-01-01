"""Wave42: WebGoat XXE pair variance (Wave41: 27 vs 28 lesson).

Diagnosis from Wave41 raw vs Wave18 best: catalog entries were
identical (37) but the XXE (and HttpProxies) content pages yielded
no forms in Wave41 -- 88 catalog forms vs 92, the missing four being
xxe/simple, xxe/content-type, xxe/blind and HttpProxies. The XXE
proof never ran: spa_catalog fetched each content page exactly once
(parallel, no retry), and the assignment phase only synthesizes
orphan groups from catalog_form findings, so a page whose content
fetch failed transiently was invisible to group probes even though
priming re-fetches the page live and parses its forms there.

Fixes pinned here, generic shapes only:
1. spa_catalog retries failed content fetches sequentially.
2. Assignment orphan groups also come from catalog_entry pages with
   no grouped form (live prime recovers the forms).
3. Priming and XXE POSTs survive one transient 5xx (re-prime+retry).
Secure twins must stay silent throughout.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.parse

from app.models import (Finding, ReconReport, RipperSettings, RipReport,
                        ScanResult, Severity)

_STATE: dict = {}

_XXE_PAGE = (
    "<html>XML external entities."
    '<form method="POST" action="/ctx/xxe/simple">'
    "<textarea></textarea></form>"
    '<form method="POST" action="/ctx/xxe/content-type">'
    "<textarea></textarea></form>"
    '<form method="POST" action="/ctx/xxe/safe">'
    "<textarea></textarea></form></html>")

_CATALOG = [
    {"name": "Cat", "children": [
        {"name": "Alpha Lesson", "link": "#lesson/Alpha.lesson/0"},
        {"name": "Xml Lesson", "link": "#lesson/Xml.lesson/0"},
    ]},
]


def _assignment(completed):
    return json.dumps({"lessonCompleted": completed,
                       "feedback": "congratulations" if completed
                       else "try again",
                       "output": None, "attemptWasMade": True})


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _flaky(self, key):
        """True once per key when the test armed that failure."""
        if _STATE.get(key):
            _STATE[key] = False
            return True
        return False

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p in ("/ctx", "/ctx/"):
            return self._send(
                200, '<html><script src="js/app.js"></script></html>',
                "text/html")
        if p == "/ctx/js/app.js":
            return self._send(
                200,
                "var M=Backbone.Collection.extend("
                "{url:'service/catalog.mvc'});",
                "application/javascript")
        if p == "/ctx/service/catalog.mvc":
            return self._send(200, json.dumps(_CATALOG))
        if p == "/ctx/Alpha.lesson":
            return self._send(
                200, '<html><form method="POST" '
                     'action="/ctx/alpha/attack">'
                     '<input name="q"></form></html>', "text/html")
        if p in ("/ctx/Xml.lesson", "/ctx/Xxe.page"):
            if self._flaky("prime500"):
                return self._send(500, '{"error":"transient"}')
            return self._send(200, _XXE_PAGE, "text/html")
        if p == "/ctx/Other.page":
            return self._send(
                200, '<html><form method="POST" '
                     'action="/ctx/other/attack">'
                     '<input name="q"></form></html>', "text/html")
        return self._send(404, _assignment(False))

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        if p in ("/ctx/xxe/simple", "/ctx/xxe/content-type",
                 "/ctx/xxe/safe"):
            if p.endswith("/simple") and self._flaky("post500"):
                return self._send(500, '{"error":"transient"}')
            ok = not p.endswith("/safe") and \
                'SYSTEM "file:///etc/passwd"' in raw
            return self._send(200, _assignment(ok))
        return self._send(200, _assignment(False))


def _serve(**flaky):
    _STATE.clear()
    _STATE.update(flaky)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_catalog_content_fetch_retries_transient_failure():
    """One 500 on the XML lesson content page must not drop its forms."""
    from app.scanners.spa_catalog import SpaCatalogScanner

    srv = _serve(prime500=True)
    try:
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, auth_cookie="session=ok",
                                  authorized=True, timeout=5)
        scanner = SpaCatalogScanner(RipReport(url=base), settings)
        scanner._recon = ReconReport(url=base)
        result = scanner.scan()
        forms = {f.url for f in result.findings
                 if (f.metadata or {}).get("catalog_form")}
        assert f"{base}/xxe/simple" in forms, forms
        assert f"{base}/xxe/content-type" in forms, forms
        assert result.metadata.get("content_retries", 0) >= 1
    finally:
        srv.shutdown(); srv.server_close()


def _finding(base, action, meta, params=()):
    return Finding(
        severity=Severity.INFO, category="endpoints", title=action,
        description="x", url=base + action,
        metadata={"method": "POST", "discovery_priority": 10,
                  "params": list(params), "content_type": "form",
                  **meta})


def _run_vulns(srv, findings):
    from app.scanners.vulns import VulnScanner
    from app.validation.engine import ValidationEngine

    base = f"http://127.0.0.1:{srv.server_port}/ctx"
    settings = RipperSettings(url=base, auth_cookie="session=ok",
                              authorized=True, timeout=5, delay=0)
    scanner = VulnScanner(RipReport(url=base), settings)
    recon = ReconReport(url=base)
    sr = ScanResult(scanner_name="spa_catalog", description="",
                    scan_time=0)
    sr.findings = findings(base)
    recon.scan_results.append(sr)
    scanner._recon = recon
    result = scanner.scan()
    recon2 = ReconReport(url=base)
    recon2.scan_results.append(result)
    ValidationEngine(settings).validate_report(recon2)
    return [f for f in result.findings if f.confidence == "VERIFIED"]


def _assert_xxe_pair(verified):
    titles = [f.title for f in verified]
    for frag in ("xxe/simple", "xxe/content-type"):
        assert any(t.startswith("XXE") and frag in t
                   for t in titles), titles
    assert not any("xxe/safe" in t for t in titles), titles


def test_orphan_catalog_entry_recovers_xxe_group():
    """Content fetch failed in catalog: entry-only page still gets
    group probes via live priming (and priming survives one 500)."""
    srv = _serve(prime500=True)
    try:
        def findings(base):
            return [
                # A normal grouped catalog target elsewhere, so the
                # assignment phase runs at all.
                _finding(base, "/other/attack",
                         {"catalog_form": True,
                          "page_url": base + "/Other.page",
                          "forms": [{"action": base + "/other/attack",
                                     "method": "POST",
                                     "fields": [{"name": "q",
                                                 "type": "text",
                                                 "value": ""}]}]},
                         params=["q"]),
                # XXE lesson: catalog entry only, forms lost.
                _finding(base, "/Xxe.page",
                         {"catalog_entry": True,
                          "catalog_name": "xxe.title",
                          "method": "GET"}),
            ]
        _assert_xxe_pair(_run_vulns(srv, findings))
    finally:
        srv.shutdown(); srv.server_close()


def test_xxe_post_transient_500_retried():
    """Fieldless-form orphan path: first benign POST 500s, proof
    must re-prime and retry instead of abandoning the pair."""
    srv = _serve(post500=True)
    try:
        def findings(base):
            return [
                _finding(base, "/xxe/simple",
                         {"catalog_form": True,
                          "page_url": base + "/Xxe.page",
                          "forms": [{"action": base + "/xxe/simple",
                                     "method": "POST",
                                     "fields": []}]}),
            ]
        _assert_xxe_pair(_run_vulns(srv, findings))
    finally:
        srv.shutdown(); srv.server_close()
