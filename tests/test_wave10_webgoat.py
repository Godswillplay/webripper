"""Wave10: authenticated SPA catalog (lesson/menu) discovery.

Generic shapes only: a context-path app (/ctx) whose authenticated shell
loads Backbone/jQuery JS pointing at a relative catalog service, the
catalog JSON nests categories -> items with hash-route links to content
pages, and each content page carries assignment forms. No target-specific
lesson names anywhere.
"""
from __future__ import annotations

import http.server
import json
import threading

from app.client_discovery import analyze_client_code
from app.models import ReconReport, RipperSettings, RipReport

APP_JS = """
define(['backbone'], function(Backbone){
  var Menu = Backbone.Collection.extend({url: 'service/catalog.mvc'});
  var Item = Backbone.Model.extend({urlRoot:'service/item.mvc'});
  var svc = {menuService: 'service/catalog.mvc', hintService: 'service/hint.mvc'};
  $.getJSON('service/labels.mvc', function(d){});
  $.ajax({url:'service/restart.mvc', type:'POST', data:{name: lessonName}});
  $.post('service/submit.mvc', {answer: a});
});
"""

CATALOG = [
    {"name": "Cat A", "children": [
        {"name": "Alpha Lesson", "link": "#lesson/Alpha.lesson/0",
         "children": [{"name": "Alpha stage", "link": "#lesson/Alpha.lesson/1"}]},
        {"name": "Beta Lesson", "link": "#lesson/Beta.lesson/0"},
    ]},
    {"name": "Cat B", "children": [
        {"name": "Gamma Page", "link": "gamma.html"},
    ]},
]

LESSON = """<html><body>
<form class="attack-form" method="POST" action="{name}/attack">
  <input name="q" type="text"><input name="token" type="hidden" value="t1">
  <input type="submit">
</form>
<a href="{name}/help?topic=intro">help</a>
<script>fetch('{name}/api?x=1')</script>
</body></html>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html", extra=None):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        authed = "session=ok" in (self.headers.get("Cookie") or "")
        p = self.path.split("?")[0]
        if p in ("/ctx", "/ctx/"):
            if not authed:
                return self._send(302, "", extra={"Location": "/ctx/login"})
            return self._send(200, '<html><script src="js/app.js"></script>'
                                   '<script src="js/jquery.min.js"></script></html>')
        if p == "/ctx/js/app.js":
            return self._send(200, APP_JS, "application/javascript")
        if p == "/ctx/js/jquery.min.js":
            return self._send(200, "/* lib */", "application/javascript")
        if p == "/ctx/service/catalog.mvc":
            if not authed:
                return self._send(302, "", extra={"Location": "/ctx/login"})
            return self._send(200, json.dumps(CATALOG), "application/json")
        if p in ("/ctx/Alpha.lesson", "/ctx/Beta.lesson"):
            if not authed:
                return self._send(302, "", extra={"Location": "/ctx/login"})
            return self._send(200, LESSON.format(name=p.split("/")[-1].split(".")[0]))
        if p == "/ctx/gamma.html":
            return self._send(200, LESSON.format(name="Gamma"))
        if p == "/ctx/login":
            return self._send(200, "<html>login</html>")
        return self._send(404, "nope")


def _serve():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_client_discovery_backbone_jquery_relative_urls():
    surface = analyze_client_code(APP_JS, source="app.js")
    urls = {(c["method"], c["url"]) for c in surface.api_calls}
    assert ("GET", "service/catalog.mvc") in urls
    assert ("GET", "service/labels.mvc") in urls
    assert ("POST", "service/restart.mvc") in urls
    assert ("POST", "service/submit.mvc") in urls


def test_catalog_discovery_authenticated_context_path():
    from app.scanners.spa_catalog import SpaCatalogScanner

    srv = _serve()
    try:
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, auth_cookie="session=ok",
                                  authorized=True, timeout=5)
        scanner = SpaCatalogScanner(RipReport(url=base), settings)
        scanner._recon = ReconReport(url=base)
        result = scanner.scan()
        urls = {f.url for f in result.findings}
        # catalog entries + content pages resolved under the context path
        assert f"{base}/Alpha.lesson" in urls
        assert f"{base}/Beta.lesson" in urls
        assert f"{base}/gamma.html" in urls
        # assignment forms from content pages, exact action + params
        form_findings = [f for f in result.findings
                         if f.url == f"{base}/Alpha/attack"]
        assert form_findings, urls
        assert form_findings[0].metadata["method"] == "POST"
        assert "q" in form_findings[0].metadata["params"]
        assert form_findings[0].metadata.get("forms")
        # inline JS api call in lesson content
        assert any("/Alpha/api" in u for u in urls)
        meta = result.metadata
        assert meta["catalog_entries"] >= 3
        assert meta["content_pages"] >= 3
        assert meta["forms_discovered"] >= 3
    finally:
        srv.shutdown(); srv.server_close()


def test_catalog_discovery_cold_gets_no_entries():
    from app.scanners.spa_catalog import SpaCatalogScanner

    srv = _serve()
    try:
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, timeout=5)
        scanner = SpaCatalogScanner(RipReport(url=base), settings)
        scanner._recon = ReconReport(url=base)
        result = scanner.scan()
        assert result.metadata["catalog_entries"] == 0
    finally:
        srv.shutdown(); srv.server_close()


def test_cookie_token_published_as_cookie_not_bearer():
    """auth_flow 'cookie:JSESSIONID=..' must reach downstream as Cookie."""
    from app.scanners.auth_flow import AuthFlowScanner, _Endpoint
    from app.scanners.base import BaseScanner

    settings = RipperSettings(url="http://127.0.0.1/ctx")
    scanner = AuthFlowScanner.__new__(AuthFlowScanner)
    scanner._settings = settings
    scanner._callback = lambda e: None
    scanner._findings = []
    reg = _Endpoint("POST", "http://127.0.0.1/ctx/register.mvc", [])
    login = _Endpoint("POST", "http://127.0.0.1/ctx/login", [])
    scanner._publish_settings(
        reg, login, None,
        {"username": "u1", "password": "p", "token": "cookie:JSESSIONID=abc"},
        {"username": "u2", "password": "p", "token": "cookie:JSESSIONID=def"})
    assert settings.auth_cookie == "JSESSIONID=abc"
    assert settings.identity_a_cookie == "JSESSIONID=abc"
    assert settings.identity_b_cookie == "JSESSIONID=def"
    assert "cookie:" not in (settings.auth_token or "")

    class _Probe(BaseScanner):
        @property
        def name(self):
            return "probe"

        @property
        def description(self):
            return "probe"

        def scan(self):
            raise NotImplementedError

    # Even a legacy cookie:-prefixed auth_token renders as Cookie header.
    settings2 = RipperSettings(url="http://127.0.0.1/ctx",
                               auth_token="cookie:JSESSIONID=xyz")
    headers = _Probe(RipReport(url=settings2.url), settings2)._build_headers()
    assert headers.get("Cookie") == "JSESSIONID=xyz"
    assert "Authorization" not in headers


def test_context_base_url():
    from app.catalog_discovery import context_base_url, extract_catalog_entries

    assert context_base_url("http://h:1/WebGoat") == "http://h:1/WebGoat/"
    assert context_base_url("http://h:1/WebGoat/") == "http://h:1/WebGoat/"
    assert context_base_url("http://h:1/") == "http://h:1/"
    assert context_base_url("http://h:1/app/login") == "http://h:1/app/"
    assert context_base_url("http://h:1/app/page.html") == "http://h:1/app/"
    entries = extract_catalog_entries(CATALOG, "http://h/ctx/")
    names = {e["name"] for e in entries}
    assert {"Alpha Lesson", "Beta Lesson", "Gamma Page"} <= names
    alpha = [e for e in entries if e["name"] == "Alpha Lesson"][0]
    assert alpha["content_url"] == "http://h/ctx/Alpha.lesson"
    assert alpha["category"] == "Cat A"


def test_sqli_error_patterns_cover_hsqldb_h2():
    from app.scanners.vulns import _SQLI_ERROR_PATTERNS

    for body in (
        '{"output" : "malformed string: \'"}',
        "user lacks privilege or object not found: USERS",
        "org.hsqldb.HsqlException: unexpected token: OR in statement [SELECT]",
        'org.h2.jdbc.JdbcSQLSyntaxErrorException: Table "USERS" not found',
    ):
        assert _SQLI_ERROR_PATTERNS.search(body), body


def test_refresh_isolates_identity_sessions():
    """Re-login of identity B in identity A's cookie jar can rotate /
    invalidate A's session (Spring session fixation). Each disposable
    identity must refresh in its own jar so both stay valid."""
    import urllib.request

    valid = {}
    counter = [0]

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode()
            if self.path == "/ctx/login":
                user = "u1" if "u1" in body else "u2"
                # Logging in while presenting another session kills it.
                presented = self.headers.get("Cookie") or ""
                for token in list(valid):
                    if token in presented and valid[token] != user:
                        del valid[token]
                counter[0] += 1
                token = f"sess{counter[0]}"
                valid[token] = user
                self.send_response(302)
                self.send_header("Location", "/ctx/welcome")
                self.send_header("Set-Cookie", f"JSESSIONID={token}; Path=/ctx")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(404); self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            cookie = self.headers.get("Cookie") or ""
            ok = any(t in cookie for t in valid)
            body = b"ok" if ok else b"no"
            self.send_response(200 if ok else 401)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from app.scanners.auth_flow import refresh_auto_session

        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, timeout=5)
        settings.auto_auth_flow = True
        settings.auto_auth_login_url = base + "/login"
        settings.auto_auth_a_username = "u1"
        settings.auto_auth_a_password = "p"
        settings.auto_auth_b_username = "u2"
        settings.auto_auth_b_password = "p"
        assert refresh_auto_session(settings) is True
        for cookie in (settings.identity_a_cookie,
                       settings.identity_b_cookie):
            req = urllib.request.Request(base + "/me",
                                         headers={"Cookie": cookie})
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=30) as resp:
                assert resp.status == 200, cookie
    finally:
        srv.shutdown(); srv.server_close()


def test_vulns_probes_do_not_poison_auth_session():
    """Probing login/register forms sets a fresh anonymous session
    cookie; if the scanner's jar adopts it, every later authenticated
    probe is logged out. Auth must ride in headers only."""
    from app.models import Finding, ScanResult, Severity
    from app.scanners.vulns import VulnScanner

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode()
            if self.path == "/ctx/login":
                payload = b"login failed"
                self.send_response(200)
                self.send_header("Set-Cookie", "JSESSIONID=anon; Path=/ctx")
            elif self.path == "/ctx/app/attack":
                if "JSESSIONID=good" in (self.headers.get("Cookie") or ""):
                    payload = (b'{"output":"malformed string"}'
                               if "%27" in body or "'" in body
                               else b'{"output":"ok"}')
                    self.send_response(200)
                else:
                    payload = b"<html>login</html>"
                    self.send_response(200)
            else:
                payload = b"nope"; self.send_response(404)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers(); self.wfile.write(payload)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, auth_cookie="JSESSIONID=good",
                                  authorized=True, timeout=5, delay=0.01)
        scanner = VulnScanner(RipReport(url=base), settings)
        recon = ReconReport(url=base)
        sr = ScanResult(scanner_name="spa_catalog", description="",
                        scan_time=0)
        for path, param in (("/login", "username"), ("/app/attack", "q")):
            sr.findings.append(Finding(
                severity=Severity.INFO, category="endpoints",
                title=path, description="x", url=base + path,
                metadata={"method": "POST", "params": [param],
                          "content_type": "form", "discovery_priority": 10,
                          "forms": [{"action": base + path,
                                     "method": "POST",
                                     "fields": [{"name": param,
                                                 "type": "text",
                                                 "value": ""}]}]}))
        recon.scan_results.append(sr)
        scanner._recon = recon
        result = scanner.scan()
        sqli = [f for f in result.findings
                if f.title.startswith("SQLi: q @")]
        assert sqli, [f.title for f in result.findings]
    finally:
        srv.shutdown(); srv.server_close()
