"""Wave13: coverage + redirect proof + XXE local differential.

Generic gaps on a held-out template-driven app:
- Crawled 200 endpoints with empty/tiny bodies never became endpoint
  records (only error-status crawls and content-extracted links did),
  so whole modules were invisible to template-param attachment.
- WebSocket level URLs are built in JS as prefix + module + "/" +
  level (ws prefix) with module/level/protocol triples in a JSON
  feed; neither link crawling nor sitemap sees them.
- Open-redirect filters that block "https://" and "//" still pass
  "/\\evil.com" (browsers read backslash as slash), leading-space
  absolute URLs, and "@evil.com" against origin-prefixing servers
  (userinfo trick). Detection/validation must interpret Location
  the way a browser does.
- XXE proof without external exfiltration: internal-entity
  expansion alone is not proof (hardened parsers expand internal
  entities). Proof is a local differential: nested-entity
  expansion past a hardened limit, or a parameter-entity external
  DTD reference to a validator-owned loopback canary being fetched
  / attempted (hang) while benign+internal controls answer fast
  and a hardened twin rejects fast. No file:// entity is ever sent.
Fixtures are generic local servers, clean-room.
"""
from __future__ import annotations

import http.server
import json
import re
import threading
import time
from urllib.parse import parse_qs, urlparse

from app.models import Finding, RipperSettings, Severity
from app.scanners.endpoints import EndpointScanner


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class _FileResult:
    def __init__(self, url, local_path, status=200,
                 content_type="text/html"):
        self.url = url
        self.local_path = local_path
        self.status = status
        self.content_type = content_type
        self.error = ""


class _Report:
    def __init__(self, files):
        self.files = files
        self.downloaded_files = files
        self.captured_requests = []


# ---------------------------------------------------------------------------
# Coverage: crawled URLs are endpoints themselves
# ---------------------------------------------------------------------------

def test_crawled_200_empty_and_tiny_bodies_recorded(tmp_path):
    base = "http://127.0.0.1:9"
    files = []
    for name, path, body, status, ctype in (
        ("a", "/app/EmptyModule/LEVEL_1", "", 200, "text/html"),
        ("b", "/app/TinyModule/LEVEL_1", '{"isPresent": false}',
         200, "application/json"),
        ("c", "/app/ErrModule/LEVEL_2", "System Error", 500,
         "text/html"),
        ("d", "/app/GoneModule/LEVEL_1", "nf", 404, "text/html"),
        ("e", "/app/static/app.js", "var x=1;", 200,
         "application/javascript"),
        ("f", "/app/static/logo.png", "PNG", 200, "image/png"),
    ):
        p = tmp_path / f"{name}.txt"
        p.write_text(body)
        files.append(_FileResult(f"{base}{path}", str(p),
                                 status=status, content_type=ctype))
    scanner = EndpointScanner(
        _Report(files), RipperSettings(url=f"{base}/app/"),
        fetch_discovered=False)
    result = scanner.scan()
    paths = {f.title for f in result.findings
             if f.category == "endpoints"}
    assert "/app/EmptyModule/LEVEL_1" in paths, paths
    assert "/app/TinyModule/LEVEL_1" in paths, paths
    assert "/app/ErrModule/LEVEL_2" in paths, paths
    assert "/app/GoneModule/LEVEL_1" not in paths, paths
    assert "/app/static/logo.png" not in paths, paths


# ---------------------------------------------------------------------------
# Coverage: feed triples + JS URL builders synthesize level endpoints
# ---------------------------------------------------------------------------

_BUILDER_JS = """
function doGetAjaxCall(callBack, url, isJson, headers = {}) {
  let xhr = new XMLHttpRequest();
  xhr.open("GET", url, true);
  xhr.send();
}
function loadTpl(moduleName, tpl) {
  let urlToFetch = "/app/templates/" + moduleName + "/" + tpl;
  doGetAjaxCall(cb, urlToFetch + ".html", false);
  let s = document.createElement("script");
  s.src = urlToFetch + ".js?p=" + Date.now();
}
function httpLevelUrl() {
  return "/app/" + moduleSelected + "/" + levelSelected;
}
function wsLevelUrl() {
  const scheme = "ws://";
  return scheme + window.location.host + "/app/ws/" +
    moduleSelected + "/" + levelSelected;
}
"""


class _FeedApp(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype="text/html", status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/app/":
            self._send(
                '<html><body onload="doGetAjaxCall(gen, '
                '\'allEndPointJson\', true);">'
                '<script src="app.js"></script></body></html>')
        elif path == "/app/app.js":
            self._send(_BUILDER_JS, "application/javascript")
        elif path == "/app/allEndPointJson":
            self._send(json.dumps([
                {"Name": "ChatModule", "Detailed Information": [
                    {"Level": "LEVEL_1", "Variant": "UNSECURE",
                     "HttpMethod": "GET", "Protocol": "WS",
                     "HtmlTemplate": "LEVEL_1/Chat"},
                    {"Level": "LEVEL_2", "Variant": "UNSECURE",
                     "HttpMethod": "GET", "Protocol": "WS",
                     "HtmlTemplate": "LEVEL_1/Chat"}]},
                {"Name": "ItemModule", "Detailed Information": [
                    {"Level": "LEVEL_1", "Variant": "UNSECURE",
                     "HttpMethod": "GET", "Protocol": "HTTP",
                     "HtmlTemplate": "LEVEL_1/Item"}]},
            ]), "application/json")
        elif path.startswith("/app/templates/") and path.endswith(".js"):
            self._send(
                'let url = getUrlForLevel();'
                'doGetAjaxCall(cb, url + "?id=" + el.value, true);',
                "application/javascript")
        elif path.startswith("/app/templates/"):
            self._send('<input id="x">')
        elif path.startswith("/app/ItemModule/"):
            self._send('{"isValid": true}', "application/json")
        else:
            self._send("not found", status=404)


def test_feed_js_builder_synthesizes_ws_and_http_levels(tmp_path):
    srv, base = _serve(_FeedApp)
    try:
        home = tmp_path / "home.html"
        home.write_text(
            '<html><body onload="doGetAjaxCall(gen, '
            '\'allEndPointJson\', true);">'
            '<script src="app.js"></script></body></html>')
        files = [_FileResult(f"{base}/app/", str(home))]
        scanner = EndpointScanner(
            _Report(files), RipperSettings(url=f"{base}/app/"),
            fetch_discovered=True)
        result = scanner.scan()
        paths = {f.title for f in result.findings
                 if f.category == "endpoints"}
        assert "/app/ws/ChatModule/LEVEL_1" in paths, paths
        assert "/app/ws/ChatModule/LEVEL_2" in paths, paths
        assert "/app/ItemModule/LEVEL_1" in paths, paths
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# Redirect: browser-normalized Location interpretation
# ---------------------------------------------------------------------------

def test_browser_redirect_host_normalization():
    from app.validation.redirect import browser_redirect_host
    assert browser_redirect_host("https://evil.com") == "evil.com"
    assert browser_redirect_host("//evil.com/x") == "evil.com"
    assert browser_redirect_host("/\\evil.com") == "evil.com"
    assert browser_redirect_host("\\/evil.com") == "evil.com"
    assert browser_redirect_host("\\\\evil.com") == "evil.com"
    assert browser_redirect_host(" https://evil.com") == "evil.com"
    assert browser_redirect_host("\thttps://evil.com") == "evil.com"
    assert browser_redirect_host("https:/\\evil.com") == "evil.com"
    assert browser_redirect_host(
        "http://127.0.0.1:18091@evil.com") == "evil.com"
    # Relative references stay relative: no host, no proof.
    assert browser_redirect_host("@evil.com") == ""
    assert browser_redirect_host("/@evil.com") == ""
    assert browser_redirect_host("/redirect?url=https://evil.com") == ""
    assert browser_redirect_host("/") == ""
    assert browser_redirect_host("evil.com") == ""


class _RedirectFixture(http.server.BaseHTTPRequestHandler):
    """Filter styles: backslash-pass, origin-prefix, secure."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        target = (qs.get("returnTo") or ["/"])[0]
        path = parsed.path
        if path == "/redir-secure":
            if target != "/":
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"blocked")
                return
            location = "/"
        elif path == "/redir-prefix":
            # Prefixes origin with no slash: "@evil.com" becomes
            # userinfo, host flips to evil.com.
            host = self.headers.get("Host", "127.0.0.1")
            location = f"http://{host}{target}" \
                if not target.startswith("/") else target
            if target == "/":
                location = "/"
        else:  # /redir-filter: blocks absolute + scheme-relative
            if target.startswith(("http", "www", "//")):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"blocked")
                return
            location = target
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()


def _redirect_finding(base, path, payload):
    return Finding(
        severity=Severity.MEDIUM, category="vulns",
        title=f"Open Redirect: returnTo @ {path}",
        description="candidate", evidence=f"Payload: {payload}",
        url=f"{base}{path}?returnTo={payload}",
        confidence="LIKELY",
        metadata={"vuln_type": "Open Redirect",
                  "parameter": "returnTo", "payload": payload,
                  "method": "GET"})


def test_redirect_validator_backslash_prefix_and_secure():
    from app.validation.engine import ValidationEngine
    srv, base = _serve(_RedirectFixture)
    try:
        engine = ValidationEngine(RipperSettings(url=base))
        for path, payload in (
                ("/redir-filter", "/\\evil.com"),
                ("/redir-prefix", "@evil.com")):
            finding = _redirect_finding(base, path, payload)
            engine.validate_finding(finding)
            assert finding.confidence == "VERIFIED", (
                path, finding.metadata)
        secure = _redirect_finding(base, "/redir-secure",
                                   "/\\evil.com")
        engine.validate_finding(secure)
        assert secure.confidence != "VERIFIED"
    finally:
        srv.shutdown()


def test_redirect_scanner_payloads_cover_filter_bypasses():
    from app.scanners.vulns import _REDIRECT_PAYLOADS
    assert "/\\evil.com" in _REDIRECT_PAYLOADS
    assert "\\/evil.com" in _REDIRECT_PAYLOADS
    assert "@evil.com" in _REDIRECT_PAYLOADS
    assert any(p.startswith(" ") for p in _REDIRECT_PAYLOADS)


# ---------------------------------------------------------------------------
# XXE: local differential, never external exfiltration
# ---------------------------------------------------------------------------

class _XmlFixture(http.server.BaseHTTPRequestHandler):
    """Emulates parser configurations by path.

    /xml-expand: DTD processed, expansion unlimited, external
      parameter DTD attempted (hangs: fetch never completes here).
    /xml-param: internal expands, expansion limited, external
      parameter DTD attempted (hangs).
    /xml-secure: internal expands, expansion limited, external
      blocked fast.
    /xml-doctype-reject: any DOCTYPE rejected.
    """
    bodies = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf8", "ignore")
        type(self).bodies.append(body)
        path = urlparse(self.path).path
        name = self._evaluate(path, body)
        if name is None:
            payload = '{"content":null,"isValid":false}'
        else:
            payload = json.dumps(
                {"content": {"name": name}, "isValid": True})
        data = payload.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _evaluate(self, path, body):
        if path == "/xml-doctype-reject" and "<!DOCTYPE" in body:
            return None
        # External parameter DTD reference.
        if re.search(r"<!ENTITY\s+%\s+\w+\s+SYSTEM", body):
            if path in ("/xml-expand", "/xml-param"):
                time.sleep(6)  # fetch attempt never completes
                return None
            return None  # blocked fast
        if re.search(r"<!ENTITY\s+\w+\s+SYSTEM", body):
            return None
        entities = dict(re.findall(
            r'<!ENTITY\s+(\w+)\s+"([^"]*)">', body))
        m = re.search(r"<name>(.*?)</name>", body, re.DOTALL)
        if not m:
            return None
        value = m.group(1)
        expansions = [0]

        def expand(text, depth=0):
            def repl(match):
                name = match.group(1)
                if name not in entities or depth > 12:
                    raise ValueError(name)
                expansions[0] += 1
                return expand(entities[name], depth + 1)
            return re.sub(r"&(\w+);", repl, text)

        try:
            value = expand(value)
        except ValueError:
            return None
        if path != "/xml-expand" and expansions[0] > 20:
            return None
        return value


def _xxe_finding(base, path):
    return Finding(
        severity=Severity.HIGH, category="vulns",
        title=f"XXE: xml @ {path}", description="candidate",
        evidence="Internal entity canary reflected",
        url=f"{base}{path}", confidence="LIKELY",
        metadata={"vuln_type": "XXE (XML External Entity)",
                  "parameter": "__xml__", "method": "POST",
                  "content_type": "xml",
                  "xml_elements": ["book", "name", "author"]})


def test_xxe_validator_local_differential_no_exfil():
    from app.validation.engine import ValidationEngine
    _XmlFixture.bodies = []
    srv, base = _serve(_XmlFixture)
    try:
        engine = ValidationEngine(RipperSettings(url=base))
        for path in ("/xml-expand", "/xml-param"):
            finding = _xxe_finding(base, path)
            engine.validate_finding(finding)
            assert finding.confidence == "VERIFIED", (
                path, finding.metadata)
        for path in ("/xml-secure", "/xml-doctype-reject"):
            finding = _xxe_finding(base, path)
            engine.validate_finding(finding)
            assert finding.confidence != "VERIFIED", (
                path, finding.metadata)
        # Never external exfiltration: no file entity ever sent.
        assert _XmlFixture.bodies
        for body in _XmlFixture.bodies:
            assert "/etc/passwd" not in body
            assert 'SYSTEM "file:' not in body
    finally:
        srv.shutdown()
