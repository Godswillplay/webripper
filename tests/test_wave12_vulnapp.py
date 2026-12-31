"""Wave12: JS-template parameter discovery + VERIFIED conversion.

Generic gaps found on a held-out JS-template-driven app: request
parameters live in dynamically-loaded template scripts that build
URLs by concatenation against a helper-supplied base
(``url + "?id=" + el.value`` through a generic ajax wrapper whose
URL argument is not first). The scanner never fetched those
templates, never mined the query names, and had no validators for
LFI/SSRF/stored-XSS candidates, so they could never reach VERIFIED.
Fixtures are generic local servers, clean-room.
"""
from __future__ import annotations

import http.server
import json
import threading
from urllib.parse import parse_qs, urlparse

from app.models import Finding, RipperSettings, Severity
from app.scanners.endpoints import (
    EndpointScanner,
    extract_js_template_requests,
    extract_js_wrappers,
    extract_wrapper_calls,
    parse_endpoint_response,
)

WRAPPER_JS = """
function doGetAjaxCall(callBack, url, isJson, headers = {}) {
  let xhr = new XMLHttpRequest();
  xhr.open("GET", url, true);
  xhr.send();
}
function doPostAjaxCall(callBack, url, isJson, data, headers = {}) {
  let xhr = new XMLHttpRequest();
  xhr.open("POST", url, true);
  xhr.send(data);
}
"""


def test_wrapper_url_argument_index_learned():
    wrappers = extract_js_wrappers(WRAPPER_JS)
    assert wrappers["doGetAjaxCall"]["url_idx"] == 1
    assert wrappers["doPostAjaxCall"]["url_idx"] == 1
    assert wrappers["doPostAjaxCall"]["data_idx"] == 3


def test_template_request_query_concat_dynamic_base():
    wrappers = extract_js_wrappers(WRAPPER_JS)
    tpl = """
    let url = getUrlForLevel();
    doGetAjaxCall(cb, url + "?id=" + document.getElementById("carId").value, true);
    doGetAjaxCall(cb, url + "?src=/app/images/" + document.getElementById("images").value, false);
    """
    reqs = extract_js_template_requests(tpl, wrappers)
    by_param = {tuple(r["params"]): r for r in reqs}
    assert ("id",) in by_param
    assert by_param[("id",)]["method"] == "GET"
    assert ("src",) in by_param
    # value prefix from the literal is preserved as the benign default
    assert by_param[("src",)]["param_values"]["src"] == "/app/images/"


def test_template_request_var_and_ternary_and_multi_param():
    wrappers = extract_js_wrappers(WRAPPER_JS)
    tpl = """
    var url = getUrlForLevel();
    var getUrl = url + "?username=" + encodeURIComponent(u) + "&password=" + encodeURIComponent(p);
    doGetAjaxCall(callback, getUrl, true);
    doGetAjaxCall(cb2, document.getElementById("c").value
      ? url + "?comment=" + document.getElementById("c").value
      : url, false);
    """
    reqs = extract_js_template_requests(tpl, wrappers)
    param_sets = [tuple(r["params"]) for r in reqs]
    assert ("username", "password") in param_sets
    assert ("comment",) in param_sets


def test_template_request_urlsearchparams_push_join():
    wrappers = extract_js_wrappers(WRAPPER_JS)
    tpl = """
    let url = getUrlForLevel();
    let params = [];
    if (username) { params.push("username=" + encodeURIComponent(username)); }
    if (password) { params.push("password=" + encodeURIComponent(password)); }
    if (params.length > 0) { url += "?" + params.join("&"); }
    doGetAjaxCall(cb, url, true);
    let q = new URLSearchParams();
    q.append("fetch", target);
    doGetAjaxCall(cb, url + "?" + q.toString(), true);
    """
    reqs = extract_js_template_requests(tpl, wrappers)
    param_sets = [tuple(r["params"]) for r in reqs]
    assert ("username", "password") in param_sets
    assert ("fetch",) in param_sets


def test_template_request_post_formdata_and_xml_builder():
    wrappers = extract_js_wrappers(WRAPPER_JS)
    tpl = """
    let url = getUrlForLevel();
    let payload = new FormData();
    payload.append("username", username);
    payload.append("password", password);
    doPostAjaxCall(cb, url, true, payload);
    let buildXmlRequest = function (bookName, author) {
      let doc = document.implementation.createDocument("", "", null);
      let bookElement = doc.createElement("book");
      let nameElement = doc.createElement("name");
      nameElement.innerHTML = bookName;
      bookElement.appendChild(nameElement);
      let authorElement = doc.createElement("author");
      authorElement.innerHTML = author;
      bookElement.appendChild(authorElement);
      doc.append(bookElement);
      return doc;
    };
    let xmlRequest = buildXmlRequest(name, author);
    doPostAjaxCall(cb, url, true, xmlRequest);
    """
    reqs = extract_js_template_requests(tpl, wrappers)
    form = [r for r in reqs if r["method"] == "POST" and "username" in r["params"]]
    assert form and form[0]["content_type"] in ("form", "multipart")
    xml = [r for r in reqs if r.get("content_type") == "xml"]
    assert xml, reqs
    assert xml[0]["xml_elements"][0] == "book"
    assert "name" in xml[0]["xml_elements"]


def test_wrapper_calls_concrete_url_not_first_arg():
    wrappers = extract_js_wrappers(WRAPPER_JS)
    calls = extract_wrapper_calls(
        "doGetAjaxCall(cb, '/app/item?id=' + x, true);", wrappers)
    assert calls and calls[0]["params"] == ["id"]


def test_parse_endpoint_response_mines_inline_script_params():
    html = """<html><body><script>
    fetch(base + "?fileName=" + document.getElementById("f").value);
    </script></body></html>"""
    parsed = parse_endpoint_response(
        html.encode(), "http://127.0.0.1:9/app/level",
        content_type="text/html")
    assert "fileName" in parsed["params"]
    assert parsed["param_sources"]["fileName"] == "js_template"


# ---------------------------------------------------------------------------
# Dynamic template discovery against a local fixture app
# ---------------------------------------------------------------------------

class _FixtureApp(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype="text/html", status=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/app/":
            self._send(
                '<html><body onload="doGetAjaxCall(gen, \'feedJson\', true);">'
                '<script src="app.js"></script></body></html>')
        elif path == "/app/app.js":
            self._send(WRAPPER_JS + """
            function loadTpl(moduleName, tpl) {
              let urlToFetch = "/app/templates/" + moduleName + "/" + tpl;
              doGetAjaxCall(cb, urlToFetch + ".html", false);
              let s = document.createElement("script");
              s.src = urlToFetch + ".js?p=" + Date.now();
            }
            """, "application/javascript")
        elif path == "/app/feedJson":
            self._send(json.dumps([
                {"Name": "ItemModule", "Detailed": [
                    {"Level": "LEVEL_1", "Variant": "UNSECURE",
                     "HttpMethod": "GET", "Protocol": "HTTP",
                     "HtmlTemplate": "LEVEL_1/Item"},
                    {"Level": "LEVEL_2", "Variant": "UNSECURE",
                     "HttpMethod": "GET", "Protocol": "HTTP",
                     "HtmlTemplate": "LEVEL_1/Item"}]},
                {"Name": "FileModule", "Detailed": [
                    {"Level": "LEVEL_1", "Variant": "UNSECURE",
                     "HttpMethod": "GET", "Protocol": "HTTP",
                     "HtmlTemplate": "LEVEL_1/File"}]},
            ]), "application/json")
        elif path == "/app/templates/ItemModule/LEVEL_1/Item.js":
            self._send(
                'let url = getUrlForLevel();'
                'doGetAjaxCall(cb, url + "?id=" + el.value, true);',
                "application/javascript")
        elif path == "/app/templates/ItemModule/LEVEL_1/Item.html":
            self._send('<input id="carId">')
        elif path == "/app/templates/FileModule/LEVEL_1/File.js":
            self._send(
                'let url = getUrlForLevel();'
                'doGetAjaxCall(cb, url + "?fileName=" + el.value, true);',
                "application/javascript")
        elif path == "/app/templates/FileModule/LEVEL_1/File.html":
            self._send('<select name="fileName"><option value="UserInfo.json">'
                       'Users</option></select>')
        elif path.startswith("/app/ItemModule/") or path.startswith("/app/FileModule/"):
            self._send('{"isValid": true}', "application/json")
        else:
            self._send("not found", status=404)


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class _FileResult:
    def __init__(self, url, local_path, status=200, content_type="text/html"):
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


def test_dynamic_template_discovery_attaches_params(tmp_path):
    srv, base = _serve(_FixtureApp)
    try:
        home = tmp_path / "home.html"
        home.write_text(
            '<html><body onload="doGetAjaxCall(gen, \'feedJson\', true);">'
            '<script src="app.js"></script>'
            '<a href="/app/ItemModule/LEVEL_1">i1</a>'
            '<a href="/app/ItemModule/LEVEL_2">i2</a>'
            '<a href="/app/FileModule/LEVEL_1">f1</a>'
            '</body></html>')
        settings = RipperSettings(url=f"{base}/app/")
        files = [_FileResult(f"{base}/app/", str(home))]
        for mod, level in (("ItemModule", "LEVEL_1"),
                           ("ItemModule", "LEVEL_2"),
                           ("FileModule", "LEVEL_1")):
            p = tmp_path / f"{mod}_{level}.json"
            p.write_text('{"isValid": true}')
            files.append(_FileResult(
                f"{base}/app/{mod}/{level}", str(p),
                content_type="application/json"))
        scanner = EndpointScanner(
            _Report(files), settings, fetch_discovered=True)
        result = scanner.scan()
        by_path = {}
        for f in result.findings:
            if f.category == "endpoints":
                by_path.setdefault(f.title, f)
        item = by_path["/app/ItemModule/LEVEL_1"]
        assert "id" in (item.metadata.get("params") or []), item.metadata
        file_ep = by_path["/app/FileModule/LEVEL_1"]
        assert "fileName" in (file_ep.metadata.get("params") or [])
        # benign default from the template <select> rides along
        assert (file_ep.metadata.get("param_values") or {}).get(
            "fileName") == "UserInfo.json"
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# LFI / SSRF payload coverage + validators with secure controls
# ---------------------------------------------------------------------------

def test_lfi_payloads_cover_classpath_config():
    from app.scanners.vulns import _LFI_PAYLOADS
    payloads = [p for p, _sig in _LFI_PAYLOADS]
    assert any("application.properties" in p for p in payloads)
    assert any("WEB-INF/web.xml" in p for p in payloads)


def test_ssrf_payloads_cover_file_scheme():
    from app.scanners.vulns import _SSRF_PAYLOADS
    assert "file:///etc/passwd" in _SSRF_PAYLOADS


class _VulnFixture(http.server.BaseHTTPRequestHandler):
    """Traversal/SSRF/stored-XSS vulnerable + secure twins."""
    stored = []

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
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path
        if path == "/file":
            name = (qs.get("fileName") or [""])[0]
            if name.endswith("application.properties") and ".." in name:
                self._send('{"content":"server.port=9090\\nspring.app=x"}',
                           "application/json")
            elif name == "UserInfo.json":
                self._send('{"content":"[]"}', "application/json")
            else:
                self._send('{"content":null,"isValid":false}',
                           "application/json")
        elif path == "/file-secure":
            self._send('{"content":null,"isValid":false}', "application/json")
        elif path == "/fetch":
            url = (qs.get("fileurl") or [""])[0]
            if url == "file:///etc/passwd":
                self._send('{"content":"root:x:0:0:root:/root:/bin/bash"}',
                           "application/json")
            else:
                self._send('{"content":null}', "application/json")
        elif path == "/fetch-secure":
            self._send('{"content":null}', "application/json")
        elif path == "/comments":
            comment = (qs.get("comment") or [""])[0]
            if comment:
                type(self).stored.append(comment)
            body = "".join(f"<div>{c}</div>" for c in type(self).stored)
            self._send(f"<html><body>{body}</body></html>")
        elif path == "/comments-secure":
            import html as _h
            comment = (qs.get("comment") or [""])[0]
            self._send(f"<html><body>{_h.escape(comment)}</body></html>")
        else:
            self._send("nf", status=404)


def _finding(title, url, vuln_type, param, payload, **meta):
    m = {"vuln_type": vuln_type, "parameter": param, "payload": payload,
         "method": "GET", "content_type": "query"}
    m.update(meta)
    return Finding(severity=Severity.HIGH, category="vulns", title=title,
                   description="candidate", evidence=f"Payload: {payload}",
                   url=url, confidence="LIKELY", metadata=m)


def test_lfi_validator_verifies_and_secure_stays_clean():
    from app.validation.engine import ValidationEngine
    srv, base = _serve(_VulnFixture)
    try:
        engine = ValidationEngine(RipperSettings(url=base))
        vuln = _finding(
            "LFI: fileName @ /file",
            f"{base}/file?fileName=../../application.properties",
            "Local File Inclusion", "fileName",
            "../../application.properties",
            file_read="server.port=", original="UserInfo.json")
        engine.validate_finding(vuln)
        assert vuln.confidence == "VERIFIED", vuln.metadata
        secure = _finding(
            "LFI: fileName @ /file-secure",
            f"{base}/file-secure?fileName=../../application.properties",
            "Local File Inclusion", "fileName",
            "../../application.properties",
            file_read="server.port=", original="UserInfo.json")
        engine.validate_finding(secure)
        assert secure.confidence != "VERIFIED"
    finally:
        srv.shutdown()


def test_ssrf_validator_verifies_file_scheme_and_secure_clean():
    from app.validation.engine import ValidationEngine
    srv, base = _serve(_VulnFixture)
    try:
        engine = ValidationEngine(RipperSettings(url=base))
        vuln = _finding(
            "SSRF: fileurl @ /fetch",
            f"{base}/fetch?fileurl=file:///etc/passwd",
            "Server-Side Request Forgery", "fileurl", "file:///etc/passwd")
        engine.validate_finding(vuln)
        assert vuln.confidence == "VERIFIED", vuln.metadata
        secure = _finding(
            "SSRF: fileurl @ /fetch-secure",
            f"{base}/fetch-secure?fileurl=file:///etc/passwd",
            "Server-Side Request Forgery", "fileurl", "file:///etc/passwd")
        engine.validate_finding(secure)
        assert secure.confidence != "VERIFIED"
    finally:
        srv.shutdown()


def test_stored_xss_validator_fresh_canary_differential():
    from app.validation.engine import ValidationEngine
    _VulnFixture.stored = []
    srv, base = _serve(_VulnFixture)
    try:
        engine = ValidationEngine(RipperSettings(url=base))
        vuln = _finding(
            "Stored XSS: comment @ /comments -> /comments",
            f"{base}/comments", "Stored XSS", "comment",
            "<svg onload=wrsxssold>", stored_xss=True,
            submit_url=f"{base}/comments", render_url=f"{base}/comments")
        engine.validate_finding(vuln)
        assert vuln.confidence == "VERIFIED", vuln.metadata
        secure = _finding(
            "Stored XSS: comment @ /comments-secure -> /comments-secure",
            f"{base}/comments-secure", "Stored XSS", "comment",
            "<svg onload=wrsxssold>", stored_xss=True,
            submit_url=f"{base}/comments-secure",
            render_url=f"{base}/comments-secure")
        engine.validate_finding(secure)
        assert secure.confidence != "VERIFIED"
    finally:
        srv.shutdown()


def test_html_fragment_detection():
    from app.validation.xss import is_html_fragment
    assert is_html_fragment('<img src="x" width="400"/>')
    assert is_html_fragment('  <div id="comments">hi</div>')
    assert not is_html_fragment('{"isValid": true}')
    assert not is_html_fragment('plain text reflection')
    assert not is_html_fragment('')


def test_info_systemic_collapse_emails_and_example_secrets():
    from app.dedup.cluster import collapse_systemic_findings
    findings = []
    for i in range(5):
        findings.append(Finding(
            severity=Severity.INFO, category="emails",
            title="Email Address Exposed", description="x",
            evidence=f"user{i}@example.com",
            url=f"http://127.0.0.1:9/p{i}", confidence="INFO"))
        findings.append(Finding(
            severity=Severity.INFO, category="secrets",
            title="Example / Documentation Credential: JSON Web Token",
            description="x", evidence="eyJ...",
            url=f"http://127.0.0.1:9/p{i}", confidence="INFO"))
    out = collapse_systemic_findings(findings)
    assert len(out) == 2, [(f.category, f.title) for f in out]
    assert all(f.metadata.get("affected_count") == 5 for f in out)
