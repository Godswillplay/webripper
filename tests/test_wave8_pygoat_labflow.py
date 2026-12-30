"""Wave8 PyGoat lane: browser-less JS form execution + lab-manager flow.

Clean-room synthetic fixtures modeled on the observed lab-manager
pattern (theory page -> onclick launchLab('x') -> external manager
script fetch start-lab -> JSON {status,url} -> window.open(labUrl) ->
separate lab origin with plain/JS forms). No target code copied.
All servers bind 127.0.0.1 on ephemeral ports.
"""

from __future__ import annotations

import html as html_mod
import json
import re
import sqlite3
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.models import (
    FileResult, Finding, ReconReport, RipperSettings, RipReport,
    ScanResult, Severity,
)
from app.scanners.endpoints import EndpointScanner
from app.scanners.vulns import VulnScanner


# ---------------------------------------------------------------------------
# Fixture: manager origin + lab origin
# ---------------------------------------------------------------------------

MANAGER_JS = """
function getCookie(name) {
  const parts = ('; ' + document.cookie).split('; ' + name + '=');
  if (parts.length === 2) return parts.pop().split(';').shift();
  return null;
}
async function launchLab(imageName) {
  const response = await fetch(`/challenge/start-lab/${imageName}/`);
  const data = await response.json();
  if (data.status === 'ready' || data.status === 'created') {
    const labUrl = data.url;
    window.open(labUrl);
  }
}
async function stopLab(imageName) {
  const csrftoken = getCookie('csrftoken');
  await fetch(`/challenge/stop-lab/${imageName}/`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-CSRFToken': csrftoken},
    body: JSON.stringify({})
  });
}
async function launchLabPost(name) {
  await fetch('/challenge/start-lab-post/', {
    method: 'POST',
    headers: {'Content-Type': 'application/json',
              'X-CSRFToken': getCookie('csrftoken')},
    body: JSON.stringify({lab: name})
  });
}
"""

THEORY_HTML = """<html><head><script src="/static/lab_manager.js"></script></head>
<body><h1>XSS theory</h1>
<button type="button" onclick="launchLab('echo_lab')">Access Lab</button>
<button type="button" onclick="launchLab('evil_lab')">Evil Lab</button>
<button type="button" onclick="launchLab('meta_lab')">Meta Lab</button>
<button type="button" onclick="stopLab('echo_lab')">Stop</button>
</body></html>"""

JSFORM_HTML = """<html><head><script src="/static/lab_manager.js"></script></head>
<body>
<form id="search-form" onsubmit="return doSearch(event)">
  <input id="query"><input id="title">
  <button type="submit">Go</button>
</form>
<form id="profile-form" action="/api/profile" method="post">
  <input name="username"><input name="bio">
  <input type="hidden" name="csrfmiddlewaretoken" value="stale-token">
</form>
<script>
function doSearch(e) {
  e.preventDefault();
  const payload = {};
  payload.query = document.getElementById('query').value;
  payload.title = document.querySelector('#title').value;
  return fetch('/api/search', {method: 'POST',
    headers: {'Content-Type': 'application/json',
              'X-CSRFToken': getCookie('csrftoken')},
    body: JSON.stringify(payload)});
}
document.getElementById('profile-form').addEventListener('submit', function(e) {
  e.preventDefault();
  const fd = new FormData(e.target);
  fetch('/api/profile', {method: 'POST', body: fd});
});
</script>
</body></html>"""

LAB_INDEX = """<html><body>
<button onclick="window.location.href='/lab1'">Lab 1</button>
<button onclick="window.location.href='/sql'">SQL</button>
<button onclick="window.location.href='/cmd'">CMD</button>
<button onclick="window.location.href='/eval'">Eval</button>
<button onclick="window.location.href='/ssti'">SSTI</button>
<button onclick="window.location.href='/safe'">Safe</button>
<button onclick="window.location.href='/csrf-form'">CSRF</button>
</body></html>"""


def _page(body):
    return f"<html><body>{body}</body></html>"


class _State:
    lab_origin = ""
    hits = None
    csrf_counter = 0
    csrf_latest = ""
    stop_hits = 0


class _ManagerHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json", extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = urlparse(self.path)
        _State.hits[("mgr", p.path)] = _State.hits.get(("mgr", p.path), 0) + 1
        if p.path == "/xss":
            return self._send(200, THEORY_HTML, "text/html",
                              {"Set-Cookie": "csrftoken=mgrcsrf123; Path=/"})
        if p.path == "/jsform":
            return self._send(200, JSFORM_HTML, "text/html")
        if p.path == "/static/lab_manager.js":
            return self._send(200, MANAGER_JS, "text/javascript")
        m = re.match(r"^/challenge/start-lab/([a-z_]+)/$", p.path)
        if m:
            if "sessionid=ok" not in (self.headers.get("Cookie") or ""):
                return self._send(401, json.dumps({"status": "error"}))
            name = m.group(1)
            if name == "evil_lab":
                return self._send(200, json.dumps(
                    {"status": "ready", "url": "https://evil.example.net/lab"}))
            if name == "meta_lab":
                return self._send(200, json.dumps(
                    {"status": "ready",
                     "url": "http://169.254.169.254/latest/meta-data/"}))
            return self._send(200, json.dumps(
                {"status": "ready", "url": _State.lab_origin + "/"}))
        if p.path.startswith("/challenge/stop-lab/"):
            _State.stop_hits += 1
            return self._send(200, json.dumps({"status": "stopped"}))
        return self._send(404, json.dumps({"error": "nf"}))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        p = urlparse(self.path)
        _State.hits[("mgr", p.path)] = _State.hits.get(("mgr", p.path), 0) + 1
        if p.path.startswith("/challenge/stop-lab/"):
            _State.stop_hits += 1
            return self._send(200, json.dumps({"status": "stopped"}))
        if p.path == "/challenge/start-lab-post/":
            if self.headers.get("X-CSRFToken") != "mgrcsrf123":
                return self._send(403, json.dumps({"error": "csrf"}))
            return self._send(200, json.dumps(
                {"status": "created", "url": _State.lab_origin + "/"}))
        if p.path == "/api/search":
            try:
                data = json.loads(raw or b"{}")
            except Exception:
                data = {}
            if self.headers.get("X-CSRFToken") != "mgrcsrf123":
                return self._send(403, _page("csrf failed"), "text/html")
            # Reflected unescaped (JS-driven JSON lab input).
            return self._send(200, _page(f"Results for {data.get('query','')}"),
                              "text/html")
        return self._send(404, json.dumps({"error": "nf"}))


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html", extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = urlparse(self.path)
        q = parse_qs(p.query)
        _State.hits[("lab", p.path)] = _State.hits.get(("lab", p.path), 0) + 1
        if p.path == "/":
            return self._send(200, LAB_INDEX)
        if p.path == "/lab1":
            query = q.get("q", [""])[0]
            return self._send(200, _page(
                '<form method="get" action="/lab1">'
                '<input type="text" name="q"></form>'
                f"<div>{query}</div>"))  # unescaped reflection
        if p.path == "/sql":
            return self._send(200, _page(
                '<form method="POST" action="/sql">'
                '<input name="username"><input name="password" type="password">'
                "</form>"))
        if p.path == "/cmd":
            return self._send(200, _page(
                '<form method="post" action="/cmd">'
                '<input name="domain">'
                '<input type="radio" name="os" value="linux">'
                '<input type="radio" name="os" value="win"></form>'
                '<form method="post" action="/eval">'
                '<input name="val"></form>'))
        if p.path == "/eval":
            return self._send(200, _page(
                '<form method="post" action="/eval">'
                '<input name="val"></form>'))
        if p.path == "/ssti":
            return self._send(200, _page(
                '<form method="POST" action="/ssti">'
                '<input name="title"><textarea name="content"></textarea>'
                "</form>"))
        if p.path == "/safe":
            query = html_mod.escape(q.get("q", [""])[0])
            return self._send(200, _page(
                '<form method="get" action="/safe">'
                '<input name="q"></form>'
                '<form method="post" action="/safe-cmd">'
                '<input name="domain"></form>'
                f"<div>{query}</div>"))
        if p.path == "/csrf-form":
            _State.csrf_counter += 1
            _State.csrf_latest = f"tok{_State.csrf_counter}"
            return self._send(200, _page(
                '<form method="post" action="/csrf-lab">'
                f'<input type="hidden" name="csrfmiddlewaretoken" '
                f'value="{_State.csrf_latest}">'
                '<input name="username"></form>'),
                extra={"Set-Cookie":
                       f"csrftoken={_State.csrf_latest}; Path=/"})
        return self._send(404, _page("nf"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="ignore") if length else ""
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        p = urlparse(self.path)
        _State.hits[("lab", p.path)] = _State.hits.get(("lab", p.path), 0) + 1
        if p.path == "/sql":
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
            conn.execute("INSERT INTO users VALUES ('admin','secret')")
            query = ("SELECT * FROM users WHERE username='"
                     f"{form.get('username','')}' AND "
                     f"password='{form.get('password','')}'")
            try:
                row = conn.execute(query).fetchone()
            except sqlite3.Error as exc:
                return self._send(200, _page(f"Error: {exc}"))
            if row:
                return self._send(200, _page(f"Welcome {row[0]}, logged in"))
            return self._send(200, _page("Invalid username or password"))
        if p.path == "/cmd":
            domain = form.get("domain", "")
            proc = subprocess.Popen(
                f"echo lookup {domain}", shell=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = proc.communicate(timeout=5)
            return self._send(200, _page(
                f"<pre>{out.decode(errors='ignore')}"
                f"{err.decode(errors='ignore')}</pre>"))
        if p.path == "/safe-cmd":
            return self._send(200, _page(
                f"<pre>lookup {html_mod.escape(form.get('domain',''))}</pre>"))
        if p.path == "/eval":
            try:
                out = eval(form.get("val", ""))  # noqa: S307 - fixture lab
            except Exception as exc:
                out = str(exc)
            return self._send(200, _page(f"<div>{out}</div>"))
        if p.path == "/ssti":
            content = form.get("content", "")

            def _eval_expr(m):
                return str(eval(m.group(1)))  # noqa: S307 - fixture lab
            rendered = re.sub(r"\{\{([0-9*+\- ]+)\}\}", _eval_expr, content)
            return self._send(200, _page(f"<div>{rendered}</div>"))
        if p.path == "/csrf-lab":
            if form.get("csrfmiddlewaretoken") != _State.csrf_latest:
                return self._send(403, _page("CSRF verification failed"))
            return self._send(200, _page(
                f"<div>Hello {form.get('username','')}</div>"))
        return self._send(404, _page("nf"))


@pytest.fixture()
def servers():
    _State.hits = {}
    _State.csrf_counter = 0
    _State.csrf_latest = ""
    _State.stop_hits = 0
    lab = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    mgr = ThreadingHTTPServer(("127.0.0.1", 0), _ManagerHandler)
    _State.lab_origin = f"http://127.0.0.1:{lab.server_address[1]}"
    for srv in (lab, mgr):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield (f"http://127.0.0.1:{mgr.server_address[1]}", _State.lab_origin)
    lab.shutdown()
    mgr.shutdown()


def _settings(base, **kw):
    kw.setdefault("auth_cookie", "sessionid=ok; csrftoken=mgrcsrf123")
    return RipperSettings(url=base, authorized=True, **kw)


def _endpoint_findings(result):
    return [f for f in result.findings if f.category == "endpoints"]


# ---------------------------------------------------------------------------
# 1. JS form execution model (static extraction)
# ---------------------------------------------------------------------------

def test_js_form_requests_mutated_object_formdata_and_csrf():
    from app.scanners.js_forms import extract_js_form_requests

    reqs = extract_js_form_requests(JSFORM_HTML, [MANAGER_JS],
                                    "http://127.0.0.1/jsform")
    by_url = {}
    for r in reqs:
        by_url.setdefault(r["url"], []).append(r)

    assert "/api/search" in by_url, reqs
    search = by_url["/api/search"][0]
    assert search["method"] == "POST"
    assert search["content_type"] == "json"
    assert set(search["params"]) >= {"query", "title"}
    assert search.get("csrf_header") == "X-CSRFToken"

    # FormData(form element) carries the form's named fields.
    assert "/api/profile" in by_url, reqs
    profile = by_url["/api/profile"][0]
    assert profile["method"] == "POST"
    assert profile["content_type"] == "form"
    assert set(profile["params"]) >= {"username", "bio"}


def test_js_form_requests_urlsearchparams_and_xhr_csrf():
    from app.scanners.js_forms import extract_js_form_requests

    html = """<html><body><input id="host"><script>
    function run() {
      const p = new URLSearchParams();
      p.append('host', document.getElementById('host').value);
      p.append('os', 'linux');
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/lookup');
      xhr.setRequestHeader('X-CSRFToken', getCookie('csrftoken'));
      xhr.send(p);
    }
    </script><button onclick="run()">Run</button></body></html>"""
    reqs = extract_js_form_requests(html, [], "http://127.0.0.1/")
    hit = [r for r in reqs if r["url"] == "/api/lookup"]
    assert hit, reqs
    assert hit[0]["method"] == "POST"
    assert set(hit[0]["params"]) >= {"host", "os"}
    assert hit[0].get("csrf_header") == "X-CSRFToken"
    assert (hit[0].get("param_values") or {}).get("os") == "linux"


# ---------------------------------------------------------------------------
# 2. Lab-manager start flow execution + lab-origin crawl
# ---------------------------------------------------------------------------

def test_lab_start_flow_followed_to_lab_origin(servers, tmp_path):
    mgr, lab = servers
    page = tmp_path / "xss.html"
    page.write_text(THEORY_HTML)
    report = RipReport(url=mgr + "/xss", files=[FileResult(
        url=mgr + "/xss", status=200, local_path=str(page),
        content_type="text/html")])
    result = EndpointScanner(
        report, _settings(mgr + "/xss"), fetch_discovered=True).scan()
    eps = _endpoint_findings(result)

    # Start flow executed with auth; lab origin surfaces recorded.
    assert _State.hits.get(("mgr", "/challenge/start-lab/echo_lab/"), 0) >= 1
    lab_eps = [f for f in eps
               if (f.metadata.get("full_url") or "").startswith(lab)]
    assert lab_eps, [(f.title, f.metadata.get("full_url")) for f in eps]
    lab_targets = {
        ((f.metadata.get("full_url") or "").replace(lab, ""),
         f.metadata.get("method"), tuple(sorted(f.metadata.get("params") or [])))
        for f in lab_eps}
    assert any(t[0] == "/lab1" and "q" in t[2] for t in lab_targets), lab_targets
    assert any(t[0] == "/sql" and t[1] == "POST"
               and "username" in t[2] for t in lab_targets), lab_targets
    assert any(t[0] == "/cmd" and "domain" in t[2] for t in lab_targets)
    assert any(t[0] == "/ssti" and "content" in t[2] for t in lab_targets)
    assert all(f.metadata.get("via_lab_start") for f in lab_eps
               if (f.metadata.get("params") or [])), lab_eps

    # Start endpoint records where it led; hostile lab URLs never followed.
    start = [f for f in eps if "start-lab/echo_lab" in f.title]
    assert start and start[0].metadata.get("lab_url", "").startswith(lab)
    assert not any("evil.example.net" in (f.metadata.get("full_url") or "")
                   for f in eps)
    assert not any("169.254" in (f.metadata.get("full_url") or "")
                   for f in eps)

    # Destructive manager actions are never executed by discovery.
    assert _State.stop_hits == 0


def test_lab_start_post_with_csrf_header_and_literal_params(servers, tmp_path):
    mgr, lab = servers
    html = """<html><head><script src="/static/lab_manager.js"></script></head>
    <body><button onclick="launchLabPost('echo_lab')">Access</button>
    </body></html>"""
    page = tmp_path / "post.html"
    page.write_text(html)
    report = RipReport(url=mgr + "/xss", files=[FileResult(
        url=mgr + "/xss", status=200, local_path=str(page),
        content_type="text/html")])
    result = EndpointScanner(
        report, _settings(mgr + "/xss"), fetch_discovered=True).scan()
    eps = _endpoint_findings(result)
    assert _State.hits.get(("mgr", "/challenge/start-lab-post/"), 0) >= 1
    assert any((f.metadata.get("full_url") or "").startswith(lab)
               for f in eps), [(f.title, f.metadata) for f in eps]


# ---------------------------------------------------------------------------
# 3. Driving lab inputs: XSS / SQLi / cmd / eval / SSTI + safe controls
# ---------------------------------------------------------------------------

def _scan_lab_vulns(servers, tmp_path):
    mgr, lab = servers
    page = tmp_path / "xss.html"
    page.write_text(THEORY_HTML)
    report = RipReport(url=mgr + "/xss", files=[FileResult(
        url=mgr + "/xss", status=200, local_path=str(page),
        content_type="text/html")])
    settings = _settings(mgr + "/xss")
    ep_result = EndpointScanner(
        report, settings, fetch_discovered=True).scan()
    recon = ReconReport(url=mgr)
    recon.scan_results.append(ep_result)
    vuln = VulnScanner(report, settings)
    vuln._recon = recon
    return vuln.scan(), lab


def test_lab_vulns_driven_through_start_flow(servers, tmp_path):
    result, lab = _scan_lab_vulns(servers, tmp_path)
    titles = [(f.title, f.url) for f in result.findings]
    assert any(t.startswith("XSS: q @ /lab1") for t, _ in titles), titles
    assert any(t.startswith("SQLi: username @ /sql") for t, _ in titles), titles
    assert any("Command Injection: domain @ /cmd" in t for t, _ in titles), titles
    assert any(t.startswith("SSTI") and "content @ /ssti" in t
               for t, _ in titles), titles
    # Safe lab: escaped reflection may stay POSSIBLE (existing
    # scanner semantics) but never LIKELY, and the non-shell lookup
    # produces no command-injection candidate.
    assert not any("/safe" in f.title and f.confidence == "LIKELY"
                   for f in result.findings), titles
    assert not any("Command Injection" in f.title and "/safe" in f.title
                   for f in result.findings), titles


def test_command_injection_validator_verifies_and_safe_control(servers):
    from app.validation.cmdi import CommandInjectionValidator

    _mgr, lab = servers
    finding = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="Command Injection: domain @ /cmd", description="candidate",
        url=f"{lab}/cmd", confidence="LIKELY",
        metadata={"vuln_type": "Command Injection", "parameter": "domain",
                  "method": "POST", "content_type": "form",
                  "original": "127.0.0.1",
                  "all_params": {"domain": "127.0.0.1", "os": "linux"}})
    out = CommandInjectionValidator(settings=_settings(lab)).validate(finding)
    assert out.confidence == "VERIFIED", out.metadata.get("validation_note")

    safe = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="Command Injection: domain @ /safe-cmd", description="candidate",
        url=f"{lab}/safe-cmd", confidence="LIKELY",
        metadata={"vuln_type": "Command Injection", "parameter": "domain",
                  "method": "POST", "content_type": "form",
                  "original": "127.0.0.1",
                  "all_params": {"domain": "127.0.0.1"}})
    out2 = CommandInjectionValidator(settings=_settings(lab)).validate(safe)
    assert out2.confidence != "VERIFIED"


def test_eval_expression_lab_detected(servers):
    _mgr, lab = servers
    recon = ReconReport(url=lab)
    recon.scan_results.append(ScanResult(scanner_name="endpoints", findings=[
        Finding(severity=Severity.INFO, category="endpoints", title="/eval",
                description="d", url=f"{lab}/eval",
                metadata={"method": "POST", "params": ["val"],
                          "content_type": "form",
                          "full_url": f"{lab}/eval"})]))
    vuln = VulnScanner(RipReport(url=lab), _settings(lab))
    vuln._recon = recon
    result = vuln.scan()
    assert any("val @ /eval" in f.title for f in result.findings), \
        [f.title for f in result.findings]


# ---------------------------------------------------------------------------
# 4. CSRF handling: rotating hidden token + JS header token
# ---------------------------------------------------------------------------

def test_rotating_csrf_hidden_token_refreshed_before_post(servers):
    _mgr, lab = servers
    # Stale token captured at crawl time; only the latest GET token works.
    recon = ReconReport(url=lab)
    recon.scan_results.append(ScanResult(scanner_name="endpoints", findings=[
        Finding(severity=Severity.INFO, category="endpoints",
                title="/csrf-lab", description="d", url=f"{lab}/csrf-lab",
                metadata={"method": "POST", "params": ["username"],
                          "content_type": "form",
                          "full_url": f"{lab}/csrf-lab",
                          "page_url": f"{lab}/csrf-form",
                          "forms": [{
                              "action": f"{lab}/csrf-lab", "method": "POST",
                              "fields": [
                                  {"name": "csrfmiddlewaretoken",
                                   "type": "hidden", "value": "stale"},
                                  {"name": "username", "type": "text",
                                   "value": ""}]}]})]))
    vuln = VulnScanner(RipReport(url=lab), _settings(lab))
    vuln._recon = recon
    result = vuln.scan()
    assert any(f.title.startswith("XSS: username @ /csrf-lab")
               for f in result.findings), [f.title for f in result.findings]


def test_js_json_lab_input_driven_with_csrf_header(servers, tmp_path):
    mgr, _lab = servers
    page = tmp_path / "jsform.html"
    page.write_text(JSFORM_HTML)
    report = RipReport(url=mgr + "/jsform", files=[FileResult(
        url=mgr + "/jsform", status=200, local_path=str(page),
        content_type="text/html")])
    settings = _settings(mgr + "/jsform")
    ep_result = EndpointScanner(
        report, settings, fetch_discovered=True).scan()
    recon = ReconReport(url=mgr)
    recon.scan_results.append(ep_result)
    vuln = VulnScanner(report, settings)
    vuln._recon = recon
    result = vuln.scan()
    assert any(f.title.startswith("XSS: query @ /api/search")
               for f in result.findings), [f.title for f in result.findings]


def test_crawler_never_follows_logout_or_stop_links(servers, tmp_path):
    """Authenticated crawl must not kill its own session: following
    /logout/ (or a lab stop link) before discovery executes the
    lab-start flow makes every start return 401."""
    import asyncio
    from app.ripper import WebRipper

    mgr, _lab = servers
    # Manager fixture: /xss theory page has no logout link; use a
    # dedicated page shape via the lab index handler instead.
    settings = _settings(mgr + "/xss", output_dir=str(tmp_path / "out"),
                         depth=2, dynamic_capture=False)
    ripper = WebRipper(settings, lambda e: None)
    links = ripper._extract_page_links(
        '<a href="/logout/?next=/">Logout</a>'
        '<a href="/challenge/stop-lab/echo_lab/">Stop</a>'
        '<a href="/sql">SQL lab</a>', mgr + "/xss")
    assert not any("logout" in u for u in links), links
    assert not any("stop-lab" in u for u in links), links
    assert any(u.endswith("/sql") for u in links), links
    report = asyncio.run(ripper.run())
    assert report.pages_crawled >= 1


def test_shell_syntax_error_is_not_sql_error():
    """dig/shell labs answer a quote probe with sh's 'Unterminated
    quoted string' -- that verified as SQLi on the real cmd lab.
    Only the PostgreSQL phrasing counts."""
    from app.scanners.vulns import _SQLI_ERROR_PATTERNS
    assert not _SQLI_ERROR_PATTERNS.search(
        "/bin/sh: 1: Syntax error: Unterminated quoted string")
    assert _SQLI_ERROR_PATTERNS.search(
        'ERROR: unterminated quoted string at or near "\'"')
