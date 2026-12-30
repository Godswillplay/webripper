"""Wave7 discovery fixes: synthetic local fixtures only (clean-room patterns).

Models three benchmark failure shapes without copying any target code:
an API whose OpenAPI spec is not linked from `/`, an SPA bundle whose
routes are built by JS, and JS-constructed lab requests. Plus SQLi
seeded cases, BFLA severity inflation, and header/cookie noise dedup.
All servers bind 127.0.0.1 on ephemeral ports.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.dedup.cluster import collapse_systemic_scan_results
from app.models import FileResult, Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity
from app.scanners.bola import evaluate_bfla_response, extract_admin_route_candidates, ReplayResponse
from app.scanners.cookies import CookieScanner
from app.scanners.endpoints import EndpointScanner
from app.scanners.vulns import VulnScanner


# ---------------------------------------------------------------------------
# Synthetic fixture server
# ---------------------------------------------------------------------------

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "synthetic", "version": "1"},
    "paths": {
        "/api/widgets": {"get": {"parameters": [
            {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
        "/api/login": {"post": {"requestBody": {"content": {
            "application/json": {"schema": {"type": "object", "properties": {
                "username": {"type": "string"},
                "password": {"type": "string"}}}}}}}},
        "/api/users/{username}": {"get": {"parameters": [
            {"name": "username", "in": "path", "schema": {"type": "string"}}]}},
        "/api/admin/reports": {"get": {}},
    },
}

BUNDLE_JS = """
const apiBase = "";
async function load(basketId, term) {
  const a = await fetch(`/rest/basket/${basketId}`);
  const b = this.http.get('/rest/products/search?q=' + encodeURIComponent(term));
  const c = await axios.post(`${apiBase}/api/login`, {username: u, password: p});
  $.ajax({url: '/api/lab/run', method: 'POST', data: {cmd: cmdVal, level: 2}});
  $.getJSON('/api/items', {id: itemId});
  const d = await fetch('/api/' + 'users/' + userId);
  const xhr = new XMLHttpRequest();
  xhr.open('POST', `/lab/submit/${labId}`);
  xhr.send(JSON.stringify({answer: ans}));
  e.http.post("/rest/user/login", {email: t, password: n});
  const evil = await fetch('https://evil.example.net/api/steal');
  return [a, b, c, d, evil];
}
"""

LAB_HTML = """<html><body>
<input id="q"><input id="cmd">
<script>
async function go() {
  const q = document.getElementById('q').value;
  await fetch(`/lab/search?q=${encodeURIComponent(q)}`);
  await fetch('/lab/run', {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({cmd: document.querySelector('#cmd').value, level: 2})});
  const fd = new FormData();
  fd.append('name', nameVal); fd.append('comment', commentVal);
  await fetch('/lab/comment', {method: 'POST', body: fd});
  const params = new URLSearchParams({term: t, page: 1});
  await fetch('/lab/list?' + params.toString());
  await axios.post('/lab/login', {username: u, password: p});
}
</script></body></html>"""


def _db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES ('alice', 'wonderland')")
    conn.execute("CREATE TABLE widgets (name TEXT, price INTEGER)")
    conn.execute("INSERT INTO widgets VALUES ('apple', 3), ('banana', 4)")
    conn.commit()
    return conn


class _Handler(BaseHTTPRequestHandler):
    conn = None
    db_lock = threading.Lock()
    soft404 = False

    def log_message(self, *a):  # quiet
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
        with self.db_lock:
            return self._do_GET()

    def _do_GET(self):
        p = urlparse(self.path)
        if self.soft404:
            return self._send(200, "<html><body>spa shell</body></html>", "text/html")
        if p.path == "/":
            return self._send(200, "<html><body>api root</body></html>", "text/html")
        if p.path == "/openapi.json":
            return self._send(200, json.dumps(SPEC))
        if p.path == "/spec/custom.json":
            return self._send(200, json.dumps(SPEC))
        if p.path in ("/rest/widgets/search", "/rest/widgets/search-safe"):
            q = parse_qs(p.query).get("q", [""])[0]
            try:
                if p.path.endswith("-safe"):
                    rows = self.conn.execute(
                        "SELECT name, price FROM widgets WHERE name LIKE ?",
                        (f"%{q}%",)).fetchall()
                else:
                    rows = self.conn.execute(
                        f"SELECT name, price FROM widgets WHERE name LIKE '%{q}%'"
                    ).fetchall()
            except sqlite3.Error as exc:
                return self._send(500, json.dumps({"error": str(exc)}))
            return self._send(200, json.dumps({"data": rows}))
        if p.path == "/metrics":
            return self._send(200, "up 1\n", "text/plain")
        return self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        with self.db_lock:
            return self._do_POST()

    def _do_POST(self):
        p = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if p.path in ("/api/login", "/api/login-safe"):
            if "application/json" not in (self.headers.get("Content-Type") or ""):
                return self._send(415, json.dumps({"error": "json required"}))
            try:
                data = json.loads(raw or b"{}")
            except ValueError:
                data = {}
            username, password = str(data.get("username", "")), str(data.get("password", ""))
            try:
                if p.path.endswith("-safe"):
                    row = self.conn.execute(
                        "SELECT username FROM users WHERE username=? AND password=?",
                        (username, password)).fetchone()
                else:
                    row = self.conn.execute(
                        "SELECT username FROM users WHERE username='%s' AND password='%s'"
                        % (username, password)).fetchone()
            except sqlite3.Error as exc:
                return self._send(500, json.dumps({"error": str(exc)}))
            if row:
                return self._send(200, json.dumps({"token": "tok-123", "user": row[0]}))
            return self._send(401, json.dumps({"error": "invalid credentials"}))
        return self._send(404, json.dumps({"error": "not found"}))


@pytest.fixture()
def server():
    _Handler.conn = _db()
    _Handler.soft404 = False
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _settings(base):
    return RipperSettings(url=base, authorized=True)


def _endpoint_map(result):
    out = {}
    for f in result.findings:
        if f.category == "endpoints":
            out.setdefault(f.title, []).append(f)
    return out


# ---------------------------------------------------------------------------
# 1. OpenAPI ingestion on cold scan
# ---------------------------------------------------------------------------

def test_cold_scan_ingests_discovered_openapi_spec(server):
    """Root page links nothing; spec at a common path must enter the surface."""
    result = EndpointScanner(
        RipReport(url=server), _settings(server), fetch_discovered=True).scan()
    eps = _endpoint_map(result)
    assert "/api/widgets" in eps
    assert "/api/login" in eps
    assert "/api/users/{username}" in eps
    login = [f for f in eps["/api/login"] if f.metadata.get("method") == "POST"][0]
    assert {"username", "password"} <= set(login.metadata.get("params") or [])
    assert login.metadata.get("content_type") == "json"
    widgets = eps["/api/widgets"][0]
    assert "q" in (widgets.metadata.get("params") or [])


def test_openapi_ingest_via_recon_hint_and_soft404_guard(server):
    recon = ReconReport(url=server)
    recon.scan_results.append(ScanResult(scanner_name="paths", findings=[
        Finding(severity=Severity.INFO, category="paths", title="/spec/custom.json",
                description="found", url=f"{server}/spec/custom.json"),
    ]))
    scanner = EndpointScanner(RipReport(url=server), _settings(server),
                              fetch_discovered=True)
    scanner._recon = recon
    eps = _endpoint_map(scanner.scan())
    assert "/api/login" in eps

    # SPA soft-404 shell at every path: nothing parses as a spec, no endpoints.
    _Handler.soft404 = True
    try:
        result = EndpointScanner(
            RipReport(url=server), _settings(server), fetch_discovered=True).scan()
    finally:
        _Handler.soft404 = False
    assert "/api/login" not in _endpoint_map(result)


def test_openapi_ingest_bounded_and_scope_checked(server, monkeypatch):
    big = {"openapi": "3.0.0", "info": {"title": "x", "version": "1"},
           "servers": [{"url": "https://evil.example.net"}],
           "paths": {f"/api/r{i}": {"get": {}} for i in range(400)}}
    big["paths"]["https://evil.example.net/abs"] = {"get": {}}
    big["paths"]["/../escape"] = {"get": {}}
    orig = _Handler.do_GET

    def patched(self):
        if urlparse(self.path).path == "/openapi.json":
            return self._send(200, json.dumps(big))
        return orig(self)

    monkeypatch.setattr(_Handler, "do_GET", patched)
    result = EndpointScanner(
        RipReport(url=server), _settings(server), fetch_discovered=True).scan()
    eps = _endpoint_map(result)
    spec_eps = [t for t in eps if t.startswith("/api/r")]
    assert 0 < len(spec_eps) <= 200
    assert not any("evil.example.net" in t for t in eps)
    assert "/../escape" not in eps
    for f in result.findings:
        assert "evil.example.net" not in (f.url or "")


# ---------------------------------------------------------------------------
# 2 + 3. JS bundle routes and JS-constructed requests
# ---------------------------------------------------------------------------

def _report_with_file(tmp_path, base, name, content, url_path):
    p = tmp_path / name
    p.write_text(content)
    return RipReport(url=base, files=[FileResult(
        url=base + url_path, status=200, local_path=str(p),
        content_type="text/javascript" if name.endswith(".js") else "text/html")])


def test_js_bundle_route_extraction(server, tmp_path):
    report = _report_with_file(tmp_path, server, "main.js", BUNDLE_JS, "/main.js")
    eps = _endpoint_map(EndpointScanner(report, _settings(server)).scan())

    def has(path, method=None):
        return any(f.metadata.get("method") == method
                   for f in eps.get(path, [])) if method else path in eps

    assert has("/rest/basket/{basketId}", "GET")
    assert has("/rest/products/search", "GET") or "/rest/products/search?q={term}" in eps \
        or any(t.startswith("/rest/products/search") for t in eps)
    search = [f for t, fs in eps.items() if t.startswith("/rest/products/search")
              for f in fs][0]
    assert "q" in (search.metadata.get("params") or [])
    assert has("/api/login", "POST")
    login = [f for f in eps["/api/login"] if f.metadata.get("method") == "POST"][0]
    assert {"username", "password"} <= set(login.metadata.get("params") or [])
    assert has("/api/lab/run", "POST")
    lab = [f for f in eps["/api/lab/run"] if f.metadata.get("method") == "POST"][0]
    assert {"cmd", "level"} <= set(lab.metadata.get("params") or [])
    assert has("/api/items", "GET")
    items = eps["/api/items"][0]
    assert "id" in (items.metadata.get("params") or [])
    assert any(t.startswith("/api/users/") for t in eps)
    assert has("/lab/submit/{labId}", "POST")
    submit = [f for f in eps["/lab/submit/{labId}"]
              if f.metadata.get("method") == "POST"][0]
    assert "answer" in (submit.metadata.get("params") or [])
    assert has("/rest/user/login", "POST")
    # Out-of-scope absolute URL must not become a target endpoint.
    assert not any("evil.example.net" in t for t in eps)


def test_js_constructed_lab_requests_feed_vuln_targets(server, tmp_path):
    report = _report_with_file(tmp_path, server, "lab.html", LAB_HTML, "/lab")
    ep_result = EndpointScanner(report, _settings(server)).scan()
    eps = _endpoint_map(ep_result)
    assert any(t.startswith("/lab/search") for t in eps)
    assert "/lab/run" in eps and "/lab/comment" in eps and "/lab/login" in eps

    recon = ReconReport(url=server)
    recon.scan_results.append(ep_result)
    vuln = VulnScanner(report, _settings(server))
    vuln._recon = recon
    targets = vuln._collect_targets()
    by = {(t["base_url"].replace(server, ""), t["param"], t["method"],
           t["content_type"]) for t in targets}
    assert ("/lab/search", "q", "GET", "query") in by
    assert ("/lab/run", "cmd", "POST", "json") in by
    assert ("/lab/comment", "comment", "POST", "form") in by
    assert ("/lab/login", "username", "POST", "json") in by
    assert ("/lab/list", "term", "GET", "query") in by


# ---------------------------------------------------------------------------
# 4. SQLi seeded cases with negative controls
# ---------------------------------------------------------------------------

def _recon_with_endpoints(server, specs):
    recon = ReconReport(url=server)
    findings = []
    for path, method, params, ctype in specs:
        findings.append(Finding(
            severity=Severity.INFO, category="endpoints", title=path,
            description="discovered", url=server + path,
            metadata={"method": method, "params": params,
                      "content_type": ctype, "full_url": server + path}))
    recon.scan_results.append(ScanResult(scanner_name="endpoints", findings=findings))
    return recon


def test_sqli_json_login_and_get_union_error_oracle(server):
    recon = _recon_with_endpoints(server, [
        ("/api/login", "POST", ["username", "password"], "json"),
        ("/rest/widgets/search?q=apple", "GET", ["q"], "query"),
    ])
    vuln = VulnScanner(RipReport(url=server), _settings(server))
    vuln._recon = recon
    result = vuln.scan()
    sqli = [f for f in result.findings if "sqli" in f.title.lower()
            or "sql" in str(f.metadata.get("vuln_type", "")).lower()]
    paths_hit = {urlparse(f.url).path for f in sqli}
    assert "/api/login" in paths_hit
    assert "/rest/widgets/search" in paths_hit
    # Scanner candidates only: proof/VERIFIED is the validator's job.
    assert all(f.confidence in ("LIKELY", "POSSIBLE") for f in sqli)
    login_f = [f for f in sqli if urlparse(f.url).path == "/api/login"][0]
    assert login_f.metadata.get("content_type") == "json"
    assert login_f.metadata.get("all_params")


def test_sqli_negative_controls_parameterized(server):
    recon = _recon_with_endpoints(server, [
        ("/api/login-safe", "POST", ["username", "password"], "json"),
        ("/rest/widgets/search-safe?q=apple", "GET", ["q"], "query"),
    ])
    vuln = VulnScanner(RipReport(url=server), _settings(server))
    vuln._recon = recon
    result = vuln.scan()
    sqli = [f for f in result.findings if "sqli" in f.title.lower()]
    assert sqli == []


def test_sqli_validator_proves_json_login_with_control(server):
    from app.validation.sqli import SQLiValidator

    finding = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="SQLi: username @ /api/login", description="candidate",
        url=f"{server}/api/login", confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection (error-based)",
                  "parameter": "username", "method": "POST",
                  "content_type": "json", "original": "test",
                  "payload": "' OR 1=1--",
                  "all_params": {"username": "test", "password": "test"}})
    out = SQLiValidator(settings=_settings(server)).validate(finding)
    assert out.confidence == "VERIFIED"

    safe = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="SQLi: username @ /api/login-safe", description="candidate",
        url=f"{server}/api/login-safe", confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection (error-based)",
                  "parameter": "username", "method": "POST",
                  "content_type": "json", "original": "test",
                  "payload": "' OR 1=1--",
                  "all_params": {"username": "test", "password": "test"}})
    out_safe = SQLiValidator(settings=_settings(server)).validate(safe)
    assert out_safe.confidence != "VERIFIED"


# ---------------------------------------------------------------------------
# 5. BFLA severity inflation
# ---------------------------------------------------------------------------

def test_bfla_username_and_metrics_segments_are_not_critical_candidates():
    reqs = [
        {"url": "http://127.0.0.1:9/users/v1/admin", "method": "GET"},
        {"url": "http://127.0.0.1:9/api/users/admin", "method": "GET"},
        {"url": "http://127.0.0.1:9/metrics", "method": "GET"},
        {"url": "http://127.0.0.1:9/api/admin/users", "method": "GET"},
        {"url": "http://127.0.0.1:9/api/backoffice/metrics", "method": "GET"},
        {"url": "http://127.0.0.1:9/admin", "method": "GET"},
    ]
    urls = {c["url"] for c in extract_admin_route_candidates(reqs)}
    assert "http://127.0.0.1:9/users/v1/admin" not in urls
    assert "http://127.0.0.1:9/api/users/admin" not in urls
    assert "http://127.0.0.1:9/metrics" not in urls
    assert "http://127.0.0.1:9/api/admin/users" in urls
    assert "http://127.0.0.1:9/api/backoffice/metrics" in urls
    assert "http://127.0.0.1:9/admin" in urls


def test_bfla_evaluation_caps_segment_only_paths():
    body = json.dumps({"user": "admin", "email": "a@example.test"})
    resp_a = ReplayResponse(status=200, body=body,
                            headers={"content-type": "application/json"})
    resp_anon = ReplayResponse(status=200, body=body,
                               headers={"content-type": "application/json"})
    resp_b = ReplayResponse(status=403, body="forbidden")
    is_vuln, _cls, conf, sev = evaluate_bfla_response(
        resp_a, resp_b, resp_anon, has_identity_b=True,
        url="http://127.0.0.1:9/users/v1/admin")
    assert sev != Severity.CRITICAL
    assert conf.value != "VERIFIED"
    # A real admin function path keeps the strong verdict.
    is_vuln2, _c2, conf2, sev2 = evaluate_bfla_response(
        resp_a, resp_b, resp_anon, has_identity_b=True,
        url="http://127.0.0.1:9/api/admin/users")
    assert is_vuln2 and sev2 == Severity.CRITICAL and conf2.value == "VERIFIED"


def test_bfla_duplicate_of_exposure_finding_is_deduped():
    from app.dedup.cluster import deduplicate_bfla_exposure_duplicates

    metrics = Finding(
        severity=Severity.HIGH, category="templates",
        title="Prometheus metrics exposed", description="d",
        url="http://127.0.0.1:9/metrics", confidence="VERIFIED")
    bfla = Finding(
        severity=Severity.CRITICAL, category="bfla",
        title="Broken Function Level Authorization (BFLA): /metrics Accessible Without Auth",
        description="d", url="http://127.0.0.1:9/metrics", confidence="VERIFIED")
    real_bfla = Finding(
        severity=Severity.CRITICAL, category="bfla",
        title="Broken Function Level Authorization (BFLA): /api/admin/users Accessible Without Auth",
        description="d", url="http://127.0.0.1:9/api/admin/users",
        confidence="VERIFIED")
    srs = [ScanResult(scanner_name="templates", findings=[metrics]),
           ScanResult(scanner_name="bola", findings=[bfla, real_bfla])]
    removed = deduplicate_bfla_exposure_duplicates(srs)
    assert removed == 1
    remaining = [f for sr in srs for f in sr.findings]
    assert metrics in remaining and real_bfla in remaining and bfla not in remaining


# ---------------------------------------------------------------------------
# 6. Header/cookie noise dedup + framework cookie rules
# ---------------------------------------------------------------------------

def test_django_csrf_cookie_httponly_by_design_not_flagged(server):
    report = RipReport(url=server, files=[FileResult(
        url=server + "/login/", status=200, local_path="x.html",
        response_headers={"Set-Cookie":
                          "csrftoken=abc123; Path=/; SameSite=Lax"})])
    result = CookieScanner(report, _settings(server)).scan()
    titles = [f.title for f in result.findings]
    assert not any("csrftoken" in t and "HttpOnly" in t for t in titles)
    # Secure flag is still a real observation for the same cookie.
    assert any("csrftoken" in t and "Secure" in t for t in titles)


def test_header_cookie_noise_collapses_per_origin_across_urls():
    def mk(cat, title, url, meta=None):
        return Finding(severity=Severity.MEDIUM, category=cat, title=title,
                       description="d", url=url, metadata=meta or {})

    base = "http://127.0.0.1:9"
    findings = []
    for path in ("/a", "/b", "/c"):
        findings.append(mk("headers", "Missing: Content-Security-Policy", base + path))
        findings.append(mk("cookies", "Cookie 'sessionid' missing HttpOnly flag",
                           base + path))
        findings.append(mk("jwt", "JWT Missing Expiry (exp)", base + path,
                           {"token_fingerprint": "fp1"}))
        findings.append(mk("cors", f"CORS wildcard (*) allows any origin: {path}",
                           base + path))
        findings.append(mk("cors", "CORS allows null Origin", base + path))
    # A different origin keeps its own copy.
    findings.append(mk("headers", "Missing: Content-Security-Policy",
                       "http://127.0.0.1:10/a"))
    srs = [ScanResult(scanner_name="x", findings=findings)]
    collapse_systemic_scan_results(srs)
    remaining = srs[0].findings
    titles = [f.title for f in remaining]
    assert titles.count("Missing: Content-Security-Policy") == 2  # one per origin
    assert sum("missing HttpOnly" in t for t in titles) == 1
    assert titles.count("JWT Missing Expiry (exp)") == 1
    assert sum(t.startswith("CORS wildcard") for t in titles) == 1
    assert titles.count("CORS allows null Origin") == 1
    collapsed = [f for f in remaining
                 if f.title == "JWT Missing Expiry (exp)"][0]
    assert collapsed.metadata.get("affected_count") == 3
