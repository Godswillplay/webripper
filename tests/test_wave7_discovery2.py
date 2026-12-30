"""Wave7 discovery round 2: synthetic local fixtures only (clean-room).

Models the five remaining benchmark failure shapes without copying any
target code: a parenthesized LIKE search whose SQL errors are masked
behind a generic 500, JS lab forms built by a generic external
lab-manager script + inline handlers, an SPA whose routes live in a
>1MB bundle + lazy chunk, a clean-401 seeded endpoint, and per-URL
seeded rescans repeating origin-passive work. All servers bind
127.0.0.1 on ephemeral ports.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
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
# Synthetic fixture server
# ---------------------------------------------------------------------------

LAB_HTML = """<html><head><script src="/static/lab_manager.js"></script></head>
<body>
<input id="query"><input id="q">
<button onclick="submitLab('/lab/sql/run/', {query: document.getElementById('query').value})">Run</button>
<button onclick="fetch('/lab/echo?q=' + encodeURIComponent(document.getElementById('q').value))">Echo</button>
<button data-endpoint="/lab/cmd/run/" data-params="cmd" onclick="runDataLab(this)">Cmd</button>
<script src="https://evil.example.net/steal.js"></script>
</body></html>"""

LAB_MANAGER_JS = """
function submitLab(url, data) {
  return fetch(url, {method: 'POST',
    headers: {'Content-Type': 'application/json',
              'X-CSRFToken': getCookie('csrftoken')},
    body: JSON.stringify(data)});
}
const postForm = (endpoint, payload) => $.ajax({
  url: endpoint, type: 'POST', data: payload});
function runDataLab(el) {
  return fetch(el.dataset.endpoint, {method: 'POST',
    body: new URLSearchParams({cmd: document.getElementById('cmd').value})});
}
"""

SPA_INDEX = """<html><head><title>spa</title>
<script type="module" src="/main.abc123.js"></script>
<link rel="modulepreload" href="/chunk-xyz.js">
</head><body><app-root></app-root></body></html>"""

# Routes sit past the 1MB mark, as in real framework bundles.
SPA_BUNDLE = ("/*pad*/\n" + "var pad=0;\n" * 100_000 + """
async function load(term, basketId) {
  const a = this.http.get('/rest/products/search?q=' + encodeURIComponent(term));
  const b = await fetch(`/rest/basket/${basketId}`);
  const lazy = await import('./chunk-xyz.js');
  return [a, b, lazy];
}
""")

SPA_CHUNK = """
export async function run(cmdVal) {
  return fetch('/api/lab/run', {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({cmd: cmdVal})});
}
"""


def _db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE widgets (name TEXT, description TEXT, "
                 "price INTEGER, deleted INTEGER)")
    conn.execute("INSERT INTO widgets VALUES "
                 "('apple pie', 'tasty apple dessert', 3, NULL), "
                 "('banana bread', 'yellow loaf', 4, NULL), "
                 "('cherry tart', 'red fruit', 5, 1)")
    conn.commit()
    return conn


class _Handler(BaseHTTPRequestHandler):
    conn = None
    db_lock = threading.Lock()
    hits = None  # dict path -> count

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
        with self.db_lock:
            return self._do_GET()

    def _do_GET(self):
        p = urlparse(self.path)
        if self.hits is not None:
            self.hits[p.path] = self.hits.get(p.path, 0) + 1
        if p.path == "/":
            return self._send(200, SPA_INDEX, "text/html")
        if p.path == "/main.abc123.js":
            return self._send(200, SPA_BUNDLE, "text/javascript")
        if p.path == "/chunk-xyz.js":
            return self._send(200, SPA_CHUNK, "text/javascript")
        if p.path == "/lab/sql/":
            return self._send(200, LAB_HTML, "text/html")
        if p.path == "/static/lab_manager.js":
            return self._send(200, LAB_MANAGER_JS, "text/javascript")
        if p.path == "/me":
            return self._send(401, json.dumps({"error": "unauthorized"}),
                              extra={"WWW-Authenticate": "Bearer"})
        if p.path == "/forbidden-api":
            return self._send(403, json.dumps({"error": "forbidden"}))
        if p.path in ("/rest/widgets/search", "/rest/widgets/search-safe",
                      "/rest/widgets/search-quotereject",
                      "/rest/widgets/search-unionleak"):
            q = parse_qs(p.query).get("q", [""])[0]
            if p.path.endswith("-quotereject") and "'" in q:
                # Input validator crashes on ANY quote (incl. escaped):
                # the negative controls must suppress a SQLi claim.
                return self._send(500, json.dumps({"error": "internal"}))
            try:
                if p.path.endswith(("-safe", "-quotereject")):
                    rows = self.conn.execute(
                        "SELECT name, price FROM widgets WHERE "
                        "((name LIKE ? OR description LIKE ?) "
                        "AND deleted IS NULL)",
                        (f"%{q}%", f"%{q}%")).fetchall()
                else:
                    rows = self.conn.execute(
                        "SELECT name, description, price FROM widgets WHERE "
                        f"((name LIKE '%{q}%' OR description LIKE '%{q}%') "
                        "AND deleted IS NULL)").fetchall()
            except sqlite3.Error as exc:
                if p.path.endswith("-unionleak") and "UNION" in q.upper():
                    return self._send(500, json.dumps({"error": str(exc)}))
                # Masked error: generic 500, no SQL text leaks.
                return self._send(500, json.dumps({"error": "internal"}))
            return self._send(200, json.dumps({"data": rows}))
        return self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        return self._send(200, json.dumps({"ok": True}))


@pytest.fixture()
def server():
    _Handler.conn = _db()
    _Handler.hits = {}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _settings(base, **kw):
    return RipperSettings(url=base, authorized=True, **kw)


def _endpoint_map(result):
    out = {}
    for f in result.findings:
        if f.category == "endpoints":
            out.setdefault(f.title, []).append(f)
    return out


def _recon_with_endpoints(server, specs):
    recon = ReconReport(url=server)
    findings = []
    for path, method, params, ctype in specs:
        findings.append(Finding(
            severity=Severity.INFO, category="endpoints", title=path,
            description="discovered", url=server + path,
            metadata={"method": method, "params": params,
                      "content_type": ctype, "full_url": server + path}))
    recon.scan_results.append(
        ScanResult(scanner_name="endpoints", findings=findings))
    return recon


# ---------------------------------------------------------------------------
# 1. LIKE-search SQLi: masked errors, parenthesized double-embed
# ---------------------------------------------------------------------------

def test_sqli_like_search_masked_error_status_oracle(server):
    recon = _recon_with_endpoints(server, [
        ("/rest/widgets/search?q=apple", "GET", ["q"], "query"),
    ])
    vuln = VulnScanner(RipReport(url=server), _settings(server))
    vuln._recon = recon
    result = vuln.scan()
    sqli = [f for f in result.findings if "sqli" in f.title.lower()]
    assert sqli, "masked-error LIKE search SQLi missed"
    assert all(f.confidence in ("LIKELY", "POSSIBLE") for f in sqli)


def test_sqli_like_search_validator_verifies_boolean(server):
    from app.validation.sqli import SQLiValidator

    finding = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="SQLi: q @ /rest/widgets/search", description="candidate",
        url=f"{server}/rest/widgets/search?q=apple", confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection (error-status differential)",
                  "parameter": "q", "method": "GET",
                  "content_type": "query", "original": "apple",
                  "payload": "'",
                  "all_params": {"q": "apple"}})
    out = SQLiValidator(settings=_settings(server)).validate(finding)
    assert out.confidence == "VERIFIED", out.metadata.get("validation_note")


def test_sqli_like_search_negative_controls(server):
    recon = _recon_with_endpoints(server, [
        ("/rest/widgets/search-safe?q=apple", "GET", ["q"], "query"),
        ("/rest/widgets/search-quotereject?q=apple", "GET", ["q"], "query"),
    ])
    vuln = VulnScanner(RipReport(url=server), _settings(server))
    vuln._recon = recon
    result = vuln.scan()
    sqli = [f for f in result.findings if "sqli" in f.title.lower()]
    assert sqli == [], [(f.title, f.url) for f in sqli]


def test_sqli_union_paren_close_payload_shape(server):
    """')) UNION ... must be among scanner/validator probes: plain
    ' UNION is a syntax error inside ((name LIKE '%...%') AND ...)."""
    from app.scanners.vulns import _SQLI_ERROR_PAYLOADS
    payloads = [p for p, _ in _SQLI_ERROR_PAYLOADS]
    assert any(p.startswith("')) UNION") for p in payloads), payloads

    recon = _recon_with_endpoints(server, [
        ("/rest/widgets/search-unionleak?q=apple", "GET", ["q"], "query"),
    ])
    vuln = VulnScanner(RipReport(url=server), _settings(server))
    vuln._recon = recon
    result = vuln.scan()
    sqli = [f for f in result.findings if "sqli" in f.title.lower()]
    assert sqli


# ---------------------------------------------------------------------------
# 2. JS lab forms: external lab-manager + inline handlers, cold
# ---------------------------------------------------------------------------

def test_lab_manager_and_inline_handlers_reach_vuln_targets(server, tmp_path):
    page = tmp_path / "lab.html"
    page.write_text(LAB_HTML)
    report = RipReport(url=server + "/lab/sql/", files=[FileResult(
        url=server + "/lab/sql/", status=200, local_path=str(page),
        content_type="text/html")])
    settings = _settings(server + "/lab/sql/")
    ep_result = EndpointScanner(
        report, settings, fetch_discovered=True).scan()
    eps = _endpoint_map(ep_result)

    # External script was fetched (bounded, same-origin only).
    assert _Handler.hits.get("/static/lab_manager.js", 0) >= 1

    # Wrapper call in onclick: method/encoding learned from the
    # generic lab-manager definition, params from the call site.
    assert "/lab/sql/run/" in eps, sorted(eps)
    run = [f for f in eps["/lab/sql/run/"]
           if f.metadata.get("method") == "POST"]
    assert run and "query" in (run[0].metadata.get("params") or [])
    assert run[0].metadata.get("content_type") == "json"

    # Direct fetch() inside an inline handler.
    assert any(t.startswith("/lab/echo") for t in eps), sorted(eps)
    echo = [f for t, fs in eps.items() if t.startswith("/lab/echo")
            for f in fs][0]
    assert "q" in (echo.metadata.get("params") or [])

    # data-endpoint/data-params element driven by a generic handler.
    assert "/lab/cmd/run/" in eps, sorted(eps)
    cmd = [f for f in eps["/lab/cmd/run/"]
           if f.metadata.get("method") == "POST"]
    assert cmd and "cmd" in (cmd[0].metadata.get("params") or [])

    # Cross-origin script never becomes an endpoint.
    assert not any("evil.example.net" in t for t in eps)

    recon = ReconReport(url=server)
    recon.scan_results.append(ep_result)
    vuln = VulnScanner(report, settings)
    vuln._recon = recon
    targets = {(t["base_url"].replace(server, ""), t["param"],
                t["method"], t["content_type"])
               for t in vuln._collect_targets()}
    assert ("/lab/sql/run/", "query", "POST", "json") in targets
    assert ("/lab/echo", "q", "GET", "query") in targets
    assert any(t[0] == "/lab/cmd/run/" and t[1] == "cmd"
               for t in targets)


def test_script_src_fetch_bounded(server, tmp_path):
    scripts = "".join(
        f'<script src="/static/lab_manager.js?v={i}"></script>'
        for i in range(30))
    page = tmp_path / "many.html"
    page.write_text(f"<html><head>{scripts}</head><body>x</body></html>")
    report = RipReport(url=server + "/", files=[FileResult(
        url=server + "/", status=200, local_path=str(page),
        content_type="text/html")])
    EndpointScanner(report, _settings(server),
                    fetch_discovered=True).scan()
    assert _Handler.hits.get("/static/lab_manager.js", 0) <= 12


# ---------------------------------------------------------------------------
# 3. SPA cold discovery: bundle + lazy chunk routes
# ---------------------------------------------------------------------------

def test_spa_bundle_routes_past_1mb_and_lazy_chunk(server, tmp_path):
    bundle = tmp_path / "main.abc123.js"
    bundle.write_text(SPA_BUNDLE)
    chunk = tmp_path / "chunk-xyz.js"
    chunk.write_text(SPA_CHUNK)
    report = RipReport(url=server, files=[
        FileResult(url=server + "/main.abc123.js", status=200,
                   local_path=str(bundle), content_type="text/javascript"),
        FileResult(url=server + "/chunk-xyz.js", status=200,
                   local_path=str(chunk), content_type="text/javascript"),
    ])
    eps = _endpoint_map(EndpointScanner(report, _settings(server)).scan())
    search = [f for t, fs in eps.items()
              if t.startswith("/rest/products/search") for f in fs]
    assert search and "q" in (search[0].metadata.get("params") or [])
    assert "/api/lab/run" in eps


def test_spa_cold_script_src_bundle_fetched_and_parsed(server, tmp_path):
    """Only the index page is in the surface (bundle dropped by crawl
    filtering): endpoint discovery fetches same-origin script bundles
    bounded and extracts their routes cold."""
    index = tmp_path / "index.html"
    index.write_text(SPA_INDEX)
    report = RipReport(url=server, files=[FileResult(
        url=server + "/", status=200, local_path=str(index),
        content_type="text/html")])
    eps = _endpoint_map(EndpointScanner(
        report, _settings(server), fetch_discovered=True).scan())
    assert _Handler.hits.get("/main.abc123.js", 0) >= 1
    assert any(t.startswith("/rest/products/search") for t in eps), \
        sorted(eps)


def test_spa_cold_ripper_downloads_bundle_and_chunk(server, tmp_path):
    from app.ripper import WebRipper

    settings = _settings(server + "/", output_dir=str(tmp_path / "out"),
                         depth=1, dynamic_capture=False)
    ripper = WebRipper(settings, lambda e: None)
    report = asyncio.run(ripper.run())
    urls = {f.url for f in report.files}
    assert server + "/main.abc123.js" in urls, urls
    assert server + "/chunk-xyz.js" in urls, urls
    eps = _endpoint_map(EndpointScanner(report, settings).scan())
    assert any(t.startswith("/rest/products/search") for t in eps)
    assert "/api/lab/run" in eps


# ---------------------------------------------------------------------------
# 4. 401/403 = reachable
# ---------------------------------------------------------------------------

def test_ripper_401_and_api_403_are_reachable(server, tmp_path):
    from app.ripper import WebRipper

    for path, status in (("/me", 401), ("/forbidden-api", 403)):
        settings = _settings(server + path,
                             output_dir=str(tmp_path / f"out{status}"),
                             depth=1, dynamic_capture=False)
        ripper = WebRipper(settings, lambda e: None)
        report = asyncio.run(ripper.run())
        assert report.unreachable is False, path
        assert report.pages_crawled >= 1, path
        assert any(f.status == status for f in report.files), \
            [(f.url, f.status) for f in report.files]


# ---------------------------------------------------------------------------
# 5. Seeded per-URL rescan: skip repeat origin-passive work, measured
# ---------------------------------------------------------------------------

def test_seeded_urls_skip_repeat_origin_passive_scanners(server, tmp_path):
    """Measured: 3 seeded same-origin URLs, origin-passive scanners
    (headers/cookies/tls/waf/paths/templates) run once, per-target
    endpoints/vulns run 3x (incl. the clean-401 /me target)."""
    from app.worker import RipperWorker

    index = tmp_path / "index.html"
    index.write_text(SPA_INDEX)
    settings = _settings(
        server + "/",
        output_dir=str(tmp_path / "out"),
        profile="standard", depth=1, dynamic_capture=False,
        use_external_tools=False, enable_zap=False,
        active_scanners=["headers", "cookies", "tls", "waf", "paths",
                         "templates", "endpoints", "vulns"],
        template_corpus=True, template_budget=20, timeout=5,
    )
    worker = RipperWorker(settings)
    worker._shared_origin_dedup = True  # set by run() in --urls mode
    recon = ReconReport(url=server + "/")
    start = time.time()
    for path in ("/", "/lab/sql/", "/me"):
        cfg = _settings(
            server + path,
            output_dir=str(tmp_path / "out"),
            profile="standard", depth=1, dynamic_capture=False,
            use_external_tools=False, enable_zap=False,
            active_scanners=settings.active_scanners,
            template_corpus=True, template_budget=20, timeout=5,
        )
        rip = RipReport(
            url=server + path, pages_crawled=1, pages=[server + path],
            files=[FileResult(url=server + path, status=200,
                              local_path=str(index),
                              content_type="text/html",
                              response_headers={})])
        worker._run_scanners(recon, rip, cfg)
    elapsed = time.time() - start
    names = [sr.scanner_name for sr in recon.scan_results]
    for once in ("headers", "cookies", "tls", "waf", "paths", "templates"):
        assert names.count(once) == 1, (once, names)
    assert names.count("endpoints") == 3, names
    assert names.count("vulns") == 3, names
    skipped = worker._origin_passive_skipped
    # paths/templates: root run covers origin; both seeded repeats skip.
    assert skipped.get("headers") == 2, skipped
    assert skipped.get("paths") == 2, skipped
    assert skipped.get("templates") == 2, skipped
    print(f"\nseeded 3-target scanner pass: {elapsed:.1f}s, "
          f"passive skips={skipped}, server hits={sum(_Handler.hits.values())}")


def test_worker_run_enables_shared_origin_dedup_for_urls_mode(tmp_path):
    from unittest.mock import patch

    from app.worker import RipperWorker

    settings = _settings(
        "http://127.0.0.1:9/",
        output_dir=str(tmp_path),
        multi_targets=["http://127.0.0.1:9/a", "http://127.0.0.1:9/b"],
        use_external_tools=False, enable_zap=False,
        scan_secrets=False, scan_headers=False, scan_tech=False,
        scan_endpoints=False, scan_paths=False, scan_cors=False,
        scan_javascript=False, scan_client_discovery=False,
        scan_forms=False, scan_tls=False, scan_cookies=False,
        scan_subdomains=False, scan_ports=False, scan_waf=False,
        scan_dns=False, scan_emails=False, scan_screenshots=False,
        scan_github_dork=False, scan_vulns=False, scan_cves=False,
        scan_scenarios=False, scan_jwt=False, scan_oauth=False,
        scan_access=False,
    )
    worker = RipperWorker(settings)
    dummy = RipReport(url="http://127.0.0.1:9/", pages_crawled=1,
                      total_downloaded=1)
    with patch("app.ripper.WebRipper.run", return_value=dummy):
        worker.run()
    assert worker._shared_origin_dedup is True
