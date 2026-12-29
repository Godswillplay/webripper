"""Targeted Pass 1 Domain A regression tests covering all core fixes."""

import asyncio
import http.server
import json
import os
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# 1. app/main.py — excepthook
# ---------------------------------------------------------------------------

def test_main_excepthook_logs_real_traceback(tmp_path, monkeypatch):
    from app.main import _install_excepthook

    monkeypatch.chdir(tmp_path)
    orig_hook = sys.excepthook
    try:
        _install_excepthook()
        try:
            raise ValueError("boom_test_crash")
        except ValueError:
            exc_type, exc_val, exc_tb = sys.exc_info()
        with patch("sys.__excepthook__"):
            sys.excepthook(exc_type, exc_val, exc_tb)
    finally:
        sys.excepthook = orig_hook

    log_file = tmp_path / "webripper_crash.log"
    assert log_file.is_file()
    content = log_file.read_text(encoding="utf-8")
    assert "NoneType: None" not in content
    assert "ValueError: boom_test_crash" in content
    assert "test_main_excepthook_logs_real_traceback" in content


# ---------------------------------------------------------------------------
# 2. app/models.py
# ---------------------------------------------------------------------------

def test_models_rip_report_to_dict_and_finding_confidence_none():
    from app.models import Finding, RipReport, Severity

    rr = RipReport(
        url="https://example.com",
        pages_crawled=1,
        pages=["https://example.com/"],
        errors=["sample error"],
        unreachable=False,
    )
    d = rr.to_dict()
    assert d["pages"] == ["https://example.com/"]
    assert d["errors"] == ["sample error"]
    assert d["unreachable"] is False

    f = Finding(
        severity=Severity.INFO,
        category="test",
        title="Title",
        description="Desc",
        confidence=None,  # type: ignore[arg-type]
    )
    assert f.confidence == "POSSIBLE"
    f.confidence = None  # type: ignore[assignment]
    assert f.confidence == "POSSIBLE"


# ---------------------------------------------------------------------------
# 3. app/dependencies.py
# ---------------------------------------------------------------------------

def test_dependencies_browser_manager_empty_dir_and_headless_shell(tmp_path, monkeypatch):
    from app.dependencies import BrowserManager

    managed = tmp_path / "WebRipper" / "browsers"
    managed.mkdir(parents=True)
    monkeypatch.setattr(BrowserManager, "BROWSER_DIR", managed)
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)

    mgr = BrowserManager()
    assert "PLAYWRIGHT_BROWSERS_PATH" not in os.environ
    assert mgr.get_browser_env() == {}

    exe_name = (
        "chrome-headless-shell.exe"
        if sys.platform == "win32"
        else "chrome-headless-shell"
    )
    shell_exe = managed / "chromium_headless_shell-1161" / "chrome-headless-shell-win64" / exe_name
    shell_exe.parent.mkdir(parents=True)
    shell_exe.write_bytes(b"stub")

    mgr2 = BrowserManager()
    found = mgr2.get_browser_path()
    assert found == shell_exe
    assert os.environ.get("PLAYWRIGHT_BROWSERS_PATH") == str(managed)
    assert mgr2.get_browser_env() == {"PLAYWRIGHT_BROWSERS_PATH": str(managed)}


# ---------------------------------------------------------------------------
# 4. app/cli.py
# ---------------------------------------------------------------------------

def test_cli_subcommands_watch_and_intel_dispatch(tmp_path, monkeypatch):
    from app.cli import run_cli
    from app.intelligence.feedback import FeedbackDB
    from app.models import Finding, Severity

    with patch("app.watch.engine.run_watch_cli", return_value=0) as mock_watch:
        rc = run_cli(["watch", "--config", "targets.json"])
        assert rc == 0
        mock_watch.assert_called_once_with(["--config", "targets.json"])

    with patch("app.watch.engine.run_watch_cli", return_value=0) as mock_watch2:
        rc = run_cli(["https://example.com", "--watch", "--profile", "quick", "-q"])
        assert rc == 0
        called = mock_watch2.call_args[0][0]
        assert "https://example.com" in called
        assert "--profile" in called and "quick" in called
        assert "--quiet" in called

    with patch("app.intelligence.updater.update_intel", return_value={"version": "5.0.1"}) as mock_upd:
        assert run_cli(["--intel-update"]) == 0
        assert run_cli(["intel", "update"]) == 0
        assert mock_upd.call_count >= 2

    db_path = tmp_path / "feedback.db"
    monkeypatch.setenv("WEBRIPPER_FEEDBACK_DB", str(db_path))
    assert run_cli(["intel", "dismiss", "Missing CSP", "--target", "example.com"]) == 0
    assert run_cli(["--dismiss", "Missing HSTS"]) == 0
    assert run_cli(["intel", "feedback-stats"]) == 0

    db = FeedbackDB(db_path=db_path)
    f_csp = Finding(
        severity=Severity.MEDIUM,
        category="headers",
        title="Missing CSP",
        description="No CSP",
        url="https://example.com/",
    )
    assert db.is_dismissed(f_csp) is True


def test_cli_handle_diff_recon_report_scans_schema_and_url_keying(tmp_path):
    from app.cli import _handle_diff
    from app.models import Finding, ReconReport, ScanResult, Severity

    baseline_path = tmp_path / "recon_report.json"
    baseline_report = ReconReport(
        url="https://example.com",
        scan_results=[
            ScanResult(
                scanner_name="vulns",
                findings=[
                    Finding(
                        severity=Severity.HIGH,
                        category="vulns",
                        title="Reflected XSS",
                        description="XSS on /a",
                        url="https://example.com/a",
                        metadata={"parameter": "q"},
                    ),
                ],
            )
        ],
    )
    baseline_path.write_text(baseline_report.to_json(), encoding="utf-8")

    curr = [
        Finding(
            severity=Severity.HIGH,
            category="vulns",
            title="Reflected XSS",
            description="XSS on /a",
            url="https://example.com/a",
            metadata={"parameter": "q"},
        ),
        Finding(
            severity=Severity.HIGH,
            category="vulns",
            title="Reflected XSS",
            description="XSS on /b",
            url="https://example.com/b",
            metadata={"parameter": "q"},
        ),
    ]
    diff = _handle_diff(curr, str(baseline_path), str(tmp_path), quiet=True)
    assert diff["summary"]["persisting"] == 1
    assert diff["summary"]["new"] == 1
    assert diff["summary"]["resolved"] == 0


def test_cli_output_dir_no_crash_and_json_preserves_url_and_recon_report(tmp_path):
    from app.cli import run_cli
    from app.models import Finding, ReconReport, RipReport, ScanResult, Severity
    from app.report import save_report

    out_dir = tmp_path / "scan_out"
    sample_report = ReconReport(
        url="http://127.0.0.1:8080",
        start_time="2026-11-26T00:00:00",
        end_time="2026-11-26T00:00:01",
        rip_report=RipReport(url="http://127.0.0.1:8080", pages_crawled=1),
        scan_results=[
            ScanResult(
                scanner_name="headers",
                findings=[
                    Finding(
                        severity=Severity.LOW,
                        category="headers",
                        title="Missing X-Frame-Options",
                        description="Header missing",
                        url="http://127.0.0.1:8080/login",
                        file_path="index.html",
                    )
                ],
            )
        ],
    )

    def fake_run(worker_self):
        save_report(sample_report, worker_self.settings.output_dir)
        worker_self.report = sample_report

    with patch("app.worker.RipperWorker.run", fake_run):
        rc = run_cli(["http://127.0.0.1:8080", "-o", str(out_dir), "-q"])
        assert rc == 0

    assert (out_dir / "recon_report.html").is_file()
    saved_recon = json.loads((out_dir / "recon_report.json").read_text(encoding="utf-8"))
    assert "scans" in saved_recon  # Not clobbered by flat CLI schema

    explicit_json = tmp_path / "flat.json"
    with patch("app.worker.RipperWorker.run", fake_run):
        rc2 = run_cli(["http://127.0.0.1:8080", "--out-dir", str(out_dir), "--json", str(explicit_json), "-q"])
        assert rc2 == 0
    flat_data = json.loads(explicit_json.read_text(encoding="utf-8"))
    assert flat_data["findings"][0]["url"] == "http://127.0.0.1:8080/login"
    assert flat_data["findings"][0]["file_path"] == "index.html"


def test_cli_new_flags_wired_to_settings_and_ansi_isatty(tmp_path, monkeypatch):
    from app.cli import _color, build_parser, _scan_target
    from app.models import ReconReport, RipReport

    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert _color("hello", "91") == "hello"
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert _color("hello", "91") == "\033[91mhello\033[0m"

    stream_file = tmp_path / "nested" / "dir" / "events.ndjson"
    opts = build_parser().parse_args([
        "https://example.com",
        "--proxy", "http://127.0.0.1:8080",
        "--user-agent", "Mozilla/5.0 Firefox/126.0",
        "--no-zap",
        "--enable-ai",
        "--ai-model", "qwen2.5:7b",
        "--ai-endpoint", "http://127.0.0.1:11435",
        "--workers", "6",
        "--max-files", "42",
        "--robots",
        "--no-dynamic",
        "--include-external",
        "--wordlist", "custom.txt",
        "--tool-timeout", "90",
        "--identity-a-tenant-marker", "tenantA",
        "--identity-b-tenant-marker", "tenantB",
        "--custom-cookies", "theme=dark",
        "--feedback-profile", "bounty",
        "--stream-file", str(stream_file),
        "--out-dir", str(tmp_path / "out"),
        "-q",
    ])

    captured_settings = {}
    mock_worker = MagicMock()
    mock_worker.report = ReconReport(url="https://example.com", rip_report=RipReport(url="https://example.com"))

    def make_worker(settings):
        captured_settings["s"] = settings
        return mock_worker

    with patch("app.worker.RipperWorker", make_worker):
        rc = _scan_target("https://example.com", opts)
    assert rc == 0
    s = captured_settings["s"]
    assert s.proxy == "http://127.0.0.1:8080"
    assert s.user_agent == "Mozilla/5.0 Firefox/126.0"
    assert s.enable_zap is False
    assert s.enable_ai is True
    assert s.ai_model == "qwen2.5:7b"
    assert s.ai_endpoint == "http://127.0.0.1:11435"
    assert s.workers == 6
    assert s.max_files == 42
    assert s.respect_robots is True
    assert s.dynamic_capture is False
    assert s.include_external is True
    assert s.same_origin_only is False
    assert s.wordlist_path == "custom.txt"
    assert s.tool_timeout == 90
    assert s.identity_a_tenant_marker == "tenantA"
    assert s.identity_b_tenant_marker == "tenantB"
    assert s.custom_cookies == "theme=dark"
    assert s.feedback_profile == "bounty"
    assert stream_file.is_file()


# ---------------------------------------------------------------------------
# 5. app/ripper.py
# ---------------------------------------------------------------------------

def test_ripper_url_normalization_and_double_slash():
    from app.ripper import _normalize_url

    assert _normalize_url("//api/v1/users", "https://example.com") == "https://example.com/api/v1/users"
    assert _normalize_url("https://example.com//api/v1/users", "https://example.com") == "https://example.com/api/v1/users"
    assert _normalize_url("//cdn.example.com/app.js", "https://example.com") == "https://cdn.example.com/app.js"


def test_ripper_cookie_parsing_and_playwright_ip_cookies(tmp_path):
    from app.models import RipperSettings
    from app.ripper import WebRipper

    ripper = WebRipper(
        RipperSettings(
            url="http://127.0.0.1:8000",
            output_dir=str(tmp_path),
            custom_cookies='Cookie: prefs={"a":1}; session=xyz',
            auth_cookie="auth=token123",
            custom_headers={"cookie": "existing=1", "X-Test": "1"},
        ),
        progress_callback=lambda e: None,
    )
    pairs = ripper._parse_cookie_header('Cookie: prefs={"a":1}; session=xyz')
    names = [p[0] for p in pairs]
    assert "prefs" in names and "session" in names

    merged = ripper._merge_auth_headers({"cookie": "existing=1"})
    assert "cookie" not in merged
    assert "existing=1" in merged["Cookie"]
    assert "auth=token123" in merged["Cookie"]

    added = []
    class FakeCtx:
        async def add_cookies(self, cookies):
            added.extend(cookies)

    asyncio.run(ripper._inject_playwright_cookies(FakeCtx()))
    assert len(added) >= 2
    for c in added:
        assert "url" in c
        assert "path" not in c


def test_ripper_http_403_and_429_semantic_exit_codes(tmp_path):
    from app.cli import run_cli

    status_to_serve = {"code": 403}

    class StatusHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.send_response(status_to_serve["code"])
            self.send_header("Content-Type", "text/html")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"Blocked")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StatusHandler)
    host, port = server.server_address
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://{host}:{port}/"
        with patch("app.ripper.WebRipper._launch_browser", side_effect=RuntimeError("no browser")):
            status_to_serve["code"] = 403
            rc_403 = run_cli([url, "--profile", "quick", "--no-dynamic", "--out-dir", str(tmp_path / "o403"), "-q"])
            assert rc_403 == 5

            status_to_serve["code"] = 429
            rc_429 = run_cli([url, "--profile", "quick", "--no-dynamic", "--out-dir", str(tmp_path / "o429"), "-q"])
            assert rc_429 == 4
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_ripper_recursive_crawl_concurrency_max_files_and_collision(tmp_path):
    from app.models import RipperSettings
    from app.ripper import WebRipper

    active_requests = 0
    max_concurrent = 0
    req_lock = threading.Lock()

    class SlowHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            nonlocal active_requests, max_concurrent
            if self.path != "/":
                with req_lock:
                    active_requests += 1
                    max_concurrent = max(max_concurrent, active_requests)
                time.sleep(0.15)
                with req_lock:
                    active_requests -= 1

            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.path == "/":
                body = (
                    "<a href='/p1'>1</a><a href='/p2'>2</a><a href='/p3'>3</a>"
                    "<a href='/p4'>4</a><a href='/a'>a</a><a href='/a/b'>ab</a>"
                )
            else:
                body = f"<html><body>Page {self.path}</body></html>"
            self.wfile.write(body.encode("utf-8"))

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    host, port = server.server_address
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://{host}:{port}/"
        # 1. Concurrency + max_files check
        s1 = RipperSettings(
            url=url,
            output_dir=str(tmp_path / "c1"),
            depth=2,
            workers=4,
            max_files=3,
            dynamic_capture=False,
        )
        r1 = asyncio.run(WebRipper(s1, lambda e: None).run())
        assert r1.pages_crawled <= 3
        assert max_concurrent >= 2

        # 2. File/directory collision (/a and /a/b)
        s2 = RipperSettings(
            url=url,
            output_dir=str(tmp_path / "c2"),
            depth=2,
            workers=2,
            max_files=20,
            dynamic_capture=False,
        )
        r2 = asyncio.run(WebRipper(s2, lambda e: None).run())
        for fr in r2.files:
            if fr.status == 200 and fr.local_path:
                assert os.path.isfile(fr.local_path), f"Missing recorded local_path: {fr.local_path}"
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 6. app/worker.py
# ---------------------------------------------------------------------------

def test_worker_event_loop_restore_and_aliases_and_multitarget(tmp_path):
    from app.models import RipperSettings, RipReport
    from app.worker import RipperWorker

    # Ensure prior loop is restored rather than leaving a closed loop
    prev = asyncio.new_event_loop()
    asyncio.set_event_loop(prev)
    try:
        settings = RipperSettings(
            url="http://127.0.0.1:59997/",
            multi_targets=["http://127.0.0.1:59998/"],
            output_dir=str(tmp_path / "w"),
            profile="quick",
            dynamic_capture=False,
            use_external_tools=False,
        )
        with patch("app.worker.WebRipper.run", side_effect=[
            RipReport(url="http://127.0.0.1:59997/", unreachable=True, errors=["down"]),
            RipReport(url="http://127.0.0.1:59998/", pages_crawled=1, total_downloaded=1),
        ]):
            w = RipperWorker(settings)
            w.run()

        assert w.report is not None
        assert w.report.unreachable is False
        assert (tmp_path / "w" / "recon_report.html").is_file()
        assert asyncio.get_event_loop() is prev
        assert not prev.is_closed()
    finally:
        asyncio.set_event_loop(None)
        prev.close()


def test_worker_active_scanners_aliases(tmp_path):
    from app.models import ReconReport, RipperSettings, RipReport, ScanResult
    from app.worker import RipperWorker

    settings = RipperSettings(
        url="https://example.com",
        output_dir=str(tmp_path / "sc"),
        profile="standard",
        active_scanners=["llm", "mcp", "ports"],
    )
    w = RipperWorker(settings)
    recon = ReconReport(url="https://example.com")
    rip_rep = RipReport(url="https://example.com")

    ran = []

    class FakeScanner:
        def __init__(self, name):
            self.name = name
        def scan(self):
            ran.append(self.name)
            return ScanResult(scanner_name=self.name)

    with patch("app.scanners.llmapp.LLMAppScanner", lambda *a, **k: FakeScanner("llmapp")), \
         patch("app.scanners.mcptarget.MCPTargetScanner", lambda *a, **k: FakeScanner("mcptarget")), \
         patch("app.scanners.portscan.PortScanner", lambda *a, **k: FakeScanner("portscan")):
        w._run_scanners(recon, rip_rep, settings)

    assert set(ran) == {"llmapp", "mcptarget", "portscan"}


# ---------------------------------------------------------------------------
# 7. app/stealth.py, app/correlator.py, app/cvss.py, app/history.py, app/report.py
# ---------------------------------------------------------------------------

def test_stealth_fixes():
    from app.stealth import AutoThrottle, NetworkRecorder, generate_browser_headers

    t = AutoThrottle(start_delay=0.05, block_backoff=False)
    delay = t.record_response("example.com", 0.05, 429)
    assert delay < 1.0

    ff = generate_browser_headers("Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0")
    assert "Sec-Ch-Ua" not in ff

    nr = NetworkRecorder()
    nr.record_response("https://example.com/api/[v1]", "GET", 200, "fetch")
    hits = nr.search("[v1")
    assert len(hits) == 1


def test_correlator_graphql_confidence_and_self_links():
    from app.correlator import correlate
    from app.models import Finding, ReconReport, Severity

    assert correlate(ReconReport(url="https://example.com", scan_results=[])) == []

    findings = [
        Finding(
            severity=Severity.MEDIUM,
            category="graphql",
            title="GraphQL Introspection Enabled",
            description="Introspection active",
            url="https://example.com/graphql",
        ),
        Finding(
            severity=Severity.HIGH,
            category="vulns",
            title="Reflected XSS",
            description="XSS candidate",
            confidence="POSSIBLE",
            url="https://example.com/search",
        ),
    ]
    chains = correlate(findings)
    gql_chain = next(c for c in chains if "GraphQL" in c.name)
    assert gql_chain.steps[0].finding is not gql_chain.steps[1].finding
    assert "https://target/" not in gql_chain.steps[0].command

    xss_chain = next(c for c in chains if "XSS" in c.name)
    assert not xss_chain.steps[0].description.startswith("Verified XSS")


def test_cvss_metadata_cwes_partial_vector_and_score_all():
    from app.cvss import CVSSScore, score_all, score_finding
    from app.models import Finding, Severity

    f_meta = Finding(
        severity=Severity.MEDIUM,
        category="cves",
        title="CVE-2024-0001",
        description="Vuln",
        metadata={"cvss_score": 9.1, "cwe": "CWE-1395"},
    )
    assert score_finding(f_meta).score == 9.1

    for cwe in ("CWE-1395", "CWE-639", "CWE-285", "CWE-918", "CWE-601"):
        f_cwe = Finding(severity=Severity.INFO, category="test", title="T", description="D", metadata={"cwe": cwe})
        assert score_finding(f_cwe).score > 0.0

    partial = CVSSScore.from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N")
    assert partial.impact > 0.0 and partial.exploitability > 0.0

    dups = [
        Finding(severity=Severity.HIGH, category="vulns", title="XSS", description="d1", url="https://a/1"),
        Finding(severity=Severity.HIGH, category="vulns", title="XSS", description="d2", url="https://a/2"),
    ]
    scored = score_all(dups)
    assert len(scored) == 2


def test_history_ipv6_proof_preservation_and_no_full_scan_on_missing(tmp_path, monkeypatch):
    from app import history
    from app.models import Confidence, Finding, Severity

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    f = Finding(
        severity=Severity.CRITICAL,
        category="sqli",
        title="SQLi",
        description="Desc",
        url="http://[::1]:8000/items",
        file_path="items.py",
        line_number=42,
        confidence=Confidence.VERIFIED,
        metadata={
            "proof": {"validator": "SQLiValidator", "observed_delta": "syntax error"},
            "grouped_locations": [{"url": "http://[::1]:8000/items"}],
            "duplicate_risk": {"risk_level": "LOW"},
        },
    )
    saved_path = history.save_scan([f], "http://[::1]:8000")
    assert os.path.isfile(saved_path)
    assert ":" not in os.path.basename(saved_path)

    loaded = history.load_scan(saved_path)
    assert len(loaded) == 1
    assert loaded[0]["metadata"]["proof"]["validator"] == "SQLiValidator"
    assert loaded[0]["file_path"] == "items.py"
    assert loaded[0]["line_number"] == 42

    # Missing domain query should not fall back to json.load on tracked files
    with patch("json.load", side_effect=AssertionError("Should not scan JSON files")) as _:
        assert history.list_scans(domain="nonexistent-domain-xyz.invalid") == []


def test_report_zap_none_metadata_dedup_badges_and_d3_fallback():
    from app.models import Finding, ReconReport, ScanResult, Severity, ToolStatus
    from app.report import generate_html_report

    rep = ReconReport(
        url="https://example.com",
        tool_status=[ToolStatus(name="nmap", installed=False, path=None)],  # type: ignore[arg-type]
        scan_results=[
            ScanResult(
                scanner_name="zap",
                findings=[
                    Finding(
                        severity=Severity.MEDIUM,
                        category="zap",
                        title="X-Content-Type-Options Header Missing",
                        description=None,  # type: ignore[arg-type]
                        evidence=None,     # type: ignore[arg-type]
                        metadata={
                            "exploit": None,
                            "impact": None,
                            "cluster_size": 3,
                            "grouped_locations": [{"url": "/a"}, {"url": "/b"}, {"url": "/c"}],
                            "duplicate_risk": {"risk_level": "HIGH"},
                            "submission_ready": True,
                        },
                    )
                ],
            ),
            ScanResult(
                scanner_name="paths",
                findings=[
                    Finding(
                        severity=Severity.LOW,
                        category="paths",
                        title="/robots.txt",
                        description="Found",
                        url="https://example.com/robots.txt",
                        metadata={"content_length": "1024"},
                    )
                ],
            ),
        ],
    )
    html = generate_html_report(rep)
    assert "href='#zap'" in html
    assert 'id="zap"' in html
    assert "X-Content-Type-Options Header Missing" in html
    assert "Grouped (3)" in html
    assert "Dup Risk: HIGH" in html
    assert "Submission Ready" in html
    assert "1.0 KB" in html
    assert "typeof d3 === 'undefined'" in html
