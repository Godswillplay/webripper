"""Pass 2 E2E integration tests for Core, CLI, Worker, Ripper, Stealth, Correlator, History & Report."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import sqlite3
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# 1. Ripper & Stealth: multi Set-Cookie, dedup, redirect params, --no-dynamic,
#    --robots in _deep_scan, custom WebRipper-* UA
# ---------------------------------------------------------------------------


def test_ripper_multi_set_cookie_no_duplicates_and_redirect_params(tmp_path):
    from app.models import RipperSettings
    from app.ripper import WebRipper
    from app.scanners.cookies import CookieScanner
    from app.scanners.forms import FormScanner
    from app.scanners.vulns import VulnScanner

    class MultiHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Set-Cookie", "session_id=weak11111111; Path=/")
                self.send_header("Set-Cookie", "auth_jwt=eyJhbGciOiJub25lIn0.e30.; HttpOnly; SameSite=Lax")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(
                    b"<html><body>"
                    b"<a href='/login'>Login</a>"
                    b"<a href='/redirect?next=/home'>Go Home</a>"
                    b"</body></html>"
                )
            elif self.path == "/login":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><form action='/login' method='POST'>"
                    b"<input name='username' type='text'/>"
                    b"<input name='password' type='password'/>"
                    b"</form></body></html>"
                )
            elif self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/home")
                self.send_header("Connection", "close")
                self.end_headers()
            elif self.path == "/home":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Home</h1></body></html>")
            else:
                self.send_response(404)
                self.send_header("Connection", "close")
                self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MultiHandler)
    host, port = server.server_address
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://{host}:{port}/"
        settings = RipperSettings(
            url=base,
            output_dir=str(tmp_path / "rip"),
            depth=2,
            workers=2,
            dynamic_capture=False,
        )
        rip_report = asyncio.run(WebRipper(settings, lambda e: None).run())

        # 1) Multi-value Set-Cookie preserved on root FileResult
        root_files = [f for f in rip_report.files if f.url.rstrip("/") == base.rstrip("/")]
        assert len(root_files) == 1
        sc_header = root_files[0].response_headers.get("Set-Cookie", "")
        assert "session_id=weak11111111" in sc_header
        assert "auth_jwt=" in sc_header

        # CookieScanner sees the first Set-Cookie (session_id missing HttpOnly/SameSite)
        cookie_res = CookieScanner(rip_report, settings).scan()
        cookie_titles = [f.title for f in cookie_res.findings]
        assert any("session_id" in title and "HttpOnly" in title for title in cookie_titles)

        # 2) No duplicate FileResult for /login even though <form action='/login'> is in _discovered
        login_files = [f for f in rip_report.files if f.url.endswith("/login") and f.status == 200]
        assert len(login_files) == 1

        # FormScanner emits no duplicate findings for /login
        form_res = FormScanner(rip_report, settings).scan()
        csrf_titles = [f for f in form_res.findings if "csrf" in f.title.lower() and "/login" in (f.url or "")]
        assert len(csrf_titles) == 1

        # 3) Pre-redirect parameterized URL /redirect?next=/home preserved for VulnScanner
        captured_urls = [r.get("url", "") for r in rip_report.captured_requests]
        assert any("/redirect?next=/home" in u for u in captured_urls)
        vuln_targets = VulnScanner(rip_report, settings)._collect_targets()
        assert any(vt["param"] == "next" and "/redirect" in vt["base_url"] for vt in vuln_targets)
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_ripper_no_dynamic_never_launches_playwright_on_403(tmp_path):
    from app.models import RipperSettings
    from app.ripper import WebRipper

    class ForbiddenHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"Access Denied")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ForbiddenHandler)
    host, port = server.server_address
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        settings = RipperSettings(
            url=f"http://{host}:{port}/",
            output_dir=str(tmp_path / "f403"),
            dynamic_capture=False,
        )
        ripper = WebRipper(settings, lambda e: None)
        with patch("playwright.async_api.async_playwright", side_effect=AssertionError("Playwright must not run")):
            report = asyncio.run(ripper.run())
        assert ripper._blocked_status == 403
        assert report.unreachable is False
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_ripper_robots_enforced_in_deep_scan_and_set_url(tmp_path):
    from app.models import RipperSettings
    from app.ripper import WebRipper

    requested_paths = []
    req_lock = threading.Lock()

    class RobotsHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            with req_lock:
                requested_paths.append(self.path)
            if self.path == "/robots.txt":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /secret/\n")
            elif self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(
                    b"<html><body>"
                    b"<script src='/secret/app.js'></script>"
                    b"<script src='/public/ok.js'></script>"
                    b"</body></html>"
                )
            elif self.path.endswith(".js"):
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"console.log('ok');")
            else:
                self.send_response(404)
                self.send_header("Connection", "close")
                self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RobotsHandler)
    host, port = server.server_address
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://{host}:{port}/"
        settings = RipperSettings(
            url=base,
            output_dir=str(tmp_path / "rob"),
            respect_robots=True,
            dynamic_capture=False,
        )
        ripper = WebRipper(settings, lambda e: None)
        asyncio.run(ripper.run())
        assert "/secret/app.js" not in requested_paths
        assert "/public/ok.js" in requested_paths
        assert ripper._robot_parser is not None
        assert ripper._robot_parser.url.endswith("/robots.txt")
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_custom_webripper_user_agent_preserved(tmp_path):
    from app.models import RipperSettings
    from app.ripper import WebRipper
    from app.stealth import generate_browser_headers

    custom_headers = generate_browser_headers("WebRipper-BugBounty-Handle")
    assert custom_headers["User-Agent"] == "WebRipper-BugBounty-Handle"
    assert "Sec-Ch-Ua" not in custom_headers

    from app import __version__
    default_headers = generate_browser_headers(f"WebRipper-Recon/{__version__.rsplit('.',1)[0]}")
    assert "Chrome/" in default_headers["User-Agent"]

    seen_uas = []

    class UAHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen_uas.append(self.headers.get("User-Agent", ""))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), UAHandler)
    host, port = server.server_address
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        settings = RipperSettings(
            url=f"http://{host}:{port}/",
            output_dir=str(tmp_path / "ua"),
            user_agent="WebRipper-BugBounty-Handle",
            dynamic_capture=False,
        )
        asyncio.run(WebRipper(settings, lambda e: None).run())
        assert seen_uas and all(ua == "WebRipper-BugBounty-Handle" for ua in seen_uas)
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 2. Worker: --no-zap, tool kwargs forwarding, IPv6 is_ip_or_local, chain timeout/UA
# ---------------------------------------------------------------------------


def test_worker_no_zap_forwards_tool_args_ipv6_and_chain_timeout(tmp_path):
    from app.models import (
        AttackChain,
        AttackChainStep,
        Finding,
        RipperSettings,
        RipReport,
        ScanResult,
        Severity,
    )
    from app.worker import RipperWorker

    # 1) IPv6 literal should skip DNS, Subdomain, and GitHubDork scanners
    ipv6_settings = RipperSettings(
        url="http://[2001:db8::1]:8000/",
        output_dir=str(tmp_path / "v6"),
        profile="aggressive",
        scan_subdomains=True,
        scan_dns=True,
        scan_github_dork=True,
        scan_secrets=False,
        scan_headers=False,
        scan_tech=False,
        scan_endpoints=False,
        scan_paths=False,
        scan_cors=False,
        scan_javascript=False,
        scan_forms=False,
        scan_tls=False,
        scan_cookies=False,
        scan_ports=False,
        scan_waf=False,
        scan_emails=False,
        scan_screenshots=False,
        scan_cves=False,
        scan_vulns=False,
        scan_scenarios=False,
    )
    w_v6 = RipperWorker(ipv6_settings)
    from app.models import ReconReport
    recon_v6 = ReconReport(url=ipv6_settings.url)
    rip_v6 = RipReport(url=ipv6_settings.url)
    ran_scanners = []

    with patch("app.scanners.subdomains.SubdomainScanner", side_effect=lambda *a, **k: ran_scanners.append("subdomains")), \
         patch("app.scanners.dns.DNSScanner", side_effect=lambda *a, **k: ran_scanners.append("dns")), \
         patch("app.scanners.github_dork.GitHubDorkScanner", side_effect=lambda *a, **k: ran_scanners.append("github_dork")):
        w_v6._run_scanners(recon_v6, rip_v6, ipv6_settings)
    assert ran_scanners == []

    # 2) Full worker run verifying skip_zap=True, tool kwargs, and chain verifier timeout/UA
    captured_tools = {}
    captured_chains = {}

    def fake_run_all_tools(
        target,
        output_dir,
        endpoints=None,
        timeout=120,
        progress_cb=None,
        wordlist_path="",
        forms=None,
        skip_zap=False,
        proxy="",
        user_agent="",
        auth_cookie="",
        auth_token="",
        custom_headers=None,
    ):
        captured_tools.update({
            "skip_zap": skip_zap,
            "proxy": proxy,
            "user_agent": user_agent,
            "auth_cookie": auth_cookie,
            "auth_token": auth_token,
            "custom_headers": custom_headers,
        })
        return [], {}

    def fake_verify_attack_chains(
        chains,
        base_url="",
        timeout=2.5,
        custom_headers=None,
        verify_ssl=False,
        proxy="",
        auth_cookie="",
        auth_token="",
        custom_cookies="",
        user_agent="",
    ):
        captured_chains.update({
            "timeout": timeout,
            "user_agent": user_agent,
            "custom_headers": custom_headers,
        })
        return chains

    settings = RipperSettings(
        url="https://example.com",
        output_dir=str(tmp_path / "wk"),
        profile="standard",
        timeout=18,
        dynamic_capture=False,
        use_external_tools=True,
        enable_zap=False,
        proxy="http://127.0.0.1:8080",
        user_agent="CustomAgent/2.0",
        auth_cookie="sid=abc",
        auth_token="tok123",
        custom_headers={"X-Scope": "bounty"},
        scan_secrets=False,
        scan_headers=False,
        scan_tech=False,
        scan_endpoints=False,
        scan_paths=False,
        scan_cors=False,
        scan_javascript=False,
        scan_forms=False,
        scan_tls=False,
        scan_cookies=False,
        scan_subdomains=False,
        scan_ports=False,
        scan_waf=False,
        scan_dns=False,
        scan_emails=False,
        scan_screenshots=False,
        scan_cves=False,
        scan_vulns=False,
        scan_scenarios=False,
    )

    sample_chain = AttackChain(
        name="SQL Injection → Database Extraction",
        severity=Severity.CRITICAL,
        steps=[
            AttackChainStep(
                description="SQLi",
                finding=Finding(severity=Severity.CRITICAL, category="vulns", title="SQLi", description="SQLi"),
                source="vulns",
            )
        ],
    )

    with patch("app.worker.WebRipper.run", return_value=RipReport(url="https://example.com", pages_crawled=1)), \
         patch("app.tools.detector.detect_all_tools", return_value=[]), \
         patch("app.tools.runner.run_all_tools", fake_run_all_tools), \
         patch("app.correlator.correlate", return_value=[sample_chain]), \
         patch("app.chains.verify_attack_chains", fake_verify_attack_chains):
        w = RipperWorker(settings)
        w.run()

    assert captured_tools["skip_zap"] is True
    assert captured_tools["proxy"] == "http://127.0.0.1:8080"
    assert captured_tools["user_agent"] == "CustomAgent/2.0"
    assert captured_tools["auth_cookie"] == "sid=abc"
    assert captured_tools["auth_token"] == "tok123"
    assert captured_tools["custom_headers"] == {"X-Scope": "bounty"}

    assert captured_chains["timeout"] == 18.0
    assert captured_chains["user_agent"] == "CustomAgent/2.0"
    assert captured_chains["custom_headers"]["User-Agent"] == "CustomAgent/2.0"


# ---------------------------------------------------------------------------
# 3. CLI: -o out.json, --feedback-profile, --action suppress, --watch, --diff
# ---------------------------------------------------------------------------


def test_cli_o_json_writes_valid_json_not_html(tmp_path):
    from app.cli import run_cli
    from app.models import Finding, ReconReport, RipReport, ScanResult, Severity

    out_json = tmp_path / "custom_report.json"
    mock_report = ReconReport(
        url="https://example.com",
        rip_report=RipReport(url="https://example.com"),
        scan_results=[
            ScanResult(
                scanner_name="headers",
                findings=[
                    Finding(
                        severity=Severity.HIGH,
                        category="headers",
                        title="Missing CSP",
                        description="No CSP",
                    )
                ],
            )
        ],
    )
    mock_worker = MagicMock()
    mock_worker.report = mock_report

    with patch("app.worker.RipperWorker", return_value=mock_worker):
        rc = run_cli(["https://example.com", "-o", str(out_json), "-q"])

    assert rc == 2
    assert out_json.is_file()
    raw = out_json.read_text(encoding="utf-8")
    assert not raw.lstrip().startswith("<")
    parsed = json.loads(raw)
    assert parsed["target"] == "https://example.com"
    assert parsed["finding_count"] == 1


def test_cli_and_worker_feedback_profile_end_to_end(tmp_path, monkeypatch):
    from app.cli import run_cli
    from app.intelligence.feedback import FeedbackDB
    from app.models import Finding, ReconReport, RipReport, RipperSettings, ScanResult, Severity
    from app.worker import RipperWorker

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("WEBRIPPER_FEEDBACK_DB", raising=False)

    assert run_cli([
        "intel", "dismiss", "Missing Content-Security-Policy",
        "--feedback-profile", "bounty1",
        "--action", "suppress",
    ]) == 0
    assert run_cli([
        "--feedback-profile", "bounty1",
        "--dismiss", "Missing HSTS",
    ]) == 0
    assert run_cli(["--feedback-profile", "bounty1", "--feedback-stats"]) == 0
    assert run_cli(["intel", "feedback-stats", "--feedback-profile", "bounty1"]) == 0

    prof_db = Path(os.path.expanduser("~")) / ".webripper" / "feedback_bounty1.db"
    default_db = Path(os.path.expanduser("~")) / ".webripper" / "feedback.db"
    assert prof_db.is_file()
    assert not default_db.exists()

    fb = FeedbackDB(db_path=prof_db)
    assert fb.get_stats()["total_dismissals"] == 2

    # Worker with feedback_profile="bounty1" suppresses the dismissed finding
    settings = RipperSettings(
        url="https://example.com",
        output_dir=str(tmp_path / "out"),
        feedback_profile="bounty1",
        dynamic_capture=False,
        use_external_tools=False,
        scan_secrets=False,
        scan_headers=False,
        scan_tech=False,
        scan_endpoints=False,
        scan_paths=False,
        scan_cors=False,
        scan_javascript=False,
        scan_forms=False,
        scan_tls=False,
        scan_cookies=False,
        scan_subdomains=False,
        scan_ports=False,
        scan_waf=False,
        scan_dns=False,
        scan_emails=False,
        scan_screenshots=False,
        scan_cves=False,
        scan_vulns=False,
        scan_scenarios=False,
    )

    def fake_run_scanners(worker_self, recon, rip_rep, cfg=None):
        recon.scan_results.append(
            ScanResult(
                scanner_name="headers",
                findings=[
                    Finding(
                        severity=Severity.MEDIUM,
                        category="headers",
                        title="Missing Content-Security-Policy",
                        description="No CSP",
                        url="https://example.com/",
                    ),
                    Finding(
                        severity=Severity.LOW,
                        category="headers",
                        title="Missing Referrer-Policy",
                        description="No Referrer-Policy",
                        url="https://example.com/",
                    ),
                ],
            )
        )

    with patch("app.worker.WebRipper.run", return_value=RipReport(url="https://example.com", pages_crawled=1)), \
         patch.object(RipperWorker, "_run_scanners", fake_run_scanners):
        w = RipperWorker(settings)
        w.run()

    remaining_titles = [f.title for f in w.report.all_findings]
    assert "Missing Content-Security-Policy" not in remaining_titles
    assert "Missing Referrer-Policy" in remaining_titles


def test_cli_watch_forwards_auth_and_diff_no_collision(tmp_path):
    from app.cli import _handle_diff, run_cli
    from app.models import Finding, Severity

    with patch("app.watch.engine.run_watch_cli", return_value=0) as mock_watch:
        rc = run_cli(["https://example.com", "--watch", "--authorized", "--profile", "quick", "-q"])
        assert rc == 0
        forwarded = mock_watch.call_args[0][0]
        assert "--no-auth-check" in forwarded or "--authorized" in forwarded

    baseline_file = tmp_path / "base.json"
    baseline_file.write_text(
        json.dumps({
            "findings": [
                {
                    "severity": "HIGH",
                    "category": "secrets",
                    "title": "Generic API Key",
                    "description": "Secret 1",
                    "file_path": "app.js",
                    "line_number": 10,
                    "evidence": "apiKey='aaaa1111'",
                },
                {
                    "severity": "HIGH",
                    "category": "secrets",
                    "title": "Generic API Key",
                    "description": "Secret 2",
                    "file_path": "app.js",
                    "line_number": 42,
                    "evidence": "apiKey='bbbb2222'",
                },
            ]
        }),
        encoding="utf-8",
    )

    current = [
        Finding(
            severity=Severity.HIGH,
            category="secrets",
            title="Generic API Key",
            description="Secret 1",
            file_path="app.js",
            line_number=10,
            evidence="apiKey='aaaa1111'",
        ),
        Finding(
            severity=Severity.HIGH,
            category="secrets",
            title="Generic API Key",
            description="Secret 2",
            file_path="app.js",
            line_number=42,
            evidence="apiKey='bbbb2222'",
        ),
        Finding(
            severity=Severity.HIGH,
            category="secrets",
            title="Generic API Key",
            description="Secret 3",
            file_path="app.js",
            line_number=88,
            evidence="apiKey='cccc3333'",
        ),
    ]
    diff = _handle_diff(current, str(baseline_file), str(tmp_path), quiet=True)
    assert diff["summary"]["persisting"] == 2
    assert diff["summary"]["new"] == 1
    assert diff["summary"]["resolved"] == 0


# ---------------------------------------------------------------------------
# 4. Correlator: GraphQL Chain 16 gating, 403 .git, XSS HttpOnly, Next.js Chain 12
# ---------------------------------------------------------------------------


def test_correlator_graphql_chain16_403_git_httponly_and_nextjs_chain12():
    from app.correlator import correlate
    from app.models import Finding, Severity

    # 1) Discovery-only GraphQL INFO must emit NO GraphQL chains
    disc_only = [
        Finding(
            severity=Severity.INFO,
            category="graphql",
            title="GraphQL Service Endpoint Discovered: /graphql",
            description="GraphQL endpoint discovered",
            url="https://example.com/graphql",
        )
    ]
    assert not any("GraphQL" in c.name for c in correlate(disc_only))

    # 2) Introspection enabled + Batching disabled/400 -> must NOT emit Batched Mutation Rate-Limit Bypass
    intro_no_batch = [
        Finding(
            severity=Severity.INFO,
            category="graphql",
            title="GraphQL Service Endpoint Discovered: /graphql",
            description="GraphQL endpoint discovered",
            url="https://example.com/graphql",
        ),
        Finding(
            severity=Severity.MEDIUM,
            category="graphql",
            title="GraphQL Schema Introspection Enabled",
            description="Introspection enabled",
            url="https://example.com/graphql",
        ),
    ]
    chains_no_batch = correlate(intro_no_batch)
    assert not any("Batched Mutation" in c.name for c in chains_no_batch)

    # 3) Introspection + Batching enabled -> DOES emit Batched Mutation Rate-Limit Bypass (HIGH)
    intro_with_batch = intro_no_batch + [
        Finding(
            severity=Severity.LOW,
            category="graphql",
            title="GraphQL Query Batching Enabled",
            description="Batching enabled",
            url="https://example.com/graphql",
            metadata={"batching_allowed": True},
        )
    ]
    chains_with_batch = correlate(intro_with_batch)
    gql_batch_chain = next(c for c in chains_with_batch if "Batched Mutation" in c.name)
    assert gql_batch_chain.severity == Severity.HIGH
    assert gql_batch_chain.steps[0].finding.title == "GraphQL Schema Introspection Enabled"
    assert gql_batch_chain.steps[1].finding.title == "GraphQL Query Batching Enabled"

    # 4) /.git returning HTTP 403 must NOT trigger CRITICAL Chain 1
    git_403 = [
        Finding(
            severity=Severity.LOW,
            category="paths",
            title="/.git/HEAD",
            description="Git directory",
            evidence="HTTP 403 Forbidden — path exists but access is denied",
            metadata={"status_code": 403},
        ),
        Finding(
            severity=Severity.HIGH,
            category="secrets",
            title="Database Password Exposed",
            description="DB password",
        ),
    ]
    assert not any("Source Code Leak" in c.name for c in correlate(git_403))

    # 5) Chain 9 XSS: cookie missing ONLY Secure (HttpOnly present) must NOT attach document.cookie step
    xss_secure_only = [
        Finding(
            severity=Severity.HIGH,
            category="vulns",
            title="Reflected XSS in q",
            description="XSS",
            confidence="VERIFIED",
        ),
        Finding(
            severity=Severity.HIGH,
            category="cookies",
            title="Cookie 'sid' missing Secure flag",
            description="Missing Secure",
        ),
    ]
    xss_chain = next(c for c in correlate(xss_secure_only) if "XSS" in c.name)
    assert len(xss_chain.steps) == 1

    # 6) Chain 12 includes "vulns" and "javascript"
    nextjs_vuln = [
        Finding(
            severity=Severity.HIGH,
            category="vulns",
            title="Next.js Server Actions Host Header Reflection (H1-NEXTJS-002)",
            description="Next.js SSRF",
        ),
        Finding(
            severity=Severity.LOW,
            category="endpoints",
            title="POST /api/action",
            url="/api/action",
            description="API endpoint",
        ),
    ]
    assert any("Next.js" in c.name for c in correlate(nextjs_vuln))

    js_map = [
        Finding(
            severity=Severity.MEDIUM,
            category="javascript",
            title="JavaScript Source Map Exposed: app.js.map",
            description="Source map",
        ),
        Finding(
            severity=Severity.LOW,
            category="endpoints",
            title="POST /api/users",
            url="/api/users",
            description="API endpoint",
        ),
    ]
    assert any("Next.js" in c.name for c in correlate(js_map))


# ---------------------------------------------------------------------------
# 5. History & Report: attack_chains_json migration + load_scan_full + sidebar & PCI
# ---------------------------------------------------------------------------


def test_history_sqlite_attack_chains_migration_and_load_scan_full(tmp_path, monkeypatch):
    from app import history
    from app.models import AttackChain, AttackChainStep, Finding, Severity

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    history._initialized_dbs.clear()

    # Pre-create legacy SQLite DB without attack_chains_json column
    db_path = history._get_db_path()
    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                target_url TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                finding_count INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                json_path TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                evidence TEXT,
                remediation TEXT,
                metadata TEXT
            )
        """)
    conn.close()

    f = Finding(
        severity=Severity.CRITICAL,
        category="vulns",
        title="SQL Injection",
        description="SQLi",
        url="https://example.com/items?id=1",
    )
    chain = AttackChain(
        name="SQL Injection → Database Extraction",
        severity=Severity.CRITICAL,
        steps=[AttackChainStep(description="Exploit SQLi", finding=f, source="vulns")],
    )
    saved_path = history.save_scan([f], "https://example.com", attack_chains=[chain])

    # Remove JSON archive to force SQLite fallback
    os.unlink(saved_path)

    full = history.load_scan_full(saved_path)
    assert len(full["findings"]) == 1
    assert len(full["attack_chains"]) == 1
    assert full["attack_chains"][0]["name"] == "SQL Injection → Database Extraction"

    # Backward-compatible load_scan still returns List[Dict]
    legacy = history.load_scan(saved_path)
    assert isinstance(legacy, list)
    assert len(legacy) == 1


def test_report_sidebar_links_and_pci_dss_categories():
    from app.models import Finding, ReconReport, ScanResult, Severity
    from app.report import generate_html_report

    report = ReconReport(
        url="https://example.com",
        scan_results=[
            ScanResult(
                scanner_name="bola",
                findings=[Finding(severity=Severity.HIGH, category="bola", title="BOLA /api/users/2", description="IDOR")],
            ),
            ScanResult(
                scanner_name="graphql",
                findings=[Finding(severity=Severity.MEDIUM, category="graphql", title="GraphQL Introspection", description="Schema")],
            ),
            ScanResult(
                scanner_name="llmapp",
                findings=[Finding(severity=Severity.HIGH, category="llmapp", title="Prompt Injection", description="LLM leak")],
            ),
            ScanResult(
                scanner_name="mcptarget",
                findings=[Finding(severity=Severity.HIGH, category="mcptarget", title="Unauthenticated MCP", description="MCP")],
            ),
            ScanResult(
                scanner_name="cves",
                findings=[Finding(severity=Severity.CRITICAL, category="cves", title="CVE-2024-9999", description="RCE")],
            ),
        ],
    )
    html = generate_html_report(report)
    for sec in ("#bola", "#graphql", "#llmapp", "#mcptarget"):
        assert f"href='{sec}'" in html
    assert "PCI DSS Score:" in html
    pci_snippet = html.split("PCI DSS Score:", 1)[1][:100]
    assert "100%" not in pci_snippet
