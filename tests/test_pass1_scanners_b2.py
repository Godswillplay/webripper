"""
Comprehensive Pass 1 regression tests for Domain B2:
- app/scanners/waf.py
- app/scanners/subdomains.py
- app/scanners/paths.py
- app/scanners/cves.py
- app/scanners/secrets.py
- app/scanners/emails.py
- app/scanners/github_dork.py
- app/scanners/screenshots.py
- app/wordlists/__init__.py & app/wordlists/paths.py
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.error import HTTPError, URLError

import pytest
from aiohttp import web

from app.models import FileResult, Finding, RipReport, RipperSettings, Severity


# ---------------------------------------------------------------------------
# Threaded local HTTP test server helper (doesn't deadlock with sync scan())
# ---------------------------------------------------------------------------

@contextmanager
def _threaded_server(app: web.Application):
    """Run an aiohttp test server in a dedicated background thread event loop."""
    ready = threading.Event()
    state: dict = {}

    def _thread_main():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        runner = web.AppRunner(app)
        loop.run_until_complete(runner.setup())
        site = web.TCPSite(runner, "127.0.0.1", 0)
        loop.run_until_complete(site.start())
        port = site._server.sockets[0].getsockname()[1]
        state["url"] = f"http://127.0.0.1:{port}"
        state["loop"] = loop
        state["runner"] = runner
        ready.set()
        loop.run_forever()
        loop.run_until_complete(runner.cleanup())
        loop.close()

    t = threading.Thread(target=_thread_main, daemon=True)
    t.start()
    ready.wait(timeout=5)
    try:
        yield state["url"]
    finally:
        state["loop"].call_soon_threadsafe(state["loop"].stop)
        t.join(timeout=5)


# ---------------------------------------------------------------------------
# 1. WAFScanner tests
# ---------------------------------------------------------------------------

def test_waf_scanner_runs_in_active_loop_and_avoids_200_fp():
    from app.scanners.waf import WAFScanner

    seen_requests = []

    async def handler(request):
        seen_requests.append(request.query_string)
        # Returns 200 OK with words that match ModSecurity body patterns on ALL requests
        return web.Response(text="rule id 42 is not acceptable in this article", status=200)

    app = web.Application()
    app.router.add_get("/", handler)

    with _threaded_server(app) as base_url:
        settings = RipperSettings(url=f"{base_url}/?id=1", timeout=5, delay=0.0)
        report = RipReport(url=settings.url)
        scanner = WAFScanner(report, settings)

        # Run INSIDE an active event loop to verify BaseScanner._run_coro_sync works cleanly
        async def _call_inside_loop():
            return scanner.scan()

        res = asyncio.run(_call_inside_loop())
        titles = [f.title for f in res.findings]
        assert len(seen_requests) == 2  # probe + clean baseline GET
        assert "WAF Detected: ModSecurity" not in titles
        assert "No WAF Detected" in titles
        assert all(f.url == settings.url for f in res.findings)


def test_waf_scanner_active_headers_dedup_passive_and_skip_generic():
    from app.scanners.waf import WAFScanner, _WAF_SIGNATURES

    captured_raw_paths = []

    async def handler(request):
        captured_raw_paths.append(request.raw_path)
        return web.Response(
            text='{"error": "blocked"}',
            status=403,
            headers={"cf-ray": "abc123-SJC", "Server": "cloudflare"},
        )

    app = web.Application()
    app.router.add_get("/app", handler)

    with _threaded_server(app) as base_url:
        settings = RipperSettings(url=f"{base_url}/app?existing=1", timeout=5, delay=0.01)
        report = RipReport(url=settings.url)
        # Two files with identical Server: cloudflare should NOT multiply passive confidence
        report.files.append(FileResult(url=f"{base_url}/a", response_headers={"Server": "cloudflare"}))
        report.files.append(FileResult(url=f"{base_url}/b", response_headers={"Server": "cloudflare"}))
        scanner = WAFScanner(report, settings)

        # Verify passive deduplication directly
        cf_sig = next(w for w in _WAF_SIGNATURES if w["name"] == "Cloudflare")
        assert scanner._check_passive(cf_sig) == 40

        res = scanner.scan()
        titles = [f.title for f in res.findings]
        assert "WAF Detected: Cloudflare" in titles
        assert "WAF Detected: Generic / Cloud WAF" not in titles
        assert captured_raw_paths and "%3Cscript%3Ealert(1)%3C/script%3E" in captured_raw_paths[0]
        assert "existing=1" not in captured_raw_paths[0]
        assert all(f.url == settings.url for f in res.findings)


# ---------------------------------------------------------------------------
# 2. SubdomainScanner tests
# ---------------------------------------------------------------------------

def test_takeover_entries_filter_not_vulnerable_and_match_boundary():
    from app.scanners.subdomains import _clean_cname_pattern, _get_takeover_entries, _match_takeover_entry

    entries = _get_takeover_entries()
    # Not vulnerable ELB row must be excluded
    assert "elb.amazonaws.com" not in entries
    # Wildcard github.io must be cleaned
    assert "github.io" in entries
    assert "*.github.io" not in entries
    assert _clean_cname_pattern("https://nonexistent-example.vercel.com/") == "nonexistent-example.vercel.com"
    assert _clean_cname_pattern("52.16.160.97") == ""

    # Suffix boundary check
    assert _match_takeover_entry("MYAPP.GITHUB.IO", entries) is not None
    assert _match_takeover_entry("evilgithub.io", entries) is None


def test_subdomains_dangling_takeover_ip_guard_and_multilabel():
    from app.scanners.subdomains import SubdomainScanner

    async def _run():
        # IP address target must exit cleanly without crt.sh lookup
        ip_scanner = SubdomainScanner(RipReport(url="http://127.0.0.1:8080"), RipperSettings(url="http://127.0.0.1:8080"))
        ip_res = ip_scanner.scan()
        assert ip_res.metadata["total_subdomains"] == 0

        settings = RipperSettings(url="https://App.Example.com/login", timeout=5)
        report = RipReport(url=settings.url)
        scanner = SubdomainScanner(report, settings)

        with patch.object(scanner, "_passive_extract", return_value={"dead.example.com", "api.staging.example.com", "staging-api.example.com"}), \
             patch.object(scanner, "_crtsh_lookup", new=AsyncMock(return_value=set())), \
             patch.object(scanner, "_resolve_cname", side_effect=lambda s: "dead-app.herokuapp.com" if s == "dead.example.com" else ""), \
             patch.object(scanner, "_cname_target_resolves", return_value=False):
            res = scanner.scan()

        takeover_findings = [f for f in res.findings if "Subdomain Takeover Target" in f.title]
        assert len(takeover_findings) == 1
        assert takeover_findings[0].severity == Severity.HIGH
        assert takeover_findings[0].confidence == "LIKELY"
        assert takeover_findings[0].url == "https://dead.example.com"

        interesting_titles = {f.title: f for f in res.findings if f.title.startswith("Interesting subdomain:")}
        assert "Interesting subdomain: api.staging.example.com" in interesting_titles
        assert interesting_titles["Interesting subdomain: api.staging.example.com"].severity == Severity.MEDIUM
        assert "Interesting subdomain: staging-api.example.com" in interesting_titles
        assert interesting_titles["Interesting subdomain: staging-api.example.com"].severity == Severity.MEDIUM

    asyncio.run(_run())


def test_subdomains_crtsh_handles_non_list_and_proxy(tmp_path):
    from app.scanners.subdomains import SubdomainScanner

    async def _run():
        # Non-list JSON payload from crt.sh must not raise AttributeError
        settings = RipperSettings(url="https://example.com", proxy="http://127.0.0.1:8080", timeout=5)
        scanner = SubdomainScanner(RipReport(url=settings.url), settings)

        fake_resp = AsyncMock()
        fake_resp.status = 200
        fake_resp.json = AsyncMock(return_value={"error": "rate limited"})
        fake_resp.__aenter__ = AsyncMock(return_value=fake_resp)
        fake_resp.__aexit__ = AsyncMock(return_value=False)

        fake_session = MagicMock()
        fake_session.get = MagicMock(return_value=fake_resp)
        fake_session.__aenter__ = AsyncMock(return_value=fake_session)
        fake_session.__aexit__ = AsyncMock(return_value=False)

        with patch("app.scanners.subdomains.aiohttp.ClientSession", return_value=fake_session):
            subs = await scanner._crtsh_lookup("example.com")

        assert subs == set()
        _, kwargs = fake_session.get.call_args
        assert kwargs["proxy"] == "http://127.0.0.1:8080"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. PathScanner tests
# ---------------------------------------------------------------------------

def test_path_scanner_404_same_size_env_gitignore_and_spa_html_filter():
    from app.scanners.paths import PathScanner

    env_body = ("DB_HOST=127.0.0.1\nDB_PASS=SuperSecretValue123!\n" + "X" * 450).encode()
    not_found_body = b"N" * len(env_body)  # exact same length as .env!
    gitignore_body = b"node_modules/\n.env\n*.log\n"
    spa_html = b"<!doctype html><html><head><title>App</title></head><body><div id='root'></div></body></html>"

    async def handler(request):
        p = request.path
        if p == "/":
            return web.Response(text="<html><body>Home</body></html>", content_type="text/html")
        if p == "/.env":
            return web.Response(body=env_body, content_type="text/plain")
        if p == "/.gitignore":
            return web.Response(body=gitignore_body, content_type="text/plain")
        if p in ("/credentials.json", "/id_rsa", "/sitemap.xml", "/application.properties"):
            return web.Response(body=spa_html, content_type="text/html")
        return web.Response(body=not_found_body, status=404, content_type="text/html")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)

    with _threaded_server(app) as base_url:
        settings = RipperSettings(url=f"{base_url}/index.php?a=1", timeout=15, delay=0.0)
        report = RipReport(url=settings.url)
        scanner = PathScanner(report, settings)

        async def _call_inside_loop():
            with patch("app.scanners.paths.load_wordlist", return_value=[
                "/.env", "/.gitignore", "/credentials.json", "/id_rsa", "/sitemap.xml", "/application.properties"
            ]):
                return scanner.scan()

        res = asyncio.run(_call_inside_loop())

        found_paths = {f.title: f for f in res.findings}
        assert "/.env" in found_paths
        assert found_paths["/.env"].severity == Severity.CRITICAL
        assert "/.gitignore" in found_paths
        assert "/credentials.json" not in found_paths
        assert "/id_rsa" not in found_paths
        assert "/sitemap.xml" not in found_paths
        assert "/application.properties" not in found_paths


def test_path_scanner_severities_admin_and_redirect_helpers():
    from app.scanners.paths import PathScanner, _get_severity

    assert _get_severity("/.aws/credentials") == Severity.CRITICAL
    assert _get_severity("/database.yml") == Severity.CRITICAL
    assert _get_severity("/wp-config.php") == Severity.CRITICAL
    assert _get_severity("/www.zip") == Severity.CRITICAL
    assert _get_severity("/html.zip") == Severity.CRITICAL
    assert _get_severity("/public.zip") == Severity.CRITICAL
    assert _get_severity("/.aws/config") == Severity.HIGH
    assert _get_severity("/application.yml") == Severity.HIGH
    assert _get_severity("/application.properties") == Severity.HIGH
    assert _get_severity("/settings.py") == Severity.HIGH

    # Navbar with 'login', 'dashboard', 'email' is NOT an admin page
    navbar_html = b"<html><body><nav><a href='/login'>Login</a><a href='/dashboard'>Dashboard</a></nav><footer>support@site.com email</footer></body></html>"
    assert PathScanner._looks_like_admin_page(navbar_html) is False
    # Actual login form IS an admin page
    login_html = b"<html><body><form method='post'><input type='text' name='user'><input type='password' name='pass'></form></body></html>"
    assert PathScanner._looks_like_admin_page(login_html) is True

    # Subpath homepage redirect detection
    assert PathScanner._is_homepage_redirect("/app/", "https://example.com/app") is True
    assert PathScanner._is_homepage_redirect("https://example.com/app/index.html", "https://example.com/app") is True
    assert PathScanner._is_homepage_redirect("/app/admin/login", "https://example.com/app") is False


# ---------------------------------------------------------------------------
# 4. CVEScanner tests
# ---------------------------------------------------------------------------

def test_cve_scanner_exact_aliases_bootstrap_prerelease_and_npm_ranges(tmp_path):
    from app.scanners.cves import CVEScanner, _version_match

    # Pre-release comparison
    assert _version_match("3.5.0-rc.1", "<3.5.0") is True
    assert _version_match("3.5.0", "<3.5.0") is False
    assert _version_match("4.2.1", ">=4.0.0, <4.3.1") is True
    assert _version_match("3.4.1", ">=4.0.0, <4.3.1") is False
    assert _version_match("1.2.3", "!=1.2.4") is True
    assert _version_match("1.2.3", "!=1.2.3") is False

    pkg_file = tmp_path / "package__deadbeef.json"
    pkg_file.write_text(json.dumps({
        "dependencies": {
            "next-auth": "^4.22.1",
            "react-router": "^6.14.0",
            "vue.js": "^2.5.10",
            "bootstrap": "3.4.1",
            "axios": "^1.2.3 || ^2.0.0",
        },
        "devDependencies": None,
    }), encoding="utf-8")

    js_plugin = tmp_path / "plugin.js"
    js_plugin.write_text("/* Requires jQuery 1.9.1 */\n/*! DOMPurify v2.2.0 */\n/*! Vue v3.2.47 */\n", encoding="utf-8")

    settings = RipperSettings(url="https://example.com")
    report = RipReport(url=settings.url)
    report.files.append(FileResult(
        url="https://example.com/",
        response_headers={
            "Server": "Apache/2.4.41 OpenSSL/1.1.1f",
            "X-Powered-By": "php/7.4.3",
        },
    ))
    report.files.append(FileResult(url="https://example.com/package.json?v=1", local_path=str(pkg_file)))
    report.files.append(FileResult(url="https://example.com/plugin.js", local_path=str(js_plugin)))

    scanner = CVEScanner(report, settings)
    techs = scanner._gather_detected_tech()

    assert techs["apache"] == "2.4.41"
    assert techs["openssl"] == "1.1.1f"
    assert techs["php"] == "7.4.3"
    assert "jquery" not in techs  # "Requires jQuery 1.9.1" ignored
    assert techs["dompurify"] == "2.2.0"
    assert "axios" not in techs  # compound range "^1.2.3 || ^2.0.0" skipped

    with patch.object(scanner, "_query_nvd", return_value=[]) as mock_nvd:
        res = scanner.scan()

    titles = [f.title for f in res.findings]
    # next-auth and react-router must NOT match next/react
    assert not any("next-auth" in t for t in titles)
    assert not any("react-router" in t for t in titles)
    # Patched Bootstrap 3.4.1 must NOT be flagged
    assert not any("bootstrap" in t.lower() for t in titles)
    # Alias vue.js -> vue MUST match CVE-2018-11235
    assert any("CVE-2018-11235" in t and "vue.js" in t for t in titles)
    assert all(f.url == settings.url for f in res.findings)
    assert mock_nvd.called


def test_cve_scanner_bootstrap_337_dedup_and_nvd_cpe_validation():
    from app.scanners.cves import CVEScanner

    scanner = CVEScanner(RipReport(url="https://example.com"), RipperSettings(url="https://example.com", proxy="http://127.0.0.1:8080", timeout=12))
    with patch.object(scanner, "_gather_detected_tech", return_value={"bootstrap": "3.3.7", "express": ""}), \
         patch.object(scanner, "_query_nvd", return_value=[]) as mock_nvd:
        res = scanner.scan()

    cve_ids = [f.metadata["cve_id"] for f in res.findings]
    assert cve_ids.count("CVE-2019-8331") == 1
    # Unversioned "express": "" must NOT call _query_nvd
    mock_nvd.assert_not_called()

    # NVD CPE validation filters out mismatched version
    fake_nvd_payload = json.dumps({
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2099-0001",
                    "descriptions": [{"lang": "en", "value": "openssl issue"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "1.1.1",
                            }]
                        }]
                    }],
                }
            },
            {
                "cve": {
                    "id": "CVE-2099-0002",
                    "descriptions": [{"lang": "en", "value": "openssl 1.1.1f issue"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.2}}]},
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "1.1.1",
                                "versionEndExcluding": "1.1.1g",
                            }]
                        }]
                    }],
                }
            },
        ]
    }).encode("utf-8")

    fake_resp = MagicMock()
    fake_resp.read.return_value = fake_nvd_payload
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.__exit__.return_value = False
    fake_opener = MagicMock()
    fake_opener.open.return_value = fake_resp

    with patch("app.scanners.cves.build_opener", return_value=fake_opener):
        nvd_matches = scanner._query_nvd("openssl", "1.1.1f")

    assert [c[0] for c in nvd_matches] == ["CVE-2099-0002"]


# ---------------------------------------------------------------------------
# 5. SecretScanner tests
# ---------------------------------------------------------------------------

def test_secrets_scanner_fixes(tmp_path):
    from app.scanners.secrets import SecretScanner, _is_password_false_positive

    # Matching quote backreference and apostrophe inside double quotes
    assert _is_password_false_positive('password: "don\'t"', 'const a = { password: "don\'t" }') is False
    # Narrow window / HTML type="password" must not suppress embedded secret
    html_line = '<input type="password" data-cfg="{ secret: \'SuperSecretProdPass991!\' }">'
    assert _is_password_false_positive("secret: 'SuperSecretProdPass991!'", html_line) is False

    env_hash = tmp_path / ".env__a1b2c3"
    gh_example = "ghp_" + ("x" * 36)
    aws_example_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    sample_file = tmp_path / "app.js"
    sample_file.write_text("\n".join([
        "// Basic TroubleshootingGuide for onboarding",
        "// TODO: add keyboard shortcut",
        "const host = 'latest.example.com';",
        f"const aws_secret_access_key = '{aws_example_secret}';",
        f"const gh = '{gh_example}';",
        'const realCfg = { password: "don\'tShareThisProd99!" };',
        "const mail1 = 'akbar@mycompany.com';",
        "const mail2 = 'noreply@mycompany.com';",
        "const mail3 = 'akbar@mycompany.com';",
        "const auth = 'Basic dXNlcjpwYXNzd29yZA==';",
        html_line,
    ]), encoding="utf-8")
    env_hash.write_text("STRIPE_KEY=sk_live_" "abcdefghijklmnopqrstuvwx12\n", encoding="utf-8")

    # Minified JS with short license header on line 1, huge line 2 (>500KB total)
    min_js = tmp_path / "bundle.js"
    min_js.write_text("/* MIT License */\n" + ("a" * 510_000), encoding="utf-8")

    settings = RipperSettings(url="https://mycompany.com")
    report = RipReport(url=settings.url)
    report.files.append(FileResult(url="https://mycompany.com/app.js", local_path=str(sample_file)))
    report.files.append(FileResult(url="https://mycompany.com/.env?v=1", local_path=str(env_hash)))
    report.files.append(FileResult(url="https://mycompany.com/bundle.js", local_path=str(min_js)))

    scanner = SecretScanner(report, settings)
    assert min_js not in [Path(f.local_path) for f in scanner._get_scannable_files()]
    assert env_hash in [Path(f.local_path) for f in scanner._get_scannable_files()]

    res = scanner.scan()
    titles = [f.title for f in res.findings]
    evidences = [f.evidence for f in res.findings]

    assert "Basic TroubleshootingGuide" not in " ".join(evidences)
    assert "TODO with Secret Reference" not in titles
    assert "Internal/Staging URL" not in titles
    assert "Basic Auth" in titles
    assert "Stripe Live Secret Key" in titles

    # AWS example secret and GitHub xxxx token classified as INFO example_credential without duplicate Hardcoded Password
    example_findings = [f for f in res.findings if "Example / Documentation Credential" in f.title]
    assert len(example_findings) == 2
    assert all(f.severity == Severity.INFO and f.confidence == "INFO" and f.metadata.get("example_credential") is True for f in example_findings)
    hardcoded_pw_evidences = [f.evidence for f in res.findings if f.title == "Hardcoded Password"]
    assert not any(aws_example_secret in ev for ev in hardcoded_pw_evidences)
    assert any("SuperSecretProdPass991!" in ev for ev in hardcoded_pw_evidences)

    # Emails deduplicated and noreply filtered
    email_findings = [f for f in res.findings if f.title == "Email Address Exposed"]
    assert len(email_findings) == 1
    assert email_findings[0].evidence == "akbar@mycompany.com"


# ---------------------------------------------------------------------------
# 6. EmailHarvester tests
# ---------------------------------------------------------------------------

def test_email_harvester_extensionless_anchored_fp_multidot_and_metadata(tmp_path):
    from app.scanners.emails import EmailHarvester

    contact_page = tmp_path / "contact"  # extensionless!
    contact_page.write_text(
        """
        <p>Contact akbar@mycompany.com or esther.buser@mycompany.com</p>
        <p>Director: john.middle.doe@mycompany.com</p>
        <p>Support: info@mycompany.com</p>
        <p>Vendor: support@cloudvendor.net</p>
        <p>Ignore: user@mycompany.com test@mycompany.com icon@2x.js font@2x.woff</p>
        """,
        encoding="utf-8",
    )

    settings = RipperSettings(url="https://mycompany.com/contact")
    report = RipReport(url=settings.url)
    report.files.append(FileResult(
        url="https://mycompany.com/contact",
        local_path=str(contact_page),
        content_type="text/html; charset=utf-8",
    ))

    scanner = EmailHarvester(report, settings)
    res = scanner.scan()

    by_title = {f.title.split(" (")[0]: f for f in res.findings}
    assert "Staff Emails Exposed" in by_title
    staff = by_title["Staff Emails Exposed"]
    assert "akbar@mycompany.com" in staff.metadata["emails"]
    assert "esther.buser@mycompany.com" in staff.metadata["emails"]
    assert "john.middle.doe@mycompany.com" in staff.metadata["emails"]
    assert "user@mycompany.com" not in staff.metadata["emails"]
    assert staff.url == "https://mycompany.com/contact"
    assert staff.file_path == str(contact_page)
    assert staff.line_number > 0

    generic = by_title["Generic Emails Found"]
    assert generic.metadata["emails"] == ["info@mycompany.com"]
    assert "support@cloudvendor.net" not in generic.metadata["emails"]
    assert generic.remediation

    third_party = by_title["Third-Party Emails"]
    assert third_party.metadata["emails"] == ["support@cloudvendor.net"]
    assert third_party.remediation


# ---------------------------------------------------------------------------
# 7. GitHubDorkScanner tests
# ---------------------------------------------------------------------------

def test_github_dork_urlerror_401_and_parenthesized_queries(monkeypatch):
    from app.scanners.github_dork import GitHubDorkScanner, _DORK_QUERIES

    # All OR clauses must be parenthesized
    for _, tpl, _ in _DORK_QUERIES:
        if " OR " in tpl:
            assert "(" in tpl and ")" in tpl

    monkeypatch.setenv("GITHUB_TOKEN", "ghp_dummy_token_for_unit_test")
    settings = RipperSettings(url="https://target.com", proxy="http://127.0.0.1:8080", timeout=11, delay=0.0)
    scanner = GitHubDorkScanner(RipReport(url=settings.url), settings)

    # URLError must emit GitHub Search Incomplete, NOT No GitHub Leaks Found
    fake_opener = MagicMock()
    fake_opener.open.side_effect = URLError("offline")
    with patch("app.scanners.github_dork.build_opener", return_value=fake_opener), \
         patch("app.scanners.github_dork.time.sleep"):
        res = scanner.scan()

    assert len(res.findings) == 1
    assert res.findings[0].title == "GitHub Search Incomplete (Rate Limited or Error)"
    assert res.findings[0].url == settings.url

    # HTTP 401 must stop immediately and report authentication error (not rate limit)
    scanner2 = GitHubDorkScanner(RipReport(url=settings.url), settings)
    http_401 = HTTPError("https://api.github.com", 401, "Unauthorized", {}, None)
    fake_opener2 = MagicMock()
    fake_opener2.open.side_effect = http_401
    with patch("app.scanners.github_dork.build_opener", return_value=fake_opener2), \
         patch("app.scanners.github_dork.time.sleep"):
        res2 = scanner2.scan()

    assert fake_opener2.open.call_count == 1
    assert "authentication error" in res2.findings[0].description.lower()


# ---------------------------------------------------------------------------
# 8. ScreenshotScanner tests
# ---------------------------------------------------------------------------

def test_screenshot_scanner_filters_cookies_loop_and_cleanup(tmp_path):
    from app.scanners.screenshots import (
        ScreenshotScanner,
        _INTERESTING_PATTERNS,
        _is_html_candidate,
        _parse_playwright_cookies,
    )

    # Escaped .env / .git must not match /digital or /agile
    assert _INTERESTING_PATTERNS.search("/digital") is None
    assert _INTERESTING_PATTERNS.search("/agile") is None
    assert _INTERESTING_PATTERNS.search("/.env") is not None
    assert _INTERESTING_PATTERNS.search("/.git/config") is not None

    # Static assets skipped
    assert _is_html_candidate(FileResult(url="https://target.com/static/login.js", content_type="application/javascript")) is False
    assert _is_html_candidate(FileResult(url="https://target.com/admin.css", content_type="text/css")) is False
    assert _is_html_candidate(FileResult(url="https://target.com/admin", content_type="text/html")) is True

    # Cookie parsing handles IP/localhost via url and skips Set-Cookie attributes
    cookies_ip = _parse_playwright_cookies(["sid=abc123; Path=/; HttpOnly", "theme=dark"], "http://127.0.0.1:8080/admin")
    assert all("url" in c and "domain" not in c for c in cookies_ip)
    assert [c["name"] for c in cookies_ip] == ["sid", "theme"]

    async def _run():
        # Cleanup in finally when add_cookies raises + runs cleanly inside active event loop
        mock_browser = AsyncMock()
        mock_context = AsyncMock()
        mock_context.add_cookies = AsyncMock(side_effect=RuntimeError("cookie error"))
        mock_browser.new_context = AsyncMock(return_value=mock_context)

        mock_pw = MagicMock()
        mock_pw.chromium.launch = AsyncMock(return_value=mock_browser)
        mock_pw_cm = MagicMock()
        mock_pw_cm.__aenter__ = AsyncMock(return_value=mock_pw)
        mock_pw_cm.__aexit__ = AsyncMock(return_value=False)

        settings = RipperSettings(
            url="https://target.com",
            output_dir=str(tmp_path),
            auth_cookie="sid=abc",
            proxy="http://127.0.0.1:8080",
            timeout=12,
        )
        report = RipReport(url=settings.url)
        report.files.append(FileResult(url="https://target.com/admin", status=200, content_type="text/html"))
        scanner = ScreenshotScanner(report, settings)

        with patch("playwright.async_api.async_playwright", return_value=mock_pw_cm), \
             patch.object(scanner, "_resolve_browser_executable", return_value=None):
            res = scanner.scan()

        mock_browser.close.assert_awaited_once()
        assert any(f.title == "Screenshot Capture Failed" for f in res.findings)

    asyncio.run(_run())


def test_screenshot_scanner_does_not_leak_empty_playwright_path(monkeypatch, tmp_path):
    from app.scanners.screenshots import ScreenshotScanner

    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    scanner = ScreenshotScanner(RipReport(url="https://target.com"), RipperSettings(url="https://target.com"))

    fake_bm = MagicMock()
    fake_bm.BROWSER_DIR = tmp_path / "empty_browsers"
    fake_bm.get_browser_path.return_value = None

    with patch("app.dependencies.BrowserManager", return_value=fake_bm):
        assert scanner._resolve_browser_executable() is None
    assert "PLAYWRIGHT_BROWSERS_PATH" not in os.environ


# ---------------------------------------------------------------------------
# 9. Wordlists tests
# ---------------------------------------------------------------------------

def test_wordlists_exports_atomic_download_missing_custom_and_aggressive(tmp_path, monkeypatch, caplog):
    import app.wordlists as wl_pkg
    from app.wordlists.paths import BUILTIN_PATHS, download_seclists, load_wordlist

    assert hasattr(wl_pkg, "load_wordlist")
    assert hasattr(wl_pkg, "BUILTIN_PATHS")
    assert hasattr(wl_pkg, "download_seclists")

    # Missing custom wordlist logs a warning and falls back
    monkeypatch.setattr("app.wordlists.paths.get_seclists_dir", lambda: tmp_path / "seclists")
    with caplog.at_level(logging.WARNING):
        fallback = load_wordlist(str(tmp_path / "does_not_exist.txt"))
    assert fallback == BUILTIN_PATHS
    assert any("does_not_exist.txt" in rec.message for rec in caplog.records)

    # Atomic download with proxy & timeout
    fake_resp = MagicMock()
    fake_resp.read.side_effect = [b"admin\nlogin\n", b"secret.bak\n"]
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.__exit__.return_value = False
    fake_opener = MagicMock()
    fake_opener.open.return_value = fake_resp

    with patch("app.wordlists.paths.build_opener", return_value=fake_opener):
        ok = download_seclists(timeout=15, proxy="http://127.0.0.1:8080")
    assert ok is True
    assert not (tmp_path / "seclists" / "common.txt.tmp").exists()

    # Standard profile loads common.txt + BUILTIN_PATHS; aggressive also loads raft-medium-files.txt
    std_paths = load_wordlist(profile="standard")
    agg_paths = load_wordlist(profile="aggressive")
    assert "/admin" in std_paths
    assert "/secret.bak" not in std_paths
    assert "/secret.bak" in agg_paths


def test_subdomains_http_fingerprint_takeover_and_secrets_boundaries(tmp_path):
    from app.scanners.subdomains import _fingerprint_matches
    from app.scanners.secrets import SecretScanner, _is_password_false_positive

    assert _fingerprint_matches("There isn't a GitHub Pages site here.", 404, "there isn't a github pages site here.") is True
    assert _fingerprint_matches("HTTP_STATUS=301", 301, "") is True
    assert _fingerprint_matches("NXDOMAIN", 404, "nxdomain") is False

    # ±120 char window: 'validate' > 200 chars away must NOT suppress real secret
    far_line = "const validator = 'validate'; " + ("x" * 200) + ' const prod_secret = "MyProdSecret9988!";'
    assert _is_password_false_positive('prod_secret = "MyProdSecret9988!"', far_line) is False

    # Twilio / Mailgun boundary enforcement
    txt = tmp_path / "notes.txt"
    txt.write_text("prefixAC0123456789abcdef0123456789abcdef\nnotkey-0123456789abcdef0123456789abcdef\n", encoding="utf-8")
    scanner = SecretScanner(RipReport(url="https://target.com", files=[FileResult(url="https://target.com/notes.txt", local_path=str(txt))]), RipperSettings(url="https://target.com"))
    res = scanner.scan()
    assert not any(f.title in ("Twilio Account SID", "Mailgun API Key") for f in res.findings)
