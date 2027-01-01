"""
Comprehensive regression tests for Domain B1 fixes across:
- app/scanners/base.py
- app/scanners/cors.py
- app/scanners/portscan.py
- app/scanners/dns.py
- app/scanners/tls.py
- app/scanners/tech.py
- app/scanners/endpoints.py
- app/scanners/javascript.py
- app/scanners/forms.py
- app/scanners/cookies.py
- app/scanners/headers.py
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import ssl
import subprocess
from unittest.mock import MagicMock, patch

import pytest
from aiohttp import web

from app.models import FileResult, Finding, RipReport, RipperSettings, Severity
from app.scanners.base import BaseScanner, extract_base_domain, run_coro_sync
from app.scanners.cookies import CookieScanner, _decode_jwt_part
from app.scanners.cors import CORSScanner
from app.scanners.dns import DNSScanner
from app.scanners.endpoints import EndpointScanner
from app.scanners.forms import FormScanner
from app.scanners.headers import HeaderScanner
from app.scanners.javascript import JavaScriptScanner
from app.scanners.portscan import PortScanner, TOP_PORTS, _HTTP_PROBE_PORTS, _PORT_SERVICES
from app.scanners.tech import TechScanner
from app.scanners.tls import TLSScanner


# ===========================================================================
# 1. base.py
# ===========================================================================


class TestBaseScannerFixes:
    def test_extract_base_domain_ipv6_and_ports(self):
        assert extract_base_domain("::1") == "::1"
        assert extract_base_domain("2001:db8::1") == "2001:db8::1"
        assert extract_base_domain("[::1]:8443") == "::1"
        assert extract_base_domain("[2001:db8::1]") == "2001:db8::1"
        assert extract_base_domain("api.example.com:8080") == "example.com"
        assert extract_base_domain("sub.example.co.uk") == "example.co.uk"

    def test_build_headers_case_insensitive_dedup(self):
        class _Dummy(BaseScanner):
            @property
            def name(self):
                return "dummy"

            @property
            def description(self):
                return "dummy"

            def scan(self):
                return self._build_result(0.0)

        settings = RipperSettings(
            url="https://example.com",
            user_agent="DefaultUA/1.0",
            auth_token="tok123",
            custom_headers={
                "user-agent": "CustomUA/2.0",
                "authorization": "Bearer old",
                "cookie": "a=1",
                "X-Test": "one",
                "x-test": "two",
            },
            auth_cookie="b=2",
        )
        hdrs = _Dummy(RipReport(url="https://example.com"), settings)._build_headers()
        ua_keys = [k for k in hdrs if k.lower() == "user-agent"]
        auth_keys = [k for k in hdrs if k.lower() == "authorization"]
        cookie_keys = [k for k in hdrs if k.lower() == "cookie"]
        x_test_keys = [k for k in hdrs if k.lower() == "x-test"]
        assert ua_keys == ["User-Agent"]
        assert hdrs["User-Agent"] == "CustomUA/2.0"
        assert auth_keys == ["Authorization"]
        assert hdrs["Authorization"] == "Bearer tok123"
        assert cookie_keys == ["Cookie"]
        assert "a=1" in hdrs["Cookie"] and "b=2" in hdrs["Cookie"]
        assert len(x_test_keys) == 1 and hdrs[x_test_keys[0]] == "two"

    def test_run_coro_sync_inside_and_outside_event_loop(self):
        async def _sample():
            await asyncio.sleep(0.01)
            return 42

        assert run_coro_sync(_sample()) == 42

        async def _caller():
            loop = asyncio.get_running_loop()
            res = run_coro_sync(_sample())
            assert not loop.is_closed()
            return res

        assert asyncio.run(_caller()) == 42


# ===========================================================================
# 2. cors.py
# ===========================================================================


class TestCORSScannerFixes:
    def test_captured_requests_none_and_prefix_bypass_blocked(self):
        settings = RipperSettings(url="https://target.com/api/v1", timeout=20, delay=0.0)
        report = RipReport(url="https://target.com/api/v1")
        report.captured_requests = None  # type: ignore[assignment]

        scanner = CORSScanner(report, settings)
        seen_urls = []

        async def fake_test_origin(session, url, origin, proxy, host, probe_type=""):
            seen_urls.append((url, origin, probe_type))
            return False

        with patch.object(scanner, "_test_origin", side_effect=fake_test_origin):
            scanner.scan()

        # target path + base must be tested even when captured_requests is None
        tested_urls = {u for u, _, _ in seen_urls}
        assert "https://target.com/api/v1" in tested_urls
        assert "https://target.com" in tested_urls

        # Now test malformed captured_requests & prefix bypass domain
        report.captured_requests = [  # type: ignore[assignment]
            "not-a-dict",
            {"url": None},
            {"url": "https://target.com.evil.com/steal"},
            {"url": "https://target.com/v2/me?foo=1"},
        ]
        scanner2 = CORSScanner(report, settings)
        seen_urls2 = []

        async def fake_test_origin2(session, url, origin, proxy, host, probe_type=""):
            seen_urls2.append(url)
            return False

        with patch.object(scanner2, "_test_origin", side_effect=fake_test_origin2):
            scanner2.scan()

        assert "https://target.com/v2/me" in seen_urls2
        assert "https://target.com.evil.com/steal" not in seen_urls2

    def test_cors_arbitrary_short_circuit_and_wildcard_consolidation_live(self):
        import threading

        ready = threading.Event()
        stop_event = None
        server_port = [0]
        server_loop = [None]

        async def handle_arbitrary(request):
            origin = request.headers.get("Origin", "*")
            return web.Response(
                text="ok",
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
            )

        async def handle_wildcard(request):
            return web.Response(
                text="ok",
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )

        async def run_server():
            nonlocal stop_event
            stop_event = asyncio.Event()
            server_loop[0] = asyncio.get_running_loop()
            app = web.Application()
            app.router.add_get("/arb", handle_arbitrary)
            app.router.add_get("/wild", handle_wildcard)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            server_port[0] = site._server.sockets[0].getsockname()[1]
            ready.set()
            await stop_event.wait()
            await runner.cleanup()

        t = threading.Thread(target=lambda: asyncio.run(run_server()), daemon=True)
        t.start()
        assert ready.wait(timeout=5.0)
        port = server_port[0]

        try:
            async def invoke_from_active_loop():
                # 1. Arbitrary reflection inside an active event loop:
                # Should emit arbitrary (CRITICAL) + null (HIGH), NOT subdomain/prefix!
                s1 = RipperSettings(url=f"http://127.0.0.1:{port}/arb", timeout=20)
                r1 = RipReport(url=s1.url)
                res1 = CORSScanner(r1, s1).scan()
                arb_findings = [f for f in res1.findings if "/arb" in f.url]
                arb_titles = [f.title for f in arb_findings]
                assert "CORS reflects arbitrary Origin" in arb_titles
                assert not any("subdomain" in t.lower() or "prefix" in t.lower() for t in arb_titles)
                assert any(f.severity == Severity.CRITICAL for f in arb_findings)

                # 2. Wildcard + credentials: ONE HIGH finding (not duplicate HIGH + CRITICAL)
                s2 = RipperSettings(url=f"http://127.0.0.1:{port}/wild", timeout=20)
                r2 = RipReport(url=s2.url)
                res2 = CORSScanner(r2, s2).scan()
                wild_findings = [f for f in res2.findings if "/wild" in f.url and "wildcard" in f.title.lower()]
                assert len(wild_findings) == 1
                assert wild_findings[0].severity == Severity.HIGH

            asyncio.run(invoke_from_active_loop())
        finally:
            if server_loop[0] and stop_event:
                server_loop[0].call_soon_threadsafe(stop_event.set)
            t.join(timeout=5.0)


# ===========================================================================
# 3. portscan.py
# ===========================================================================


class TestPortScannerFixes:
    def test_service_identification_pop3_vs_redis(self):
        scanner = PortScanner(RipReport(url="https://example.com"), RipperSettings(url="https://example.com"))
        assert scanner._identify_service(110, "+OK Dovecot ready.") == "POP3"
        assert scanner._identify_service(995, "+OK POP3 ready") == "POP3"
        assert scanner._identify_service(8080, "Error: non-err encountered") == "HTTP Proxy"
        assert scanner._identify_service(6379, "-ERR unknown command 'HEAD'") == "Redis"
        assert scanner._identify_service(6379, "+PONG") == "Redis"

    def test_top_ports_and_http_probes_complete(self):
        missing = [p for p in TOP_PORTS if p not in _PORT_SERVICES]
        assert missing == []
        for p in (3000, 5000, 8008, 8081, 8082, 8090, 9000, 9200):
            assert p in _HTTP_PROBE_PORTS

    def test_portscan_custom_url_port_and_active_loop_safe(self):
        async def _run():
            async def handle_conn(reader, writer):
                try:
                    await asyncio.wait_for(reader.read(64), timeout=0.2)
                except Exception:
                    pass
                writer.write(b"+OK Dovecot ready.\r\n")
                await writer.drain()
                writer.close()

            srv = await asyncio.start_server(handle_conn, "127.0.0.1", 0)
            custom_port = srv.sockets[0].getsockname()[1]
            try:
                settings = RipperSettings(url=f"http://127.0.0.1:{custom_port}", timeout=1.0, delay=0.0)
                report = RipReport(url=settings.url)
                scanner = PortScanner(report, settings)
                # Scan only custom port + 1 closed port via _scan_ports through _run_coro_sync
                open_ports = scanner._run_coro_sync(scanner._scan_ports("127.0.0.1", [custom_port]))
                assert len(open_ports) == 1
                assert open_ports[0][0] == custom_port
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(_run())


# ===========================================================================
# 4. dns.py
# ===========================================================================


class TestDNSScannerFixes:
    def test_windows_nslookup_multiline_txt_a_and_aaaa(self):
        scanner = DNSScanner(RipReport(url="https://example.com"), RipperSettings(url="https://example.com"))

        txt_out = (
            "Server:  dns.google\n"
            "Address:  8.8.8.8\n\n"
            "Non-authoritative answer:\n"
            "example.com\ttext =\n\n"
            '\t"v=spf1 include:_spf.google.com "\n'
            '\t"~all"\n'
        )
        assert scanner._parse_nslookup(txt_out, "TXT", "example.com") == [
            "v=spf1 include:_spf.google.com ~all"
        ]

        a_out = (
            "Server:  dns.google\n"
            "Address:  8.8.8.8\n\n"
            "Non-authoritative answer:\n"
            "Name:    example.com\n"
            "Addresses:  93.184.216.34\n"
            "          93.184.216.35\n"
        )
        assert scanner._parse_nslookup(a_out, "A", "example.com") == [
            "93.184.216.34",
            "93.184.216.35",
        ]

        # NXDOMAIN / empty AAAA answer with IPv6 resolver must NOT return resolver IPv6
        aaaa_nx = (
            "Server:  UnKnown\n"
            "Address:  fe80::1\n\n"
            "*** UnKnown can't find nonexistent.example.com: Non-existent domain\n"
        )
        assert scanner._parse_nslookup(aaaa_nx, "AAAA", "nonexistent.example.com") == []

    def test_dnssec_windows_unknown_query_type_no_false_positive(self):
        scanner = DNSScanner(RipReport(url="https://example.com"), RipperSettings(url="https://example.com"))
        fake_proc = MagicMock(stdout="", stderr="unknown query type: DNSKEY\n")
        with patch("app.scanners.dns.subprocess.run", return_value=fake_proc):
            scanner._check_dnssec("example.com")
        assert not any("DNSSEC Not Enabled" in f.title for f in scanner._findings)

    def test_missing_nslookup_does_not_falsely_report_missing_spf_dmarc(self):
        settings = RipperSettings(url="https://example.com", timeout=5)
        scanner = DNSScanner(RipReport(url="https://example.com"), settings)
        with patch("app.scanners.dns.socket.getaddrinfo", side_effect=OSError("no dns")):
            with patch("app.scanners.dns.subprocess.run", side_effect=FileNotFoundError("nslookup")):
                res = scanner.scan()
        titles = [f.title for f in res.findings]
        assert "Missing SPF Record" not in titles
        assert "Missing DMARC Record" not in titles
        assert "DNSSEC Not Enabled" not in titles

    def test_dmarc_sp_none_not_matched_as_p_none(self):
        scanner = DNSScanner(RipReport(url="https://example.com"), RipperSettings(url="https://example.com"))
        scanner._analyze_dmarc("example.com", "v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com")
        titles = [f.title for f in scanner._findings]
        assert "DMARC Policy: Reject (Strong)" in titles
        assert "DMARC Policy Set to None" not in titles
        assert all(f.url == "https://example.com" for f in scanner._findings)

    def test_dkim_base_domain_fallback_and_revoked_key_ignored(self):
        scanner = DNSScanner(
            RipReport(url="https://app.example.com"),
            RipperSettings(url="https://app.example.com"),
        )

        def fake_query(rtype, dom):
            if dom == "default._domainkey.app.example.com":
                return ["v=DKIM1; p="]  # revoked key!
            if dom == "google._domainkey.example.com":
                return ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ=="]
            return []

        with patch.object(scanner, "_query", side_effect=fake_query):
            scanner._check_dkim("app.example.com")

        dkim_findings = [f for f in scanner._findings if "DKIM Configured" in f.title]
        assert len(dkim_findings) == 1
        assert "google:" in dkim_findings[0].evidence
        assert "default:" not in dkim_findings[0].evidence
        assert dkim_findings[0].url == "https://app.example.com"


# ===========================================================================
# 5. tls.py
# ===========================================================================


class TestTLSScannerFixes:
    def test_mixed_content_case_insensitive_scheme_link_php_extensionless_and_multiple(self, tmp_path):
        php_file = tmp_path / "index.php"
        php_file.write_text(
            '<link rel="stylesheet" href="http://cdn.example.com/a.css">\n'
            '<script src="http://cdn.example.com/b.js"></script>\n'
            '<form action="http://example.com/submit"></form>\n',
            encoding="utf-8",
        )
        extless = tmp_path / "dashboard"
        extless.write_text('<img src="http://img.example.com/logo.png">', encoding="utf-8")

        settings = RipperSettings(url="HTTPS://example.com/")
        report = RipReport(url="HTTPS://example.com/")
        report.files.append(FileResult(url="HTTPS://example.com/index.php", local_path=str(php_file), content_type="text/html"))
        report.files.append(FileResult(url="HTTPS://example.com/dashboard", local_path=str(extless), content_type="text/html"))

        scanner = TLSScanner(report, settings)
        with patch.object(scanner, "_check_certificate"):
            res = scanner.scan()

        # HTTPS uppercase must NOT be flagged as HTTP
        assert not any("Site uses HTTP" in f.title for f in res.findings)
        mixed = [f for f in res.findings if "Mixed content" in f.title]
        assert len(mixed) == 4  # all 3 in php + 1 in extensionless (no break on first match!)

    def test_single_handshake_on_valid_cert_and_url_populated(self):
        settings = RipperSettings(url="https://example.com:8443", timeout=7)
        scanner = TLSScanner(RipReport(url=settings.url), settings)

        fake_ssock = MagicMock()
        fake_ssock.getpeercert.side_effect = lambda binary_form=False: (
            b"DER" if binary_form else {
                "subject": ((("commonName", "example.com"),),),
                "issuer": ((("organizationName", "TestCA"),),),
                "notAfter": "Dec 31 23:59:59 2099 GMT",
            }
        )
        fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_ssock.version.return_value = "TLSv1.3"
        fake_ssock.__enter__ = lambda s: s
        fake_ssock.__exit__ = lambda s, *a: False

        fake_sock = MagicMock()
        fake_sock.__enter__ = lambda s: s
        fake_sock.__exit__ = lambda s, *a: False

        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value = fake_ssock

        with patch("app.scanners.tls.ssl.create_default_context", return_value=fake_ctx):
            with patch.object(scanner, "_open_connection", return_value=fake_sock) as open_mock:
                with patch.object(scanner, "_probe_legacy_protocols"):
                    scanner._check_certificate("example.com", 8443)

        # Exactly 1 handshake on valid cert, honoring timeout=7.0
        assert open_mock.call_count == 1
        assert open_mock.call_args[0][2] == 7.0
        assert len(scanner._findings) >= 2
        assert all(f.url == "https://example.com:8443" for f in scanner._findings)


# ===========================================================================
# 6. tech.py
# ===========================================================================


class TestTechScannerFixes:
    def test_none_report_and_list_headers_safe(self):
        scanner = TechScanner(None, RipperSettings(url="https://example.com"))  # type: ignore[arg-type]
        res = scanner.scan()
        assert res.metadata["technologies_detected"] == 0

        report = RipReport(url="https://example.com")
        report.files.append(
            FileResult(
                url="https://example.com",
                local_path="",
                content_type="text/html",
                response_headers={
                    "Server": ["nginx/1.24.0"],
                    "Set-Cookie": ["PHPSESSID=xyz; Path=/", "_ga=GA1.2.3; Path=/"],
                },
            )
        )
        # Later CDN asset must not overwrite root Server header
        report.files.append(
            FileResult(
                url="https://example.com/static/app.js",
                local_path="",
                content_type="application/javascript",
                response_headers={"Server": "cloudflare"},
            )
        )
        scanner2 = TechScanner(report, RipperSettings(url="https://example.com"))
        res2 = scanner2.scan()
        titles = [f.title for f in res2.findings]
        assert any("Nginx 1.24.0" in t for t in titles)
        assert any("PHP" in t for t in titles)
        assert any("Google Analytics" in t for t in titles)

        # _collect_cookie_names uses its headers parameter directly
        cnames = scanner2._collect_cookie_names({"Set-Cookie": ["laravel_session=1", "csrftoken=2"]})
        assert "laravel_session" in cnames and "csrftoken" in cnames

    def test_version_extraction_js_names_min_js_query_string_and_fp_filters(self, tmp_path):
        html_file = tmp_path / "page"
        html_file.write_text(
            '<html><body class="during-test string-value ghost-button">'
            '<meta name="csrf-token" content="abc">'
            '<script src="https://www.google-analytics.com/analytics.js"></script>'
            '<link rel="stylesheet" href="/css/bootstrap-icons-1.10.0/bootstrap-icons.css">'
            '<script src="/js/moment.min.js"></script>'
            '</body></html>',
            encoding="utf-8",
        )
        js_file = tmp_path / "moment-2.29.1.min.js"
        js_file.write_text("// moment", encoding="utf-8")

        report = RipReport(url="https://example.com")
        report.files.append(FileResult(
            url="https://example.com/page",
            local_path=str(html_file),
            content_type="text/html",
            response_headers={"X-Custom": "express-delivery"},
        ))
        report.files.append(FileResult(
            url="https://example.com/js/moment-2.29.1.min.js?ver=2.29.1",
            local_path=str(js_file),
        ))
        report.files.append(FileResult(
            url="https://example.com/js/jquery.min.js?ver=3.4.1",
            local_path="",
        ))

        scanner = TechScanner(report, RipperSettings(url="https://example.com"))
        assert scanner._extract_version("Moment.js", ["JS file: moment-2.29.1.min.js"], "") == "2.29.1"
        assert scanner._extract_version("Bootstrap", ["HTML: bootstrap-icons-1.10.0/bootstrap.css"], "") is None

        res = scanner.scan()
        titles = [f.title for f in res.findings]
        assert not any("Tailwind CSS" in t for t in titles)
        assert not any("Ghost" in t for t in titles)
        assert not any("Ruby on Rails" in t for t in titles)
        assert not any("Segment" in t for t in titles)
        assert not any("Express" in t for t in titles)
        assert not any("Bootstrap" in t for t in titles)
        assert any("jQuery 3.4.1" in t for t in titles)
        moment_f = [f for f in res.findings if "Moment.js" in f.title]
        assert len(moment_f) == 1 and moment_f[0].severity == Severity.MEDIUM

    def test_moment_without_version_still_flags_deprecation_and_favicon_metadata(self, tmp_path):
        html_file = tmp_path / "index.php"
        html_file.write_text('<script src="/static/moment.min.js"></script>', encoding="utf-8")
        fav_file = tmp_path / "favicon.ico"
        # Jenkins MD5: e974e6451ee2bc32085ceee5144b6c31 — test generic metadata contract via mock/real bytes
        fav_bytes = b"fake-ico"
        fav_file.write_bytes(fav_bytes)
        md5_hex = hashlib.md5(fav_bytes).hexdigest()

        report = RipReport(url="https://example.com")
        report.files.append(FileResult(url="https://example.com/index.php", local_path=str(html_file)))
        report.files.append(FileResult(url="https://example.com/favicon.ico", local_path=str(fav_file)))
        scanner = TechScanner(report, RipperSettings(url="https://example.com"))
        res = scanner.scan()
        moment_f = [f for f in res.findings if "Moment.js" in f.title]
        assert len(moment_f) == 1 and moment_f[0].severity == Severity.MEDIUM

        # Also verify favicon finding metadata completeness when matched
        if md5_hex:
            with patch("hashlib.md5") as mock_md5:
                mock_md5.return_value.hexdigest.return_value = "e974e6451ee2bc32085ceee5144b6c31"
                detected = {}
                scanner._check_favicons(detected)
                jenkins = [f for f in scanner._findings if f.title == "Jenkins"]
                assert len(jenkins) == 1
                assert jenkins[0].url == "https://example.com/favicon.ico"
                assert jenkins[0].cwe and jenkins[0].owasp and jenkins[0].exploit_info


# ===========================================================================
# 7. endpoints.py
# ===========================================================================


class TestEndpointScannerFixes:
    def test_nested_fetch_multi_method_short_paths_and_full_url(self, tmp_path):
        js_file = tmp_path / "bundle.js"
        js_file.write_text(
            """
            fetch('/api/orders', { headers: { 'Authorization': 'Bearer x', meta: { a: 1 } }, method: 'POST' });
            axios.get('/api/items');
            axios.post('/api/items');
            const ws = '/ws';
            const ver = '/v1';
            """,
            encoding="utf-8",
        )
        php_file = tmp_path / "page.php"
        php_file.write_text('<script>axios.delete("/api/users/1")</script>', encoding="utf-8")

        report = RipReport(url="https://example.com")
        report.captured_requests = None  # type: ignore[assignment]
        report.files.append(FileResult(url="https://example.com/bundle.js", local_path=str(js_file)))
        report.files.append(FileResult(url="https://example.com/page.php", local_path=str(php_file)))

        res = EndpointScanner(report, RipperSettings(url="https://example.com")).scan()
        orders = [f for f in res.findings if f.title == "/api/orders"]
        assert len(orders) == 1
        assert orders[0].metadata["method"] == "POST"
        assert orders[0].url == "https://example.com/api/orders"
        assert "curl " in orders[0].poc_curl

        items = [f for f in res.findings if f.title == "/api/items"]
        assert {f.metadata["method"] for f in items} == {"GET", "POST"}
        titles = {f.title for f in res.findings}
        assert "/ws" in titles and "/v1" in titles and "/api/users/1" in titles

    def test_captured_requests_preserves_alternate_subdomain(self):
        report = RipReport(url="https://example.com")
        report.captured_requests = [
            {"url": "https://api.example.com/v2/profile?id=42", "method": "GET", "resource_type": "fetch"},
            {"url": "https://example.com/v2/local?q=1", "method": "GET", "resource_type": "xhr"},
        ]
        res = EndpointScanner(report, RipperSettings(url="https://example.com")).scan()
        sub = [f for f in res.findings if "api.example.com" in f.url]
        assert len(sub) == 1
        assert sub[0].metadata["full_url"] == "https://api.example.com/v2/profile?id=42"
        loc = [f for f in res.findings if f.title == "/v2/local?q=1"]
        assert len(loc) == 1
        assert loc[0].url == "https://example.com/v2/local?q=1"


# ===========================================================================
# 8. javascript.py
# ===========================================================================


class TestJavaScriptScannerFixes:
    def test_no_false_positives_on_comparisons_static_and_minified_bundles(self, tmp_path):
        js_file = tmp_path / "app.min.js"
        # Include comparisons, multi-statement static literal, lodash comment FP, and multiple sinks on 1 line
        pad = "var x=1;" * 40
        js_file.write_text(
            '/* lodash.js */ var v="1.0.0";\n'
            'if (el.innerHTML === "" || location.href === "/home") { a.innerHTML = "ok"; b(); }\n'
            f'a.innerHTML = userInput1; {pad} b.innerHTML = userInput2;\n',
            encoding="utf-8",
        )
        # Missing .map file on disk must not raise FileNotFoundError
        missing_map = tmp_path / "missing.js.map"
        # Extensionless binary file (image/png) must NOT be parsed as HTML
        img_file = tmp_path / "avatar__1234"
        img_file.write_text('<script>eval(userInput)</script>', encoding="utf-8")
        # HTML with outdated library reference in <script src>
        html_file = tmp_path / "index.html"
        html_file.write_text(
            '<html><head><script src="https://cdn.example.com/lodash/4.17.15/lodash.min.js"></script></head></html>',
            encoding="utf-8",
        )

        report = RipReport(url="https://example.com")
        report.files.append(FileResult(url="https://example.com/app.min.js", local_path=str(js_file)))
        report.files.append(FileResult(url="https://example.com/missing.js.map", local_path=str(missing_map)))
        report.files.append(FileResult(url="https://example.com/avatar?id=1", local_path=str(img_file), content_type="image/png"))
        report.files.append(FileResult(url="https://example.com/", local_path=str(html_file), content_type="text/html"))

        res = JavaScriptScanner(report, RipperSettings(url="https://example.com")).scan()
        titles = [f.title for f in res.findings]

        # Comparisons & static literal must not trigger; lodash 1.0.0 comment FP must not trigger
        assert not any("1.0.0" in t for t in titles)
        assert not any("eval()" in t for t in titles)
        assert not any("location.href" in t for t in titles)

        # Both minified innerHTML sinks on line 3 must be caught; wave48
        # dedup keeps one representative per (title, file) with the
        # occurrence total and first snippet context.
        inner_findings = [f for f in res.findings if f.title == "innerHTML assignment"]
        assert len(inner_findings) == 1
        assert inner_findings[0].metadata.get("occurrences") == 2
        assert "userInput1" in inner_findings[0].evidence

        # Outdated Lodash 4.17.15 from HTML <script src> must be caught
        assert any("Outdated Lodash (4.17.15 < 4.17.21)" in t for t in titles)


# ===========================================================================
# 9. forms.py
# ===========================================================================


class TestFormScannerFixes:
    def test_extensionless_html_django_csrf_protocol_relative_and_hidden_values(self, tmp_path):
        login_file = tmp_path / "login"
        login_file.write_text(
            """
            <form action="" method="POST">
                <input type="hidden" name="csrfmiddlewaretoken" value="tok12345">
                <input data-type="password" name="hint" value="abc">
                <input type="hidden" name="price" value="100">
                <input type="hidden" name="is_admin" value="1">
                <input name="fake" action="https://inner.evil.com">
            </form>
            <form action="//evil.org/collect" method="POST">
                <input type="text" name="u">
            </form>
            """,
            encoding="utf-8",
        )
        report = RipReport(url="https://example.com/login")
        report.files.append(FileResult(url="https://example.com/login", local_path=str(login_file), content_type="text/html"))

        res = FormScanner(report, RipperSettings(url="https://example.com/login")).scan()
        titles = [f.title for f in res.findings]

        # Django csrfmiddlewaretoken must satisfy CSRF check on form 1; only form 2 lacks CSRF
        csrf_findings = [f for f in res.findings if f.title == "Form missing CSRF token"]
        assert len(csrf_findings) == 1
        assert "//evil.org/collect" in csrf_findings[0].description

        # data-type="password" must NOT trigger autocomplete finding
        assert "Password field allows autocomplete" not in titles
        # Inner <input action=...> must NOT trigger external domain; //evil.org MUST trigger it
        ext_findings = [f for f in res.findings if f.title == "Form posts to external domain"]
        assert len(ext_findings) == 1
        assert "evil.org" in ext_findings[0].description
        # Short sensitive hidden fields (price="100", is_admin="1") must be caught
        assert "Sensitive hidden field: price" in titles
        assert "Sensitive hidden field: is_admin" in titles


# ===========================================================================
# 10. cookies.py
# ===========================================================================


class TestCookieScannerFixes:
    def test_samesite_none_domain_scope_jwt_null_and_dedup(self):
        # JWT with {"alg": null} and non-dict payload
        h_null = base64.urlsafe_b64encode(b'{"alg":null}').decode().rstrip("=")
        p_ok = base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
        jwt_null = f"{h_null}.{p_ok}.sig"
        p_arr = base64.urlsafe_b64encode(b'[1,2,3]').decode().rstrip("=")
        assert _decode_jwt_part(p_arr) == {}

        report = RipReport(url="https://app.example.com")
        report.files.append(FileResult(
            url="https://app.example.com/page1",
            response_headers={
                "Set-Cookie": [
                    "sid=abc123; HttpOnly; SameSite=None",
                    "prefs=xyz; Secure; HttpOnly; SameSite=None",
                    "redir=https://x.com?domain=evil.com; Secure; HttpOnly; SameSite=Lax",
                    "badscope=1; Secure; HttpOnly; SameSite=Lax; Domain=.example.com",
                    f"jwt={jwt_null}; Secure; HttpOnly; SameSite=Strict",
                ]
            },
        ))
        # Duplicate cookie on second page + captured_requests
        report.files.append(FileResult(
            url="https://app.example.com/page2",
            response_headers={"Set-Cookie": "sid=abc123; HttpOnly; SameSite=None"},
        ))
        report.captured_requests = [
            {
                "url": "https://app.example.com/api/me",
                "headers": {"Set-Cookie": "api_tok=zzz; HttpOnly; SameSite=Lax"},
            }
        ]

        res = CookieScanner(report, RipperSettings(url="https://app.example.com")).scan()
        titles = [f.title for f in res.findings]

        # SameSite=None checks
        assert "Cookie 'sid' uses SameSite=None without Secure flag" in titles
        assert "Cookie 'prefs' uses SameSite=None (cross-site enabled)" in titles
        # Query value ?domain=evil.com must NOT trigger broad domain scope
        assert not any("Cookie 'redir' has broad domain scope" in t for t in titles)
        # Broad domain scope remediation recommends omitting Domain
        broad = [f for f in res.findings if "Cookie 'badscope' has broad domain scope" in f.title]
        assert len(broad) == 1 and "Omit the Domain attribute" in broad[0].remediation
        # Deduplicated sid missing Secure
        assert len([f for f in res.findings if f.title == "Cookie 'sid' missing Secure flag"]) == 1
        # JWT with alg=null did not crash
        assert any("JWT cookie: jwt" in t for t in titles)
        # captured_requests cookie ingested
        assert "Cookie 'api_tok' missing Secure flag" in titles


# ===========================================================================
# 11. headers.py
# ===========================================================================


class TestHeaderScannerFixes:
    def test_cookie_attribute_parsing_csp_hsts_multipage_and_cors_url(self):
        report = RipReport(url="https://example.com")
        report.files.append(FileResult(
            url="https://example.com",
            content_type="text/html",
            response_headers={
                "Strict-Transport-Security": "max-age = 600; includeSubDomains",
                "Content-Security-Policy": (
                    "default-src *; script-src 'self' 'unsafe-inline' 'nonce-abc123'; "
                    "style-src 'self' 'unsafe-inline'; frame-ancestors 'self'"
                ),
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin",
                "Permissions-Policy": "camera=()",
                "Set-Cookie": "is_secure=1; httponly_test=1; samesite_test=1",
            },
        ))
        report.captured_requests = [
            {
                "url": "https://example.com/api/public",
                "headers": {"Access-Control-Allow-Origin": "*"},
            }
        ]

        res = HeaderScanner(report, RipperSettings(url="https://example.com")).scan()
        titles = [f.title for f in res.findings]

        # HSTS max-age with spaces caught
        assert "Weak HSTS max-age" in titles
        # CSP frame-ancestors suppresses Missing: X-Frame-Options
        assert "Missing: X-Frame-Options" not in titles
        # CSP nonce + style-src unsafe-inline + script-src 'self' override default-src * must NOT FP
        assert "CSP allows unsafe-inline" not in titles
        assert not any("CSP contains wildcard" in t for t in titles)
        # Cookie substring false negatives fixed
        assert "Cookie missing Secure flag" in titles
        assert "Cookie missing HttpOnly flag" in titles
        assert "Cookie missing SameSite flag" in titles
        # Captured request wildcard CORS detected with populated Finding.url
        cors_f = [f for f in res.findings if f.title == "Wildcard CORS policy"]
        assert len(cors_f) == 1
        assert cors_f[0].url == "https://example.com/api/public"
