"""Edge-case and robustness tests covering malformed responses, timeouts,
redirects, huge bodies, unicode, IPv6, auth expiry, and crash/hang fixes.
All tests use local fixtures or in-memory stubs only.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import io
import json
import os
import socket
import socketserver
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.ai.client import OllamaClient
from app.auth_context import AuthContext, AuthContextManager, _default_probe_fetcher, load_auth_contexts_file
from app.browser_session import _cookie_expiry, import_browser_session, load_browser_session_file
from app.chains.verifier import ChainVerifier
from app.models import Finding, RipReport, RipperSettings, Severity
from app.recording_proxy import MAX_BODY_BYTES, MAX_HEADER_BYTES, RecordingProxy, _read_body, _read_headers
from app.ripper import WebRipper, _normalize_url, _sanitize_path
from app.scanners.cors import CORSScanner
from app.scanners.jwt import JWTScanner
from app.scanners.oauth import OAuthScanner
from app.scanners.paths import PathScanner
from app.scanners.stored_xss import _origin_of as stored_xss_origin_of
from app.scanners.subdomains import SubdomainScanner
from app.scanners.tls import TLSScanner
from app.templates.models import Template, TemplateMatcher, TemplateRequest
from app.templates.runner import TemplateRunner, _origin_of as runner_origin_of, build_target_variables
from app.traffic_import import import_har, import_raw_http
from app.validation.base import BaseValidator
from app.validation.redirect import OpenRedirectValidator


def _make_jwt(header: dict, payload: dict, sig: str = "c2ln") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode("ascii")
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode("ascii")
    return f"{h}.{p}.{sig}"


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_server(handler_cls):
    server = _ThreadedHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", port


# ---------------------------------------------------------------------------
# 1. RecordingProxy: IPv6 Host/CONNECT, chunked limits, oversized headers
# ---------------------------------------------------------------------------


class TestRecordingProxyEdgeCases:
    def test_forward_ipv6_bare_host_header(self):
        """Bare IPv6 Host: [::1] must not be mangled by rsplit(':', 1)."""
        captured = {}

        async def _run():
            proxy = RecordingProxy(host="127.0.0.1", port=0)

            async def fake_open(host, port):
                captured["host"] = host
                captured["port"] = port
                reader = asyncio.StreamReader()
                reader.feed_data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                reader.feed_eof()

                class _W:
                    def __init__(self):
                        self.buf = bytearray()

                    def write(self, d):
                        self.buf.extend(d)

                    async def drain(self):
                        pass

                    def close(self):
                        pass

                w = _W()
                captured["upstream_writer"] = w
                return reader, w

            class _ClientW:
                def __init__(self):
                    self.buf = bytearray()

                def write(self, d):
                    self.buf.extend(d)

                async def drain(self):
                    pass

                def close(self):
                    pass

            cw = _ClientW()
            with patch("asyncio.open_connection", side_effect=fake_open):
                await proxy._forward("GET", "/hello", {"Host": "[::1]"}, b"", cw, time.perf_counter())
            return proxy, cw

        proxy, _ = asyncio.run(_run())
        assert captured["host"] == "::1"
        assert captured["port"] == 80
        assert proxy.surface.exchanges
        assert proxy.surface.exchanges[0].url == "http://[::1]/hello"

    def test_connect_ipv6_bare_and_bracketed_url(self):
        """CONNECT [::1] and CONNECT [::1]:8443 must preserve IPv6 host & brackets."""
        captured = []

        async def _run(target):
            proxy = RecordingProxy(host="127.0.0.1", port=0)

            async def fake_open(host, port):
                captured.append((target, host, port))
                reader = asyncio.StreamReader()
                reader.feed_eof()

                class _W:
                    def write(self, d):
                        pass

                    async def drain(self):
                        pass

                    def close(self):
                        pass

                return reader, _W()

            cr = asyncio.StreamReader()
            cr.feed_eof()

            class _CW:
                def write(self, d):
                    pass

                async def drain(self):
                    pass

                def close(self):
                    pass

            with patch("asyncio.open_connection", side_effect=fake_open):
                await proxy._handle_connect(target, {}, cr, _CW(), time.perf_counter())
            return proxy

        p1 = asyncio.run(_run("[::1]"))
        p2 = asyncio.run(_run("[::1]:8443"))
        assert captured[0] == ("[::1]", "::1", 443)
        assert captured[1] == ("[::1]:8443", "::1", 8443)
        assert p1.surface.exchanges[0].url == "https://[::1]:443/"
        assert p2.surface.exchanges[0].url == "https://[::1]:8443/"

    def test_chunked_negative_and_huge_chunk_size(self):
        """Negative or oversized chunk sizes must not loop or allocate unboundedly."""
        async def _run(payload: bytes):
            reader = asyncio.StreamReader()
            reader.feed_data(payload)
            reader.feed_eof()
            return await _read_body(reader, {"Transfer-Encoding": "chunked"})

        # Negative chunk size should terminate safely and return empty bytes.
        assert asyncio.run(_run(b"-5\r\nhello\r\n0\r\n\r\n")) == b""
        # Declared huge chunk size (256 MiB) with small payload must cap cleanly without allocating 256 MiB.
        huge = f"{MAX_BODY_BYTES * 4:x}\r\n".encode() + b"A" * 1024
        res = asyncio.run(_run(huge))
        assert len(res) <= MAX_BODY_BYTES

    def test_chunked_unterminated_size_line_bounded(self):
        """A chunk size line with no CRLF must not grow unboundedly in memory."""
        class _EndlessReader:
            def __init__(self):
                self.bytes_read = 0

            async def read(self, n: int) -> bytes:
                self.bytes_read += n
                if self.bytes_read > 256 * 1024:
                    raise AssertionError("unbounded read in chunked size line")
                return b"1" * n

        async def _run():
            reader = _EndlessReader()
            return await _read_body(reader, {"Transfer-Encoding": "chunked"})

        assert asyncio.run(_run()) == b""

    def test_oversized_headers_return_431(self):
        """Requests exceeding MAX_HEADER_BYTES without CRLFCRLF must be rejected, not forwarded."""
        async def _run():
            proxy = RecordingProxy(host="127.0.0.1", port=0)
            reader = asyncio.StreamReader()
            reader.feed_data(b"GET / HTTP/1.1\r\nX-Pad: " + b"A" * (MAX_HEADER_BYTES + 1024))
            reader.feed_eof()

            class _W:
                def __init__(self):
                    self.buf = bytearray()

                def write(self, d):
                    self.buf.extend(d)

                async def drain(self):
                    pass

                def close(self):
                    pass

            writer = _W()
            with patch("asyncio.open_connection") as mock_open:
                await proxy._handle(reader, writer)
                assert not mock_open.called
            return bytes(writer.buf)

        resp = asyncio.run(_run())
        assert resp.startswith(b"HTTP/1.1 431 ")


# ---------------------------------------------------------------------------
# 2. WebRipper: malformed URLs, control chars, huge HTML body, zero timeout
# ---------------------------------------------------------------------------


class TestRipperEdgeCases:
    def test_normalize_url_malformed_ipv6_and_port(self):
        """Malformed URLs must return None instead of raising ValueError."""
        assert _normalize_url("http://[::1/bad", "http://example.com/") is None
        assert _normalize_url("http://example.com:99999/path", "http://example.com/") is None
        assert _normalize_url("http://[::1]:80/path", "http://example.com/") == "http://[::1]/path"

    def test_sanitize_path_strips_control_chars_and_null_bytes(self, tmp_path):
        """Control characters including NUL must be sanitized out of local filenames."""
        url = "http://example.com/foo%00bar/%0abaz?k=v"
        path = _sanitize_path(url, str(tmp_path))
        assert "\x00" not in path
        assert "\n" not in path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(b"ok")

    def test_sanitize_path_handles_lone_surrogate(self, tmp_path):
        """Lone unicode surrogates in URL must not raise UnicodeEncodeError."""
        url = "http://example.com/page?\ud800=\udfff"
        path = _sanitize_path(url, str(tmp_path))
        assert path

    def test_fetch_root_caps_huge_html_body(self, tmp_path):
        """_fetch_root must not buffer unboundedly huge HTML responses."""
        class _HugeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                chunk = b"x" * 65536
                for _ in range(300):  # ~19.6 MB
                    try:
                        self.wfile.write(chunk)
                    except OSError:
                        break

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_HugeHandler)
        try:
            settings = RipperSettings(url=base_url, output_dir=str(tmp_path), timeout=5)
            ripper = WebRipper(settings, lambda e: None)
            import aiohttp

            async def _run():
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
                    return await ripper._fetch_root(session)

            # Temporarily shrink HTML cap to keep test fast and deterministic.
            with patch("app.ripper._MAX_HTML_BYTES", 256 * 1024):
                ok = asyncio.run(_run())
            assert ok is True
            assert len(ripper._root_html) <= 256 * 1024
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# 3. AuthContext: stale headers on refresh, non-str body, huge probe, BOM
# ---------------------------------------------------------------------------


class TestAuthContextEdgeCases:
    def test_update_from_token_clears_stale_authorization_header(self):
        ctx = AuthContext(
            name="api",
            auth_type="bearer",
            token="old-token",
            headers={"Authorization": "Bearer old-token", "X-Env": "lab"},
        )
        ctx.update_from({"token": "new-token"})
        hdrs = ctx.build_headers()
        assert hdrs["Authorization"] == "Bearer new-token"
        assert hdrs["X-Env"] == "lab"

    def test_update_from_cookies_clears_stale_cookie_header(self):
        ctx = AuthContext(
            name="web",
            auth_type="cookie",
            cookies="sid=old",
            headers={"Cookie": "sid=old", "X-App": "demo"},
        )
        ctx.update_from({"cookies": "sid=new"})
        hdrs = ctx.build_headers()
        assert hdrs["Cookie"] == "sid=new"
        assert hdrs["X-App"] == "demo"

    def test_is_session_valid_handles_bytes_and_none_body(self):
        ctx = AuthContext(
            name="web",
            auth_type="cookie",
            cookies="sid=abc",
            probe_url="http://127.0.0.1:8080/me",
            probe_marker="alice",
        )
        mgr = AuthContextManager({"web": ctx})
        valid_b, reason_b = mgr.is_session_valid(fetcher=lambda u, h, t: (200, {}, b"hello alice"))
        assert valid_b is True and reason_b == "valid"

        valid_n, reason_n = mgr.is_session_valid(fetcher=lambda u, h, t: (200, {}, None))
        assert valid_n is False and "marker_missing" in reason_n

    def test_default_probe_fetcher_caps_huge_body(self):
        class _HugeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                chunk = b"A" * 65536
                for _ in range(40):  # ~2.6 MB
                    try:
                        self.wfile.write(chunk)
                    except OSError:
                        break

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_HugeHandler)
        try:
            with patch("app.auth_context._MAX_PROBE_BODY_BYTES", 128 * 1024):
                status, _, body = _default_probe_fetcher(base_url, {}, 5.0)
            assert status == 200
            assert len(body) <= 128 * 1024
        finally:
            srv.shutdown()
            srv.server_close()

    def test_load_auth_contexts_file_handles_utf8_bom(self, tmp_path):
        cfg = tmp_path / "auth.json"
        cfg.write_bytes(b"\xef\xbb\xbf" + json.dumps({
            "user": {"auth_type": "bearer", "token": "tok-1"}
        }).encode("utf-8"))
        ctxs = load_auth_contexts_file(str(cfg))
        assert "user" in ctxs
        assert ctxs["user"].token == "tok-1"

    def test_from_dict_rejects_malformed_int_fields(self):
        with pytest.raises(ValueError):
            AuthContext.from_dict("bad", {"auth_type": "none", "probe_expected_status": "abc"})
        with pytest.raises(ValueError):
            AuthContext.from_dict("bad", {"auth_type": "none", "max_reauth_attempts": True})


# ---------------------------------------------------------------------------
# 4. Browser session import: bool/NaN/Inf expiry, malformed storage, BOM, CRLF
# ---------------------------------------------------------------------------


class TestBrowserSessionEdgeCases:
    def test_cookie_expiry_ignores_bool_nan_inf(self):
        assert _cookie_expiry({"expires": True}) is None
        assert _cookie_expiry({"expires": False}) is None
        assert _cookie_expiry({"expires": float("nan")}) is None
        assert _cookie_expiry({"expires": float("inf")}) is None
        assert _cookie_expiry({"expires": 1893456000}) == 1893456000.0

    def test_import_bool_expiry_does_not_drop_cookie(self):
        imported = import_browser_session([
            {"name": "sid", "value": "abc", "domain": "example.com", "expires": True}
        ])
        assert "sid" in imported.cookie_names
        assert "sid" not in imported.expired_names

    def test_import_handles_non_list_origin_localstorage(self):
        imported = import_browser_session({
            "cookies": [{"name": "sid", "value": "abc", "domain": "example.com"}],
            "origins": [{"origin": "https://example.com", "localStorage": 123}],
        })
        assert "sid" in imported.cookie_names

    def test_import_strips_crlf_from_cookie_name_and_value(self):
        imported = import_browser_session([
            {"name": "sid\r\nX-Injected", "value": "abc\r\nEvil: 1", "domain": "example.com"}
        ])
        hdr = imported.contexts["browser-example-com"].build_headers()["Cookie"]
        assert "\r" not in hdr and "\n" not in hdr

    def test_load_browser_session_file_handles_utf8_bom_and_bad_bytes(self, tmp_path):
        f = tmp_path / "cookies.json"
        f.write_bytes(b"\xef\xbb\xbf" + json.dumps([
            {"name": "sid", "value": "ok", "domain": "example.com"}
        ]).encode("utf-8"))
        imported = load_browser_session_file(str(f))
        assert "sid" in imported.cookie_names

        f2 = tmp_path / "bad.txt"
        f2.write_bytes(b"sid=val\xff; user=alice")
        imported2 = load_browser_session_file(str(f2))
        assert "sid" in imported2.cookie_names


# ---------------------------------------------------------------------------
# 5. JWTScanner: bool/NaN/Inf exp claim & bounded body read
# ---------------------------------------------------------------------------


class TestJWTScannerEdgeCases:
    def test_jwt_exp_bool_nan_inf_reported_as_malformed(self):
        for bad_exp in (True, False, float("nan"), float("inf"), 1e30):
            # Build JSON manually for NaN/Inf edge cases.
            h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            if isinstance(bad_exp, float) and (bad_exp != bad_exp or bad_exp == float("inf")):
                raw_payload = '{"sub":"u","exp":' + ("NaN" if bad_exp != bad_exp else "Infinity") + '}'
            else:
                raw_payload = json.dumps({"sub": "u", "exp": bad_exp})
            p = base64.urlsafe_b64encode(raw_payload.encode()).rstrip(b"=").decode()
            tok = f"{h}.{p}.sig"
            scanner = JWTScanner(RipReport(url="http://127.0.0.1"), RipperSettings(url="http://127.0.0.1", auth_token=tok))
            res = scanner.scan()
            titles = [f.title for f in res.findings]
            assert "JWT Malformed exp Claim" in titles, f"Failed for exp={bad_exp!r}: {titles}"
            assert "JWT Already Expired" not in titles
            assert "JWT Long-Lived Token" not in titles


# ---------------------------------------------------------------------------
# 6. OAuthScanner: malformed Location & bounded discovery read
# ---------------------------------------------------------------------------


class TestOAuthScannerEdgeCases:
    def test_oauth_malformed_location_does_not_crash(self):
        class _BadRedirect(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://[::1/broken")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_BadRedirect)
        try:
            auth_url = f"{base_url}/oauth/authorize?client_id=abc&response_type=code&redirect_uri={base_url}/cb"
            settings = RipperSettings(url=base_url, authorized=True, timeout=5)
            report = RipReport(url=base_url, pages=[auth_url])
            scanner = OAuthScanner(report, settings)
            res = scanner.scan()
            assert res is not None
        finally:
            srv.shutdown()
            srv.server_close()

    def test_oauth_discovery_caps_huge_body(self):
        class _HugeDiscovery(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                chunk = b" " * 65536
                for _ in range(30):  # ~2 MB
                    try:
                        self.wfile.write(chunk)
                    except OSError:
                        break

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_HugeDiscovery)
        try:
            scanner = OAuthScanner(RipReport(url=base_url), RipperSettings(url=base_url, timeout=5))
            res = scanner.scan()
            assert res is not None
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# 7. TLSScanner: malformed port & IPv6 proxy CONNECT
# ---------------------------------------------------------------------------


class TestTLSScannerEdgeCases:
    def test_tls_malformed_port_does_not_crash(self):
        settings = RipperSettings(url="https://example.com:99999/")
        scanner = TLSScanner(RipReport(url=settings.url), settings)
        res = scanner.scan()
        assert res is not None

    def test_tls_proxy_connect_brackets_ipv6(self):
        sent = []

        class _FakeSock:
            def sendall(self, data):
                sent.append(data)

            def recv(self, n):
                return b"HTTP/1.1 200 Connection established\r\n\r\n"

            def close(self):
                pass

        settings = RipperSettings(url="https://[::1]:8443/", proxy="http://127.0.0.1:8080")
        scanner = TLSScanner(RipReport(url=settings.url), settings)
        with patch("socket.create_connection", return_value=_FakeSock()):
            scanner._open_connection("::1", 8443, 5.0)
        assert sent
        assert sent[0].startswith(b"CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n")


# ---------------------------------------------------------------------------
# 8. CORSScanner: IPv6 target does not send malformed evil.::1 Origin
# ---------------------------------------------------------------------------


class TestCORSScannerEdgeCases:
    def test_cors_skips_invalid_subdomain_prefix_origins_for_ipv6(self):
        origins_seen = []
        settings = RipperSettings(url="http://[::1]:8080/", timeout=5)
        scanner = CORSScanner(RipReport(url=settings.url), settings)

        async def fake_test_origin(session, url, origin, proxy, host, probe_type=""):
            origins_seen.append(origin)
            return False

        with patch.object(scanner, "_test_origin", side_effect=fake_test_origin):
            asyncio.run(scanner._test_cors("http://[::1]:8080", "::1", scheme="http"))

        assert "https://evil-attacker.com" in origins_seen
        assert "null" in origins_seen
        assert not any("::1" in o for o in origins_seen)


# ---------------------------------------------------------------------------
# 9. SubdomainScanner: sub-second timeout must not become 0
# ---------------------------------------------------------------------------


class TestSubdomainScannerEdgeCases:
    def test_subsecond_timeout_not_truncated_to_zero(self):
        captured = {}
        settings = RipperSettings(url="https://example.com", timeout=0.5)
        scanner = SubdomainScanner(RipReport(url=settings.url), settings)

        orig_client_timeout = __import__("aiohttp").ClientTimeout

        def spy_timeout(*args, **kwargs):
            captured["total"] = kwargs.get("total")
            return orig_client_timeout(*args, **kwargs)

        with patch("app.scanners.subdomains.aiohttp.ClientTimeout", side_effect=spy_timeout):
            asyncio.run(scanner._check_subdomains_takeover([]))
        assert captured["total"] is not None and captured["total"] > 0


# ---------------------------------------------------------------------------
# 10. PathScanner: malformed redirect Location
# ---------------------------------------------------------------------------


class TestPathScannerEdgeCases:
    def test_is_homepage_redirect_malformed_location(self):
        assert PathScanner._is_homepage_redirect("http://[::1/bad", "http://127.0.0.1:8080") is False


# ---------------------------------------------------------------------------
# 11. stored_xss: malformed port in _origin_of
# ---------------------------------------------------------------------------


class TestStoredXSSEdgeCases:
    def test_origin_of_malformed_port(self):
        assert stored_xss_origin_of("http://example.com:bad/") == ""
        assert stored_xss_origin_of("http://example.com:99999/") == ""
        assert stored_xss_origin_of("http://[::1]:8080/x") == "http://[::1]:8080"


# ---------------------------------------------------------------------------
# 12. TemplateRunner: malformed port, malformed redirect, auth header leak
# ---------------------------------------------------------------------------


class TestTemplateRunnerEdgeCases:
    def test_origin_of_and_build_vars_malformed_port(self):
        assert runner_origin_of("http://example.com:99999/") == ""
        vars_ = build_target_variables("http://example.com:99999/api")
        assert vars_["Host"] == "example.com"
        assert vars_["Port"] == "80"

    def test_dispatch_strips_auth_headers_on_cross_origin_redirect(self):
        seen_headers = []

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen_headers.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", other_url + "/dest")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        srv1, base1, _ = _start_server(_RedirectHandler)
        srv2, other_url, _ = _start_server(_RedirectHandler)
        try:
            settings = RipperSettings(
                url=base1,
                include_external=True,
                auth_token="secret-tok",
                auth_cookie="sid=secret-cookie",
            )
            runner = TemplateRunner(settings=settings, clustering=False, calibration=False)
            from app.templates.models import TemplateRunReport
            rep = TemplateRunReport(target=base1, budget_limit=10)
            hdrs = runner._build_base_headers()
            res = runner._dispatch(
                base1 + "/start", "GET", hdrs, "", base1, "tpl-1", rep, follow_redirects=True
            )
            assert res is not None and res.status == 200
            start_hdrs = next(h for p, h in seen_headers if p == "/start")
            dest_hdrs = next(h for p, h in seen_headers if p == "/dest")
            assert "authorization" in start_hdrs
            assert "cookie" in start_hdrs
            assert "authorization" not in dest_hdrs
            assert "cookie" not in dest_hdrs
        finally:
            srv1.shutdown()
            srv1.server_close()
            srv2.shutdown()
            srv2.server_close()

    def test_dispatch_malformed_redirect_location_does_not_crash(self):
        class _BadLocHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://[::1/invalid")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_BadLocHandler)
        try:
            settings = RipperSettings(url=base_url, include_external=True)
            runner = TemplateRunner(settings=settings, clustering=False, calibration=False)
            from app.templates.models import TemplateRunReport
            rep = TemplateRunReport(target=base_url, budget_limit=10)
            res = runner._dispatch(
                base_url + "/r", "GET", runner._build_base_headers(), "", base_url, "tpl-bad", rep, follow_redirects=True
            )
            assert res is not None and res.status in (0, 302)
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# 13. OpenRedirectValidator: malformed Location header
# ---------------------------------------------------------------------------


class TestRedirectValidatorEdgeCases:
    def test_malformed_location_header_does_not_crash(self):
        class _BadLoc(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://[::1/broken")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_BadLoc)
        try:
            f = Finding(
                severity=Severity.MEDIUM,
                category="redirect",
                title="Open Redirect candidate",
                description="Candidate open redirect.",
                url=f"{base_url}/go?next=/home",
                metadata={"parameter": "next"},
            )
            v = OpenRedirectValidator(RipperSettings(url=base_url, timeout=5))
            out = v.validate(f)
            assert out.confidence == "POSSIBLE"
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# 14. BaseValidator: bounded response body read
# ---------------------------------------------------------------------------


class TestBaseValidatorEdgeCases:
    def test_send_request_caps_huge_body(self):
        class _Huge(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                chunk = b"Z" * 65536
                for _ in range(40):
                    try:
                        self.wfile.write(chunk)
                    except OSError:
                        break

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_Huge)
        try:
            v = BaseValidator(RipperSettings(url=base_url, timeout=5))
            with patch("app.validation.base._MAX_RESPONSE_BYTES", 128 * 1024):
                resp = v.send_request(base_url)
            assert resp.status == 200
            assert len(resp.body) <= 128 * 1024
        finally:
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------------------
# 15. ChainVerifier: IPv6 port check & bounded HTTP probe body
# ---------------------------------------------------------------------------


class TestChainVerifierEdgeCases:
    def test_check_port_open_supports_ipv6(self):
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("::1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
        except OSError:
            pytest.skip("IPv6 loopback unavailable in this environment")

        def _accept():
            try:
                conn, _ = sock.accept()
                conn.sendall(b"HELLO\r\n")
                conn.close()
            except OSError:
                pass
            finally:
                sock.close()

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        verifier = ChainVerifier()
        is_open, _banner = verifier.check_port_open("[::1]", port, timeout=2.0)
        assert is_open is True


# ---------------------------------------------------------------------------
# 16. traffic_import: malformed HAR status/cookies/URL
# ---------------------------------------------------------------------------


class TestTrafficImportEdgeCases:
    def test_import_har_malformed_status_and_cookies_and_url(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://example.com/ok",
                            "cookies": "not-a-list",
                            "headers": [],
                        },
                        "response": {"status": "200 OK", "headers": [], "content": {}},
                    },
                    {
                        "request": {"method": "GET", "url": "http://[::1/bad", "headers": []},
                        "response": {"status": 200, "headers": [], "content": {}},
                    },
                ]
            }
        }
        surface = import_har(har)
        assert len(surface.exchanges) == 1
        assert surface.exchanges[0].status == 0


# ---------------------------------------------------------------------------
# 17. OllamaClient: malformed / non-dict JSON responses
# ---------------------------------------------------------------------------


class TestOllamaClientEdgeCases:
    @pytest.mark.parametrize("payload", [b"<html>not json</html>", b"[1,2,3]", b"42", b'{"choices": ["bad"]}'])
    def test_chat_and_generate_handle_malformed_json(self, payload):
        class _BadJSON(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        srv, base_url, _ = _start_server(_BadJSON)
        try:
            client = OllamaClient(base_url=base_url, timeout=5)
            if payload == b'{"choices": ["bad"]}':
                # Valid Ollama object (missing message) returns empty string safely.
                assert client.chat([{"role": "user", "content": "hi"}]) == ""
                assert client.generate("hi") == ""
            else:
                with pytest.raises(RuntimeError):
                    client.chat([{"role": "user", "content": "hi"}])
                with pytest.raises(RuntimeError):
                    client.generate("hi")
            openai_client = OllamaClient(base_url=base_url + "/v1", timeout=5)
            with pytest.raises(RuntimeError):
                openai_client.chat([{"role": "user", "content": "hi"}])
        finally:
            srv.shutdown()
            srv.server_close()
