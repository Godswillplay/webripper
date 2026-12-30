"""Wave9 held-out regression: session cookies on IP-address hosts.

aiohttp's default CookieJar drops cookies for IP hosts (unsafe=False), so a
target on 127.0.0.1 / an internal IP that sets a session cookie and redirects
to a ;jsessionid= login URL loops forever (TooManyRedirects) and WebRipper
reported a live target as unreachable. Found on a held-out local target;
the fixture below is generic (any IP-hosted app with cookie-gated redirect).
"""
from __future__ import annotations

import asyncio
import http.server
import threading

from app.models import RipperSettings
from app.ripper import WebRipper


class _CookieGateHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        if self.path.startswith("/app/login"):
            if "JSESSIONID=abc123" in cookie:
                body = b"<html><title>Login</title><body>login form</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                # No cookie came back: issue a fresh session and redirect
                # again (this is what loops when the jar drops IP cookies).
                self.send_response(302)
                self.send_header("Set-Cookie", "JSESSIONID=abc123; Path=/app; HttpOnly")
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{self.server.server_port}"
                    "/app/login;jsessionid=abc123",
                )
                self.send_header("Content-Length", "0")
                self.end_headers()
        elif self.path in ("/app", "/app/"):
            self.send_response(302)
            self.send_header("Set-Cookie", "JSESSIONID=abc123; Path=/app; HttpOnly")
            self.send_header(
                "Location",
                f"http://127.0.0.1:{self.server.server_port}"
                "/app/login;jsessionid=abc123",
            )
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, *args):
        pass


def test_ip_host_session_cookie_redirect_is_followed(tmp_path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CookieGateHandler)
    port = srv.server_port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        settings = RipperSettings(
            url=f"http://127.0.0.1:{port}/app",
            output_dir=str(tmp_path),
            timeout=5,
            depth=1,
            dynamic_capture=False,
        )
        ripper = WebRipper(settings, lambda e: None)
        report = asyncio.run(ripper.run())
        assert report.unreachable is False
        assert "login form" in ripper._root_html or report.pages_crawled >= 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_js_sink_flood_is_capped_per_file(tmp_path):
    """Minified vendored bundles must not emit dozens of identical HIGH
    sink findings (held-out target: 48 HIGH from one swagger-ui bundle)."""
    from app.models import FileResult, RipReport
    from app.scanners.javascript import JavaScriptScanner

    js = tmp_path / "bundle.js"
    js.write_text(
        ";".join(f"el{i}.innerHTML=userInput{i}" for i in range(30)),
        encoding="utf-8",
    )
    report = RipReport(url="http://127.0.0.1/")
    report.files.append(
        FileResult(url="http://127.0.0.1/bundle.js", local_path=str(js))
    )
    res = JavaScriptScanner(
        report, RipperSettings(url="http://127.0.0.1/")
    ).scan()
    inner = [f for f in res.findings if f.title == "innerHTML assignment"]
    assert 1 <= len(inner) <= 3
    assert inner[0].metadata.get("occurrences", 0) >= 30


def test_scenario_auth_challenge_is_not_verified_access(tmp_path):
    """A 401 auth challenge proves exposure of a login surface, not
    unauthenticated access: canary validator must not VERIFY it."""
    from app.models import Finding, Severity
    from app.validation.canaries import CanaryValidator

    class _AuthHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/manager/html":
                body = b"<title>401 Unauthorized</title>Tomcat Manager"
                self.send_response(401)
                self.send_header(
                    "WWW-Authenticate", 'Basic realm="Tomcat Manager Application"'
                )
            else:
                body = b"<html>home</html>"
                self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
    port = srv.server_port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        finding = Finding(
            severity=Severity.CRITICAL,
            category="paths",
            title="Scenario: Admin Console Unauthenticated Access",
            description="x",
            evidence="x",
            url=f"http://127.0.0.1:{port}/manager/html",
            remediation="x",
            confidence="LIKELY",
            metadata={
                "scenario_id": "TEST-AUTH-001",
                "probe_method": "GET",
                "probe_path": "/manager/html",
                "match_regex": r"Www-Authenticate:\s*Basic.*Tomcat",
                "negative_regex": r"404 Not Found",
            },
        )
        out = CanaryValidator().validate(finding)
        assert out.confidence != "VERIFIED"
        assert out.severity != Severity.CRITICAL
    finally:
        srv.shutdown()
        srv.server_close()


def test_auth_flow_form_encoded_register_login(tmp_path):
    """Classic form apps (register.mvc + agree checkbox + cookie login)
    must bootstrap under --authorized, not only JSON APIs."""
    import urllib.parse

    from app.scanners.auth_flow import AuthFlowScanner, _Endpoint

    users = {}

    class _FormAuth(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length).decode()
            form = urllib.parse.parse_qs(raw)
            if self.path == "/app/register.mvc":
                # Legacy field limits: long generated identities rejected.
                if (form.get("agree") != ["agree"] or not form.get("username")
                        or len(form["username"][0]) > 14
                        or len(form.get("password", [""])[0]) > 10):
                    body = b"agree required"
                    self.send_response(200)
                else:
                    users[form["username"][0]] = form["password"][0]
                    body = b""
                    self.send_response(302)
                    self.send_header("Location", "/app/login")
            elif self.path == "/app/login":
                user = form.get("username", [""])[0]
                if users.get(user) and users[user] == form.get("password", [""])[0]:
                    body = b""
                    self.send_response(302)
                    self.send_header("Location", "/app/home")
                    self.send_header(
                        "Set-Cookie", f"JSESSIONID=sess-{user}; Path=/app; HttpOnly"
                    )
                else:
                    body = b"bad login"
                    self.send_response(200)
            else:
                body = b"nf"
                self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FormAuth)
    port = srv.server_port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        settings = RipperSettings(
            url=f"http://127.0.0.1:{port}/app", authorized=True, timeout=5
        )
        scanner = AuthFlowScanner.__new__(AuthFlowScanner)
        scanner._settings = settings
        scanner._report = None
        scanner._recon = None
        scanner._callback = lambda e: None
        scanner._findings = []
        scanner._anomalies = []
        scanner._anomaly_keys = set()
        scanner._ua_index = 0

        register = _Endpoint(
            "POST",
            f"http://127.0.0.1:{port}/app/register.mvc",
            ["username", "password", "matchingPassword"],
        )
        login = _Endpoint(
            "POST", f"http://127.0.0.1:{port}/app/login",
            ["username", "password"],
        )
        # Discovery regexes must recognise these classic paths.
        from app.scanners.auth_flow import _LOGIN_RE, _REGISTER_RE

        assert AuthFlowScanner._find([register], _REGISTER_RE, ("POST",)) is register
        assert AuthFlowScanner._find(
            [_Endpoint("GET", f"http://127.0.0.1:{port}/app/registration", [])],
            _REGISTER_RE, ("POST",),
        ) is not None
        assert AuthFlowScanner._find([login], _LOGIN_RE, ("POST",)) is login

        async def _run():
            import aiohttp

            async with aiohttp.ClientSession(
                cookie_jar=aiohttp.CookieJar(unsafe=True)
            ) as session:
                return await scanner._register_and_login(session, register, login)

        ident = asyncio.run(_run())
        assert ident is not None
        assert ident["token"].startswith("cookie:JSESSIONID=")
    finally:
        srv.shutdown()
        srv.server_close()
