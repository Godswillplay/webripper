"""Round 3 Detection Depth tests — local fixtures only, no external network.

Covers:
  1. SSTI (Server-Side Template Injection) with two-round random arithmetic proof + negative controls
  2. CRLF / HTTP Response Splitting header injection with baseline + body-reflection negative controls
  3. Modern JWT checks: embedded jwk, untrusted/HTTP jku & x5u, suspicious kid, active stripped-signature replay
  4. Modern OAuth/OIDC checks: missing nonce for id_token, response_mode=query with tokens,
     weak state, non-HTTPS discovery endpoints, redirect_uri parser-confusion bypasses
  5. Access control path-normalization ACL bypass with SPA catch-all negative control
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from app.models import FileResult, RipReport, RipperSettings
from app.scanners.access import AccessScanner
from app.scanners.jwt import JWTScanner, decode_jwt
from app.scanners.oauth import OAuthScanner
from app.scanners.vulns import VulnScanner
from app.validation import ValidationEngine
from app.validation.receipt import verify_receipt_evidence


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _stop_server(server):
    server.shutdown()
    server.server_close()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_jwt(header, payload, secret="a-strong-non-dict-secret-xyz-999"):
    head = _b64(json.dumps(header, separators=(",", ":")).encode())
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    if str(header.get("alg", "")).lower() == "none":
        return f"{head}.{body}."
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


def _eval_simple_expr(expr: str) -> str:
    m = re.fullmatch(r"\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*", expr)
    if not m:
        return expr
    return str(int(m.group(1)) * int(m.group(2)))


# ---------------------------------------------------------------------------
# 1. SSTI (Server-Side Template Injection)
# ---------------------------------------------------------------------------


class TestSSTI:
    def test_ssti_jinja_verified_with_two_round_proof(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urlparse(self.path)
                val = (parse_qs(p.query).get("name") or [""])[0]
                rendered = re.sub(r"\{\{([^}]+)\}\}", lambda m: _eval_simple_expr(m.group(1)), val)
                body = f"<html><body>Hello {rendered}</body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base = _start_server(Handler)
        try:
            url = f"{base}/greet?name=alice"
            report = RipReport(url=base, pages=[url], files=[
                FileResult(url=url, status=200, content_type="text/html"),
            ])
            settings = RipperSettings(url=base, timeout=5, delay=0.0, authorized=True)
            res = VulnScanner(report, settings).scan()
            ssti = [f for f in res.findings if "ssti" in f.title.lower()]
            assert len(ssti) == 1
            f = ssti[0]
            assert f.confidence == "LIKELY"
            f = ValidationEngine(settings).validate_finding(f)
            assert f.confidence == "VERIFIED"
            assert f.metadata.get("cwe") == "CWE-1336"
            assert f.metadata.get("proof_attached") is True
            assert f.metadata["proof"]["extra"]["negative_control"]["confirmation_round_passed"] is True
            assert verify_receipt_evidence(f) == (True, None)
        finally:
            _stop_server(server)

    def test_ssti_raw_echo_not_flagged(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                import html as html_mod
                p = urlparse(self.path)
                val = (parse_qs(p.query).get("q") or [""])[0]
                body = f"<html><body>Search: {html_mod.escape(val)}</body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base = _start_server(Handler)
        try:
            url = f"{base}/search?q=hello"
            report = RipReport(url=base, pages=[url], files=[
                FileResult(url=url, status=200, content_type="text/html"),
            ])
            settings = RipperSettings(url=base, timeout=5, delay=0.0, authorized=True)
            res = VulnScanner(report, settings).scan()
            assert not [f for f in res.findings if "ssti" in f.title.lower()]
        finally:
            _stop_server(server)

    def test_ssti_single_flaky_eval_not_verified(self):
        """If only the first probe evaluates and the confirmation round echoes literally, do not mark VERIFIED."""
        calls = {"n": 0}
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urlparse(self.path)
                val = (parse_qs(p.query).get("name") or [""])[0]
                if "${" in val:
                    with lock:
                        calls["n"] += 1
                        first = calls["n"] == 1
                    rendered = re.sub(r"\$\{([^}]+)\}", lambda m: _eval_simple_expr(m.group(1)), val) if first else val
                else:
                    rendered = val
                body = f"<html><body>{rendered}</body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base = _start_server(Handler)
        try:
            url = f"{base}/tpl?name=bob"
            report = RipReport(url=base, pages=[url], files=[
                FileResult(url=url, status=200, content_type="text/html"),
            ])
            settings = RipperSettings(url=base, timeout=5, delay=0.0, authorized=True)
            res = VulnScanner(report, settings).scan()
            ssti = [ValidationEngine(settings).validate_finding(f) for f in res.findings if "ssti" in f.title.lower()]
            assert not [f for f in ssti if f.confidence == "VERIFIED"]
        finally:
            _stop_server(server)


# ---------------------------------------------------------------------------
# 2. CRLF / HTTP Response Splitting Injection
# ---------------------------------------------------------------------------


class TestCRLF:
    def test_crlf_injected_response_header_verified(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urlparse(self.path)
                val = (parse_qs(p.query).get("lang") or ["en"])[0]
                # Deliberately vulnerable header construction
                raw_lines = [
                    "HTTP/1.1 200 OK",
                    "Content-Type: text/plain",
                    f"X-Lang: {val}",
                    "Content-Length: 2",
                    "Connection: close",
                    "",
                    "ok",
                ]
                self.wfile.write("\r\n".join(raw_lines).encode("latin-1"))

        server, base = _start_server(Handler)
        try:
            url = f"{base}/prefs?lang=en"
            report = RipReport(url=base, pages=[url], files=[
                FileResult(url=url, status=200, content_type="text/plain"),
            ])
            settings = RipperSettings(url=base, timeout=5, delay=0.0, authorized=True)
            res = VulnScanner(report, settings).scan()
            crlf = [f for f in res.findings if "crlf" in f.title.lower()]
            assert len(crlf) == 1
            f = crlf[0]
            assert f.confidence == "LIKELY"
            f = ValidationEngine(settings).validate_finding(f)
            assert f.confidence == "VERIFIED"
            assert f.metadata.get("cwe") == "CWE-93"
            assert f.metadata.get("proof_attached") is True
            assert verify_receipt_evidence(f) == (True, None)
        finally:
            _stop_server(server)

    def test_crlf_body_reflection_not_flagged(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urlparse(self.path)
                val = (parse_qs(p.query).get("lang") or ["en"])[0]
                body = f"echo={val}".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base = _start_server(Handler)
        try:
            url = f"{base}/prefs?lang=en"
            report = RipReport(url=base, pages=[url], files=[
                FileResult(url=url, status=200, content_type="text/plain"),
            ])
            settings = RipperSettings(url=base, timeout=5, delay=0.0, authorized=True)
            res = VulnScanner(report, settings).scan()
            assert not [f for f in res.findings if "crlf" in f.title.lower()]
        finally:
            _stop_server(server)


# ---------------------------------------------------------------------------
# 3. Modern JWT Attacks
# ---------------------------------------------------------------------------


class TestJWTModern:
    def test_jwt_passive_jwk_jku_x5u_and_kid_checks(self):
        exp = int(time.time()) + 3600
        tok_jwk = _make_jwt(
            {"alg": "RS256", "typ": "JWT", "jwk": {"kty": "RSA", "n": "abc", "e": "AQAB"}},
            {"sub": "1", "exp": exp},
        )
        tok_jku = _make_jwt(
            {"alg": "RS256", "typ": "JWT", "jku": "http://attacker.example/jwks.json"},
            {"sub": "2", "exp": exp},
        )
        tok_kid = _make_jwt(
            {"alg": "HS256", "typ": "JWT", "kid": "../../../dev/null"},
            {"sub": "3", "exp": exp},
        )
        tok_kid_sqli = _make_jwt(
            {"alg": "HS256", "typ": "JWT", "kid": "' UNION SELECT 'key'--"},
            {"sub": "4", "exp": exp},
        )
        tok_x5u = _make_jwt(
            {"alg": "RS256", "typ": "JWT", "x5u": "https://evil.example/cert.pem"},
            {"sub": "5", "exp": exp},
        )
        base = "https://app.example.com"
        report = RipReport(url=base, captured_requests=[
            {"url": f"{base}/api/1", "headers": {"Authorization": f"Bearer {tok_jwk}"}},
            {"url": f"{base}/api/2", "headers": {"Authorization": f"Bearer {tok_jku}"}},
            {"url": f"{base}/api/3", "headers": {"Authorization": f"Bearer {tok_kid}"}},
            {"url": f"{base}/api/4", "headers": {"Authorization": f"Bearer {tok_kid_sqli}"}},
            {"url": f"{base}/api/5", "headers": {"Authorization": f"Bearer {tok_x5u}"}},
        ])
        res = JWTScanner(report, RipperSettings(url=base)).scan()
        titles = [f.title for f in res.findings]
        assert any("jwk" in t.lower() and "embedded" in t.lower() for t in titles)
        assert any("jku" in t.lower() for t in titles)
        assert any("x5u" in t.lower() for t in titles)
        assert any("kid" in t.lower() and "traversal" in t.lower() for t in titles)
        assert any("kid" in t.lower() and "sql" in t.lower() for t in titles)
        for f in res.findings:
            assert verify_receipt_evidence(f) == (True, None)

    def test_jwt_active_stripped_signature_replay(self):
        """Server rejects alg=none and bogus sig, but accepts original alg with empty signature."""
        def _run_fixture(accept_empty_sig: bool):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    if urlparse(self.path).path != "/api/me":
                        self.send_response(404)
                        self.end_headers()
                        return
                    auth = self.headers.get("Authorization", "")
                    tok = auth.removeprefix("Bearer ").strip()
                    decoded = decode_jwt(tok) if tok else None
                    if decoded:
                        hdr, _pay, sig = decoded
                        if hdr.get("alg") == "HS256" and sig == "" and accept_empty_sig:
                            body = json.dumps({"user": "alice", "role": "admin"}).encode()
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                    body = b'{"error":"unauthorized"}'
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            server, base = _start_server(Handler)
            try:
                tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": int(time.time()) + 3600})
                report = RipReport(url=base, captured_requests=[{"url": f"{base}/api/me"}])
                return JWTScanner(report, RipperSettings(url=base, auth_token=tok, authorized=True, timeout=5, delay=0.0)).scan()
            finally:
                _stop_server(server)

        vuln_res = _run_fixture(accept_empty_sig=True)
        hits = [f for f in vuln_res.findings if "signature stripped" in f.title.lower() or "empty signature accepted" in f.title.lower()]
        assert len(hits) == 1
        assert hits[0].confidence == "VERIFIED"
        assert hits[0].metadata["negative_controls"]["no_token_status"] == 401
        assert hits[0].metadata["negative_controls"]["garbage_token_status"] == 401
        assert verify_receipt_evidence(hits[0]) == (True, None)

        safe_res = _run_fixture(accept_empty_sig=False)
        assert not [f for f in safe_res.findings if "empty signature accepted" in f.title.lower()]


# ---------------------------------------------------------------------------
# 4. Modern OAuth 2.0 / OIDC Attacks
# ---------------------------------------------------------------------------


class TestOAuthModern:
    def test_oauth_passive_nonce_response_mode_weak_state_and_http_discovery(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if urlparse(self.path).path == "/.well-known/openid-configuration":
                    body = json.dumps({
                        "issuer": "http://sso.example.com",
                        "authorization_endpoint": "http://sso.example.com/authorize",
                        "token_endpoint": "http://sso.example.com/token",
                        "jwks_uri": "http://sso.example.com/jwks",
                        "grant_types_supported": ["authorization_code"],
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"],
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        server, base = _start_server(Handler)
        try:
            auth_url = (
                f"{base}/oauth/authorize?response_type=code%20id_token"
                f"&response_mode=query&client_id=cid&state=1234"
                f"&redirect_uri=https://app.example.com/cb&code_challenge=abc&code_challenge_method=S256"
            )
            report = RipReport(url=base, pages=[auth_url])
            res = OAuthScanner(report, RipperSettings(url=base, timeout=5, delay=0.0)).scan()
            titles = {f.title for f in res.findings}
            assert any("nonce" in t.lower() for t in titles)
            assert any("response_mode=query" in t.lower() for t in titles)
            assert any("state" in t.lower() and ("weak" in t.lower() or "short" in t.lower()) for t in titles)
            assert any("http" in t.lower() and "oidc" in t.lower() for t in titles)
            for f in res.findings:
                assert verify_receipt_evidence(f) == (True, None)
        finally:
            _stop_server(server)

    def test_oauth_redirect_uri_parser_confusion_bypass(self):
        """Rejects bare webripper-probe.invalid, but naively checks prefix/substring containing original host."""
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urlparse(self.path)
                if p.path == "/oauth/authorize":
                    redir = (parse_qs(p.query).get("redirect_uri") or [""])[0]
                    if "app.example.com" in redir:
                        self.send_response(302)
                        self.send_header("Location", f"{redir}?code=fixture")
                        self.end_headers()
                        return
                    self.send_response(400)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        server, base = _start_server(Handler)
        try:
            auth_url = (
                f"{base}/oauth/authorize?response_type=code&client_id=cid"
                f"&redirect_uri=https://app.example.com/callback"
            )
            report = RipReport(url=base, pages=[auth_url])
            res = OAuthScanner(report, RipperSettings(url=base, authorized=True, timeout=5, delay=0.0)).scan()
            hits = [f for f in res.findings if f.title == "OAuth redirect_uri Not Validated"]
            assert len(hits) == 1
            assert hits[0].confidence == "VERIFIED"
            assert "webripper-probe.invalid" in hits[0].evidence
            assert verify_receipt_evidence(hits[0]) == (True, None)
        finally:
            _stop_server(server)


# ---------------------------------------------------------------------------
# 5. Access Control Path-Normalization ACL Bypass
# ---------------------------------------------------------------------------


class TestAccessPathNormalization:
    def test_path_normalization_bypass_verified_and_spa_filtered(self):
        def _run_fixture(spa_fallback: bool):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    raw_path = self.path.split("?", 1)[0]
                    if raw_path == "/admin":
                        body = b"<html><title>403 Forbidden</title><h1>Access Denied</h1></html>"
                        self.send_response(403)
                    elif raw_path in ("/admin/", "/admin;.js", "/%2e/admin") and not spa_fallback:
                        body = b"<html><body><h1>Admin Console</h1><p>secret metrics: 42 servers active</p></body></html>"
                        self.send_response(200)
                    elif spa_fallback:
                        body = b"<html><body><div id='root'>SPA Shell Home Page</div></body></html>"
                        self.send_response(200)
                    else:
                        body = b"not found"
                        self.send_response(404)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            server, base = _start_server(Handler)
            try:
                report = RipReport(url=base, pages=[f"{base}/admin"])
                return AccessScanner(report, RipperSettings(url=base, timeout=5, delay=0.0)).scan()
            finally:
                _stop_server(server)

        vuln = _run_fixture(spa_fallback=False)
        hits = [f for f in vuln.findings if "path-normalization" in f.title.lower() or "path normalization" in f.title.lower()]
        assert len(hits) == 1
        assert hits[0].confidence == "VERIFIED"
        assert hits[0].metadata.get("cwe") == "CWE-288"
        assert verify_receipt_evidence(hits[0]) == (True, None)

        spa = _run_fixture(spa_fallback=True)
        assert not [f for f in spa.findings if "path normalization" in f.title.lower() or "path-normalization" in f.title.lower()]
