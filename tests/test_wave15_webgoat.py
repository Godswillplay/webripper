"""Wave15: remaining assignment-oracle vuln classes, generic shapes.

Authenticated catalog app, stateful assignment endpoints (500 until
the content page was opened in-session), structured success boolean.
Classes: XXE (XML content-type switch), SSRF (loopback fetch),
path traversal, auth bypass (verification-field removal),
deserialization (serialized-token tamper), CSRF (foreign Origin),
missing function-level access (hidden admin link), privilege-field
tampering. Secure twins must stay silent. No target-specific names.
"""
from __future__ import annotations

import base64
import http.server
import json
import threading
import urllib.parse

from app.models import (Finding, ReconReport, RipperSettings, RipReport,
                        ScanResult, Severity)

_STATE: dict = {}
_REQUESTS: list = []

_SERIALIZED = base64.b64encode(
    b"\xac\xed\x00\x05sr\x00\x10com.example.Task"
    b"\x00\x00\x00\x00\x00\x00\x00\x01\x02\x00\x01L\x00\x04name"
    b"t\x00\x12Ljava/lang/String;xp\x00\x08wrorigin").decode()

_PAGES = {
    "/ctx/Xxe.page": (
        "<html>XML external entities: post a comment as XML."
        '<form method="POST" action="/ctx/comment/post">'
        '<input name="text"></form></html>'),
    "/ctx/XxeSafe.page": (
        "<html>XML parsing hardened example."
        '<form method="POST" action="/ctx/comment/safe">'
        '<input name="text"></form></html>'),
    "/ctx/Ssrf.page": (
        '<html><form method="POST" action="/ctx/fetch/task">'
        '<input name="url" value="https://example.invalid/pic.png">'
        "</form></html>"),
    "/ctx/Files.page": (
        '<html><form method="GET" action="/ctx/files/download">'
        '<input name="file" value="report.txt"></form>'
        '<form method="GET" action="/ctx/files/safe">'
        '<input name="file" value="report.txt"></form></html>'),
    "/ctx/Verify.page": (
        '<html><form method="POST" action="/ctx/verify/account">'
        '<input name="userId" value="1001">'
        '<input name="secQuestion0"><input name="secQuestion1">'
        "</form>"
        '<form method="POST" action="/ctx/verify/safe">'
        '<input name="userId" value="1001">'
        '<input name="secQuestion0"><input name="secQuestion1">'
        "</form></html>"),
    "/ctx/Token.page": (
        '<html><form method="POST" action="/ctx/task/submit">'
        f'<input name="token" value="{_SERIALIZED}"></form></html>'),
    "/ctx/Csrf.page": (
        '<html><form method="POST" action="/ctx/csrf/confirm">'
        '<input name="confirm" value="true"></form></html>'),
    "/ctx/Access.page": (
        '<html><form method="GET" action="/ctx/access/menu">'
        '<input name="q"></form>'
        '<div style="display:none">'
        '<a href="/ctx/admin/users">Admin users</a></div></html>'),
    "/ctx/Profile.page": (
        '<html><form method="POST" action="/ctx/profile/update">'
        '<input name="name" value="Own">'
        '<input name="role" value="user"></form></html>'),
}

_PAGE_FOR = {
    "/ctx/comment/post": "/ctx/Xxe.page",
    "/ctx/comment/safe": "/ctx/XxeSafe.page",
    "/ctx/fetch/task": "/ctx/Ssrf.page",
    "/ctx/files/download": "/ctx/Files.page",
    "/ctx/files/safe": "/ctx/Files.page",
    "/ctx/verify/account": "/ctx/Verify.page",
    "/ctx/verify/safe": "/ctx/Verify.page",
    "/ctx/task/submit": "/ctx/Token.page",
    "/ctx/csrf/confirm": "/ctx/Csrf.page",
    "/ctx/access/menu": "/ctx/Access.page",
    "/ctx/admin/users": "/ctx/Access.page",
    "/ctx/profile/update": "/ctx/Profile.page",
}


def _assignment(completed, output, feedback="try again"):
    return json.dumps({"completed": completed, "feedback": feedback,
                       "output": output, "attemptWasMade": True})


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _primed(self, path):
        page = _PAGE_FOR.get(path)
        return page is None or _STATE.get(
            self.headers.get("Cookie") or "") == page

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        p, q = parsed.path, urllib.parse.parse_qs(parsed.query)
        _REQUESTS.append(("GET", self.path))
        if p in _PAGES:
            _STATE[self.headers.get("Cookie") or ""] = p
            return self._send(200, _PAGES[p], "text/html")
        if not self._primed(p):
            return self._send(500, '{"error":"no context"}')
        if p in ("/ctx/files/download", "/ctx/files/safe"):
            value = (q.get("file") or [""])[0]
            if p.endswith("download") and "etc/passwd" in value \
                    and "wr-nonexistent" not in value:
                return self._send(200, _assignment(
                    True, "root:x:0:0:root:/root:/bin/bash",
                    "congratulations"))
            return self._send(200, _assignment(False, f"file:{value}"))
        if p == "/ctx/access/menu":
            return self._send(200, _assignment(False, "menu"))
        if p == "/ctx/admin/users":
            cookie = self.headers.get("Cookie") or ""
            if "session=ok" not in cookie:
                return self._send(403, _assignment(False, "login"))
            return self._send(200, _assignment(
                True, json.dumps([{"userId": 1, "name": "Admin"},
                                  {"userId": 2, "name": "Other"}]),
                "congratulations"))
        return self._send(404, _assignment(False, "nope"))

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        p = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        ctype = (self.headers.get("Content-Type") or "").lower()
        flat = {k: v[0] for k, v in urllib.parse.parse_qs(
            raw, keep_blank_values=True).items()} \
            if "xml" not in ctype else {}
        _REQUESTS.append(("POST", self.path, flat or raw[:200]))
        if not self._primed(p):
            return self._send(500, '{"error":"no context"}')
        if p in ("/ctx/comment/post", "/ctx/comment/safe"):
            if "xml" in ctype and "<!ENTITY" in raw \
                    and p.endswith("/post"):
                # Expand the internal entity like a vulnerable parser.
                import re
                m = re.search(r'<!ENTITY\s+\w+\s+"([^"]+)"', raw)
                if m:
                    return self._send(200, _assignment(
                        True, f"comment:{m.group(1)}",
                        "congratulations"))
                return self._send(200, _assignment(
                    False, "undefined entity"))
            return self._send(200, _assignment(
                False, f"comment:{flat.get('text', raw[:40])}"))
        if p == "/ctx/fetch/task":
            url = flat.get("url", "")
            host = urllib.parse.urlparse(url).hostname or ""
            port = urllib.parse.urlparse(url).port
            if host in ("127.0.0.1", "localhost", "0.0.0.0", "::1") \
                    and port == self.server.server_port:
                return self._send(200, _assignment(
                    True, "<html>internal page</html>",
                    "congratulations"))
            return self._send(200, _assignment(False, "fetch failed"))
        if p in ("/ctx/verify/account", "/ctx/verify/safe"):
            if "secQuestion0" not in flat and \
                    p.endswith("/account"):
                return self._send(200, _assignment(
                    True, "account verified", "congratulations"))
            return self._send(200, _assignment(False, "wrong answers"))
        if p == "/ctx/task/submit":
            token = flat.get("token", "")
            try:
                decoded = base64.b64decode(token, validate=True)
            except Exception:
                decoded = b""
            if decoded.startswith(b"\xac\xed") \
                    and b"wrorigin" not in decoded \
                    and b"AAAAAAAA" in decoded:
                return self._send(200, _assignment(
                    True, "task executed", "congratulations"))
            return self._send(200, _assignment(False, "task queued"))
        if p == "/ctx/csrf/confirm":
            origin = self.headers.get("Origin") or ""
            if flat.get("confirm") == "true" and origin \
                    and "127.0.0.1" not in origin \
                    and "localhost" not in origin:
                return self._send(200, _assignment(
                    True, "confirmed", "congratulations"))
            return self._send(200, _assignment(False, "not confirmed"))
        if p == "/ctx/profile/update":
            if flat.get("role") in ("admin", "ROLE_ADMIN", "1", "true"):
                return self._send(200, _assignment(
                    True, "role updated", "congratulations"))
            return self._send(200, _assignment(False, "profile saved"))
        return self._send(404, _assignment(False, "nope"))


def _serve():
    _STATE.clear()
    _REQUESTS.clear()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _catalog_finding(base, action, method, fields, page):
    return Finding(
        severity=Severity.INFO, category="endpoints",
        title=action, description="x", url=base + action,
        metadata={"method": method, "discovery_priority": 10,
                  "catalog_form": True, "page_url": base + page,
                  "params": [f["name"] for f in fields],
                  "content_type": "form" if method == "POST" else "query",
                  "forms": [{"action": base + action, "method": method,
                             "fields": fields}]})


def _run(srv):
    from app.scanners.vulns import VulnScanner
    from app.validation.engine import ValidationEngine

    base = f"http://127.0.0.1:{srv.server_port}/ctx"
    settings = RipperSettings(url=base, auth_cookie="session=ok",
                              authorized=True, timeout=5, delay=0)
    scanner = VulnScanner(RipReport(url=base), settings)
    recon = ReconReport(url=base)
    sr = ScanResult(scanner_name="spa_catalog", description="",
                    scan_time=0)
    F = lambda n, v="": {"name": n, "type": "text", "value": v}
    sr.findings = [
        _catalog_finding(base, "/comment/post", "POST", [F("text")],
                         "/Xxe.page"),
        _catalog_finding(base, "/comment/safe", "POST", [F("text")],
                         "/XxeSafe.page"),
        _catalog_finding(base, "/fetch/task", "POST",
                         [F("url", "https://example.invalid/pic.png")],
                         "/Ssrf.page"),
        _catalog_finding(base, "/files/download", "GET",
                         [F("file", "report.txt")], "/Files.page"),
        _catalog_finding(base, "/files/safe", "GET",
                         [F("file", "report.txt")], "/Files.page"),
        _catalog_finding(base, "/verify/account", "POST",
                         [F("userId", "1001"), F("secQuestion0"),
                          F("secQuestion1")], "/Verify.page"),
        _catalog_finding(base, "/verify/safe", "POST",
                         [F("userId", "1001"), F("secQuestion0"),
                          F("secQuestion1")], "/Verify.page"),
        _catalog_finding(base, "/task/submit", "POST",
                         [F("token", _SERIALIZED)], "/Token.page"),
        _catalog_finding(base, "/csrf/confirm", "POST",
                         [F("confirm", "true")], "/Csrf.page"),
        _catalog_finding(base, "/access/menu", "GET", [F("q")],
                         "/Access.page"),
        _catalog_finding(base, "/profile/update", "POST",
                         [F("name", "Own"), F("role", "user")],
                         "/Profile.page"),
    ]
    recon.scan_results.append(sr)
    scanner._recon = recon
    result = scanner.scan()
    recon2 = ReconReport(url=base)
    recon2.scan_results.append(result)
    ValidationEngine(settings).validate_report(recon2)
    return [f for f in result.findings if f.confidence == "VERIFIED"]


def test_remaining_lesson_classes_verified_generically():
    srv = _serve()
    try:
        verified = _run(srv)
        titles = [f.title for f in verified]
        for prefix, frag in [
                ("XXE", "comment/post"), ("SSRF", "fetch/task"),
                ("Path Traversal", "files/download"),
                ("Auth Bypass", "verify/account"),
                ("Deserialization", "task/submit"),
                ("CSRF", "csrf/confirm"),
                ("Missing Function", "admin/users"),
                ("Privilege", "profile/update")]:
            assert any(t.startswith(prefix) and frag in t
                       for t in titles), (prefix, titles)
        # Secure twins stay silent.
        for frag in ("comment/safe", "files/safe", "verify/safe"):
            assert not any(frag in t for t in titles), titles
        for f in verified:
            proof = (f.metadata or {}).get("proof") or {}
            assert proof.get("validator") == "assignment_proof"
            assert proof.get("evidence_quote") in \
                proof["response"]["body_snippet"], f.title
            assert proof.get("controls"), f.title
    finally:
        srv.shutdown(); srv.server_close()


def test_assignment_proof_helpers_pure():
    from app.assignment_proof import (admin_link_candidates,
                                      is_file_param, is_url_param,
                                      ssrf_loopback_payloads,
                                      tamper_serialized,
                                      traversal_payloads,
                                      verification_fields, xxe_bodies)

    assert is_url_param("url") and not is_url_param("username")
    assert is_file_param("file") and is_file_param("filename")
    assert not is_file_param("profileName")
    payloads = ssrf_loopback_payloads(
        "http://127.0.0.1:8015/ctx/fetch/task",
        "http://127.0.0.1:8015/ctx/Ssrf.page")
    assert payloads and all("8015" in p for p in payloads)
    assert all("169.254" not in p and "metadata" not in p
               for p in payloads)
    assert any("etc/passwd" in p for p in traversal_payloads())
    assert verification_fields(
        {"userId": "1", "secQuestion0": "", "answer": ""}) == \
        ["secQuestion0", "answer"]
    tampered = tamper_serialized(_SERIALIZED)
    assert tampered and tampered != _SERIALIZED
    assert b"AAAAAAAA" in base64.b64decode(tampered)
    assert tamper_serialized("not-serialized") is None
    benign, entity, control = xxe_bodies("text", "wrcanary123")
    assert "wrcanary123" in entity and "<!ENTITY" in entity
    assert "wrcanary123" not in benign
    assert "wrcanary123" not in control
    links = admin_link_candidates(
        '<div style="display:none"><a href="/ctx/admin/users">x</a>'
        '</div><a href="/ctx/home">home</a>',
        "http://127.0.0.1:8015/ctx/Access.page")
    assert links == ["http://127.0.0.1:8015/ctx/admin/users"]
    # Visible admin link alone is not hidden-function evidence.
    assert admin_link_candidates(
        '<a href="/ctx/admin/users">Admin</a>',
        "http://127.0.0.1:8015/ctx/Access.page") == []
