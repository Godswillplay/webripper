"""Wave16: live WebGoat form-shape delivery gaps (fixture parity).

Live shapes measured on WebGoat 2023.8 (fresh DB): XXE forms carry
no named fields and the endpoint flips the oracle without echoing
file content; CSRF is a two-step flag flow (trigger form returns a
flag, confirm-flag form accepts it, both foreign-origin); missing
function-level access is a hiddenMenu form answered from the admin
links in the page. Secure twins must stay silent.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.parse

from app.models import (Finding, ReconReport, RipperSettings, RipReport,
                        ScanResult, Severity)

_STATE: dict = {}

_PAGES = {
    "/ctx/Xxe.page": (
        "<html>XML external entities."
        '<form method="POST" action="/ctx/xxe/simple">'
        '<textarea></textarea></form>'
        '<form method="POST" action="/ctx/xxe/safe">'
        '<textarea></textarea></form></html>'),
    "/ctx/Csrf.page": (
        '<html><form method="POST" action="/ctx/csrf/get-flag">'
        '<input name="csrf" value="true"></form>'
        '<form method="POST" action="/ctx/csrf/confirm-flag">'
        '<input name="confirmFlagVal"></form></html>'),
    "/ctx/CsrfSafe.page": (
        '<html><form method="POST" action="/ctx/csrf-safe/get-flag">'
        '<input name="csrf" value="true"></form>'
        '<form method="POST" action="/ctx/csrf-safe/confirm-flag">'
        '<input name="confirmFlagVal"></form></html>'),
    "/ctx/Access.page": (
        '<html><ul class="dropdown-menu">'
        '<li><a href="/access-control/users">Users</a></li>'
        '<li><a href="/access-control/config">Config</a></li></ul>'
        '<form method="POST" action="/ctx/access/hidden-menu">'
        '<input name="hiddenMenu1"><input name="hiddenMenu2">'
        '</form></html>'),
    "/ctx/AccessSafe.page": (
        '<html><ul class="dropdown-menu">'
        '<li><a href="/access-control/users">Users</a></li>'
        '<li><a href="/access-control/config">Config</a></li></ul>'
        '<form method="POST" action="/ctx/access-safe/hidden-menu">'
        '<input name="hiddenMenu1"><input name="hiddenMenu2">'
        '</form></html>'),
}

_PAGE_FOR = {
    "/ctx/xxe/simple": "/ctx/Xxe.page",
    "/ctx/xxe/safe": "/ctx/Xxe.page",
    "/ctx/csrf/get-flag": "/ctx/Csrf.page",
    "/ctx/csrf/confirm-flag": "/ctx/Csrf.page",
    "/ctx/csrf-safe/get-flag": "/ctx/CsrfSafe.page",
    "/ctx/csrf-safe/confirm-flag": "/ctx/CsrfSafe.page",
    "/ctx/access/hidden-menu": "/ctx/Access.page",
    "/ctx/access-safe/hidden-menu": "/ctx/AccessSafe.page",
}


def _assignment(completed, output=None):
    return json.dumps({"lessonCompleted": completed,
                       "feedback": "congratulations" if completed
                       else "try again",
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
        p = urllib.parse.urlparse(self.path).path
        if p in _PAGES:
            _STATE[self.headers.get("Cookie") or ""] = p
            return self._send(200, _PAGES[p], "text/html")
        return self._send(404, _assignment(False))

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        ctype = (self.headers.get("Content-Type") or "").lower()
        flat = {k: v[0] for k, v in urllib.parse.parse_qs(
            raw, keep_blank_values=True).items()} \
            if "xml" not in ctype else {}
        if not self._primed(p):
            return self._send(500, '{"error":"no context"}')
        if p in ("/ctx/xxe/simple", "/ctx/xxe/safe"):
            # Live shape: oracle flips, file content never echoed.
            if p.endswith("/simple") and \
                    'SYSTEM "file:///etc/passwd"' in raw:
                return self._send(200, _assignment(True))
            return self._send(200, _assignment(False))
        if p == "/ctx/csrf/get-flag":
            return self._send(200, json.dumps(
                {"flag": 4242, "success": True,
                 "message": "Congratulations!"}))
        if p == "/ctx/csrf/confirm-flag":
            return self._send(200, _assignment(
                flat.get("confirmFlagVal") == "4242"))
        if p == "/ctx/csrf-safe/get-flag":
            # Token enforced: foreign origin gets no flag.
            return self._send(403, _assignment(False))
        if p == "/ctx/csrf-safe/confirm-flag":
            return self._send(200, _assignment(False))
        if p in ("/ctx/access/hidden-menu",
                 "/ctx/access-safe/hidden-menu"):
            ok = p.startswith("/ctx/access/") and \
                flat.get("hiddenMenu1") == "Users" and \
                flat.get("hiddenMenu2") == "Config"
            return self._send(200, _assignment(ok))
        return self._send(404, _assignment(False))


def _serve():
    _STATE.clear()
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
                  "content_type": "form" if method == "POST"
                  else "query",
                  "forms": [{"action": base + action,
                             "method": method, "fields": fields}]})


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
        # XXE forms are fieldless live: no catalog target carries
        # the page; orphan-page group probes must still run.
        _catalog_finding(base, "/xxe/simple", "POST", [],
                         "/Xxe.page"),
        _catalog_finding(base, "/csrf/confirm-flag", "POST",
                         [F("confirmFlagVal")], "/Csrf.page"),
        _catalog_finding(base, "/csrf-safe/confirm-flag", "POST",
                         [F("confirmFlagVal")], "/CsrfSafe.page"),
        _catalog_finding(base, "/access/hidden-menu", "POST",
                         [F("hiddenMenu1"), F("hiddenMenu2")],
                         "/Access.page"),
        _catalog_finding(base, "/access-safe/hidden-menu", "POST",
                         [F("hiddenMenu1"), F("hiddenMenu2")],
                         "/AccessSafe.page"),
    ]
    recon.scan_results.append(sr)
    scanner._recon = recon
    result = scanner.scan()
    recon2 = ReconReport(url=base)
    recon2.scan_results.append(result)
    ValidationEngine(settings).validate_report(recon2)
    return [f for f in result.findings if f.confidence == "VERIFIED"]


def test_live_form_shapes_verified_generically():
    srv = _serve()
    try:
        verified = _run(srv)
        titles = [f.title for f in verified]
        for prefix, frag in [
                ("XXE", "xxe/simple"),
                ("CSRF", "csrf/confirm-flag"),
                ("Missing Function", "access/hidden-menu")]:
            assert any(t.startswith(prefix) and frag in t
                       for t in titles), (prefix, titles)
        for frag in ("xxe/safe", "csrf-safe", "access-safe"):
            assert not any(frag in t for t in titles), titles
        for f in verified:
            proof = (f.metadata or {}).get("proof") or {}
            assert proof.get("validator") == "assignment_proof"
            assert proof.get("evidence_quote") in \
                proof["response"]["body_snippet"], f.title
            assert proof.get("controls"), f.title
    finally:
        srv.shutdown(); srv.server_close()


def test_wave16_helpers_pure():
    from app.assignment_proof import (admin_menu_names, flag_value,
                                      success_quote, success_state)

    body = ('{"lessonCompleted" : true, "feedback" : '
            '"Congratulations.", "output" : null}')
    assert success_state(body) is True
    assert "lessonCompleted" in success_quote(body)
    assert flag_value('{"flag": 32330, "success": true}') == "32330"
    assert flag_value('{"success": true}') == ""
    assert flag_value("not json") == ""
    names = admin_menu_names(
        '<li><a href="/access-control/users">Users</a></li>'
        '<li><a href="/access-control/config">Config</a></li>'
        '<a href="/home">Home</a>')
    assert names[:2] == ["Users", "Config"], names
