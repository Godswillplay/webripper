"""Wave18: verification-field name-mangling + user-creation
mass-assignment live shapes.

Live shapes measured on WebGoat 2023.8 (fresh DB): the 2FA
verify form (secQuestion0/1 + hidden jsEnabled/verifyMethod/
userId, hidden second-step password form, same action) does not
flip on answer removal, hidden-field tampering, verifyMethod
variants, or direct second-step submission -- but renaming the
verification fields (``secQuestion0[]``) flips it: the server
looks the answers up by exact name in the parameter map and
treats mangled names as "not provided, skip check", while
omission alone is checked. ``verifyMethod`` is a required
method selector, not an answer field.

The missing-function page hides menu links to user-collection
endpoints (``/access-control/users`` etc., context-relative
hrefs); GET list 500s (template absent from the jar, so the
page-named hash cannot be harvested), but POST JSON user
creation is honoured for a non-admin session and a supplied
``admin: true`` is mass-assigned and echoed, on both the plain
and the "-fix" collection. Secure twins must stay silent.
"""
from __future__ import annotations

import http.server
import json
import re
import threading
import urllib.parse

from app.models import (Finding, ReconReport, RipperSettings, RipReport,
                        ScanResult, Severity)

_STATE: dict = {}

_VERIFY_FORM = (
    '<form method="POST" action="{action}">'
    '<input name="secQuestion0" value="" type="TEXT" />'
    '<input name="secQuestion1" value="" type="TEXT" />'
    '<input type="hidden" name="jsEnabled" value="1" />'
    '<input type="hidden" name="verifyMethod" '
    'value="SEC_QUESTIONS" />'
    '<input type="hidden" name="userId" value="12309746" />'
    "</form>"
    '<form method="POST" action="{action}" '
    'style="display:none">'
    '<input name="newPassword" value="" type="password" />'
    '<input name="newPasswordConfirm" value="" '
    'type="password" />'
    '<input type="hidden" name="userId" value="12309746" />'
    "</form>")

_PAGES = {
    "/ctx/AuthBypass.page": (
        "<html>Verify Your Account by answering the questions "
        "below:" + _VERIFY_FORM.format(
            action="auth-bypass/verify-account") + "</html>"),
    "/ctx/AuthBypassSafe.page": (
        "<html>Verify Your Account:" + _VERIFY_FORM.format(
            action="auth-bypass/verify-account-safe") + "</html>"),
    "/ctx/MissingFunctionAC.page": (
        "<html><div style=\"display:none\">"
        '<a href="/access-control/users">Users</a>'
        '<a href="/access-control/config">Config</a>'
        '<a href="/access-control/users-admin-fix">Users</a>'
        '<a href="/access-control/users-safe">Users</a>'
        "</div>provide the hash for the named account"
        '<form method="POST" action="access-control/user-hash">'
        '<input name="userHash" value="" type="TEXT"/></form>'
        "</html>"),
}

_PAGE_FOR = {
    "/ctx/auth-bypass/verify-account": "/ctx/AuthBypass.page",
    "/ctx/auth-bypass/verify-account-safe":
        "/ctx/AuthBypassSafe.page",
    "/ctx/access-control/user-hash": "/ctx/MissingFunctionAC.page",
    "/ctx/access-control/users": "/ctx/MissingFunctionAC.page",
    "/ctx/access-control/users-admin-fix":
        "/ctx/MissingFunctionAC.page",
    "/ctx/access-control/users-safe": "/ctx/MissingFunctionAC.page",
    "/ctx/access-control/config": "/ctx/MissingFunctionAC.page",
}


def _assignment(completed):
    return json.dumps({"lessonCompleted": completed,
                       "feedback": "congratulations" if completed
                       else "try again",
                       "output": None, "attemptWasMade": True})


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else body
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
        if p.startswith("/ctx/access-control/users"):
            # Live shape: list view template absent -> 500.
            return self._send(500, '{"error":"template missing"}')
        return self._send(404, _assignment(False))

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if not self._primed(p):
            return self._send(500, '{"error":"no context"}')
        if p.startswith("/ctx/access-control/users"):
            return self._create_user(p, raw)
        flat = {k: v[0] for k, v in urllib.parse.parse_qs(
            raw.decode("utf-8", "ignore"),
            keep_blank_values=True).items()}
        if "verifyMethod" not in flat or "userId" not in flat:
            return self._send(400, '{"error":"missing required"}')
        if p == "/ctx/auth-bypass/verify-account":
            # Live shape: exact-name lookup; omission is checked,
            # mangled names slip the check entirely.
            mangled = all(
                f not in flat and any(
                    k.startswith(f) and k != f for k in flat)
                for f in ("secQuestion0", "secQuestion1"))
            return self._send(200, _assignment(mangled))
        if p == "/ctx/auth-bypass/verify-account-safe":
            return self._send(200, _assignment(
                flat.get("secQuestion0") == "correct"
                and flat.get("secQuestion1") == "correct"))
        if p == "/ctx/access-control/user-hash":
            return self._send(200, _assignment(False))
        return self._send(404, _assignment(False))

    def _create_user(self, p, raw):
        try:
            data = json.loads(raw.decode("utf-8", "ignore"))
        except ValueError:
            return self._send(400, '{"error":"bad json"}')
        if not isinstance(data, dict) or "username" not in data:
            return self._send(400, '{"error":"username required"}')
        admin = data.get("admin", False)
        if not isinstance(admin, bool):
            return self._send(400, '{"error":"admin not boolean"}')
        if p.endswith("/users-safe"):
            admin = False  # secure twin ignores the flag
        return self._send(200, json.dumps({
            "username": data["username"],
            "password": data.get("password", ""),
            "admin": admin}))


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
                              authorized=True, timeout=10, delay=0)
    scanner = VulnScanner(RipReport(url=base), settings)
    recon = ReconReport(url=base)
    sr = ScanResult(scanner_name="spa_catalog", description="",
                    scan_time=0)
    F = lambda n, v="", t="text": {"name": n, "type": t, "value": v}
    verify_fields = [F("secQuestion0"), F("secQuestion1"),
                     F("jsEnabled", "1", "hidden"),
                     F("verifyMethod", "SEC_QUESTIONS", "hidden"),
                     F("userId", "12309746", "hidden")]
    sr.findings = [
        _catalog_finding(base, "/auth-bypass/verify-account",
                         "POST", verify_fields, "/AuthBypass.page"),
        _catalog_finding(base, "/auth-bypass/verify-account-safe",
                         "POST", verify_fields,
                         "/AuthBypassSafe.page"),
        _catalog_finding(base, "/access-control/user-hash",
                         "POST", [F("userHash")],
                         "/MissingFunctionAC.page"),
    ]
    recon.scan_results.append(sr)
    scanner._recon = recon
    result = scanner.scan()
    recon2 = ReconReport(url=base)
    recon2.scan_results.append(result)
    ValidationEngine(settings).validate_report(recon2)
    return [f for f in result.findings if f.confidence == "VERIFIED"]


def test_live_shapes_verified_generically():
    srv = _serve()
    try:
        verified = _run(srv)
        titles = [f.title for f in verified]
        assert any(t.startswith("Auth Bypass")
                   and "verify-account" in t
                   and "safe" not in t for t in titles), titles
        for frag in ("/ctx/access-control/users",
                     "/ctx/access-control/users-admin-fix"):
            assert any(frag in t for t in titles), (frag, titles)
        for frag in ("verify-account-safe", "users-safe", "config"):
            assert not any(frag in t for t in titles), titles
        for f in verified:
            proof = (f.metadata or {}).get("proof") or {}
            assert proof.get("validator") == "assignment_proof"
            assert proof.get("evidence_quote") in \
                proof["response"]["body_snippet"], f.title
            assert proof.get("controls"), f.title
    finally:
        srv.shutdown(); srv.server_close()


def test_wave18_helpers_pure():
    from app.assignment_proof import (admin_link_candidates,
                                      admin_menu_names,
                                      field_name_mangles,
                                      verification_fields)

    fields = {"secQuestion0": "", "secQuestion1": "",
              "jsEnabled": "1", "verifyMethod": "SEC_QUESTIONS",
              "userId": "1"}
    # verifyMethod is a required selector, not an answer field.
    assert verification_fields(fields) == ["secQuestion0",
                                           "secQuestion1"]
    mangles = field_name_mangles(["secQuestion0", "secQuestion1"])
    assert mangles[0][1]["secQuestion0"] is None
    assert mangles[0][1]["secQuestion0[]"] == "wrwrong123"
    page = _PAGES["/ctx/MissingFunctionAC.page"]
    links = admin_link_candidates(
        page, "http://127.0.0.1:9/ctx/MissingFunctionAC.page")
    # Context-relative hrefs resolve under the page's context
    # prefix first; "-fix" collection variants qualify.
    assert "http://127.0.0.1:9/ctx/access-control/users" in links
    assert any("users-admin-fix" in link for link in links), links
    # Hyphenated variants must not displace real hidden-menu names.
    assert admin_menu_names(page)[:2] == ["Users", "Config"]
