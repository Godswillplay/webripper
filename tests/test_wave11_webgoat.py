"""Wave11: assignment-form proof conversion + request economy.

Generic shape only: an authenticated catalog app whose assignment
endpoints are stateful -- they 500 unless the content page that carried
the form was opened first in the same session (wizard/lesson state),
and they answer with a structured success boolean. No target-specific
names: pages are /ctx/<Page>.page, actions /ctx/<area>/attack.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.parse

from app.models import (Finding, ReconReport, RipperSettings, RipReport,
                        ScanResult, Severity)

# session cookie -> currently-open page path
_STATE: dict = {}
_REQUESTS: list = []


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

    def _session(self):
        return self.headers.get("Cookie") or ""

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        p, q = parsed.path, urllib.parse.parse_qs(parsed.query)
        _REQUESTS.append(("GET", self.path))
        if p.endswith(".page"):
            _STATE[self._session()] = p
            return self._send(200, "<html>content</html>", "text/html")
        if p == "/ctx/profile":
            if _STATE.get(self._session()) != "/ctx/Idor.page":
                return self._send(500, '{"error":"no context"}')
            return self._send(200, json.dumps(
                {"userId": "1001", "name": "Own User", "role": 3}))
        if p.startswith("/ctx/profile/"):
            if _STATE.get(self._session()) != "/ctx/Idor.page":
                return self._send(500, '{"error":"no context"}')
            uid = p.rsplit("/", 1)[1]
            if uid == "1002":
                return self._send(200, _assignment(
                    True, json.dumps({"userId": "1002",
                                      "name": "Other User", "role": 1}),
                    "congratulations"))
            if uid == "1001":
                return self._send(200, _assignment(False, "own profile"))
            return self._send(200, _assignment(False, "no such user"))
        if p == "/ctx/xss/attack":
            if _STATE.get(self._session()) != "/ctx/Xss.page":
                return self._send(500, '{"error":"no context"}')
            field = (q.get("field1") or [""])[0]
            if "<script>" in field or "onerror=" in field:
                return self._send(200, _assignment(
                    True, f"charged card:{field}", "congratulations"))
            return self._send(200, _assignment(False, f"charged:{field}"))
        return self._send(404, "nope", "text/html")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        p = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        body = urllib.parse.parse_qs(
            self.rfile.read(length).decode(), keep_blank_values=True)
        flat = {k: v[0] for k, v in body.items()}
        _REQUESTS.append(("POST", self.path, flat))
        page_for = {"/ctx/sqli/attack": "/ctx/Sqli.page",
                    "/ctx/auth/attack": "/ctx/Auth.page"}
        if p in page_for:
            if _STATE.get(self._session()) != page_for[p]:
                return self._send(500, '{"error":"no context"}')
        if p == "/ctx/sqli/attack":
            v = flat.get("userid", "")
            if v.count("'") % 2 == 1:
                return self._send(200, _assignment(
                    False, "malformed string: '"))
            if "OR '1'='1" in v or "OR 1=1" in v:
                return self._send(200, _assignment(
                    True, "rows: admin,own,other", "congratulations"))
            return self._send(200, _assignment(False, "no results"))
        if p == "/ctx/auth/attack":
            v = flat.get("username_login", "")
            if "OR '1'='1" in v or "OR 1=1" in v:
                return self._send(200, _assignment(
                    True, "welcome admin", "congratulations"))
            return self._send(200, _assignment(False, "login failed"))
        return self._send(404, "nope", "text/html")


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


def _run_scanner(srv):
    from app.scanners.vulns import VulnScanner

    base = f"http://127.0.0.1:{srv.server_port}/ctx"
    settings = RipperSettings(url=base, auth_cookie="session=ok",
                              authorized=True, timeout=5, delay=0)
    scanner = VulnScanner(RipReport(url=base), settings)
    recon = ReconReport(url=base)
    sr = ScanResult(scanner_name="spa_catalog", description="",
                    scan_time=0)
    sr.findings = [
        _catalog_finding(base, "/sqli/attack", "POST",
                         [{"name": "userid", "type": "text", "value": ""}],
                         "/Sqli.page"),
        _catalog_finding(base, "/xss/attack", "GET",
                         [{"name": "field1", "type": "text", "value": ""},
                          {"name": "field2", "type": "text", "value": ""}],
                         "/Xss.page"),
        _catalog_finding(base, "/auth/attack", "POST",
                         [{"name": "username_login", "type": "text",
                           "value": ""},
                          {"name": "password_login", "type": "password",
                           "value": ""}],
                         "/Auth.page"),
        _catalog_finding(base, "/profile/{userId}", "GET", [],
                         "/Idor.page"),
        _catalog_finding(base, "/profile", "GET", [], "/Idor.page"),
    ]
    recon.scan_results.append(sr)
    scanner._recon = recon
    return scanner.scan()


def test_assignment_forms_primed_and_verified():
    from app.validation.engine import ValidationEngine

    srv = _serve()
    try:
        result = _run_scanner(srv)
        # Scanner emits proof-carrying candidates; engine elevates.
        assert not [f for f in result.findings
                    if f.confidence == "VERIFIED"]
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, auth_cookie="session=ok",
                                  authorized=True, timeout=5, delay=0)
        recon = ReconReport(url=base)
        recon.scan_results.append(result)
        ValidationEngine(settings).validate_report(recon)
        verified = [f for f in result.findings
                    if f.confidence == "VERIFIED"]
        titles = [f.title for f in verified]
        assert any(t.startswith("SQLi") and "sqli/attack" in t
                   for t in titles), titles
        assert any(t.startswith("XSS") and "xss/attack" in t
                   for t in titles), titles
        assert any("IDOR" in t and "profile" in t
                   for t in titles), titles
        for f in verified:
            proof = (f.metadata or {}).get("proof") or {}
            assert proof.get("evidence_quote"), f.title
            assert proof["evidence_quote"] in \
                proof["response"]["body_snippet"], f.title
            assert f.metadata.get("proof_attached") is True
    finally:
        srv.shutdown(); srv.server_close()


def test_assignment_proof_request_economy():
    """Catalog assignment targets must not burn the full generic
    family matrix (~40 req/target): primed differential probes plus
    param-gated families only."""
    srv = _serve()
    try:
        _run_scanner(srv)
        # 4 assignment surfaces; generous bound, generic matrix is 3-4x
        assert len(_REQUESTS) <= 60, len(_REQUESTS)
        # No SSTI/CMDI payload families against assignment-oracle params
        blob = json.dumps(_REQUESTS)
        assert "{{" not in blob and "sleep" not in blob.lower()
    finally:
        srv.shutdown(); srv.server_close()


def test_validator_replay_primes_page_context():
    """A VERIFIED assignment finding must survive validation: the
    validator replay opens the form's page first, like the scanner."""
    from app.validation.engine import ValidationEngine

    srv = _serve()
    try:
        result = _run_scanner(srv)
        base = f"http://127.0.0.1:{srv.server_port}/ctx"
        settings = RipperSettings(url=base, auth_cookie="session=ok",
                                  authorized=True, timeout=5, delay=0)
        recon = ReconReport(url=base)
        recon.scan_results.append(result)
        ValidationEngine(settings).validate_report(recon)
        verified = [f.title for f in result.findings
                    if f.confidence == "VERIFIED"]
        assert any("sqli/attack" in t for t in verified), verified
        assert any("xss/attack" in t for t in verified), verified
    finally:
        srv.shutdown(); srv.server_close()
