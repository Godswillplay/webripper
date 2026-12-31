"""Wave12: cross-identity IDOR canary + sparse neighbour sweep, and
assignment-form JWT tampering (cookie transport, alg=none claim flip).

Generic shapes only: stateful catalog pages that must be primed
in-session, structured success oracle, records nested as key=value
maps, a token-issuer sibling discovered from page JS. No target names.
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
_PATCHED = {"idor": False, "jwt": False}


def _assignment(completed, output, feedback="try again"):
    return json.dumps({"lessonCompleted": completed, "feedback": feedback,
                       "output": output, "attemptWasMade": True})


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(claims, alg="HS512", sig="c2ln"):
    return (f"{_b64u(json.dumps({'alg': alg}).encode())}."
            f"{_b64u(json.dumps(claims).encode())}.{sig}")


# Own record id 5000; the only other record sits at +4 (sparse), and
# identity B's own record is far away at 9001 (canary-only reach).
_RECORDS = {"5000": ("Own User", 3), "5004": ("Neighbour User", 3),
            "9001": ("Canary User", 2)}


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json", extra=None):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith(name + "="):
                return part[len(name) + 1:]
        return ""

    def _who(self):
        return self._cookie("session")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        p, q = parsed.path, urllib.parse.parse_qs(parsed.query)
        _REQUESTS.append(("GET", self.path, self._who()))
        if p.endswith(".page"):
            _STATE[self._who()] = p
            if p == "/ctx/Jwt.page":
                body = ('<html><script src="/ctx/lesson_js/vote.js">'
                        "</script>"
                        '<form method="POST" action="vote">'
                        '<input type="submit"></form></html>')
            else:
                body = "<html>content</html>"
            return self._send(200, body, "text/html")
        if p == "/ctx/profile":
            if _STATE.get(self._who()) != "/ctx/Idor.page":
                return self._send(500, '{"error":"no context"}')
            oid = "9001" if self._who() == "b" else "5000"
            name, role = _RECORDS[oid]
            return self._send(200, json.dumps(
                {"userId": oid, "name": name, "role": role}))
        if p.startswith("/ctx/profile/"):
            if _STATE.get(self._who()) != "/ctx/Idor.page":
                return self._send(500, '{"error":"no context"}')
            uid = p.rsplit("/", 1)[1]
            own = "9001" if self._who() == "b" else "5000"
            if uid in _RECORDS and uid != own and not _PATCHED["idor"]:
                name, role = _RECORDS[uid]
                return self._send(200, _assignment(
                    True,
                    f"{{role={role}, name={name}, userId={uid}}}",
                    "found someone else"))
            return self._send(200, _assignment(False, None,
                                               "right path"))
        if p == "/ctx/lesson_js/vote.js":
            return self._send(
                200, "$.ajax({url:'vote/login?user='+name})",
                "application/javascript")
        if p == "/ctx/vote/login":
            tok = _jwt({"admin": "false", "user": "Guest"})
            return self._send(200, "", extra={
                "Set-Cookie": f"access_token={tok}; Path=/"})
        return self._send(404, "nope", "text/html")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        p = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        _REQUESTS.append(("POST", self.path, self._who()))
        if p == "/ctx/vote":
            if _STATE.get(self._who()) != "/ctx/Jwt.page":
                return self._send(500, '{"error":"no context"}')
            tok = self._cookie("access_token")
            claims = {}
            parts = tok.split(".")
            if len(parts) == 3:
                try:
                    pad = parts[1] + "=" * (-len(parts[1]) % 4)
                    claims = json.loads(base64.urlsafe_b64decode(pad))
                except Exception:
                    claims = {}
            admin = str(claims.get("admin")).lower() == "true"
            unsigned = len(parts) == 3 and parts[2] == ""
            if admin and unsigned and not _PATCHED["jwt"]:
                return self._send(200, _assignment(True, None,
                                                   "congratulations"))
            if admin and not unsigned:
                return self._send(200, _assignment(
                    False, "signature does not match"))
            return self._send(200, _assignment(
                False, None, "only an admin can do that"))
        return self._send(404, "nope", "text/html")


def _serve():
    _STATE.clear()
    _REQUESTS.clear()
    _PATCHED.update(idor=False, jwt=False)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _catalog(base, action, method, fields, page):
    return Finding(
        severity=Severity.INFO, category="endpoints", title=action,
        description="x", url=base + action,
        metadata={"method": method, "discovery_priority": 10,
                  "catalog_form": True, "page_url": base + page,
                  "params": [f["name"] for f in fields],
                  "content_type": "form" if method == "POST" else "query",
                  "forms": [{"action": base + action, "method": method,
                             "fields": fields}]})


def _run(srv, identity_b=True):
    from app.scanners.vulns import VulnScanner
    from app.validation.engine import ValidationEngine

    base = f"http://127.0.0.1:{srv.server_port}/ctx"
    settings = RipperSettings(
        url=base, auth_cookie="session=a",
        identity_a_cookie="session=a",
        identity_b_cookie="session=b" if identity_b else "",
        authorized=True, timeout=5, delay=0)
    scanner = VulnScanner(RipReport(url=base), settings)
    recon = ReconReport(url=base)
    sr = ScanResult(scanner_name="spa_catalog", description="",
                    scan_time=0)
    sr.findings = [
        _catalog(base, "/profile/{userId}", "GET", [], "/Idor.page"),
        _catalog(base, "/profile", "GET", [], "/Idor.page"),
        # JWT form carries no fields; a sibling field keeps the page
        # group in the catalog target list like real lesson pages.
        _catalog(base, "/vote", "POST",
                 [{"name": "choice", "type": "text", "value": ""}],
                 "/Jwt.page"),
    ]
    recon.scan_results.append(sr)
    scanner._recon = recon
    result = scanner.scan()
    recon.scan_results.append(result)
    ValidationEngine(settings).validate_report(recon)
    return result


def test_idor_canary_and_jwt_algnone_verified():
    srv = _serve()
    try:
        result = _run(srv)
        verified = [f for f in result.findings
                    if f.confidence == "VERIFIED"]
        titles = [f.title for f in verified]
        idor = [f for f in verified if "IDOR" in f.title]
        assert idor, titles
        # Cross-identity canary: B's record (9001) reached as A, or
        # the sparse neighbour (+4) with key=value record parsing.
        blob = json.dumps([f.metadata for f in idor], default=str)
        assert "9001" in blob or "5004" in blob, blob
        assert any("JWT" in t for t in titles), titles
        for f in verified:
            proof = (f.metadata or {}).get("proof") or {}
            assert proof.get("evidence_quote"), f.title
            assert proof["evidence_quote"] in \
                proof["response"]["body_snippet"], f.title
            controls = proof.get("controls") or {}
            assert controls, f.title
    finally:
        srv.shutdown(); srv.server_close()


def test_idor_sparse_neighbour_without_identity_b():
    srv = _serve()
    try:
        result = _run(srv, identity_b=False)
        idor = [f for f in result.findings
                if "IDOR" in f.title and f.confidence == "VERIFIED"]
        assert idor, [f.title for f in result.findings]
        blob = json.dumps([f.metadata for f in idor], default=str)
        assert "5004" in blob, blob
    finally:
        srv.shutdown(); srv.server_close()


def test_patched_idor_and_jwt_stay_silent():
    srv = _serve()
    _PATCHED.update(idor=True, jwt=True)
    try:
        result = _run(srv)
        bad = [f.title for f in result.findings
               if ("IDOR" in f.title or "JWT" in f.title)
               and f.confidence in ("VERIFIED", "LIKELY")]
        assert not bad, bad
    finally:
        srv.shutdown(); srv.server_close()
