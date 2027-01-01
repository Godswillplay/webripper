"""Wave47 lane D: PyGoat SQLi lab class "lost" vs wave9 (3/4 vs 4/4).

Root cause (not variance/budget): wave10 (0721c1f) made every SQLi
probe against an auth form authorized-gated -- a login-form payload
is a credential attempt. The wave9 PyGoat harness and the wave47
lane-B rerun both scanned seeded+cookie WITHOUT --authorized, so
pre-wave10 code probed the lab login form and current code
deterministically skips it. AltoroJ in the same lane-B run kept its
VERIFIED login SQLi because that scan DID pass --authorized.

These guards pin the contract on a lab-shaped login form
(username/password POST, concatenated sqlite query, denial banner,
success marker, SQL error echoed -- the generic shape, no target
code): authorized finds it, unauthorized sends no credential
attempts AND says so in the scan log instead of skipping silently
(a silent skip reads as a clean result / regression).
"""
from __future__ import annotations

import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)
from app.scanners.vulns import VulnScanner

PAGE = ("<html><body>{msg}"
        "<form action='/lab' method='post'>"
        "<input name='username'>"
        "<input type='password' name='password'>"
        "<input type='submit' value='Login'></form></body></html>")


class _State:
    hits: list = []
    lock = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    conn = None

    def log_message(self, *args):
        pass

    def _send(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(PAGE.format(msg=""))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="ignore") if length else ""
        form = {k: v[0] for k, v in
                parse_qs(raw, keep_blank_values=True).items()}
        with _State.lock:
            _State.hits.append((urlparse(self.path).path,
                                form.get("username", ""),
                                form.get("password", "")))
        query = ("SELECT username FROM users WHERE username='%s' "
                 "AND password='%s'"
                 % (form.get("username", ""), form.get("password", "")))
        try:
            with _State.lock:
                row = self.conn.execute(query).fetchone()
        except sqlite3.Error as exc:
            return self._send(PAGE.format(msg=f"<p>Error: {exc}</p>"))
        if row:
            return self._send(PAGE.format(
                msg=f"<p>Welcome {row[0]}, logged in</p>"))
        return self._send(PAGE.format(
            msg="<p>Invalid username or password</p>"))


@pytest.fixture()
def server():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES ('admin', 'secret')")
    conn.commit()
    _Handler.conn = conn
    _State.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def _scan(server, **kw):
    recon = ReconReport(url=server)
    recon.scan_results.append(ScanResult(
        scanner_name="endpoints",
        findings=[Finding(
            severity=Severity.INFO, category="endpoints", title="/lab",
            description="d", url=f"{server}/lab",
            metadata={"method": "POST",
                      "params": ["username", "password"],
                      "content_type": "form",
                      "full_url": f"{server}/lab",
                      "param_values": {"username": "", "password": ""}})]))
    messages = []
    vuln = VulnScanner(
        RipReport(url=server), RipperSettings(url=server, **kw),
        progress_callback=lambda e: messages.append(e.message))
    vuln._recon = recon
    return vuln.scan(), messages


def _sqli(result):
    return [f for f in result.findings if "sqli" in f.title.lower()]


def test_lab_login_sqli_found_when_authorized(server):
    result, _ = _scan(server, authorized=True)
    sqli = _sqli(result)
    assert sqli, [(f.title, f.confidence) for f in result.findings]
    assert any(f.title.startswith("SQLi: username @ /lab")
               for f in sqli), [f.title for f in sqli]


def test_lab_login_sqli_gated_and_logged_without_authorization(server):
    result, messages = _scan(server, authorized=False)
    assert not _sqli(result), [f.title for f in result.findings]
    # No SQLi credential attempts reached the form (other scanners
    # still drive it, e.g. XSS/CMDI -- only the SQLi lane is gated).
    assert not [h for h in _State.hits
                if any(p in (h[1] + h[2]) for p in
                       ("OR 1=1", "OR '1'", "UNION SELECT", "AND '1'"))], \
        _State.hits
    # The skip is visible in the scan log, not silent.
    assert any("auth-form SQLi" in m and "--authorized" in m
               for m in messages), messages
