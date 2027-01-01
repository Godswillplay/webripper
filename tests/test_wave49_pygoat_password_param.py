"""Wave49 lane B: PyGoat SQLi password param missing, username raw x2.

Wave48 authorized rerun: ``SQLi: username @ /lab`` VERIFIED twice raw
(error-based + auth-bypass differential), no ``password`` finding;
wave9 had both params. Root cause: the auth-bypass differential is
deduped per form (identity field) but triggered by whichever sibling
target reaches ``_test_sqli`` first, and on success it returned --
so when the password target won the dedupe race it emitted the
username auth finding and never ran its own error/boolean probes,
while the username target then error-probed username a second time.
Param coverage depended on target scheduling order.

Fix contract pinned here on a lab-shaped login form (username/
password POST, concatenated sqlite query, denial banner, success
marker, SQL error echoed -- generic shape, no target code):
authorized scan reports exactly one SQLi per param (username via
auth-bypass differential, password via error-based), a lone
password target (identity target capped/filtered out) still drives
the auth differential AND its own probes, and a parameterized twin
stays clean.
"""
from __future__ import annotations

import asyncio
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import aiohttp
import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)
from app.scanners.vulns import VulnScanner

PAGE = ("<html><body>{msg}"
        "<form action='{action}' method='post'>"
        "<input name='username'>"
        "<input type='password' name='password'>"
        "<input type='submit' value='Login'></form></body></html>")


class _Handler(BaseHTTPRequestHandler):
    conn = None
    lock = threading.Lock()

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
        self._send(PAGE.format(msg="", action=urlparse(self.path).path))

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="ignore") if length else ""
        form = {k: v[0] for k, v in
                parse_qs(raw, keep_blank_values=True).items()}
        user, pw = form.get("username", ""), form.get("password", "")
        try:
            # One shared connection across handler threads: serialize
            # or concurrent probes interleave cursors and flake.
            with _Handler.lock:
                if path == "/labSafe":
                    row = self.conn.execute(
                        "SELECT username FROM users WHERE username=? "
                        "AND password=?", (user, pw)).fetchone()
                else:
                    row = self.conn.execute(
                        "SELECT username FROM users WHERE username='%s' "
                        "AND password='%s'" % (user, pw)).fetchone()
        except sqlite3.Error as exc:
            return self._send(PAGE.format(
                msg=f"<p>Error: {exc}</p>", action=path))
        if row:
            return self._send(PAGE.format(
                msg=f"<p>Welcome {row[0]}, logged in</p>", action=path))
        return self._send(PAGE.format(
            msg="<p>Invalid username or password</p>", action=path))


@pytest.fixture()
def server():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES ('admin', 'secret')")
    conn.commit()
    _Handler.conn = conn
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def _scanner(server, path="/lab"):
    recon = ReconReport(url=server)
    recon.scan_results.append(ScanResult(
        scanner_name="endpoints",
        findings=[Finding(
            severity=Severity.INFO, category="endpoints", title=path,
            description="d", url=f"{server}{path}",
            metadata={"method": "POST",
                      "params": ["username", "password"],
                      "content_type": "form",
                      "full_url": f"{server}{path}",
                      "param_values": {"username": "",
                                       "password": ""}})]))
    vuln = VulnScanner(
        RipReport(url=server),
        RipperSettings(url=server, authorized=True))
    vuln._recon = recon
    return vuln


def _sqli(findings):
    return [f for f in findings if "sqli" in f.title.lower()]


def test_both_login_params_reported_once_each(server):
    result = _scanner(server).scan()
    sqli = _sqli(result.findings)
    by_param = {}
    for f in sqli:
        by_param.setdefault(f.metadata.get("parameter"), []).append(f)
    assert sorted(by_param) == ["password", "username"], \
        [(f.title, f.metadata.get("vuln_type")) for f in sqli]
    assert len(by_param["username"]) == 1, \
        [f.metadata.get("vuln_type") for f in by_param["username"]]
    assert len(by_param["password"]) == 1, \
        [f.metadata.get("vuln_type") for f in by_param["password"]]
    assert by_param["username"][0].metadata.get("auth_form") is True
    assert "error-based" in \
        by_param["password"][0].metadata.get("vuln_type", "")


def test_lone_password_target_drives_auth_and_own_probe(server):
    """Identity target absent (capped/filtered): the password sibling
    must still run the form's auth differential without sacrificing
    its own error-based probe."""
    vuln = _scanner(server)
    target = {
        "base_url": f"{server}/lab", "param": "password",
        "original": "", "all_params": {"username": "", "password": ""},
        "source": "form", "method": "POST", "content_type": "form",
    }

    async def _run():
        async with aiohttp.ClientSession(
                cookie_jar=aiohttp.DummyCookieJar()) as session:
            await vuln._test_sqli(session, None, target, None)

    asyncio.run(_run())
    sqli = _sqli(vuln._findings)
    params = sorted(f.metadata.get("parameter") for f in sqli)
    assert params == ["password", "username"], \
        [(f.title, f.metadata.get("vuln_type")) for f in sqli]


def test_parameterized_twin_stays_clean(server):
    result = _scanner(server, path="/labSafe").scan()
    assert not _sqli(result.findings), \
        [f.title for f in result.findings]
