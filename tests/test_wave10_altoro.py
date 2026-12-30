"""Wave10 ALTORO lane: auth-form SQLi bypass + command injection.

Generic fixtures modeled on classic form-app shapes observed on a
held-out target: a login form whose empty-credential response carries
no denial marker (so a marker-gated auth-bypass differential never
runs), a quoted shell context (``cat '<dir>/<content>'``), a
reflection-only status service, and a time-only command sink.
Patched twins (parameterized login, allowlisted content, any-login
trap) must stay clean. Credential attempts are authorized-gated.
All servers bind 127.0.0.1 on ephemeral ports.
"""
from __future__ import annotations

import html as html_mod
import re
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.models import (
    Finding, ReconReport, RipperSettings, RipReport, ScanResult, Severity,
)
from app.scanners.vulns import VulnScanner


class _State:
    hits: list = []
    lock = threading.Lock()


def _db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (name TEXT, pass TEXT)")
    conn.execute("INSERT INTO users VALUES ('alice', 'wonderland1')")
    conn.commit()
    return conn


LOGIN_PAGE = ("<html><body><h1>Sign in</h1>{err}"
              "<form action='{action}' method='post'>"
              "<input name='uid'><input type='password' name='passw'>"
              "<input type='submit' value='Login'></form></body></html>")
HOME_PAGE = ("<html><body><h1>Welcome</h1><p>Hello, customer</p>"
             "<a href='/logout'>Sign Off</a> MY ACCOUNT</body></html>")


class _Handler(BaseHTTPRequestHandler):
    conn = None

    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=None):
        data = body.encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _params(self):
        parsed = urlparse(self.path)
        params = {k: v[0] for k, v in
                  parse_qs(parsed.query, keep_blank_values=True).items()}
        if self.command == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode(errors="ignore")
            params.update({k: v[0] for k, v in
                           parse_qs(raw, keep_blank_values=True).items()})
        return parsed.path, params

    def _login(self, path, params, mode):
        uid = params.get("uid", "")
        passw = params.get("passw", "")
        with _State.lock:
            _State.hits.append((path, uid, passw))
        ok = False
        if mode == "any":
            ok = True
        elif uid and passw:
            try:
                if mode == "vuln":
                    # Classic concatenated-query login.
                    cur = self.conn.execute(
                        "SELECT name FROM users WHERE name='%s' "
                        "AND pass='%s'" % (uid, passw))
                else:  # patched twin: parameterized
                    cur = self.conn.execute(
                        "SELECT name FROM users WHERE name=? AND pass=?",
                        (uid, passw))
                ok = cur.fetchone() is not None
            except sqlite3.Error:
                ok = False
        if ok:
            return self._send(302, "", {
                "Location": "/bank/home",
                "Set-Cookie": "session=authenticated; Path=/"})
        # Empty credentials re-render silently; a real (benign) attempt
        # shows the failure banner. This asymmetry is the point.
        err = "<p>Login Failed</p>" if (uid and passw) else ""
        return self._send(200, LOGIN_PAGE.format(err=err, action=path))

    def do_GET(self):
        path, params = self._params()
        if path == "/bank/home":
            # Authenticated area: without the session cookie set by
            # the login redirect, bounce back to the login page.
            if "session=authenticated" in (self.headers.get("Cookie") or ""):
                return self._send(200, HOME_PAGE)
            return self._send(302, "", {"Location": "/login-page"})
        if path == "/login-page":
            return self._send(200, LOGIN_PAGE.format(
                err="<p>Login Failed</p>", action="/doLogin"))
        if path == "/status":
            host = params.get("HostName", "")
            return self._send(
                200, '{"HostName": "%s", "HostStatus": "OK"}'
                % html_mod.escape(host))
        return self._send(404, "not found")

    def do_POST(self):
        path, params = self._params()
        if path in ("/doLogin", "/doLoginSafe", "/doLoginAny"):
            mode = {"/doLogin": "vuln", "/doLoginSafe": "safe",
                    "/doLoginAny": "any"}[path]
            return self._login(path, params, mode)
        if path in ("/page", "/pageSafe"):
            content = params.get("content", "")
            with _State.lock:
                _State.hits.append((path, content, ""))
            if path == "/pageSafe" and not re.fullmatch(
                    r"[A-Za-z0-9_.-]+", content):
                return self._send(200, "<html><body>invalid page"
                                       "</body></html>")
            # Quoted shell context: cat '<dir>/<content>'
            proc = subprocess.run(
                ["bash", "-c", "cat '/nonexistent-dir/%s'" % content],
                capture_output=True, text=True, timeout=15)
            return self._send(200, "<html><body>%s</body></html>"
                              % html_mod.escape(proc.stdout))
        if path in ("/check", "/checkSafe"):
            host = params.get("host", "")
            with _State.lock:
                _State.hits.append((path, host, ""))
            if path == "/checkSafe" and not re.fullmatch(
                    r"[A-Za-z0-9_.-]+", host):
                return self._send(200, '{"status": "invalid"}')
            # Output-suppressed sink: command runs, result discarded.
            subprocess.run(["bash", "-c", "ping -c1 -W1 %s" % host],
                           capture_output=True, text=True, timeout=15)
            return self._send(200, '{"status": "OK"}')
        return self._send(404, "not found")


@pytest.fixture()
def server():
    _Handler.conn = _db()
    _State.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def _settings(base, **kw):
    return RipperSettings(url=base, **kw)


def _scan(server, endpoints, **kw):
    recon = ReconReport(url=server)
    findings = []
    for path, method, params, ctype in endpoints:
        findings.append(Finding(
            severity=Severity.INFO, category="endpoints", title=path,
            description="d", url=f"{server}{path}",
            metadata={"method": method, "params": params,
                      "content_type": ctype,
                      "full_url": f"{server}{path}",
                      "param_values": {p: "" for p in params}}))
    recon.scan_results.append(
        ScanResult(scanner_name="endpoints", findings=findings))
    vuln = VulnScanner(RipReport(url=server), _settings(server, **kw))
    vuln._recon = recon
    return vuln.scan()


LOGIN_EP = [("/doLogin", "POST", ["uid", "passw"], "form")]


def _or_attempts():
    return [h for h in _State.hits
            if "OR 1=1" in h[1] or "OR 1=1" in h[2]
            or "OR '1'" in h[1] or "OR '1'" in h[2]]


def test_auth_form_sqli_bypass_found_when_authorized(server):
    result = _scan(server, LOGIN_EP, authorized=True)
    sqli = [f for f in result.findings
            if "sqli" in f.title.lower() and f.confidence == "LIKELY"]
    assert sqli, [(f.title, f.confidence) for f in result.findings]
    assert sqli[0].metadata.get("auth_form") is True
    assert sqli[0].metadata.get("payload_true")
    assert sqli[0].metadata.get("payload_false")


def test_auth_form_sqli_not_attempted_without_authorization(server):
    result = _scan(server, LOGIN_EP, authorized=False)
    assert not [f for f in result.findings
                if "sqli" in f.title.lower()
                and f.confidence == "LIKELY"]
    # No bypass credential attempts reached the login form.
    assert not _or_attempts(), _State.hits


def test_auth_form_sqli_patched_and_any_login_twins_clean(server):
    for path in ("/doLoginSafe", "/doLoginAny"):
        result = _scan(server, [(path, "POST", ["uid", "passw"], "form")],
                       authorized=True)
        assert not [f for f in result.findings
                    if "sqli" in f.title.lower()
                    and f.confidence == "LIKELY"], path


def _login_finding(server, path):
    return Finding(
        severity=Severity.CRITICAL, category="vulns",
        title=f"SQLi: uid @ {path}", description="candidate",
        url=f"{server}{path}", confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection (auth-bypass differential)",
                  "parameter": "uid", "method": "POST",
                  "content_type": "form", "original": "",
                  "auth_form": True, "identity_field": "uid",
                  "password_field": "passw",
                  "payload": "' OR 1=1--",
                  "payload_true": "' OR 1=1--",
                  "payload_false": "' OR 1=2--",
                  "all_params": {"uid": "", "passw": ""}})


def test_auth_bypass_validator_verifies_and_twins_stay_unverified(server):
    from app.validation.sqli import SQLiValidator
    out = SQLiValidator(settings=_settings(
        server, authorized=True)).validate(_login_finding(server, "/doLogin"))
    assert out.confidence == "VERIFIED", out.metadata.get("validation_note")
    for path in ("/doLoginSafe", "/doLoginAny"):
        out = SQLiValidator(settings=_settings(
            server, authorized=True)).validate(_login_finding(server, path))
        assert out.confidence != "VERIFIED", path


def test_auth_bypass_validator_gated_without_authorization(server):
    from app.validation.sqli import SQLiValidator
    out = SQLiValidator(settings=_settings(
        server, authorized=False)).validate(_login_finding(server, "/doLogin"))
    assert out.confidence != "VERIFIED"
    assert not _or_attempts(), _State.hits


def test_cmdi_quoted_context_form_param_found_patched_clean(server):
    result = _scan(server, [("/page", "POST", ["content"], "form")],
                   authorized=True)
    cmdi = [f for f in result.findings
            if "command injection" in f.title.lower()]
    assert cmdi, [(f.title, f.confidence) for f in result.findings]

    result = _scan(server, [("/pageSafe", "POST", ["content"], "form")],
                   authorized=True)
    assert not [f for f in result.findings
                if "command injection" in f.title.lower()]


def test_cmdi_reflection_only_status_service_clean(server):
    result = _scan(server, [("/status", "GET", ["HostName"], "query")],
                   authorized=True)
    assert not [f for f in result.findings
                if "command injection" in f.title.lower()], \
        [(f.title, f.evidence) for f in result.findings]


def test_cmdi_time_differential_found_patched_clean(server):
    start = time.time()
    result = _scan(server, [("/check", "POST", ["host"], "form")],
                   authorized=True)
    cmdi = [f for f in result.findings
            if "command injection" in f.title.lower()]
    assert cmdi, [(f.title, f.confidence) for f in result.findings]
    assert time.time() - start < 60

    result = _scan(server, [("/checkSafe", "POST", ["host"], "form")],
                   authorized=True)
    assert not [f for f in result.findings
                if "command injection" in f.title.lower()]


def test_cmdi_validator_verifies_quoted_and_time(server):
    from app.validation.cmdi import CommandInjectionValidator
    quoted = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="Command Injection: content @ /page", description="candidate",
        url=f"{server}/page", confidence="LIKELY",
        metadata={"vuln_type": "Command Injection", "parameter": "content",
                  "method": "POST", "content_type": "form",
                  "original": "personal.htm",
                  "all_params": {"content": "personal.htm"}})
    out = CommandInjectionValidator(
        settings=_settings(server, authorized=True)).validate(quoted)
    assert out.confidence == "VERIFIED", out.metadata.get("validation_note")

    timed = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="Command Injection: host @ /check", description="candidate",
        url=f"{server}/check", confidence="LIKELY",
        metadata={"vuln_type": "Command Injection", "parameter": "host",
                  "method": "POST", "content_type": "form",
                  "original": "127.0.0.1", "cmdi_style": "time",
                  "all_params": {"host": "127.0.0.1"}})
    out = CommandInjectionValidator(
        settings=_settings(server, authorized=True)).validate(timed)
    assert out.confidence == "VERIFIED", out.metadata.get("validation_note")

    safe = Finding(
        severity=Severity.CRITICAL, category="vulns",
        title="Command Injection: host @ /checkSafe",
        description="candidate", url=f"{server}/checkSafe",
        confidence="LIKELY",
        metadata={"vuln_type": "Command Injection", "parameter": "host",
                  "method": "POST", "content_type": "form",
                  "original": "127.0.0.1", "cmdi_style": "time",
                  "all_params": {"host": "127.0.0.1"}})
    out = CommandInjectionValidator(
        settings=_settings(server, authorized=True)).validate(safe)
    assert out.confidence != "VERIFIED"
