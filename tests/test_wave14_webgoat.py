"""Wave14: WebGoat request economy + duplicate POSSIBLE noise.

Noise: per-URL repeats of the same passive form observation
(CSRF token missing on 86 forms, login-over-HTTP on 4 pages,
password autocomplete, rate-limit-absent on content pages) are one
systemic finding with affected locations + counts + per-location
evidence, not N findings. VERIFIED findings never collapse.

Economy: generic family matrix must not burn payloads where a
cheaper probe already proved the surface inert:
- POST (stored-candidate) XSS: two identical no-canary responses
  mean remaining reflected-context variants cannot reflect either;
  stored persistence is already covered by the recorded canary.
- Catalog targets whose assignment-phase probes all hit a dead
  endpoint (404/405) skip the generic matrix entirely.
"""
from __future__ import annotations

import asyncio

from app.dedup.cluster import collapse_systemic_findings
from app.models import Finding, Severity


def _f(title, url, category="forms", confidence="POSSIBLE",
       severity=Severity.MEDIUM, evidence="ev", metadata=None):
    return Finding(severity=severity, category=category, title=title,
                   description="d", evidence=evidence, url=url,
                   confidence=confidence, metadata=metadata or {})


def test_csrf_possibles_collapse_to_one_systemic():
    findings = [
        _f("Form missing CSRF token",
           f"http://h/WebGoat/Lesson{i}.lesson",
           evidence=f'<form action="/WebGoat/attack{i}">',
           metadata={"form_action": f"/WebGoat/attack{i}",
                     "cwe": "CWE-352"})
        for i in range(20)
    ]
    # Exact duplicate (same page + same form, crawl + catalog)
    findings.append(_f("Form missing CSRF token",
                       "http://h/WebGoat/Lesson0.lesson",
                       evidence='<form action="/WebGoat/attack0">',
                       metadata={"form_action": "/WebGoat/attack0"}))
    out = collapse_systemic_findings(findings)
    assert len(out) == 1
    rep = out[0]
    assert rep.metadata["systemic"] is True
    assert rep.metadata["affected_count"] == 20
    assert rep.metadata["instance_count"] == 20
    details = rep.metadata["per_url_details"]
    assert len(details) == 20
    assert {d["metadata"]["form_action"] for d in details} == {
        f"/WebGoat/attack{i}" for i in range(20)}
    assert all(d["evidence"] for d in details)


def test_same_page_distinct_forms_kept_as_instances():
    findings = [
        _f("Form missing CSRF token", "http://h/WebGoat/Sql.lesson",
           evidence=f'<form action="/WebGoat/attack{i}">',
           metadata={"form_action": f"/WebGoat/attack{i}"})
        for i in range(7)
    ]
    out = collapse_systemic_findings(findings)
    assert len(out) == 1
    assert out[0].metadata["instance_count"] == 7
    assert out[0].metadata["affected_count"] == 1
    assert len(out[0].metadata["per_url_details"]) == 7


def test_http_login_and_autocomplete_collapse():
    findings = [
        _f("Login form submits over HTTP", "http://h/WebGoat/login",
           severity=Severity.CRITICAL,
           metadata={"form_action": "/WebGoat/login"}),
        _f("Login form submits over HTTP", "http://h/WebGoat/start.mvc",
           severity=Severity.CRITICAL,
           metadata={"form_action": "/WebGoat/login"}),
        _f("Login form submits over HTTP", "http://h/WebGoat/register.mvc",
           severity=Severity.CRITICAL,
           metadata={"form_action": "/WebGoat/login"}),
        _f("Password field allows autocomplete",
           "http://h/WebGoat/registration", severity=Severity.LOW),
        _f("Password field allows autocomplete",
           "http://h/WebGoat/registration", severity=Severity.LOW),
        _f("Password field allows autocomplete",
           "http://h/WebGoat/login", severity=Severity.LOW),
    ]
    out = collapse_systemic_findings(findings)
    titles = sorted(f.title for f in out)
    assert titles == ["Login form submits over HTTP",
                      "Password field allows autocomplete"]
    login = next(f for f in out if "HTTP" in f.title)
    assert login.metadata["instance_count"] == 3
    assert login.severity == Severity.CRITICAL


def test_rate_limit_absent_collapses_but_login_stays_separate():
    findings = [
        _f("Rate Limit Absent on API Endpoint: /WebGoat/AuthBypass.lesson",
           "http://h/WebGoat/AuthBypass.lesson", category="api_security",
           confidence="LIKELY"),
        _f("Rate Limit Absent on API Endpoint: /WebGoat/PasswordReset.lesson",
           "http://h/WebGoat/PasswordReset.lesson",
           category="api_security", confidence="LIKELY"),
        _f("Rate Limit Absent on Login Endpoint: /WebGoat/login",
           "http://h/WebGoat/login", category="api_security",
           confidence="LIKELY"),
    ]
    out = collapse_systemic_findings(findings)
    assert len(out) == 2
    api = next(f for f in out if "API Endpoint" in f.title)
    assert api.metadata["instance_count"] == 2


def test_proof_attached_likely_rate_limit_collapses():
    findings = [
        _f("Rate Limit Absent on API Endpoint: /a.lesson",
           "http://h/a.lesson", category="api_security",
           confidence="LIKELY",
           metadata={"proof_attached": True, "proof": {"n": 20}}),
        _f("Rate Limit Absent on API Endpoint: /b.lesson",
           "http://h/b.lesson", category="api_security",
           confidence="LIKELY",
           metadata={"proof_attached": True, "proof": {"n": 20}}),
    ]
    out = collapse_systemic_findings(findings)
    assert len(out) == 1
    details = out[0].metadata["per_url_details"]
    assert all(d["metadata"]["proof"] == {"n": 20} for d in details)


def test_verified_never_collapses():
    findings = [
        _f("Form missing CSRF token", "http://h/a",
           confidence="VERIFIED", metadata={"form_action": "/a"}),
        _f("Form missing CSRF token", "http://h/b",
           metadata={"form_action": "/b"}),
        _f("Form missing CSRF token", "http://h/c",
           metadata={"form_action": "/c"}),
        _f("SQLi: x @ /a", "http://h/a", category="vulns",
           confidence="VERIFIED"),
    ]
    out = collapse_systemic_findings(findings)
    verified = [f for f in out if f.confidence == "VERIFIED"]
    assert len(verified) == 2
    csrf = [f for f in out if f.title == "Form missing CSRF token"]
    assert len(csrf) == 2  # verified one + collapsed possibles


def test_distinct_possibles_untouched():
    findings = [
        _f("Client-supplied sensitive API field: userid", "http://h/a"),
        _f("Client-supplied sensitive API field: Total", "http://h/b"),
        _f("XSS: field1 @ /a", "http://h/a", category="vulns"),
    ]
    out = collapse_systemic_findings(findings)
    assert len(out) == 3
    assert not any(f.metadata.get("systemic") for f in out)


# ------------------------------------------------------------------
# Economy fixtures
# ------------------------------------------------------------------

class _FakeResp:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {"content-type": "text/html"}
        self.url = "http://h/form"

    async def text(self, errors="ignore"):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _FakeSession:
    """Counts requests; answers every probe with a fixed body."""

    def __init__(self, status=200, body="<html>ok</html>"):
        self.status = status
        self.body = body
        self.count = 0

    def get(self, url, **kw):
        self.count += 1
        return _FakeResp(self.status, self.body)

    def post(self, url, **kw):
        self.count += 1
        return _FakeResp(self.status, self.body)


def _scanner(url="http://h/WebGoat"):
    from app.models import RipperSettings, RipReport
    from app.scanners.vulns import VulnScanner
    settings = RipperSettings(url=url, authorized=True, timeout=5,
                              delay=0.0)
    scanner = VulnScanner(RipReport(url=url), settings)
    scanner._requests_sent = 0
    return scanner


def test_post_xss_identical_no_canary_exits_early():
    scanner = _scanner()
    session = _FakeSession()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "", "all_params": {"field": ""},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_xss(session, None, target, None))
    # Stored canary probe + one identical confirmation, not all 5.
    assert session.count == 2
    assert scanner._stored_probes  # persistence probe still recorded


def test_post_xss_reflecting_still_finds():
    scanner = _scanner()

    class Reflect(_FakeSession):
        def post(self, url, **kw):
            self.count += 1
            data = kw.get("data") or {}
            return _FakeResp(200, f"<html>{data.get('field','')}</html>")

    session = Reflect()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "", "all_params": {"field": ""},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_xss(session, None, target, None))
    assert any(f.title.startswith("XSS:") for f in scanner._findings)


def test_sqli_boolean_pairs_skipped_when_assignment_inert():
    """Catalog target whose assignment benign vs true-condition
    responses were byte-identical: the parameter is parameterized
    or ignored, so generic boolean-blind pairs (10 req) cannot
    diverge. Error-based payloads still run."""
    scanner = _scanner()

    class Volatile(_FakeSession):
        def post(self, url, **kw):
            self.count += 1
            return _FakeResp(200, f"<html>same {self.count}</html>")

    session = Volatile()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "x", "all_params": {"field": "x"},
              "method": "POST", "content_type": "form",
              "catalog": True,
              "_assign_benign_hash": "abc", "_assign_true_hash": "abc"}
    asyncio.run(scanner._test_sqli(session, None, target, None,
                                   baseline_cache={}))
    # baseline + 14 error payloads; boolean pairs (10) skipped
    assert session.count <= 16, session.count


def test_sqli_no_perturbation_skips_union_and_boolean():
    """Volatile/echoing bodies defeat byte-identity exits, but if
    quote/boolean breakers perturb nothing (echo-normalized), the
    UNION tail and boolean pairs cannot diverge either."""
    scanner = _scanner()

    class Echo(_FakeSession):
        def post(self, url, **kw):
            self.count += 1
            data = kw.get("data") or {}
            return _FakeResp(
                200, f"<html>feedback for {data.get('field','')} "
                     f"at {1700000000 + self.count}</html>")

    session = Echo()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "x", "all_params": {"field": "x"},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_sqli(session, None, target, None,
                                   baseline_cache={}))
    # baseline + core breakers only (no UNION tail, no boolean pairs)
    assert session.count <= 10, session.count
    assert not scanner._findings


def test_sqli_perturbation_still_runs_full_matrix():
    scanner = _scanner()

    class Perturb(_FakeSession):
        def post(self, url, **kw):
            self.count += 1
            data = kw.get("data") or {}
            val = data.get("field", "")
            if "OR" in val:
                return _FakeResp(200, "<html>all rows listed</html>")
            if "'" in val or '"' in val:
                return _FakeResp(200, "<html>query syntax complaint</html>")
            return _FakeResp(200, f"<html>feedback {val}</html>")

    session = Perturb()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "x", "all_params": {"field": "x"},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_sqli(session, None, target, None,
                                   baseline_cache={}))
    assert session.count > 10, session.count


def test_sqli_catalog_skips_boolean_pairs_assignment_covers():
    """Catalog targets already got the assignment true/false
    differential; generic boolean-blind pairs are redundant there.
    Error-based payloads still run. Non-catalog targets keep them."""
    scanner = _scanner()

    class Volatile(_FakeSession):
        def post(self, url, **kw):
            self.count += 1
            data = kw.get("data") or {}
            return _FakeResp(
                200, f"<html>feedback {data.get('field','')} "
                     f"rows {self.count}</html>")

    session = Volatile()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "x", "all_params": {"field": "x"},
              "method": "POST", "content_type": "form",
              "catalog": True, "page_url": "http://h/L.lesson",
              "_assign_statuses": [200, 200, 200]}
    asyncio.run(scanner._test_sqli(session, None, target, None,
                                   baseline_cache={}))
    assert session.count <= 16, session.count


def test_lfi_weak_name_hint_capped():
    scanner = _scanner()
    session = _FakeSession(body="<html>ok</html>")
    target = {"base_url": "http://h/WebGoat/attack", "param": "username",
              "original": "x", "all_params": {"username": "x"},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_lfi(session, None, target, None,
                                  baseline_cache={}))
    # baseline + capped weak-hint payload set, not all 15
    assert session.count <= 9, session.count


def test_lfi_strong_hint_full_set():
    scanner = _scanner()
    session = _FakeSession(body="<html>ok</html>")
    target = {"base_url": "http://h/WebGoat/attack", "param": "file",
              "original": "x", "all_params": {"file": "x"},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_lfi(session, None, target, None,
                                  baseline_cache={}))
    assert session.count >= 15, session.count


def test_post_xss_echo_normalized_identical_exits():
    scanner = _scanner()

    class Echo(_FakeSession):
        def post(self, url, **kw):
            self.count += 1
            data = kw.get("data") or {}
            # Payload echoed back JSON-escaped: canary present but
            # encoded, body differs per payload only by the echo.
            import json as _json
            return _FakeResp(
                200, _json.dumps({"feedback": "invalid input"}),
                headers={"content-type": "application/json"})

    session = Echo()
    target = {"base_url": "http://h/WebGoat/attack", "param": "field",
              "original": "", "all_params": {"field": ""},
              "method": "POST", "content_type": "form"}
    asyncio.run(scanner._test_xss(session, None, target, None))
    assert session.count == 2, session.count


def test_dead_catalog_target_skips_generic_matrix():
    import http.server
    import threading

    hits = {"n": 0}

    class _Gone(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self):
            hits["n"] += 1
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _reply
        do_POST = _reply

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Gone)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        scanner = _scanner(url=f"{base}/WebGoat")
        target = {"base_url": f"{base}/WebGoat/gone", "param": "field",
                  "original": "", "all_params": {"field": ""},
                  "method": "POST", "content_type": "form",
                  "catalog": True,
                  "page_url": f"{base}/WebGoat/L.lesson"}
        asyncio.run(scanner._run_tests([target]))
        # Assignment probes + primes only; the ~40-request generic
        # family matrix must not run against a dead endpoint.
        assert hits["n"] < 12, hits
        assert not scanner._findings
    finally:
        srv.shutdown()
        srv.server_close()
