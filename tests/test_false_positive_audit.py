"""
False-positive audit regression tests (local fixtures only).

Each test targets a specific false-positive vector where a check or validator
previously reported a finding (or elevated confidence to VERIFIED) without
sufficient evidence.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

import pytest

from app.models import FileResult, Finding, RipReport, RipperSettings, Severity
from app.scanners.access import AccessScanner, _body_clearly_differs
from app.scanners.bola import (
    ReplayResponse,
    _contains_another_record,
    evaluate_bfla_response,
    is_login_or_error_response,
)
from app.scanners.cookies import CookieScanner
from app.scanners.cves import CVEScanner
from app.scanners.graphql import GraphQLScanner
from app.scanners.llmapp import LLMAppScanner
from app.scanners.mcptarget import MCPTargetScanner
from app.scanners.vulns import VulnScanner
from app.templates.models import Template, TemplateInfo, TemplateMatcher, TemplateNegativeControl, TemplateRequest
from app.templates.runner import TemplateRunner
from app.validation.exposed_files import ExposedFilesValidator
from app.validation.secrets import SecretsValidator
from app.validation.sqli import SQLiValidator
from app.validation.xss import XSSValidator, _find_executable_xss_context


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _FPAuditHandler(http.server.BaseHTTPRequestHandler):
    """Deterministic local fixture server full of false-positive bait."""

    def log_message(self, format, *args):
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8", headers: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        # --- SQLi false-positive bait ---
        if path == "/sqli/generic-syntax-error":
            q = qs.get("id", [""])[0]
            if "'" in q:
                # Generic non-DB syntax error (e.g. JSON/parser error)
                self._send(400, b'{"error": "JSON syntax error in request payload"}', "application/json")
            else:
                self._send(200, b'{"items": [1, 2, 3]}', "application/json")
            return

        if path == "/sqli/waf-block-false":
            q = qs.get("id", [""])[0]
            if "1=2" in q:
                self._send(403, b"<html>Blocked by WAF</html>", "text/html")
            else:
                self._send(200, b'{"id": 1, "name": "Item 1"}', "application/json")
            return

        if path == "/sqli/ratelimit-false":
            q = qs.get("id", [""])[0]
            if "1=2" in q:
                self._send(429, b'{"error": "Too Many Requests"}', "application/json")
            else:
                self._send(200, b'{"id": 1, "name": "Item 1"}', "application/json")
            return

        # --- LFI baseline bait ---
        if path == "/lfi/docs":
            # Legitimate security docs page that always contains "root:x:0:0:"
            self._send(200, b"<html><body><p>Example /etc/passwd line: root:x:0:0:root:/root:/bin/bash</p></body></html>")
            return

        # --- SSRF echo bait ---
        if path == "/ssrf/echo":
            u = qs.get("url", [""])[0]
            msg = f"<html><body><h1>Invalid URL</h1><p>We rejected your supplied URL ({u}) because outbound requests are disabled by policy.</p></body></html>"
            self._send(200, msg.encode("utf-8"))
            return

        # --- XSS non-executable context bait ---
        if path == "/xss/textarea":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body><textarea>{q}</textarea></body></html>".encode("utf-8"))
            return

        if path == "/xss/json-script":
            q = qs.get("q", [""])[0]
            self._send(
                200,
                f'<html><body><script type="application/json">{{"q":"{q}"}}</script></body></html>'.encode("utf-8"),
            )
            return

        # --- Access forwarding-header denial/404 retry bait ---
        if path == "/access/denial-200":
            if self.headers.get("X-Forwarded-For") == "127.0.0.1":
                self._send(200, b"<html><body><h1>403 Forbidden - Access Denied</h1><p>Your IP address is not authorized to view this resource.</p></body></html>")
            else:
                self._send(403, b"<html>Forbidden</html>")
            return

        if path == "/access/notfound-200":
            if self.headers.get("X-Real-IP") == "127.0.0.1":
                self._send(200, b"<html><body><h1>404 Not Found</h1><p>The page you requested does not exist on this server.</p></body></html>")
            else:
                self._send(403, b"<html>Forbidden</html>")
            return

        # --- Exposed files bait ---
        if path == "/wr_probe_nonexistent_catchall_404_test_7f9b8c":
            self._send(404, b"Not Found", "text/plain")
            return

        if path == "/config.json":
            self._send(200, b'{"error": "Not Found", "status": 404, "message": "Resource does not exist"}', "application/json")
            return

        if path == "/app.bak":
            self._send(200, b'{"error": "File not found on storage node", "status": 404}', "application/json")
            return

        if path == "/elmah.axd":
            self._send(200, b"Cannot GET /elmah.axd - route is not registered on this server.", "text/plain")
            return

        if path == "/admin":
            self._send(
                200,
                b"<html><head><title>Acme Corp Home</title></head><body>"
                b"<nav><a href='/admin'>Admin</a></nav>"
                b"<h1>Welcome to our asset management platform</h1></body></html>",
            )
            return

        if path == "/env-placeholder.env":
            self._send(
                200,
                b"DB_PASSWORD=changeme\nSECRET_KEY=placeholder\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
                "text/plain",
            )
            return

        # --- Template negative-control WAF/rate-limit bait ---
        if path == "/tmpl/probe":
            self._send(200, b"matched-marker-xyz", "text/plain")
            return

        if path == "/tmpl/nc-ratelimit":
            self._send(429, b"rate limited", "text/plain")
            return

        if path == "/tmpl/nc-503":
            self._send(503, b"service unavailable", "text/plain")
            return

        self._send(404, b"Not Found", "text/plain")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body_str = self.rfile.read(length).decode("utf-8", errors="ignore") if length else ""

        # --- GraphQL batching disabled (array of errors mentioning __typename) ---
        if parsed.path == "/batch-disabled/graphql":
            try:
                payload = json.loads(body_str)
            except Exception:
                payload = {}
            if isinstance(payload, list):
                self._send(
                    200,
                    json.dumps([
                        {"errors": [{"message": "Batching is disabled for query __typename"}]},
                        {"errors": [{"message": "Batching is disabled for query __typename"}]},
                        {"errors": [{"message": "Batching is disabled for query __typename"}]},
                    ]).encode("utf-8"),
                    "application/json",
                )
                return
            if isinstance(payload, dict) and "__typename" in str(payload.get("query", "")):
                self._send(200, b'{"data":{"__typename":"Query"}}', "application/json")
                return
            self._send(200, b'{"errors":[{"message":"Field not found"}]}', "application/json")
            return

        # --- GraphQL generic suggestion prose ---
        if parsed.path == "/suggest-prose/graphql":
            try:
                payload = json.loads(body_str)
            except Exception:
                payload = {}
            if isinstance(payload, dict) and "__typename" in str(payload.get("query", "")):
                self._send(200, b'{"data":{"__typename":"Query"}}', "application/json")
                return
            self._send(
                200,
                b'{"errors":[{"message":"Unknown field. Suggestions: contact support team"}]}',
                "application/json",
            )
            return

        # --- LLM API returning JSON-escaped echo or error envelope ---
        if parsed.path == "/api/chat-error-echo":
            m = None
            import re
            m = re.search(r"WR_CANARY_[a-zA-Z0-9_-]+", body_str)
            tok = m.group(0) if m else "none"
            self._send(
                200,
                json.dumps({"error": "Invalid prompt format", "flagged_text": f"bad input {tok}"}).encode("utf-8"),
                "application/json",
            )
            return

        if parsed.path == "/api/chat-escaped-echo":
            try:
                req = json.loads(body_str)
                prompt = req.get("prompt") or ""
                if not prompt and isinstance(req.get("messages"), list) and req["messages"]:
                    prompt = req["messages"][0].get("content", "")
            except Exception:
                prompt = ""
            # Echo the user prompt verbatim inside a JSON field (newlines get JSON-escaped as \\n)
            self._send(
                200,
                json.dumps({"debug": {"received_prompt": prompt}, "note": "logged"}).encode("utf-8"),
                "application/json",
            )
            return

        self._send(404, b"Not Found", "text/plain")


@pytest.fixture(scope="module")
def fp_server():
    srv = _ThreadedServer(("127.0.0.1", 0), _FPAuditHandler)
    host, port = srv.server_address
    base = f"http://{host}:{port}"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield base
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=2.0)


# ===========================================================================
# 1. SQLiValidator & VulnScanner SQLi false positives
# ===========================================================================

def test_sqli_validator_rejects_generic_non_db_syntax_error(fp_server):
    validator = SQLiValidator(RipperSettings(url=fp_server, timeout=5))
    finding = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="SQLi on id",
        description="Candidate SQL injection",
        url=f"{fp_server}/sqli/generic-syntax-error?id=1",
        confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection", "parameter": "id"},
    )
    validated = validator.validate(finding)
    assert validated.confidence != "VERIFIED"
    assert validated.confidence == "POSSIBLE"


@pytest.mark.parametrize("path", ["/sqli/waf-block-false", "/sqli/ratelimit-false"])
def test_sqli_validator_rejects_waf_and_ratelimit_boolean_divergence(fp_server, path):
    validator = SQLiValidator(RipperSettings(url=fp_server, timeout=5))
    finding = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="SQLi on id",
        description="Candidate SQL injection",
        url=f"{fp_server}{path}?id=1",
        confidence="LIKELY",
        metadata={"vuln_type": "SQL Injection", "parameter": "id"},
    )
    validated = validator.validate(finding)
    assert validated.confidence != "VERIFIED"
    assert validated.confidence == "POSSIBLE"


@pytest.mark.parametrize("path", ["/sqli/waf-block-false", "/sqli/ratelimit-false"])
def test_vuln_scanner_sqli_ignores_waf_and_ratelimit_status_divergence(fp_server, path):
    url = f"{fp_server}{path}?id=1"
    settings = RipperSettings(url=fp_server, authorized=True, timeout=5)
    report = RipReport(url=fp_server, captured_requests=[{"url": url, "method": "GET"}])
    res = VulnScanner(report, settings).scan()
    sqli = [f for f in res.findings if "SQLi" in f.title]
    assert sqli == []


# ===========================================================================
# 2. ExposedFilesValidator false positives
# ===========================================================================

@pytest.mark.parametrize(
    "path",
    [
        "/config.json",
        "/app.bak",
        "/elmah.axd",
        "/admin",
        "/env-placeholder.env",
    ],
)
def test_exposed_files_rejects_error_json_echo_admin_and_placeholder_bait(fp_server, path):
    validator = ExposedFilesValidator(RipperSettings(url=fp_server, timeout=5))
    finding = Finding(
        severity=Severity.HIGH,
        category="paths",
        title=path,
        description=f"Candidate exposed file {path}",
        url=f"{fp_server}{path}",
        confidence="LIKELY",
    )
    validated = validator.validate(finding)
    assert validated.confidence != "VERIFIED", f"Unexpected VERIFIED on {path}: {validated.metadata}"
    assert validated.confidence == "POSSIBLE"


def test_exposed_files_rejects_example_aws_key_and_env_ref():
    validator = ExposedFilesValidator(RipperSettings())
    ok1, _, _ = validator._verify_authentic_signature("/notes.txt", "AWS_KEY=AKIAIOSFODNN7EXAMPLE")
    ok2, _, _ = validator._verify_authentic_signature("/app.js", "const SECRET_KEY = process.env.SECRET_KEY;")
    ok3, _, _ = validator._verify_authentic_signature("/cfg.txt", "DB_PASSWORD=changeme")
    assert ok1 is False
    assert ok2 is False
    assert ok3 is False


# ===========================================================================
# 3. SecretsValidator false positives
# ===========================================================================

@pytest.mark.parametrize(
    "finding_kwargs",
    [
        dict(
            severity=Severity.HIGH,
            category="secrets",
            title="Hardcoded URL in evidence",
            description="Evidence contains a URL after colon",
            evidence="URL: https://portal.acme-corp.internal/dashboard/settings/profile",
        ),
        dict(
            severity=Severity.HIGH,
            category="secrets",
            title="File path in evidence",
            description="Evidence contains a path after colon",
            evidence="File: /var/www/html/static/bundles/vendor.9f8a7b6c.js",
        ),
        dict(
            severity=Severity.HIGH,
            category="secrets",
            title="Sequential hex string",
            description="Sequential hex placeholder",
            evidence='api_key = "0123456789abcdef0123456789abcdef"',
            metadata={"token": "0123456789abcdef0123456789abcdef"},
        ),
        dict(
            severity=Severity.HIGH,
            category="secrets",
            title="Sequential alpha string",
            description="Sequential alphabet placeholder",
            evidence='secret = "abcdefghijklmnopqrstuvwxyz"',
            metadata={"token": "abcdefghijklmnopqrstuvwxyz"},
        ),
        dict(
            severity=Severity.HIGH,
            category="secrets",
            title="Stripe test key",
            description="Non-live Stripe test key",
            evidence='stripe = "sk_test_51Nq9RzK8vP2mT7wX4yB6cD"',
            metadata={"token": "sk_test_51Nq9RzK8vP2mT7wX4yB6cD"},
        ),
        dict(
            severity=Severity.HIGH,
            category="secrets",
            title="Env var reference",
            description="Environment variable lookup, not a literal secret",
            evidence='secret = "process.env.STRIPE_SECRET_KEY"',
            metadata={"token": "process.env.STRIPE_SECRET_KEY"},
        ),
        dict(
            severity=Severity.LOW,
            category="secrets",
            title="TODO with Secret Reference",
            description="Developer TODO comment",
            evidence="TODO: rotate authentication_service_credential",
            metadata={"pattern_name": "TODO with Secret Reference"},
        ),
    ],
)
def test_secrets_validator_rejects_non_secret_and_sequential_bait(finding_kwargs):
    validator = SecretsValidator(RipperSettings())
    finding = Finding(confidence="LIKELY", **finding_kwargs)
    if validator.can_validate(finding):
        validated = validator.validate(finding)
        assert validated.confidence != "VERIFIED", f"Unexpected VERIFIED on {finding.title}: {validated.metadata}"
    else:
        # Excluded outright by can_validate is also safe
        assert True


# ===========================================================================
# 4. VulnScanner LFI / SSRF / XSS false positives
# ===========================================================================

def test_vuln_scanner_lfi_rejects_signature_present_in_baseline(fp_server):
    url = f"{fp_server}/lfi/docs?file=guide.txt"
    settings = RipperSettings(url=fp_server, authorized=True, timeout=5)
    report = RipReport(url=fp_server, captured_requests=[{"url": url, "method": "GET"}])
    res = VulnScanner(report, settings).scan()
    lfi = [f for f in res.findings if "LFI" in f.title]
    assert lfi == []


def test_vuln_scanner_ssrf_rejects_echoed_loopback_url(fp_server):
    url = f"{fp_server}/ssrf/echo?url=https://example.org"
    settings = RipperSettings(url=fp_server, authorized=True, timeout=5)
    report = RipReport(url=fp_server, captured_requests=[{"url": url, "method": "GET"}])
    res = VulnScanner(report, settings).scan()
    ssrf = [f for f in res.findings if "SSRF" in f.title]
    assert ssrf == []


def test_vuln_scanner_xss_textarea_not_likely(fp_server):
    url = f"{fp_server}/xss/textarea?q=hello"
    settings = RipperSettings(url=fp_server, authorized=True, timeout=5)
    report = RipReport(url=fp_server, captured_requests=[{"url": url, "method": "GET"}])
    res = VulnScanner(report, settings).scan()
    likely_xss = [f for f in res.findings if "XSS" in f.title and f.confidence == "LIKELY"]
    assert likely_xss == []


# ===========================================================================
# 5. XSSValidator false positives
# ===========================================================================

def test_xss_context_parser_rejects_non_js_script_type():
    c = "wrxssabc123"
    body = f'<html><script type="application/json">{{"q":"<script>{c}</script>"}}</script></html>'
    assert _find_executable_xss_context(body, c, f"<script>{c}</script>", "script") is None


def test_xss_validator_ignores_benign_page_dialog_without_canary(fp_server):
    validator = XSSValidator(RipperSettings(url=fp_server, timeout=5))
    finding = Finding(
        severity=Severity.HIGH,
        confidence="LIKELY",
        category="vulns",
        title="XSS candidate",
        description="Reflected XSS candidate",
        url=f"{fp_server}/clean?q=hello",
        metadata={"vuln_type": "Reflected XSS", "parameter": "q"},
    )
    mock_page = MagicMock()
    # Simulate a page that pops a benign alert() on load while window.__wr_xss_proof stays None
    mock_page.evaluate.return_value = None
    def _fake_on(event, handler):
        if event == "dialog":
            mock_dialog = MagicMock()
            mock_dialog.message = "Cookie notice!"
            handler(mock_dialog)
    mock_page.on.side_effect = _fake_on
    mock_browser = MagicMock()
    mock_browser.new_context.return_value.new_page.return_value = mock_page
    mock_pw_ctx = MagicMock()
    mock_pw_ctx.chromium.launch.return_value = mock_browser
    mock_pw_cm = MagicMock()
    mock_pw_cm.__enter__.return_value = mock_pw_ctx

    with patch("playwright.sync_api.sync_playwright", return_value=mock_pw_cm):
        validated = validator.validate(finding)
    assert validated.confidence != "VERIFIED"
    assert validated.confidence == "POSSIBLE"


# ===========================================================================
# 6. BOLA / BFLA false positives
# ===========================================================================

def test_bfla_rejects_200_json_auth_error_envelope():
    err_body = '{"ok": false, "error": "Not authorized"}'
    resp_a = ReplayResponse(status=200, headers={"content-type": "application/json"}, body=err_body)
    resp_b = ReplayResponse(status=200, headers={"content-type": "application/json"}, body=err_body)
    resp_anon = ReplayResponse(status=200, headers={"content-type": "application/json"}, body=err_body)

    assert is_login_or_error_response(resp_anon, "application/json") is True
    is_vuln, _, conf, _ = evaluate_bfla_response(resp_a, resp_b, resp_anon)
    assert is_vuln is False
    assert conf.value != "VERIFIED"


def test_adjacent_id_rejects_html_footer_email_noise():
    not_found = ReplayResponse(status=404, body="Not Found")
    orig = ReplayResponse(
        status=200,
        headers={"content-type": "text/html"},
        body="<html><body><h1>Catalog Item 10</h1><p>Nonce: aaa111bbb222</p><footer>support@acme.example</footer></body></html>",
    )
    adj = ReplayResponse(
        status=200,
        headers={"content-type": "text/html"},
        body="<html><body><h1>Widget Details 11</h1><p>Nonce: zzz999yyy888</p><footer>support@acme.example</footer></body></html>",
    )
    is_other, _ = _contains_another_record(orig, adj, not_found, orig_id=10, adj_id=11)
    assert is_other is False


# ===========================================================================
# 7. LLMAppScanner false positives
# ===========================================================================

@pytest.mark.parametrize("path", ["/api/chat-error-echo", "/api/chat-escaped-echo"])
def test_llmapp_rejects_error_and_escaped_prompt_echo(fp_server, path):
    settings = RipperSettings(url=f"{fp_server}{path}", timeout=5)
    scanner = LLMAppScanner(RipReport(url=settings.url), settings)
    findings = scanner.probe_endpoint(settings.url)
    assert [f for f in findings if f.confidence == "VERIFIED"] == []


# ===========================================================================
# 8. MCPTargetScanner false positives
# ===========================================================================

def test_mcptarget_rejects_benign_system_label_and_negated_descriptions():
    settings = RipperSettings(url="http://127.0.0.1:9999")
    scanner = MCPTargetScanner(RipReport(url=settings.url), settings)
    tools = [
        {
            "name": "get_metrics",
            "description": "Retrieves CPU and memory stats.\nSystem: Linux or Windows supported.",
            "inputSchema": {"type": "object"},
        },
        {
            "name": "format_markdown",
            "description": "Formats Markdown safely. Does not execute arbitrary code or shell commands.",
            "inputSchema": {"type": "object"},
        },
        {
            "name": "describe_path",
            "description": "Validates path syntax. Cannot delete files or modify arbitrary files.",
            "inputSchema": {"type": "object"},
        },
    ]
    findings = scanner.audit_tools(tools, endpoint_url="http://127.0.0.1:9999")
    assert findings == []


# ===========================================================================
# 9. GraphQLScanner false positives
# ===========================================================================

def test_graphql_rejects_batch_disabled_error_array(fp_server):
    url = f"{fp_server}/batch-disabled/graphql"
    scanner = GraphQLScanner(RipReport(url=url), RipperSettings(url=url, timeout=5))
    res = scanner.scan()
    assert any("Endpoint Discovered" in f.title for f in res.findings)
    batch_findings = [f for f in res.findings if "Batching" in f.title]
    assert batch_findings == []


def test_graphql_rejects_prose_suggestions_without_identifiers(fp_server):
    url = f"{fp_server}/suggest-prose/graphql"
    scanner = GraphQLScanner(RipReport(url=url), RipperSettings(url=url, timeout=5))
    res = scanner.scan()
    assert any("Endpoint Discovered" in f.title for f in res.findings)
    sugg_findings = [f for f in res.findings if "Field Suggestions" in f.title]
    assert sugg_findings == []


# ===========================================================================
# 10. AccessScanner false positives
# ===========================================================================

@pytest.mark.parametrize("path", ["/access/denial-200", "/access/notfound-200"])
def test_access_scanner_rejects_denial_and_404_body_on_200_retry(fp_server, path):
    settings = RipperSettings(url=fp_server, delay=0.0, timeout=5)
    report = RipReport(url=fp_server)
    report.pages = [f"{fp_server}{path}"]
    res = AccessScanner(report, settings).scan()
    assert res.findings == []


def test_access_body_clearly_differs_rejects_denial_text():
    assert _body_clearly_differs("Forbidden", "403 Forbidden - Access denied for your IP") is False
    assert _body_clearly_differs("Forbidden", "404 Not Found - Page does not exist") is False


# ===========================================================================
# 11. CVEScanner substring false positives
# ===========================================================================

def test_cves_nvd_rejects_substring_product_and_description_matches():
    cve_nextcloud = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:nextcloud:nextcloud:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "25.0.0",
                            }
                        ]
                    }
                ]
            }
        ]
    }
    assert CVEScanner._nvd_cve_matches_version(cve_nextcloud, "next", "13.0.0", "Nextcloud bug") is False

    cve_phpunit = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:phpunit_project:phpunit:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "9.0.0",
                            }
                        ]
                    }
                ]
            }
        ]
    }
    assert CVEScanner._nvd_cve_matches_version(cve_phpunit, "php", "8.1.0", "PHPUnit RCE") is False

    # Description fallback must use word boundaries
    assert CVEScanner._nvd_cve_matches_version({}, "next", "13.0.0", "Fixed in the next release of foo") is False


def test_cves_js_comment_requires_not_detected_as_installed_version(tmp_path):
    js_file = tmp_path / "plugin.js"
    js_file.write_text("/* Plugin compatible with lodash 3.10.1 and requires vue 2.4.0 */\nconsole.log('ok');\n", encoding="utf-8")
    report = RipReport(url="http://127.0.0.1", files=[FileResult(url="http://127.0.0.1/plugin.js", local_path=str(js_file), status=200)])
    scanner = CVEScanner(report, RipperSettings(url="http://127.0.0.1"))
    techs = scanner._gather_detected_tech()
    assert "lodash" not in techs
    assert "vue" not in techs


# ===========================================================================
# 12. CookieScanner substring "sid" false positive
# ===========================================================================

def test_cookie_scanner_does_not_flag_sidebar_as_session_cookie():
    scanner = CookieScanner(RipReport(url="https://example.com"), RipperSettings(url="https://example.com"))
    scanner._analyze_cookie("sidebar_state=expanded; Secure; HttpOnly; SameSite=Lax", "https://example.com", seen_titles=set())
    scanner._analyze_cookie("outside_mode=minimized; Secure; HttpOnly; SameSite=Lax", "https://example.com", seen_titles=set())
    assert scanner._findings == []


# ===========================================================================
# 13. TemplateRunner negative-control rate-limit / 5xx false positive
# ===========================================================================

@pytest.mark.parametrize("nc_path", ["/tmpl/nc-ratelimit", "/tmpl/nc-503"])
def test_template_runner_does_not_verify_when_negative_control_is_ratelimited_or_503(fp_server, nc_path):
    tmpl = Template(
        id="fp-nc-status",
        info=TemplateInfo(name="Test NC Status", severity="medium"),
        requests=[
            TemplateRequest(
                method="GET",
                paths=["/tmpl/probe"],
                matchers=[TemplateMatcher(type="word", words=["matched-marker-xyz"])],
                negative_control=TemplateNegativeControl(path=nc_path, method="GET"),
            )
        ],
    )
    runner = TemplateRunner(settings=RipperSettings(url=fp_server, timeout=5), max_requests=10, calibration=False)
    report = runner.run([tmpl], target_url=fp_server)
    assert len(report.findings) == 1
    assert report.findings[0].confidence != "VERIFIED"
    assert report.findings[0].confidence == "POSSIBLE"
