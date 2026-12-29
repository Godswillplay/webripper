"""
Tests for the native YAML HTTP template-check engine (local fixtures only).

Covers:
  1. Minimal safe YAML subset parser
  2. Template parser (single/multi request, matchers, extractors, unsupported skips)
  3. Runner against local HTTP fixture server (matching, negative control, POSSIBLE/VERIFIED)
  4. Safe variable substitution, scope refusal, redirect scope guard, budget & delay pacing
  5. Selection filters (tags, severity, local CISA KEV CVE ids, explicit CVE ids)
  6. Shipped 5 original example templates end-to-end against local fixture server
  7. CLI flags and TemplateScanner integration
"""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from app.cli import build_parser, run_cli
from app.models import RipReport, RipperSettings, Severity
from app.templates import (
    TemplateRunner,
    TemplateScanner,
    YamlParseError,
    filter_templates,
    is_url_in_scope,
    load_kev_cve_ids,
    load_templates_from_dir,
    load_yaml,
    parse_template_text,
    substitute_variables,
)
from app.validation.receipt import verify_receipt_evidence

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "app" / "templates" / "examples"


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_server(handler_cls):
    server = _ThreadedServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


def _stop_server(server):
    server.shutdown()
    server.server_close()


# ===========================================================================
# 1. YAML subset parser tests
# ===========================================================================

def test_yaml_loader_handles_common_template_constructs():
    doc = """
    ---
    id: sample-check # trailing comment
    info:
      name: "Sample: Check"
      severity: high
      tags: [alpha, beta, "gamma-1"]
      meta: {a: 1, b: true, c: null, d: 'it''s ok'}
      description: |
        Line one # preserved
        Line two
    http:
      - method: GET
        path:
          - "{{BaseURL}}/a"
          - "{{BaseURL}}/b"
        headers:
          X-Test: "hello\\nworld"
        matchers:
          - type: status
            status: [200, 201]
          - type: word
            words:
              - "needle"
            negative: false
    """
    data = load_yaml(doc)
    assert data["id"] == "sample-check"
    assert data["info"]["name"] == "Sample: Check"
    assert data["info"]["tags"] == ["alpha", "beta", "gamma-1"]
    assert data["info"]["meta"] == {"a": 1, "b": True, "c": None, "d": "it's ok"}
    assert "Line one # preserved\nLine two" in data["info"]["description"]
    assert data["http"][0]["path"] == ["{{BaseURL}}/a", "{{BaseURL}}/b"]
    assert data["http"][0]["headers"]["X-Test"] == "hello\nworld"
    assert data["http"][0]["matchers"][0]["status"] == [200, 201]


def test_yaml_loader_rejects_unsafe_tags_and_tabs():
    with pytest.raises(YamlParseError):
        load_yaml("exploit: !!python/object/apply:os.system ['echo hi']")
    with pytest.raises(YamlParseError):
        load_yaml("info:\n\tname: bad")


# ===========================================================================
# 2. Parser & unsupported feature skip tests
# ===========================================================================

@pytest.mark.parametrize("section,body", [
    ("code", "  - engine:\n      - sh\n    source: echo should-never-run\n"),
    ("headless", "  - steps:\n      - action: navigate\n        args:\n          url: '{{BaseURL}}'\n"),
    ("network", "  - host:\n      - '{{Hostname}}'\n    inputs:\n      - data: ping\n"),
    ("workflows", "  - template: other.yaml\n"),
])
def test_parser_skips_unsupported_sections_with_reason(section, body):
    yaml_text = f"id: unsupported-{section}\ninfo:\n  name: Unsupported {section}\n  severity: high\n{section}:\n{body}"
    tmpl = parse_template_text(yaml_text, source_path=f"{section}.yaml")
    assert tmpl.skipped is True
    assert section in tmpl.unsupported_features
    assert any(section in r for r in tmpl.skip_reasons)
    assert any("never executed" in r for r in tmpl.skip_reasons)


def test_parser_hybrid_template_keeps_http_and_records_skipped_code():
    yaml_text = """
id: hybrid-check
info:
  name: Hybrid Check
  severity: medium
code:
  - source: echo nope
requests:
  - method: GET
    path:
      - "{{BaseURL}}/ok"
    matchers:
      - type: status
        status: [200]
"""
    tmpl = parse_template_text(yaml_text)
    assert tmpl.skipped is False
    assert len(tmpl.requests) == 1
    assert "code" in tmpl.unsupported_features
    assert any("code" in r for r in tmpl.skip_reasons)


def test_parser_skips_unsupported_matchers_extractors_and_raw_requests():
    yaml_text = """
id: partial-unsupported
info:
  name: Partial Unsupported
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/check"
    matchers:
      - type: dsl
        dsl: ["status_code == 200"]
      - type: status
        status: [200]
    extractors:
      - type: json
        json: [".token"]
      - type: regex
        name: ver
        regex: ["v([0-9]+)"]
        group: 1
  - raw:
      - "GET /unsafe HTTP/1.1"
"""
    tmpl = parse_template_text(yaml_text)
    assert tmpl.skipped is False
    assert len(tmpl.requests) == 1
    assert len(tmpl.requests[0].matchers) == 1
    assert tmpl.requests[0].matchers[0].type == "status"
    assert len(tmpl.requests[0].extractors) == 1
    assert tmpl.requests[0].extractors[0].type == "regex"
    reasons_blob = " ".join(tmpl.skip_reasons)
    assert "dsl" in reasons_blob
    assert "json" in reasons_blob
    assert "raw" in reasons_blob


# ===========================================================================
# 3. Runner matching, extractors, negative control, and shipped examples
# ===========================================================================

class _FixtureAppHandler(http.server.BaseHTTPRequestHandler):
    requests_log = []

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, content_type: str = "text/plain", extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        self.__class__.requests_log.append((parsed.path, parsed.query, dict(self.headers)))

        if parsed.path == "/":
            self._send(200, b"<html>fixture home</html>", "text/html")
        elif parsed.path == "/config.json":
            payload = json.dumps({"environment": "staging", "api_base": "https://api.fixture.local"}).encode()
            self._send(200, payload, "application/json")
        elif parsed.path == "/debug/info":
            self._send(200, b"debug_mode=true\nbuild_version=2.4.7\n", "text/plain")
        elif parsed.path == "/status":
            # Exactly 12 bytes: b"status: ok!\n"
            self._send(200, b"status: ok!\n", "text/plain", {"Server": "FixtureHTTP/1.3"})
        elif parsed.path == "/api/health":
            self._send(200, b'{"service": "billing-api", "healthy": true}', "application/json")
        elif parsed.path == "/api/health/details":
            qs = parse_qs(parsed.query)
            if qs.get("service") == ["billing-api"]:
                self._send(200, b'{"service": "billing-api", "uptime_seconds": 420}', "application/json")
            else:
                self._send(404, b'{"error": "unknown service"}', "application/json")
        elif parsed.path == "/soft404/probe" or parsed.path == "/soft404/control":
            # Identical wildcard response for both probe and negative control
            self._send(200, b"wildcard catchall marker=present", "text/plain")
        elif parsed.path == "/echo-headers":
            self._send(
                200,
                f"host={self.headers.get('Host', '')} custom={self.headers.get('X-Custom', '')}".encode(),
                "text/plain",
            )
        elif parsed.path == "/long-body":
            pad = "x" * 2600
            self._send(200, f"{pad}\nDEEP_MARKER_XYZ\n".encode(), "text/plain")
        elif parsed.path == "/redir-external":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/never-follow")
            self.end_headers()
        elif parsed.path == "/slow":
            self._send(200, b"ok", "text/plain")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="ignore")
        if self.path == "/echo-post":
            self._send(200, f"received:{body}".encode(), "text/plain")
        else:
            self._send(404, b"not found", "text/plain")


def test_shipped_example_templates_against_local_fixture():
    _FixtureAppHandler.requests_log = []
    server, base_url = _start_server(_FixtureAppHandler)
    try:
        assert EXAMPLES_DIR.is_dir()
        templates, skip_records = load_templates_from_dir(str(EXAMPLES_DIR))
        assert len(templates) == 5
        assert skip_records == []

        settings = RipperSettings(url=base_url, same_origin_only=True, timeout=5)
        runner = TemplateRunner(settings=settings, max_requests=50)
        report = runner.run(templates, target_url=base_url)

        by_id = {f.metadata["template_id"]: f for f in report.findings}
        assert set(by_id.keys()) == {
            "fixture-exposed-app-config",
            "fixture-debug-info-endpoint",
            "fixture-missing-nosniff-header",
            "fixture-server-banner-disclosure",
            "fixture-internal-health-details",
        }

        # Templates with passing negative control are VERIFIED with valid receipt proof
        for vid in (
            "fixture-exposed-app-config",
            "fixture-debug-info-endpoint",
            "fixture-internal-health-details",
        ):
            vf = by_id[vid]
            assert vf.confidence == "VERIFIED", f"{vid} should be VERIFIED"
            assert vf.metadata.get("proof_attached") is True
            ok, reason = verify_receipt_evidence(vf)
            assert ok is True, f"{vid} failed receipt gate: {reason}"

        # Templates without negative control remain POSSIBLE
        assert by_id["fixture-missing-nosniff-header"].confidence == "POSSIBLE"
        assert by_id["fixture-server-banner-disclosure"].confidence == "POSSIBLE"

        # Verify extractors (regex & header)
        assert by_id["fixture-debug-info-endpoint"].metadata["extracted"]["build_version"] == ["2.4.7"]
        assert by_id["fixture-server-banner-disclosure"].metadata["extracted"]["server_banner"] == ["FixtureHTTP/1.3"]
        # Internal extractor should not leak into public extracted dict
        assert "extracted" not in by_id["fixture-internal-health-details"].metadata
    finally:
        _stop_server(server)


def test_negative_control_matching_keeps_finding_possible():
    server, base_url = _start_server(_FixtureAppHandler)
    try:
        tmpl = parse_template_text("""
id: soft404-test
info:
  name: Soft 404 Check
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/soft404/probe"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["wildcard catchall marker=present"]
    negative-control:
      method: GET
      path:
        - "{{BaseURL}}/soft404/control"
""")
        settings = RipperSettings(url=base_url, same_origin_only=True, timeout=5)
        report = TemplateRunner(settings=settings).run([tmpl], target_url=base_url)
        assert len(report.findings) == 1
        f = report.findings[0]
        assert f.confidence == "POSSIBLE"
        assert f.metadata["negative_control_matched"] is True
        assert f.metadata["negative_control_status"] == "matched_same_as_probe"
        assert "proof" not in f.metadata
    finally:
        _stop_server(server)


def test_matchers_or_condition_post_body_and_deep_evidence_receipt():
    server, base_url = _start_server(_FixtureAppHandler)
    try:
        or_tmpl = parse_template_text("""
id: or-and-post
info:
  name: OR Matcher And POST Body
  severity: medium
http:
  - method: POST
    path:
      - "{{BaseURL}}/echo-post"
    body: "host={{Hostname}}"
    matchers-condition: or
    matchers:
      - type: status
        status: [418]
      - type: word
        words: ["received:host={{Hostname}}"]
""")
        # Note: matcher word substitution isn't executed dynamically; match static prefix
        or_tmpl.requests[0].matchers[1].words = ["received:host="]

        deep_tmpl = parse_template_text("""
id: deep-marker
info:
  name: Deep Body Marker
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/long-body"
    matchers:
      - type: word
        words: ["DEEP_MARKER_XYZ"]
    negative-control:
      path:
        - "{{BaseURL}}/missing-control"
""")
        settings = RipperSettings(url=base_url, same_origin_only=True, timeout=5)
        report = TemplateRunner(settings=settings).run([or_tmpl, deep_tmpl], target_url=base_url)
        by_id = {f.metadata["template_id"]: f for f in report.findings}
        assert "or-and-post" in by_id
        assert by_id["or-and-post"].confidence == "POSSIBLE"
        assert "deep-marker" in by_id
        assert by_id["deep-marker"].confidence == "VERIFIED"
        ok, reason = verify_receipt_evidence(by_id["deep-marker"])
        assert ok is True, reason
    finally:
        _stop_server(server)


# ===========================================================================
# 4. Variable substitution safety, scope refusal, budget & delay
# ===========================================================================

def test_variable_substitution_is_safe_and_strips_crlf():
    vars_map = {
        "BaseURL": "http://127.0.0.1:8080",
        "Hostname": "127.0.0.1:8080\r\nInjected: evil",
        "custom": "ok",
    }
    assert substitute_variables("{{BaseURL}}/path/{{custom}}", vars_map) == "http://127.0.0.1:8080/path/ok"
    assert "\r" not in substitute_variables("{{Hostname}}", vars_map, strip_crlf=True)
    assert "\n" not in substitute_variables("{{Hostname}}", vars_map, strip_crlf=True)
    # Code-like expressions must remain untouched (never evaluated)
    assert substitute_variables("{{__import__('os').system('id')}}", vars_map) == "{{__import__('os').system('id')}}"
    assert substitute_variables("{{UnknownVar}}", vars_map) == "{{UnknownVar}}"


def test_scope_refusal_blocks_external_urls_userinfo_schemes_and_redirects():
    _FixtureAppHandler.requests_log = []
    server, base_url = _start_server(_FixtureAppHandler)
    try:
        settings = RipperSettings(url=base_url, same_origin_only=True, timeout=5)
        assert is_url_in_scope(f"{base_url}/ok", base_url, settings) is True
        assert is_url_in_scope("http://evil.example/ok", base_url, settings) is False
        assert is_url_in_scope(f"{base_url}@evil.example/ok", base_url, settings) is False
        assert is_url_in_scope("file:///etc/passwd", base_url, settings) is False

        tmpl = parse_template_text("""
id: out-of-scope-attempts
info:
  name: Out Of Scope Attempts
  severity: high
http:
  - method: GET
    path:
      - "http://127.0.0.1:1/external-probe"
      - "{{BaseURL}}@evil.example/userinfo"
      - "file:///etc/passwd"
      - "{{BaseURL}}/redir-external"
    redirects: true
    matchers:
      - type: status
        status: [200]
""")
        report = TemplateRunner(settings=settings).run([tmpl], target_url=base_url)
        assert len(report.findings) == 0
        # All 3 direct out-of-scope URLs + 1 external redirect target refused
        assert len(report.scope_refusals) == 4
        # Only /redir-external was actually sent to our fixture server
        assert report.requests_sent == 1
    finally:
        _stop_server(server)


def test_runner_enforces_request_budget_and_delay():
    server, base_url = _start_server(_FixtureAppHandler)
    try:
        tmpl = parse_template_text("""
id: budget-and-delay
info:
  name: Budget And Delay
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/slow?i=1"
      - "{{BaseURL}}/slow?i=2"
      - "{{BaseURL}}/slow?i=3"
      - "{{BaseURL}}/slow?i=4"
    matchers:
      - type: status
        status: [200]
""")
        settings = RipperSettings(url=base_url, same_origin_only=True, timeout=5)
        t0 = time.monotonic()
        report = TemplateRunner(settings=settings, max_requests=2, delay=0.08).run([tmpl], target_url=base_url)
        elapsed = time.monotonic() - t0

        assert report.requests_sent == 2
        assert report.budget_exhausted is True
        assert elapsed >= 0.07  # at least one inter-request delay between req 1 and req 2
    finally:
        _stop_server(server)


# ===========================================================================
# 5. Selection filters (tags, severity, KEV-CVE from local intel)
# ===========================================================================

def test_selection_filters_tags_severity_and_local_kev():
    kev_ids = load_kev_cve_ids()
    assert len(kev_ids) > 0, "Expected local CISA KEV catalog to contain CVE IDs"
    sample_kev = sorted(kev_ids)[0]

    t_kev = parse_template_text(f"""
id: {sample_kev.lower()}-check
info:
  name: KEV Sample Check
  severity: critical
  tags: [kev, api]
  classification:
    cve-id: {sample_kev}
http:
  - method: GET
    path: ["{{{{BaseURL}}}}/a"]
    matchers:
      - type: status
        status: [200]
""")
    t_non_kev = parse_template_text("""
id: cve-2099-99999-fake
info:
  name: Non KEV Check
  severity: high
  tags: [config, exposure]
http:
  - method: GET
    path: ["{{BaseURL}}/b"]
    matchers:
      - type: status
        status: [200]
""")
    t_low = parse_template_text("""
id: low-headers
info:
  name: Low Header Check
  severity: low
  tags: [headers, exposure]
http:
  - method: GET
    path: ["{{BaseURL}}/c"]
    matchers:
      - type: status
        status: [200]
""")
    all_tmpls = [t_kev, t_non_kev, t_low]

    by_tags = filter_templates(all_tmpls, tags="exposure")
    assert [t.id for t in by_tags] == ["cve-2099-99999-fake", "low-headers"]

    by_sev = filter_templates(all_tmpls, severity="critical,high")
    assert [t.id for t in by_sev] == [f"{sample_kev.lower()}-check", "cve-2099-99999-fake"]

    by_kev = filter_templates(all_tmpls, kev_only=True)
    assert [t.id for t in by_kev] == [f"{sample_kev.lower()}-check"]

    by_combo = filter_templates(all_tmpls, tags=["api", "exposure"], severity="high")
    assert [t.id for t in by_combo] == ["cve-2099-99999-fake"]

    by_cve = filter_templates(all_tmpls, cve_ids=[sample_kev])
    assert [t.id for t in by_cve] == [f"{sample_kev.lower()}-check"]


# ===========================================================================
# 6. CLI flags & TemplateScanner integration
# ===========================================================================

def test_cli_flags_and_template_scanner_integration(tmp_path):
    parser = build_parser()
    opts = parser.parse_args([
        "http://127.0.0.1:8000",
        "--template-dir", str(EXAMPLES_DIR),
        "--template-tags", "config,debug",
        "--template-severity", "high,medium",
        "--template-budget", "25",
    ])
    assert opts.template_dir == str(EXAMPLES_DIR)
    assert opts.template_tags == "config,debug"
    assert opts.template_severity == "high,medium"
    assert opts.template_budget == 25

    # Write a mixed template dir containing one runnable HTTP template and one unsupported code template
    (tmp_path / "good.yaml").write_text("""
id: good-config
info:
  name: Good Config
  severity: high
  tags: [config]
http:
  - method: GET
    path: ["{{BaseURL}}/config.json"]
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ['"environment"']
    matchers-condition: and
    negative-control:
      path: ["{{BaseURL}}/missing-control"]
""", encoding="utf-8")
    (tmp_path / "skip_code.yaml").write_text("""
id: bad-code
info:
  name: Code Template
  severity: critical
  tags: [config]
code:
  - source: echo never-run
""", encoding="utf-8")

    server, base_url = _start_server(_FixtureAppHandler)
    try:
        settings = RipperSettings(
            url=base_url,
            same_origin_only=True,
            timeout=5,
            template_dir=str(tmp_path),
            template_tags="config",
            template_severity="high,critical",
            template_budget=10,
        )
        scanner = TemplateScanner(RipReport(url=base_url), settings)
        result = scanner.scan()

        assert result.scanner_name == "templates"
        assert len(result.findings) == 1
        assert result.findings[0].metadata["template_id"] == "good-config"
        assert result.findings[0].confidence == "VERIFIED"
        assert result.findings[0].severity == Severity.HIGH

        skipped = result.metadata["skipped_templates"]
        assert len(skipped) == 1
        assert skipped[0]["template_id"] == "bad-code"
        assert "code" in skipped[0]["unsupported_features"]
        assert result.metadata["requests_sent"] == 2
    finally:
        _stop_server(server)
