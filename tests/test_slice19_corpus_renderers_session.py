"""Slice 19: original template corpus, report renderers, browser session import.

Local fixtures only. Corpus templates are original WebRipper wording;
renderers produce human-review drafts and never submit; browser session
values must never appear in summaries or drafts.
"""

from __future__ import annotations

import csv
import http.server
import io
import json
import socketserver
import threading
import time

import pytest

from app.browser_session import (
    import_browser_session,
    load_browser_session_file,
    register_imported_session,
)
from app.auth_context import AuthContextManager
from app.cli import build_parser
from app.models import Finding, ReconReport, RipperSettings, ScanResult, Severity
from app.renderers import (
    WATERMARK,
    render_csv,
    render_hackerone_draft,
    render_hackerone_drafts,
    render_issue_markdown,
    verified_findings,
    write_renderers,
)
from app.templates import (
    TemplateRunner,
    filter_templates,
    load_builtin_corpus,
    load_kev_cve_ids,
)


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start(handler_cls):
    server = _ThreadedServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


# ---------------------------------------------------------------- corpus

def test_corpus_loads_validates_and_selects():
    templates, skips = load_builtin_corpus()
    assert len(templates) >= 40
    assert skips == []
    ids = [t.id for t in templates]
    assert len(set(ids)) == len(ids), "duplicate template ids"
    for t in templates:
        assert t.info.name and t.info.description and t.info.remediation
        assert t.info.severity in {"critical", "high", "medium", "low", "info"}
        assert t.requests and t.requests[0].matchers
        assert t.requests[0].negative_control is not None, t.id
    # Selection paths that already existed keep working on the corpus.
    assert len(filter_templates(templates, tags=["exposure"])) >= 10
    assert len(filter_templates(templates, tags=["cve"])) >= 10
    assert filter_templates(templates, severity=["critical"])
    kev = load_kev_cve_ids()
    kev_selected = filter_templates(templates, kev_only=True)
    assert kev_selected, "expected some corpus CVEs in local KEV intel"
    for t in kev_selected:
        assert set(t.info.cve_ids) & kev


def test_corpus_runs_against_fixture_with_negative_control():
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/.env":
                body = b"APP_KEY=fixture\nDB_PASSWORD=fixture\nDATABASE_URL=fixture\n"
                self.send_response(200)
            elif self.path == "/actuator/env":
                body = b'{"propertySources":[],"activeProfiles":["prod"]}'
                self.send_response(200)
            else:
                body = b"not here"
                self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _start(Handler)
    try:
        templates, _ = load_builtin_corpus()
        selected = [t for t in templates
                    if t.id in {"wr-exposed-dotenv", "wr-debug-actuator-env",
                                "wr-exposed-git-config"}]
        runner = TemplateRunner(settings=RipperSettings(url=base), max_requests=50)
        report = runner.run(selected, target_url=base)
    finally:
        server.shutdown()
        server.server_close()

    by_title = {f.title: f for f in report.findings}
    assert any("Environment file" in t for t in by_title)
    assert any("actuator env" in t for t in by_title)
    assert not any("Git repository config" in t for t in by_title)
    for f in report.findings:
        assert f.confidence == "VERIFIED", (f.title, f.confidence)


def test_template_corpus_cli_flag():
    opts = build_parser().parse_args(
        ["http://127.0.0.1", "--template-corpus", "--template-tags", "cve"])
    assert opts.template_corpus is True
    assert opts.template_tags == "cve"


# ------------------------------------------------------------- renderers

def _verified_finding():
    return Finding(
        severity=Severity.HIGH, category="exposure",
        title="Environment file readable",
        description="The dotenv file answers over HTTP.",
        evidence="APP_KEY=[redacted-in-source] DB_PASSWORD=hunter2fixture",
        url="http://127.0.0.1:9/.env?token=abc123fixture",
        remediation="Move it outside the web root.",
        confidence="VERIFIED",
        metadata={
            "proof": {"observed_delta": "control 404, probe 200",
                      "evidence_quote": "APP_KEY",
                      "negative_control": {"kind": "baseline", "status": "silent", "signal_present": False}},
            "evidence_quote": "APP_KEY",
            "captured_response": {"body": "APP_KEY=x DB_PASSWORD=y"},
            "cwe": "CWE-538",
            "impact": "Full credential disclosure.",
            "exchange_ids": ["tx-000001"],
        },
    )


def _downgraded_finding():
    f = _verified_finding()
    f.title = "Claimed verified without proof"
    f.metadata = {}
    return f


def test_hackerone_draft_only_for_gate_verified_and_redacted():
    good, bad = _verified_finding(), _downgraded_finding()
    assert verified_findings([good, bad]) == [good]
    draft = render_hackerone_draft(good)
    assert WATERMARK.split(".")[0] in draft
    assert "HUMAN REVIEW REQUIRED" in draft
    assert "## Steps to reproduce" in draft
    assert "## Evidence" in draft and "## Impact" in draft
    assert "## Recommended remediation" in draft
    assert "High (HIGH)" in draft
    assert "hunter2fixture" not in draft
    assert "abc123fixture" not in draft
    combined = render_hackerone_drafts([good, bad])
    assert "Claimed verified without proof" not in combined
    assert "nothing to draft" in render_hackerone_drafts([bad])


def test_csv_and_issue_markdown():
    good = _verified_finding()
    rows = list(csv.DictReader(io.StringIO(render_csv([good, _downgraded_finding()]))))
    assert rows[0]["confidence"] == "VERIFIED"
    assert rows[1]["confidence"] == "POSSIBLE"  # downgraded by the gate
    assert "hunter2fixture" not in json.dumps(rows)
    for tracker in ("github", "jira"):
        md = render_issue_markdown(good, tracker=tracker)
        assert "HUMAN REVIEW REQUIRED" in md
        assert "Environment file readable" in md
        assert "hunter2fixture" not in md


def test_write_renderers_files_only(tmp_path):
    report = ReconReport(url="http://127.0.0.1:9")
    report.scan_results = [ScanResult(
        scanner_name="templates",
        findings=[_verified_finding(), _downgraded_finding()])]
    written = write_renderers(report, str(tmp_path))
    assert len(written["hackerone"]) == 1
    assert len(written["csv"]) == 1
    assert len(written["github"]) == 2
    assert len(written["jira"]) == 2
    for paths in written.values():
        for path in paths:
            text = open(path, encoding="utf-8").read()
            assert "hunter2fixture" not in text


# -------------------------------------------------------- browser session

def _cookie_editor_export():
    future = time.time() + 86400
    return [
        {"name": "session", "value": "sess-fixture-value", "domain": ".example.test",
         "path": "/", "secure": True, "httpOnly": True, "expirationDate": future},
        {"name": "csrf", "value": "csrf-fixture", "domain": "example.test",
         "path": "/", "expirationDate": future},
        {"name": "old", "value": "expired-fixture", "domain": "example.test",
         "path": "/", "expirationDate": time.time() - 60},
        {"name": "other", "value": "other-fixture", "domain": "other.test",
         "path": "/", "expirationDate": future},
    ]


def test_cookie_editor_import_groups_redacts_and_drops_expired():
    imported = import_browser_session(
        _cookie_editor_export(),
        probe_url="https://example.test/account", probe_marker="Sign out")
    assert imported.expired_names == ["old"]
    assert set(imported.domains) == {"example.test", "other.test"}
    summary = json.dumps(imported.to_summary())
    assert "sess-fixture-value" not in summary
    assert "expired-fixture" not in summary
    manager = AuthContextManager()
    active = register_imported_session(manager, imported)
    ctx = manager.get(active)
    assert ctx.probe_url == "https://example.test/account"
    assert "session=sess-fixture-value" in ctx.build_headers()["Cookie"]


def test_session_probe_wiring_valid_and_expired():
    imported = import_browser_session(
        _cookie_editor_export(), probe_url="https://example.test/account",
        probe_marker="Sign out", probe_negative_marker="Log in")
    manager = AuthContextManager()
    name = register_imported_session(manager, imported)

    def ok_fetcher(url, headers, timeout):
        assert "session=" in headers.get("Cookie", "") or "other=" in headers.get("Cookie", "")
        return 200, {}, "Welcome back. Sign out"

    valid, reason = manager.is_session_valid(name, fetcher=ok_fetcher)
    assert valid and reason == "valid"

    def login_fetcher(url, headers, timeout):
        return 200, {}, "Please Log in"

    valid, reason = manager.is_session_valid(name, fetcher=login_fetcher)
    assert not valid


def test_playwright_and_storage_token_import(tmp_path):
    state = {
        "cookies": [{"name": "sid", "value": "pw-fixture", "domain": "app.test",
                     "path": "/", "expires": time.time() + 3600}],
        "origins": [{"origin": "https://app.test", "localStorage": [
            {"name": "access_token", "value": "tok-fixture-value"}]}],
    }
    path = tmp_path / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    imported = load_browser_session_file(str(path))
    assert imported.origin == "https://app.test"
    ctx = next(iter(imported.contexts.values()))
    assert ctx.probe_url == "https://app.test/"
    assert ctx.build_headers()["Authorization"] == "Bearer tok-fixture-value"
    assert "tok-fixture-value" not in json.dumps(imported.to_summary())
    assert "pw-fixture" not in json.dumps(imported.to_summary())


def test_raw_cookie_header_and_bad_export():
    imported = import_browser_session("a=1; b=2")
    ctx = next(iter(imported.contexts.values()))
    assert ctx.build_headers()["Cookie"] == "a=1; b=2"
    with pytest.raises(ValueError):
        import_browser_session([{"name": "x"}])
    with pytest.raises(FileNotFoundError):
        load_browser_session_file("/nonexistent/session.json")


def test_browser_session_and_renderer_cli_flags():
    opts = build_parser().parse_args([
        "http://127.0.0.1", "--browser-session", "s.json",
        "--renderers-dir", "out", "--renderer-formats", "hackerone,csv"])
    assert opts.browser_session_file == "s.json"
    assert opts.renderer_dir == "out"
    assert opts.renderer_formats == "hackerone,csv"
