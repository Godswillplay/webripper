"""
Slice 15 tests:
  1. Resumable sessions & crawler anti-loop budgets
  2. Auth context handling (cookie/header/basic, probe URL+marker, re-auth hook, finding tagging)
  3. Automation plan file (YAML/JSON load, validation errors, example plan, CLI run/validate)
  4. Skill packs (markdown format, CLI list/match, surface matching, 3 shipped example packs)

All tests use local fixtures only (http.server on 127.0.0.1:0 + tmp_path).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List

import pytest

from app.auth_context import (
    AuthContext,
    AuthContextManager,
    load_auth_contexts_file,
)
from app.automation_plan import (
    PlanValidationError,
    load_plan,
    parse_plan,
    plan_to_settings,
    validate_plan,
)
from app.cli import run_cli
from app.models import (
    Anomaly,
    FileResult,
    Finding,
    RipperSettings,
    RipReport,
    ScanResult,
    Severity,
)
from app.ripper import WebRipper
from app.session_store import ScanSessionStore, compute_session_id
from app.skill_packs import (
    SkillPackError,
    apply_matched_skill_packs,
    get_default_skill_packs_dir,
    load_skill_packs,
    match_skill_packs,
    parse_skill_pack,
)
from app.worker import RipperWorker


# ---------------------------------------------------------------------------
# Local HTTP fixture server
# ---------------------------------------------------------------------------

class _LocalFixtureServer:
    def __init__(self) -> None:
        self.request_log: List[Dict[str, object]] = []
        self.valid_cookie = "session=valid-123"
        self.valid_token_expired_once = False
        self.server = HTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def _make_handler(self):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                cookie = self.headers.get("Cookie", "")
                auth = self.headers.get("Authorization", "")
                api_key = self.headers.get("X-API-Key", "")
                fixture.request_log.append({
                    "path": self.path,
                    "cookie": cookie,
                    "auth": auth,
                    "api_key": api_key,
                })

                if self.path == "/health":
                    if fixture.valid_cookie in cookie:
                        body = b'{"status":"ok","user":"alice"}'
                        self._send(200, "application/json", body)
                    else:
                        body = b'{"status":"expired","login":true}'
                        self._send(401, "application/json", body)
                    return

                if self.path == "/auth/basic":
                    expected = "Basic " + base64.b64encode(b"tester:localpass").decode("ascii")
                    if auth == expected:
                        self._send(200, "text/plain", b"BASIC_AUTH_OK")
                    else:
                        self._send(401, "text/plain", b"UNAUTHORIZED")
                    return

                if self.path == "/auth/header":
                    if api_key == "key-local-99":
                        self._send(200, "application/json", b'{"authenticated":true}')
                    else:
                        self._send(403, "application/json", b'{"authenticated":false}')
                    return

                if self.path == "/api/items":
                    self._send(200, "application/json", b'[{"id":1},{"id":2}]')
                    return

                if self.path == "/" or self.path == "/index.html":
                    html = (
                        "<html><head><title>Fixture</title></head><body>"
                        "<form action='/submit' method='POST'><input name='q'></form>"
                        "<a href='/items/1'>Item 1</a>"
                        "<a href='/items/2'>Item 2</a>"
                        "<a href='/items/3'>Item 3</a>"
                        "<a href='/items/4'>Item 4</a>"
                        "<a href='/dup/a'>Dup A</a>"
                        "<a href='/dup/b'>Dup B</a>"
                        "<a href='/dup/c'>Dup C</a>"
                        "<a href='/api/items'>API Items</a>"
                        "</body></html>"
                    ).encode("utf-8")
                    self._send(200, "text/html; charset=utf-8", html)
                    return

                if self.path.startswith("/items/"):
                    item_id = self.path.rsplit("/", 1)[-1]
                    html = (
                        f"<html><body><h1>Item {item_id}</h1>"
                        f"<a href='/deep/level3/{item_id}'>Deep</a>"
                        f"</body></html>"
                    ).encode("utf-8")
                    self._send(200, "text/html; charset=utf-8", html)
                    return

                if self.path.startswith("/dup/"):
                    # Identical body across distinct URLs for duplicate-content suppression testing
                    html = b"<html><body><p>Identical boilerplate content for trap test</p></body></html>"
                    self._send(200, "text/html; charset=utf-8", html)
                    return

                if self.path.startswith("/deep/"):
                    html = b"<html><body><p>Level 3 page</p></body></html>"
                    self._send(200, "text/html; charset=utf-8", html)
                    return

                self._send(404, "text/plain", b"not found")

            def _send(self, code: int, content_type: str, body: bytes):
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler

    def __enter__(self) -> "_LocalFixtureServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.server.shutdown()
        self.server.server_close()


# ---------------------------------------------------------------------------
# 1. Resumable sessions & crawler anti-loop budgets
# ---------------------------------------------------------------------------

def test_session_store_roundtrip(tmp_path: Path):
    db_path = tmp_path / "sessions.db"
    store = ScanSessionStore(str(db_path))
    sid = compute_session_id("http://127.0.0.1:8080/", "quick")
    created = store.create_or_load(sid, "http://127.0.0.1:8080/", profile="quick", settings_dict={"depth": 2})
    assert created["session_id"] == sid
    assert created["status"] == "running"

    rip = RipReport(
        url="http://127.0.0.1:8080/",
        total_downloaded=2,
        total_size=512,
        pages_crawled=2,
        pages=["http://127.0.0.1:8080/", "http://127.0.0.1:8080/items/1"],
        files=[
            FileResult(url="http://127.0.0.1:8080/", status=200, size=256, content_type="text/html", local_path="/tmp/a.html", response_headers={"Server": "fixture"}),
        ],
        captured_requests=[{"url": "http://127.0.0.1:8080/api/items", "method": "GET"}],
    )
    store.save_surface(sid, rip)

    finding = Finding(
        severity=Severity.MEDIUM,
        category="headers",
        title="Missing CSP",
        description="CSP header missing",
        url="http://127.0.0.1:8080/",
        metadata={"auth_context": "viewer"},
    )
    anom = Anomaly(kind="http_5xx", url="http://127.0.0.1:8080/err", status_code=500, scanner="headers")
    sr = ScanResult(scanner_name="headers", description="Header checks", scan_time=0.25, findings=[finding], anomalies=[anom], metadata={"checked": 1})
    store.save_scanner_result(sid, sr, family="passive")
    store.mark_family_completed(sid, "passive")
    store.save_ledger(sid, "crawl", {"pages_crawled": 2, "skipped_duplicate_content": 1})
    store.save_scan_plan(sid, {"profile": "quick"})
    store.set_status(sid, "interrupted", last_error="simulated ctrl-c")

    # Reload from fresh instance
    store2 = ScanSessionStore(str(db_path))
    sess = store2.get_session(sid)
    assert sess is not None
    assert sess["status"] == "interrupted"
    assert sess["last_error"] == "simulated ctrl-c"
    assert store2.get_completed_families(sid) == {"passive"}
    assert store2.get_completed_scanners(sid) == {"headers"}

    loaded_surface = store2.load_surface(sid)
    assert loaded_surface is not None
    assert loaded_surface.pages_crawled == 2
    assert len(loaded_surface.files) == 1
    assert loaded_surface.captured_requests[0]["url"].endswith("/api/items")

    loaded_results = store2.load_scan_results(sid)
    assert len(loaded_results) == 1
    assert loaded_results[0].scanner_name == "headers"
    assert loaded_results[0].findings[0].metadata["auth_context"] == "viewer"
    assert len(loaded_results[0].anomalies) == 1

    assert store2.load_ledger(sid, "crawl")["skipped_duplicate_content"] == 1
    assert store2.load_scan_plan(sid)["profile"] == "quick"


def test_worker_resume_skips_completed_families(tmp_path: Path, monkeypatch):
    with _LocalFixtureServer() as fx:
        db_path = tmp_path / "resume.db"
        out_dir = tmp_path / "out"
        sid = "resume-test-1"
        store = ScanSessionStore(str(db_path))
        store.create_or_load(sid, fx.base_url, profile="quick")

        # Save surface so resume does not need to re-crawl
        index_html = out_dir / "index.html"
        out_dir.mkdir(parents=True, exist_ok=True)
        index_html.write_text("<html><body><form action='/a'></form></body></html>", encoding="utf-8")
        store.save_surface(sid, RipReport(
            url=fx.base_url + "/",
            pages_crawled=1,
            total_downloaded=1,
            pages=[fx.base_url + "/"],
            files=[FileResult(url=fx.base_url + "/", status=200, size=50, content_type="text/html", local_path=str(index_html))],
        ))

        # Pre-mark passive family & headers scanner as completed with a persisted finding
        pre_finding = Finding(
            severity=Severity.LOW,
            category="headers",
            title="Persisted Header Finding",
            description="Came from interrupted run",
            url=fx.base_url + "/",
        )
        store.save_scanner_result(
            sid,
            ScanResult(scanner_name="headers", findings=[pre_finding], scan_time=0.1),
            family="passive",
        )
        store.mark_family_completed(sid, "passive")

        ran_scanners: List[str] = []
        import app.scanners.headers as headers_mod
        import app.scanners.cookies as cookies_mod
        import app.scanners.endpoints as endpoints_mod

        orig_headers_scan = headers_mod.HeaderScanner.scan
        orig_cookies_scan = cookies_mod.CookieScanner.scan
        orig_endpoints_scan = endpoints_mod.EndpointScanner.scan

        def track_headers(self):
            ran_scanners.append("headers")
            return orig_headers_scan(self)

        def track_cookies(self):
            ran_scanners.append("cookies")
            return orig_cookies_scan(self)

        def track_endpoints(self):
            ran_scanners.append("endpoints")
            return orig_endpoints_scan(self)

        monkeypatch.setattr(headers_mod.HeaderScanner, "scan", track_headers)
        monkeypatch.setattr(cookies_mod.CookieScanner, "scan", track_cookies)
        monkeypatch.setattr(endpoints_mod.EndpointScanner, "scan", track_endpoints)

        settings = RipperSettings(
            url=fx.base_url + "/",
            output_dir=str(out_dir),
            profile="quick",
            active_scanners=["headers", "cookies", "endpoints"],
            use_external_tools=False,
            enable_zap=False,
            dynamic_capture=False,
            session_db=str(db_path),
            session_id=sid,
            resume_session=True,
        )
        worker = RipperWorker(settings)
        worker.run()

        assert worker.report is not None
        # Passive family (headers + cookies) was completed before interrupt -> NOT re-run
        assert "headers" not in ran_scanners
        assert "cookies" not in ran_scanners
        # Discovery family (endpoints) was NOT completed -> MUST run on resume
        assert "endpoints" in ran_scanners

        titles = [f.title for f in worker.report.all_findings]
        assert "Persisted Header Finding" in titles
        assert "discovery" in store.get_completed_families(sid)
        assert store.get_session(sid)["status"] == "completed"
        assert fx.request_log == []  # did not re-crawl surface


def test_crawler_anti_loop_budgets(tmp_path: Path):
    with _LocalFixtureServer() as fx:
        settings = RipperSettings(
            url=fx.base_url + "/",
            output_dir=str(tmp_path / "crawl"),
            depth=2,
            workers=1,
            max_files=50,
            max_pages_per_pattern=2,
            suppress_duplicate_content=True,
            dynamic_capture=False,
        )
        events = []
        ripper = WebRipper(settings, progress_callback=events.append)
        report = asyncio.run(ripper.run())
        ledger = ripper.get_crawl_ledger()

        item_pages = [p for p in report.pages if "/items/" in p]
        dup_pages = [p for p in report.pages if "/dup/" in p]

        # 4 /items/{id} links exist, but max_pages_per_pattern=2 caps crawled /items/{id} pages at 2
        assert len(item_pages) == 2
        assert ledger["skipped_pattern_budget"] >= 2

        # /dup/a, /dup/b, /dup/c all return identical HTML -> only 1 kept after pattern/dup suppression
        assert len(dup_pages) <= 1
        assert ledger["skipped_duplicate_content"] >= 1

        # Links to /deep/level3/* exist on /items/* pages, but max depth=2 stops crawling them
        deep_pages = [p for p in report.pages if "/deep/" in p]
        assert deep_pages == []
        assert ledger["skipped_depth_budget"] >= 1


# ---------------------------------------------------------------------------
# 2. Auth context handling
# ---------------------------------------------------------------------------

def test_auth_context_types_and_redaction():
    c_cookie = AuthContext(name="user", auth_type="cookie", cookies="Cookie: sid=abc; theme=dark")
    assert c_cookie.build_headers() == {"Cookie": "sid=abc; theme=dark"}
    assert c_cookie.to_dict(redact_secrets=True)["cookies"] == "<redacted>"

    c_header = AuthContext(name="api", auth_type="header", headers={"X-API-Key": "secret-123"})
    assert c_header.build_headers()["X-API-Key"] == "secret-123"
    assert c_header.to_dict(redact_secrets=True)["headers"]["X-API-Key"] == "<redacted>"

    c_basic = AuthContext(name="basic_user", auth_type="basic", username="alice", password="pw")
    expected = "Basic " + base64.b64encode(b"alice:pw").decode("ascii")
    assert c_basic.build_headers()["Authorization"] == expected
    assert c_basic.to_dict(redact_secrets=True)["password"] == "<redacted>"

    with pytest.raises(ValueError, match="basic auth requires"):
        AuthContext(name="bad_basic", auth_type="basic")
    with pytest.raises(ValueError, match="cookie auth requires"):
        AuthContext(name="bad_cookie", auth_type="cookie")
    with pytest.raises(ValueError, match="header auth requires"):
        AuthContext(name="bad_header", auth_type="header")


def test_auth_probe_and_reauth_hook_local_fixture():
    with _LocalFixtureServer() as fx:
        ctx_cookie = AuthContext(
            name="viewer",
            auth_type="cookie",
            cookies="session=stale-000",
            probe_url=fx.base_url + "/health",
            probe_marker='"status":"ok"',
            probe_expected_status=200,
        )
        ctx_basic = AuthContext(
            name="basic_admin",
            auth_type="basic",
            username="tester",
            password="localpass",
            probe_url=fx.base_url + "/auth/basic",
            probe_marker="BASIC_AUTH_OK",
        )
        ctx_hdr = AuthContext(
            name="svc",
            auth_type="header",
            headers={"X-API-Key": "key-local-99"},
            probe_url=fx.base_url + "/auth/header",
            probe_marker='"authenticated":true',
        )
        mgr = AuthContextManager({"viewer": ctx_cookie, "basic_admin": ctx_basic, "svc": ctx_hdr}, active_name="viewer")

        # Initial probe fails with stale cookie
        valid, reason = mgr.is_session_valid("viewer")
        assert not valid
        assert "status_mismatch" in reason

        # Register re-auth callback hook and verify automatic refresh
        hook_calls = []

        def refresh_cookie(ctx: AuthContext):
            hook_calls.append(ctx.name)
            return {"cookies": fx.valid_cookie}

        mgr.register_reauth_hook("viewer", refresh_cookie)
        is_valid, reauthed = mgr.ensure_valid("viewer")
        assert is_valid is True
        assert reauthed is True
        assert hook_calls == ["viewer"]
        assert ctx_cookie.cookies == fx.valid_cookie

        # Basic and header probes succeed directly
        assert mgr.is_session_valid("basic_admin")[0] is True
        assert mgr.is_session_valid("svc")[0] is True

        # Findings tagged with active context
        f = Finding(severity=Severity.INFO, category="test", title="T", description="D")
        mgr.tag_finding(f)
        assert f.metadata["auth_context"] == "viewer"


def test_worker_tags_findings_and_reauths_mid_scan(tmp_path: Path):
    with _LocalFixtureServer() as fx:
        reauth_called = []
        ctx = AuthContext(
            name="session-alice",
            auth_type="cookie",
            cookies="session=expired",
            probe_url=fx.base_url + "/health",
            probe_marker='"user":"alice"',
            reauth_hook=lambda c: (reauth_called.append(True), {"cookies": fx.valid_cookie})[1],
        )
        mgr = AuthContextManager({"session-alice": ctx}, active_name="session-alice")

        settings = RipperSettings(
            url=fx.base_url + "/",
            output_dir=str(tmp_path / "auth_scan"),
            profile="quick",
            depth=1,
            active_scanners=["headers", "forms"],
            use_external_tools=False,
            enable_zap=False,
            dynamic_capture=False,
        )
        worker = RipperWorker(settings, auth_manager=mgr)
        worker.run()

        assert worker.report is not None
        assert len(reauth_called) == 1
        assert worker.report.all_findings
        assert all(f.metadata.get("auth_context") == "session-alice" for f in worker.report.all_findings)


def test_load_auth_contexts_file_yaml_and_json(tmp_path: Path):
    yml = tmp_path / "auth.yaml"
    yml.write_text(
        "auth_contexts:\n"
        "  viewer:\n"
        "    type: cookie\n"
        "    cookies: 'sid=1'\n"
        "  api:\n"
        "    type: header\n"
        "    headers:\n"
        "      X-API-Key: 'k'\n",
        encoding="utf-8",
    )
    loaded = load_auth_contexts_file(str(yml))
    assert set(loaded.keys()) == {"viewer", "api"}

    js = tmp_path / "auth.json"
    js.write_text(json.dumps({"b": {"type": "basic", "username": "u", "password": "p"}}), encoding="utf-8")
    loaded_js = load_auth_contexts_file(str(js))
    assert "b" in loaded_js


# ---------------------------------------------------------------------------
# 3. Automation plan file
# ---------------------------------------------------------------------------

def test_example_plan_is_valid():
    example_path = Path(__file__).resolve().parent.parent / "app" / "plans" / "example-plan.yaml"
    assert example_path.is_file()
    plan = load_plan(str(example_path))
    assert plan.name == "local-fixture-audit"
    assert plan.target == "http://127.0.0.1:8080/"
    assert plan.profile == "quick"
    assert plan.auth_context == "viewer"
    assert "headers" in plan.scanners
    assert plan.budgets.max_pages_per_pattern == 5
    assert plan.budgets.suppress_duplicates is True
    assert set(plan.outputs.formats) == {"html", "json", "sarif"}
    settings, auth_mgr = plan_to_settings(plan)
    assert settings.auth_context_name == "viewer"
    assert auth_mgr is not None and auth_mgr.active_name == "viewer"


def test_plan_validation_clear_errors():
    bad = {
        "target": "ftp://invalid.local",
        "profile": "turbo",
        "scanners": ["headers", "not_a_scanner"],
        "budgets": {
            "max_depth": 0,
            "suppress_duplicates": "yes",
            "bogus_budget": 5,
        },
        "auth_context": "missing_ctx",
        "outputs": {
            "formats": ["html", "xml"],
        },
        "unknown_field": True,
    }
    errors = validate_plan(bad)
    joined = "\n".join(errors)
    assert "target:" in joined
    assert "profile:" in joined
    assert "not_a_scanner" in joined
    assert "budgets.max_depth" in joined
    assert "budgets.suppress_duplicates" in joined
    assert "auth_context" in joined
    assert "outputs.formats" in joined
    assert "unknown top-level" in joined

    with pytest.raises(PlanValidationError) as exc_info:
        parse_plan(bad)
    assert len(exc_info.value.errors) >= 6


def test_cli_plan_validate_and_run_json_plan(tmp_path: Path, capsys):
    with _LocalFixtureServer() as fx:
        out_dir = tmp_path / "plan_out"
        session_db = tmp_path / "plan_session.db"
        plan_file = tmp_path / "audit.json"
        plan_data = {
            "name": "fixture-json-plan",
            "target": fx.base_url + "/",
            "profile": "quick",
            "scanners": ["headers", "cookies", "forms"],
            "budgets": {
                "max_depth": 1,
                "max_files": 20,
                "max_pages_per_pattern": 2,
                "suppress_duplicates": True,
                "timeout": 10,
            },
            "auth_context": "viewer",
            "auth_contexts": {
                "viewer": {
                    "type": "cookie",
                    "cookies": fx.valid_cookie,
                    "probe": {
                        "url": fx.base_url + "/health",
                        "marker": '"status":"ok"',
                    },
                }
            },
            "outputs": {
                "formats": ["html", "json", "sarif"],
                "out_dir": str(out_dir),
            },
            "session_db": str(session_db),
            "session_id": "plan-session-1",
            "skill_packs_dir": get_default_skill_packs_dir(),
            "auto_skills": False,
            "no_tools": True,
            "no_zap": True,
            "no_dynamic": True,
        }
        plan_file.write_text(json.dumps(plan_data, indent=2), encoding="utf-8")

        rc_val = run_cli(["plan", "validate", str(plan_file)])
        assert rc_val == 0
        out = capsys.readouterr().out
        assert "Plan valid" in out

        # Run plan end-to-end against local fixture
        rc_run = run_cli(["--plan", str(plan_file), "--quiet"])
        assert rc_run in (0, 2)
        assert (out_dir / "recon_report.html").is_file()
        assert (out_dir / "recon_report.json").is_file()
        assert (out_dir / "recon_report.sarif").is_file()
        assert session_db.is_file()

        report_json = json.loads((out_dir / "recon_report.json").read_text(encoding="utf-8"))
        assert report_json["finding_count"] > 0
        assert all(f["metadata"].get("auth_context") == "viewer" for f in report_json["findings"])


def test_cli_plan_validate_fails_on_invalid_file(tmp_path: Path, capsys):
    bad_plan = tmp_path / "bad.yaml"
    bad_plan.write_text("profile: bogus\n", encoding="utf-8")
    rc = run_cli(["plan", "validate", str(bad_plan)])
    assert rc == 1
    err = capsys.readouterr().err
    assert "target:" in err
    assert "profile:" in err


# ---------------------------------------------------------------------------
# 4. Skill packs
# ---------------------------------------------------------------------------

def test_default_example_skill_packs_load():
    packs = load_skill_packs(get_default_skill_packs_dir())
    assert len(packs) == 3
    names = {p.name for p in packs}
    assert names == {
        "api-access-review",
        "frontend-security-review",
        "transport-and-headers-audit",
    }
    for p in packs:
        assert len(p.checks) >= 2
        assert len(p.proof_requirements) >= 2
        assert not p.triggers.is_empty()


def test_skill_pack_parser_validation():
    with pytest.raises(SkillPackError, match="frontmatter"):
        parse_skill_pack("# No frontmatter\n")

    with pytest.raises(SkillPackError, match="name"):
        parse_skill_pack("---\nversion: 1.0\n---\n## Checks\n- check a\n## Proof Requirements\n- proof a\n")

    with pytest.raises(SkillPackError, match="at least one check"):
        parse_skill_pack("---\nname: missing-checks\n---\n## Proof Requirements\n- proof a\n")

    with pytest.raises(SkillPackError, match="proof requirement"):
        parse_skill_pack("---\nname: missing-proof\n---\n## Checks\n- check a\n")


def test_skill_pack_matching_and_enable_scanners(tmp_path: Path):
    html_file = tmp_path / "index.html"
    html_file.write_text("<html><body><form action='/api/items'><script src='/app.js'></script></form></body></html>", encoding="utf-8")
    rip = RipReport(
        url="http://127.0.0.1:8080/",
        pages=["http://127.0.0.1:8080/", "http://127.0.0.1:8080/api/items"],
        files=[
            FileResult(
                url="http://127.0.0.1:8080/",
                status=200,
                content_type="text/html",
                local_path=str(html_file),
                response_headers={"Set-Cookie": "sid=1"},
            ),
            FileResult(
                url="http://127.0.0.1:8080/api/items",
                status=200,
                content_type="application/json",
            ),
        ],
    )
    packs = load_skill_packs(get_default_skill_packs_dir())
    matches = match_skill_packs(packs, rip)
    matched_names = {m.pack.name for m in matches}
    assert matched_names == {
        "api-access-review",
        "frontend-security-review",
        "transport-and-headers-audit",
    }

    settings = RipperSettings(url="http://127.0.0.1:8080/", scan_cors=False, scan_forms=False, active_scanners=["headers"])
    enabled = apply_matched_skill_packs(matches, settings)
    assert "cors" in enabled
    assert "forms" in enabled
    assert settings.scan_cors is True
    assert settings.scan_forms is True
    assert "cors" in settings.active_scanners
    assert "forms" in settings.active_scanners


def test_cli_skills_list_and_match(tmp_path: Path, capsys):
    rc = run_cli(["skills", "list", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 3

    rc2 = run_cli(["--list-skills"])
    assert rc2 == 0
    txt = capsys.readouterr().out
    assert "api-access-review" in txt
    assert "frontend-security-review" in txt
    assert "transport-and-headers-audit" in txt

    report_file = tmp_path / "crawl.json"
    report_file.write_text(json.dumps({
        "url": "http://127.0.0.1:8080/",
        "pages": ["http://127.0.0.1:8080/api/v1/users"],
        "files": [{"url": "http://127.0.0.1:8080/api/v1/users", "status": 200, "content_type": "application/json"}],
    }), encoding="utf-8")
    rc3 = run_cli(["skills", "match", "--report", str(report_file), "--json"])
    assert rc3 == 0
    matched = json.loads(capsys.readouterr().out)
    assert any(m["name"] == "api-access-review" for m in matched)
