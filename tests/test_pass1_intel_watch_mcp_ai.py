"""
Comprehensive Pass 1 regression tests for Domain D:
  - Intelligence Engine, Builder, Updater, Feedback, Models, Catalog
  - Watch Engine & Historical Diff Engine
  - Native MCP Server (JSON-RPC 2.0, tools, framing, SSRF/path guards)
  - AI Agent, Toolbox, OllamaClient, AISetupManager
"""

from __future__ import annotations

import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import pytest

from app.ai.agent import AIAgent, _extract_action_data
from app.ai.client import OllamaClient
from app.ai.setup import AISetupManager
from app.ai.tools import AgentToolbox
from app.intelligence.builder import _classify_cwe
from app.intelligence.catalog import CORE_SCENARIOS
from app.intelligence.engine import ScenarioEngine
from app.intelligence.feedback import FeedbackDB, dismiss_finding, get_dismissed_rules
from app.intelligence.models import ScenarioRecipe
from app.intelligence.updater import run_intel_update, update_intel
from app.mcp.server import WebRipperMCPServer, process_request, run_mcp_server
from app.models import Finding, ReconReport, RipReport, ScanResult, Severity
from app.watch.diff import HistoricalDiffEngine, extract_proof_status
from app.watch.engine import (
    TargetConfig,
    UnauthorizedTargetError,
    WatchConfig,
    WatchEngine,
    parse_watch_config,
    run_watch_cli,
)


# =====================================================================
# 1. Intelligence Engine, Builder, Updater, Feedback, Models, Catalog
# =====================================================================

class TestIntelligenceFixes:
    def test_bundled_db_counts_and_fts_tables(self):
        engine = ScenarioEngine()
        stats = engine.stats()
        assert stats["scenarios"] == 2692
        assert stats["total_records"] == 34825

        conn = sqlite3.connect(engine.db_path)
        try:
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            assert "scenarios_fts" in tables
            assert "intel_version" in tables
            assert "intel_metadata" in tables
        finally:
            conn.close()

    def test_fts5_special_characters_and_operators(self):
        engine = ScenarioEngine()

        # Previously crashed with "no such column: 79" / "syntax error"
        cwe_res = engine.search("CWE-79")
        assert isinstance(cwe_res, list)
        assert len(cwe_res) > 0

        cve_res = engine.search("CVE-2023-50164")
        assert isinstance(cve_res, list)

        nextjs_res = engine.search("Next.js")
        assert any("Next.js" in r.title for r in nextjs_res)

        and_res = engine.search("foo AND")
        assert isinstance(and_res, list)

        hdr_res = engine.search("X-Forwarded-Host")
        assert isinstance(hdr_res, list)

        # Case-insensitive tech_filter
        tf_res = engine.search("Source Map", tech_filter=["NEXTJS"])
        assert len(tf_res) > 0

    def test_search_unified_empty_and_kev_fallback(self):
        engine = ScenarioEngine()

        assert engine.search_unified("") == []
        assert engine.search_unified("   ") == []
        assert engine.search_unified("...") == []
        assert engine.search_unified("!!!") == []

        # CVE-2002-0367 is in bundled cisa_kev
        kev_unified = engine.search_unified("CVE-2002-0367")
        assert len(kev_unified) > 0
        assert all(isinstance(item, dict) for item in kev_unified)
        assert any(item["ref_id"] == "CVE-2002-0367" for item in kev_unified)

    def test_legacy_db_auto_migration_creates_scenarios_fts(self, tmp_path):
        db_file = tmp_path / "legacy.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("""
            CREATE TABLE scenarios (
                id TEXT PRIMARY KEY, title TEXT NOT NULL, tech_stack TEXT NOT NULL,
                category TEXT NOT NULL, cwe TEXT NOT NULL, cvss_vector TEXT NOT NULL,
                probe_method TEXT NOT NULL, probe_path TEXT NOT NULL, probe_headers TEXT NOT NULL,
                probe_body TEXT NOT NULL, match_status TEXT NOT NULL, match_regex TEXT NOT NULL,
                negative_regex TEXT NOT NULL, bounty_reference TEXT NOT NULL,
                author_insight TEXT NOT NULL, remediation TEXT NOT NULL
            )
        """)
        conn.execute(
            "INSERT INTO scenarios VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "LEG-001", "Legacy XSS", '["react"]', "vulns", "CWE-79",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "GET", "/", "{}", "",
                "[200]", "xss", "", "Legacy #1", "Reflected XSS", "Escape output",
            ),
        )
        conn.commit()
        conn.close()

        engine = ScenarioEngine(db_path=str(db_file))
        res = engine.search("CWE-79")
        assert len(res) == 1
        assert res[0].id == "LEG-001"

    def test_search_cisa_kev_non_word_tokens(self, tmp_path):
        db_file = tmp_path / "kev.db"
        engine = ScenarioEngine(db_path=str(db_file))
        conn = sqlite3.connect(str(db_file))
        conn.execute(
            "INSERT INTO cisa_kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("CVE-2024-0001", "Microsoft", ".NET Framework", "ASP.NET Core RCE", "Desc", "Patch", "", "CWE-94", "2024-01-01", '["dotnet"]'),
        )
        conn.execute(
            "INSERT INTO cisa_kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("CVE-2024-0002", "GNU", "C++ Runtime", "C++ Overflow", "Desc", "Patch", "", "CWE-119", "2024-01-02", '["cpp"]'),
        )
        conn.commit()
        conn.close()

        assert len(engine.search_cisa_kev(".NET")) == 1
        assert len(engine.search_cisa_kev("C++")) == 1

    def test_builder_cors_cwe_not_classified_as_rce(self):
        assert _classify_cwe("Cross-Origin Resource Sharing", "CORS policy bypass") == "CWE-942"
        assert _classify_cwe("CORS", "Resource sharing misconfiguration") == "CWE-942"
        assert _classify_cwe("Remote Code Execution", "RCE via deserialization") == "CWE-94"

    def test_updater_dedup_fts_timeout_and_nuc_scenarios(self, tmp_path):
        db_file = tmp_path / "update_test.db"
        seen_timeouts = []

        def fake_fetcher(url, timeout=5.0):
            seen_timeouts.append(timeout)
            if "known_exploited" in url:
                return {
                    "vulnerabilities": [{
                        "cveID": "CVE-2025-9999",
                        "vendorProject": "Acme",
                        "product": "Gateway",
                        "vulnerabilityName": "Acme Gateway Auth Bypass",
                        "shortDescription": "Bypass desc",
                        "requiredAction": "Upgrade",
                        "cwes": ["CWE-287"],
                        "dateAdded": "2025-02-01",
                    }]
                }
            if "hackerone.com/graphql" in url:
                return [{
                    "id": "H1-999999",
                    "program": "AcmeCorp",
                    "title": "SSRF in webhook",
                    "link": "https://hackerone.com/reports/999999",
                    "upvotes": "bad_int",
                    "bounty": "5000",
                    "vuln_type": "SSRF",
                }]
            return [{
                "id": "acme-exposed-env",
                "name": "Acme Exposed .env",
                "severity": "high",
                "description": "Leaks APP_KEY",
                "tags": "env,exposure",
                "cwe": "CWE-538",
                "method": "GET",
                "path": "{{BaseURL}}/.env.acme",
                "matcher": "APP_KEY=",
                "status": "not_an_int",
            }]

        res1 = run_intel_update(db_path=db_file, custom_fetcher=fake_fetcher, timeout=12.5)
        res2 = update_intel(db_path=db_file, custom_fetcher=fake_fetcher, timeout=12.5)

        assert res1["status"] == "success"
        assert all(t == 12.5 for t in seen_timeouts)
        assert res2["table_counts"]["cisa_kev"] == 1
        assert res2["table_counts"]["h1_disclosures"] == 1
        assert res2["table_counts"]["nuclei_templates"] == 1

        conn = sqlite3.connect(str(db_file))
        try:
            # FTS rows must NOT duplicate on second update
            fts_count = conn.execute("SELECT COUNT(*) FROM intel_fts WHERE ref_id = 'CVE-2025-9999'").fetchone()[0]
            assert fts_count == 1
            # CWE stored in comma format matching builder.py
            cwes_val = conn.execute("SELECT cwes FROM cisa_kev WHERE cve_id = 'CVE-2025-9999'").fetchone()[0]
            assert cwes_val == "CWE-287"
            # NUC-* scenario populated in scenarios and scenarios_fts
            nuc_sc = conn.execute("SELECT id FROM scenarios WHERE id = 'NUC-acme-exposed-env'").fetchone()
            assert nuc_sc is not None
            nuc_fts = conn.execute("SELECT id FROM scenarios_fts WHERE id = 'NUC-acme-exposed-env'").fetchone()
            assert nuc_fts is not None
        finally:
            conn.close()

    def test_feedback_rule_id_mode_and_no_inverse_substring_fp(self, tmp_path):
        db_path = tmp_path / "feedback.db"
        dismiss_finding(
            pattern_type="rule_id",
            target="https://example.com",
            rule_id="sql-injection-in-login-form",
            rationale="Handled by WAF",
            action="DOWNRANK",
            db_path=db_path,
        )

        db = FeedbackDB(db_path=db_path)
        matching = Finding(
            severity=Severity.HIGH,
            category="vulns",
            title="SQL Injection",
            description="SQLi",
            url="https://example.com/login",
            confidence="VERIFIED",
            metadata={"rule_id": "sql-injection-in-login-form"},
        )
        unrelated_form = Finding(
            severity=Severity.LOW,
            category="form",
            title="Form missing autocomplete",
            description="Minor form issue",
            url="https://example.com/contact",
        )

        assert db.is_dismissed(matching) is True
        assert db.is_dismissed(unrelated_form) is False

        # Downrank dict + None metadata object
        dict_f = {
            "severity": "HIGH",
            "category": "vulns",
            "title": "SQL Injection",
            "rule_id": "sql-injection-in-login-form",
            "url": "https://example.com/login",
            "confidence": "VERIFIED",
        }
        kept = db.filter_findings([dict_f, unrelated_form])
        assert len(kept) == 2
        assert dict_f["severity"] == "INFO"
        assert dict_f["confidence"] == "POSSIBLE"
        assert dict_f["metadata"]["downranked"] is True

        # Case-insensitive query & revoke
        rules = get_dismissed_rules(pattern_type="RULE_ID", db_path=db_path)
        assert len(rules) == 1
        assert db.revoke("SQL-INJECTION-IN-LOGIN-FORM", target="https://example.com", pattern_type="RULE_ID") is True

    def test_scenario_recipe_from_dict_non_mutating_and_catalog_regexes(self):
        raw = {
            "id": "T-1",
            "title": "Test",
            "tech_stack": ["aws"],
            "category": "vulns",
            "cwe": "CWE-918",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "match_status": 200,
            "extra_unknown_key": "ignored",
        }
        raw_copy = dict(raw)
        recipe = ScenarioRecipe.from_dict(raw)
        assert raw == raw_copy  # Input dict not mutated
        assert recipe.match_status == [200]

        by_id = {s.id: s for s in CORE_SCENARIOS}
        aws = by_id["H1-AWS-001"]
        benign_json = '{"status": "ok"}\ncontent-type: application/json'
        assert not (
            re.search(aws.match_regex, benign_json, re.IGNORECASE)
            and not re.search(aws.negative_regex, benign_json, re.IGNORECASE)
        )
        imds_role = "my-ec2-iam-role\ncontent-type: text/plain"
        assert re.search(aws.match_regex, imds_role, re.IGNORECASE)
        assert not re.search(aws.negative_regex, imds_role, re.IGNORECASE)

        spring3 = by_id["H1-SPRING-003"]
        benign_whitelabel = "<html><body><h1>Whitelabel Error Page</h1><p>404 Not Found</p></body></html>"
        assert not re.search(spring3.match_regex, benign_whitelabel, re.IGNORECASE)
        assert re.search(spring3.match_regex, "Error: 603729", re.IGNORECASE)


# =====================================================================
# 2. Watch Engine & Historical Diff Engine
# =====================================================================

class TestWatchAndDiffFixes:
    def test_string_targets_default_unauthorised(self):
        cfg = parse_watch_config({
            "targets": ["https://unverified.example.com"],
        })
        assert cfg.targets[0].authorised is False

    def test_disk_baseline_persistence_and_default_scan_fn(self, tmp_path):
        dummy_report = ReconReport(
            url="https://watch-test.local",
            rip_report=RipReport(url="https://watch-test.local"),
            scan_results=[
                ScanResult(
                    scanner_name="headers",
                    findings=[
                        Finding(
                            severity=Severity.HIGH,
                            category="headers",
                            title="Missing CSP",
                            description="CSP missing",
                            url="https://watch-test.local/",
                        )
                    ],
                )
            ],
        )

        def mock_run(worker_self):
            worker_self.report = dummy_report

        with patch("app.worker.RipperWorker.run", mock_run):
            engine1 = WatchEngine(output_dir=str(tmp_path))
            b1 = engine1.execute_cycle(TargetConfig(url="https://watch-test.local", authorised=True))
            assert b1.summary["new"] == 1
            assert (tmp_path / "watch-test.local" / "baseline.json").is_file()

            # Fresh WatchEngine instance loads persisted baseline from disk
            engine2 = WatchEngine(output_dir=str(tmp_path))
            b2 = engine2.execute_cycle(TargetConfig(url="https://watch-test.local", authorised=True))
            assert b2.summary["new"] == 0
            assert b2.summary["unchanged"] == 1

    def test_watch_loop_respects_max_runs_and_unauth(self, tmp_path):
        engine = WatchEngine(output_dir=str(tmp_path), enforce_authorisation=True)
        calls = []

        def scan_fn(tgt: TargetConfig):
            calls.append(tgt.url)
            return {"url": tgt.url, "findings": []}

        t_auth = TargetConfig(url="https://auth.local", interval_seconds=0.01, authorised=True, max_runs=2)
        t_unauth = TargetConfig(url="https://rogue.local", interval_seconds=0.01, authorised=False, max_runs=5)

        briefings = engine.watch_loop(targets=[t_auth, t_unauth], scan_fn=scan_fn, max_cycles=5)
        assert len(briefings) == 2
        assert calls == ["https://auth.local", "https://auth.local"]

    def test_watch_cli_once_runs_real_scan_and_checks_auth(self, tmp_path):
        base_file = tmp_path / "base.json"
        base_file.write_text(json.dumps({
            "url": "https://example.com",
            "findings": [
                {"severity": "LOW", "category": "info", "title": "Banner", "url": "https://example.com/"}
            ],
        }), encoding="utf-8")

        dummy_report = ReconReport(
            url="https://example.com",
            rip_report=RipReport(url="https://example.com"),
            scan_results=[
                ScanResult(
                    scanner_name="headers",
                    findings=[
                        Finding(severity=Severity.LOW, category="info", title="Banner", description="Banner exposed", url="https://example.com/"),
                        Finding(severity=Severity.CRITICAL, category="vulns", title="SQLi", description="SQL injection", url="https://example.com/q"),
                    ],
                )
            ],
        )

        def mock_run(worker_self):
            worker_self.report = dummy_report

        with patch("app.worker.RipperWorker.run", mock_run):
            code = run_watch_cli([
                "--once",
                "--baseline", str(base_file),
                "--output-dir", str(tmp_path / "out"),
                "--quiet",
                "https://example.com",
            ])
        assert code == 2
        briefing_json = json.loads((tmp_path / "out" / "example.com" / "briefing.json").read_text(encoding="utf-8"))
        assert briefing_json["summary"]["new"] == 1
        assert briefing_json["summary"]["unchanged"] == 1

        # Unauthorized config must return 1
        cfg_file = tmp_path / "unauth.json"
        cfg_file.write_text(json.dumps({"targets": [{"url": "https://unauth.local", "authorised": False}]}), encoding="utf-8")
        assert run_watch_cli(["--once", "--config", str(cfg_file), "--output-dir", str(tmp_path / "out2"), "--quiet"]) == 1

    def test_diff_collisions_nulls_and_proof_stability(self, tmp_path):
        # Two distinct secrets in same JS file (same category, title, file_path)
        f1 = Finding(severity=Severity.HIGH, category="secrets", title="Hardcoded API Key", description="Key 1", file_path="app.js", line_number=10, evidence="AIza11111")
        f2 = Finding(severity=Severity.HIGH, category="secrets", title="Hardcoded API Key", description="Key 2", file_path="app.js", line_number=20, evidence="AIza22222")

        diff = HistoricalDiffEngine()
        b_same = diff.compare([f1, f2], [f1, f2], target="https://example.com")
        assert b_same.summary["unchanged"] == 2
        assert b_same.summary["new"] == 0
        assert b_same.summary["resolved"] == 0

        b_removed = diff.compare([f1, f2], [f1], target="https://example.com")
        assert b_removed.summary["unchanged"] == 1
        assert b_removed.summary["resolved"] == 1
        assert b_removed.summary["new"] == 0

        # Null values in JSON and None description/evidence in markdown
        b_null = diff.compare(
            {"url": "https://example.com", "findings": None, "attack_chains": None},
            {"url": "https://example.com", "findings": [{"severity": "LOW", "category": "info", "title": "T", "description": None, "evidence": None, "remediation": None}]},
        )
        md = b_null.to_markdown()
        assert "### 1. [LOW] T" in md

        # Stabilized proof_sig across varying observed_delta
        p1 = Finding(severity=Severity.HIGH, category="vulns", title="XSS", description="XSS", url="https://a.com/x", confidence="VERIFIED", metadata={"proof": {"validator": "xss", "observed_delta": "canary-uuid-1"}})
        p2 = Finding(severity=Severity.HIGH, category="vulns", title="XSS", description="XSS", url="https://a.com/x", confidence="VERIFIED", metadata={"proof": {"validator": "xss", "observed_delta": "canary-uuid-2"}})
        b_proof = diff.compare([p1], [p2])
        assert b_proof.summary["changed"] == 0
        assert b_proof.summary["unchanged"] == 1
        assert extract_proof_status(p1) == extract_proof_status(p2)

        with pytest.raises(FileNotFoundError):
            diff.compare(str(tmp_path / "does_not_exist.json"), [])


# =====================================================================
# 3. MCP Server
# =====================================================================

class TestMCPServerFixes:
    def test_mcp_watch_poll_and_diff_scans(self, tmp_path):
        server = WebRipperMCPServer()
        dummy_report = ReconReport(
            url="https://watch-mcp.local",
            rip_report=RipReport(url="https://watch-mcp.local"),
            scan_results=[
                ScanResult(
                    scanner_name="headers",
                    findings=[
                        Finding(severity=Severity.HIGH, category="headers", title="Missing HSTS", description="HSTS", url="https://watch-mcp.local/")
                    ],
                )
            ],
        )

        def mock_run(worker_self):
            worker_self.report = dummy_report

        with patch("app.worker.RipperWorker.run", mock_run):
            resp = server.handle_request({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "webripper_watch_poll",
                    "arguments": {
                        "target": "https://watch-mcp.local",
                        "authorized": True,
                        "output_dir": str(tmp_path / "watch_state"),
                    },
                },
            })
        assert resp["result"].get("isError") is not True
        assert "New findings: 1" in resp["result"]["content"][0]["text"]

        # diff_scans
        b_file = tmp_path / "b.json"
        c_file = tmp_path / "c.json"
        b_file.write_text(json.dumps({"url": "https://a.local", "findings": []}), encoding="utf-8")
        c_file.write_text(json.dumps({"url": "https://a.local", "findings": [{"severity": "HIGH", "category": "cors", "title": "CORS", "url": "https://a.local/"}]}), encoding="utf-8")

        diff_resp = server.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "webripper_diff_scans",
                "arguments": {"baseline_path": str(b_file), "current_path": str(c_file)},
            },
        })
        assert diff_resp["result"].get("isError") is not True
        assert "CORS" in diff_resp["result"]["content"][0]["text"]

    def test_mcp_scan_forwards_settings_and_saves_history(self, tmp_path, monkeypatch):
        captured_settings = []
        saved_calls = []

        def mock_run(worker_self):
            captured_settings.append(worker_self.settings)
            worker_self.report = ReconReport(
                url=worker_self.settings.url,
                rip_report=RipReport(url=worker_self.settings.url),
                scan_results=[],
            )

        monkeypatch.setattr("app.history.save_scan", lambda findings, url, **kw: saved_calls.append(url))
        server = WebRipperMCPServer()
        with patch("app.worker.RipperWorker.run", mock_run):
            resp = server.handle_request({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "webripper_scan",
                    "arguments": {
                        "target": "https://mcp-scan.local",
                        "profile": "aggressive",
                        "depth": 4,
                        "authorized": True,
                        "cookie": "sid=abc",
                        "token": "tok123",
                        "scan_graphql": True,
                    },
                },
            })
        assert resp["result"].get("isError") is not True
        assert len(captured_settings) == 1
        s = captured_settings[0]
        assert s.profile == "aggressive"
        assert s.depth == 4
        assert s.authorized is True
        assert s.auth_cookie == "sid=abc"
        assert s.auth_token == "tok123"
        assert s.scan_graphql is True
        assert s.output_dir != ""
        assert saved_calls == ["https://mcp-scan.local"]

    def test_mcp_run_canary_headers_3xx_and_ssrf_guards(self):
        server = WebRipperMCPServer()

        # Blocks file:// and metadata IP
        r_file = server.handle_request({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "run_canary_probe", "arguments": {"target_url": "file:///etc/passwd", "scenario_id": "H1-ENV-001"}},
        })
        assert "Only http:// and https:// URLs are permitted" in r_file["result"]["content"][0]["text"]

        r_meta = server.handle_request({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "run_canary_probe", "arguments": {"target_url": "http://169.254.169.254", "scenario_id": "H1-AWS-001"}},
        })
        assert "blocked" in r_meta["result"]["content"][0]["text"].lower()

        # Matches headers on H1-CORS-001 and preserves base path /v1
        seen_urls = []

        class FakeResp:
            status = 200
            headers = {"Access-Control-Allow-Origin": "https://attacker-canary.evil.com"}

            def read(self):
                return b""

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        def fake_urlopen(req, timeout=15, context=None):
            seen_urls.append(req.full_url)
            return FakeResp()

        with patch("app.mcp.server.urlopen", side_effect=fake_urlopen):
            r_cors = server.handle_request({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "run_canary_probe", "arguments": {"target_url": "https://api.example.com/v1", "scenario_id": "H1-CORS-001"}},
            })
        assert seen_urls == ["https://api.example.com/v1/"]
        assert "CONFIRMED VULNERABLE" in r_cors["result"]["content"][0]["text"]

        # Non-redirecting 302 check for H1-OAUTH-001
        class FakeOpener:
            def open(self, req, timeout=15):
                raise HTTPError(req.full_url, 302, "Found", {"Location": "https://evil.com"}, None)

        with patch("urllib.request.build_opener", return_value=FakeOpener()):
            r_oauth = server.handle_request({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "run_canary_probe", "arguments": {"target_url": "https://auth.example.com", "scenario_id": "H1-OAUTH-001"}},
            })
        assert "Status Code: 302" in r_oauth["result"]["content"][0]["text"]
        assert "CONFIRMED VULNERABLE" in r_oauth["result"]["content"][0]["text"]

    def test_mcp_jsonrpc_edge_cases_and_framing(self, monkeypatch):
        # Null params
        r_null = process_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": None})
        assert "tools" in r_null["result"]

        # Non-string method
        r_bad_method = process_request({"jsonrpc": "2.0", "id": 2, "method": 123})
        assert r_bad_method["error"]["code"] == -32600

        # Non-dict arguments
        r_bad_args = process_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_scans", "arguments": "bad"}})
        assert r_bad_args["error"]["code"] == -32602

        # Batch request
        r_batch = process_request([
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "ping"},
        ])
        assert isinstance(r_batch, list)
        assert [x["id"] for x in r_batch] == [10, 11]

        # Content-Length framing and unhandled exception -32603 recovery
        payload = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})
        framed_in = f"Content-Length: {len(payload.encode('utf-8'))}\r\n\r\n{payload}\n{json.dumps({'jsonrpc': '2.0', 'id': 100, 'method': 'ping'})}\n"
        fake_in = io.StringIO(framed_in)
        fake_out = io.StringIO()
        monkeypatch.setattr(sys, "stdin", fake_in)
        monkeypatch.setattr(sys, "stdout", fake_out)

        orig_process = process_request

        def flaky_process(req):
            if isinstance(req, dict) and req.get("id") == 100:
                raise RuntimeError("boom")
            return orig_process(req)

        with patch("app.mcp.server.process_request", side_effect=flaky_process):
            assert run_mcp_server() == 0

        out_val = fake_out.getvalue()
        assert "Content-Length:" in out_val
        assert '"id":99' in out_val
        assert "-32603" in out_val


# =====================================================================
# 4. AI Agent, Toolbox, Client, Setup
# =====================================================================

class TestAISubsystemFixes:
    def test_extract_action_strips_think_and_skips_non_tool_json(self):
        # Action inside <think> must be ignored
        resp1 = '<think>Maybe I should run Action: {"tool": "read_file", "args": {"path": "x"}}</think>\nFinal Answer: Done safely.'
        act1, _ = _extract_action_data(resp1)
        assert act1 is None

        # Non-tool fenced block before real Action must be skipped
        resp2 = 'Thought: Inspecting config.\n```json\n{"status": "ok"}\n```\nAction: {"tool": "search_code", "args": {"query": "secret"}}'
        act2, _ = _extract_action_data(resp2)
        assert act2 is not None
        assert act2["tool"] == "search_code"

        # Action followed by example fenced block must still extract Action
        resp3 = 'Action: {"tool": "get_scan_findings", "args": {}}\nExample:\n```json\n{"other": 1}\n```'
        act3, _ = _extract_action_data(resp3)
        assert act3 is not None
        assert act3["tool"] == "get_scan_findings"

    def test_agent_breaks_alternating_loop_and_uses_summary_prompt(self, tmp_path):
        toolbox = AgentToolbox(output_dir=str(tmp_path))
        seen_systems = []

        class AlternatingClient:
            def __init__(self):
                self.step = 0

            def chat(self, messages, system_prompt=None, temperature=0.1):
                seen_systems.append(system_prompt or "")
                self.step += 1
                if self.step > 6:
                    return "Summary complete."
                if self.step % 2 == 1:
                    return 'Thought: A\nAction: {"tool": "get_scan_findings", "args": {}}'
                return 'Thought: B\nAction: {"tool": "search_code", "args": {"query": "x"}}'

        agent = AIAgent(toolbox=toolbox, client=AlternatingClient(), max_steps=6)
        res = agent.run_task("Analyze")
        assert "Summary complete." in res
        # Final summary prompt should NOT instruct the model to output Action: JSON
        assert "Do NOT output Action: JSON" in seen_systems[-1]

        # Executive report short-circuits cleanly with no scan data
        assert agent.generate_executive_report() == "No reconnaissance findings available to summarize."

    def test_toolbox_security_and_cli_json_support(self, tmp_path):
        (tmp_path / "a.js").write_text("const key = '123';\n" * 20, encoding="utf-8")
        (tmp_path / "b.js").write_text("const key = '456';\n", encoding="utf-8")
        (tmp_path / "intel.db").write_text("const key = 'binary';", encoding="utf-8")

        toolbox = AgentToolbox(output_dir=str(tmp_path))

        # Glob rejected in read_file
        assert "Wildcards" in toolbox.execute_tool("read_file", {"path": "../../*.js"})

        # Symlink outside output_dir rejected (when OS supports symlinks)
        outside = tmp_path.parent / "outside_secret.txt"
        outside.write_text("TOP_SECRET", encoding="utf-8")
        link_path = tmp_path / "escape_link.txt"
        try:
            link_path.symlink_to(outside)
            assert "Access denied" in toolbox.execute_tool("read_file", {"path": "escape_link.txt"})
        except OSError:
            pass

        # search_code stops strictly at 15 matches across multiple files and skips .db
        matches = toolbox.execute_tool("search_code", {"query": "const key"})
        lines = [l for l in matches.splitlines() if l.strip()]
        assert len(lines) == 15
        assert "intel.db" not in matches

        # cli.py --json format supported in get_scan_findings
        (tmp_path / "recon_report.json").write_text(json.dumps({
            "target": "https://cli-json.local",
            "risk_score": "A",
            "findings": [
                {"severity": "HIGH", "category": "cors", "title": "CORS Reflection", "url": "https://cli-json.local/api", "confidence": "VERIFIED"}
            ],
        }), encoding="utf-8")
        summary = toolbox.execute_tool("get_scan_findings", {})
        assert "Target: https://cli-json.local" in summary
        assert "Total Findings: 1" in summary
        assert "CORS Reflection" in summary

        # http_probe guards file:// and metadata SSRF, copies headers
        assert "Only http:// and https://" in toolbox.execute_tool("http_probe", {"url": "file:///etc/passwd"})
        assert "blocked" in toolbox.execute_tool("http_probe", {"url": "http://169.254.169.254/latest/meta-data/"})

        # run_security_tool list args + dangerous flags blocked
        with patch("shutil.which", return_value="/usr/bin/sqlmap"), patch("os.path.exists", return_value=True):
            blocked = toolbox.execute_tool("run_security_tool", {"tool": "sqlmap", "args": ["--url", "https://a.com", "--os-shell"]})
            assert "blocked" in blocked.lower()

        # lookup_vulnerability_intelligence avoids https://https://
        with patch.object(ScenarioEngine, "search_hackerone", return_value=[{
            "id": "H1-1", "program": "P", "title": "T", "link": "https://hackerone.com/reports/1",
            "upvotes": 1, "bounty": 100.0, "vuln_type": "XSS", "cwe": "CWE-79", "tech_stack": [],
        }]):
            intel_txt = toolbox.execute_tool("lookup_vulnerability_intelligence", {"query": "T", "limit": 2})
        assert "https://https://" not in intel_txt
        assert "https://hackerone.com/reports/1" in intel_txt

    def test_ollama_client_and_setup_fixes(self):
        # Port parsing avoids substring :1234 matching :12345 and classifies :8080 as OpenAI-compatible
        c_llama = OllamaClient(base_url="http://127.0.0.1:8080")
        assert c_llama.is_ollama is False
        c_custom_ollama = OllamaClient(base_url="http://127.0.0.1:12345")
        assert c_custom_ollama.is_ollama is True

        # OpenAI /v1/models and Bearer header in ping/list_models
        c_oai = OllamaClient(base_url="http://127.0.0.1:1234", api_key="sk-test")
        seen_reqs = []

        class FakeOAIResp:
            status = 200

            def read(self):
                return json.dumps({"data": [{"id": "local-model"}]}).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        def fake_urlopen(req, timeout=2.0):
            seen_reqs.append((req.full_url, dict(req.headers)))
            return FakeOAIResp()

        with patch("app.ai.client.urlopen", side_effect=fake_urlopen):
            ok, _, _ = c_oai.ping()
            models = c_oai.list_models()
        assert ok is True
        assert models == ["local-model"]
        assert seen_reqs[0][0] == "http://127.0.0.1:1234/v1/models"
        assert seen_reqs[0][1].get("Authorization") == "Bearer sk-test"

        # Ollama alias mapping + HTTPError surfacing
        c_ol = OllamaClient(base_url="http://127.0.0.1:11434", model="dolphin3-cyber:8b")
        sent_bodies = []

        def fake_ol_chat(req, timeout=120):
            sent_bodies.append(json.loads(req.data.decode("utf-8")))
            raise HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b'{"error": "model not found"}'))

        with patch("app.ai.client.urlopen", side_effect=fake_ol_chat):
            with pytest.raises(RuntimeError, match="model not found"):
                c_ol.chat([{"role": "user", "content": "hi"}])
        assert sent_bodies[0]["model"] == "hf.co/bartowski/Dolphin3-Cyber-8B-GGUF:Q4_K_M"

        # AISetupManager.get_status typing & return shape
        mgr = AISetupManager(base_url="http://127.0.0.1:59997")
        st = mgr.get_status()
        assert st["server_running"] is False
