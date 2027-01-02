"""
Tests for slice 8:
  1. CLI & MCP opt-in scanner flag parity (including --bola / scan_bola).
  2. Offline intel freshness check (>14 days warning, refresh command, no auto-download).
  3. Report quality: confidence-grouped summary (VERIFIED first), proof_attached indicator,
     and report-time downgrade when VERIFIED findings lack proof.
"""

from __future__ import annotations

import io
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from app.cli import build_parser, run_cli
from app.intelligence.updater import check_intel_freshness, stamp_intel_version
from app.mcp.server import TOOLS, _handle_scan
from app.models import (
    EventType,
    Finding,
    ReconReport,
    RipReport,
    RipperSettings,
    ScanResult,
    Severity,
)
from app.report import (
    build_findings_summary,
    generate_html_report,
    generate_json_report,
)
from app.worker import RipperWorker


# ---------------------------------------------------------------------------
# 1. CLI / MCP / model parity
# ---------------------------------------------------------------------------

def test_cli_opt_in_flags_parse_defaults_and_enabled():
    parser = build_parser()
    defaults = parser.parse_args(["http://127.0.0.1:8080"])
    assert defaults.bola is False
    assert defaults.graphql is False
    assert defaults.llmapp is False
    assert defaults.mcptarget is False

    enabled = parser.parse_args([
        "http://127.0.0.1:8080",
        "--bola",
        "--graphql",
        "--llm",
        "--mcp-target",
        "--authorized",
    ])
    assert enabled.bola is True
    assert enabled.graphql is True
    assert enabled.llmapp is True
    assert enabled.mcptarget is True
    assert enabled.authorized is True


def test_cli_passes_scan_bola_flag_to_worker(tmp_path, monkeypatch):
    captured_settings = []

    def fake_worker(settings):
        captured_settings.append(settings)
        w = MagicMock()
        w.report = ReconReport(url=settings.url, scan_results=[])
        return w

    monkeypatch.setattr("app.worker.RipperWorker", fake_worker)

    # Default: no --bola, no identities -> scan_bola=False
    code = run_cli(["http://127.0.0.1:8080", "--out-dir", str(tmp_path), "-q"])
    assert code == 0
    assert captured_settings[-1].scan_bola is False

    # --bola without identities -> scan_bola=True
    code = run_cli(["http://127.0.0.1:8080", "--bola", "--out-dir", str(tmp_path), "-q"])
    assert code == 0
    assert captured_settings[-1].scan_bola is True

    # Identity cookie implies scan_bola=True
    code = run_cli([
        "http://127.0.0.1:8080",
        "--identity-a-cookie", "session=a",
        "--out-dir", str(tmp_path),
        "-q",
    ])
    assert code == 0
    assert captured_settings[-1].scan_bola is True


def test_mcp_webripper_scan_exposes_and_gates_scan_bola(monkeypatch):
    scan_tool = next(t for t in TOOLS if t["name"] == "webripper_scan")
    props = scan_tool["inputSchema"]["properties"]
    assert "scan_bola" in props
    assert props["scan_bola"]["default"] is False

    # Refused without authorized=True
    msg = _handle_scan({"url": "http://127.0.0.1:8080", "profile": "quick", "scan_bola": True})
    assert "Refused" in msg

    captured = {}

    class FakeWorker:
        def __init__(self, settings):
            captured["settings"] = settings
            self.progress = MagicMock()
            self.report = ReconReport(url=settings.url, scan_results=[])

        def run(self):
            pass

    monkeypatch.setattr("app.worker.RipperWorker", FakeWorker)
    out = _handle_scan({
        "url": "http://127.0.0.1:8080",
        "profile": "quick",
        "scan_bola": True,
        "authorized": True,
    })
    assert "Refused" not in out
    assert captured["settings"].scan_bola is True


# ---------------------------------------------------------------------------
# 2. Intel freshness warnings (strictly offline)
# ---------------------------------------------------------------------------

def test_intel_freshness_warns_for_bundled_stale_snapshot():
    # Bundled DB refreshed 2026-12-31 (KEV 1883, EPSS 10000); evaluate
    # >14 days later so the snapshot is stale again by construction.
    ref_now = datetime(2027, 1, 20, 12, 0, tzinfo=timezone.utc)
    result = check_intel_freshness(max_age_days=14, now=ref_now)
    assert result["stale"] is True
    assert result["age_days"] is not None and result["age_days"] > 14
    assert "py -m app.main intel update" in (result["warning"] or "")


def test_intel_freshness_fresh_and_stale_temp_db(tmp_path):
    db_path = tmp_path / "intel_test.db"
    conn = sqlite3.connect(str(db_path))
    stamp_intel_version(conn, version="5.0.0-test", source_status="offline_sync")
    conn.close()

    # Fresh (2 days later)
    fresh_res = check_intel_freshness(
        db_path=db_path,
        max_age_days=14,
        now=datetime.now(timezone.utc) + timedelta(days=2),
    )
    assert fresh_res["stale"] is False
    assert fresh_res["warning"] is None

    # Stale (20 days later)
    stale_res = check_intel_freshness(
        db_path=db_path,
        max_age_days=14,
        now=datetime.now(timezone.utc) + timedelta(days=20),
    )
    assert stale_res["stale"] is True
    assert stale_res["age_days"] == 20
    assert "py -m app.main intel update" in (stale_res["warning"] or "")


def test_intel_freshness_missing_and_kev_json_fallback(tmp_path):
    missing_res = check_intel_freshness(db_path=tmp_path / "does_not_exist.db")
    assert missing_res["stale"] is True
    assert "py -m app.main intel update" in (missing_res["warning"] or "")

    kev_json = tmp_path / "cisa_kev.json"
    kev_json.write_text(
        json.dumps({
            "catalogVersion": "2026.01.01",
            "dateReleased": "2026-01-01T00:00:00Z",
            "vulnerabilities": [],
        }),
        encoding="utf-8",
    )
    # Create unversioned empty DB to exercise cisa_kev.json fallback
    unversioned_db = tmp_path / "unversioned.db"
    sqlite3.connect(str(unversioned_db)).close()
    res = check_intel_freshness(
        db_path=unversioned_db,
        kev_json_path=kev_json,
        max_age_days=14,
        now=datetime(2026, 2, 1, tzinfo=timezone.utc),
    )
    assert res["stale"] is True
    assert res["checked_source"] == "cisa_kev.json.dateReleased"
    assert res["kev_version"] == "2026.01.01"
    assert "2026.01.01" in (res["warning"] or "")


def test_cli_warns_on_stale_intel_without_auto_download(tmp_path, monkeypatch):
    def fake_worker(settings):
        w = MagicMock()
        w.report = ReconReport(url=settings.url, scan_results=[])
        return w

    monkeypatch.setattr("app.worker.RipperWorker", fake_worker)

    fake_freshness = {
        "stale": True,
        "age_days": 33,
        "max_age_days": 14,
        "kev_version": "2026.11.20",
        "refresh_command": "py -m app.main intel update",
        "warning": "Intel data is stale (33 days old, CISA KEV 2026.11.20). Run 'py -m app.main intel update' to refresh.",
    }
    err_buf = io.StringIO()
    out_buf = io.StringIO()
    with patch("app.intelligence.updater.check_intel_freshness", return_value=fake_freshness), \
         patch("app.intelligence.updater.update_intel", side_effect=AssertionError("must not auto-download")), \
         patch("urllib.request.urlopen", side_effect=AssertionError("must not access network")), \
         patch.object(sys, "stderr", err_buf), \
         patch.object(sys, "stdout", out_buf):
        code = run_cli(["http://127.0.0.1:8080", "--out-dir", str(tmp_path)])

    assert code == 0
    assert "Intel data is stale" in err_buf.getvalue()
    assert "py -m app.main intel update" in err_buf.getvalue()

    # Streaming mode emits intel_stale event on stdout without breaking NDJSON
    stream_out = io.StringIO()
    with patch("app.intelligence.updater.check_intel_freshness", return_value=fake_freshness), \
         patch("app.intelligence.updater.update_intel", side_effect=AssertionError("must not auto-download")), \
         patch.object(sys, "stdout", stream_out):
        code2 = run_cli(["http://127.0.0.1:8080", "--out-dir", str(tmp_path), "--json-stream"])
    assert code2 == 0
    events = [json.loads(line) for line in stream_out.getvalue().splitlines() if line.strip()]
    stale_events = [e for e in events if e.get("event") == "intel_stale"]
    assert len(stale_events) == 1
    assert stale_events[0]["refresh_command"] == "py -m app.main intel update"


def test_worker_emits_stale_intel_log_without_auto_download(tmp_path):
    settings = RipperSettings(url="http://127.0.0.1:8080", output_dir=str(tmp_path), profile="quick")
    worker = RipperWorker(settings)
    events = []
    worker.progress.connect(events.append)

    fake_freshness = {
        "stale": True,
        "warning": "Intel data is stale (33 days old). Run 'py -m app.main intel update' to refresh.",
    }
    fake_rip_report = RipReport(url="http://127.0.0.1:8080", unreachable=True)

    async def fake_run():
        return fake_rip_report

    with patch("app.intelligence.updater.check_intel_freshness", return_value=fake_freshness), \
         patch("app.intelligence.updater.update_intel", side_effect=AssertionError("must not auto-download")), \
         patch("app.worker.WebRipper") as mock_ripper_cls:
        mock_ripper_cls.return_value.run = fake_run
        worker.run()

    log_msgs = [e.message for e in events if e.event_type == EventType.LOG]
    assert any("Intel data is stale" in m and "py -m app.main intel update" in m for m in log_msgs)


# ---------------------------------------------------------------------------
# 3. Report quality: confidence summary & proof mandate
# ---------------------------------------------------------------------------

def _make_sample_report() -> ReconReport:
    verified_with_proof = Finding(
        severity=Severity.HIGH,
        category="cors",
        title="CORS Origin Reflected with Credentials",
        description="Untrusted origin reflected with ACAC: true",
        evidence="",  # intentionally empty to test synthesis from proof
        url="https://app.local/api/profile",
        confidence="VERIFIED",
        metadata={
            "proof": {
                "validator": "cors",
                "observed_delta": "ACAO reflected https://attacker.example with ACAC: true",
                "request": {"method": "GET", "url": "https://app.local/api/profile"},
                "response": {"status": 200},
                "negative_control": {"kind": "baseline", "status": "silent", "signal_present": False},
            }
        },
    )
    verified_missing_proof = Finding(
        severity=Severity.CRITICAL,
        category="vulns",
        title="Unproved Claimed SQLi",
        description="Claimed VERIFIED without proof",
        evidence="some snippet",
        url="https://app.local/search?q=1",
        confidence="VERIFIED",
        metadata={},
    )
    verified_empty_proof = Finding(
        severity=Severity.HIGH,
        category="vulns",
        title="Empty Proof XSS",
        description="Claimed VERIFIED with empty dict proof",
        url="https://app.local/xss",
        confidence="VERIFIED",
        metadata={"proof": {}},
    )
    likely_finding = Finding(
        severity=Severity.MEDIUM,
        category="headers",
        title="Missing CSP",
        description="No CSP header",
        confidence="LIKELY",
    )
    info_finding = Finding(
        severity=Severity.INFO,
        category="tech",
        title="Nginx Detected",
        description="Server header",
        confidence="INFO",
    )
    return ReconReport(
        url="https://app.local",
        start_time="2026-12-29T10:00:00",
        end_time="2026-12-29T10:01:00",
        scan_results=[
            ScanResult(
                scanner_name="mixed",
                findings=[
                    info_finding,
                    likely_finding,
                    verified_missing_proof,
                    verified_empty_proof,
                    verified_with_proof,
                ],
            )
        ],
    )


def test_build_findings_summary_groups_verified_first_and_downgrades_unproved():
    report = _make_sample_report()
    summary = build_findings_summary(report.all_findings)

    assert summary["confidence_order"] == ["VERIFIED", "LIKELY", "POSSIBLE", "INFO"]
    assert list(summary["groups"].keys()) == ["VERIFIED", "LIKELY", "POSSIBLE", "INFO"]
    assert summary["counts_by_confidence"] == {
        "VERIFIED": 1,
        "LIKELY": 1,
        "POSSIBLE": 2,
        "INFO": 1,
    }
    assert summary["proof_attached_count"] == 1
    assert summary["downgraded_count"] == 2

    ver = summary["groups"]["VERIFIED"][0]
    assert ver["title"] == "CORS Origin Reflected with Credentials"
    assert ver["proof_attached"] is True
    assert ver["proof"]["validator"] == "cors"
    assert ver["evidence"]  # synthesized from proof.observed_delta

    downgraded_titles = {f["title"] for f in summary["groups"]["POSSIBLE"]}
    assert downgraded_titles == {"Unproved Claimed SQLi", "Empty Proof XSS"}
    for d in summary["groups"]["POSSIBLE"]:
        assert d["proof_attached"] is False
        assert d["downgraded_from"] == "VERIFIED"
        assert d["downgrade_reason"] == "missing_proof"

    # Source Finding objects must not be mutated
    orig = next(f for f in report.all_findings if f.title == "Unproved Claimed SQLi")
    assert orig.confidence == "VERIFIED"


def test_html_and_json_reports_include_summary_and_enforce_proof():
    report = _make_sample_report()

    # JSON report
    parsed = json.loads(generate_json_report(report))
    assert "findings_summary" in parsed
    keys = list(parsed.keys())
    assert keys.index("findings_summary") < keys.index("scans")
    assert parsed["findings_summary"]["counts_by_confidence"]["VERIFIED"] == 1
    assert parsed["findings_summary"]["downgraded_count"] == 2

    scan_findings = {f["title"]: f for f in parsed["scans"][0]["findings"]}
    assert scan_findings["CORS Origin Reflected with Credentials"]["confidence"] == "VERIFIED"
    assert scan_findings["CORS Origin Reflected with Credentials"]["proof_attached"] is True
    assert scan_findings["CORS Origin Reflected with Credentials"]["proof"]["validator"] == "cors"
    assert scan_findings["CORS Origin Reflected with Credentials"]["evidence"]
    assert scan_findings["Unproved Claimed SQLi"]["confidence"] == "POSSIBLE"
    assert scan_findings["Unproved Claimed SQLi"]["proof_attached"] is False
    assert scan_findings["Unproved Claimed SQLi"]["downgraded_from"] == "VERIFIED"

    # HTML report
    html = generate_html_report(report)
    summary_idx = html.index('id="findings-summary"')
    verified_sec_idx = html.index('id="verified-proofs"')
    assert summary_idx < verified_sec_idx

    # VERIFIED group appears before LIKELY/POSSIBLE/INFO inside findings summary
    summary_slice = html[summary_idx:verified_sec_idx]
    assert summary_slice.index("✓ VERIFIED (1)") < summary_slice.index("LIKELY (1)")
    assert summary_slice.index("LIKELY (1)") < summary_slice.index("POSSIBLE (2)")
    assert summary_slice.index("POSSIBLE (2)") < summary_slice.index("INFO (1)")
    assert "✓ Proof Attached" in summary_slice
    assert "No Proof" in summary_slice
    assert "downgraded to POSSIBLE" in summary_slice

    # Downgraded finding must not appear inside the Verified Proofs section
    verified_slice = html[verified_sec_idx:html.index("</section>", verified_sec_idx)]
    assert "CORS Origin Reflected with Credentials" in verified_slice
    assert "Unproved Claimed SQLi" not in verified_slice
    assert "Empty Proof XSS" not in verified_slice


def test_cli_json_export_enforces_proof_and_includes_summary(tmp_path, monkeypatch):
    report = _make_sample_report()

    def fake_worker(settings):
        w = MagicMock()
        w.report = report
        return w

    monkeypatch.setattr("app.worker.RipperWorker", fake_worker)
    out_json = tmp_path / "out.json"
    code = run_cli(["https://app.local", "--json", str(out_json), "-q"])
    assert code == 2  # CRITICAL/HIGH findings present

    data = json.loads(out_json.read_text(encoding="utf-8"))
    keys = list(data.keys())
    assert keys.index("findings_summary") < keys.index("findings")
    assert data["verified_count"] == 1
    assert data["findings_summary"]["counts_by_confidence"]["VERIFIED"] == 1
    assert data["findings_summary"]["downgraded_count"] == 2

    by_title = {f["title"]: f for f in data["findings"]}
    assert by_title["CORS Origin Reflected with Credentials"]["confidence"] == "VERIFIED"
    assert by_title["CORS Origin Reflected with Credentials"]["proof_attached"] is True
    assert by_title["CORS Origin Reflected with Credentials"]["evidence"]
    assert by_title["Unproved Claimed SQLi"]["confidence"] == "POSSIBLE"
    assert by_title["Unproved Claimed SQLi"]["downgraded_from"] == "VERIFIED"
    assert by_title["Unproved Claimed SQLi"]["proof_attached"] is False
