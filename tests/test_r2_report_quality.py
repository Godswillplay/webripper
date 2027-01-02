"""Round-2 report-quality lane: HTML/JSON/SARIF/renderer robustness.

Target-controlled data (titles, URLs, evidence, headers, metadata) must
never break out of the report, crash generation, leak operator
credentials into shareable formats, or produce invalid JSON/SARIF.
"""
from __future__ import annotations

import csv
import io
import json

import pytest

from app.models import Anomaly, Finding, ReconReport, ScanResult, Severity
from app.renderers import (
    redact_text,
    render_csv,
    render_hackerone_draft,
    render_issue_markdown,
)
from app.report import _safe_href, generate_html_report, generate_json_report
import app.report as report_mod
from app.sarif import build_sarif_dict, generate_sarif_report


def F(**kw):
    data = dict(
        severity=Severity.HIGH, category="vulns", title="A finding",
        description="desc", evidence="evidence", url="https://example.test/x",
        remediation="fix it", confidence="LIKELY", metadata={},
    )
    data.update(kw)
    return Finding(**data)


def R(findings, scanner="vulns", **kw):
    kw.setdefault("url", "https://example.test/")
    return ReconReport(
        scan_results=[ScanResult(scanner_name=scanner, findings=findings)], **kw)


def _strict_loads(text):
    def reject(value):
        raise ValueError(f"non-strict JSON constant {value}")
    return json.loads(text, parse_constant=reject)


# --------------------------------------------------------------------- HTML

def test_attack_graph_json_cannot_break_script_context():
    html = generate_html_report(R([F(title="<!--<script>alert(1)")]))
    assert "<!--<script>" not in html
    assert "\\u003c" in html  # payload preserved, unicode-escaped


def test_ledger_numeric_fields_are_escaped():
    report = R([F()])
    report.exchange_ledger = {"summary": {
        "total": "<script>alert(1)</script>", "cap": 1,
        "dropped_over_cap": 0, "request_bytes": 0, "response_bytes": 0,
        "by_source": {}, "by_status": {}}}
    html = generate_html_report(report)
    assert "<script>alert(1)</script>" not in html


def test_proof_artifact_with_bytes_and_sets_renders():
    finding = F(confidence="VERIFIED", metadata={"proof": {
        "validator": "v",
        "observed_delta": {"raw": b"\x00\xff", "tags": {1, 2}},
        "negative_control": {"kind": "baseline", "status": "silent",
                             "signal_present": False},
        "request": {"body": b"abc"}, "response": {"status": 200}}})
    html = generate_html_report(R([finding]))
    assert "Machine-Checkable Proof" in html


def test_unlisted_scanner_findings_get_detail_section():
    finding = F(title="JWT alg none accepted", description="UNIQUE_DESC_JWT",
                remediation="UNIQUE_FIX_JWT", evidence="UNIQUE_EV_JWT")
    html = generate_html_report(R([finding], scanner="jwt"))
    assert "UNIQUE_DESC_JWT" in html
    assert "UNIQUE_FIX_JWT" in html
    assert "UNIQUE_EV_JWT" in html


def test_malformed_finding_fields_do_not_crash_html():
    findings = [F(title=None), F(title=123), F(metadata=["not", "a", "dict"])]
    html = generate_html_report(R(findings, scanner="cors"))
    assert "Findings Summary" in html


def test_malformed_section_dicts_do_not_crash_html():
    report = R([F(metadata={"systemic": True, "affected_count": "many",
                             "affected_urls": []})])
    report.hypothesis_ledger = {
        "summary": {"counts": {}},
        "hypotheses": [{"priority": "high", "signals": [1, 2]}]}
    report.coverage_ledger = {
        "summary": {"counts": {}},
        "outcomes": [{"outcome": "tested-clean", "exchange_ids": [1, 2]}]}
    report.scan_plan = {
        "estimate": {"by_family": {"x": {"estimated_requests": "many",
                                          "estimated_time_seconds": "soon"}}},
        "actual": {}}
    report.noise_profile = {"name": "x", "jitter_fraction": "lots"}
    html = generate_html_report(report)
    assert "Hypothesis Ledger" in html


def test_anomalies_table_is_capped_with_note():
    report = R([F()])
    report.anomalies = [
        Anomaly(kind="http_5xx", url=f"https://example.test/a{i}",
                status_code=500, snippet="boom")
        for i in range(500)]
    html = generate_html_report(report)
    assert "Operational Anomalies (500)" in html
    assert "https://example.test/a499" not in html
    assert "more anomalies" in html


def test_huge_evidence_is_truncated_with_marker_in_html():
    html = generate_html_report(
        R([F(evidence="E" * 200_000)], scanner="secrets"))
    assert "E" * 200_000 not in html
    assert "truncated" in html


def test_safe_href_strips_controls_and_spaces():
    href = _safe_href("https://example.test/a b\tc\nd")
    assert " " not in href and "\t" not in href and "\n" not in href
    assert _safe_href("javascript:alert(1)") == "#"
    assert _safe_href("JaVaScRiPt:alert(1)") == "#"


def test_target_url_password_not_shown_in_html():
    report = R([F()], url="https://operator:s3cr3t-pw@example.test/")
    html = generate_html_report(report)
    assert "s3cr3t-pw" not in html


def test_lone_surrogates_do_not_break_html_encoding():
    html = generate_html_report(R([F(evidence="bad \ud800 bytes")]))
    html.encode("utf-8")  # must not raise


def test_receipt_gate_runs_once_per_finding_per_html_report(monkeypatch):
    calls = []
    original = report_mod.verify_receipt_evidence

    def counting(finding):
        calls.append(id(finding))
        return original(finding)

    monkeypatch.setattr(report_mod, "verify_receipt_evidence", counting)
    findings = [
        F(title=f"V{i}", confidence="VERIFIED", evidence="quote",
          metadata={"proof": {"validator": "v", "observed_delta": "d",
                              "captured_response": {"body": "quote"}}})
        for i in range(5)]
    generate_html_report(R(findings))
    assert len(calls) == 5


# --------------------------------------------------------------------- JSON

def test_json_is_strict_with_exotic_metadata():
    circ = {"name": "loop"}
    circ["self"] = circ
    finding = F(metadata={
        "nan": float("nan"), "inf": float("inf"), "raw": b"abc",
        "tags": {2, 1}, "circ": circ, 7: "int key",
        "deep": {"a": {"b": [1, (2, 3)]}}})
    data = _strict_loads(generate_json_report(R([finding])))
    meta = data["scans"][0]["findings"][0]["metadata"]
    assert meta["circ"]["self"] == "[circular reference]"
    assert meta["7"] == "int key"


def test_json_includes_engagement():
    report = R([F()])
    report.engagement = {"run_id": "ENG-123"}
    data = _strict_loads(generate_json_report(report))
    assert data["engagement"] == {"run_id": "ENG-123"}


def test_json_redacts_operator_settings_credentials():
    report = R([F()])
    report.settings = {
        "auth_token": "tok-secret-1", "auth_cookie": "session=abc",
        "identity_a_token": "tok-secret-2", "custom_cookies": "a=b",
        "custom_headers": {"Authorization": "Bearer tok-secret-3",
                           "X-Ok": "visible"},
        "proxy": "http://proxyuser:proxypw@127.0.0.1:8080",
        "auth_context_name": "admin", "scan_cookies": True,
        "max_files": 10}
    text = generate_json_report(report)
    for secret in ("tok-secret-1", "tok-secret-2", "tok-secret-3",
                   "proxypw", "session=abc"):
        assert secret not in text
    data = _strict_loads(text)
    assert data["settings"]["auth_context_name"] == "admin"
    assert data["settings"]["custom_headers"]["X-Ok"] == "visible"
    assert data["settings"]["max_files"] == 10


def test_json_malformed_line_number_and_exchange_ids():
    finding = F(metadata={"exchange_ids": "tx-1"})
    finding.line_number = "not-a-number"
    data = _strict_loads(generate_json_report(R([finding])))
    item = data["scans"][0]["findings"][0]
    assert item["line_number"] == 0
    assert item["exchange_ids"] == ["tx-1"]


# -------------------------------------------------------------------- SARIF

def test_sarif_rule_id_collisions_get_distinct_rules():
    findings = [
        F(title="A" * 60 + " first distinct issue"),
        F(title="A" * 60 + " second distinct issue"),
    ]
    run = build_sarif_dict(R(findings))["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 2
    assert len({r["id"] for r in rules}) == 2
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["partialFingerprints"]


def test_sarif_fingerprints_stable_and_distinct():
    a = F(url="https://example.test/a")
    b = F(url="https://example.test/b")
    run1 = build_sarif_dict(R([a, b]))["runs"][0]
    run2 = build_sarif_dict(R([a, b]))["runs"][0]
    fps1 = [r["partialFingerprints"]["webripper/v1"] for r in run1["results"]]
    fps2 = [r["partialFingerprints"]["webripper/v1"] for r in run2["results"]]
    assert fps1 == fps2
    assert fps1[0] != fps1[1]


def test_sarif_empty_title_still_valid_rule_and_message():
    run = build_sarif_dict(R([F(title="", description="")]))["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["name"] and " " not in rule["name"]
    assert rule["shortDescription"]["text"]
    assert run["results"][0]["message"]["text"]


def test_sarif_rule_name_has_no_spaces():
    run = build_sarif_dict(R([F(title="Missing Content Security Policy")]))["runs"][0]
    assert " " not in run["tool"]["driver"]["rules"][0]["name"]


def test_sarif_locations_are_sanitized_uris():
    findings = [
        F(url="https://user:pw123@example.test/a b?token=tok123&ok=1"),
        F(title="other", url="javascript:alert(1)"),
        F(title="third", url="", file_path="C:\\src\\app.py"),
    ]
    findings[2].line_number = 12
    run = build_sarif_dict(R(findings))["runs"][0]
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in run["results"]]
    assert "pw123" not in uris[0] and "tok123" not in uris[0]
    assert " " not in uris[0]
    assert not uris[1].lower().startswith("javascript:")
    assert "\\" not in uris[2]
    region = run["results"][2]["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 12


def test_sarif_redacts_evidence_and_target_and_caps_text():
    finding = F(description="D" * 5000,
                evidence="password=hunter2fixture " + "x" * 1000)
    report = R([finding], url="https://operator:pw123@example.test/")
    text = generate_sarif_report(report)
    assert "hunter2fixture" not in text
    assert "pw123" not in text
    run = _strict_loads(text)["runs"][0]
    assert len(run["results"][0]["message"]["text"]) <= 1100


def test_sarif_malformed_metadata_does_not_crash():
    finding = F(url="", file_path="app.py", metadata={
        "systemic": True, "affected_urls": "https://example.test/only",
        "affected_count": "many"})
    finding.line_number = "abc"
    run = build_sarif_dict(R([finding]))["runs"][0]
    assert run["results"][0]["properties"]["affectedUrls"] == [
        "https://example.test/only"]


def test_sarif_strict_json_with_nan_anomaly_metadata():
    report = R([F()])
    report.anomalies = [Anomaly(
        kind="http_5xx", url="https://example.test/x?token=tok123",
        status_code=500, snippet="password=hunter2fixture",
        metadata={"score": float("nan")})]
    text = generate_sarif_report(report)
    _strict_loads(text)
    assert "hunter2fixture" not in text
    assert "tok123" not in text


# ---------------------------------------------------------------- renderers

@pytest.mark.parametrize("raw,secret", [
    ('{"password": "hunter2fixture"}', "hunter2fixture"),
    ("{'api_key': 'key-fixture-1'}", "key-fixture-1"),
    ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ("Authorization: Token tok-fixture-2", "tok-fixture-2"),
    ("see https://user:pw-fixture@example.test/x", "pw-fixture"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig-fixture-part",
     "eyJhbGciOiJIUzI1NiJ9"),
    ("aws AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE"),
    ("gh ghp_" + "A" * 36, "ghp_" + "A" * 36),
    ("-----BEGIN PRIVATE KEY-----\nMIIfixture\n-----END PRIVATE KEY-----",
     "MIIfixture"),
    ("https://example.test/#access_token=tok-fixture-3&x=1", "tok-fixture-3"),
    ("sessionid=sess-fixture-4; other=1", "sess-fixture-4"),
])
def test_redact_text_covers_common_secret_shapes(raw, secret):
    assert secret not in redact_text(raw)


def test_csv_formula_injection_neutralized():
    rows = list(csv.DictReader(io.StringIO(render_csv([
        F(title="=cmd|' /C calc'!A0", evidence="+2+2",
          description="@SUM(1+1)", remediation="-2+2",
          category="|calc")]))))
    for field in ("title", "evidence", "description", "remediation",
                  "category"):
        assert rows[0][field].startswith("'"), field
    assert "=cmd" in rows[0]["title"]


def test_markdown_evidence_cannot_break_code_fence():
    finding = F(confidence="VERIFIED",
                evidence="```\n# PWNED_HEADING\n<script>alert(1)</script>",
                metadata={"proof": {"observed_delta": "d"}})
    draft = render_hackerone_draft(finding)
    # Payload is wrapped in a fence longer than its own backtick run, so
    # its ``` line cannot close the block and promote the heading.
    assert "````\n```\n# PWNED_HEADING" in draft


def test_markdown_title_and_asset_single_line():
    finding = F(title="T\n# Fake Section",
                url="https://example.test/`evil`")
    md = render_issue_markdown(finding)
    assert "\n# Fake Section" not in md
    assert "`evil`" not in md.split("Asset:")[1].splitlines()[0]


def test_markdown_description_html_and_image_neutralized():
    finding = F(description="hi <script>alert(1)</script> "
                            "![x](https://evil.test/track.png)")
    md = render_issue_markdown(finding)
    assert "<script>" not in md
    assert "![x](" not in md


def test_renderer_proof_circular_metadata_does_not_crash():
    proof = {"observed_delta": "d"}
    proof["self"] = proof
    finding = F(metadata={"proof": proof})
    md = render_issue_markdown(finding)
    assert "circular" in md


def test_renderer_surrogates_encode():
    render_csv([F(evidence="bad \ud800")]).encode("utf-8")
    render_issue_markdown(F(evidence="bad \ud800")).encode("utf-8")


def test_redact_text_long_alphanumeric_run_is_not_quadratic():
    # Regression: secret-key regex used to take seconds on a 5k run.
    out = redact_text("D" * 100_000 + " password=hunter2fixture")
    assert "hunter2fixture" not in out
    assert out.startswith("D" * 1000)


def test_sarif_huge_evidence_capped_and_redacted():
    finding = F(evidence="E" * 200_000 + " password=hunter2fixture")
    text = generate_sarif_report(R([finding]))
    assert "hunter2fixture" not in text
    assert len(text) < 20_000
