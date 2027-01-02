"""Round-9 reporting depth: executive summary, cross-lane prioritization,
trend/diff vs previous run.

Deterministic, local fixtures only. New surfaces must preserve the
round-2 guarantees: operator credentials never leak, HTML escaping of
target-controlled text, strict JSON.
"""
from __future__ import annotations

import csv
import io
import json
import math

from app.engagement import EngagementStore
from app.models import (
    AttackChain, AttackChainStep, Finding, ReconReport, ScanResult, Severity,
)
from app.renderers import render_csv, render_issue_markdown
from app.report import (
    build_executive_summary,
    build_priority_queue,
    build_trend_summary,
    generate_html_report,
    generate_json_report,
    score_finding_priority,
)


def F(**kw):
    data = dict(
        severity=Severity.HIGH, category="vulns", title="A finding",
        description="desc", evidence="evidence",
        url="https://example.test/x", remediation="fix it",
        confidence="LIKELY", metadata={},
    )
    data.update(kw)
    return Finding(**data)


def verified(**kw):
    kw.setdefault("confidence", "VERIFIED")
    meta = dict(kw.pop("metadata", {}) or {})
    meta.setdefault("proof", {"validator": "v", "observed_delta": "evidence",
                              "negative_control": {"kind": "baseline", "status": "silent", "signal_present": False}})
    return F(metadata=meta, **kw)


def R(scans, **kw):
    kw.setdefault("url", "https://example.test/")
    if isinstance(scans, list) and scans and isinstance(scans[0], Finding):
        scans = [ScanResult(scanner_name="vulns", findings=scans)]
    return ReconReport(scan_results=scans, **kw)


def _strict(text):
    def reject(v):
        raise ValueError(v)
    return json.loads(text, parse_constant=reject)


# ---------------------------------------------------------- prioritization

def test_priority_kev_verified_critical_outranks_possible_critical():
    kev = verified(severity=Severity.CRITICAL, title="KEV crit",
                   metadata={"kev": True})
    possible = F(severity=Severity.CRITICAL, title="Possible crit",
                 confidence="POSSIBLE")
    assert score_finding_priority(kev)["score"] > \
        score_finding_priority(possible)["score"]
    top = score_finding_priority(kev)
    assert top["band"] == "P1" and top["sla_days"] == 7
    names = {f["name"] for f in top["factors"]}
    assert {"cvss", "confidence", "known_exploited"} <= names


def test_priority_downgraded_verified_scores_as_possible():
    claimed = F(severity=Severity.CRITICAL, confidence="VERIFIED",
                metadata={})  # no proof -> downgraded by receipt gate
    possible = F(severity=Severity.CRITICAL, confidence="POSSIBLE")
    a, b = score_finding_priority(claimed), score_finding_priority(possible)
    assert a["confidence"] == "POSSIBLE"
    assert a["score"] == b["score"]


def test_priority_signals_epss_chain_exposure_breadth_age():
    base = F(severity=Severity.MEDIUM, title="base")
    boosted = F(severity=Severity.MEDIUM, title="boosted", metadata={
        "epss": 0.9, "exploit_available": True, "exposure": "internet",
        "affected_count": 50, "age_days": 120})
    assert score_finding_priority(boosted)["score"] > \
        score_finding_priority(base)["score"]
    chained = score_finding_priority(base, in_chain=True)
    assert chained["score"] > score_finding_priority(base)["score"]
    assert "attack_chain" in {f["name"] for f in chained["factors"]}


def test_priority_tier_orthogonal_simulated_below_operator():
    sim = F(tier="simulated")
    op = F(tier="operator-confirmed")
    assert score_finding_priority(op)["score"] > \
        score_finding_priority(sim)["score"]


def test_priority_exotic_metadata_never_breaks_or_exceeds_bounds():
    f = F(metadata={"epss": float("nan"), "cvss_score": float("inf"),
                    "affected_count": "lots", "age_days": -5,
                    "kev": "yes", "exposure": {"nested": True}})
    out = score_finding_priority(f)
    assert 0 <= out["score"] <= 100
    assert math.isfinite(out["score"]) and math.isfinite(out["cvss"])
    json.dumps(out, allow_nan=False)


def test_priority_queue_across_lanes_sorted_with_lane_labels():
    report = R([
        ScanResult(scanner_name="headers", findings=[
            F(severity=Severity.LOW, category="headers", title="Missing header")]),
        ScanResult(scanner_name="cloud", findings=[
            verified(severity=Severity.CRITICAL, category="cloud",
                     title="Public bucket", metadata={"kev": True})]),
        ScanResult(scanner_name="vulns", findings=[
            F(severity=Severity.HIGH, title="SQLi likely")]),
    ])
    queue = build_priority_queue(report)
    assert queue["total"] == 3 and queue["truncated"] is False
    titles = [e["title"] for e in queue["entries"]]
    assert titles[0] == "Public bucket" and titles[-1] == "Missing header"
    assert queue["entries"][0]["lane"] == "cloud"
    assert queue["entries"][0]["rank"] == 1
    assert queue["counts_by_band"]["P1"] >= 1
    assert sum(queue["counts_by_band"].values()) == 3


def test_priority_queue_chain_membership_boosts_member():
    member = F(severity=Severity.MEDIUM, title="Chain member")
    loner = F(severity=Severity.MEDIUM, title="Chain member",
              url="https://example.test/y")
    chain = AttackChain(
        name="c", severity=Severity.HIGH,
        steps=[AttackChainStep(description="s", finding=member)])
    queue = build_priority_queue(R([member, loner], attack_chains=[chain]))
    assert queue["entries"][0]["url"].endswith("/x")
    assert queue["entries"][0]["in_attack_chain"] is True
    assert queue["entries"][1]["in_attack_chain"] is False


def test_priority_queue_cap_and_deterministic_ties():
    findings = [F(title=f"T{i:03d}", url=f"https://example.test/{i}")
                for i in range(30)]
    q1 = build_priority_queue(R(findings), limit=10)
    q2 = build_priority_queue(R(list(reversed(findings))), limit=10)
    assert len(q1["entries"]) == 10 and q1["truncated"] is True
    assert q1["total"] == 30
    assert [e["title"] for e in q1["entries"]] == \
        [e["title"] for e in q2["entries"]]


def test_priority_queue_redacts_url_credentials_and_title_secrets():
    f = F(title="Leak password=hunter2secret",
          url="https://user:passw0rd@example.test/x?access_token=tok12345")
    entry = build_priority_queue(R([f]))["entries"][0]
    blob = json.dumps(entry)
    assert "hunter2secret" not in blob
    assert "passw0rd" not in blob and "tok12345" not in blob


# --------------------------------------------------------- executive summary

def test_exec_summary_critical_posture_narrative_and_roadmap():
    report = R([
        ScanResult(scanner_name="vulns", findings=[
            verified(severity=Severity.CRITICAL, title="RCE in upload",
                     metadata={"kev": True}),
            F(severity=Severity.MEDIUM, title="Verbose errors"),
        ]),
        ScanResult(scanner_name="headers", findings=[
            F(severity=Severity.LOW, category="headers",
              title="Missing CSP", confidence="POSSIBLE")]),
    ])
    ex = build_executive_summary(report)
    assert ex["posture"] == "critical"
    assert ex["total_findings"] == 3
    assert ex["counts_by_severity"]["CRITICAL"] == 1
    assert ex["counts_by_lane"] == {"vulns": 2, "headers": 1}
    assert ex["top_risks"][0]["title"] == "RCE in upload"
    assert "RCE in upload" in ex["narrative"]
    assert "1 critical" in ex["narrative"].lower()
    roadmap = {r["band"]: r for r in ex["remediation_roadmap"]}
    assert roadmap["P1"]["count"] >= 1 and roadmap["P1"]["sla_days"] == 7
    assert sum(r["count"] for r in ex["remediation_roadmap"]) == 3


def test_exec_summary_empty_is_not_called_clean_when_coverage_gaps():
    report = R([])
    report.candidate_queue = {"summary": {"incomplete": 2, "total": 5,
                                          "complete": False}}
    ex = build_executive_summary(report)
    assert ex["posture"] == "no-findings"
    assert ex["coverage_complete"] is False
    assert any("incomplete" in c.lower() for c in ex["caveats"])
    assert "secure" not in ex["headline"].lower()


def test_exec_summary_unreachable_is_inconclusive():
    ex = build_executive_summary(R([], unreachable=True))
    assert ex["posture"] == "inconclusive"
    assert ex["coverage_complete"] is False


def test_exec_summary_downgrade_and_anomaly_caveats():
    from app.models import Anomaly
    report = R([F(confidence="VERIFIED", metadata={})],
               anomalies=[Anomaly(kind="http_5xx", url="https://example.test/")])
    ex = build_executive_summary(report)
    assert ex["downgraded_count"] == 1
    assert ex["anomaly_count"] == 1
    assert ex["total_findings"] == 1  # anomaly never counted as a finding
    assert any("downgraded" in c.lower() for c in ex["caveats"])


def test_exec_summary_deterministic():
    report = R([verified(severity=Severity.CRITICAL, title="RCE"),
                F(title="Other")])
    assert build_executive_summary(report) == build_executive_summary(report)


# ------------------------------------------------------------------- trend

def _engagement(new=0, fixed=0, persisting=0, first=False, transitions=None):
    return {"run_id": 3, "previous_run_id": None if first else 2, "diff": {
        "new_findings": [{"title": f"New {i}", "severity": "HIGH",
                          "url": "https://example.test/n"} for i in range(new)],
        "fixed_findings": [{"title": f"Fixed {i}", "severity": "MEDIUM",
                            "url": "https://example.test/f"}
                           for i in range(fixed)],
        "persisting_findings": [{"title": "Old", "severity": "LOW",
                                 "url": "https://example.test/o"}] * persisting,
        "severity_transitions": transitions or [],
        "summary": {"new": new, "fixed": fixed, "persisting": persisting,
                    "first_run": first},
    }}


def test_trend_directions():
    assert build_trend_summary(_engagement(first=True))["direction"] == "first-run"
    assert build_trend_summary(_engagement(new=2, fixed=0))["direction"] == "worsening"
    assert build_trend_summary(_engagement(new=0, fixed=2))["direction"] == "improving"
    assert build_trend_summary(_engagement(new=1, fixed=1))["direction"] == "mixed"
    assert build_trend_summary(_engagement(persisting=1))["direction"] == "stable"
    assert build_trend_summary({})["direction"] == "unknown"
    assert build_trend_summary(None)["available"] is False


def test_trend_escalation_counts_as_worsening():
    t = build_trend_summary(_engagement(
        persisting=1,
        transitions=[{"title": "Old", "from": "LOW", "to": "CRITICAL",
                      "url": "https://example.test/o"}]))
    assert t["direction"] == "worsening"
    assert t["escalated"] == 1 and t["deescalated"] == 0


def test_trend_redacts_and_caps_titles():
    eng = _engagement(new=30)
    eng["diff"]["new_findings"][0]["title"] = "x password=hunter2secret"
    eng["diff"]["new_findings"][0]["url"] = \
        "https://u:p4ss@example.test/?token=tok12345"
    t = build_trend_summary(eng)
    blob = json.dumps(t)
    assert "hunter2secret" not in blob and "p4ss" not in blob
    assert "tok12345" not in blob
    assert len(t["new_findings"]) <= 20 and t["new"] == 30


# ------------------------------------------------------------- integration

def test_json_and_html_carry_exec_priority_trend_strict_and_escaped():
    report = R([verified(
        severity=Severity.CRITICAL,
        title="<script>alert(1)</script> RCE",
        metadata={"kev": True, "epss": float("nan")})],
        engagement=_engagement(new=1, fixed=1),
        settings={"auth_token": "operator-secret-value",
                  "custom_headers": {"Authorization": "Bearer operator-secret"}})
    data = _strict(generate_json_report(report))
    assert data["executive_summary"]["posture"] == "critical"
    assert data["priority_queue"]["entries"][0]["band"] == "P1"
    assert data["trend"]["direction"] == "mixed"
    assert "operator-secret" not in json.dumps(data)
    html = generate_html_report(report)
    assert 'id="priority-queue"' in html and 'id="trend"' in html
    assert "operator-secret" not in html
    # stored-XSS: the payload title must never appear unescaped
    assert "<script>alert(1)</script> RCE" not in html
    assert "&lt;script&gt;" in html


def test_html_exec_summary_shows_narrative_and_top_risk():
    html = generate_html_report(R([
        verified(severity=Severity.CRITICAL, title="RCE in upload",
                 metadata={"kev": True})]))
    assert "RCE in upload" in html
    assert "P1" in html


def test_csv_and_issue_carry_priority():
    f = verified(severity=Severity.CRITICAL, title="=2+5 RCE",
                 metadata={"kev": True})
    rows = list(csv.DictReader(io.StringIO(render_csv([f]))))
    assert rows[0]["priority_band"] == "P1"
    assert float(rows[0]["priority_score"]) >= 75
    assert rows[0]["title"].startswith("'")  # formula injection still inert
    md = render_issue_markdown(f)
    assert "P1" in md and "priority" in md.lower()


# --------------------------------------------------------------- engagement

def _run_dict(findings, url="https://example.test/"):
    return {"url": url, "start_time": "2026-01-01T00:00:00",
            "scans": [{"scanner_name": "vulns", "findings": findings}]}


def _fd(title, severity, confidence="LIKELY"):
    return {"category": "vulns", "title": title, "severity": severity,
            "confidence": confidence, "url": "https://example.test/x",
            "evidence": "e"}


def test_engagement_diff_transitions_ordering_and_trend(tmp_path):
    store = EngagementStore(str(tmp_path / "eng.db"))
    store.record_run(_run_dict([_fd("Alpha", "LOW"), _fd("Beta", "MEDIUM")]))
    store.record_run(_run_dict([_fd("Alpha", "CRITICAL"),
                                _fd("Gamma", "HIGH")]))
    third = store.record_run(_run_dict([_fd("Alpha", "CRITICAL"),
                                        _fd("Gamma", "HIGH"),
                                        _fd("Delta", "LOW")]))
    diff = third["diff"]
    assert [f["title"] for f in diff["new_findings"]] == ["Delta"]
    assert diff["summary"]["new"] == 1

    latest = store.diff_latest("https://example.test/")
    assert latest["diff"]["summary"]["persisting"] == 2

    # second run escalated Alpha LOW -> CRITICAL and fixed Beta
    store2 = EngagementStore(str(tmp_path / "eng2.db"))
    store2.record_run(_run_dict([_fd("Alpha", "LOW"), _fd("Beta", "MEDIUM")]))
    second = store2.record_run(_run_dict([_fd("Alpha", "CRITICAL")]))
    transitions = second["diff"]["severity_transitions"]
    assert transitions and transitions[0]["title"] == "Alpha"
    assert transitions[0]["from"] == "LOW"
    assert transitions[0]["to"] == "CRITICAL"
    assert second["diff"]["summary"]["escalated"] == 1

    trend = store.trend("https://example.test/")
    assert trend["available"] is True
    assert len(trend["runs"]) == 3
    assert trend["runs"][0]["finding_count"] == 2
    assert trend["runs"][-1]["risk_weight"] > trend["runs"][0]["risk_weight"]
    assert trend["direction"] in ("worsening", "mixed")
    assert trend["runs"][-1]["severity_counts"]["CRITICAL"] == 1
    # record_run embeds the trend so reports can render it without the DB
    assert third["trend"]["runs"][-1]["run_id"] == third["run_id"]
