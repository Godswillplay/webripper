"""Universal toolkit: tiers, red-team lanes, simulation, network posture."""
import json

import pytest

from app.approvals import ApprovalGate, classify_action
from app.models import Finding, ReconReport, RipperSettings, Severity
from app.report import build_findings_summary, generate_html_report, generate_json_report
from app.universal import (
    BeaconSimulator, KillSwitch, KillSwitchEngaged, UniversalContext,
    analyze_network_data, analyze_post_exploitation, evaluate_beacon_detection,
    evasion_variants, lateral_movement_paths, probe_local_ports,
    run_c2_simulation, run_evasion_testing, run_universal_lanes,
)
from app.validation.receipt import enforce_receipt_gate


def redteam_ctx(**kw):
    return UniversalContext(mode="redteam", redteam=True, authorized=True, **kw)


# --- tiers: proof is a feature, not a limiter ---

def test_tier_derivation_and_explicit():
    assert Finding(Severity.HIGH, "x", "t", "d",
                   confidence="VERIFIED").tier == "proof-gated"
    assert Finding(Severity.HIGH, "x", "t", "d").tier == "observed"
    f = Finding(Severity.HIGH, "x", "t", "d", confidence="VERIFIED",
                tier="simulated")
    assert f.tier == "simulated"
    assert f.to_dict()["tier"] == "simulated"


def test_proof_gate_only_applies_to_proof_gated():
    gated = Finding(Severity.HIGH, "x", "t", "d", confidence="VERIFIED")
    conf, reason, _ = enforce_receipt_gate(gated)
    assert conf == "POSSIBLE" and reason == "missing_proof"
    for tier in ("simulated", "observed", "operator-confirmed"):
        f = Finding(Severity.HIGH, "x", "t", "d", confidence="VERIFIED",
                    tier=tier)
        conf, reason, _ = enforce_receipt_gate(f)
        assert conf == "VERIFIED" and reason is None and f.confidence == "VERIFIED"


def test_report_summary_counts_tiers():
    findings = [
        Finding(Severity.HIGH, "x", "a", "d", tier="simulated",
                confidence="LIKELY"),
        Finding(Severity.LOW, "x", "b", "d", tier="operator-confirmed"),
        Finding(Severity.LOW, "x", "c", "d"),
    ]
    summary = build_findings_summary(findings)
    assert summary["counts_by_tier"]["simulated"] == 1
    assert summary["counts_by_tier"]["operator-confirmed"] == 1
    assert summary["counts_by_tier"]["observed"] == 1


# --- safety rails ---

def test_redteam_requires_optin_and_authorized():
    with pytest.raises(PermissionError):
        analyze_post_exploitation(UniversalContext(mode="audit"))
    with pytest.raises(PermissionError):
        analyze_post_exploitation(
            UniversalContext(mode="redteam", redteam=True, authorized=False))


def test_approval_gate_and_kill_switch():
    gate = ApprovalGate("state-changing=deny")
    ctx = redteam_ctx(approval_gate=gate)
    with pytest.raises(PermissionError):
        analyze_post_exploitation(ctx)
    assert ctx.audit.entries and ctx.audit.entries[-1]["decision"] == "denied"
    ctx2 = redteam_ctx(kill_switch=KillSwitch(engaged=True))
    with pytest.raises(KillSwitchEngaged):
        analyze_post_exploitation(ctx2)
    assert classify_action("evasion_testing") == "state-changing"
    assert classify_action("network_posture") == "passive"


def test_scope_check():
    ctx = redteam_ctx(scope=["example.com"])
    assert ctx.in_scope("https://app.example.com/x")
    assert not ctx.in_scope("https://evil.test/x")


# --- post-exploitation simulation ---

def test_post_exploitation_snapshot(tmp_path):
    (tmp_path / ".bashrc").write_text("export X=1\n")
    (tmp_path / "app.conf").write_text(
        "password = hunter2secret\nNOPASSWD: ALL\nmode 777\n")
    (tmp_path / "id_rsa").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
    ctx = redteam_ctx()
    result = analyze_post_exploitation(
        ctx, snapshot_dir=str(tmp_path),
        access_context={"hosts": [{"name": "ws1", "user": "alice",
                                   "privilege": "user"},
                                  {"name": "dc1", "privilege": "admin"}]},
        network_graph={
            "nodes": {"ws1": {"entry": True}, "srv": {},
                      "dc1": {"high_value": True}},
            "edges": [["ws1", "srv"], ["srv", "dc1"]]})
    titles = [f.title for f in result.findings]
    assert any("Persistence location" in t for t in titles)
    assert any("Passwordless sudo" in t for t in titles)
    assert any("Credential material" in t for t in titles)
    assert any("Lateral-movement path" in t for t in titles)
    assert any("inventory" in t for t in titles)
    blob = json.dumps(result.to_dict(), default=str)
    assert "hunter2secret" not in blob
    assert {f.tier for f in result.findings} <= {"observed", "simulated"}
    assert ctx.audit.entries


def test_lateral_paths_bfs():
    graph = {"entries": ["a"], "targets": ["d"],
             "edges": [{"from": "a", "to": "b"}, {"from": "b", "to": "d"},
                       {"from": "a", "to": "c"}]}
    assert lateral_movement_paths(graph) == [["a", "b", "d"]]


# --- C2 simulation ---

def test_beacon_loopback_only_and_detection():
    with pytest.raises(PermissionError):
        BeaconSimulator(host="8.8.8.8").run()
    ctx = redteam_ctx()
    result = run_c2_simulation(ctx, logs=["nothing relevant"], count=4,
                               interval=0.01)
    assert result.metadata["beacon"]["received"] == 4
    assert result.metadata["detection"]["verdict"] == "would-not-detect"
    assert all(f.tier == "simulated" for f in result.findings)
    detected = evaluate_beacon_detection(
        result.metadata["beacon"]["events"],
        ["alert: beacon to /beacon observed"])
    assert detected["detected"] is True


# --- evasion ---

def test_evasion_variants_and_filter_rates():
    variants = evasion_variants("a b")
    names = {v["name"] for v in variants}
    assert {"plain", "url-encode", "double-url-encode", "base64"} <= names
    ctx = redteam_ctx()
    result = run_evasion_testing(
        ctx, payload="probe payload",
        filter_fn=lambda v: "probe" in v and " " in v)
    assert 0 < result.metadata["pass_rate"] < 1
    assert result.findings[0].tier == "simulated"


def test_evasion_scope_refusal():
    ctx = redteam_ctx(scope=["example.com"])
    with pytest.raises(PermissionError):
        run_evasion_testing(ctx, target_url="http://evil.test/")


# --- network lane ---

def test_network_posture():
    ctx = UniversalContext(mode="audit")
    result = analyze_network_data(ctx, {"hosts": [{
        "host": "dc1",
        "ports": [{"port": 445, "service": "smb", "banner": "Samba"},
                  {"port": 23, "service": "telnet", "state": "open"},
                  {"port": 22, "state": "closed"}],
        "smb": {"signing_required": False, "dialect": "SMBv1",
                "null_session": True},
        "ldap": {"anonymous_bind": True, "signing_required": False},
        "kerberos": {"preauth_disabled_accounts": ["svc_old"],
                     "rc4_enabled": True, "spn_accounts": ["svc_sql"]},
    }]})
    titles = " | ".join(f.title for f in result.findings)
    for needle in ("SMB signing", "SMBv1", "null session", "anonymous bind",
                   "pre-auth disabled", "RC4", "Telnet"):
        assert needle in titles
    assert all(f.tier == "observed" for f in result.findings)


def test_probe_local_ports_bounds():
    ctx = redteam_ctx()
    with pytest.raises(ValueError):
        probe_local_ports(ctx, "127.0.0.1", list(range(300)))
    with pytest.raises(PermissionError):
        probe_local_ports(ctx, "8.8.8.8", [53])
    out = probe_local_ports(ctx, "127.0.0.1", [9])
    assert out["hosts"][0]["host"] == "127.0.0.1"


# --- orchestration + report sections ---

def test_run_universal_lanes_modes(tmp_path):
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / ".zshrc").write_text("x\n")
    inp = tmp_path / "input.json"
    inp.write_text(json.dumps({
        "access_context": {"hosts": [{"name": "ws1"}]},
        "network": {"hosts": [{"host": "h1", "ports": [2375]}]},
        "logs": [],
    }))
    settings = RipperSettings(mode="redteam", redteam=True, authorized=True,
                              snapshot_dir=str(snap),
                              universal_input_file=str(inp),
                              beacon_count=3, beacon_interval=0.01)
    out = run_universal_lanes(settings)
    assert out["mode"] == "redteam" and not out["denied"]
    names = {r.scanner_name for r in out["scan_results"]}
    assert {"redteam_post_exploitation", "c2_simulation",
            "evasion_testing", "network_posture"} <= names
    assert out["audit_log"]["count"] >= 4
    assert out["tiers"]["simulated"] >= 1

    # scanner mode with nothing enabled is a no-op
    assert run_universal_lanes(RipperSettings()) == {}

    # redteam without authorized: lanes denied, recorded, no crash
    settings2 = RipperSettings(mode="redteam", redteam=True, authorized=False)
    out2 = run_universal_lanes(settings2)
    assert out2["denied"]


def test_report_universal_section():
    report = ReconReport(url="http://127.0.0.1", mode="simulate")
    report.universal = {
        "mode": "simulate", "tiers": {"simulated": 2}, "denied": [],
        "audit_log": {"entries": [{
            "at": "2026-01-01", "action": "c2_beacon_simulation",
            "mode": "simulate", "decision": "approved",
            "decider": "operator", "detail": "3 beacons"}], "count": 1}}
    html = generate_html_report(report)
    assert 'id="universal"' in html and "c2_beacon_simulation" in html
    data = json.loads(generate_json_report(report))
    assert data["mode"] == "simulate"
    assert data["universal"]["tiers"]["simulated"] == 2
