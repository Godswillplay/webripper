"""Wave 18: host_endpoint D4 (corpus discovery + snapshot differential).

Offline, synthetic fleet snapshots / auth-event aggregates only.
Discovery is corpus-seeded: it finds relationships inside supplied
fleet/device/policy snapshots and auth events, never scans a
network or directory.  Provided data never earns VERIFIED.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace


def _ids(findings):
    return {f.metadata.get("check_id") for f in findings}


def _device(host, **over):
    device = {
        "hostname": host, "serial": f"SN-{host}",
        "os": "Windows 11", "role": "workstation",
        "environment": "standard", "segment": "office",
        "owner": "endpoint-team", "owner_status": "active",
        "managed": True, "status": "active", "policy_id": "base",
        "edr": {"present": True, "status": "healthy",
                "last_seen_days": 0, "tamper_protection": True},
        "edr_exclusions": [r"C:\Apps\cache\scan.tmp"],
        "local_admins": [{"name": f"adm-{host}",
                          "last_logon_days": 2,
                          "credential_fingerprint": f"fp-{host}"}],
        "kev_missing": [], "patch_age_days": 4,
        "posture": {
            "firewall_enabled": True,
            "firewall_default_inbound": "block",
            "disk_encryption": True, "secure_boot": True,
            "sip": True, "hvci": True, "lsass_ppl": True,
            "credential_guard": True, "wdigest_plaintext": False,
            "smbv1": False, "audit_logging": True,
        },
        "exposed_services": [{"name": "ssh", "exposure": "vpn",
                              "port": 22}],
        "services": [{"name": "agent-svc", "run_as": "LocalSystem",
                      "binary_path": r"C:\Agent\svc.exe",
                      "binary_writable_by": "Administrators"}],
    }
    device.update(over)
    return device


def _fleet(name="alpha-fleet", **over):
    fleet = {
        "fleet": name,
        "policies": [{"id": "base"}, {"id": "server-base"}],
        "settings": {
            "screen_lock_timeout_minutes": 5,
            "usb_storage_allowed": False,
            "auto_update_enabled": True,
            "password_min_length": 15,
            "device_compliance_required": True,
        },
        "devices": [
            _device("alpha-dc", os="Windows Server 2022",
                    role="domain_controller", environment="prod",
                    segment="server", policy_id="server-base",
                    local_admins=[
                        {"name": "breakglass", "break_glass": True,
                         "last_logon_days": 400},
                        {"name": "dc-admin", "last_logon_days": 1},
                        {"name": "retired-admin",
                         "status": "disabled",
                         "last_logon_days": 90}]),
            _device("alpha-srv-1", os="Windows Server 2022",
                    role="server", environment="prod",
                    segment="server", policy_id="server-base"),
            _device("alpha-srv-2", os="Ubuntu 24.04", role="server",
                    environment="prod", segment="server",
                    policy_id="server-base"),
            _device("alpha-srv-3", os="Windows Server 2022",
                    role="server", environment="prod",
                    segment="server", policy_id="server-base"),
            _device("alpha-ws-1"),
            _device("alpha-ws-2"),
            _device("alpha-lab", environment="lab", segment="lab"),
        ],
    }
    fleet.update(over)
    return fleet


def _by_host(fleet, host):
    return next(d for d in fleet["devices"] if d["hostname"] == host)


def _bad_corpus():
    fleet = _fleet()
    dc = _by_host(fleet, "alpha-dc")
    dc["edr"] = {"present": False}
    dc["posture"]["credential_guard"] = False
    dc["patch_age_days"] = 120
    dc["local_admins"].append(
        {"name": "forgotten-admin", "never_used": True})
    dc["laps_fingerprint"] = "sharedsecretfp" + "12" * 20
    srv = _by_host(fleet, "alpha-srv-1")
    srv["edr"] = {"present": True, "status": "offline",
                  "last_seen_days": 30, "tamper_protection": True}
    srv["firewall_rules"] = [
        {"action": "allow", "direction": "inbound",
         "source": "any", "port": "all"}]
    srv["exposed_services"] = [
        {"name": "winrm", "exposure": "public", "port": 5986},
        {"name": "ftp", "exposure": "lan", "port": 21}]
    srv["posture"].update({"disk_encryption": False,
                           "hvci": False, "audit_logging": False})
    srv["edr_exclusions"] = ["*.exe"]
    srv["services"] = [
        {"name": "agent-svc", "run_as": "SYSTEM",
         "binary_path": r"C:\Program Files\Agent App\svc.exe",
         "binary_writable_by": "Administrators"}]
    _by_host(fleet, "alpha-lab")["laps_fingerprint"] = \
        "sharedsecretfp" + "12" * 20
    fleet["devices"] += [
        _device("alpha-byod", managed=False, segment="restricted",
                policy_id=""),
        _device("alpha-old", os="macOS 12", policy_id=""),
        _device("alpha-leaver", owner_status="leaver", policy_id=""),
        _device("alpha-orphan", os="Windows Server 2022",
                role="server", environment="prod", segment="server",
                owner="", policy_id=""),
        _device("alpha-dup-1", serial="SN-SAME", policy_id=""),
        _device("alpha-dup-2", serial="SN-SAME", policy_id=""),
    ]
    events = [
        {"hostname": "alpha-shadow", "account": "eve",
         "result": "success", "count": 1},
        {"hostname": "alpha-ws-1", "account": "gone.user",
         "account_status": "terminated", "result": "success"},
        {"hostname": "alpha-ws-1", "account": "roamer",
         "site": "hq", "result": "success", "minutes_ago": 50},
        {"hostname": "alpha-ws-2", "account": "roamer",
         "site": "branch", "result": "success", "minutes_ago": 45},
    ]
    return [fleet], events


_DISCOVERY = {
    "edr_absent_critical_host",
    "edr_unhealthy_or_stale_critical_host",
    "unmanaged_device_sensitive_segment",
    "eol_os_active_host",
    "critical_host_kev_or_patch_stale",
    "local_admin_credential_shared_across_hosts",
    "local_admin_credential_shared_prod_nonprod",
    "dormant_local_admin_critical_host",
    "terminated_owner_active_device",
    "orphaned_critical_host",
    "duplicate_device_identity",
    "policy_drift_outlier",
    "broad_edr_exclusion_critical_or_fleetwide",
    "firewall_any_inbound_critical_host",
    "remote_access_internet_exposed_critical_host",
    "cleartext_management_protocol_exposed",
    "disk_encryption_off_sensitive_host",
    "platform_protection_disabled_critical_host",
    "credential_protection_off_tier0_host",
    "audit_logging_absent_critical_host",
    "privileged_service_writable_binary",
    "auth_event_unknown_host_success",
    "auth_event_disabled_account_success",
    "auth_event_impossible_site_travel",
}


def test_discovery_corpus_all_checks():
    from app.host_endpoint import discover_host_corpus
    corpus, events = _bad_corpus()
    findings, inventory = discover_host_corpus(corpus, events=events)
    assert _ids(findings) == {
        f"host_endpoint.discovery.{name}" for name in _DISCOVERY}
    assert inventory["corpus_seeded_offline"] is True
    assert inventory["devices"] == 13
    for f in findings:
        assert f.confidence != "VERIFIED"
        assert f.tier in ("observed", "simulated")
        assert f.metadata["cwe"].startswith("CWE-")
        assert f.remediation
        # Fingerprints are shown truncated, never in full.
        assert "sharedsecretfp" + "12" * 20 not in (
            f.evidence + f.title + f.description)
    privesc = [f for f in findings if f.metadata["check_id"].endswith(
        "privileged_service_writable_binary")]
    assert privesc and privesc[0].tier == "simulated"


def test_discovery_clean_corpus_silent():
    from app.host_endpoint import discover_host_corpus
    findings, _ = discover_host_corpus(
        [_fleet()],
        events=[{"hostname": "alpha-ws-1", "account": "alice",
                 "result": "success", "minutes_ago": 5}])
    assert findings == []


def test_discovery_traps_silent():
    from app.host_endpoint import discover_host_corpus
    fleet = _fleet()
    fleet["devices"] += [
        _device("alpha-quarantine", os="Windows 7",
                status="quarantined", policy_id=""),
        _device("alpha-byod-office", managed=False, policy_id=""),
        _device("alpha-desktop", policy_id="",
                posture={"disk_encryption": False}),
        _device("alpha-excl-1", policy_id="",
                edr_exclusions=["C:\\"]),
        _device("alpha-excl-2", policy_id="",
                edr_exclusions=["C:\\"]),
        _device("alpha-gw", os="Windows Server 2022", role="server",
                environment="prod", segment="server", policy_id="",
                exposed_services=[{"name": "rdp",
                                   "exposure": "gateway",
                                   "port": 3389}]),
    ]
    findings, _ = discover_host_corpus(
        [fleet],
        events=[
            {"hostname": "alpha-shadow", "account": "eve",
             "result": "denied"},
            {"hostname": "system-scanner-1", "account": "svc",
             "result": "success"},
            {"hostname": "alpha-ws-1", "account": "alice",
             "site": "hq", "result": "success",
             "minutes_ago": 5000},
            {"hostname": "alpha-ws-2", "account": "alice",
             "site": "branch", "result": "success",
             "minutes_ago": 5},
        ])
    assert findings == [], _ids(findings)
    # Partial export: missing fields invent no absence findings.
    findings, _ = discover_host_corpus([{
        "fleet": "partial",
        "devices": [{"hostname": "p-srv", "os": "Windows Server 2022",
                     "role": "server"}]}])
    assert findings == []


def _diff_pair():
    baseline = {"fleets": [_fleet()],
                "auth_events": [
                    {"hostname": "alpha-ws-1", "account": "alice",
                     "result": "success"}]}
    current = copy.deepcopy(baseline)
    fleet = current["fleets"][0]
    dc = _by_host(fleet, "alpha-dc")
    dc["local_admins"].append({"name": "temp-admin",
                               "last_logon_days": 0})
    for admin in dc["local_admins"]:
        if admin["name"] == "retired-admin":
            admin["status"] = "active"
    dc["kev_missing"] = ["CVE-2025-9999"]
    dc["laps_fingerprint"] = "newsharedfp" + "34" * 20
    srv = _by_host(fleet, "alpha-srv-1")
    srv["edr"]["present"] = False
    srv["posture"].update({
        "firewall_default_inbound": "allow",
        "disk_encryption": False, "wdigest_plaintext": True,
        "audit_logging": False, "secure_boot": False})
    srv["exposed_services"] += [
        {"name": "rdp", "exposure": "internet", "port": 3389},
        {"name": "telnet", "exposure": "lan", "port": 23}]
    srv["edr_exclusions"] = ["/"]
    srv["services"].append(
        {"name": "helper", "run_as": "root",
         "binary_path": "/opt/helper/run.sh",
         "target_writable_by": "world-writable"})
    fleet["settings"].update({
        "usb_storage_allowed": True,
        "device_compliance_required": False})
    _by_host(fleet, "alpha-ws-1")["owner"] = "endpoint-team"
    _by_host(fleet, "alpha-srv-2")["managed"] = False
    _by_host(fleet, "alpha-ws-2")["os"] = "Ubuntu 18.04"
    _by_host(fleet, "alpha-lab")["laps_fingerprint"] = \
        "newsharedfp" + "34" * 20
    current["auth_events"].append(
        {"hostname": "alpha-shadow", "account": "eve",
         "result": "success"})
    return baseline, current


_DIFF = {
    "new_local_admin_critical_host",
    "disabled_account_reenabled",
    "edr_removed_or_tamper_disabled",
    "firewall_weakened",
    "disk_encryption_disabled",
    "credential_protection_weakened",
    "remote_access_newly_exposed",
    "cleartext_or_smbv1_enabled",
    "new_kev_missing_critical_host",
    "broad_exclusion_added",
    "audit_logging_disabled",
    "platform_protection_disabled",
    "fleet_policy_weakened",
    "new_shared_local_admin_credential",
    "device_became_unmanaged_or_ownerless",
    "privileged_service_path_added",
    "eol_os_newly_active",
    "new_shadow_host_event",
}


def test_differential_regressions_all_checks():
    from app.host_endpoint import analyze_host_differential
    baseline, current = _diff_pair()
    findings, summary = analyze_host_differential(baseline, current)
    assert _ids(findings) == {
        f"host_endpoint.diff.{name}" for name in _DIFF}
    assert summary["corpus_seeded_offline"] is True
    assert all(f.confidence != "VERIFIED" for f in findings)


def test_differential_twins_silent():
    from app.host_endpoint import analyze_host_differential
    baseline, current = _diff_pair()
    assert analyze_host_differential(baseline, baseline)[0] == []
    # Improvement direction is silent.
    assert analyze_host_differential(current, baseline)[0] == []
    # Benign growth: new fleet + new clean workstation.
    grown = copy.deepcopy(baseline)
    grown["fleets"][0]["devices"].append(_device("alpha-ws-new"))
    grown["fleets"].append(_fleet(
        "beta-fleet", devices=[_device("beta-ws-1")]))
    assert analyze_host_differential(baseline, grown)[0] == []


def test_bundle_analyze_and_paths(tmp_path):
    from app.host_endpoint import (
        HostEndpointScanner, analyze_host_endpoint,
        analyze_host_endpoint_paths)
    corpus, events = _bad_corpus()
    bundle = {"fleet_corpus": corpus, "auth_events": events,
              "note": "PermitRootLogin yes"}
    result = analyze_host_endpoint(bundle)
    ids = _ids(result.findings)
    assert "host_endpoint.discovery.eol_os_active_host" in ids
    assert "host_endpoint.sshd_root_login" in ids
    assert result.discovery["devices"] == 13
    assert result.to_dict()["discovery"]["findings"] >= 24
    assert result.to_scan_result().metadata["discovery"]

    baseline, current = _diff_pair()
    result = analyze_host_endpoint(
        {"baseline_snapshot": baseline,
         "current_snapshot": current})
    assert _ids(result.findings) == {
        f"host_endpoint.diff.{name}" for name in _DIFF}
    assert result.differential["findings"] == len(_DIFF)

    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    via_paths = analyze_host_endpoint_paths([str(path)])
    assert "host_endpoint.discovery.eol_os_active_host" in \
        _ids(via_paths.findings)
    scanner = HostEndpointScanner(
        None, SimpleNamespace(host_endpoint_paths=[str(path)]))
    scan = scanner.scan()
    assert scan.metadata["discovery"]["devices"] == 13
    # JSON-string bundle form also routes to discovery.
    via_text = analyze_host_endpoint(json.dumps(
        {"fleets": corpus, "auth_events": events}))
    assert "host_endpoint.discovery.eol_os_active_host" in \
        _ids(via_text.findings)


def test_catalog_and_depth_parity():
    from app.check_catalog import list_checks
    from app.host_endpoint_diff import CHECK_IDS
    from app.lane_depth import LANE_DEPTH
    ids = {c.id for c in list_checks("host_endpoint")}
    assert set(CHECK_IDS) <= ids
    assert len(CHECK_IDS) == 42
    entry = LANE_DEPTH["host_endpoint"]
    assert entry.rating == "D4"
    assert entry.gt_planted == 104
    assert entry.gt_traps == 9
    assert {"discovery", "differential", "intel"} <= set(
        entry.features)


def test_malformed_no_crash():
    from app.host_endpoint import (
        analyze_host_differential, analyze_host_endpoint,
        discover_host_corpus)
    deep = current = {}
    for _ in range(200):
        current["a"] = {}
        current = current["a"]
    for corpus in (None, 42, "text", [], [None, {"devices": "x"}],
                   {"fleets": [{"devices": [None, {"hostname": 1}]}]},
                   deep):
        findings, inventory = discover_host_corpus(corpus)
        assert isinstance(findings, list)
        assert isinstance(inventory, dict)
    assert analyze_host_differential(None, None)[0] == []
    result = analyze_host_endpoint(
        {"fleet_corpus": deep, "auth_events": [None, {"x": 1}]})
    assert result.findings is not None
