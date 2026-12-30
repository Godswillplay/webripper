"""Wave-1 host_endpoint lane: planted GT, clean control, traps, contract."""
from types import SimpleNamespace

import pytest

from app.host_endpoint import (
    HostEndpointScanner,
    analyze_host_endpoint,
    analyze_host_endpoint_paths,
)
from app.models import Severity

MEDIUM_PLUS = {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}


def ids(data):
    return {f.metadata.get("check_id") for f in analyze_host_endpoint(data).findings}


# Each case: (expected check_id, provided export fragment). Local fixtures only.
PLANTED = [
    ("host_endpoint.lsass_ppl_disabled",
     "LSASS RunAsPPL = 0\nCredential Guard = enabled"),
    ("host_endpoint.credential_guard_disabled",
     "CredentialGuard LsaCfgFlags = 0"),
    ("host_endpoint.wdigest_plaintext_credentials",
     r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest UseLogonCredential = 1"),
    ("host_endpoint.cached_logons_high",
     'CachedLogonsCount = "10"'),
    ("host_endpoint.sam_restrictions_weak",
     "RestrictRemoteSAM = (empty)  # remote SAM access unrestricted"),
    ("host_endpoint.asr_rules_disabled",
     "Attack Surface Reduction rules = disabled"),
    ("host_endpoint.asr_audit_only",
     "ASR rules mode = audit-only (all 16 rules)"),
    ("host_endpoint.firewall_disabled",
     "Windows Firewall profile Domain state = OFF"),
    ("host_endpoint.firewall_default_allow",
     "firewall default inbound policy = allow"),
    ("host_endpoint.firewall_inbound_any",
     "firewall rule: allow inbound any protocol from 0.0.0.0/0 to any port"),
    ("host_endpoint.smbv1_enabled",
     "EnableSMB1Protocol = True"),
    ("host_endpoint.smb_signing_not_required",
     "RequireSecuritySignature = False  # SMB signing not required"),
    ("host_endpoint.rdp_exposed",
     "RDP enabled, fDenyTSConnections = 0, reachable from 0.0.0.0/0"),
    ("host_endpoint.rdp_nla_disabled",
     "RDP UserAuthentication = 0  # Network Level Authentication disabled"),
    ("host_endpoint.winrm_http_listener",
     "WinRM listener Transport = HTTP port 5985"),
    ("host_endpoint.winrm_unencrypted_traffic",
     "WinRM AllowUnencryptedTraffic = true"),
    ("host_endpoint.patch_stale_kev",
     "kev_missing_cves = CVE-2024-0001, CVE-2024-0002\ndays_since_last_patch = 120"),
    ("host_endpoint.local_admins_excess",
     {"local_admins": [f"user{i}" for i in range(9)]}),
    ("host_endpoint.local_admin_stale",
     "stale local admin: bob last_logon_days = 400"),
    ("host_endpoint.unquoted_service_path",
     r"service VendorSvc ImagePath = C:\Program Files\Vendor App\svc.exe (unquoted)"),
    ("host_endpoint.writable_service_binary_privileged",
     {"services": [{"name": "VendorSvc", "run_as": "LocalSystem",
                     "binary_path": r"C:\Vendor\svc.exe",
                     "binary_writable_by": "BUILTIN\\Users"}]}),
    ("host_endpoint.writable_scheduled_task_target",
     {"scheduled_tasks": [{"name": "Nightly", "run_as": "SYSTEM",
                            "target": r"C:\Scripts\nightly.ps1",
                            "target_writable_by": "Everyone"}]}),
    ("host_endpoint.writable_cron_target",
     "cron job root: /opt/scripts/backup.sh permissions 777 world-writable"),
    ("host_endpoint.sudo_nopasswd_all",
     "deploy ALL=(ALL) NOPASSWD: ALL"),
    ("host_endpoint.sudo_writable_path",
     'Defaults secure_path="/usr/local/sbin:/tmp:/usr/bin"'),
    ("host_endpoint.sshd_root_login",
     "PermitRootLogin yes"),
    ("host_endpoint.sshd_password_auth",
     "PasswordAuthentication yes"),
    ("host_endpoint.sshd_tcp_forwarding",
     "AllowTcpForwarding yes"),
    ("host_endpoint.sshd_agent_forwarding",
     "AllowAgentForwarding yes"),
    ("host_endpoint.sysctl_kptr_restrict",
     "kernel.kptr_restrict = 0"),
    ("host_endpoint.sysctl_dmesg_restrict",
     "kernel.dmesg_restrict = 0"),
    ("host_endpoint.sysctl_unprivileged_bpf",
     "kernel.unprivileged_bpf_disabled = 0"),
    ("host_endpoint.sysctl_unprivileged_userns",
     "kernel.unprivileged_userns_clone = 1"),
    ("host_endpoint.sysctl_ip_forward",
     "host role = workstation\nnet.ipv4.ip_forward = 1"),
    ("host_endpoint.kernel_lockdown_off",
     "kernel lockdown mode = none"),
    ("host_endpoint.module_signing_off",
     "module.sig_enforce = 0"),
    ("host_endpoint.auditd_absent",
     "auditd service status = inactive (not installed)"),
    ("host_endpoint.auditd_rules_gaps",
     "auditctl -l: No rules"),
    ("host_endpoint.macos_sip_disabled",
     "System Integrity Protection status: disabled."),
    ("host_endpoint.macos_gatekeeper_disabled",
     "spctl: assessments disabled  # Gatekeeper off"),
    ("host_endpoint.macos_tcc_broad_grants",
     "TCC Full Disk Access granted to all applications"),
    ("host_endpoint.edr_tamper_protection_off",
     "Defender tamper protection = disabled"),
    ("host_endpoint.edr_sensor_unhealthy",
     "CrowdStrike sensor status = unhealthy"),
    ("host_endpoint.edr_sensor_stale",
     "EDR sensor last_seen_days = 21"),
    ("host_endpoint.edr_broad_exclusions",
     {"edr_exclusions": [{"path": "C:\\", "type": "path"}]}),
    ("host_endpoint.edr_absent_fleet",
     {"fleet_export": True, "source_system": "Intune device inventory",
      "devices": [{"hostname": "ws-01", "os": "Windows 11"},
                  {"hostname": "ws-02", "os": "Windows 11"},
                  {"hostname": "ws-03", "os": "macOS 14"}]}),
    ("host_endpoint.systemd_exposure_high",
     "systemd-analyze security vendor.service exposure level UNSAFE 9.6"),
]


@pytest.mark.parametrize("check_id,data", PLANTED,
                         ids=[c for c, _ in PLANTED])
def test_planted(check_id, data):
    result = analyze_host_endpoint(data, source="fixture")
    assert check_id in ids(data), (
        check_id, sorted(x for x in ids(data) if x))
    for f in result.findings:
        assert f.confidence != "VERIFIED"
        assert f.tier in ("observed", "simulated")
        assert f.metadata["check_id"].startswith("host_endpoint.")
        assert f.metadata["kind"]
        assert f.metadata["cwe"].startswith("CWE-")
        assert f.remediation


def test_planted_count_at_least_30():
    assert len({c for c, _ in PLANTED}) >= 30


CLEAN = """
Windows host CIS-like baseline export
LSASS RunAsPPL = 1
Credential Guard LsaCfgFlags = 1
WDigest UseLogonCredential = 0
CachedLogonsCount = 1
RestrictRemoteSAM = O:BAG:BAD:(A;;RC;;;BA)
Attack Surface Reduction rules mode = block
Windows Firewall profile Domain state = ON
firewall default inbound policy = block
firewall rule: allow inbound tcp 443 from 10.0.0.0/8
EnableSMB1Protocol = False
RequireSecuritySignature = True
RDP fDenyTSConnections = 1
RDP UserAuthentication = 1
WinRM listener Transport = HTTPS port 5986
WinRM AllowUnencryptedTraffic = false
days_since_last_patch = 6
kev_missing_cves = none
local_admin_count = 2
service VendorSvc ImagePath = "C:\\Program Files\\Vendor App\\svc.exe"
PermitRootLogin prohibit-password
PasswordAuthentication no
AllowTcpForwarding no
AllowAgentForwarding no
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
kernel.unprivileged_userns_clone = 0
net.ipv4.ip_forward = 0
kernel lockdown mode = confidentiality
module.sig_enforce = 1
auditd service status = active
audit rules: -w /etc/passwd -p wa -k identity; -a always,exit -S execve -k exec
System Integrity Protection status: enabled.
Gatekeeper assessments enabled
TCC Full Disk Access granted to: com.vendor.backup (documented, ticket SEC-1)
Defender tamper protection = enabled
EDR sensor status = healthy
EDR sensor last_seen_days = 0
EDR exclusion path = C:\\Vendor\\cache\\specific.tmp documented ticket SEC-2 expires 2027-01-01
sudo: deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart vendor
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
systemd-analyze security vendor.service exposure level OK 2.1
"""


def test_clean_control_no_non_info():
    result = analyze_host_endpoint(CLEAN)
    bad = [f for f in result.findings if f.severity != Severity.INFO]
    assert bad == [], [(f.metadata.get("check_id"), f.evidence) for f in bad]


TRAPS = [
    # scoped + documented EDR exclusion
    {"edr_exclusions": [{"path": r"C:\Vendor\cache\scan.tmp",
                          "justification": "vendor false positive",
                          "ticket": "SEC-42", "expires": "2027-01-01"}]},
    # scoped sudo, single command, not ALL
    "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart vendor",
    # sshd hardened forms that merely mention the keywords
    "PermitRootLogin prohibit-password\nPasswordAuthentication no\n"
    "AllowTcpForwarding no\nAllowAgentForwarding no",
    # firewall allow scoped to management subnet + one port
    "firewall rule: allow inbound tcp 3389 from 10.10.0.0/24 (corp VPN only)",
    # writable binary but unprivileged, disabled service
    {"services": [{"name": "Helper", "run_as": "NT SERVICE\\Helper",
                    "state": "disabled",
                    "binary_path": r"C:\Vendor\helper.exe",
                    "binary_writable_by": "BUILTIN\\Users"}]},
    # unquoted path without spaces is not exploitable that way
    r"service VendorSvc ImagePath = C:\Vendor\svc.exe",
    # ip_forward on a designated router
    "host role = router (designated gateway)\nnet.ipv4.ip_forward = 1",
    # negated mentions
    "SMBv1 disabled\nWDigest plaintext credentials disabled\n"
    "RDP disabled\nWinRM disabled",
    # ASR block mode, one documented audit exception
    "ASR rules mode = block (15 block, 1 audit-only documented ticket SEC-9)",
    # two break-glass local admins, documented
    "local_admin_count = 2 (break-glass, documented)",
]


@pytest.mark.parametrize("data", TRAPS)
def test_traps_no_medium_plus(data):
    result = analyze_host_endpoint(data)
    bad = [f for f in result.findings if f.severity in MEDIUM_PLUS]
    assert bad == [], [(f.metadata.get("check_id"), f.evidence) for f in bad]


def test_privesc_paths_simulated_others_observed():
    priv = analyze_host_endpoint(
        {"services": [{"name": "S", "run_as": "LocalSystem",
                        "binary_writable_by": "Everyone"}]})
    f = [x for x in priv.findings
         if x.metadata["check_id"].endswith("writable_service_binary_privileged")]
    assert f and f[0].tier == "simulated"
    obs = analyze_host_endpoint("PermitRootLogin yes")
    assert obs.findings and all(x.tier == "observed" for x in obs.findings)


def test_absence_only_possible_on_recognisable_export():
    fleet = analyze_host_endpoint(
        {"fleet_export": True, "devices": [{"hostname": "a"}, {"hostname": "b"}]})
    absent = [f for f in fleet.findings
              if f.metadata["check_id"] == "host_endpoint.edr_absent_fleet"]
    assert absent and absent[0].confidence == "POSSIBLE"
    # A random fragment is not a fleet export: no absence finding.
    assert "host_endpoint.edr_absent_fleet" not in ids("hostname = ws-01")
    assert "host_endpoint.auditd_absent" not in ids("hostname = ws-01")


def test_malformed_no_crash():
    for data in [None, 42, b"\x00\xff", "{not json", "", [],
                 {"a": {"b": {"c": [1, None, {"d": "x" * 50000}]}}},
                 "x" * 200000]:
        result = analyze_host_endpoint(data)
        assert result.findings is not None
        assert isinstance(result.summary, dict)
        assert isinstance(result.errors, list)
    paths = analyze_host_endpoint_paths(["/nonexistent/nope.txt", None])
    assert paths.errors


def test_redaction():
    result = analyze_host_endpoint(
        "PermitRootLogin yes admin_password=hunter2secretvalue "
        "token: abcdefghijklmnopqrstuvwxyz012345")
    blob = " ".join(f.evidence + f.description for f in result.findings)
    assert "hunter2secretvalue" not in blob
    assert "abcdefghijklmnopqrstuvwxyz012345" not in blob


def test_scanner_contract(tmp_path):
    p = tmp_path / "sshd_config"
    p.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n")
    scanner = HostEndpointScanner(
        None, SimpleNamespace(host_endpoint_paths=[str(p)]))
    scan = scanner.scan()
    assert scan.scanner_name == "host_endpoint"
    assert {f.metadata["check_id"] for f in scan.findings} >= {
        "host_endpoint.sshd_root_login",
        "host_endpoint.sshd_password_auth"}
    assert scan.metadata.get("enabled") is True
    # No paths / no settings attr: disabled, empty, no crash.
    empty = HostEndpointScanner(None, SimpleNamespace()).scan()
    assert empty.findings == [] and empty.metadata.get("enabled") is False
    assert HostEndpointScanner(None, None).scan().findings == []


def test_to_scan_result_name_override():
    result = analyze_host_endpoint("PermitRootLogin yes", source="sshd")
    assert result.to_scan_result().scanner_name == "host_endpoint"
    assert result.to_scan_result(scanner_name="custom").scanner_name == "custom"
    assert result.summary["findings"] == len(result.findings)
