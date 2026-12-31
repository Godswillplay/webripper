"""Wave 6 lane 1: voip_uc specialist + physical facility deepening.

Offline, provided-data only.  Fixtures are synthetic; secrets are fake
and must never appear in evidence.
"""
from __future__ import annotations

import json

from app.models import RipReport, RipperSettings, Severity

PLANTED_VOIP = {
    "sip": {
        "transport": "udp",
        "srtp_enabled": False,
        "srtp_cipher_suite": "NULL",
        "tls_verify": False,
        "tls_version": "TLSv1.0",
        "digest_algorithm": "MD5",
        "auth_enabled": False,
        "allow_anonymous_calling": True,
        "open_registrar": True,
        "default_password_in_use": True,
        "trunk_secret": "TrunkSecretValue123",
        "extension_secret": "1234",
        "international_dialing": "unrestricted",
        "premium_rate_allowed": True,
        "external_call_forwarding": "unrestricted",
        "voicemail_pin": "1234",
        "voicemail_email_tls": False,
        "sbc_management_public": True,
        "sbc_rate_limiting": False,
        "registrar_rate_limiting": False,
        "emergency_calling_enabled": False,
        "emergency_location_update": False,
        "recording_encryption": False,
        "recording_retention_days": 730,
        "recording_access": "public",
        "allow_anonymous_users_to_join_meeting": True,
        "meeting_passcode_required": False,
        "waiting_room_enabled": False,
        "external_sharing": "anyone",
        "topology_hiding": False,
        "provisioning_url": "http://provision.corp.example/phones.xml",
        "stir_shaken_enabled": False,
        "cdr_log_credentials": True,
        "device_admin_protocol": "telnet",
    }
}

CLEAN_VOIP = {
    "sip": {
        "transport": "tls",
        "srtp_enabled": True,
        "srtp_cipher_suite": "AES_CM_256_HMAC_SHA1_80",
        "tls_verify": True,
        "tls_version": "TLSv1.3",
        "digest_algorithm": "SHA-256",
        "auth_enabled": True,
        "allow_anonymous_calling": False,
        "open_registrar": False,
        "trunk_secret": "${SIP_TRUNK_SECRET}",
        "extension_secret": "${EXT_SECRET}",
        "international_dialing": "restricted",
        "premium_rate_allowed": False,
        "external_call_forwarding": "restricted",
        "voicemail_pin_length": 8,
        "voicemail_email_tls": True,
        "sbc_management_public": False,
        "sbc_rate_limiting": True,
        "registrar_rate_limiting": True,
        "emergency_calling_enabled": True,
        "emergency_location_update": True,
        "recording_encryption": True,
        "recording_retention_days": 90,
        "recording_access": "restricted",
        "allow_anonymous_users_to_join_meeting": False,
        "meeting_passcode_required": True,
        "waiting_room_enabled": True,
        "external_sharing": "restricted",
        "topology_hiding": True,
        "provisioning_url": "https://provision.corp.example/phones.xml",
        "stir_shaken_enabled": True,
        "cdr_log_credentials": False,
        "device_admin_protocol": "https",
    }
}

PLANTED_FACILITY = (
    "nvr_admin_password = admin123\n"
    "camera_rtsp_url = rtsp://cam1.corp.example/stream\n"
    "nvr_anonymous_viewing = enabled\n"
    "cctv_internet_exposure = true\n"
    "cctv_retention_days = 3\n"
    "cctv_recording = disabled\n"
    "camera_tamper_detection = disabled\n"
    "cctv_storage_encryption = disabled\n"
    "alarm_panel_code = 1234\n"
    "alarm_central_monitoring = disabled\n"
    "alarm_communicator_paths = single_pstn\n"
    "alarm_audit_log = disabled\n"
    "alarm_zones_bypassed = lobby, warehouse\n"
    "visitor_id_verification = disabled\n"
    "visitor_badge_expiry = never\n"
    "visitor_escort_required = false\n"
    "visitor_approval_required = false\n"
    "anti_tailgating_controls = absent\n"
    "lobby_doors_unlocked_schedule = 24/7\n"
    "terminated_employee_badges_active = 3\n"
    "bms_admin_password = admin\n"
    "bms_protocol = bacnet_unauthenticated\n"
    "bms_internet_exposed = true\n"
    "elevator_floor_access = unrestricted\n"
    "master_key_inventory = missing\n"
    "master_key_copies = unrestricted\n"
    "key_cabinet_locked = false\n"
    "locks_rekeyed_after_termination = false\n"
)

CLEAN_FACILITY = (
    "nvr_admin_password = ${NVR_ADMIN_PASSWORD}\n"
    "camera_stream_protocol = rtsps\n"
    "nvr_anonymous_viewing = disabled\n"
    "cctv_internet_exposure = false\n"
    "cctv_retention_days = 30\n"
    "cctv_recording = enabled\n"
    "camera_tamper_detection = enabled\n"
    "cctv_storage_encryption = enabled\n"
    "alarm_central_monitoring = enabled\n"
    "alarm_communicator_paths = dual_cellular_ip\n"
    "alarm_audit_log = enabled\n"
    "alarm_zones_bypassed = none\n"
    "visitor_id_verification = required\n"
    "visitor_badge_expiry_hours = 12\n"
    "visitor_escort_required = true\n"
    "visitor_approval_required = true\n"
    "anti_tailgating_controls = turnstiles\n"
    "lobby_doors_unlocked_schedule = business_hours\n"
    "terminated_employee_badges_active = 0\n"
    "bms_admin_password = ${BMS_ADMIN_PASSWORD}\n"
    "bms_protocol = bacnet_sc\n"
    "bms_internet_exposed = false\n"
    "elevator_floor_access = badge_restricted\n"
    "master_key_inventory = maintained\n"
    "master_key_copies = restricted\n"
    "key_cabinet_locked = true\n"
    "locks_rekeyed_after_termination = true\n"
)

FACILITY_KINDS = {
    "physical-cctv-default-credentials",
    "physical-cctv-cleartext-stream",
    "physical-cctv-no-auth",
    "physical-cctv-public-exposure",
    "physical-cctv-retention-too-short",
    "physical-cctv-recording-disabled",
    "physical-cctv-tamper-detection-disabled",
    "physical-cctv-encryption-disabled",
    "physical-alarm-panel-default-code",
    "physical-alarm-monitoring-disabled",
    "physical-alarm-single-communication-path",
    "physical-alarm-zone-bypassed",
    "physical-alarm-audit-log-disabled",
    "physical-visitor-no-id-verification",
    "physical-visitor-badge-no-expiry",
    "physical-visitor-escort-not-required",
    "physical-visitor-approval-disabled",
    "physical-tailgating-controls-absent",
    "physical-door-unlocked-schedule",
    "physical-stale-badge-access",
    "physical-bms-default-credentials",
    "physical-bms-cleartext-protocol",
    "physical-bms-network-exposure",
    "physical-elevator-access-unrestricted",
    "physical-key-inventory-missing",
    "physical-master-key-uncontrolled",
    "physical-key-cabinet-unlocked",
    "physical-lock-not-rekeyed",
}


def _ids(result):
    return {f.metadata.get("check_id") for f in result.findings}


def test_voip_check_ids_well_formed_and_planted_all_found():
    from app.voip_uc import CHECK_IDS, analyze_voip_uc

    assert len(CHECK_IDS) >= 30
    assert len(CHECK_IDS) == len(set(CHECK_IDS))
    assert all(c.startswith("voip_uc.") for c in CHECK_IDS)
    res = analyze_voip_uc(PLANTED_VOIP, source="planted.json")
    assert set(CHECK_IDS) <= _ids(res), set(CHECK_IDS) - _ids(res)
    for f in res.findings:
        assert f.confidence != "VERIFIED"
        assert f.tier == "observed"
        assert f.metadata.get("cwe", "").startswith("CWE-")
        assert f.remediation
    blob = json.dumps([f.to_dict() for f in res.findings])
    assert "TrunkSecretValue123" not in blob


def test_voip_clean_and_traps_quiet():
    from app.voip_uc import analyze_voip_uc

    assert analyze_voip_uc(CLEAN_VOIP).findings == []
    # Partial export: no invented absence findings.
    assert analyze_voip_uc({"transport": "tls", "srtp_enabled": True}).findings == []
    trap = (
        "# transport=udp\n"
        "; allowguest=yes\n"
        "transport=tls\n"
        "allowguest=no\n"
        "international_dialing=disabled\n"
        "secret=${SIP_SECRET}\n"
        "provisioning_url=http://127.0.0.1/phones.xml\n"
        "exten => _1XX,1,Dial(SIP/${EXTEN})\n"
    )
    assert analyze_voip_uc(trap, source="sip.conf").findings == []


def test_voip_text_dialplan_and_asterisk_forms():
    from app.voip_uc import analyze_voip_uc

    text = (
        "[general]\n"
        "transport=udp\n"
        "allowguest=yes\n"
        "tlsenable=no\n"
        "[outbound]\n"
        "exten => _X.,1,Dial(SIP/trunk/${EXTEN})\n"
    )
    ids = _ids(analyze_voip_uc(text, source="extensions.conf"))
    assert "voip_uc.sip_cleartext_transport" in ids
    assert "voip_uc.anonymous_calling_enabled" in ids
    assert "voip_uc.toll_fraud_dialplan" in ids


def test_voip_scanner_and_bounds(tmp_path):
    from app.voip_uc import VoipUcScanner, analyze_voip_uc

    cfg = tmp_path / "uc.json"
    cfg.write_text(json.dumps(PLANTED_VOIP), encoding="utf-8")
    settings = RipperSettings(voip_uc_paths=[str(cfg)])
    res = VoipUcScanner(RipReport(url=""), settings).scan()
    assert res.scanner_name == "voip_uc"
    assert res.findings
    assert res.metadata["summary"]["tier"] == "observed"
    # Bounded / hostile shapes do not raise.
    assert analyze_voip_uc(None).findings == []
    assert analyze_voip_uc({"x": {"y": [1, None, {"z": "w"}]}}).findings == []
    big = analyze_voip_uc("transport=udp\n" * 5000, source="big.conf")
    assert len(big.findings) <= 1000


def test_physical_facility_planted_all_found():
    from app.physical import analyze_physical

    res = analyze_physical(PLANTED_FACILITY)
    kinds = {f.metadata.get("kind") for f in res.findings}
    assert FACILITY_KINDS <= kinds, FACILITY_KINDS - kinds
    for f in res.findings:
        assert f.confidence != "VERIFIED"
        assert f.tier == "observed"
        assert f.metadata.get("check_id") == f.metadata.get("kind")
    blob = json.dumps([f.to_dict() for f in res.findings])
    assert "admin123" not in blob
    areas = {f.metadata.get("area") for f in res.findings}
    assert {"cctv", "alarm", "visitor", "tailgating", "bms", "key-management"} <= areas


def test_physical_facility_clean_and_traps_quiet():
    from app.physical import analyze_physical

    assert analyze_physical(CLEAN_FACILITY).findings == []
    trap = (
        "cctv_public_access = disabled\n"
        "cctv_internet_exposure = false\n"
        "alarm_zones_bypassed = none\n"
        "visitor_escort_required = true\n"
        "bms_internet_exposed = false\n"
        "master_key_copies = restricted\n"
        "key_cabinet_unlocked = false\n"
        "cctv_retention_days = 30\n"
    )
    assert analyze_physical(trap).findings == []
    # Partial export invents no absence findings.
    assert analyze_physical("cctv_retention_days = 30\n").findings == []


def test_wave6_registry_catalog_cli_universal_mcp(tmp_path):
    from app.check_catalog import list_checks
    from app.cli import run_cli
    from app.mcp.server import _handle_list_specialist_lanes
    from app.physical import FACILITY_CHECK_IDS
    from app.scan_plan import get_scanner_family
    from app.specialist_registry import get_specialist, resolve_specialist_name
    from app.universal import run_universal_lanes
    from app.voip_uc import CHECK_IDS

    lane = get_specialist("voip_uc")
    assert lane is not None
    assert lane.module == "app.voip_uc"
    assert lane.entry_point == "VoipUcScanner"
    assert lane.cli_flags[0] == "--voip-uc"
    assert lane.settings_fields == ("voip_uc_paths",)
    assert lane.report_field == "voip_uc"
    assert lane.scanner_names == ("voip_uc",)
    assert resolve_specialist_name("voip") == "voip_uc"
    assert resolve_specialist_name("sip") == "voip_uc"
    assert get_scanner_family("voip_uc") == "passive"

    catalog = {c.id: c for c in list_checks()}
    for cid in list(CHECK_IDS) + list(FACILITY_CHECK_IDS):
        assert cid in catalog, cid
        assert catalog[cid].cwe.startswith("CWE-"), cid
        assert catalog[cid].remediation, cid
    from app.voip_diff import CHECK_IDS as VOIP_DIFF_IDS
    assert len(list_checks("voip_uc")) == \
        len(CHECK_IDS) + len(VOIP_DIFF_IDS)  # Wave22 D4 (+46)

    assert "voip_uc" in _handle_list_specialist_lanes({})

    cfg = tmp_path / "voip.json"
    cfg.write_text(json.dumps(PLANTED_VOIP), encoding="utf-8")
    fac = tmp_path / "facility.txt"
    fac.write_text(PLANTED_FACILITY, encoding="utf-8")
    out = tmp_path / "combined.json"
    rc = run_cli(["--voip-uc", str(cfg), "--physical", str(fac),
                  "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    data = json.loads(out.read_text(encoding="utf-8"))
    cov = {r["id"]: r["status"] for r in data["specialist_coverage"]["modules"]}
    assert cov["voip_uc"] == "ran"
    assert cov["physical"] == "ran"
    assert data["voip_uc"] and data["physical"]
    assert run_cli(["--voip-uc", str(tmp_path / "nope.json"), "--quiet"]) == 1

    uni_in = tmp_path / "universal.json"
    uni_in.write_text(json.dumps({"voip_uc": PLANTED_VOIP}), encoding="utf-8")
    uni = run_universal_lanes(RipperSettings(
        mode="audit", universal_input_file=str(uni_in)))
    names = {r.scanner_name for r in uni["scan_results"]}
    assert "voip_uc" in names
