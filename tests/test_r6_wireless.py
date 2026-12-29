"""Round 6 Wireless/RF lane tests (provided data only, offline)."""
from __future__ import annotations

import json

from app.models import RipReport, RipperSettings, Severity


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


AIRODUMP = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:00:00:01, 2026-01-05 10:00:00, 2026-01-05 10:05:00, 6, 54, OPN, , , -40, 100, 0, 0.0.0.0, 8, CorpWiFi,
AA:BB:CC:00:00:02, 2026-01-05 10:00:00, 2026-01-05 10:05:00, 6, 54, WPA2, CCMP, PSK, -55, 100, 0, 0.0.0.0, 8, CorpWiFi,
AA:BB:CC:00:00:03, 2026-01-05 10:00:00, 2026-01-05 10:05:00, 1, 11, WEP, WEP, , -70, 50, 10, 0.0.0.0, 7, NETGEAR,
AA:BB:CC:00:00:04, 2026-01-05 10:00:00, 2026-01-05 10:05:00, 11, 54, WPA, TKIP, PSK, -20, 50, 0, 0.0.0.0, 0, ,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
11:22:33:44:55:66, 2026-01-05 10:00:00, 2026-01-05 10:05:00, -60, 5, AA:BB:CC:00:00:02, CorpWiFi
"""


def test_airodump_csv_open_wep_tkip_hidden_default_evil_twin():
    from app.wireless import analyze_wireless, parse_airodump_csv

    aps = parse_airodump_csv(AIRODUMP, source="survey.csv")
    assert len(aps) == 4
    assert aps[0].ssid == "CorpWiFi" and aps[0].bssid.endswith(":01")
    assert aps[3].hidden is True

    result = analyze_wireless(AIRODUMP)
    ks = kinds(result.findings)
    assert "wifi-open-network" in ks
    assert "wifi-wep" in ks
    assert "wifi-legacy-wpa" in ks or "wifi-tkip" in ks
    assert "wifi-hidden-ssid" in ks
    assert "wifi-default-ssid" in ks
    assert "wifi-evil-twin-open-encrypted" in ks
    assert "wifi-encryption-downgrade" in ks
    assert "wifi-signal-anomaly" in ks  # -20 dBm implausibly strong
    assert all(f.tier == "observed" for f in result.findings)
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    assert result.summary["access_points"] == 4


def test_json_ap_list_wps_pmf_weak_psk_redacted():
    from app.wireless import analyze_wireless

    secret = "letmein123"
    result = analyze_wireless({"access_points": [
        {"ssid": "HomeNet", "bssid": "00:11:22:33:44:55", "channel": 6,
         "encryption": "WPA2-PSK", "cipher": "CCMP", "wps": True,
         "wps_pin": "12345670", "pmf": "disabled", "psk": secret,
         "signal_dbm": -50},
        {"ssid": "Corp", "bssid": "00:11:22:33:44:56", "channel": 36,
         "encryption": "WPA2-EAP", "eap_method": "PEAP",
         "ca_validation": False},
    ]})
    ks = kinds(result.findings)
    assert "wifi-wps-enabled" in ks
    assert "wifi-pmf-disabled" in ks
    assert "wifi-weak-psk" in ks
    assert "wifi-eap-no-ca-validation" in ks
    blob = json.dumps(result.to_dict())
    assert secret not in blob and "12345670" not in blob
    assert result.summary["access_points"] == 2


def test_rogue_oui_mismatch_cluster_and_downgrade():
    from app.wireless import analyze_access_points, parse_ap_list

    aps = parse_ap_list([
        {"ssid": "Office", "bssid": "AA:BB:CC:00:00:01", "encryption": "WPA3-SAE", "pmf": "required"},
        {"ssid": "Office", "bssid": "AA:BB:CC:00:00:02", "encryption": "WPA3-SAE", "pmf": "required"},
        {"ssid": "Office", "bssid": "DE:AD:BE:00:00:03", "encryption": "WPA2-PSK", "pmf": "disabled"},
    ])
    ks = kinds(analyze_access_points(aps))
    assert "wifi-oui-mismatch-cluster" in ks
    assert "wifi-encryption-downgrade" in ks


HOSTAPD_WEAK = """\
interface=wlan0
ssid=linksys
channel=6
hw_mode=g
wpa=2
wpa_key_mgmt=WPA-PSK
wpa_pairwise=TKIP CCMP
wpa_passphrase=password123
ieee80211w=0
wps_state=2
ap_setup_locked=0
ignore_broadcast_ssid=1
"""

HOSTAPD_HARDENED = """\
interface=wlan0
ssid=CorpWiFi-5G
channel=36
hw_mode=a
ieee80211ac=1
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
sae_password=correct-horse-battery-staple-42!
ieee80211w=2
wps_state=0
ignore_broadcast_ssid=0
"""

SUPPLICANT_PEAP = """\
network={
    ssid="CorpWiFi"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="alice@example.invalid"
    password="Sup3rSecretValue!"
    phase2="auth=MSCHAPV2"
    ieee80211w=0
}
network={
    ssid="Guest"
    key_mgmt=NONE
}
"""

SUPPLICANT_HARDENED = """\
network={
    ssid="CorpWiFi"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="anonymous@example.invalid"
    anonymous_identity="anonymous@example.invalid"
    password="correct-horse-battery-staple-42!"
    ca_cert="/etc/ssl/certs/corp-ca.pem"
    domain_suffix_match="radius.example.invalid"
    phase2="auth=MSCHAPV2"
    ieee80211w=2
}
"""


def test_hostapd_weak_config_redacted():
    from app.wireless import analyze_wifi_config

    findings = analyze_wifi_config(HOSTAPD_WEAK, source="hostapd.conf")
    ks = kinds(findings)
    assert "wifi-weak-psk" in ks
    assert "wifi-tkip" in ks
    assert "wifi-pmf-disabled" in ks
    assert "wifi-wps-enabled" in ks
    assert "wifi-hidden-ssid" in ks
    assert "wifi-default-ssid" in ks
    assert "password123" not in json.dumps([f.evidence + f.title + f.description
                                            for f in findings])


def test_hostapd_wpa3_pmf_required_hardened_clean():
    from app.wireless import analyze_wireless, analyze_wifi_config

    assert analyze_wifi_config(HOSTAPD_HARDENED, source="hostapd.conf") == []
    result = analyze_wireless(HOSTAPD_HARDENED)
    assert result.findings == []
    assert "correct-horse" not in json.dumps(result.to_dict())


def test_supplicant_peap_without_ca_and_open():
    from app.wireless import analyze_wifi_config

    findings = analyze_wifi_config(SUPPLICANT_PEAP, source="wpa_supplicant.conf")
    ks = kinds(findings)
    assert "wifi-eap-no-ca-validation" in ks
    assert "wifi-open-network" in ks
    assert "wifi-pmf-disabled" in ks
    assert "Sup3rSecretValue" not in json.dumps(
        [f.evidence + f.title + f.description for f in findings])


def test_supplicant_hardened_clean():
    from app.wireless import analyze_wifi_config

    assert analyze_wifi_config(SUPPLICANT_HARDENED,
                               source="wpa_supplicant.conf") == []


def test_hostapd_open_wep_transition_and_radius_secret():
    from app.wireless import analyze_wifi_config

    open_cfg = "ssid=Cafe\nchannel=1\nwpa=0\n"
    assert "wifi-open-network" in kinds(analyze_wifi_config(open_cfg))
    wep_cfg = "ssid=Old\nchannel=1\nauth_algs=1\nwep_key0=abcde12345\n"
    wep = analyze_wifi_config(wep_cfg)
    assert "wifi-wep" in kinds(wep)
    assert "abcde12345" not in json.dumps([f.evidence for f in wep])
    trans = ("ssid=Mixed\nchannel=36\nwpa=2\nwpa_key_mgmt=WPA-PSK SAE\n"
             "rsn_pairwise=CCMP\nwpa_passphrase=correct-horse-battery-staple-42!\n"
             "ieee80211w=1\n")
    assert "wifi-wpa3-transition-downgrade" in kinds(analyze_wifi_config(trans))
    radius = ("ssid=Corp\nchannel=36\nwpa=2\nwpa_key_mgmt=WPA-EAP\n"
              "rsn_pairwise=CCMP\nieee80211w=2\n"
              "auth_server_addr=10.0.0.5\nauth_server_shared_secret=testing123\n")
    rad = analyze_wifi_config(radius)
    assert "wifi-weak-radius-secret" in kinds(rad)
    assert "testing123" not in json.dumps([f.evidence + f.description for f in rad])


BT_JSON = {
    "bluetooth_devices": [
        {"name": "HC-05", "address": "00:11:22:33:44:66", "type": "BLE",
         "discoverable": True, "connectable": True,
         "pairing": "just_works", "io_capability": "NoInputNoOutput",
         "services": [
             {"uuid": "6e400001-b5a3-f393-e0a9-e50e24dcca9e", "name": "Nordic UART",
              "characteristics": [
                  {"uuid": "6e400002-b5a3-f393-e0a9-e50e24dcca9e",
                   "properties": ["write", "write-without-response"],
                   "auth_required": False}]},
             {"uuid": "fe59", "name": "DFU"},
         ]},
        {"name": "Sensor", "address": "00:11:22:33:44:77", "type": "BLE",
         "pairing": "legacy", "secure_connections": False,
         "pin": "0000"},
    ]
}

BT_HARDENED = {"bluetooth_devices": [
    {"name": "CorpSensor-7", "address": "00:11:22:33:44:88", "type": "BLE",
     "discoverable": False, "connectable": True,
     "pairing": "numeric_comparison", "secure_connections": True,
     "services": [{"uuid": "180f", "name": "Battery Service",
                   "characteristics": [
                       {"uuid": "2a19", "properties": ["read", "notify"],
                        "auth_required": True, "encryption_required": True}]}]},
]}


def test_bluetooth_json_exposed_services_pairing_pin():
    from app.wireless import analyze_wireless

    result = analyze_wireless(BT_JSON)
    ks = kinds(result.findings)
    assert "bt-gatt-write-no-auth" in ks
    assert "bt-uart-service" in ks
    assert "bt-dfu-service" in ks
    assert "bt-just-works-pairing" in ks
    assert "bt-legacy-pairing" in ks
    assert "bt-discoverable-connectable" in ks
    assert "bt-default-device-name" in ks
    assert "bt-hardcoded-pairing-pin" in ks
    assert result.summary["bluetooth_devices"] == 2
    assert all(f.tier == "observed" for f in result.findings)


def test_bluetooth_hardened_clean_and_text_listing():
    from app.wireless import analyze_bluetooth, analyze_wireless

    assert analyze_wireless(BT_HARDENED).findings == []
    text = ("Device 00:11:22:33:44:99 HC-06\n"
            "  Discoverable: yes  Connectable: yes\n"
            "  Service: 0000ffe0-0000-1000-8000-00805f9b34fb (UART)\n"
            "  Pairing: Just Works, legacy pairing enabled\n"
            "  default_pin = 1234\n")
    ks = kinds(analyze_bluetooth(text))
    assert "bt-default-device-name" in ks
    assert "bt-uart-service" in ks
    assert "bt-just-works-pairing" in ks
    assert "bt-hardcoded-pairing-pin" in ks


def test_zigbee_zwave_default_keys_insecure_rejoin():
    from app.wireless import analyze_wireless, analyze_zigbee_zwave

    cfg = """\
zigbee:
  trust_center_link_key: 5a6967426565416c6c69616e63653039
  insecure_rejoin: true
  permit_join: true
zwave:
  security: S0
  network_key: 00000000000000000000000000000000
"""
    findings = analyze_zigbee_zwave(cfg, source="iot.yaml")
    ks = kinds(findings)
    assert "zigbee-default-trust-center-link-key" in ks
    assert "zigbee-insecure-rejoin" in ks
    assert "zigbee-permit-join-enabled" in ks
    assert "zwave-legacy-s0" in ks
    assert "zwave-default-network-key" in ks
    blob = json.dumps([f.evidence + f.description for f in findings])
    assert "5a6967426565416c6c69616e63653039" not in blob.lower()

    hardened = {"zigbee": {"trust_center_link_key": "9f" * 16,
                           "insecure_rejoin": False, "permit_join": False},
                "zwave": {"security": "S2", "network_key": "a1" * 16}}
    assert analyze_wireless(hardened).findings == []


def test_bounded_inputs_and_redact_helper():
    from app.wireless import MAX_FINDINGS, analyze_wireless, redact_text

    out = redact_text("wpa_passphrase=hunter2secret psk=\"abc12345\" "
                      "pin=1234 link_key=deadbeefcafe")
    for secret in ("hunter2secret", "abc12345", "deadbeefcafe"):
        assert secret not in out
    assert len(redact_text("x" * 5000)) <= 420
    many = [{"ssid": f"Net{i}", "bssid": f"AA:BB:CC:00:{i >> 8:02X}:{i & 255:02X}",
             "encryption": "OPEN"} for i in range(3000)]
    result = analyze_wireless({"access_points": many})
    assert len(result.findings) <= MAX_FINDINGS
    assert result.summary["access_points"] <= 5000


def test_wireless_paths_scanner_and_cli(tmp_path):
    from app.cli import build_parser, run_cli
    from app.wireless import WirelessScanner, analyze_wireless_paths

    survey = tmp_path / "survey.csv"
    survey.write_text(AIRODUMP, encoding="utf-8")
    hostapd = tmp_path / "hostapd.conf"
    hostapd.write_text(HOSTAPD_WEAK, encoding="utf-8")
    bt = tmp_path / "bt.json"
    bt.write_text(json.dumps(BT_JSON), encoding="utf-8")

    result = analyze_wireless_paths([str(survey), str(hostapd), str(bt)])
    ks = kinds(result.findings)
    assert "wifi-open-network" in ks and "bt-dfu-service" in ks
    assert result.summary["files"] == 3

    missing = analyze_wireless_paths([str(tmp_path / "nope.csv")])
    assert missing.errors

    settings = RipperSettings(url="", wireless_paths=[str(survey)])
    scan = WirelessScanner(RipReport(url=""), settings).scan()
    assert scan.scanner_name == "wireless" and scan.findings
    assert settings.to_dict()["wireless_paths"] == [str(survey)]
    assert scan.metadata["summary"]["access_points"] == 4

    opts = build_parser().parse_args(
        ["--wireless", str(survey), "--wireless", str(bt)])
    assert opts.wireless_paths == [str(survey), str(bt)]

    out = tmp_path / "report.json"
    rc = run_cli(["--wireless", str(survey), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["wireless"]["summary"]["access_points"] == 4
    assert any(s["scanner_name"] == "wireless" for s in doc["scans"])
    assert all(f["tier"] == "observed"
               for s in doc["scans"] for f in s["findings"])


def test_wireless_clean_survey_and_severity_sanity():
    from app.wireless import analyze_wireless

    clean = analyze_wireless({"access_points": [
        {"ssid": "CorpWiFi-5G", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "cipher": "CCMP", "pmf": "required",
         "wps": False, "signal_dbm": -55}]})
    assert clean.findings == []

    wep = analyze_wireless({"access_points": [
        {"ssid": "Old", "bssid": "AA:BB:CC:00:00:09", "encryption": "WEP"}]})
    assert wep.findings[0].severity in (Severity.HIGH, Severity.CRITICAL)
    assert wep.findings[0].confidence != "VERIFIED"


def test_no_fp_unknown_signal_channel_wps_not_configured():
    from app.wireless import analyze_wireless, analyze_wifi_config

    result = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 0,
         "encryption": "WPA2-PSK", "cipher": "CCMP", "signal_dbm": -1,
         "wps_state": 1},
        {"bssid": "AA:BB:CC:00:00:02", "encryption": "WPA3-SAE",
         "pmf": "required", "channel": 233},
    ]})
    assert result.findings == []
    cfg = ("ssid=Corp\nchannel=36\nwpa=2\nwpa_key_mgmt=SAE\n"
           "rsn_pairwise=CCMP\nsae_password=correct-horse-battery-staple-42!\n"
           "ieee80211w=2\nwps_state=1\n")
    assert analyze_wifi_config(cfg) == []
