"""Round 11 Wireless/RF depth tests (provided data only, offline).

Deepens: WPA3 transition/SAE downgrade, PMKID/802.11r/k/v roaming posture,
enterprise EAP method analysis, rogue/channel correlation over time series,
BLE advertisement/GATT depth, Zigbee/Z-Wave/Thread/Matter, LoRaWAN
OTAA-vs-ABP keys, NFC/RFID reader config.  Absence-based inferences are
POSSIBLE at most; explicit fields are LIKELY; nothing is VERIFIED.
"""
from __future__ import annotations

import json


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


def by_kind(findings, kind):
    return [f for f in findings if f.metadata.get("kind") == kind]


# --------------------------------------------------------------- WPA3 / SAE

def test_wpa3_transition_from_survey_and_akm_list():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"access_points": [
        {"ssid": "Mixed", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA2/WPA3-TRANSITION", "cipher": "CCMP",
         "pmf": "optional", "signal_dbm": -55},
        {"ssid": "Mixed2", "bssid": "AA:BB:CC:00:00:02", "channel": 36,
         "encryption": "WPA3-SAE", "akm": ["SAE", "WPA-PSK"],
         "cipher": "CCMP", "pmf": "required", "signal_dbm": -55},
    ]})
    trans = by_kind(result.findings, "wifi-wpa3-transition-downgrade")
    assert len(trans) == 2
    assert all(f.confidence == "LIKELY" for f in trans)


def test_sae_only_pmf_required_clean_and_sae_pmf_disabled_flagged():
    from app.wireless import analyze_wireless

    clean = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "akm": ["SAE"], "cipher": "CCMP",
         "pmf": "required", "signal_dbm": -55}]})
    assert clean.findings == []

    bad = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "cipher": "CCMP", "pmf": "disabled",
         "signal_dbm": -55}]})
    assert "wifi-sae-without-pmf" in kinds(bad.findings)


def test_hostapd_sae_pwe_hunting_and_pecking():
    from app.wireless import analyze_wifi_config

    base = ("ssid=Corp\nchannel=36\nwpa=2\nwpa_key_mgmt=SAE\n"
            "rsn_pairwise=CCMP\nsae_password=correct-horse-battery-staple-42!\n"
            "ieee80211w=2\n")
    for pwe in ("0", "2"):
        findings = analyze_wifi_config(base + f"sae_pwe={pwe}\n")
        assert "wifi-sae-hunting-and-pecking" in kinds(findings), pwe
    assert analyze_wifi_config(base + "sae_pwe=1\n") == []
    # Absence of sae_pwe is not evidence either way.
    assert analyze_wifi_config(base) == []


def test_owe_transition_open_leg():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"access_points": [
        {"ssid": "Cafe", "bssid": "AA:BB:CC:00:00:01", "channel": 6,
         "encryption": "OWE", "owe_transition": True, "signal_dbm": -60}]})
    assert "wifi-owe-transition-open-leg" in kinds(result.findings)
    clean = analyze_wireless({"access_points": [
        {"ssid": "Cafe", "bssid": "AA:BB:CC:00:00:01", "channel": 6,
         "encryption": "OWE", "signal_dbm": -60}]})
    assert clean.findings == []


# ------------------------------------------------------ PMKID / 802.11r/k/v

def test_ft_psk_pmkid_and_roaming_without_pmf():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA2-PSK", "cipher": "CCMP", "pmf": "disabled",
         "ieee80211r": True, "ft_psk": True, "pmkid_exposed": True,
         "signal_dbm": -55}]})
    ks = kinds(result.findings)
    assert "wifi-ft-psk-pmkid-exposure" in ks
    assert "wifi-roaming-without-pmf" in ks

    clean = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA3-EAP", "cipher": "CCMP", "pmf": "required",
         "ieee80211r": True, "ft_eap": True, "mobility_domain": "a1b2",
         "signal_dbm": -55}]})
    assert clean.findings == []


def test_hostapd_ft_missing_mobility_domain_and_weak_r0kh():
    from app.wireless import analyze_wifi_config

    cfg = ("ssid=Corp\nchannel=36\nwpa=2\nwpa_key_mgmt=WPA-EAP\n"
           "rsn_pairwise=CCMP\nieee80211w=2\nauth_server_addr=10.0.0.5\n"
           "auth_server_shared_secret=correct-horse-battery-staple-42!\n"
           "ieee80211r=1\nft_over_ds=1\n"
           "r0kh=00:11:22:33:44:55 nas1 "
           "00000000000000000000000000000000\n")
    findings = analyze_wifi_config(cfg)
    ks = kinds(findings)
    assert "wifi-ft-missing-mobility-domain" in ks
    assert by_kind(findings, "wifi-ft-missing-mobility-domain")[0].confidence \
        == "POSSIBLE"  # absence-based
    assert "wifi-ft-weak-r0kh-key" in ks
    assert "00000000000000000000000000000000" not in json.dumps(
        [f.evidence + f.description for f in findings])

    hardened = cfg.replace(
        "ieee80211r=1\n",
        "ieee80211r=1\nmobility_domain=a1b2\n").replace(
        "00000000000000000000000000000000", "9f3ac41bd802e6571a4f90c2b7d6e813")
    assert analyze_wifi_config(hardened) == []


def test_bss_transition_without_pmf_and_roaming_cluster_inconsistency():
    from app.wireless import analyze_wifi_config, analyze_wireless

    cfg = ("ssid=Corp\nchannel=36\nwpa=2\nwpa_key_mgmt=WPA-PSK\n"
           "rsn_pairwise=CCMP\n"
           "wpa_passphrase=correct-horse-battery-staple-42!\n"
           "ieee80211w=0\nieee80211k=1\nieee80211v=1\nbss_transition=1\n")
    assert "wifi-bss-transition-without-pmf" in kinds(analyze_wifi_config(cfg))

    # Same SSID: one BSSID offers FT, the other does not -> steering /
    # downgrade surface, but only POSSIBLE (survey may be partial).
    result = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA2-EAP", "cipher": "CCMP", "pmf": "required",
         "ieee80211r": True, "signal_dbm": -55},
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:02", "channel": 44,
         "encryption": "WPA2-EAP", "cipher": "CCMP", "pmf": "required",
         "ieee80211r": False, "signal_dbm": -58},
    ]})
    inc = by_kind(result.findings, "wifi-roaming-inconsistency")
    assert inc and inc[0].confidence == "POSSIBLE"


# ------------------------------------------------------------ enterprise EAP

def test_supplicant_peap_ca_without_server_name_possible():
    from app.wireless import analyze_wifi_config

    cfg = """\
network={
    ssid="CorpWiFi"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="anonymous@example.invalid"
    anonymous_identity="anonymous@example.invalid"
    password="correct-horse-battery-staple-42!"
    ca_cert="/etc/ssl/certs/corp-ca.pem"
    phase2="auth=MSCHAPV2"
    ieee80211w=2
}
"""
    findings = analyze_wifi_config(cfg)
    ks = kinds(findings)
    assert "wifi-eap-no-server-name" in ks
    assert by_kind(findings, "wifi-eap-no-server-name")[0].confidence == "POSSIBLE"
    assert "wifi-eap-no-ca-validation" not in ks


def test_supplicant_eap_tls_client_cert_and_weak_fallback_and_fast():
    from app.wireless import analyze_wifi_config

    tls_no_client = """\
network={
    ssid="CorpWiFi"
    key_mgmt=WPA-EAP
    eap=TLS
    identity="host1@example.invalid"
    ca_cert="/etc/ssl/certs/corp-ca.pem"
    domain_suffix_match="radius.example.invalid"
    ieee80211w=2
}
"""
    findings = analyze_wifi_config(tls_no_client)
    assert "wifi-eap-tls-no-client-cert" in kinds(findings)
    assert by_kind(findings, "wifi-eap-tls-no-client-cert")[0].confidence \
        == "POSSIBLE"

    tls_ok = tls_no_client.replace(
        'ieee80211w=2',
        'client_cert="/etc/ssl/certs/host1.pem"\n'
        '    private_key="/etc/ssl/private/host1.key"\n'
        '    ieee80211w=2')
    assert analyze_wifi_config(tls_ok) == []

    fallback = tls_no_client.replace("eap=TLS", "eap=PEAP MD5").replace(
        'identity="host1@example.invalid"',
        'identity="anonymous@example.invalid"\n'
        '    anonymous_identity="anonymous@example.invalid"\n'
        '    password="correct-horse-battery-staple-42!"\n'
        '    phase2="auth=MSCHAPV2"')
    assert "wifi-weak-eap-fallback" in kinds(analyze_wifi_config(fallback))

    fast = tls_no_client.replace("eap=TLS", "eap=FAST").replace(
        "ieee80211w=2",
        'phase1="fast_provisioning=1"\n    ieee80211w=2')
    assert "wifi-eap-fast-anonymous-provisioning" in kinds(
        analyze_wifi_config(fast))


def test_json_eap_inner_method_and_server_name_validation():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA2-EAP", "eap_method": "PEAP",
         "inner_method": "MSCHAPV2", "ca_validation": True,
         "server_name_validation": False, "pmf": "required",
         "signal_dbm": -55},
        {"ssid": "Corp2", "bssid": "AA:BB:CC:00:00:02", "channel": 36,
         "encryption": "WPA2-EAP", "eap_method": "TLS",
         "ca_validation": False, "pmf": "required", "signal_dbm": -55},
    ]})
    ks = kinds(result.findings)
    assert "wifi-eap-no-server-name" in ks
    assert "wifi-eap-no-ca-validation" in ks


# ------------------------------------------- rogue / channel / time series

def test_bssid_posture_change_and_signal_jump_over_time():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "cipher": "CCMP", "pmf": "required",
         "signal_dbm": -40,
         "observations": [
             {"timestamp": "2026-01-05T10:00:00", "channel": 36,
              "encryption": "WPA3-SAE", "signal_dbm": -78},
             {"timestamp": "2026-01-05T10:05:00", "channel": 6,
              "encryption": "OPEN", "signal_dbm": -38},
         ]}]})
    ks = kinds(result.findings)
    assert "wifi-bssid-posture-change-over-time" in ks
    assert "wifi-signal-jump-over-time" in ks
    assert all(f.confidence == "POSSIBLE" for f in result.findings
               if f.metadata.get("kind", "").endswith("over-time"))

    stable = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "cipher": "CCMP", "pmf": "required",
         "signal_dbm": -56,
         "observations": [
             {"timestamp": "2026-01-05T10:00:00", "channel": 36,
              "encryption": "WPA3-SAE", "signal_dbm": -58},
             {"timestamp": "2026-01-05T10:05:00", "channel": 36,
              "encryption": "WPA3-SAE", "signal_dbm": -54},
         ]}]})
    assert stable.findings == []


def test_locally_administered_and_multicast_bssid():
    from app.wireless import analyze_wireless

    cluster = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "00:11:22:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "pmf": "required", "signal_dbm": -55},
        {"ssid": "Corp", "bssid": "00:11:22:00:00:02", "channel": 44,
         "encryption": "WPA3-SAE", "pmf": "required", "signal_dbm": -57},
        {"ssid": "Corp", "bssid": "02:11:22:33:44:55", "channel": 36,
         "encryption": "WPA3-SAE", "pmf": "required", "signal_dbm": -40},
    ]})
    la = by_kind(cluster.findings, "wifi-locally-administered-bssid")
    assert la and la[0].confidence == "POSSIBLE"

    # A lone locally-administered BSSID is normal (virtual BSS) -> clean.
    lone = analyze_wireless({"access_points": [
        {"ssid": "CorpHome", "bssid": "02:11:22:33:44:55", "channel": 36,
         "encryption": "WPA3-SAE", "pmf": "required", "signal_dbm": -55}]})
    assert lone.findings == []

    multicast = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "01:00:5E:00:00:01", "channel": 36,
         "encryption": "WPA3-SAE", "pmf": "required", "signal_dbm": -55}]})
    assert "wifi-invalid-bssid" in kinds(multicast.findings)


def test_wide_channel_24ghz_and_absence_clean():
    from app.wireless import analyze_wireless

    wide = analyze_wireless({"access_points": [
        {"ssid": "CorpHome", "bssid": "AA:BB:CC:00:00:01", "channel": 6,
         "channel_width_mhz": 40, "encryption": "WPA2-PSK",
         "cipher": "CCMP", "pmf": "required", "signal_dbm": -55}]})
    assert "wifi-wide-channel-24ghz" in kinds(wide.findings)

    narrow = analyze_wireless({"access_points": [
        {"ssid": "CorpHome", "bssid": "AA:BB:CC:00:00:01", "channel": 6,
         "channel_width_mhz": 20, "encryption": "WPA2-PSK",
         "cipher": "CCMP", "pmf": "required", "signal_dbm": -55},
        {"ssid": "Home5", "bssid": "AA:BB:CC:00:00:02", "channel": 36,
         "channel_width_mhz": 80, "encryption": "WPA3-SAE",
         "pmf": "required", "signal_dbm": -55}]})
    assert narrow.findings == []


# ----------------------------------------------------------------- BLE depth

def test_ble_advertisement_tracking_and_identifier_leak():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"bluetooth_devices": [
        {"name": "CorpSensor-7", "address": "00:11:22:33:44:88",
         "type": "BLE", "address_type": "public", "discoverable": True,
         "connectable": True, "pairing": "numeric_comparison",
         "secure_connections": True,
         "advertising": {"interval_ms": 20, "connectable": True,
                         "whitelist": False,
                         "manufacturer_data": {"serial_number": "SN-998877",
                                               "model": "SensorX"}},
         "services": [{"uuid": "180f", "name": "Battery"}]},
    ]})
    ks = kinds(result.findings)
    assert "bt-static-address-tracking" in ks
    assert "bt-fast-connectable-advertising" in ks
    assert "bt-advertisement-identifier-leak" in ks
    assert "SN-998877" not in json.dumps(result.to_dict())

    clean = analyze_wireless({"bluetooth_devices": [
        {"name": "CorpSensor-7", "address": "4A:11:22:33:44:88",
         "type": "BLE", "address_type": "resolvable_private",
         "discoverable": False, "connectable": False,
         "pairing": "numeric_comparison", "secure_connections": True,
         "advertising": {"interval_ms": 1000, "connectable": False},
         "services": [{"uuid": "180f", "name": "Battery"}]},
    ]})
    assert clean.findings == []


def test_ble_gatt_read_notify_descriptor_depth():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"bluetooth_devices": [
        {"name": "CorpSensor-7", "address": "00:11:22:33:44:88",
         "type": "BLE", "pairing": "numeric_comparison",
         "secure_connections": True,
         "services": [
             {"uuid": "180a", "name": "Device Information",
              "characteristics": [
                  {"uuid": "2a25", "name": "Serial Number",
                   "properties": ["read"], "auth_required": False,
                   "encryption_required": False}]},
             {"uuid": "181a", "name": "Environmental Sensing",
              "characteristics": [
                  {"uuid": "2a6e", "properties": ["notify"],
                   "auth_required": False, "encryption_required": False,
                   "descriptors": [
                       {"uuid": "2902", "properties": ["write"],
                        "auth_required": False}]}]},
         ]},
    ]})
    ks = kinds(result.findings)
    assert "bt-gatt-read-no-auth" in ks
    assert "bt-gatt-notify-no-encryption" in ks
    assert "bt-gatt-descriptor-write-no-auth" in ks

    clean = analyze_wireless({"bluetooth_devices": [
        {"name": "CorpSensor-7", "address": "00:11:22:33:44:88",
         "type": "BLE", "pairing": "numeric_comparison",
         "secure_connections": True,
         "services": [{"uuid": "180a", "characteristics": [
             {"uuid": "2a25", "properties": ["read", "notify"],
              "auth_required": True, "encryption_required": True,
              "descriptors": [{"uuid": "2902", "properties": ["write"],
                               "auth_required": True,
                               "encryption_required": True}]}]}]},
    ]})
    assert clean.findings == []


# ------------------------------------------- Zigbee / Z-Wave / Thread / Matter

def test_thread_matter_zigbee_install_codes():
    from app.wireless import analyze_wireless

    secret_pin = "20202021"
    result = analyze_wireless({
        "thread": {"network_key": "00" * 16,
                   "commissioning_credential": "123456",
                   "border_router_commissioning": True},
        "matter": {"setup_pin": secret_pin, "discriminator": 3840},
        "zigbee": {"install_codes_required": False,
                   "network_key_rotation": False},
    })
    ks = kinds(result.findings)
    assert "thread-default-network-key" in ks
    assert "thread-weak-commissioning-credential" in ks
    assert "thread-border-commissioning-enabled" in ks
    assert "matter-default-setup-pin" in ks
    assert "zigbee-install-codes-not-required" in ks
    assert "zigbee-network-key-rotation-disabled" in ks
    assert secret_pin not in json.dumps(result.to_dict())

    clean = analyze_wireless({
        "thread": {"network_key": "a1" * 16,
                   "commissioning_credential": "correct-horse-42!",
                   "border_router_commissioning": False},
        "matter": {"setup_pin": "73920415"},
        "zigbee": {"install_codes_required": True,
                   "network_key_rotation": True},
    })
    assert clean.findings == []


def test_zwave_s2_unauthenticated_and_dsk_in_config():
    from app.wireless import analyze_wireless

    dsk = "12345-67890-12345-67890-12345-67890-12345-67890"
    result = analyze_wireless({"zwave": {
        "security": "S2_UNAUTHENTICATED", "inclusion_enabled": True,
        "dsk": dsk}})
    ks = kinds(result.findings)
    assert "zwave-s2-unauthenticated-inclusion" in ks
    assert "zwave-dsk-in-config" in ks
    assert dsk not in json.dumps(result.to_dict())

    clean = analyze_wireless({"zwave": {
        "security": "S2_AUTHENTICATED", "network_key": "a1" * 16}})
    assert clean.findings == []


# ------------------------------------------------------------------ LoRaWAN

def test_lorawan_abp_default_keys_counter_and_nonce():
    from app.wireless import analyze_wireless

    app_key = "00" * 16
    result = analyze_wireless({"lorawan": {
        "activation": "ABP", "app_key": app_key, "nwk_key": app_key,
        "frame_counter_reset_allowed": True, "dev_nonce_reuse": True,
        "lorawan_version": "1.0.2"}})
    ks = kinds(result.findings)
    assert "lorawan-abp-static-session-keys" in ks
    assert "lorawan-default-key" in ks
    assert "lorawan-frame-counter-reset" in ks
    assert "lorawan-devnonce-reuse" in ks
    assert app_key not in json.dumps(result.to_dict())

    same_key = analyze_wireless({"lorawan": {
        "activation": "OTAA", "app_key": "b2" * 16, "nwk_key": "b2" * 16,
        "lorawan_version": "1.1"}})
    assert "lorawan-shared-app-nwk-key" in kinds(same_key.findings)

    clean = analyze_wireless({"lorawan": {
        "activation": "OTAA", "app_key": "b2" * 16, "nwk_key": "c3" * 16,
        "frame_counter_reset_allowed": False, "lorawan_version": "1.1"}})
    assert clean.findings == []
    # Absence of key material is not a finding.
    assert analyze_wireless({"lorawan": {"activation": "OTAA"}}).findings == []


def test_lorawan_text_config_routing_and_redaction():
    from app.wireless import analyze_wireless

    text = ("lorawan:\n  activation: ABP\n"
            "  app_key: 00000000000000000000000000000000\n")
    result = analyze_wireless(text)
    assert "lorawan-abp-static-session-keys" in kinds(result.findings)
    assert "00000000000000000000000000000000" not in json.dumps(
        result.to_dict())


# ------------------------------------------------------------------ NFC/RFID

def test_nfc_rfid_reader_config_interplay():
    from app.wireless import analyze_wireless

    result = analyze_wireless({"rfid": {
        "card_type": "MIFARE Classic 1K",
        "default_key": "FFFFFFFFFFFF",
        "uid_only_auth": True,
        "wiegand_bits": 26,
        "osdp_secure_channel": False,
        "ndef_writable": True, "ndef_locked": False}})
    ks = kinds(result.findings)
    assert "rfid-default-card-key" in ks
    assert "rfid-uid-only-auth" in ks
    assert "rfid-wiegand-plaintext" in ks
    assert "nfc-ndef-writable-unlocked" in ks
    assert "ffffffffffff" not in json.dumps(result.to_dict()).lower()

    clean = analyze_wireless({"rfid": {
        "card_type": "MIFARE DESFire EV3", "uid_only_auth": False,
        "osdp_secure_channel": True, "ndef_writable": False}})
    assert clean.findings == []


# ------------------------------------------------------- absence / bounds

def test_absence_is_possible_not_asserted_and_minimal_inputs_clean():
    from app.wireless import analyze_wireless

    # No optional posture fields at all: nothing invented.
    assert analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01",
         "encryption": "WPA2-PSK", "cipher": "CCMP"}]}).findings == []
    assert analyze_wireless({"bluetooth_devices": [
        {"name": "Sensor-9", "address": "00:11:22:33:44:88"}]}).findings == []
    assert analyze_wireless({}).findings == []
    assert analyze_wireless({"thread": {}, "matter": {},
                             "lorawan": {}, "rfid": {}}).findings == []

    result = analyze_wireless({"access_points": [
        {"ssid": "Corp", "bssid": "AA:BB:CC:00:00:01", "channel": 36,
         "encryption": "WPA2/WPA3-TRANSITION", "cipher": "CCMP",
         "pmf": "optional", "ieee80211r": True, "ft_psk": True,
         "signal_dbm": -55}]})
    assert result.findings
    assert all(f.tier == "observed" for f in result.findings)
    assert all(f.confidence in ("LIKELY", "POSSIBLE", "INFO")
               for f in result.findings)


def test_new_secret_fields_redacted_by_helper():
    from app.wireless import redact_text

    out = redact_text(
        "app_key=deadbeefcafe1234 setup_pin=20202021 "
        "commissioning_credential=hunter2secret dsk=12345-67890 "
        "nwk_key=cafebabecafe1234")
    for secret in ("deadbeefcafe1234", "20202021", "hunter2secret",
                   "12345-67890", "cafebabecafe1234"):
        assert secret not in out
