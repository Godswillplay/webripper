"""Round 6 IoT/embedded/OT lane tests (provided data only, offline)."""
from __future__ import annotations

import json
import os

from app.models import RipReport, RipperSettings, Severity


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


def blob_of(result):
    return json.dumps(result.to_dict())


# --------------------------------------------------------------- firmware fs
INVENTORY = [
    {"path": "/bin/busybox", "mode": "-rwsr-xr-x", "owner": "root", "size": 700000},
    {"path": "/bin/sh", "mode": "lrwxrwxrwx", "symlink_target": "busybox"},
    {"path": "/usr/sbin/telnetd", "mode": "-rwxr-xr-x", "owner": "root"},
    {"path": "/usr/sbin/gdbserver", "mode": "-rwxr-xr-x", "owner": "root"},
    {"path": "/etc/config/network", "mode": "-rw-rw-rw-", "owner": "root"},
    {"path": "/etc/dropbear/dropbear_rsa_host_key", "mode": "-rw-r--r--"},
    {"path": "/root/.ssh/authorized_keys", "mode": "-rw-------"},
    {"path": "/usr/lib/libssl.so.1.0.2", "mode": "-rwxr-xr-x"},
    {"path": "/bin/ls", "mode": "-rwxr-xr-x", "owner": "root"},
    {"path": "/etc/passwd", "mode": "-rw-r--r--", "owner": "root"},
]


def test_firmware_inventory_findings():
    from app.iot_ot import analyze_firmware_inventory

    findings = analyze_firmware_inventory(INVENTORY, source="rootfs")
    found = kinds(findings)
    assert "firmware-setuid-binary" in found
    assert "firmware-cleartext-service" in found
    assert "firmware-debug-tool" in found
    assert "firmware-world-writable" in found
    assert "firmware-private-key-file" in found
    assert "firmware-hardcoded-ssh-key" in found
    assert "old-component-version" in found  # libssl 1.0.2 in path
    assert all(f.tier == "observed" for f in findings)
    assert all(f.category == "iot_ot" for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    # ordinary binaries / passwd stay silent
    flagged = " ".join(f.file_path for f in findings)
    assert "/bin/ls" not in flagged


def test_firmware_inventory_octal_modes_and_ls_text():
    from app.iot_ot import analyze_firmware_inventory

    findings = analyze_firmware_inventory([
        {"path": "/usr/bin/su-helper", "mode": "4755"},
        {"path": "/usr/bin/group-tool", "mode": 0o2755},
        {"path": "/tmp/shared.sh", "mode": "0777"},
    ])
    found = kinds(findings)
    assert "firmware-setuid-binary" in found
    assert "firmware-setgid-binary" in found
    assert "firmware-world-writable" in found

    text = (
        "-rwsr-xr-x 1 root root 4096 Jan  5 10:00 /bin/busybox\n"
        "drwxrwxrwx 2 root root 4096 Jan  5 10:00 /etc/config\n"
        "-rwxr-xr-x 1 root root 4096 Jan  5 10:00 /bin/ls\n"
    )
    found = kinds(analyze_firmware_inventory(text))
    assert "firmware-setuid-binary" in found
    assert "firmware-world-writable" in found


def test_firmware_inventory_hardened_silent():
    from app.iot_ot import analyze_firmware_inventory

    assert analyze_firmware_inventory([
        {"path": "/bin/busybox", "mode": "-rwxr-xr-x", "owner": "root"},
        {"path": "/usr/sbin/dropbear", "mode": "-rwxr-xr-x", "owner": "root"},
        {"path": "/etc/config/network", "mode": "-rw-------", "owner": "root"},
        {"path": "/etc/ssl/certs/ca.pem", "mode": "-rw-r--r--"},
        {"path": "/usr/lib/libssl.so.3", "mode": "-rwxr-xr-x"},
    ]) == []


# ------------------------------------------------------------ config text
BAD_CONFIG = """\
# vendor config
admin_username=admin
admin_password=admin
wifi_psk=Sup3rSecretPSKvalue
api_key=AKIAIOSFODNN7EXAMPLE
snmp_community=public
snmp_version=v2c
telnet_enable=1
ftp_enable=true
http_admin_enable=1
https_enable=0
debug_enable=true
serial_console_root_shell=1
firmware_verify_signature=false
update_url=http://updates.example.invalid/fw.bin
wpa_mode=wep
ssl_protocol=sslv3
BusyBox v1.23.2 multi-call binary
OpenSSL 1.0.2k  26 Jan 2017
Linux version 3.10.14 (builder@host) gcc
-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBAKsecretkeymaterialhere
-----END RSA PRIVATE KEY-----
"""


def test_config_text_findings_and_redaction():
    from app.iot_ot import analyze_config_text

    findings = analyze_config_text(BAD_CONFIG, source="device.conf")
    found = kinds(findings)
    assert "default-credentials" in found
    assert "hardcoded-credential" in found
    assert "hardcoded-private-key" in found
    assert "default-snmp-community" in found
    assert "snmp-cleartext-version" in found
    assert "cleartext-service-enabled" in found
    assert "cleartext-management-http" in found
    assert "debug-interface-enabled" in found
    assert "unsigned-update" in found
    assert "cleartext-update-channel" in found
    assert "weak-crypto-config" in found
    assert "old-component-version" in found
    blob = json.dumps([{"t": f.title, "d": f.description, "e": f.evidence,
                        "m": f.metadata} for f in findings])
    for secret in ("Sup3rSecretPSKvalue", "AKIAIOSFODNN7EXAMPLE",
                   "secretkeymaterialhere", "admin_password=admin"):
        assert secret not in blob
    assert all(f.tier == "observed" for f in findings)
    assert all(len(f.evidence) <= 400 for f in findings)


def test_init_script_cleartext_services():
    from app.iot_ot import analyze_config_text

    init = """\
#!/bin/sh
/usr/sbin/telnetd -l /bin/sh &
/usr/sbin/vsftpd /etc/vsftpd.conf &
tftpd -s /srv/tftp &
# /usr/sbin/telnetd disabled in hardened build
dropbear -R
"""
    findings = analyze_config_text(init, source="rcS")
    clear = [f for f in findings
             if f.metadata.get("kind") == "cleartext-service-enabled"]
    assert len(clear) >= 2
    # commented-out line must not add a second telnetd finding
    assert sum("telnet" in f.title.lower() for f in clear) == 1


def test_config_text_hardened_silent():
    from app.iot_ot import analyze_config_text

    hardened = """\
admin_username=operator
admin_password=${VAULT_ADMIN_PASSWORD}
wifi_psk=${WIFI_PSK}
snmp_version=v3
snmp_security_level=authPriv
telnet_enable=0
ftp_enable=false
https_enable=1
http_admin_enable=0
debug_enable=false
firmware_verify_signature=true
update_url=https://updates.example.invalid/fw.bin
wpa_mode=wpa3
ssl_protocol=tls1.3
BusyBox v1.36.1 multi-call binary
OpenSSL 3.0.13 30 Jan 2024
Linux version 6.1.0 (builder@host) gcc
"""
    assert analyze_config_text(hardened, source="device.conf") == []


def test_default_cred_pairs_and_snmp_private():
    from app.iot_ot import analyze_default_credentials

    findings = analyze_default_credentials(
        "username=ubnt\npassword=ubnt\nrocommunity private\n")
    found = kinds(findings)
    assert "default-credentials" in found
    assert "default-snmp-community" in found
    blob = json.dumps([f.evidence + f.description for f in findings])
    assert "password=ubnt" not in blob and "ubnt:ubnt" not in blob
    # changed password + non-default community: silent
    assert analyze_default_credentials(
        "username=ubnt\npassword=Xk9!long-unique-value\n"
        "rocommunity n0t-default-community\n") == []


# ------------------------------------------------------------------- passwd
def test_passwd_backdoor_accounts():
    from app.iot_ot import analyze_passwd

    passwd = """\
root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
support:x:0:0:support:/home/support:/bin/sh
factory:x:1001:1001:factory:/home/factory:/bin/sh
emptyuser::1002:1002::/home/empty:/bin/sh
operator:x:1003:1003:op:/home/operator:/bin/sh
"""
    findings = analyze_passwd(passwd, source="passwd")
    found = kinds(findings)
    assert "passwd-uid0-account" in found
    assert "passwd-empty-password" in found
    assert "passwd-backdoor-ish-account" in found
    flagged = " ".join(f.title for f in findings)
    assert "operator" not in flagged and "daemon" not in flagged


def test_shadow_weak_hash_redacted():
    from app.iot_ot import analyze_passwd

    shadow = (
        "root:$1$salt$abcdefghijklmnopqrstuv:19000:0:99999:7:::\n"
        "operator:$6$rounds=5000$salt$longhashvaluehere:19000:0:99999:7:::\n"
        "daemon:*:19000:0:99999:7:::\n"
    )
    findings = analyze_passwd(shadow, source="shadow")
    assert "weak-password-hash" in kinds(findings)
    blob = json.dumps([f.evidence + f.description for f in findings])
    assert "abcdefghijklmnopqrstuv" not in blob
    assert "longhashvaluehere" not in blob


# --------------------------------------------------------------------- MQTT
BAD_MQTT = """\
listener 1883 0.0.0.0
allow_anonymous true
# no acl_file configured
connection bridge1
address broker.example.invalid:1883
remote_username bridgeuser
remote_password BridgeSecretValue9
topic # both 0
"""


def test_mqtt_broker_config_findings():
    from app.iot_ot import analyze_mqtt_config

    findings = analyze_mqtt_config(BAD_MQTT, source="mosquitto.conf")
    found = kinds(findings)
    assert "mqtt-anonymous-auth" in found
    assert "mqtt-acl-absent" in found
    assert "mqtt-plaintext-listener" in found
    assert "mqtt-plaintext-credentials" in found
    assert "mqtt-acl-wildcard-write" in found
    blob = json.dumps([f.evidence + f.description for f in findings])
    assert "BridgeSecretValue9" not in blob
    assert all(f.tier == "observed" for f in findings)


def test_mqtt_hardened_silent():
    from app.iot_ot import analyze_mqtt_config

    hardened = """\
listener 8883
allow_anonymous false
password_file /etc/mosquitto/passwd
acl_file /etc/mosquitto/acl
cafile /etc/mosquitto/ca.crt
certfile /etc/mosquitto/server.crt
keyfile /etc/mosquitto/server.key
require_certificate true
"""
    assert analyze_mqtt_config(hardened, source="mosquitto.conf") == []


def test_mqtt_topics_exposure():
    from app.iot_ot import analyze_mqtt_topics

    topics = [
        {"topic": "home/livingroom/temperature", "retained": True},
        {"topic": "factory/line1/command", "retained": True,
         "acl": "readwrite #"},
        {"topic": "device/config/credentials", "retained": True,
         "payload": "password=TopicSecretValue7"},
        {"topic": "$SYS/broker/clients/connected", "retained": False},
        "#",
        "sensors/+/set",
    ]
    findings = analyze_mqtt_topics(topics, source="topics.json")
    found = kinds(findings)
    assert "mqtt-wildcard-topic-exposure" in found
    assert "mqtt-retained-sensitive-topic" in found
    assert "mqtt-retained-secret-payload" in found
    assert "mqtt-sys-topic-exposure" in found
    blob = json.dumps([f.evidence + f.description for f in findings])
    assert "TopicSecretValue7" not in blob
    # plain telemetry topics are silent
    assert analyze_mqtt_topics([
        {"topic": "home/livingroom/temperature", "retained": True},
        "home/kitchen/humidity",
    ]) == []


def test_mqtt_password_file_plaintext_vs_hashed():
    from app.iot_ot import analyze_mqtt_config

    plain = analyze_mqtt_config(
        "listener 8883\nallow_anonymous false\n"
        "password_file /etc/mosquitto/passwd\n"
        "acl_file /etc/mosquitto/acl\n"
        "cafile /etc/mosquitto/ca.crt\n"
        "device1:PlaintextPwValue3\n", source="mosquitto.conf")
    assert "mqtt-plaintext-credentials" in kinds(plain)
    blob = json.dumps([f.evidence + f.description for f in plain])
    assert "PlaintextPwValue3" not in blob


# ------------------------------------------------------------------- Modbus
BAD_MODBUS = {
    "config": {
        "protocol": "modbus-tcp", "port": 502, "bind": "0.0.0.0",
        "authentication": "none", "tls": False,
        "function_codes": [3, 6, 16],
        "network": {"segmentation": "none", "internet_facing": True},
    },
    "registers": [
        {"address": 40001, "name": "temperature", "access": "read"},
        {"address": 40002, "name": "pressure_setpoint", "access": "readwrite"},
        {"address": 40003, "name": "emergency_stop", "access": "write",
         "safety_critical": True},
        {"address": 1, "name": "pump_relay", "type": "coil",
         "access": "readwrite"},
    ],
}


def test_modbus_findings():
    from app.iot_ot import analyze_modbus

    findings = analyze_modbus(BAD_MODBUS, source="modbus.json")
    found = kinds(findings)
    assert "modbus-write-function-exposed" in found
    assert "modbus-safety-register-writable" in found
    assert "modbus-writable-register" in found
    assert "modbus-unauthenticated" in found
    assert "ot-no-segmentation" in found
    assert "ot-internet-exposed" in found
    safety = [f for f in findings
              if f.metadata.get("kind") == "modbus-safety-register-writable"]
    assert safety and safety[0].severity in (Severity.HIGH, Severity.CRITICAL)
    assert all(f.tier == "observed" for f in findings)


def test_modbus_hardened_silent():
    from app.iot_ot import analyze_modbus

    hardened = {
        "config": {
            "protocol": "modbus-tcp", "port": 802, "bind": "10.20.0.5",
            "authentication": "tls-client-cert", "tls": True,
            "function_codes": [3, 4],
            "network": {"segmentation": "ot-vlan", "firewall": "allowlist",
                        "internet_facing": False},
        },
        "registers": [
            {"address": 40001, "name": "temperature", "access": "read"},
            {"address": 40002, "name": "pressure_setpoint", "access": "read"},
        ],
    }
    assert analyze_modbus(hardened) == []


def test_modbus_csv_register_map():
    from app.iot_ot import analyze_modbus

    csv_text = ("address,name,access\n"
                "40001,temperature,read\n"
                "40002,valve_open,readwrite\n")
    findings = analyze_modbus(csv_text, source="registers.csv")
    assert "modbus-safety-register-writable" in kinds(findings)


def test_ot_protocol_configs():
    from app.iot_ot import analyze_ot_config

    bacnet = analyze_ot_config(
        "bacnet_enable=1\nbacnet_port=47808\nbbmd_enable=true\n"
        "foreign_device_registration=true\n"
        "bacnet_write_property=true\nreinitialize_device=true\n"
        "bacnet_sc=false\n", source="bacnet.conf")
    found = kinds(bacnet)
    assert "bacnet-bbmd-foreign-device" in found
    assert "bacnet-dangerous-service" in found

    dnp3 = analyze_ot_config(
        {"protocol": "dnp3", "port": 20000,
         "secure_authentication": False,
         "controls": ["direct_operate", "select_before_operate"]},
        source="dnp3.json")
    found = kinds(dnp3)
    assert "dnp3-no-secure-auth" in found
    assert "dnp3-control-exposed" in found

    s7 = analyze_ot_config(
        "s7_protection_level=none\nput_get_enable=true\n"
        "plc_web_server=true\ns7_password=\n", source="s7.conf")
    found = kinds(s7)
    assert "s7-put-get-enabled" in found
    assert "s7-no-protection" in found

    hardened = analyze_ot_config(
        {"protocol": "dnp3", "secure_authentication": True,
         "network": {"segmentation": "ot-vlan"}}, source="dnp3.json")
    assert hardened == []


# --------------------------------------------------------------------- UPnP
UPNP_XML = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <friendlyName>Home Router</friendlyName>
  <manufacturer>ExampleCorp</manufacturer>
  <modelName>RouterX</modelName>
  <modelNumber>1.0</modelNumber>
  <presentationURL>http://192.168.1.1/</presentationURL>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
    <controlURL>/upnp/control/WANIPConn1</controlURL>
    <eventSubURL>/upnp/event/WANIPConn1</eventSubURL>
    <SCPDURL>/upnp/WANIPConn1.xml</SCPDURL>
   </service>
  </serviceList>
 </device>
</root>
"""

UPNP_SCPD = """<?xml version="1.0"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0"><actionList>
<action><name>AddPortMapping</name></action>
<action><name>DeletePortMapping</name></action>
<action><name>GetExternalIPAddress</name></action>
</actionList></scpd>
"""


def test_upnp_wanipconnection_and_port_mapping():
    from app.iot_ot import analyze_upnp

    findings = analyze_upnp(UPNP_XML, source="desc.xml")
    found = kinds(findings)
    assert "upnp-wanipconnection" in found
    assert "upnp-control-url-exposed" in found
    assert "upnp-no-device-protection" in found

    scpd = analyze_upnp(UPNP_SCPD, source="WANIPConn1.xml")
    assert "upnp-port-mapping-action" in kinds(scpd)

    ssdp = analyze_upnp(
        "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:service:"
        "WANIPConnection:1\r\nLOCATION: http://192.168.1.1:1900/desc.xml\r\n",
        source="ssdp.txt")
    assert "upnp-wanipconnection" in kinds(ssdp)


def test_upnp_hardened_and_xxe_guard():
    from app.iot_ot import analyze_upnp

    renderer = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
<friendlyName>Speaker</friendlyName>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
<controlURL>/upnp/control/AVTransport</controlURL>
</service></serviceList></device></root>"""
    assert analyze_upnp(renderer) == []

    xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM '
           '"file:///etc/passwd">]><root><device><friendlyName>&x;'
           '</friendlyName></device></root>')
    findings = analyze_upnp(xxe)
    assert "root:" not in json.dumps([f.evidence for f in findings])
    assert analyze_upnp("not xml at all <<<") == []


# --------------------------------------------------------------- binary blob
def test_binary_blob_strings_and_versions():
    from app.iot_ot import analyze_binary_blob, extract_strings

    blob = (b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32 +
            b"BusyBox v1.24.1\x00telnetd\x00"
            b"admin:admin\x00password=BlobSecretValue5\x00" +
            "OpenSSL 1.0.2k".encode("utf-16-le") + b"\x00\x00" +
            b"\xff\xfe" * 100)
    strings = extract_strings(blob)
    assert any("BusyBox v1.24.1" in s for s in strings)
    assert any("OpenSSL 1.0.2k" in s for s in strings)
    assert len(extract_strings(b"A" * 100000)) <= 5000

    findings = analyze_binary_blob(blob, source="firmware.bin")
    found = kinds(findings)
    assert "old-component-version" in found
    assert "hardcoded-credential" in found
    assert "default-credentials" in found
    blob_json = json.dumps([f.evidence + f.description for f in findings])
    assert "BlobSecretValue5" not in blob_json
    assert all(f.tier == "observed" for f in findings)


def test_binary_blob_clean_silent():
    from app.iot_ot import analyze_binary_blob

    blob = b"\x7fELF" + b"\x00" * 16 + b"BusyBox v1.36.1\x00dropbear\x00"
    assert analyze_binary_blob(blob) == []


# -------------------------------------------------------------- orchestration
def test_analyze_iot_ot_bundle():
    from app.iot_ot import analyze_iot_ot

    result = analyze_iot_ot({
        "firmware": INVENTORY,
        "configs": {"device.conf": BAD_CONFIG, "mosquitto.conf": BAD_MQTT},
        "mqtt_topics": [{"topic": "#"}],
        "modbus": BAD_MODBUS,
        "upnp": UPNP_XML,
        "passwd": "support:x:0:0::/home/support:/bin/sh\n",
    })
    found = kinds(result.findings)
    for expected in ("firmware-setuid-binary", "default-credentials",
                     "mqtt-anonymous-auth", "mqtt-wildcard-topic-exposure",
                     "modbus-safety-register-writable",
                     "upnp-wanipconnection", "passwd-uid0-account"):
        assert expected in found, expected
    assert result.summary["findings"] == len(result.findings)
    assert result.summary["tier"] == "observed"
    assert result.summary["components"]
    scan = result.to_scan_result()
    assert scan.scanner_name == "iot_ot"
    assert all(f.tier == "observed" for f in scan.findings)
    assert "Sup3rSecretPSKvalue" not in blob_of(result)


def test_analyze_iot_ot_clean_bundle_silent():
    from app.iot_ot import analyze_iot_ot

    result = analyze_iot_ot({
        "firmware": [{"path": "/bin/ls", "mode": "-rwxr-xr-x"}],
        "configs": {"device.conf": "https_enable=1\ntelnet_enable=0\n"},
        "mqtt_topics": ["home/temperature"],
    })
    assert result.findings == []


def test_iot_ot_paths_scanner_and_cli(tmp_path):
    from app.cli import build_parser, run_cli
    from app.iot_ot import IoTOtScanner, analyze_iot_ot_paths

    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "bin").mkdir()
    (rootfs / "etc" / "device.conf").write_text(BAD_CONFIG, encoding="utf-8")
    (rootfs / "etc" / "mosquitto.conf").write_text(BAD_MQTT, encoding="utf-8")
    (rootfs / "etc" / "passwd").write_text(
        "support:x:0:0::/home/support:/bin/sh\n", encoding="utf-8")
    (rootfs / "desc.xml").write_text(UPNP_XML, encoding="utf-8")
    (rootfs / "modbus.json").write_text(json.dumps(BAD_MODBUS),
                                        encoding="utf-8")
    busybox = rootfs / "bin" / "busybox"
    busybox.write_bytes(b"\x7fELF" + b"\x00" * 16 + b"BusyBox v1.23.2\x00")
    os.chmod(busybox, 0o4755)

    result = analyze_iot_ot_paths([str(rootfs)])
    found = kinds(result.findings)
    for expected in ("firmware-setuid-binary", "default-credentials",
                     "mqtt-anonymous-auth", "upnp-wanipconnection",
                     "modbus-safety-register-writable",
                     "passwd-uid0-account", "old-component-version"):
        assert expected in found, expected
    assert result.summary["files_examined"] >= 6
    assert "Sup3rSecretPSKvalue" not in blob_of(result)

    settings = RipperSettings(url="", iot_ot_paths=[str(rootfs)])
    scan = IoTOtScanner(RipReport(url=""), settings).scan()
    assert scan.scanner_name == "iot_ot" and scan.findings
    assert settings.to_dict()["iot_ot_paths"] == [str(rootfs)]

    opts = build_parser().parse_args(
        ["--iot-ot", str(rootfs), "--iot-ot", str(rootfs / "desc.xml")])
    assert opts.iot_ot_paths == [str(rootfs), str(rootfs / "desc.xml")]

    out = tmp_path / "report.json"
    rc = run_cli(["--iot-ot", str(rootfs), "--json", str(out), "--quiet"])
    assert rc in (0, 2)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["iot_ot"]["summary"]["findings"] >= 1
    assert any(s["scanner_name"] == "iot_ot" for s in doc["scans"])
    assert all(f["tier"] == "observed"
               for s in doc["scans"] for f in s["findings"])
    assert "Sup3rSecretPSKvalue" not in out.read_text(encoding="utf-8")


def test_iot_ot_missing_path_and_bounds(tmp_path):
    from app.iot_ot import analyze_iot_ot_paths

    result = analyze_iot_ot_paths([str(tmp_path / "nope")])
    assert result.findings == []
    assert result.errors

    big = tmp_path / "big.conf"
    big.write_text("x=1\n" * 300000, encoding="utf-8")  # > size cap
    result = analyze_iot_ot_paths([str(big)])
    assert any("size cap" in e or "skipped" in e for e in result.errors)


def test_universal_input_iot_ot_lane(tmp_path):
    from app.universal import run_universal_lanes

    payload = {"iot_ot": {"configs": {"mosquitto.conf": BAD_MQTT}}}
    path = tmp_path / "universal.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    settings = RipperSettings(url="", mode="audit",
                              universal_input_file=str(path))
    out = run_universal_lanes(settings)
    names = [r.scanner_name for r in out["scan_results"]]
    assert "iot_ot" in names
    assert out["tiers"]["observed"] >= 1


def test_worker_alias_and_scan_plan_family():
    from app.scan_plan import get_scanner_family

    assert get_scanner_family("iot_ot") == "passive"
    # CLI scanner validation accepts the lane + aliases
    from app.cli import _parse_csv_list, _VALID_SCANNERS

    assert _parse_csv_list("iot_ot,iot,ot,firmware", "--scanners",
                           _VALID_SCANNERS)
