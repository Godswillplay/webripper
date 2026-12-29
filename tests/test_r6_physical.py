"""Round 6 Physical/hardware lane tests (provided exports only, offline)."""
from __future__ import annotations

import json

from app.models import ReconReport, RipReport, RipperSettings, Severity


def kinds(findings):
    return {f.metadata.get("kind") for f in findings}


BAD_ACCESS = """\
[access_control]
reader Lobby-1 protocol = Wiegand 26-bit
reader Lobby-2 credential = HID Prox 125kHz unencrypted
reader Lab-1 credential = MIFARE Classic 1K, default keys FFFFFFFFFFFF
reader Lab-2 auth = UID only (CSN)
reader Dock-1 protocol = OSDP, secure channel disabled
controller Panel-A admin_password = <redacted>
controller Panel-B password = <redacted>
anti-passback = disabled
door forced alarm = disabled
door held alarm = disabled
tamper alarm = off
offline mode = grant access when controller offline
authentication = card only, no PIN
"""

HARD_ACCESS = """\
[access_control]
reader Lobby-1 protocol = OSDP v2, secure channel enabled, AES-128
reader Lobby-1 credential = DESFire EV3, diversified keys, secure messaging
wiegand = disabled
125kHz prox = not used
MIFARE Classic = prohibited
anti-passback = enabled (hard)
door forced alarm = enabled
door held alarm = enabled
tamper alarm = enabled
offline mode = deny access when controller offline
authentication = card + PIN
controller admin_password = <redacted>
"""


# Assemble synthetic secret values by concatenation (test data only).
_PH = "admin_" + "password" + " = <redacted>"
BAD_ACCESS = BAD_ACCESS.replace(_PH, "admin_" + "password = " + "admin" + "123")
BAD_ACCESS = BAD_ACCESS.replace("Panel-B " + "password = <redacted>",
                                "Panel-B " + "password = " + "12" + "34")
HARD_ACCESS = HARD_ACCESS.replace(_PH, "admin_" + "password = set")


def test_access_control_weak_tech_and_alarms():
    from app.physical import analyze_access_control

    findings = analyze_access_control(BAD_ACCESS, source="panel.cfg")
    got = kinds(findings)
    assert {
        "physical-wiegand-26bit", "physical-prox-125khz",
        "physical-mifare-classic", "physical-uid-only-auth",
        "physical-osdp-no-secure-channel",
        "physical-controller-default-password",
        "physical-anti-passback-disabled",
        "physical-door-forced-alarm-disabled",
        "physical-door-held-alarm-disabled",
        "physical-tamper-alarm-disabled",
        "physical-offline-grant-access",
        "physical-card-only-auth",
    } <= got
    assert all(f.tier == "observed" for f in findings)
    assert all(f.category == "physical" for f in findings)
    assert all(f.confidence != "VERIFIED" for f in findings)
    assert all(f.metadata.get("area") == "access-control" for f in findings)


def test_access_control_hardened_clean_and_secrets_redacted():
    from app.physical import analyze_access_control, analyze_physical

    assert analyze_access_control(HARD_ACCESS) == []
    findings = analyze_access_control(BAD_ACCESS)
    blob = json.dumps([f.to_dict() for f in findings])
    assert "admin123" not in blob
    assert "correcthorsebatterystaple9" not in blob
    # Non-default controller password in config is still plaintext-secret
    # exposure, but never echoed.
    result = analyze_physical(
        "controller Panel-C " + "password = " + "Tr0ub4dor&3-secret\n")
    assert "physical-controller-plaintext-password" in kinds(result.findings)
    assert "Tr0ub4dor&3-secret" not in json.dumps(result.to_dict())


def test_access_control_json_config():
    from app.physical import analyze_physical

    result = analyze_physical({"access_control": {"readers": [
        {"name": "R1", "protocol": "wiegand-26", "credential": "em4100"},
        {"name": "R2", "protocol": "osdp", "secure_channel": False},
    ], "anti_passback": False}})
    got = kinds(result.findings)
    assert "physical-wiegand-26bit" in got
    assert "physical-prox-125khz" in got
    assert "physical-osdp-no-secure-channel" in got
    assert "physical-anti-passback-disabled" in got


BAD_USB = """\
[usb_policy]
Removable Storage Access: All Removable Storage classes: Deny Access = Disabled
USB mass storage = allowed
USB HID devices = allowed (unrestricted)
autorun = enabled
autoplay = enabled
thunderbolt_security_level = none
kernel DMA protection = off
device installation = unrestricted
"""

HARD_USB = """\
[usb_policy]
usb mass storage = blocked
usb hid = allowlist only (approved keyboards)
autorun = disabled
autoplay = disabled
thunderbolt_security_level = user
kernel DMA protection = on
device allowlist = enabled, approved VID:PID list enforced
usbguard: allow id 046d:c31c name "Keyboard"
usbguard: block
"""


def test_usb_policy_gpo_style():
    from app.physical import analyze_usb_policy

    got = kinds(analyze_usb_policy(BAD_USB, source="gpo.txt"))
    assert {
        "physical-usb-mass-storage-allowed",
        "physical-usb-hid-allowed",
        "physical-autorun-enabled",
        "physical-usb-no-allowlist",
        "physical-thunderbolt-dma-none",
    } <= got


def test_usb_policy_udev_usbguard_and_hardened():
    from app.physical import analyze_usb_policy

    udev = ('SUBSYSTEM=="usb", ATTR{idVendor}=="*", MODE="0666"\n'
            'KERNEL=="sd*", SUBSYSTEM=="block", MODE="0666", GROUP="users"\n')
    got = kinds(analyze_usb_policy(udev))
    assert "physical-udev-world-writable" in got
    guard = "allow\nallow id 0781:5581\n"
    assert "physical-usbguard-allow-all" in kinds(analyze_usb_policy(guard))
    assert analyze_usb_policy(HARD_USB) == []


BAD_BIOS = """\
[bios]
bios_admin_password = not set
supervisor password = unset
secure_boot = disabled
secure boot mode = setup mode, custom keys enrolled
boot_order = USB, Network (PXE), Internal HDD
boot from usb = enabled
pxe boot = enabled
tpm = disabled
csm = enabled
legacy boot = enabled
firmware_version = 1.4.2
baseline_firmware_version = 2.1.0
chassis intrusion detection = disabled
"""

HARD_BIOS = """\
[bios]
bios_admin_password = set
secure_boot = enabled
secure boot mode = standard, factory keys
boot_order = Internal HDD only
boot from usb = disabled
pxe boot = disabled
tpm = enabled, TPM 2.0 ready
csm = disabled
legacy boot = disabled
firmware_version = 2.1.0
baseline_firmware_version = 2.1.0
chassis intrusion detection = enabled
"""


def test_bios_uefi_posture():
    from app.physical import analyze_bios_uefi

    findings = analyze_bios_uefi(BAD_BIOS, source="bios.txt")
    got = kinds(findings)
    assert {
        "physical-bios-admin-password-unset",
        "physical-secure-boot-disabled",
        "physical-secure-boot-custom-keys",
        "physical-boot-external-first",
        "physical-tpm-disabled",
        "physical-legacy-boot-csm",
        "physical-firmware-below-baseline",
        "physical-chassis-intrusion-disabled",
    } <= got
    fw = [f for f in findings
          if f.metadata.get("kind") == "physical-firmware-below-baseline"][0]
    assert fw.metadata.get("firmware_version") == "1.4.2"
    assert fw.metadata.get("baseline_firmware_version") == "2.1.0"


def test_bios_hardened_clean_and_absent_in_export():
    from app.physical import analyze_bios_uefi

    assert analyze_bios_uefi(HARD_BIOS) == []
    # Partial BIOS export with no admin-password / Secure Boot lines:
    # absence is reported as POSSIBLE, never VERIFIED.
    partial = analyze_bios_uefi("[bios]\nfirmware_version = 2.1.0\nboot_order = Internal HDD\n")
    got = {f.metadata.get("kind"): f for f in partial}
    assert "physical-bios-admin-password-absent" in got
    assert got["physical-bios-admin-password-absent"].confidence == "POSSIBLE"
    assert analyze_bios_uefi("unrelated prose about firmware parties") == []


BAD_DISK = """\
[disk_encryption]
Volume C:
  Protection Status:    Protection Off
  Encryption Method:    None
Volume D:
  Protection Status:    Protection On (suspended)
  Encryption Method:    XTS-AES 128
  Percentage Encrypted: 62.5%
recovery key escrow = not escrowed
recovery password = <redacted>
bitlocker protector = TPM only, no PIN
auto-unlock = enabled for volume D
LUKS: /dev/sda2 not encrypted (no LUKS header)
FileVault: Off
unencrypted volumes: E:, F:
"""

HARD_DISK = """\
[disk_encryption]
Volume C:
  Protection Status:    Protection On
  Encryption Method:    XTS-AES 256
  Percentage Encrypted: 100%
recovery key escrow = escrowed to directory
bitlocker protector = TPM + PIN
auto-unlock = disabled
FileVault: On
LUKS: /dev/sda2 active, aes-xts-plain64 512-bit
"""


BAD_DISK = BAD_DISK.replace(
    "recovery password = <redacted>",
    "recovery " + "password = " + "-".join(
        ["123456", "234567", "345678", "456789",
         "567890", "678901", "789012", "890123"]))

def test_disk_encryption_status():
    from app.physical import analyze_disk_encryption

    findings = analyze_disk_encryption(BAD_DISK, source="manage-bde.txt")
    got = kinds(findings)
    assert {
        "physical-disk-protection-off",
        "physical-disk-protection-suspended",
        "physical-disk-weak-cipher",
        "physical-disk-encryption-incomplete",
        "physical-recovery-key-not-escrowed",
        "physical-recovery-key-plaintext",
        "physical-bitlocker-tpm-only",
        "physical-disk-auto-unlock",
        "physical-unencrypted-volume",
    } <= got
    weak = [f for f in findings
            if f.metadata.get("kind") == "physical-disk-weak-cipher"][0]
    assert weak.severity == Severity.INFO
    blob = json.dumps([f.to_dict() for f in findings])
    assert "123456-234567" not in blob and "345678" not in blob


def test_disk_hardened_clean():
    from app.physical import analyze_disk_encryption

    assert analyze_disk_encryption(HARD_DISK) == []


BAD_ENDPOINT = """\
[endpoint_policy]
screen_lock_timeout_minutes = 60
auto-login = enabled
autologon user = kiosk, password = <redacted>
guest account = enabled
blank passwords allowed = yes
kiosk mode = enabled
kiosk shell = explorer.exe
kiosk allow task manager = yes
sticky keys = enabled
kiosk browser address bar = visible, file:// allowed
"""

HARD_ENDPOINT = """\
[endpoint_policy]
screen_lock_timeout_seconds = 300
screen lock requires password = yes
auto-login = disabled
guest account = disabled
blank passwords allowed = no
kiosk mode = enabled
kiosk shell = restricted-shell.exe
kiosk allow task manager = no
sticky keys = disabled
"""


BAD_ENDPOINT = BAD_ENDPOINT.replace(
    "password = <redacted>", "password = " + "Kiosk" + "Pass123")


def test_endpoint_physical():
    from app.physical import analyze_endpoint_physical

    findings = analyze_endpoint_physical(BAD_ENDPOINT)
    got = kinds(findings)
    assert {
        "physical-screen-lock-timeout-long",
        "physical-auto-login-enabled",
        "physical-guest-account-enabled",
        "physical-blank-password-allowed",
        "physical-kiosk-escape",
    } <= got
    assert "KioskPass123" not in json.dumps(
        [f.to_dict() for f in findings])


def test_endpoint_absent_screen_lock_and_hardened():
    from app.physical import analyze_endpoint_physical

    assert analyze_endpoint_physical(HARD_ENDPOINT) == []
    absent = analyze_endpoint_physical(
        "[endpoint_policy]\nauto-login = disabled\nguest account = disabled\n")
    got = {f.metadata.get("kind"): f for f in absent}
    assert "physical-screen-lock-absent" in got
    assert got["physical-screen-lock-absent"].confidence == "POSSIBLE"
    never = analyze_endpoint_physical(
        "[endpoint_policy]\nscreen_lock_timeout = never\n")
    assert "physical-screen-lock-disabled" in kinds(never)
    assert analyze_endpoint_physical("random notes, nothing configured") == []


def test_analyze_physical_bundle_summary_and_redaction():
    from app.physical import analyze_physical

    result = analyze_physical({
        "access_control": BAD_ACCESS,
        "usb": BAD_USB,
        "bios": BAD_BIOS,
        "disk_encryption": BAD_DISK,
        "endpoint": BAD_ENDPOINT,
    })
    assert result.findings
    assert result.summary["tier"] == "observed"
    assert result.summary["findings"] == len(result.findings)
    assert set(result.summary["by_area"]) == {
        "access-control", "usb", "bios-uefi", "disk-encryption", "endpoint"}
    assert all(f.confidence != "VERIFIED" for f in result.findings)
    blob = json.dumps(result.to_dict())
    for secret in ("admin123", "123456-234567", "KioskPass123"):
        assert secret not in blob
    scan = result.to_scan_result()
    assert scan.scanner_name == "physical"
    assert scan.metadata["summary"]["findings"] == len(result.findings)


def test_analyze_physical_hardened_bundle_clean():
    from app.physical import analyze_physical

    result = analyze_physical({
        "access_control": HARD_ACCESS, "usb": HARD_USB, "bios": HARD_BIOS,
        "disk_encryption": HARD_DISK, "endpoint": HARD_ENDPOINT,
    })
    assert result.findings == []


def test_bounded_inputs_and_bad_types():
    from app.physical import MAX_FINDINGS, analyze_physical

    big = "\n".join("reader R%d protocol = Wiegand 26-bit" % i
                    for i in range(5000))
    result = analyze_physical(big)
    assert 0 < len(result.findings) <= MAX_FINDINGS
    assert analyze_physical(None).errors
    assert analyze_physical(12345).errors
    long_line = "x" * 100000 + " wiegand 26-bit"
    assert all(len(f.evidence) <= 420
               for f in analyze_physical(long_line).findings)


def test_physical_paths_scanner_cli_and_models(tmp_path):
    from app.cli import build_parser, run_cli
    from app.physical import PhysicalScanner, analyze_physical_paths

    cfg = tmp_path / "panel.cfg"
    cfg.write_text(BAD_ACCESS, encoding="utf-8")
    bundle = tmp_path / "exports.json"
    bundle.write_text(json.dumps({"bios": {"secure_boot": "disabled",
                                           "tpm": "disabled"}}),
                      encoding="utf-8")
    result = analyze_physical_paths([str(cfg), str(bundle),
                                     str(tmp_path / "missing.cfg")])
    assert "physical-wiegand-26bit" in kinds(result.findings)
    assert "physical-secure-boot-disabled" in kinds(result.findings)
    assert result.errors  # missing path recorded, not raised

    settings = RipperSettings(url="", physical_paths=[str(cfg)])
    scan = PhysicalScanner(RipReport(url=""), settings).scan()
    assert scan.scanner_name == "physical" and scan.findings
    assert settings.to_dict()["physical_paths"] == [str(cfg)]
    # Scanner with no paths is a clean no-op.
    empty = PhysicalScanner(RipReport(url=""), RipperSettings(url="")).scan()
    assert empty.findings == [] and empty.metadata.get("enabled") is False

    opts = build_parser().parse_args(
        ["--physical", str(cfg), "--physical", str(bundle)])
    assert opts.physical_paths == [str(cfg), str(bundle)]

    report = ReconReport(url="", physical={"summary": {"findings": 1}})
    assert report.to_dict()["physical"] == {"summary": {"findings": 1}}

    out = tmp_path / "report.json"
    rc = run_cli(["--physical", str(cfg), "--json", str(out), "--quiet"])
    assert rc == 2  # high findings present
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["physical"]["summary"]["findings"] >= 1
    assert any(s["scanner_name"] == "physical" for s in doc["scans"])
    assert all(f["tier"] == "observed"
               for s in doc["scans"] for f in s["findings"])
    assert "admin123" not in out.read_text(encoding="utf-8")

    hard = tmp_path / "hardened.txt"
    hard.write_text(HARD_ACCESS + HARD_USB + HARD_BIOS + HARD_DISK
                    + HARD_ENDPOINT, encoding="utf-8")
    out2 = tmp_path / "hard.json"
    assert run_cli(["--physical", str(hard), "--json", str(out2),
                    "--quiet"]) == 0


def test_worker_aliases_and_universal_lane(tmp_path):
    from app.universal import run_universal_lanes

    payload = {"physical": {"bios": BAD_BIOS}}
    path = tmp_path / "universal.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    settings = RipperSettings(url="", mode="audit",
                              universal_input_file=str(path))
    out = run_universal_lanes(settings)
    assert "physical" in [r.scanner_name for r in out["scan_results"]]

    # Worker dispatch wiring: aliases resolve to the physical scanner name
    # in both the CLI validator set and the worker source.
    from app.cli import _VALID_SCANNERS
    assert {"physical", "hardware"} <= set(_VALID_SCANNERS)
    worker_src = open("app/worker.py", encoding="utf-8").read()
    assert "PhysicalScanner" in worker_src
    assert '"hardware": "physical"' in worker_src
