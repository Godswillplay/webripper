"""Wave 6 lane 2: firmware unpacking, OT protocol packs, pcap correlation.

All fixtures are synthetic and built locally; nothing is transmitted,
extracted to disk, or contacted.
"""
from __future__ import annotations

import io
import json
import struct
import tarfile
import zipfile
import zlib

import pytest


def kinds(findings):
    return [f.metadata.get("kind") for f in findings]


def make_zip(members, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in members.items():
            if isinstance(data, tuple):  # (bytes, external mode)
                info = zipfile.ZipInfo(name)
                info.external_attr = data[1] << 16
                zf.writestr(info, data[0])
            else:
                zf.writestr(name, data)
    return buf.getvalue()


def make_tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            if isinstance(data, tuple):
                payload, mode = data
            else:
                payload, mode = data, 0o644
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = mode
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def make_cpio(entries):
    out = b""
    for name, data, mode in entries:
        name_b = name.encode() + b"\x00"
        fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                  len(name_b), 0]
        header = b"070701" + b"".join(b"%08x" % f for f in fields)
        out += header + name_b
        out += b"\x00" * (-(len(header) + len(name_b)) % 4)
        out += data + b"\x00" * (-len(data) % 4)
    name_b = b"TRAILER!!!\x00"
    fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name_b), 0]
    header = b"070701" + b"".join(b"%08x" % f for f in fields)
    out += header + name_b + b"\x00" * (-(len(header) + len(name_b)) % 4)
    return out


def squashfs_header(version=(4, 0), bytes_used=4096, inodes=42):
    # magic, inodes, mkfs_time, block_size, fragments, compression,
    # block_log, flags, no_ids, s_major, s_minor, root_inode,
    # bytes_used, id_table, xattr, inode_table, directory_table,
    # fragment_table, export_table  (little-endian superblock)
    return struct.pack(
        "<IIIIIHHHHHHQQQQQQQQ", 0x73717368, inodes, 1700000000, 131072,
        3, 1, 17, 0, 1, version[0], version[1], 0, bytes_used,
        0, 0xFFFFFFFFFFFFFFFF, 0, 0, 0, 0)


# --------------------------------------------------------------- firmware

def test_unsigned_update_zip_with_embedded_secrets_and_setuid():
    from app.iot_firmware import analyze_firmware_image
    image = make_zip({
        "manifest.json": json.dumps({
            "firmware_version": "1.2.3", "model": "router-x",
            "allow_downgrade": True,
            "update_url": "http://updates.example.invalid/fw.bin",
            "hash_algorithm": "md5"}),
        "rootfs/etc/shadow": b"root:$6$rounds=5000$saltsalt$hashhash:19000:0:99999:7:::\n",
        "rootfs/etc/device.conf": "admin_password=Sup3rSecretValue99\ntelnet_enable=1\n",
        "rootfs/usr/bin/helper": (b"\x7fELF" + b"\x00" * 64, 0o104755),
        "rootfs/etc/ssh_host_key": b"-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n",
    })
    result = analyze_firmware_image(image, source="update.zip")
    found = kinds(result.findings)
    assert "firmware-unsigned-update-image" in found
    assert "firmware-weak-update-integrity" in found
    assert "firmware-downgrade-allowed" in found
    assert "cleartext-update-channel" in found
    assert "firmware-setuid-binary" in found
    assert "hardcoded-credential" in found or "default-credentials" in found
    assert any("private-key" in k for k in found)
    blob = json.dumps(result.to_dict())
    assert "Sup3rSecretValue99" not in blob
    assert "hashhash" not in blob
    assert "Zm9v" not in blob
    assert all(f.tier == "observed" for f in result.findings)
    assert result.summary["format"] == "zip"
    assert result.summary["members"] >= 5


def test_signed_update_zip_is_clean():
    from app.iot_firmware import analyze_firmware_image
    image = make_zip({
        "manifest.json": json.dumps({
            "firmware_version": "2.0.0", "model": "router-x",
            "signature": "manifest.sig", "hash_algorithm": "sha256",
            "anti_rollback": True,
            "update_url": "https://updates.example.invalid/fw.bin"}),
        "manifest.sig": b"\x30" * 128,
        "rootfs/bin/busybox": (b"\x7fELF" + b"\x00" * 32, 0o100755),
        "rootfs/etc/config": "https_enable=1\ntelnet_enable=0\n",
    })
    result = analyze_firmware_image(image, source="update.zip")
    assert [f for f in result.findings
            if f.severity.value not in ("INFO",)] == []


def test_plain_document_zip_is_not_an_unsigned_firmware():
    from app.iot_firmware import analyze_firmware_image
    image = make_zip({"readme.txt": "hello\n", "notes.md": "# hi\n"})
    result = analyze_firmware_image(image, source="docs.zip")
    assert "firmware-unsigned-update-image" not in kinds(result.findings)


def test_zip_slip_symlink_and_bomb_are_refused_not_extracted(tmp_path):
    from app.iot_firmware import analyze_firmware_image
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/cron.d/evil", "x")
        info = zipfile.ZipInfo("rootfs/link")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, "/etc/shadow")
        zf.writestr("rootfs/big.bin", b"\x00" * 2_000_000)
    result = analyze_firmware_image(buf.getvalue(), source="fw.zip")
    found = kinds(result.findings)
    assert "firmware-unsafe-archive-member" in found
    assert "firmware-archive-bomb-risk" in found
    assert result.summary["refused_members"] >= 2
    assert list(tmp_path.iterdir()) == []


def test_tar_rootfs_world_writable_and_traversal():
    from app.iot_firmware import analyze_firmware_image
    image = make_tar({
        "etc/config/network": (b"config interface\n", 0o666),
        "../escape": (b"x", 0o644),
        "bin/busybox": (b"\x7fELF" + b"\x00" * 16, 0o755),
    })
    result = analyze_firmware_image(image, source="rootfs.tar")
    found = kinds(result.findings)
    assert "firmware-world-writable" in found
    assert "firmware-unsafe-archive-member" in found
    assert result.summary["format"] == "tar"


def test_cpio_initramfs_listing_and_gzip_wrapped_cpio():
    from app.iot_firmware import analyze_firmware_image
    cpio = make_cpio([
        ("init", b"#!/bin/sh\nexec /sbin/init\n", 0o100755),
        ("etc/passwd", b"root:x:0:0::/root:/bin/sh\nsupport:x:0:0::/home/support:/bin/sh\n",
         0o100644),
        ("bin/su", b"\x7fELF" + b"\x00" * 16, 0o104755),
    ])
    for payload, name in ((cpio, "initramfs.cpio"),
                          (zlib.compress(cpio, wbits=31), "initramfs.gz")):
        result = analyze_firmware_image(payload, source=name)
        found = kinds(result.findings)
        assert "passwd-uid0-account" in found, name
        assert "firmware-setuid-binary" in found, name
        assert result.summary["members"] >= 3


def test_squashfs_embedded_at_offset_and_truncation():
    from app.iot_firmware import analyze_firmware_image
    header = squashfs_header(bytes_used=8192)
    image = b"\x00" * 1024 + header + b"\x00" * (8192 - len(header))
    result = analyze_firmware_image(image, source="firmware.bin")
    assert result.summary["embedded_filesystems"][0]["type"] == "squashfs"
    assert result.summary["embedded_filesystems"][0]["offset"] == 1024
    assert result.summary["embedded_filesystems"][0]["version"] == "4.0"
    truncated = analyze_firmware_image(
        squashfs_header(bytes_used=10_000_000) + b"\x00" * 100,
        source="firmware.bin")
    assert "firmware-truncated-image" in kinds(truncated.findings)


def test_uimage_header_crc_and_no_signature():
    from app.iot_firmware import analyze_firmware_image
    name = b"Linux-6.1\x00".ljust(32, b"\x00")
    header = struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 1700000000,
                         4, 0x8000, 0x8000, 0, 5, 2, 2, 0, name)
    crc = zlib.crc32(header) & 0xFFFFFFFF
    header = struct.pack(">IIIIIIIBBBB32s", 0x27051956, crc, 1700000000,
                         4, 0x8000, 0x8000, 0, 5, 2, 2, 0, name)
    result = analyze_firmware_image(header + b"data", source="uImage")
    assert result.summary["format"] == "uimage"
    assert "firmware-unsigned-update-image" in kinds(result.findings)
    bad = bytearray(header + b"data")
    bad[30] ^= 0xFF
    corrupt = analyze_firmware_image(bytes(bad), source="uImage")
    assert "firmware-corrupt-image-header" in kinds(corrupt.findings)


def test_nested_archive_depth_is_bounded():
    from app.iot_firmware import analyze_firmware_image
    inner = make_zip({"etc/device.conf": "telnet_enable=1\n"})
    mid = make_zip({"rootfs.zip": inner})
    outer = make_zip({"update.zip": mid,
                      "manifest.json": json.dumps({"firmware_version": "1"})})
    result = analyze_firmware_image(outer, source="update.zip")
    assert result.summary["nested_archives"] >= 1
    assert result.summary["max_depth_reached"] <= 3


def test_malformed_firmware_never_raises():
    from app.iot_firmware import analyze_firmware_image
    for payload in (b"", b"PK\x03\x04garbage", b"070701" + b"z" * 200,
                    b"\x1f\x8b" + b"\xff" * 100, None, 42, "text"):
        result = analyze_firmware_image(payload, source="x.bin")
        assert result.summary["format"]


# ------------------------------------------------------------------- OT

def test_ot_protocol_pack_all_protocols():
    from app.iot_ot import analyze_ot_protocol_pack
    findings = analyze_ot_protocol_pack({
        "s7": {"secure_communication": False, "protection_level": "read",
               "services": ["plc_stop", "program_download"],
               "web_server": True},
        "dnp3": {"secure_authentication": False, "tls": False,
                 "functions": ["direct_operate", "cold_restart"],
                 "unsolicited_responses": True},
        "bacnet": {"bacnet_sc": False, "device_password": "",
                   "services": ["write_property", "reinitialize_device"],
                   "bbmd": True},
        "modbus": {"authentication": "none",
                   "function_codes": [3, 6, 8, 17, 43],
                   "registers": [{"name": "emergency_stop", "address": 40001,
                                  "access": "rw"}]},
        "ethernet_ip": {"cip_security": False,
                        "services": ["set_attribute_single", "forward_open"],
                        "explicit_messaging": True},
        "iec104": {"tls": False, "secure_authentication": False,
                   "commands": ["C_SC_NA_1", "C_DC_NA_1"],
                   "port": 2404},
    }, source="ot-pack.json")
    found = kinds(findings)
    for expected in (
            "s7-unauthenticated-control", "dnp3-no-secure-auth",
            "dnp3-cleartext-transport", "bacnet-unauthenticated-write",
            "modbus-diagnostic-function-exposed",
            "modbus-safety-register-writable",
            "ethernet-ip-unauthenticated-control",
            "iec104-unauthenticated-control"):
        assert expected in found, expected
    assert all(f.tier == "observed" for f in findings)


def test_ot_protocol_pack_hardened_is_quiet():
    from app.iot_ot import analyze_ot_protocol_pack
    findings = analyze_ot_protocol_pack({
        "s7": {"secure_communication": True, "protection_level": "full",
               "put_get": False},
        "dnp3": {"secure_authentication": True, "tls": True,
                 "functions": ["read"]},
        "bacnet": {"bacnet_sc": True, "services": ["read_property"]},
        "ethernet_ip": {"cip_security": True, "services": ["get_attribute"]},
        "iec104": {"tls": True, "secure_authentication": True,
                   "commands": ["C_IC_NA_1"]},
    }, source="ot-pack.json")
    assert [f for f in findings if f.severity.value != "INFO"] == []


def test_ot_text_forms_route_to_packs():
    from app.iot_ot import analyze_text_artifact
    text = ("protocol=iec104\ntls=false\ncommands=C_SC_NA_1,C_DC_NA_1\n")
    assert "iec104-unauthenticated-control" in kinds(
        analyze_text_artifact("iec104.conf", text))
    text = "ethernet_ip cip_security=false services=set_attribute_single\n"
    assert "ethernet-ip-unauthenticated-control" in kinds(
        analyze_text_artifact("cip.conf", text))


# ------------------------------------------------------------------ pcap

AP = bytes.fromhex("aabbccddeeff")
AP2 = bytes.fromhex("102233445566")
STA = bytes.fromhex("66778899aabb")


def mac(b):
    return ":".join("%02X" % x for x in b)


def dot11(fc, addr1, addr2, addr3, body=b"", seq=0):
    return (struct.pack("<HH", fc, 0) + addr1 + addr2 + addr3
            + struct.pack("<H", seq << 4) + body)


def beacon(bssid, ssid, channel=6, rsn=True, wps=False, privacy=True):
    caps = 0x0431 if privacy else 0x0421
    body = struct.pack("<QHH", 0, 100, caps)
    body += bytes([0, len(ssid)]) + ssid.encode()
    body += bytes([3, 1, channel])
    if rsn:
        # RSN: version, group CCMP, 1 pairwise CCMP, 1 AKM PSK, caps
        rsn_body = struct.pack("<H", 1) + bytes.fromhex("000fac04")
        rsn_body += struct.pack("<H", 1) + bytes.fromhex("000fac04")
        rsn_body += struct.pack("<H", 1) + bytes.fromhex("000fac02")
        rsn_body += struct.pack("<H", 0x00C0)  # PMF required+capable
        body += bytes([48, len(rsn_body)]) + rsn_body
    if wps:
        wps_body = bytes.fromhex("0050f204") + b"\x10\x4a\x00\x01\x10"
        body += bytes([221, len(wps_body)]) + wps_body
    return dot11(0x0080, b"\xff" * 6, bssid, bssid, body)


def deauth(src, dst, reason=7):
    return dot11(0x00C0, dst, src, src, struct.pack("<H", reason))


def eapol_key(ap, sta, msg, pmkid=False, replay=1):
    # Key info bits: pairwise(3) install(6) ack(7) mic(8) secure(9)
    # encrypted(12)
    info = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}[msg]
    key_data = b""
    if pmkid:
        key_data = bytes([221, 20]) + bytes.fromhex("000fac04") + b"\x11" * 16
    payload = struct.pack(">BBH", 2, 3, 95 + len(key_data))
    payload += bytes([2]) + struct.pack(">H", info) + struct.pack(">H", 16)
    payload += struct.pack(">Q", replay) + b"\x22" * 32 + b"\x00" * 16
    payload += b"\x00" * 8 + b"\x00" * 8 + b"\x33" * 16
    payload += struct.pack(">H", len(key_data)) + key_data
    llc = bytes.fromhex("aaaa03000000888e")
    if msg in (1, 3):
        frame = dot11(0x0208, sta, ap, ap, llc + payload)  # from DS
    else:
        frame = dot11(0x0108, ap, sta, ap, llc + payload)  # to DS
    return frame


def radiotap(frame, channel=6):
    freq = 2407 + 5 * channel
    header = struct.pack("<BBHI", 0, 0, 12, 0x00000008)
    header += struct.pack("<HH", freq, 0x00A0)
    return header + frame


def make_pcap(frames, linktype=127):
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts, frame in frames:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        out += struct.pack("<IIII", sec, usec, len(frame), len(frame))
        out += frame
    return out


def make_pcapng(frames, linktype=105):
    def block(btype, body):
        total = 12 + len(body) + (-len(body) % 4)
        padded = body + b"\x00" * (-len(body) % 4)
        return struct.pack("<II", btype, total) + padded + struct.pack("<I", total)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(0x00000001, struct.pack("<HHI", linktype, 0, 65535))
    for ts, frame in frames:
        ticks = int(ts * 1_000_000)
        body = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                           len(frame), len(frame)) + frame
        out += block(0x00000006, body)
    return out


def test_pcap_handshake_pmkid_and_timeline():
    from app.wireless_pcap import analyze_pcap
    frames = [(1000.0 + i * 0.1, radiotap(beacon(AP, "CorpNet")))
              for i in range(3)]
    frames += [(1001.0 + i * 0.01, radiotap(eapol_key(AP, STA, m)))
               for i, m in enumerate((1, 2, 3, 4))]
    frames.append((1002.0, radiotap(eapol_key(AP, STA, 1, pmkid=True,
                                              replay=9))))
    result = analyze_pcap(make_pcap(frames), source="cap.pcap")
    found = kinds(result.findings)
    assert "wifi-pcap-handshake-captured" in found
    assert "wifi-pcap-pmkid-captured" in found
    assert result.summary["packets"] == len(frames)
    timeline = result.summary["bssid_timeline"]
    assert timeline[0]["bssid"] == mac(AP)
    assert timeline[0]["ssids"] == ["CorpNet"]
    assert timeline[0]["channels"] == [6]
    assert all(f.tier == "observed" for f in result.findings)
    assert "1111" not in json.dumps(result.to_dict())


def test_pcapng_deauth_flood_and_rogue_ap_over_time():
    from app.wireless_pcap import analyze_pcap
    frames = [(2000.0 + i, beacon(AP, "CorpNet", channel=6))
              for i in range(10)]
    # Rogue open AP with the same SSID appears much later.
    frames += [(2100.0 + i, beacon(AP2, "CorpNet", channel=6, rsn=False,
                                   privacy=False)) for i in range(5)]
    frames += [(2110.0 + i * 0.05, deauth(AP, STA)) for i in range(40)]
    result = analyze_pcap(make_pcapng(frames), source="cap.pcapng")
    found = kinds(result.findings)
    assert "wifi-pcap-deauth-flood" in found
    assert "wifi-pcap-rogue-ap-correlation" in found
    assert result.summary["format"] == "pcapng"


def test_pcap_single_deauth_and_enterprise_aps_are_traps():
    from app.wireless_pcap import analyze_pcap
    frames = []
    for i in range(10):
        frames.append((3000.0 + i, beacon(AP, "CorpNet", channel=6)))
        frames.append((3000.0 + i, beacon(AP2, "CorpNet", channel=11)))
    frames.append((3005.0, deauth(AP, STA)))
    result = analyze_pcap(make_pcapng(frames), source="cap.pcapng")
    found = kinds(result.findings)
    assert "wifi-pcap-deauth-flood" not in found
    assert "wifi-pcap-rogue-ap-correlation" not in found


def test_pcap_wps_open_and_channel_flapping():
    from app.wireless_pcap import analyze_pcap
    frames = [(4000.0 + i, beacon(AP, "Home", channel=1 + (i % 3) * 5,
                                  wps=True)) for i in range(12)]
    frames.append((4020.0, beacon(AP2, "Cafe", rsn=False, privacy=False)))
    result = analyze_pcap(make_pcapng(frames), source="cap.pcapng")
    found = kinds(result.findings)
    assert "wifi-pcap-wps-advertised" in found
    assert "wifi-pcap-channel-instability" in found
    aps = {ap["bssid"]: ap for ap in result.access_points}
    assert aps[mac(AP2)]["encryption"] == "OPEN"


def test_pcap_malformed_and_bounds_never_raise():
    from app.wireless_pcap import analyze_pcap
    for payload in (b"", b"\xd4\xc3\xb2\xa1" + b"\xff" * 10,
                    b"\x0a\x0d\x0d\x0a" + b"\x00" * 100, None, 7):
        result = analyze_pcap(payload, source="x.pcap")
        assert result.summary["format"]
    truncated = make_pcap([(1.0, radiotap(beacon(AP, "CorpNet")))])[:-5]
    result = analyze_pcap(truncated, source="x.pcap")
    assert result.summary["truncated_packets"] >= 1


# ------------------------------------------------------------ integration

def test_lane_integration_bundles_and_paths(tmp_path):
    from app.iot_ot import analyze_iot_ot, analyze_iot_ot_paths
    from app.wireless import analyze_wireless, analyze_wireless_paths

    image = make_zip({"manifest.json": json.dumps(
        {"firmware_version": "1", "allow_downgrade": True}),
        "rootfs/bin/x": b"\x7fELF"})
    result = analyze_iot_ot({
        "firmware_image": {"name": "update.zip", "data": image},
        "ot_protocols": {"iec104": {"tls": False,
                                    "commands": ["C_SC_NA_1"]}}})
    found = kinds(result.findings)
    assert "firmware-unsigned-update-image" in found
    assert "iec104-unauthenticated-control" in found
    assert result.summary["firmware_images"] == 1

    fw_path = tmp_path / "update.zip"
    fw_path.write_bytes(image)
    path_result = analyze_iot_ot_paths([str(fw_path)])
    assert "firmware-unsigned-update-image" in kinds(path_result.findings)

    capture = make_pcapng(
        [(5000.0, beacon(AP, "CorpNet"))]
        + [(5001.0 + i * 0.01, eapol_key(AP, STA, m))
           for i, m in enumerate((1, 2))])
    wresult = analyze_wireless({"pcap": capture})
    assert "wifi-pcap-handshake-captured" in kinds(wresult.findings)
    assert wresult.summary["pcap"]["packets"] == 3

    cap_path = tmp_path / "cap.pcapng"
    cap_path.write_bytes(capture)
    wpath = analyze_wireless_paths([str(cap_path)])
    assert "wifi-pcap-handshake-captured" in kinds(wpath.findings)


def test_catalog_registers_wave6_checks():
    from app.check_catalog import CheckCatalog
    catalog = CheckCatalog()
    for check_id, lane in (
            ("firmware-unsigned-update-image", "iot_ot"),
            ("firmware-unsafe-archive-member", "iot_ot"),
            ("firmware-archive-bomb-risk", "iot_ot"),
            ("ethernet-ip-unauthenticated-control", "iot_ot"),
            ("iec104-unauthenticated-control", "iot_ot"),
            ("wifi-pcap-handshake-captured", "wireless"),
            ("wifi-pcap-pmkid-captured", "wireless"),
            ("wifi-pcap-deauth-flood", "wireless"),
            ("wifi-pcap-rogue-ap-correlation", "wireless")):
        entry = catalog.get(check_id)
        assert entry is not None, check_id
        assert entry.lane == lane
        assert entry.cwe.startswith("CWE-")
        assert entry.remediation
        assert entry.tier_ceiling == "observed"
