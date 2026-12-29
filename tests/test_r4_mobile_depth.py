"""Round 4: Mobile depth static analysis tests (Android APK/AAB, iOS IPA/plist)."""

from __future__ import annotations

import json
import plistlib
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

from app.approvals import classify_action
from app.cli import build_parser, run_cli as cli_main
from app.mobile import (
    MobileScanner,
    analyze_mobile_artifact,
    decode_axml,
    extract_dex_strings,
)
from app.models import ReconReport, RipReport, RipperSettings, Severity
from app.scan_plan import get_scanner_family

FIXTURES = Path(__file__).parent / "fixtures" / "mobile"


# ---------------------------------------------------------------------------
# Pure-Python synthetic binary builders (AXML + DEX) for real-APK testing
# ---------------------------------------------------------------------------

def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            break
    return bytes(out)


def _build_string_pool_chunk(strings: List[str], *, utf8: bool = False) -> bytes:
    """Build an Android RES_STRING_POOL_TYPE chunk (UTF-16LE or UTF-8)."""
    encoded_items: List[bytes] = []
    offsets: List[int] = []
    cursor = 0
    for s in strings:
        offsets.append(cursor)
        if utf8:
            raw = s.encode("utf-8")
            item = _encode_uleb128(len(s)) + _encode_uleb128(len(raw)) + raw + b"\x00"
        else:
            raw = s.encode("utf-16-le")
            item = struct.pack("<H", len(s)) + raw + b"\x00\x00"
        encoded_items.append(item)
        cursor += len(item)

    pool_data = b"".join(encoded_items)
    pad = (4 - (len(pool_data) % 4)) % 4
    pool_data += b"\x00" * pad

    header_size = 28
    strings_start = header_size + 4 * len(strings)
    total_size = strings_start + len(pool_data)
    flags = 0x00000100 if utf8 else 0
    header = struct.pack(
        "<HHIIIIII",
        0x0001,       # RES_STRING_POOL_TYPE
        header_size,
        total_size,
        len(strings),
        0,            # style_count
        flags,
        strings_start,
        0,            # styles_start
    )
    offset_table = b"".join(struct.pack("<I", off) for off in offsets)
    return header + offset_table + pool_data


def _fix_axml_start_chunk(tag_idx: int, attr_bytes: bytes, attr_count: int) -> bytes:
    """Exact 36-byte RES_XML_START_ELEMENT_TYPE layout."""
    header = struct.pack("<HHII", 0x0102, 16, 36 + len(attr_bytes), 1)
    node_comment = struct.pack("<I", 0xFFFFFFFF)
    attr_ext = struct.pack(
        "<IIHHHHHH",
        0xFFFFFFFF,  # ns
        tag_idx,     # name
        20,          # attributeStart
        20,          # attributeSize
        attr_count,  # attributeCount
        0,           # idIndex
        0,           # classIndex
        0,           # styleIndex
    )
    return header + node_comment + attr_ext + attr_bytes


def _build_valid_axml(
    events: List[Tuple],
    *,
    utf8: bool = False,
) -> bytes:
    """Build spec-accurate Android Binary XML (AXML) with exact chunk sizes.

    Supports either flat element tuples ``(tag, attrs)`` (auto-closed) or
    nested events ``("start", tag, attrs)`` / ``("end", tag)``.
    """
    ANDROID_NS = "http://schemas.android.com/apk/res/android"
    pool: List[str] = []
    pool_index: Dict[str, int] = {}

    def intern(s: str) -> int:
        if s not in pool_index:
            pool_index[s] = len(pool)
            pool.append(s)
        return pool_index[s]

    normalized: List[Tuple] = []
    for ev in events:
        if ev[0] == "start":
            normalized.append(ev)
        elif ev[0] == "end":
            normalized.append(ev)
        else:
            tag, attrs = ev
            normalized.append(("start", tag, attrs))
            normalized.append(("end", tag))

    uses_ns = any(ns for ev in normalized if ev[0] == "start" for ns, _, _ in ev[2])
    ns_prefix_idx = intern("android") if uses_ns else 0xFFFFFFFF
    ns_uri_idx = intern(ANDROID_NS) if uses_ns else 0xFFFFFFFF

    chunks: List[bytes] = []
    if uses_ns:
        chunks.append(struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, ns_prefix_idx, ns_uri_idx))

    for ev in normalized:
        if ev[0] == "start":
            _, tag, attrs = ev
            tag_idx = intern(tag)
            attr_buf = bytearray()
            for ns, name, val in attrs:
                ns_idx = intern(ns) if ns else 0xFFFFFFFF
                name_idx = intern(name)
                if isinstance(val, bool):
                    raw_val_idx, val_type, val_data = 0xFFFFFFFF, 0x12, (0xFFFFFFFF if val else 0)
                elif isinstance(val, int):
                    raw_val_idx, val_type, val_data = 0xFFFFFFFF, 0x10, val & 0xFFFFFFFF
                else:
                    s_idx = intern(str(val))
                    raw_val_idx, val_type, val_data = s_idx, 0x03, s_idx
                attr_buf.extend(struct.pack("<IIIHBBI", ns_idx, name_idx, raw_val_idx, 8, 0, val_type, val_data))
            chunks.append(_fix_axml_start_chunk(tag_idx, bytes(attr_buf), len(attrs)))
        else:
            _, tag = ev
            tag_idx = intern(tag)
            chunks.append(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, tag_idx))

    if uses_ns:
        chunks.append(struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, ns_prefix_idx, ns_uri_idx))

    sp_chunk = _build_string_pool_chunk(pool, utf8=utf8)
    body = sp_chunk + b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _build_minimal_dex(strings: List[str]) -> bytes:
    """Build a minimal valid DEX 035 file containing the given string table."""
    header_size = 0x70
    string_ids_off = header_size
    string_data_off = string_ids_off + 4 * len(strings)
    offsets: List[int] = []
    data = bytearray()
    for s in strings:
        offsets.append(string_data_off + len(data))
        raw = s.encode("utf-8")
        data.extend(_encode_uleb128(len(s)))
        data.extend(raw)
        data.append(0)
    file_size = string_data_off + len(data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)  # ENDIAN_CONSTANT
    struct.pack_into("<I", header, 56, len(strings))
    struct.pack_into("<I", header, 60, string_ids_off)
    id_table = b"".join(struct.pack("<I", o) for o in offsets)
    return bytes(header) + id_table + bytes(data)


def _titles(result) -> List[str]:
    return [f.title for f in result.findings]


# ---------------------------------------------------------------------------
# Gap 1: Android text AndroidManifest.xml
# ---------------------------------------------------------------------------

def test_android_text_manifest_findings():
    res = analyze_mobile_artifact(str(FIXTURES / "android"))
    assert res.platform == "android"
    assert res.package_id == "com.acme.demoapp"
    assert res.version_name == "2.4.0"
    assert res.min_sdk == 21
    assert res.target_sdk == 29

    titles = " | ".join(_titles(res))
    assert "debuggable" in titles.lower()
    assert "backup" in titles.lower()
    assert "cleartext" in titles.lower()
    assert "testOnly" in titles or "test-only" in titles.lower()
    assert "legacy external storage" in titles.lower()
    assert "SyncService" in titles
    assert "CommandReceiver" in titles
    assert "DocsProvider" in titles
    assert "grantUriPermissions" in titles or "content provider" in titles.lower()
    assert "App Link" in titles or "autoVerify" in titles
    assert "acmedemo" in titles.lower() or "custom url scheme" in titles.lower()
    assert "READ_SMS" in titles or "Dangerous permission" in titles
    assert "protectionLevel" in titles or "Custom permission" in titles
    assert "targetSdkVersion" in titles

    # Precision checks: launcher activity and permission-guarded service excluded from unguarded exported findings
    exported_titles = [
        f.title for f in res.findings
        if "exported" in f.title.lower() and f.severity in (Severity.HIGH, Severity.MEDIUM)
    ]
    assert not any("MainActivity" in t for t in exported_titles)
    assert not any("ProtectedService" in t for t in exported_titles)

    # Static discipline: never VERIFIED, always tier="observed"
    assert all(f.confidence != "VERIFIED" for f in res.findings)
    assert all(f.tier == "observed" for f in res.findings)


# ---------------------------------------------------------------------------
# Gap 2: Android Binary XML (AXML) decoding inside APK
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("utf8", [False, True])
def test_android_binary_axml_manifest_in_apk(tmp_path, utf8):
    ns = "http://schemas.android.com/apk/res/android"
    axml = _build_valid_axml([
        ("start", "manifest", [
            (None, "package", "com.bin.sample"),
            (ns, "versionName", "1.2.3"),
            (ns, "versionCode", 7),
        ]),
        ("uses-sdk", [
            (ns, "minSdkVersion", 23),
            (ns, "targetSdkVersion", 27),
        ]),
        ("uses-permission", [
            (ns, "name", "android.permission.SYSTEM_ALERT_WINDOW"),
        ]),
        ("start", "application", [
            (ns, "debuggable", True),
            (ns, "allowBackup", True),
            (ns, "usesCleartextTraffic", True),
        ]),
        ("provider", [
            (ns, "name", ".SecretProvider"),
            (ns, "authorities", "com.bin.sample.provider"),
            (ns, "exported", True),
        ]),
        ("end", "application"),
        ("end", "manifest"),
    ], utf8=utf8)

    # Direct decoder check
    xml_text = decode_axml(axml)
    assert 'package="com.bin.sample"' in xml_text
    assert 'android:debuggable="true"' in xml_text

    # Full APK archive analysis
    apk_path = tmp_path / f"sample_{'utf8' if utf8 else 'utf16'}.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml)

    res = analyze_mobile_artifact(str(apk_path))
    assert res.platform == "android"
    assert res.package_id == "com.bin.sample"
    assert res.version_name == "1.2.3"
    assert res.target_sdk == 27
    joined = " | ".join(_titles(res))
    assert "debuggable" in joined.lower()
    assert "cleartext" in joined.lower()
    assert "SecretProvider" in joined


# ---------------------------------------------------------------------------
# Gap 3: Android network_security_config.xml (text & binary AXML)
# ---------------------------------------------------------------------------

def test_android_network_security_config_text_and_axml(tmp_path):
    res = analyze_mobile_artifact(str(FIXTURES / "android"))
    joined = " | ".join(_titles(res))
    assert "base-config" in joined.lower()
    assert "user" in joined.lower() and "ca" in joined.lower()
    assert "legacy.acme.example" in joined
    assert "overridePins" in joined
    assert "expired" in joined.lower() and "pin-set" in joined.lower()
    assert "backup" in joined.lower() and "pin" in joined.lower()
    assert "api.acme.example" in res.network_config.get("pinned_domains", [])

    # Binary AXML network_security_config.xml inside APK (properly nested)
    nsc_axml = _build_valid_axml([
        ("start", "network-security-config", []),
        ("start", "base-config", [(None, "cleartextTrafficPermitted", True)]),
        ("start", "trust-anchors", []),
        ("start", "certificates", [(None, "src", "user"), (None, "overridePins", True)]),
        ("end", "certificates"),
        ("end", "trust-anchors"),
        ("end", "base-config"),
        ("end", "network-security-config"),
    ])
    apk_path = tmp_path / "nsc.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("res/xml/network_security_config.xml", nsc_axml)
    res2 = analyze_mobile_artifact(str(apk_path))
    assert res2.platform == "android"
    joined2 = " | ".join(_titles(res2))
    assert "base-config" in joined2.lower()
    assert "user" in joined2.lower() and "ca" in joined2.lower()
    assert "overridePins" in joined2


# ---------------------------------------------------------------------------
# Gap 4: Android classes.dex string extraction inside APK
# ---------------------------------------------------------------------------

def test_android_dex_string_extraction_and_secret_redaction(tmp_path):
    fake_aws = "AKIA" + "9Q7X2M4K8P3L6R5T"
    fake_api = "api_key = \"" + "s3cr3tMob1leTok3n99" + "\""
    strings = [
        "Lcom/acme/Net;",
        "http://api.acme-mobile.example/v1/login",
        "http://localhost:8080/debug",
        fake_aws,
        fake_api,
        "ALLOW_ALL_HOSTNAME_VERIFIER",
        "setAllowUniversalAccessFromFileURLs",
        "AES/ECB/PKCS5Padding",
    ]
    dex_bytes = _build_minimal_dex(strings)
    extracted = extract_dex_strings(dex_bytes)
    assert fake_aws in extracted
    assert "http://api.acme-mobile.example/v1/login" in extracted

    apk_path = tmp_path / "dex_test.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", dex_bytes)

    res = analyze_mobile_artifact(str(apk_path))
    titles = " | ".join(_titles(res))
    assert "AWS Access Key" in titles
    assert "api.acme-mobile.example" in titles or "Cleartext HTTP" in titles
    assert "localhost" not in titles
    assert "HOSTNAME_VERIFIER" in titles or "hostname verification" in titles.lower()
    assert "WebView" in titles
    assert "ECB" in titles

    # Raw secret MUST be redacted everywhere in serialized output
    serialized = json.dumps(res.to_dict(), default=str)
    assert fake_aws not in serialized
    assert "s3cr3tMob1leTok3n99" not in serialized


# ---------------------------------------------------------------------------
# Gap 5: iOS Info.plist (XML and binary bplist00)
# ---------------------------------------------------------------------------

def test_ios_info_plist_xml_and_binary(tmp_path):
    res = analyze_mobile_artifact(str(FIXTURES / "ios"))
    assert res.platform == "ios"
    assert res.package_id == "com.acme.demoios"
    assert res.version_name == "3.1.2"
    assert res.min_os_version == "12.0"

    joined = " | ".join(_titles(res))
    assert "NSAllowsArbitraryLoads" in joined
    assert "NSAllowsArbitraryLoadsInWebContent" in joined
    assert "legacy.acme.example" in joined
    assert "TLSv1.0" in joined or "TLS" in joined
    assert "Forward Secrecy" in joined or "NSExceptionRequiresForwardSecrecy" in joined
    assert "Certificate Transparency" in joined or "NSRequiresCertificateTransparency" in joined
    assert "UIFileSharingEnabled" in joined
    assert "LSSupportsOpeningDocumentsInPlace" in joined
    assert "acmedemo" in joined or "URL scheme" in joined
    assert "LSApplicationQueriesSchemes" in joined
    assert "MinimumOSVersion" in joined
    assert "api.acme.example" in res.network_config.get("pinned_domains", [])

    # Binary plist inside IPA
    plist_obj = plistlib.loads(
        (FIXTURES / "ios" / "Payload" / "DemoApp.app" / "Info.plist").read_bytes()
    )
    bplist = plistlib.dumps(plist_obj, fmt=plistlib.FMT_BINARY)
    assert bplist.startswith(b"bplist00")

    ipa_path = tmp_path / "demo.ipa"
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/DemoApp.app/Info.plist", bplist)

    res_bin = analyze_mobile_artifact(str(ipa_path))
    assert res_bin.platform == "ios"
    assert res_bin.package_id == "com.acme.demoios"
    assert any("NSAllowsArbitraryLoads" in f.title for f in res_bin.findings)


# ---------------------------------------------------------------------------
# Gap 6: iOS entitlements & embedded.mobileprovision
# ---------------------------------------------------------------------------

def test_ios_entitlements_and_mobileprovision(tmp_path):
    res = analyze_mobile_artifact(str(FIXTURES / "ios"))
    joined = " | ".join(_titles(res))
    assert "get-task-allow" in joined
    assert "aps-environment" in joined
    assert "keychain-access-groups" in joined
    assert "applinks:app.acme.example" in res.associated_domains

    # CMS-wrapped embedded.mobileprovision with expired date & enterprise flag
    prov_plist = plistlib.dumps({
        "AppIDName": "Acme Enterprise",
        "ExpirationDate": datetime(2020, 6, 1, tzinfo=timezone.utc),
        "ProvisionsAllDevices": True,
        "Entitlements": {
            "get-task-allow": True,
            "aps-environment": "development",
            "keychain-access-groups": ["ABCDE12345.*"],
        },
    })
    cms_blob = b"0\x82\x01\x00FAKE_CMS_HEADER" + prov_plist + b"FAKE_CMS_SIG"
    ipa_path = tmp_path / "enterprise.ipa"
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/Ent.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.acme.ent"}))
        zf.writestr("Payload/Ent.app/embedded.mobileprovision", cms_blob)

    res2 = analyze_mobile_artifact(str(ipa_path))
    joined2 = " | ".join(_titles(res2))
    assert "expired" in joined2.lower()
    assert "ProvisionsAllDevices" in joined2
    assert "get-task-allow" in joined2


# ---------------------------------------------------------------------------
# Gap 7: Hardcoded secrets, Firebase/Google configs, keystores, JS bundles
# ---------------------------------------------------------------------------

def test_mobile_secrets_configs_and_redaction(tmp_path):
    fake_google = "AIza" + "SyB7K3M9Q2X5L8P4N6R1T0V3W7Z9A2C5E8G"
    fake_stripe = "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz"
    fake_store_pw = "SuperSecretKeystorePass99!"
    example_aws = "AKIA" + "IOSFODNN7EXAMPLE"

    apk_path = tmp_path / "secrets.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("assets/google-services.json", json.dumps({
            "project_info": {
                "project_id": "acme-prod",
                "firebase_url": "https://acme-prod.firebaseio.com",
            },
            "client": [{"api_key": [{"current_key": fake_google}]}],
        }))
        zf.writestr("assets/index.android.bundle", (
            f'const stripeKey = "{fake_stripe}";\n'
            f'const sample = "{example_aws}";\n'
            f'const validation = {{ rules: {{ password: "required" }} }};\n'
            f'const keystoreConfig = {{ storePassword: "{fake_store_pw}" }};\n'
        ))
        zf.writestr("res/raw/release.jks", b"\xfe\xed\xfe\xedFAKE_JKS")
        zf.writestr("assets/signing.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKE\n-----END RSA PRIVATE KEY-----\n")

    res = analyze_mobile_artifact(str(apk_path))
    titles = " | ".join(_titles(res))
    assert "Google API Key" in titles
    assert "Firebase URL" in titles
    assert "Stripe Live Secret Key" in titles
    assert "keystore" in titles.lower() or "storePassword" in titles
    assert "release.jks" in titles or "Keystore" in titles
    assert "Private Key" in titles
    assert any(f.metadata.get("example_credential") and f.severity == Severity.INFO for f in res.findings)
    assert not any("required" in f.evidence for f in res.findings if "Password" in f.title)

    # Secrets must be redacted in findings & JSON output
    blob = json.dumps(res.to_dict(), default=str)
    assert fake_google not in blob
    assert fake_stripe not in blob
    assert fake_store_pw not in blob


def test_cleartext_url_filtering_ignores_namespaces_and_localhost(tmp_path):
    apk_path = tmp_path / "urls.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("assets/config.json", json.dumps({
            "api": "http://api.corp.example/v2/users",
            "local": "http://127.0.0.1:3000/health",
            "schema": "http://schemas.android.com/apk/res/android",
            "w3": "http://www.w3.org/2000/svg",
        }))
    res = analyze_mobile_artifact(str(apk_path))
    url_findings = [f for f in res.findings if "cleartext http" in f.title.lower()]
    assert len(url_findings) == 1
    assert "api.corp.example" in url_findings[0].evidence


# ---------------------------------------------------------------------------
# Gap 8 & 9: Archive security (zip-slip, malformed files, DTD/XXE guard)
# ---------------------------------------------------------------------------

def test_archive_zip_slip_and_malformed_inputs(tmp_path):
    bad_zip = tmp_path / "bad.apk"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../evil/AndroidManifest.xml", "<manifest package='evil'/>")
        zf.writestr("AndroidManifest.xml", "<!DOCTYPE foo [<!ENTITY xxe 'boom'>]><manifest package='x'/>")
        zf.writestr("res/xml/network_security_config.xml", "<broken><unclosed")
        zf.writestr("classes.dex", b"dex\n035\x00\x01\x02")  # truncated
        zf.writestr("Payload/A.app/Info.plist", b"bplist00TRUNC")

    res = analyze_mobile_artifact(str(bad_zip))
    assert res.skipped_files >= 1
    assert res.errors  # recorded errors instead of crashing
    assert not any(f.metadata.get("package_id") == "evil" for f in res.findings)

    missing = analyze_mobile_artifact(str(tmp_path / "does_not_exist.apk"))
    assert missing.errors


def test_clean_hardened_android_and_ios_no_high_medium(tmp_path):
    clean_apk = tmp_path / "hardened.apk"
    with zipfile.ZipFile(clean_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.acme.hardened" android:versionName="1.0.0">
            <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
            <uses-permission android:name="android.permission.INTERNET" />
            <application android:debuggable="false" android:allowBackup="false"
                android:usesCleartextTraffic="false"
                android:networkSecurityConfig="@xml/network_security_config">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>""")
        zf.writestr("res/xml/network_security_config.xml", """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config cleartextTrafficPermitted="false">
                <trust-anchors><certificates src="system" /></trust-anchors>
            </base-config>
        </network-security-config>""")
    res_a = analyze_mobile_artifact(str(clean_apk))
    assert not [f for f in res_a.findings if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)]

    clean_ipa = tmp_path / "hardened.ipa"
    with zipfile.ZipFile(clean_ipa, "w") as zf:
        zf.writestr("Payload/Hard.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.acme.hardenedios",
            "CFBundleShortVersionString": "1.0.0",
            "MinimumOSVersion": "16.0",
            "UIFileSharingEnabled": False,
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
        }))
    res_i = analyze_mobile_artifact(str(clean_ipa))
    assert not [f for f in res_i.findings if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)]


# ---------------------------------------------------------------------------
# Gap 10: Integration (MobileScanner, approvals, scan_plan, CLI)
# ---------------------------------------------------------------------------

def test_mobile_scanner_and_pipeline_integration(tmp_path):
    assert classify_action("mobile") == "passive"
    assert get_scanner_family("mobile") == "passive"

    settings = RipperSettings(url="", mobile_artifact=str(FIXTURES / "android"))
    assert settings.to_dict()["mobile_artifact"] == str(FIXTURES / "android")

    scanner = MobileScanner(RipReport(url=""), settings)
    scan_res = scanner.scan()
    assert scan_res.scanner_name == "mobile"
    assert scan_res.metadata["enabled"] is True
    assert scan_res.metadata["platform"] == "android"
    assert len(scan_res.findings) >= 5
    assert all(f.tier == "observed" for f in scan_res.findings)

    # Disabled when mobile_artifact is empty
    disabled = MobileScanner(RipReport(url=""), RipperSettings(url="")).scan()
    assert disabled.metadata["enabled"] is False
    assert disabled.findings == []


def test_cli_mobile_standalone_report_and_exit_code(tmp_path):
    opts = build_parser().parse_args(["--mobile-artifact", str(FIXTURES / "android")])
    assert opts.mobile_artifact == str(FIXTURES / "android")

    json_out = tmp_path / "mobile.json"
    html_out = tmp_path / "mobile.html"
    rc = cli_main([
        "--mobile-artifact", str(FIXTURES / "android"),
        "--json", str(json_out),
        "-o", str(html_out),
        "--quiet",
    ])
    assert rc == 2  # HIGH findings present
    data = json.loads(json_out.read_text(encoding="utf-8"))
    mobile_scans = [sr for sr in data["scans"] if sr["scanner_name"] == "mobile"]
    assert mobile_scans and mobile_scans[0]["findings"]
    assert html_out.is_file() and html_out.stat().st_size > 200

    # Clean hardened IPA returns exit code 0
    clean_ipa = tmp_path / "clean.ipa"
    with zipfile.ZipFile(clean_ipa, "w") as zf:
        zf.writestr("Payload/Clean.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.acme.clean",
            "MinimumOSVersion": "16.0",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
        }))
    rc_clean = cli_main(["--mobile-artifact", str(clean_ipa), "--quiet"])
    assert rc_clean == 0

    # Missing artifact fails cleanly
    rc_missing = cli_main(["--mobile-artifact", str(tmp_path / "missing.apk"), "--quiet"])
    assert rc_missing != 0


def test_axml_resource_id_map_stripped_names():
    """Real aapt2 APKs omit attribute name strings and rely on chunk 0x0180."""
    ns = "http://schemas.android.com/apk/res/android"
    # String pool: indices 0,1 are empty strings mapped via RES_XML_RESOURCE_MAP_TYPE
    strings = ["", "", "android", ns, "manifest", "package", "com.resmap.app", "application"]
    sp_chunk = _build_string_pool_chunk(strings, utf8=False)
    # 0x0101000F = debuggable, 0x010104EC = usesCleartextTraffic
    res_map_chunk = struct.pack("<HHI", 0x0180, 8, 16) + struct.pack("<II", 0x0101000F, 0x010104EC)

    ns_start = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, 2, 3)
    m_attrs = struct.pack("<IIIHBBI", 0xFFFFFFFF, 5, 6, 8, 0, 0x03, 6)
    m_start = _fix_axml_start_chunk(4, m_attrs, 1)
    a_attrs = (
        struct.pack("<IIIHBBI", 3, 0, 0xFFFFFFFF, 8, 0, 0x12, 0xFFFFFFFF)
        + struct.pack("<IIIHBBI", 3, 1, 0xFFFFFFFF, 8, 0, 0x12, 0xFFFFFFFF)
    )
    a_start = _fix_axml_start_chunk(7, a_attrs, 2)
    a_end = struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, 7)
    m_end = struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, 4)
    ns_end = struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, 2, 3)

    body = sp_chunk + res_map_chunk + ns_start + m_start + a_start + a_end + m_end + ns_end
    axml = struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body
    xml_out = decode_axml(axml)
    assert 'android:debuggable="true"' in xml_out
    assert 'android:usesCleartextTraffic="true"' in xml_out


def test_ios_googleservice_plist_and_main_jsbundle(tmp_path):
    fake_google = "AIza" + "SyC8L4N1R7T2W5Z9A3C6E0G4J7M2P5S8V1Y"
    ipa_path = tmp_path / "rn_ios.ipa"
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/RN.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.acme.rnios",
            "MinimumOSVersion": "16.0",
        }))
        zf.writestr("Payload/RN.app/GoogleService-Info.plist", plistlib.dumps({
            "API_KEY": fake_google,
            "DATABASE_URL": "https://acme-rn.firebaseio.com",
            "PROJECT_ID": "acme-rn",
        }, fmt=plistlib.FMT_BINARY))
        zf.writestr(
            "Payload/RN.app/main.jsbundle",
            'fetch("http://api.rn-backend.example/v1/profile");\n',
        )

    res = analyze_mobile_artifact(str(ipa_path))
    titles = " | ".join(_titles(res))
    assert "Google API Key" in titles
    assert "Firebase URL" in titles
    assert "api.rn-backend.example" in titles
    assert fake_google not in json.dumps(res.to_dict(), default=str)


def test_archive_zip_bomb_ratio_guard(tmp_path):
    bomb_path = tmp_path / "bomb.apk"
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("assets/huge.txt", b"A" * (512 * 1024))
    res = analyze_mobile_artifact(str(bomb_path))
    assert res.skipped_files >= 1
    assert any("ratio" in e.lower() or "zip bomb" in e.lower() for e in res.errors)
