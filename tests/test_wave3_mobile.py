"""Wave 3 mobile depth: DEX/bundle/SDK inventory, signing, privacy manifest.

Local synthetic fixtures only; clean-room. Static tier observed, confidence
ceiling POSSIBLE for every deep check (INFO for pure inventory).
"""
from __future__ import annotations

import plistlib
import struct
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.mobile import MobileScanner, analyze_mobile_artifact
from app.mobile_deep import (
    CHECK_DEFS,
    CHECK_IDS,
    parse_dex_inventory,
    parse_dex_listing,
)
from app.models import RipReport, RipperSettings, Severity

HERMES_MAGIC = bytes([0xC6, 0x1F, 0xBC, 0x03, 0xC1, 0x03, 0x19, 0x1F])


def _ids(res):
    return [f.metadata.get("check_id") for f in res.findings]


def _by_id(res, cid):
    return [f for f in res.findings if f.metadata.get("check_id") == cid]


def _uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            return bytes(out)


def build_dex(strings=(), types=(), protos=(), fields=(), methods=(),
              class_defs=(), version=b"035"):
    """Spec-shaped DEX: string/type/proto/field/method/class_def tables.

    protos: (shorty, return_desc, [param_desc]); fields: (cls, type, name);
    methods: (cls, proto_index, name); class_defs: (desc, access, super, src)
    """
    pool, index = [], {}

    def intern(s):
        if s not in index:
            index[s] = len(pool)
            pool.append(s)
        return index[s]

    for s in strings:
        intern(s)
    type_descs = list(types)
    for shorty, ret, params in protos:
        intern(shorty)
        for d in [ret, *params]:
            if d not in type_descs:
                type_descs.append(d)
    for cls, typ, name in fields:
        for d in (cls, typ):
            if d not in type_descs:
                type_descs.append(d)
        intern(name)
    for cls, _p, name in methods:
        if cls not in type_descs:
            type_descs.append(cls)
        intern(name)
    for desc, _a, sup, src in class_defs:
        for d in (desc, sup):
            if d and d not in type_descs:
                type_descs.append(d)
        if src:
            intern(src)
    for d in type_descs:
        intern(d)
    tidx = {d: i for i, d in enumerate(type_descs)}

    header = 0x70
    s_ids = header
    t_ids = s_ids + 4 * len(pool)
    p_ids = t_ids + 4 * len(type_descs)
    f_ids = p_ids + 12 * len(protos)
    m_ids = f_ids + 8 * len(fields)
    c_defs = m_ids + 8 * len(methods)
    data_off = c_defs + 32 * len(class_defs)

    data = bytearray()
    str_offsets = []
    for s in pool:
        str_offsets.append(data_off + len(data))
        raw = s.encode()
        data += _uleb(len(s)) + raw + b"\x00"
    proto_param_offs = []
    for _shorty, _ret, params in protos:
        if not params:
            proto_param_offs.append(0)
            continue
        while (data_off + len(data)) % 4:
            data.append(0)
        proto_param_offs.append(data_off + len(data))
        data += struct.pack("<I", len(params))
        for p in params:
            data += struct.pack("<H", tidx[p])
    file_size = data_off + len(data)

    hdr = bytearray(header)
    hdr[0:8] = b"dex\n" + version + b"\x00"
    struct.pack_into("<I", hdr, 32, file_size)
    struct.pack_into("<I", hdr, 36, header)
    struct.pack_into("<I", hdr, 40, 0x12345678)
    for off, size, table in ((56, len(pool), s_ids), (64, len(type_descs), t_ids),
                             (72, len(protos), p_ids), (80, len(fields), f_ids),
                             (88, len(methods), m_ids), (96, len(class_defs), c_defs)):
        struct.pack_into("<I", hdr, off, size)
        struct.pack_into("<I", hdr, off + 4, table if size else 0)
    struct.pack_into("<I", hdr, 104, len(data))
    struct.pack_into("<I", hdr, 108, data_off)

    out = bytearray(hdr)
    out += b"".join(struct.pack("<I", o) for o in str_offsets)
    out += b"".join(struct.pack("<I", index[d]) for d in type_descs)
    for i, (shorty, ret, _params) in enumerate(protos):
        out += struct.pack("<III", index[shorty], tidx[ret], proto_param_offs[i])
    for cls, typ, name in fields:
        out += struct.pack("<HHI", tidx[cls], tidx[typ], index[name])
    for cls, p, name in methods:
        out += struct.pack("<HHI", tidx[cls], p, index[name])
    for desc, access, sup, src in class_defs:
        out += struct.pack("<IIIIIIII", tidx[desc], access,
                           tidx[sup] if sup else 0xFFFFFFFF, 0,
                           index[src] if src else 0xFFFFFFFF, 0, 0, 0)
    out += data
    assert len(out) == file_size
    return bytes(out)


def _zip(path: Path, entries: dict) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


MANIFEST_CLEAN = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.acme.clean" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
    <application android:debuggable="false" android:allowBackup="false"
        android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>"""


# ---------------------------------------------------------------- catalog
def test_check_catalog_shape():
    assert len(CHECK_IDS) == len(set(CHECK_IDS)) >= 35
    assert [d["id"] for d in CHECK_DEFS] == list(CHECK_IDS)
    for d in CHECK_DEFS:
        assert d["lane"] == "mobile"
        assert d["id"].startswith("mobile.")
        assert d["tier_ceiling"] == "observed"
        assert d["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert d["title"] and d["remediation"]


# ---------------------------------------------------------------- DEX
def test_dex_inventory_class_method_field_refs():
    dex = build_dex(
        strings=["hello-world"],
        protos=[("VL", "V", ["Ljava/lang/String;"]), ("V", "V", [])],
        fields=[("Lcom/acme/App;", "Ljava/lang/String;", "apiToken")],
        methods=[
            ("Ljava/lang/Runtime;", 0, "exec"),
            ("Ldalvik/system/DexClassLoader;", 1, "<init>"),
            ("Landroid/telephony/TelephonyManager;", 1, "getDeviceId"),
            ("Lcom/acme/App;", 1, "onCreate"),
        ],
        class_defs=[("Lcom/acme/App;", 0x1, "Ljava/lang/Object;", "App.java"),
                    ("Lcom/appsflyer/AppsFlyerLib;", 0x1, "Ljava/lang/Object;", None)],
    )
    inv = parse_dex_inventory(dex)
    assert inv["defined_classes"] == ["com.acme.App", "com.appsflyer.AppsFlyerLib"]
    assert inv["counts"]["method_ids"] == 4
    assert inv["counts"]["field_ids"] == 1
    assert "java.lang.Runtime.exec" in inv["method_refs"]
    assert inv["proto_refs"]  # return/param shapes recorded
    assert inv["version"] == "035"


def test_dex_findings_via_apk_and_sdk_from_class_refs(tmp_path):
    dex = build_dex(
        protos=[("V", "V", [])],
        methods=[("Ljava/lang/Runtime;", 0, "exec"),
                 ("Ldalvik/system/InMemoryDexClassLoader;", 0, "<init>"),
                 ("Landroid/telephony/TelephonyManager;", 0, "getImei"),
                 ("Landroid/telephony/SmsManager;", 0, "sendTextMessage")],
        class_defs=[("Lcom/acme/App;", 1, "Ljava/lang/Object;", None),
                    ("Lcom/appsflyer/internal/AFLogger;", 1, "Ljava/lang/Object;", None)],
    )
    apk = _zip(tmp_path / "a.apk", {"AndroidManifest.xml": MANIFEST_CLEAN,
                                    "classes.dex": dex,
                                    "classes2.dex": build_dex(strings=["x"])})
    res = analyze_mobile_artifact(str(apk))
    assert _by_id(res, "mobile.dex.inventory")
    assert _by_id(res, "mobile.dex.dynamic_code_loading")
    assert _by_id(res, "mobile.dex.command_execution_ref")
    assert _by_id(res, "mobile.dex.device_identifier_ref")
    assert _by_id(res, "mobile.dex.sensitive_api_ref")
    sdk = _by_id(res, "mobile.sdk.inventory")
    assert any(f.metadata.get("sdk", {}).get("name") == "AppsFlyer" for f in sdk)
    assert _by_id(res, "mobile.sdk.tracker")
    assert res.sdk_inventory and res.dex_inventory
    assert res.to_dict()["sdk_inventory"]
    for f in res.findings:
        if (f.metadata.get("check_id") or "").startswith("mobile."):
            assert f.tier == "observed"
            assert f.confidence in ("POSSIBLE", "INFO")


def test_dex_listing_smali_inventory(tmp_path):
    listing = """
.class public Lcom/acme/Main;
.super Ljava/lang/Object;
.field private token:Ljava/lang/String;
.method public onCreate()V
    invoke-virtual {p0}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;
.end method
"""
    inv = parse_dex_listing(listing)
    assert inv["defined_classes"] == ["com.acme.Main"]
    assert "android.webkit.WebView.loadUrl" in inv["method_refs"]
    d = tmp_path / "unpacked"
    d.mkdir()
    (d / "Main.smali").write_text(listing)
    res = analyze_mobile_artifact(str(d))
    assert _by_id(res, "mobile.dex.listing_inventory")


@pytest.mark.parametrize("blob", [
    b"dex\n035\x00" + b"\x00" * 20,                      # truncated header
    b"dex\n999\x00" + b"\x00" * 200,                     # bad version/endian
    b"not a dex at all" * 20,
])
def test_malformed_dex_no_crash(tmp_path, blob):
    p = tmp_path / "classes.dex"
    p.write_bytes(blob)
    res = analyze_mobile_artifact(str(p))  # must not raise
    assert res.errors or _by_id(res, "mobile.dex.malformed")


def test_dex_huge_table_counts_bounded(tmp_path):
    dex = bytearray(build_dex(strings=["a"]))
    struct.pack_into("<I", dex, 56, 0xFFFFFFF0)   # string_ids_size absurd
    struct.pack_into("<I", dex, 88, 0xFFFFFFF0)   # method_ids_size absurd
    p = tmp_path / "classes.dex"
    p.write_bytes(bytes(dex))
    start = time.time()
    res = analyze_mobile_artifact(str(p))
    assert time.time() - start < 5
    assert res.errors or _by_id(res, "mobile.dex.malformed")


# ---------------------------------------------------------------- bundles
def test_hermes_flutter_reactnative_cordova_detection(tmp_path):
    apk = _zip(tmp_path / "rn.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "assets/index.android.bundle": HERMES_MAGIC + b"\x00" * 64,
        "lib/arm64-v8a/libhermes.so": b"\x7fELF" + b"\x00" * 60,
        "lib/arm64-v8a/libflutter.so": b"\x7fELF" + b"\x00" * 60,
        "assets/flutter_assets/AssetManifest.json": "{}",
        "assets/www/cordova.js": "// cordova\nvar cordova={};",
        "assets/www/cordova_plugins.js": "cordova.define('cordova/plugin_list',[]);",
    })
    res = analyze_mobile_artifact(str(apk))
    frameworks = {f.metadata.get("framework")
                  for f in _by_id(res, "mobile.bundle.framework_inventory")}
    assert {"hermes", "flutter", "react_native", "cordova"} <= frameworks
    assert {b["framework"] for b in res.bundles} >= frameworks


def test_plain_js_bundle_is_not_hermes_and_dev_bundle_flagged(tmp_path):
    apk = _zip(tmp_path / "dev.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "assets/index.android.bundle":
            "var __DEV__=true; fetch('http://localhost:8081/index.bundle');",
        "assets/main.jsbundle.map": '{"version":3,"sources":["App.tsx"]}',
    })
    res = analyze_mobile_artifact(str(apk))
    frameworks = {f.metadata.get("framework")
                  for f in _by_id(res, "mobile.bundle.framework_inventory")}
    assert "hermes" not in frameworks
    assert _by_id(res, "mobile.bundle.dev_bundle_shipped")
    assert _by_id(res, "mobile.bundle.source_map_shipped")


def test_cordova_config_wildcard_access(tmp_path):
    cfg = """<?xml version="1.0"?><widget id="com.acme.app" version="1.0.0">
      <access origin="*"/><allow-navigation href="*"/>
      <allow-intent href="*"/></widget>"""
    apk = _zip(tmp_path / "c.apk", {"AndroidManifest.xml": MANIFEST_CLEAN,
                                    "res/xml/config.xml": cfg,
                                    "assets/www/index.html":
                                    "<html><head></head><body>hi</body></html>"})
    res = analyze_mobile_artifact(str(apk))
    assert _by_id(res, "mobile.cordova.wildcard_access")
    assert _by_id(res, "mobile.cordova.missing_csp")


def test_cordova_config_scoped_and_csp_clean(tmp_path):
    cfg = """<?xml version="1.0"?><widget id="com.acme.app" version="1.0.0">
      <access origin="https://api.acme.example"/>
      <allow-navigation href="https://acme.example/*"/></widget>"""
    apk = _zip(tmp_path / "c.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN, "res/xml/config.xml": cfg,
        "assets/www/cordova.js": "var cordova={};",
        "assets/www/index.html":
            '<meta http-equiv="Content-Security-Policy" '
            'content="default-src \'self\'; script-src \'self\'">'})
    res = analyze_mobile_artifact(str(apk))
    assert not _by_id(res, "mobile.cordova.wildcard_access")
    assert not _by_id(res, "mobile.cordova.missing_csp")


# ---------------------------------------------------------------- SDKs
def test_sdk_inventory_gradle_old_and_tracker_handoff(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "build.gradle").write_text("""
dependencies {
    implementation 'com.appsflyer:af-android-sdk:6.3.0'
    implementation("com.google.code.gson:gson:2.8.5")
    implementation 'com.squareup.okhttp3:okhttp:3.12.0'
    implementation 'com.squareup.okhttp3:okhttp:4.12.0'
    testImplementation 'junit:junit:4.13.2'
}
""")
    res = analyze_mobile_artifact(str(d))
    names = {s["name"]: s for s in res.sdk_inventory}
    assert names["AppsFlyer"]["version"] == "6.3.0"
    assert names["AppsFlyer"]["tracker"] is True
    assert names["Gson"]["version"] == "2.8.5"
    vuln = _by_id(res, "mobile.sdk.known_vulnerable_version")
    assert any(f.metadata["sdk"]["name"] == "Gson" for f in vuln)
    old = _by_id(res, "mobile.sdk.outdated_version")
    assert any(f.metadata["sdk"]["name"] in ("OkHttp", "AppsFlyer") for f in old)
    # newest declared okhttp wins; 3.12 must not also be reported outdated
    assert not any(f.metadata["sdk"].get("version") == "3.12.0" for f in old)
    inv = [f for f in _by_id(res, "mobile.sdk.inventory")
           if f.metadata["sdk"]["name"] == "AppsFlyer"][0]
    assert inv.metadata["handoff"]["supply_chain"]["coordinate"] == \
        "com.appsflyer:af-android-sdk"
    assert inv.metadata["handoff"]["privacy"]["tracker"] is True
    assert "junit" not in {n.lower() for n in names}


def test_sdk_version_from_strings_and_paths(tmp_path):
    apk = _zip(tmp_path / "s.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "assets/sdk.properties": "sentry.version=7.14.0\n",
        "classes.dex": build_dex(strings=["AppsFlyerLib/6.9.1", "okhttp/4.12.0"]),
        "lib/arm64-v8a/libflutter.so": b"\x7fELF" + b"\x00" * 60,
    })
    res = analyze_mobile_artifact(str(apk))
    names = {s["name"]: s for s in res.sdk_inventory}
    assert names["AppsFlyer"]["version"] == "6.9.1"
    assert names["OkHttp"]["version"] == "4.12.0"
    assert not _by_id(res, "mobile.sdk.outdated_version")


def test_sdk_mentions_in_docs_are_traps(tmp_path):
    d = tmp_path / "docs"
    d.mkdir()
    (d / "README.md").write_text(
        "We evaluated AppsFlyer com.appsflyer:af-android-sdk:6.3.0 and "
        "gson 2.8.5 but ship neither.\n")
    (d / "CHANGELOG.txt").write_text("Removed com.google.code.gson:gson:2.8.5\n")
    res = analyze_mobile_artifact(str(d))
    assert res.sdk_inventory == []
    assert not _by_id(res, "mobile.sdk.tracker")


def test_podfile_and_package_json_sdk_inventory(tmp_path):
    d = tmp_path / "iosproj"
    d.mkdir()
    (d / "Podfile.lock").write_text(
        "PODS:\n  - Alamofire (5.8.1)\n  - FirebaseAnalytics (10.29.0)\n"
        "  - SDWebImage (5.19.0)\n")
    (d / "package.json").write_text(
        '{"dependencies":{"react-native":"0.73.2","cordova-ios":"7.1.0"}}')
    res = analyze_mobile_artifact(str(d))
    names = {s["name"]: s for s in res.sdk_inventory}
    assert names["Alamofire"]["version"] == "5.8.1"
    assert names["Firebase Analytics"]["tracker"] is True
    assert names["React Native"]["version"] == "0.73.2"


# ------------------------------------------------- exported / deep links
def test_exported_provider_partial_permission_and_wildcard_deeplink(tmp_path):
    manifest = MANIFEST_CLEAN.replace("</application>", """
        <provider android:name=".DataProvider" android:exported="true"
            android:authorities="com.acme.data"
            android:readPermission="com.acme.READ"/>
        <activity android:name=".LinkActivity" android:exported="true">
            <intent-filter android:autoVerify="true">
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="https" android:host="*.acme.example"
                      android:pathPrefix="/"/>
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="http" android:host="acme.example"/>
            </intent-filter>
        </activity>
    </application>""")
    apk = _zip(tmp_path / "x.apk", {"AndroidManifest.xml": manifest})
    res = analyze_mobile_artifact(str(apk))
    assert _by_id(res, "mobile.component.provider_partial_permission")
    assert _by_id(res, "mobile.deeplink.wildcard_host")
    assert _by_id(res, "mobile.deeplink.cleartext_scheme")
    assert _by_id(res, "mobile.deeplink.browsable_unprotected")


def test_verified_applink_and_guarded_provider_clean(tmp_path):
    manifest = MANIFEST_CLEAN.replace("</application>", """
        <provider android:name=".DataProvider" android:exported="true"
            android:authorities="com.acme.data"
            android:permission="com.acme.GUARD"/>
        <activity android:name=".LinkActivity" android:exported="true"
            android:permission="com.acme.GUARD">
            <intent-filter android:autoVerify="true">
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <category android:name="android.intent.category.DEFAULT"/>
                <data android:scheme="https" android:host="acme.example"
                      android:pathPrefix="/app"/>
            </intent-filter>
        </activity>
    </application>""")
    apk = _zip(tmp_path / "x.apk", {"AndroidManifest.xml": manifest})
    res = analyze_mobile_artifact(str(apk))
    for cid in ("mobile.component.provider_partial_permission",
                "mobile.deeplink.wildcard_host",
                "mobile.deeplink.cleartext_scheme",
                "mobile.deeplink.browsable_unprotected"):
        assert not _by_id(res, cid), cid


# ------------------------------------------------- webview/crypto/storage
def test_webview_crypto_storage_code_checks(tmp_path):
    d = tmp_path / "src"
    d.mkdir()
    (d / "Main.kt").write_text("""
class Main {
  fun setup(w: WebView) {
    w.settings.javaScriptEnabled = true
    w.settings.allowFileAccess = true
    w.settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
    w.webViewClient = object : WebViewClient() {
      override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) {
        h.proceed()
      }
    }
    val url = intent.getStringExtra("url")
    w.loadUrl(url)
  }
  fun crypto() {
    val c1 = Cipher.getInstance("AES")
    val c2 = Cipher.getInstance("AES/CBC/PKCS5Padding")
    val iv = IvParameterSpec("1234567890abcdef".toByteArray())
    val key = SecretKeySpec("hardcodedkey1234".toByteArray(), "AES")
    val md = MessageDigest.getInstance("MD5")
    val rnd = SecureRandom(); rnd.setSeed(42L)
    val token = java.util.Random().nextInt()
    val kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(1024)
    val realm = Realm.getDefaultInstance()
    view.setFilterTouchesWhenObscured(false)
  }
  fun store(p: SharedPreferences) {
    p.edit().putString("auth_token", "x").apply()
    val clip = getSystemService(ClipboardManager::class.java)
    clip.setPrimaryClip(ClipData.newPlainText("password", pw))
    Log.d("auth", "token=" + authToken)
  }
  lateinit var prompt: BiometricPrompt
  fun bio() { prompt.authenticate(info) }
}
""")
    res = analyze_mobile_artifact(str(d))
    for cid in ("mobile.webview.ssl_error_proceed",
                "mobile.webview.mixed_content_always_allow",
                "mobile.webview.file_access_enabled",
                "mobile.webview.intent_url_load",
                "mobile.crypto.bare_aes_ecb_default",
                "mobile.crypto.static_iv",
                "mobile.crypto.hardcoded_key_material",
                "mobile.crypto.weak_digest",
                "mobile.crypto.weak_random",
                "mobile.storage.plaintext_sensitive_preference",
                "mobile.storage.clipboard_sensitive",
                "mobile.storage.log_sensitive",
                "mobile.auth.biometric_not_crypto_bound",
                "mobile.crypto.small_rsa_key",
                "mobile.storage.unencrypted_database",
                "mobile.platform.tapjacking_filter_disabled",
                "mobile.webview.javascript_enabled"):
        assert _by_id(res, cid), cid


def test_hardened_code_traps_clean(tmp_path):
    d = tmp_path / "src"
    d.mkdir()
    (d / "Main.kt").write_text("""
class Main {
  fun setup(w: WebView) {
    w.settings.javaScriptEnabled = true
    w.settings.allowFileAccess = false
    w.settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
    w.webViewClient = object : WebViewClient() {
      override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) {
        h.cancel()
      }
    }
    w.loadUrl("https://acme.example/home")
  }
  fun crypto() {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
    val spec = GCMParameterSpec(128, iv)
    val md = MessageDigest.getInstance("SHA-256")
  }
  fun store(p: SharedPreferences) {
    p.edit().putString("theme", "dark").apply()
    Log.d("ui", "theme applied")
  }
  fun bio() { prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher)) }
}
""")
    res = analyze_mobile_artifact(str(d))
    bad = [f for f in res.findings
           if (f.metadata.get("check_id") or "").startswith("mobile.")
           and f.severity != Severity.INFO]
    assert bad == [], [(f.metadata.get("check_id"), f.title) for f in bad]


def test_ios_storage_keychain_checks(tmp_path):
    d = tmp_path / "ios"
    d.mkdir()
    (d / "Store.swift").write_text("""
let attrs: [String: Any] = [kSecAttrAccessible as String: kSecAttrAccessibleAlways]
UserDefaults.standard.set(token, forKey: "auth_token")
let protection = FileProtectionType.none
""")
    res = analyze_mobile_artifact(str(d))
    assert _by_id(res, "mobile.storage.keychain_always_accessible")
    assert _by_id(res, "mobile.storage.plaintext_sensitive_preference")
    assert _by_id(res, "mobile.storage.file_protection_none")


# ---------------------------------------------------------------- signing
def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 128:
        hdr = bytes([tag, n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        hdr = bytes([tag, 0x80 | len(raw)]) + raw
    return hdr + content


def _oid(*nums) -> bytes:
    body = bytes([40 * nums[0] + nums[1]])
    for v in nums[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def _cert_der(cn="Acme Release", org="Acme", not_before=None, not_after=None,
              sig_oid=(1, 2, 840, 113549, 1, 1, 11)):  # sha256WithRSA
    now = datetime.now(timezone.utc)
    nb = not_before or (now - timedelta(days=30))
    na = not_after or (now + timedelta(days=365 * 3))

    def utctime(dt):
        return _tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())

    def name(cn_, org_):
        return _tlv(0x30, _tlv(0x31, _tlv(0x30, _oid(2, 5, 4, 3) +
                                          _tlv(0x0C, cn_.encode()))) +
                    _tlv(0x31, _tlv(0x30, _oid(2, 5, 4, 10) +
                                    _tlv(0x0C, org_.encode()))))
    tbs = _tlv(0x30, _oid(*sig_oid) + name(cn, org) +
               _tlv(0x30, utctime(nb) + utctime(na)) + name(cn, org))
    return _tlv(0x30, _oid(1, 2, 840, 113549, 1, 7, 2) +
                _tlv(0xA0, _tlv(0x30, tbs)))


def _add_signing_block(apk_bytes: bytes, block_ids=(0x7109871A,)) -> bytes:
    eocd = apk_bytes.rfind(b"PK\x05\x06")
    cd_size, cd_off = struct.unpack_from("<II", apk_bytes, eocd + 12)
    pairs = b""
    for bid in block_ids:
        value = b"\x00" * 16
        pairs += struct.pack("<QI", 4 + len(value), bid) + value
    size = len(pairs) + 8 + 16
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + \
        b"APK Sig Block 42"
    out = bytearray(apk_bytes[:cd_off] + block + apk_bytes[cd_off:])
    struct.pack_into("<I", out, eocd + len(block) + 16, cd_off + len(block))
    return bytes(out)


def test_signing_debug_v1_only_expired_weak_alg(tmp_path):
    past = datetime.now(timezone.utc) - timedelta(days=400)
    apk = _zip(tmp_path / "old.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "META-INF/CERT.SF": "Signature-Version: 1.0\n",
        "META-INF/CERT.RSA": _cert_der(
            cn="Android Debug", org="Android",
            not_before=past - timedelta(days=365), not_after=past,
            sig_oid=(1, 2, 840, 113549, 1, 1, 5)),  # sha1WithRSA
    })
    res = analyze_mobile_artifact(str(apk))
    for cid in ("mobile.signing.debug_certificate",
                "mobile.signing.v1_only",
                "mobile.signing.certificate_expired",
                "mobile.signing.weak_signature_algorithm"):
        assert _by_id(res, cid), cid
    assert res.signing["schemes"] == ["v1"]
    assert "Android Debug" in str(res.signing)


def test_signing_v2_release_cert_clean(tmp_path):
    apk = _zip(tmp_path / "rel.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "META-INF/CERT.SF": "Signature-Version: 1.0\n",
        "META-INF/CERT.RSA": _cert_der(),
    })
    apk.write_bytes(_add_signing_block(apk.read_bytes(),
                                       (0x7109871A, 0xF05368C0)))
    res = analyze_mobile_artifact(str(apk))
    assert set(res.signing["schemes"]) >= {"v1", "v2", "v3"}
    for cid in ("mobile.signing.debug_certificate", "mobile.signing.v1_only",
                "mobile.signing.certificate_expired",
                "mobile.signing.weak_signature_algorithm",
                "mobile.signing.unsigned_artifact"):
        assert not _by_id(res, cid), cid


def test_signing_apksigner_listing_and_unsigned(tmp_path):
    d = tmp_path / "rel"
    d.mkdir()
    (d / "apksigner.txt").write_text(
        "Verifies\nVerified using v1 scheme (JAR signing): true\n"
        "Verified using v2 scheme (APK Signature Scheme v2): false\n"
        "Signer #1 certificate DN: CN=Android Debug, O=Android, C=US\n")
    res = analyze_mobile_artifact(str(d))
    assert _by_id(res, "mobile.signing.debug_certificate")
    assert _by_id(res, "mobile.signing.v1_only")

    apk = _zip(tmp_path / "unsigned.apk",
               {"AndroidManifest.xml": MANIFEST_CLEAN})
    res2 = analyze_mobile_artifact(str(apk))
    assert _by_id(res2, "mobile.signing.unsigned_artifact")


def test_debug_string_in_text_is_not_a_cert(tmp_path):
    d = tmp_path / "docs"
    d.mkdir()
    (d / "notes.txt").write_text("Never ship CN=Android Debug, O=Android\n")
    res = analyze_mobile_artifact(str(d))
    assert not _by_id(res, "mobile.signing.debug_certificate")


# ---------------------------------------------------------- privacy manifest
def _ipa(tmp_path, privacy=None, extra=None):
    entries = {
        "Payload/App.app/Info.plist": plistlib.dumps({
            "CFBundleIdentifier": "com.acme.app",
            "CFBundleShortVersionString": "1.0",
            "MinimumOSVersion": "16.0",
        }),
        "Payload/App.app/Frameworks/AppsFlyerLib.framework/AppsFlyerLib":
            b"\xcf\xfa\xed\xfe" + b"\x00" * 64,
    }
    if privacy is not None:
        entries["Payload/App.app/PrivacyInfo.xcprivacy"] = plistlib.dumps(privacy)
    entries.update(extra or {})
    return _zip(tmp_path / "app.ipa", entries)


def test_privacy_manifest_mismatch_tracker_sdk(tmp_path):
    ipa = _ipa(tmp_path, privacy={
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyCollectedDataTypes": [],
        "NSPrivacyAccessedAPITypes": [],
    })
    res = analyze_mobile_artifact(str(ipa))
    assert _by_id(res, "mobile.privacy.tracking_not_declared")
    assert _by_id(res, "mobile.privacy.collected_data_not_declared")
    assert _by_id(res, "mobile.privacy.tracking_domains_missing")
    assert res.privacy_manifests


def test_privacy_manifest_absent_with_tracker(tmp_path):
    res = analyze_mobile_artifact(str(_ipa(tmp_path)))
    assert _by_id(res, "mobile.privacy.manifest_missing")


def test_privacy_manifest_consistent_clean(tmp_path):
    ipa = _ipa(tmp_path, privacy={
        "NSPrivacyTracking": True,
        "NSPrivacyTrackingDomains": ["t.appsflyersdk.com"],
        "NSPrivacyCollectedDataTypes": [
            {"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeDeviceID",
             "NSPrivacyCollectedDataTypeLinked": True,
             "NSPrivacyCollectedDataTypeTracking": True,
             "NSPrivacyCollectedDataTypePurposes":
                 ["NSPrivacyCollectedDataTypePurposeAnalytics"]},
            {"NSPrivacyCollectedDataType":
                 "NSPrivacyCollectedDataTypeProductInteraction",
             "NSPrivacyCollectedDataTypeLinked": True,
             "NSPrivacyCollectedDataTypeTracking": True,
             "NSPrivacyCollectedDataTypePurposes":
                 ["NSPrivacyCollectedDataTypePurposeAnalytics"]},
        ],
        "NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType":
                 "NSPrivacyAccessedAPICategoryUserDefaults",
             "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}],
    })
    res = analyze_mobile_artifact(str(ipa))
    assert not [f for f in res.findings
                if (f.metadata.get("check_id") or "").startswith("mobile.privacy.")]
    assert _by_id(res, "mobile.sdk.tracker")  # tracker itself still inventoried


def test_malformed_privacy_manifest_no_crash(tmp_path):
    ipa = _ipa(tmp_path, extra={
        "Payload/App.app/PrivacyInfo.xcprivacy": b"<plist><dict><key>broken"})
    res = analyze_mobile_artifact(str(ipa))
    assert res.errors or _by_id(res, "mobile.privacy.manifest_malformed")


# ---------------------------------------------------------- archive safety
def test_zip_slip_sdk_path_ignored_and_split_inventory(tmp_path):
    apk = tmp_path / "s.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", MANIFEST_CLEAN)
        zf.writestr("../com/appsflyer/evil.dex", build_dex(strings=["x"]))
        zf.writestr("split_config.arm64_v8a.apk", b"PK\x03\x04")
        zf.writestr("lib/armeabi-v7a/libnative.so", b"\x7fELF" + b"\x00" * 60)
    res = analyze_mobile_artifact(str(apk))
    assert not any(s["name"] == "AppsFlyer" for s in res.sdk_inventory)
    assert _by_id(res, "mobile.bundle.split_apk_inventory")
    assert _by_id(res, "mobile.native.missing_arm64")
    assert _by_id(res, "mobile.native.inventory")


def test_clean_artifact_no_deep_findings_above_info(tmp_path):
    apk = _zip(tmp_path / "clean.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "classes.dex": build_dex(
            protos=[("V", "V", [])],
            methods=[("Lcom/acme/App;", 0, "onCreate")],
            class_defs=[("Lcom/acme/App;", 1, "Ljava/lang/Object;", "App.java")]),
        "lib/arm64-v8a/libnative.so": b"\x7fELF" + b"\x00" * 60,
        "META-INF/CERT.RSA": _cert_der(),
        "META-INF/CERT.SF": "Signature-Version: 1.0\n",
    })
    apk.write_bytes(_add_signing_block(apk.read_bytes()))
    res = analyze_mobile_artifact(str(apk))
    bad = [f for f in res.findings if f.severity in
           (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)]
    assert bad == [], [(f.title, f.metadata.get("check_id")) for f in bad]


def test_scanner_emits_deep_findings_and_metadata(tmp_path):
    apk = _zip(tmp_path / "a.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "assets/index.android.bundle": HERMES_MAGIC + b"\x00" * 32,
    })
    scanner = MobileScanner(RipReport(url=""),
                            RipperSettings(url="", mobile_artifact=str(apk)))
    out = scanner.scan()
    assert any(f.metadata.get("check_id") == "mobile.bundle.framework_inventory"
               for f in out.findings)
    assert out.metadata["bundles"]
    assert "sdk_inventory" in out.metadata
    assert "signing" in out.metadata


def test_perf_large_listing_and_many_strings(tmp_path):
    d = tmp_path / "big"
    d.mkdir()
    lines = [".class public Lcom/acme/C%d;" % i for i in range(20000)]
    lines += ["invoke-virtual {p0}, Lcom/acme/A;->m%d()V" % i
              for i in range(20000)]
    (d / "big.smali").write_text("\n".join(lines))
    start = time.time()
    res = analyze_mobile_artifact(str(d))
    assert time.time() - start < 10
    assert _by_id(res, "mobile.dex.listing_inventory")


def test_signing_expiring_soon_and_aab_v1_not_flagged(tmp_path):
    soon = datetime.now(timezone.utc) + timedelta(days=10)
    apk = _zip(tmp_path / "soon.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "META-INF/CERT.RSA": _cert_der(not_after=soon),
        "META-INF/CERT.SF": "Signature-Version: 1.0\n",
    })
    apk.write_bytes(_add_signing_block(apk.read_bytes()))
    res = analyze_mobile_artifact(str(apk))
    assert _by_id(res, "mobile.signing.certificate_expiring_soon")
    assert not _by_id(res, "mobile.signing.certificate_expired")

    # AABs are JAR-signed by design; v1 shape there is not a finding.
    aab = _zip(tmp_path / "app.aab", {
        "base/manifest/AndroidManifest.xml": MANIFEST_CLEAN,
        "META-INF/CERT.RSA": _cert_der(),
        "META-INF/CERT.SF": "Signature-Version: 1.0\n",
    })
    res_aab = analyze_mobile_artifact(str(aab))
    assert not _by_id(res_aab, "mobile.signing.v1_only")
    assert not _by_id(res_aab, "mobile.signing.unsigned_artifact")


def test_dependency_file_variants(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "libs.versions.toml").write_text(
        '[versions]\nsentry = "6.0.0"\n[libraries]\n'
        'sentry = { module = "io.sentry:sentry-android", '
        'version.ref = "sentry" }\n'
        'okhttp = { group = "com.squareup.okhttp3", name = "okhttp", '
        'version = "4.12.0" }\n')
    (d / "Package.resolved").write_text(
        '{"pins":[{"identity":"alamofire","state":{"version":"5.8.1"}},'
        '{"identity":"sentry-cocoa","state":{"version":"8.0.0"}}]}')
    (d / "pubspec.yaml").write_text(
        "name: app\ndependencies:\n  firebase_analytics: ^10.8.0\n"
        "  flutter:\n    sdk: flutter\ndev_dependencies:\n"
        "  mixpanel_flutter: ^2.0.0\n")
    (d / "build.gradle.kts").write_text(
        'dependencies {\n'
        '  implementation("com.appsflyer:af-android-sdk:$afVersion")\n'
        '  debugImplementation("com.mixpanel.android:mixpanel-android:6.0.0")\n'
        '}\n')
    res = analyze_mobile_artifact(str(d))
    names = {s["name"]: s for s in res.sdk_inventory}
    assert names["Sentry"]["version"] == "6.0.0"
    assert _by_id(res, "mobile.sdk.outdated_version")
    assert names["Alamofire"]["version"] == "5.8.1"
    assert names["Firebase Analytics"]["version"] == "10.8.0"
    assert "AppsFlyer" in names and names["AppsFlyer"]["version"] == ""
    assert "Mixpanel" not in names  # debug/dev-only deps are not shipped


def test_framework_plist_version_and_malformed_inputs(tmp_path):
    ipa = _zip(tmp_path / "f.ipa", {
        "Payload/App.app/Info.plist": plistlib.dumps(
            {"CFBundleIdentifier": "com.acme.app",
             "MinimumOSVersion": "16.0"}),
        "Payload/App.app/Frameworks/Sentry.framework/Info.plist":
            plistlib.dumps({"CFBundleShortVersionString": "6.5.0"}),
        "Payload/App.app/Frameworks/Sentry.framework/Sentry":
            b"\xcf\xfa\xed\xfe" + b"\x00" * 32,
    })
    res = analyze_mobile_artifact(str(ipa))
    names = {s["name"]: s for s in res.sdk_inventory}
    assert names["Sentry"]["version"] == "6.5.0"

    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"PK\x03\x04" + b"\x00" * 40 + b"not really a zip")
    res_bad = analyze_mobile_artifact(str(bad))  # no crash
    assert res_bad.errors

    d = tmp_path / "malformed"
    d.mkdir()
    (d / "package.json").write_text("{not json")
    (d / "config.xml").write_text("<widget><access origin=")
    (d / "Podfile.lock").write_text("PODS:\n  - Broken (\n")
    res_m = analyze_mobile_artifact(str(d))
    assert res_m is not None


def test_kitchen_sink_check_ids_all_catalogued(tmp_path):
    apk = _zip(tmp_path / "sink.apk", {
        "AndroidManifest.xml": MANIFEST_CLEAN,
        "classes.dex": build_dex(
            protos=[("V", "V", [])],
            methods=[("Ljava/lang/Runtime;", 0, "exec")],
            class_defs=[("Lcom/appsflyer/AppsFlyerLib;", 1,
                         "Ljava/lang/Object;", None)]),
        "assets/index.android.bundle": HERMES_MAGIC + b"\x00" * 32,
        "lib/armeabi-v7a/libx.so": b"\x7fELF" + b"\x00" * 32,
    })
    res = analyze_mobile_artifact(str(apk))
    emitted = {f.metadata.get("check_id") for f in res.findings
               if f.metadata.get("check_id")}
    assert emitted <= set(CHECK_IDS)
    assert all(f.confidence in ("POSSIBLE", "INFO")
               for f in res.findings if f.metadata.get("check_id"))
    assert all(f.tier == "observed" for f in res.findings
               if f.metadata.get("check_id"))


def test_unpacked_apk_directory_signing_shape(tmp_path):
    d = tmp_path / "unpacked"
    (d / "META-INF").mkdir(parents=True)
    (d / "AndroidManifest.xml").write_text(MANIFEST_CLEAN)
    (d / "classes.dex").write_bytes(build_dex(strings=["x"]))
    (d / "META-INF" / "CERT.RSA").write_bytes(_cert_der())
    res = analyze_mobile_artifact(str(d))
    assert _by_id(res, "mobile.signing.v1_only")
