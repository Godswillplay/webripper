"""Wave 3 mobile depth: DEX/bundle/SDK inventory, signing, privacy manifest.

Clean-room, offline, bounded static analysis of operator-provided artifacts.
Nothing is executed and no network request is made.  Every finding is
``tier="observed"`` with confidence at most ``POSSIBLE`` (``INFO`` for pure
inventory): presence of a reference, bundle, SDK, or config shape is an
observation, not proof of runtime behaviour.

This module is deliberately decoupled from :mod:`app.mobile` (which imports
it): it works against a duck-typed result object exposing ``add_finding``
with the ``MobileAnalysisResult`` signature, plus inventory attributes that
:func:`deep_finalize` populates.  Per-entry hooks collect state; cross-file
checks (SDK aggregation, signing schemes, privacy-manifest mismatch, Cordova
CSP, native ABIs) run once in :func:`deep_finalize`.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import posixpath
import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .models import Severity

# ---------------------------------------------------------------------------
# Safety bounds
# ---------------------------------------------------------------------------

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_MAX_CERT_BYTES = 1024 * 1024
_MAX_DEX_TABLE = 400_000
_MAX_DEX_STRINGS = 50_000
_MAX_DEX_STRING_LEN = 8192
_MAX_LISTING_LINES = 100_000
_MAX_CODE_LINES = 100_000
_MAX_PATHS = 20_000
_MAX_SDK_SOURCES = 8
_MAX_INVENTORY_SAMPLE = 200
_MAX_DER_NODES = 5_000
_MAX_SIG_BLOCK_BYTES = 16 * 1024 * 1024
_HERMES_MAGIC = bytes([0xC6, 0x1F, 0xBC, 0x03, 0xC1, 0x03, 0x19, 0x1F])
_ANDROID_NS = "http://schemas.android.com/apk/res/android"

# ---------------------------------------------------------------------------
# Check catalog (parent integrates into the shared catalog; lane="mobile")
# ---------------------------------------------------------------------------

def _def(cid: str, title: str, severity: str, cwe: str, benchmark: str,
         remediation: str) -> Dict[str, str]:
    return {
        "id": cid, "lane": "mobile", "title": title, "severity": severity,
        "tier_ceiling": "observed", "cwe": cwe, "benchmark": benchmark,
        "remediation": remediation,
    }


CHECK_DEFS: Tuple[Dict[str, str], ...] = (
    _def("mobile.dex.inventory", "DEX class/method/field reference inventory",
         "INFO", "", "MASVS-CODE-2",
         "Review the DEX inventory for unexpected code and SDKs."),
    _def("mobile.dex.listing_inventory", "DEX listing (smali) inventory",
         "INFO", "", "MASVS-CODE-2",
         "Review the listing inventory for unexpected code and SDKs."),
    _def("mobile.dex.malformed", "Malformed or truncated DEX",
         "LOW", "CWE-20", "MASVS-CODE-2",
         "Rebuild the artifact; a malformed DEX can hide code from review."),
    _def("mobile.dex.dynamic_code_loading",
         "Dynamic code loading class referenced (DexClassLoader family)",
         "MEDIUM", "CWE-470", "MASVS-CODE-2",
         "Remove dynamic code loading or verify signatures of loaded code."),
    _def("mobile.dex.command_execution_ref",
         "Shell command execution API referenced (Runtime.exec/ProcessBuilder)",
         "MEDIUM", "CWE-78", "MASVS-PLATFORM-2",
         "Avoid shell execution; never build commands from untrusted input."),
    _def("mobile.dex.device_identifier_ref",
         "Persistent device identifier API referenced",
         "LOW", "CWE-359", "MASVS-PRIVACY-1",
         "Use resettable identifiers (advertising ID / app-scoped IDs)."),
    _def("mobile.dex.sensitive_api_ref",
         "Sensitive platform API referenced (SMS/location/installed apps)",
         "LOW", "CWE-359", "MASVS-PRIVACY-1",
         "Confirm the API use is necessary, permission-gated and disclosed."),
    _def("mobile.bundle.framework_inventory",
         "Cross-platform framework bundle inventory (Hermes/Flutter/RN/Cordova)",
         "INFO", "", "MASVS-CODE-2",
         "Keep framework runtimes patched and review bundled JS/assets."),
    _def("mobile.bundle.dev_bundle_shipped",
         "Development JS bundle shipped (dev flag / packager endpoint)",
         "MEDIUM", "CWE-489", "MASVS-RESILIENCE-2",
         "Ship a production (dev=false) bundle without packager endpoints."),
    _def("mobile.bundle.source_map_shipped", "JS source map shipped",
         "LOW", "CWE-540", "MASVS-CODE-2",
         "Remove .map files and sourceMappingURL references from releases."),
    _def("mobile.bundle.split_apk_inventory", "Split APK inventory",
         "INFO", "", "MASVS-CODE-2",
         "Verify every split is signed consistently with the base APK."),
    _def("mobile.cordova.wildcard_access",
         "Cordova config allows wildcard access/navigation/intent",
         "MEDIUM", "CWE-942", "MASVS-PLATFORM-2",
         "Scope <access>/<allow-navigation>/<allow-intent> to owned origins."),
    _def("mobile.cordova.missing_csp",
         "Cordova WebView page missing or unsafe Content-Security-Policy",
         "LOW", "CWE-1021", "MASVS-PLATFORM-2",
         "Add a restrictive CSP meta tag without unsafe-inline/unsafe-eval."),
    _def("mobile.sdk.inventory", "Embedded third-party SDK inventory",
         "INFO", "", "MASVS-CODE-3",
         "Track SDKs in the SBOM; hand off to supply_chain/privacy review."),
    _def("mobile.sdk.tracker", "Tracker/analytics/attribution SDK embedded",
         "LOW", "CWE-359", "MASVS-PRIVACY-1",
         "Disclose collection, obtain consent where required, minimise data."),
    _def("mobile.sdk.outdated_version", "Embedded SDK version is outdated",
         "LOW", "CWE-1104", "MASVS-CODE-3",
         "Upgrade the SDK to a currently supported release."),
    _def("mobile.sdk.known_vulnerable_version",
         "Embedded SDK version predates known advisory fixes",
         "MEDIUM", "CWE-1104", "MASVS-CODE-3",
         "Upgrade past the advisory-fixed version and retest."),
    _def("mobile.component.provider_partial_permission",
         "Exported provider guarded on only one of read/write",
         "MEDIUM", "CWE-926", "MASVS-PLATFORM-1",
         "Guard both directions (android:permission or read+write pair)."),
    _def("mobile.deeplink.browsable_unprotected",
         "BROWSABLE deep link on unguarded exported component",
         "MEDIUM", "CWE-939", "MASVS-PLATFORM-3",
         "Use verified App Links or guard/validate deep-link handling."),
    _def("mobile.deeplink.wildcard_host", "Deep link uses wildcard host",
         "LOW", "CWE-939", "MASVS-PLATFORM-3",
         "Enumerate concrete verified hosts instead of *.domain."),
    _def("mobile.deeplink.cleartext_scheme",
         "Deep link registered for cleartext http scheme",
         "MEDIUM", "CWE-319", "MASVS-PLATFORM-3",
         "Register https App Links only; drop the http scheme."),
    _def("mobile.webview.ssl_error_proceed",
         "WebView onReceivedSslError proceeds past TLS errors",
         "HIGH", "CWE-295", "MASVS-NETWORK-2",
         "Cancel the load on SSL errors (handler.cancel())."),
    _def("mobile.webview.mixed_content_always_allow",
         "WebView mixed content always allowed",
         "MEDIUM", "CWE-319", "MASVS-NETWORK-1",
         "Use MIXED_CONTENT_NEVER_ALLOW and serve all content over HTTPS."),
    _def("mobile.webview.file_access_enabled",
         "WebView file/content access explicitly enabled",
         "MEDIUM", "CWE-749", "MASVS-PLATFORM-2",
         "Disable setAllowFileAccess/setAllowContentAccess unless required."),
    _def("mobile.webview.intent_url_load",
         "WebView loads URL taken from intent/deep-link input",
         "MEDIUM", "CWE-939", "MASVS-PLATFORM-3",
         "Allowlist-validate URLs from intents before loadUrl()."),
    _def("mobile.webview.javascript_enabled", "WebView JavaScript enabled",
         "INFO", "", "MASVS-PLATFORM-2",
         "Confirm JavaScript is required and bridges are minimal."),
    _def("mobile.crypto.bare_aes_ecb_default",
         "Cipher.getInstance with bare algorithm (ECB/PKCS1 default)",
         "MEDIUM", "CWE-327", "MASVS-CRYPTO-1",
         "Specify mode and padding explicitly (AES/GCM/NoPadding)."),
    _def("mobile.crypto.static_iv", "Static/hardcoded cipher IV",
         "MEDIUM", "CWE-329", "MASVS-CRYPTO-1",
         "Generate a fresh random IV/nonce per encryption and store it."),
    _def("mobile.crypto.hardcoded_key_material",
         "Hardcoded key material passed to SecretKeySpec",
         "MEDIUM", "CWE-798", "MASVS-CRYPTO-1",
         "Derive keys via Android Keystore / user credentials, never literals."),
    _def("mobile.crypto.weak_digest", "Weak digest (MD5/SHA-1) referenced",
         "LOW", "CWE-327", "MASVS-CRYPTO-1",
         "Use SHA-256+ for integrity and a KDF for passwords."),
    _def("mobile.crypto.weak_random",
         "Weak/seeded randomness for security values",
         "MEDIUM", "CWE-338", "MASVS-CRYPTO-1",
         "Use SecureRandom without fixed seeds for tokens and keys."),
    _def("mobile.crypto.small_rsa_key", "Small RSA key size (<=1024 bit)",
         "LOW", "CWE-326", "MASVS-CRYPTO-1",
         "Use at least 2048-bit RSA (prefer EC P-256+)."),
    _def("mobile.storage.plaintext_sensitive_preference",
         "Sensitive value stored in plaintext preferences/UserDefaults",
         "MEDIUM", "CWE-312", "MASVS-STORAGE-1",
         "Use EncryptedSharedPreferences/Keychain for secrets."),
    _def("mobile.storage.keychain_always_accessible",
         "Keychain item accessible always (kSecAttrAccessibleAlways)",
         "MEDIUM", "CWE-312", "MASVS-STORAGE-1",
         "Use WhenUnlocked/AfterFirstUnlockThisDeviceOnly accessibility."),
    _def("mobile.storage.file_protection_none",
         "iOS file protection explicitly disabled",
         "LOW", "CWE-312", "MASVS-STORAGE-1",
         "Apply complete file protection to sensitive files."),
    _def("mobile.storage.clipboard_sensitive",
         "Sensitive data copied to shared clipboard",
         "LOW", "CWE-359", "MASVS-STORAGE-2",
         "Avoid placing secrets on the clipboard; clear it promptly."),
    _def("mobile.storage.log_sensitive", "Sensitive value written to log",
         "LOW", "CWE-532", "MASVS-STORAGE-2",
         "Remove token/password logging from release builds."),
    _def("mobile.storage.unencrypted_database",
         "Unencrypted Realm/MMKV database opened by default",
         "LOW", "CWE-312", "MASVS-STORAGE-1",
         "Open the database with an encryption key from Keystore/Keychain."),
    _def("mobile.auth.biometric_not_crypto_bound",
         "Biometric prompt not bound to a CryptoObject",
         "LOW", "CWE-287", "MASVS-AUTH-2",
         "Bind biometric success to a Keystore CryptoObject operation."),
    _def("mobile.platform.tapjacking_filter_disabled",
         "Tapjacking filter explicitly disabled",
         "LOW", "CWE-1021", "MASVS-PLATFORM-2",
         "Enable filterTouchesWhenObscured on sensitive views."),
    _def("mobile.signing.debug_certificate",
         "Artifact signed with Android debug certificate",
         "HIGH", "CWE-489", "MASVS-RESILIENCE-2",
         "Sign releases with a private release key, never the debug key."),
    _def("mobile.signing.v1_only", "APK signed with v1 (JAR) scheme only",
         "MEDIUM", "CWE-347", "MASVS-RESILIENCE-2",
         "Enable APK Signature Scheme v2/v3 (and v4 where applicable)."),
    _def("mobile.signing.certificate_expired",
         "Signing certificate expired or not yet valid",
         "MEDIUM", "CWE-298", "MASVS-RESILIENCE-2",
         "Re-sign with a valid certificate inside its validity window."),
    _def("mobile.signing.certificate_expiring_soon",
         "Signing certificate expires within 30 days",
         "LOW", "CWE-298", "MASVS-RESILIENCE-2",
         "Plan key rotation / re-signing before certificate expiry."),
    _def("mobile.signing.weak_signature_algorithm",
         "Weak signing digest algorithm (MD5/SHA-1)",
         "MEDIUM", "CWE-327", "MASVS-RESILIENCE-2",
         "Re-sign with SHA-256 or stronger signature algorithms."),
    _def("mobile.signing.unsigned_artifact", "APK carries no signature",
         "LOW", "CWE-347", "MASVS-RESILIENCE-2",
         "Sign the APK (v2/v3) before distribution."),
    _def("mobile.privacy.manifest_missing",
         "PrivacyInfo.xcprivacy missing despite tracker SDKs",
         "LOW", "CWE-359", "MASVS-PRIVACY-1",
         "Add a privacy manifest declaring tracking and collected data."),
    _def("mobile.privacy.manifest_malformed",
         "PrivacyInfo.xcprivacy is malformed",
         "LOW", "CWE-20", "MASVS-PRIVACY-1",
         "Fix the privacy manifest plist so declarations are readable."),
    _def("mobile.privacy.tracking_not_declared",
         "Tracker SDK present but NSPrivacyTracking not declared",
         "MEDIUM", "CWE-359", "MASVS-PRIVACY-1",
         "Declare NSPrivacyTracking=true or remove tracking SDKs."),
    _def("mobile.privacy.tracking_domains_missing",
         "Tracker SDK present but no tracking domains declared",
         "LOW", "CWE-359", "MASVS-PRIVACY-1",
         "List tracker endpoints in NSPrivacyTrackingDomains."),
    _def("mobile.privacy.collected_data_not_declared",
         "SDK-collected data types missing from privacy manifest",
         "MEDIUM", "CWE-359", "MASVS-PRIVACY-1",
         "Declare every collected data type and purpose in the manifest."),
    _def("mobile.native.inventory", "Native library / ABI inventory",
         "INFO", "", "MASVS-CODE-2",
         "Keep native libraries patched; review unexpected .so files."),
    _def("mobile.native.missing_arm64",
         "Native libraries ship without arm64-v8a",
         "LOW", "CWE-1104", "MASVS-PLATFORM-1",
         "Ship arm64-v8a native libraries for current devices/stores."),
)

CHECK_IDS: Tuple[str, ...] = tuple(d["id"] for d in CHECK_DEFS)
_DEF_BY_ID = {d["id"]: d for d in CHECK_DEFS}


def _emit(res: Any, check_id: str, severity: Severity, title: str,
          description: str, *, file_path: str = "", line_number: int = 0,
          evidence: str = "", **meta: Any) -> None:
    """Emit one deep finding: observed tier, POSSIBLE/INFO ceiling."""
    definition = _DEF_BY_ID[check_id]
    res.add_finding(
        severity, title, description,
        file_path=file_path, line_number=line_number, evidence=evidence,
        remediation=definition["remediation"],
        confidence="INFO" if severity is Severity.INFO else "POSSIBLE",
        cwe=definition["cwe"], masvs=definition["benchmark"],
        check_id=check_id, kind=check_id, lane="mobile", **meta)


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@dataclass
class MobileDeepState:
    artifact_ext: str = ""
    is_archive: bool = False
    paths: Set[str] = field(default_factory=set)
    bundles: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    sdks: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    dex_inventories: List[Dict[str, Any]] = field(default_factory=list)
    native_abis: Set[str] = field(default_factory=set)
    native_libs: List[str] = field(default_factory=list)
    signing_schemes: Set[str] = field(default_factory=set)
    signing_v1_files: List[str] = field(default_factory=list)
    certificates: List[Dict[str, Any]] = field(default_factory=list)
    sig_block_ids: List[str] = field(default_factory=list)
    apksigner: Dict[str, Any] = field(default_factory=dict)
    privacy_manifests: List[Dict[str, Any]] = field(default_factory=list)
    www_pages: List[Dict[str, Any]] = field(default_factory=list)
    split_entries: List[str] = field(default_factory=list)
    saw_android_manifest: bool = False
    cordova_confirmed: bool = False
    manifest_at_root: bool = False
    saw_dex: bool = False
    saw_ios_app: bool = False
    finalized: bool = False


def new_deep_state(artifact_ext: str = "", is_archive: bool = False) -> MobileDeepState:
    return MobileDeepState(artifact_ext=artifact_ext.lower(),
                           is_archive=is_archive)


def _state(res: Any) -> MobileDeepState:
    state = getattr(res, "deep_state", None)
    if state is None:
        state = MobileDeepState()
        try:
            res.deep_state = state
        except Exception:
            pass
    return state


def _note_bundle(state: MobileDeepState, framework: str, evidence: str,
                 path: str) -> None:
    slot = state.bundles.setdefault(
        framework, {"framework": framework, "evidence": [], "paths": []})
    if evidence not in slot["evidence"] and len(slot["evidence"]) < 8:
        slot["evidence"].append(evidence)
    if path and path not in slot["paths"] and len(slot["paths"]) < 8:
        slot["paths"].append(path)


# ---------------------------------------------------------------------------
# DEX inventory parser (bounded, no execution)
# ---------------------------------------------------------------------------

_PRIMITIVES = {"V": "void", "Z": "boolean", "B": "byte", "C": "char",
               "S": "short", "I": "int", "J": "long", "F": "float",
               "D": "double"}


def _descriptor_to_name(desc: str) -> str:
    desc = (desc or "").strip()
    dims = 0
    while desc.startswith("["):
        dims += 1
        desc = desc[1:]
    if len(desc) >= 2 and desc[0] == "L" and desc.endswith(";"):
        name = desc[1:-1].replace("/", ".")
    elif desc in _PRIMITIVES:
        name = _PRIMITIVES[desc]
    else:
        name = desc.replace("/", ".")
    return name + "[]" * dims


def _read_uleb128(buf: bytes, pos: int, limit: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= limit:
            raise ValueError("truncated ULEB128")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError("invalid ULEB128")


def parse_dex_inventory(raw: bytes) -> Dict[str, Any]:
    """Parse DEX string/type/proto/field/method/class_def tables.

    Bounded and total: malformed headers/tables raise ``ValueError``;
    individual out-of-range references are counted and skipped.  Returns a
    JSON-safe inventory (reference lists capped, counts exact).
    """
    if len(raw) < 0x70 or not raw.startswith(b"dex\n") or raw[7:8] != b"\x00":
        raise ValueError("invalid DEX header magic")
    version = raw[4:7].decode("ascii", errors="replace")
    if not version.isdigit() or not (35 <= int(version) <= 41):
        raise ValueError(f"unsupported DEX version {version!r}")
    (endian_tag,) = struct.unpack_from("<I", raw, 40)
    if endian_tag == 0x12345678:
        e = "<"
    elif endian_tag == 0x78563412:
        e = ">"
    else:
        raise ValueError("unsupported DEX endian tag")
    (file_size,) = struct.unpack_from(f"{e}I", raw, 32)
    (header_size,) = struct.unpack_from(f"{e}I", raw, 36)
    if header_size < 0x70:
        raise ValueError("DEX header_size too small")
    if file_size and file_size > len(raw):
        raise ValueError("DEX truncated: file_size exceeds available bytes")
    limit = min(len(raw), file_size) if file_size >= 0x70 else len(raw)

    tables: Dict[str, Tuple[int, int, int]] = {}
    for name, off, item in (("string_ids", 56, 4), ("type_ids", 64, 4),
                            ("proto_ids", 72, 12), ("field_ids", 80, 8),
                            ("method_ids", 88, 8), ("class_defs", 96, 32)):
        size, table_off = struct.unpack_from(f"{e}II", raw, off)
        if size > _MAX_DEX_TABLE:
            raise ValueError(f"DEX {name} size exceeds safety bound")
        if size and (table_off < header_size
                     or table_off + size * item > limit):
            raise ValueError(f"DEX {name} table out of bounds")
        tables[name] = (size, table_off, item)

    # Strings (capped list, exact count)
    strings: List[str] = []
    s_size, s_off, _ = tables["string_ids"]
    for i in range(min(s_size, _MAX_DEX_STRINGS)):
        (data_off,) = struct.unpack_from(f"{e}I", raw, s_off + i * 4)
        if data_off >= limit:
            continue
        try:
            _utf16_len, pos = _read_uleb128(raw, data_off, limit)
        except ValueError:
            continue
        end = raw.find(b"\x00", pos, min(limit, pos + _MAX_DEX_STRING_LEN))
        if end < 0:
            continue
        strings.append(raw[pos:end].decode("utf-8", errors="replace"))

    _string_cache: Dict[int, str] = {}

    def string_at(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        if idx in _string_cache:
            return _string_cache[idx]
        value = ""
        if 0 <= idx < s_size and len(_string_cache) < 20_000:
            (data_off,) = struct.unpack_from(f"{e}I", raw, s_off + idx * 4)
            if data_off < limit:
                try:
                    _len, pos = _read_uleb128(raw, data_off, limit)
                    end = raw.find(b"\x00", pos,
                                   min(limit, pos + _MAX_DEX_STRING_LEN))
                    if end >= 0:
                        value = raw[pos:end].decode("utf-8",
                                                     errors="replace")
                except ValueError:
                    value = ""
            _string_cache[idx] = value
        return value

    # Types
    type_descs: List[str] = []
    t_size, t_off, _ = tables["type_ids"]
    bad_refs = 0
    for i in range(t_size):
        (desc_idx,) = struct.unpack_from(f"{e}I", raw, t_off + i * 4)
        desc = string_at(desc_idx)
        if not desc:
            bad_refs += 1
        type_descs.append(desc)

    def type_at(idx: int) -> str:
        return type_descs[idx] if 0 <= idx < len(type_descs) else ""

    # Protos
    proto_refs: List[str] = []
    p_size, p_off, _ = tables["proto_ids"]
    for i in range(p_size):
        _shorty_idx, return_idx, params_off = struct.unpack_from(
            f"{e}III", raw, p_off + i * 12)
        params: List[str] = []
        if params_off and params_off + 4 <= limit:
            (count,) = struct.unpack_from(f"{e}I", raw, params_off)
            if count <= 256 and params_off + 4 + count * 2 <= limit:
                for j in range(count):
                    (pidx,) = struct.unpack_from(
                        f"{e}H", raw, params_off + 4 + j * 2)
                    params.append(_descriptor_to_name(type_at(pidx)))
            else:
                bad_refs += 1
        proto_refs.append(
            "(" + ",".join(params) + ")"
            + _descriptor_to_name(type_at(return_idx)))

    # Fields / methods
    field_refs: List[str] = []
    f_size, f_off, _ = tables["field_ids"]
    for i in range(f_size):
        class_idx, _type_idx, name_idx = struct.unpack_from(
            f"{e}HHI", raw, f_off + i * 8)
        cls, name = _descriptor_to_name(type_at(class_idx)), string_at(name_idx)
        if cls and name:
            field_refs.append(f"{cls}.{name}")
        else:
            bad_refs += 1

    method_refs: List[str] = []
    method_classes: List[str] = []
    m_size, m_off, _ = tables["method_ids"]
    for i in range(m_size):
        class_idx, _proto_idx, name_idx = struct.unpack_from(
            f"{e}HHI", raw, m_off + i * 8)
        cls_desc, name = type_at(class_idx), string_at(name_idx)
        cls = _descriptor_to_name(cls_desc)
        if cls and name:
            method_refs.append(f"{cls}.{name}")
            method_classes.append(cls_desc)
        else:
            bad_refs += 1

    # Defined classes
    defined: List[str] = []
    defined_descs: List[str] = []
    source_files: List[str] = []
    c_size, c_off, _ = tables["class_defs"]
    for i in range(c_size):
        (class_idx, _access, _super_idx, _interfaces_off, source_idx,
         _annotations_off, _class_data_off, _static_off) = struct.unpack_from(
            f"{e}IIIIIIII", raw, c_off + i * 32)
        desc = type_at(class_idx)
        if desc:
            defined.append(_descriptor_to_name(desc))
            defined_descs.append(desc)
        else:
            bad_refs += 1
        src = string_at(source_idx) if source_idx != 0xFFFFFFFF else ""
        if src and src not in source_files and len(source_files) < 64:
            source_files.append(src)

    return {
        "version": version,
        "file_size": file_size or len(raw),
        "counts": {
            "string_ids": s_size, "type_ids": t_size, "proto_ids": p_size,
            "field_ids": f_size, "method_ids": m_size,
            "class_defs": c_size, "bad_refs": bad_refs,
        },
        "strings": strings,
        "defined_classes": defined,
        "defined_descriptors": defined_descs,
        "type_descriptors": [d for d in type_descs if d],
        "method_refs": method_refs,
        "method_class_descriptors": method_classes,
        "field_refs": field_refs,
        "proto_refs": proto_refs,
        "source_files": source_files,
    }


_RE_SMALI_CLASS = re.compile(r"^\.class\s+(?:[\w-]+\s+)*(L[\w/$]+;)")
_RE_SMALI_SUPER = re.compile(r"^\.super\s+(L[\w/$]+;)")
_RE_SMALI_FIELD = re.compile(r"^\.field\s+(?:[\w-]+\s+)*([\w$]+):")
_RE_SMALI_METHOD = re.compile(r"^\.method\s+(?:[\w-]+\s+)*([\w$<>]+)\(")
_RE_SMALI_INVOKE = re.compile(
    r"invoke-[\w/]+\s+\{[^}]*\},\s*(L[\w/$]+;)->([\w$<>]+)\(")
_RE_SMALI_CONST_STRING = re.compile(r'const-string(?:/jumbo)?\s+\w+,\s*"(.*)"')


def parse_dex_listing(text: str) -> Dict[str, Any]:
    """Inventory a smali-style DEX listing (provided text, bounded)."""
    defined: List[str] = []
    defined_descs: List[str] = []
    method_refs: List[str] = []
    method_classes: List[str] = []
    field_refs: List[str] = []
    strings: List[str] = []
    current = ""
    lines = text.splitlines()[:_MAX_LISTING_LINES]
    for line in lines:
        stripped = line.strip()
        m = _RE_SMALI_CLASS.match(stripped)
        if m:
            current = _descriptor_to_name(m.group(1))
            defined.append(current)
            defined_descs.append(m.group(1))
            continue
        m = _RE_SMALI_INVOKE.search(stripped)
        if m:
            method_refs.append(
                f"{_descriptor_to_name(m.group(1))}.{m.group(2)}")
            method_classes.append(m.group(1))
            continue
        m = _RE_SMALI_FIELD.match(stripped)
        if m and current:
            field_refs.append(f"{current}.{m.group(1)}")
            continue
        m = _RE_SMALI_CONST_STRING.search(stripped)
        if m and len(strings) < _MAX_DEX_STRINGS:
            strings.append(m.group(1)[:_MAX_DEX_STRING_LEN])
    return {
        "version": "listing",
        "counts": {"string_ids": len(strings), "type_ids": 0, "proto_ids": 0,
                   "field_ids": len(field_refs), "method_ids": len(method_refs),
                   "class_defs": len(defined), "bad_refs": 0,
                   "lines": len(lines)},
        "strings": strings,
        "defined_classes": defined,
        "defined_descriptors": defined_descs,
        "type_descriptors": list(defined_descs),
        "method_refs": method_refs,
        "method_class_descriptors": method_classes,
        "field_refs": field_refs,
        "proto_refs": [],
        "source_files": [],
    }


# Sensitive / dangerous DEX method references: (class, method) -> bucket
_DEX_DYNAMIC_LOADERS = {
    "dalvik.system.DexClassLoader", "dalvik.system.PathClassLoader",
    "dalvik.system.InMemoryDexClassLoader", "dalvik.system.BaseDexClassLoader",
}
_DEX_EXEC_REFS = {
    ("java.lang.Runtime", "exec"), ("java.lang.ProcessBuilder", "start"),
    ("java.lang.ProcessBuilder", "<init>"),
}
_DEX_DEVICE_ID_REFS = {
    ("android.telephony.TelephonyManager", "getDeviceId"),
    ("android.telephony.TelephonyManager", "getImei"),
    ("android.telephony.TelephonyManager", "getMeid"),
    ("android.telephony.TelephonyManager", "getSubscriberId"),
    ("android.telephony.TelephonyManager", "getSimSerialNumber"),
    ("android.os.Build", "getSerial"),
}
_DEX_SENSITIVE_REFS = {
    ("android.telephony.SmsManager", "sendTextMessage"),
    ("android.telephony.SmsManager", "sendMultipartTextMessage"),
    ("android.content.pm.PackageManager", "getInstalledPackages"),
    ("android.content.pm.PackageManager", "getInstalledApplications"),
    ("android.location.LocationManager", "getLastKnownLocation"),
    ("android.location.LocationManager", "requestLocationUpdates"),
    ("android.content.ClipboardManager", "getPrimaryClip"),
    ("android.accessibilityservice.AccessibilityService", "onAccessibilityEvent"),
}


def _analyze_dex_inventory(res: Any, path: str, inv: Dict[str, Any],
                           *, listing: bool = False) -> None:
    state = _state(res)
    counts = inv["counts"]
    summary = {
        "path": path, "version": inv["version"], "counts": counts,
        "defined_classes": inv["defined_classes"][:_MAX_INVENTORY_SAMPLE],
        "method_refs": inv["method_refs"][:500],
        "field_refs": inv["field_refs"][:200],
        "proto_refs": inv["proto_refs"][:200],
        "source_files": inv["source_files"],
    }
    if len(state.dex_inventories) < 64:
        state.dex_inventories.append(summary)
    _emit(
        res,
        "mobile.dex.listing_inventory" if listing else "mobile.dex.inventory",
        Severity.INFO,
        f"{'DEX listing' if listing else 'DEX'} inventory: {path}",
        f"{counts['class_defs']} defined class(es), "
        f"{counts['method_ids']} method reference(s), "
        f"{counts['field_ids']} field reference(s), "
        f"{counts['string_ids']} string(s) in {path}.",
        file_path=path,
        evidence=(f"classes={counts['class_defs']} "
                  f"methods={counts['method_ids']} "
                  f"fields={counts['field_ids']} "
                  f"strings={counts['string_ids']}"),
        dex_counts=counts,
        defined_classes_sample=inv["defined_classes"][:20])

    refs = set(inv["method_refs"])
    loaders = sorted({r for r in refs
                      if r.rsplit(".", 1)[0] in _DEX_DYNAMIC_LOADERS})
    if loaders:
        _emit(res, "mobile.dex.dynamic_code_loading", Severity.MEDIUM,
              f"Dynamic code loading referenced in {path}",
              "DexClassLoader-family references can load code outside the "
              "signed package at runtime.",
              file_path=path, evidence=", ".join(loaders[:5]))
    exec_refs = sorted({f"{c}.{m}" for c, m in _DEX_EXEC_REFS
                        if f"{c}.{m}" in refs})
    if exec_refs:
        _emit(res, "mobile.dex.command_execution_ref", Severity.MEDIUM,
              f"Shell command execution referenced in {path}",
              "Runtime.exec/ProcessBuilder references execute OS commands; "
              "inputs must never be attacker-controlled.",
              file_path=path, evidence=", ".join(exec_refs[:5]))
    device_refs = sorted({f"{c}.{m}" for c, m in _DEX_DEVICE_ID_REFS
                          if f"{c}.{m}" in refs})
    if device_refs or any("ANDROID_ID" in s for s in inv["strings"][:5000]):
        _emit(res, "mobile.dex.device_identifier_ref", Severity.LOW,
              f"Persistent device identifier access referenced in {path}",
              "Hardware/serial identifier access is privacy-sensitive and "
              "restricted by store policy.",
              file_path=path,
              evidence=", ".join(device_refs[:5]) or "ANDROID_ID string")
    sensitive = sorted({f"{c}.{m}" for c, m in _DEX_SENSITIVE_REFS
                        if f"{c}.{m}" in refs})
    if sensitive:
        _emit(res, "mobile.dex.sensitive_api_ref", Severity.LOW,
              f"Sensitive platform API referenced in {path}",
              "SMS/location/installed-app/clipboard/accessibility APIs "
              "require necessity, permission gating and disclosure.",
              file_path=path, evidence=", ".join(sensitive[:5]))

    # SDK fingerprints from class descriptors + version tokens in strings
    descriptors = (inv["defined_descriptors"] + inv["type_descriptors"]
                   + inv["method_class_descriptors"])
    _sdk_from_descriptors(state, descriptors, path)
    _sdk_from_version_tokens(state, inv["strings"], path)


# ---------------------------------------------------------------------------
# Embedded SDK inventory
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Sdk:
    name: str
    category: str               # analytics|attribution|ads|crash|network|...
    tracker: bool = False
    collects: Tuple[str, ...] = ()   # Apple privacy data-type suffixes
    prefixes: Tuple[str, ...] = ()   # class descriptor path fragments
    paths: Tuple[str, ...] = ()      # archive path fragments (lowercase)
    coordinates: Tuple[str, ...] = ()  # gradle g:a / pod / npm / pub names
    aliases: Tuple[str, ...] = ()    # version-token aliases (normalised)
    old_below: str = ""              # maintenance floor (review prompt)
    vuln_below: str = ""             # predates known advisory fixes
    vuln_note: str = ""


def _s(name, category, **kw):
    return _Sdk(name=name, category=category, **kw)


_SDK_TABLE: Tuple[_Sdk, ...] = (
    # Attribution / analytics / engagement trackers
    _s("AppsFlyer", "attribution", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/appsflyer/",), paths=("appsflyerlib.framework",),
       coordinates=("com.appsflyer:af-android-sdk", "AppsFlyerLib",
                    "react-native-appsflyer", "appsflyer_sdk"),
       aliases=("appsflyerlib", "appsflyer"), old_below="6.9.0"),
    _s("Adjust", "attribution", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/adjust/sdk/",), paths=("adjustsdk.framework",),
       coordinates=("com.adjust.sdk:adjust-android", "Adjust",
                    "react-native-adjust", "adjust_sdk"),
       aliases=("adjustsdk", "adjust"), old_below="4.38.0"),
    _s("Branch", "attribution", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("io/branch/",), paths=("branchsdk.framework",),
       coordinates=("io.branch.sdk.android:library", "BranchSDK",
                    "react-native-branch", "flutter_branch_sdk"),
       aliases=("branchsdk", "branch"), old_below="5.0.0"),
    _s("Kochava", "attribution", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/kochava/",), paths=("kochavatracker.framework",),
       coordinates=("com.kochava.tracker:tracker", "KochavaTracker"),
       aliases=("kochava",), old_below="4.0.0"),
    _s("Amplitude", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/amplitude/",), paths=("amplitude.framework",),
       coordinates=("com.amplitude:analytics-android",
                    "com.amplitude:amplitude-android", "Amplitude",
                    "@amplitude/analytics-react-native", "amplitude_flutter"),
       aliases=("amplitude",)),
    _s("Mixpanel", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/mixpanel/",), paths=("mixpanel.framework",),
       coordinates=("com.mixpanel.android:mixpanel-android", "Mixpanel",
                    "mixpanel-react-native", "mixpanel_flutter"),
       aliases=("mixpanel",), old_below="7.0.0"),
    _s("Segment", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/segment/analytics/",),
       coordinates=("com.segment.analytics.android:analytics",
                    "@segment/analytics-react-native"),
       aliases=("segmentanalytics",)),
    _s("Firebase Analytics", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/google/firebase/analytics/",),
       paths=("firebaseanalytics.framework",),
       coordinates=("com.google.firebase:firebase-analytics",
                    "FirebaseAnalytics", "@react-native-firebase/analytics",
                    "firebase_analytics"),
       aliases=("firebaseanalytics",), old_below="21.0.0"),
    _s("Facebook SDK", "social", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/facebook/appevents/", "com/facebook/login/",
                  "com/facebook/share/", "com/facebook/FacebookSdk"),
       paths=("fbsdkcorekit.framework",),
       coordinates=("com.facebook.android:facebook-android-sdk",
                    "FBSDKCoreKit", "react-native-fbsdk-next"),
       aliases=("fbsdkcorekit", "facebookandroidsdk"), old_below="16.0.0"),
    _s("Google Mobile Ads", "ads", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/google/android/gms/ads/",),
       paths=("googlemobileads.framework",),
       coordinates=("com.google.android.gms:play-services-ads",
                    "Google-Mobile-Ads-SDK", "google_mobile_ads"),
       aliases=("googlemobileads", "playservicesads"), old_below="23.0.0"),
    _s("OneSignal", "push", tracker=True, collects=("DeviceID",),
       prefixes=("com/onesignal/",), paths=("onesignal.framework",
                                            "onesignalxcframework"),
       coordinates=("com.onesignal:OneSignal", "OneSignalXCFramework",
                    "react-native-onesignal", "onesignal_flutter"),
       aliases=("onesignal",), old_below="5.0.0"),
    _s("Braze", "engagement", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/braze/",), paths=("brazekit.framework",),
       coordinates=("com.braze:android-sdk-ui", "com.braze:android-sdk-base",
                    "BrazeKit", "@braze/react-native-sdk"),
       aliases=("braze",), old_below="28.0.0"),
    _s("Iterable", "engagement", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/iterable/",), paths=("iterableapilib.framework",),
       coordinates=("com.iterable:iterableapi", "Iterable-iOS-SDK",
                    "@iterable/react-native-sdk"),
       aliases=("iterable",), old_below="3.6.0"),
    _s("CleverTap", "engagement", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/clevertap/",),
       coordinates=("com.clevertap.android:clevertap-android-sdk",
                    "CleverTap-iOS-SDK", "clevertap-react-native"),
       aliases=("clevertap",), old_below="7.0.0"),
    _s("MoEngage", "engagement", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/moengage/",),
       coordinates=("com.moengage:moe-android-sdk", "MoEngage-iOS-SDK"),
       aliases=("moengage",)),
    _s("Airship", "push", tracker=True, collects=("DeviceID",),
       prefixes=("com/urbanairship/",),
       coordinates=("com.urbanairship.android:urbanairship-core", "Airship"),
       aliases=("urbanairship", "airship")),
    _s("Intercom", "support", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/intercom/",),
       coordinates=("io.intercom.android:intercom-sdk-base", "Intercom",
                    "@intercom/intercom-react-native"),
       aliases=("intercom",)),
    _s("PostHog", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/posthog/",),
       coordinates=("com.posthog:posthog-android", "PostHog",
                    "posthog-react-native", "posthog_flutter"),
       aliases=("posthog",)),
    _s("mParticle", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/mparticle/",),
       coordinates=("com.mparticle:android-core", "mParticle-Apple-SDK"),
       aliases=("mparticle",)),
    _s("RudderStack", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/rudderstack/",),
       coordinates=("com.rudderstack.android.sdk:core",
                    "@rudderstack/rudder-sdk-react-native"),
       aliases=("rudderstack",)),
    _s("Snowplow", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/snowplowanalytics/",),
       coordinates=("com.snowplowanalytics:snowplow-android-tracker",
                    "SnowplowTracker"),
       aliases=("snowplow",)),
    _s("Adobe Analytics", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/adobe/marketing/mobile/",),
       coordinates=("com.adobe.marketing.mobile:analytics",
                    "AEPCore", "AEPAnalytics"),
       aliases=("adobeanalytics", "aepanalytics")),
    _s("Tealium", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/tealium/",),
       coordinates=("com.tealium:tealium-kotlin", "TealiumSwift"),
       aliases=("tealium",)),
    _s("Smartlook", "session_replay", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/smartlook/",),
       coordinates=("com.smartlook.recording:app", "Smartlook"),
       aliases=("smartlook",)),
    _s("FullStory", "session_replay", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/fullstory/",),
       coordinates=("com.fullstory:fullstory", "FullStory"),
       aliases=("fullstory",)),
    _s("LogRocket", "session_replay", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/logrocket/",),
       coordinates=("@logrocket/react-native", "LogRocket"),
       aliases=("logrocket",)),
    _s("Umeng Analytics", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("com/umeng/",),
       coordinates=("com.umeng.umsdk:common", "UMCommon"),
       aliases=("umeng",)),
    _s("AppMetrica", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("io/appmetrica/", "com/yandex/metrica/"),
       coordinates=("io.appmetrica.analytics:analytics", "AppMetricaCore"),
       aliases=("appmetrica",)),
    _s("Countly", "analytics", tracker=True,
       collects=("DeviceID", "ProductInteraction"),
       prefixes=("ly/countly/",),
       coordinates=("ly.count.android:sdk", "Countly"),
       aliases=("countly",)),
    # Crash / observability (not ad tracking, still collects data)
    _s("Firebase Crashlytics", "crash", collects=("CrashData", "DeviceID"),
       prefixes=("com/google/firebase/crashlytics/",),
       paths=("firebasecrashlytics.framework",),
       coordinates=("com.google.firebase:firebase-crashlytics",
                    "FirebaseCrashlytics",
                    "@react-native-firebase/crashlytics",
                    "firebase_crashlytics"),
       aliases=("firebasecrashlytics", "crashlytics"), old_below="18.0.0"),
    _s("Sentry", "crash", collects=("CrashData", "DeviceID"),
       prefixes=("io/sentry/",), paths=("sentry.framework",),
       coordinates=("io.sentry:sentry-android", "Sentry",
                    "@sentry/react-native", "sentry_flutter"),
       aliases=("sentry",), old_below="7.0.0"),
    _s("Bugsnag", "crash", collects=("CrashData", "DeviceID"),
       prefixes=("com/bugsnag/",), paths=("bugsnag.framework",),
       coordinates=("com.bugsnag:bugsnag-android", "Bugsnag",
                    "@bugsnag/react-native"),
       aliases=("bugsnag",)),
    _s("Datadog", "observability", collects=("CrashData", "DeviceID"),
       prefixes=("com/datadog/",),
       coordinates=("com.datadoghq:dd-sdk-android", "DatadogCore"),
       aliases=("datadog",)),
    _s("New Relic", "observability", collects=("CrashData", "DeviceID"),
       prefixes=("com/newrelic/",),
       coordinates=("com.newrelic.agent.android:android-agent",
                    "NewRelicAgent"),
       aliases=("newrelic",)),
    # Backend / auth / payments / maps
    _s("Firebase Core", "backend",
       prefixes=("com/google/firebase/FirebaseApp",),
       paths=("firebasecore.framework",),
       coordinates=("com.google.firebase:firebase-common", "FirebaseCore",
                    "@react-native-firebase/app", "firebase_core"),
       aliases=("firebasecore",)),
    _s("Firebase Auth", "auth", collects=("UserID",),
       prefixes=("com/google/firebase/auth/",),
       paths=("firebaseauth.framework",),
       coordinates=("com.google.firebase:firebase-auth", "FirebaseAuth",
                    "@react-native-firebase/auth", "firebase_auth"),
       aliases=("firebaseauth",)),
    _s("Cloud Firestore", "database",
       prefixes=("com/google/firebase/firestore/",),
       paths=("firebasefirestore.framework",),
       coordinates=("com.google.firebase:firebase-firestore",
                    "FirebaseFirestore", "cloud_firestore"),
       aliases=("firebasefirestore", "firestore")),
    _s("Firebase Cloud Messaging", "push", collects=("DeviceID",),
       prefixes=("com/google/firebase/messaging/",),
       paths=("firebasemessaging.framework",),
       coordinates=("com.google.firebase:firebase-messaging",
                    "FirebaseMessaging", "firebase_messaging"),
       aliases=("firebasemessaging",)),
    _s("Auth0", "auth", collects=("UserID",),
       prefixes=("com/auth0/",),
       coordinates=("com.auth0.android:auth0", "Auth0",
                    "react-native-auth0"),
       aliases=("auth0",)),
    _s("MSAL", "auth", collects=("UserID",),
       prefixes=("com/microsoft/identity/",),
       coordinates=("com.microsoft.identity.client:msal", "MSAL"),
       aliases=("msal",)),
    _s("AppAuth", "auth", prefixes=("net/openid/appauth/",),
       coordinates=("net.openid:appauth", "AppAuth"),
       aliases=("appauth",)),
    _s("Stripe", "payments",
       prefixes=("com/stripe/",), paths=("stripe.framework",),
       coordinates=("com.stripe:stripe-android", "Stripe",
                    "@stripe/stripe-react-native", "flutter_stripe"),
       aliases=("stripe",), old_below="20.0.0"),
    _s("Braintree", "payments", prefixes=("com/braintreepayments/",),
       coordinates=("com.braintreepayments.api:braintree", "Braintree"),
       aliases=("braintree",)),
    _s("Mapbox", "maps", collects=("PreciseLocation",),
       prefixes=("com/mapbox/",),
       coordinates=("com.mapbox.maps:android", "MapboxMaps",
                    "@rnmapbox/maps", "mapbox_maps_flutter"),
       aliases=("mapbox",)),
    _s("Google Maps", "maps", collects=("PreciseLocation",),
       prefixes=("com/google/android/gms/maps/",),
       paths=("googlemaps.framework",),
       coordinates=("com.google.android.gms:play-services-maps",
                    "GoogleMaps", "google_maps_flutter"),
       aliases=("googlemaps", "playservicesmaps")),
    # Networking / serialization / image / storage libraries
    _s("OkHttp", "network", prefixes=("okhttp3/",),
       coordinates=("com.squareup.okhttp3:okhttp",),
       aliases=("okhttp",), old_below="4.9.0", vuln_below="4.9.1",
       vuln_note="predates the OkHttp hostname-verification advisory fix"),
    _s("Retrofit", "network", prefixes=("retrofit2/",),
       coordinates=("com.squareup.retrofit2:retrofit",),
       aliases=("retrofit",), old_below="2.9.0"),
    _s("Gson", "serialization", prefixes=("com/google/gson/",),
       coordinates=("com.google.code.gson:gson",),
       aliases=("gson",), old_below="2.10.0", vuln_below="2.8.9",
       vuln_note="predates the Gson deserialization DoS advisory fix"),
    _s("Jackson Databind", "serialization",
       prefixes=("com/fasterxml/jackson/databind/",),
       coordinates=("com.fasterxml.jackson.core:jackson-databind",),
       aliases=("jacksondatabind", "jackson"), old_below="2.15.0",
       vuln_below="2.12.0",
       vuln_note="predates a long series of Jackson deserialization fixes"),
    _s("Glide", "image", prefixes=("com/bumptech/glide/",),
       coordinates=("com.github.bumptech.glide:glide",),
       aliases=("glide",), old_below="4.15.0"),
    _s("Picasso", "image", prefixes=("com/squareup/picasso/",),
       coordinates=("com.squareup.picasso:picasso",),
       aliases=("picasso",), old_below="2.8.0"),
    _s("Alamofire", "network", paths=("alamofire.framework",),
       coordinates=("Alamofire",), aliases=("alamofire",),
       old_below="5.6.0"),
    _s("AFNetworking", "network", paths=("afnetworking.framework",),
       coordinates=("AFNetworking",), aliases=("afnetworking",),
       old_below="4.0.0", vuln_below="4.0.1",
       vuln_note="predates AFNetworking TLS validation advisory fixes"),
    _s("SDWebImage", "image", paths=("sdwebimage.framework",),
       coordinates=("SDWebImage",), aliases=("sdwebimage",),
       old_below="5.15.0"),
    _s("Realm", "database", prefixes=("io/realm/",),
       paths=("realm.framework",),
       coordinates=("io.realm:realm-android-library", "Realm",
                    "realm", "@realm/react"),
       aliases=("realm",), old_below="10.0.0"),
    _s("MMKV", "storage", prefixes=("com/tencent/mmkv/",),
       coordinates=("com.tencent:mmkv", "MMKV", "react-native-mmkv"),
       aliases=("mmkv",)),
    _s("Bouncy Castle", "crypto", prefixes=("org/bouncycastle/",),
       coordinates=("org.bouncycastle:bcprov-jdk18on",
                    "org.bouncycastle:bcprov-jdk15to18"),
       aliases=("bouncycastle", "bcprov"), old_below="1.75.0",
       vuln_below="1.72.0",
       vuln_note="predates Bouncy Castle advisory fixes"),
    _s("Netty", "network", prefixes=("io/netty/",),
       coordinates=("io.netty:netty-all", "io.netty:netty-handler",
                    "io.netty:netty-transport"),
       aliases=("netty",), old_below="4.1.100"),
    _s("Kotlin Stdlib", "runtime", prefixes=("kotlin/",),
       coordinates=("org.jetbrains.kotlin:kotlin-stdlib",),
       aliases=("kotlinstdlib", "kotlin"), old_below="1.9.0"),
    # Frameworks as SDKs (versioned where declared)
    _s("React Native", "framework", prefixes=("com/facebook/react/",),
       coordinates=("react-native",), aliases=("reactnative",),
       old_below="0.73.0"),
    _s("Cordova", "framework", prefixes=("org/apache/cordova/",),
       coordinates=("cordova-ios", "cordova-android", "cordova"),
       aliases=("cordova",)),
    _s("Flutter", "framework", prefixes=("io/flutter/",),
       coordinates=("flutter",), aliases=("flutter",)),
    _s("Hermes", "runtime", prefixes=("com/facebook/hermes/",),
       coordinates=("com.facebook.react:hermes-android",),
       aliases=("hermes",)),
)

_SDK_BY_COORDINATE: Dict[str, _Sdk] = {}
_SDK_BY_ALIAS: Dict[str, _Sdk] = {}
for _sdk in _SDK_TABLE:
    for _coord in _sdk.coordinates:
        _SDK_BY_COORDINATE.setdefault(_coord.lower(), _sdk)
    for _alias in _sdk.aliases:
        _SDK_BY_ALIAS.setdefault(_alias, _sdk)
    _SDK_BY_ALIAS.setdefault(re.sub(r"[^a-z0-9]", "", _sdk.name.lower()), _sdk)


def _version_tuple(version: str) -> Tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", str(version or ""))[:4]]
    return tuple(nums)


def _version_lt(a: str, b: str) -> bool:
    ta, tb = _version_tuple(a), _version_tuple(b)
    if not ta or not tb:
        return False
    width = max(len(ta), len(tb))
    return ta + (0,) * (width - len(ta)) < tb + (0,) * (width - len(tb))


def _record_sdk(state: MobileDeepState, sdk: _Sdk, *, version: str = "",
                source: str = "", coordinate: str = "",
                ecosystem: str = "") -> None:
    version = str(version or "").strip().lstrip("v^~>=< ")
    if version and not _version_tuple(version):
        version = ""
    slot = state.sdks.get(sdk.name)
    if slot is None:
        slot = {
            "name": sdk.name, "category": sdk.category,
            "tracker": sdk.tracker, "collects": list(sdk.collects),
            "version": "", "coordinate": coordinate,
            "ecosystem": ecosystem, "sources": [],
            "_sdk": sdk,
        }
        state.sdks[sdk.name] = slot
    if coordinate and not slot["coordinate"]:
        slot["coordinate"] = coordinate
    if ecosystem and not slot["ecosystem"]:
        slot["ecosystem"] = ecosystem
    if source and source not in slot["sources"] \
            and len(slot["sources"]) < _MAX_SDK_SOURCES:
        slot["sources"].append(source)
    # Keep the newest version seen (a stale mention must not downgrade).
    if version and (not slot["version"]
                    or _version_lt(slot["version"], version)):
        slot["version"] = version


def _sdk_from_descriptors(state: MobileDeepState, descriptors: Sequence[str],
                          source: str) -> None:
    prefix_set: Set[str] = set()
    for desc in descriptors[:200_000]:
        clean = desc[1:-1] if desc.startswith("L") and desc.endswith(";") \
            else desc
        if not clean:
            continue
        prefix_set.add(clean)
        parts = clean.split("/")
        for i in range(1, min(5, len(parts))):
            prefix_set.add("/".join(parts[:i]) + "/")
    for sdk in _SDK_TABLE:
        if any(prefix in prefix_set for prefix in sdk.prefixes):
            _record_sdk(state, sdk, source=source)


_RE_VERSION_TOKEN = re.compile(
    r"([A-Za-z][A-Za-z0-9_.-]{2,40})[/ :_-]v?(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)")
_RE_COORDINATE = re.compile(
    r"\b([a-zA-Z][\w.-]*):([\w.-]+):(\d[\w.+-]*)\b")


def _sdk_from_version_tokens(state: MobileDeepState, texts: Iterable[str],
                             source: str) -> None:
    """Version fingerprints from strings like ``AppsFlyerLib/6.9.1``."""
    budget = 2 * 1024 * 1024
    for text in texts:
        whole = str(text)
        for start in range(0, max(len(whole), 1), 8192):
            if budget <= 0:
                return
            chunk = whole[start:start + 8192]
            budget -= len(chunk)
            _sdk_tokens_in_chunk(state, chunk, source)


def _sdk_tokens_in_chunk(state: MobileDeepState, chunk: str,
                         source: str) -> None:
    for group, artifact, version in _RE_COORDINATE.findall(chunk):
        sdk = _SDK_BY_COORDINATE.get(f"{group}:{artifact}".lower())
        if sdk is not None:
            _record_sdk(state, sdk, version=version, source=source,
                        coordinate=f"{group}:{artifact}",
                        ecosystem="maven")
    for token, version in _RE_VERSION_TOKEN.findall(chunk):
        sdk = _SDK_BY_ALIAS.get(re.sub(r"[^a-z0-9]", "", token.lower()))
        if sdk is not None:
            _record_sdk(state, sdk, version=version, source=source)


# --- dependency declaration files (gradle / pods / npm / pub / SPM / maven) --

_RE_GRADLE_COORD = re.compile(
    r"""['"]([a-zA-Z][\w.-]*):([\w.-]+):([\w.+-]+)['"]""")
_RE_GRADLE_MAP = re.compile(
    r"""group\s*[:=]\s*['"]([\w.-]+)['"]\s*,\s*name\s*[:=]\s*['"]([\w.-]+)['"]"""
    r"""\s*,\s*version\s*[:=]\s*['"]([\w.+-]+)['"]""")
_SKIP_GRADLE_CONFIGS = ("testimplementation", "androidtestimplementation",
                        "testcompileonly", "testruntimeonly", "testapi",
                        "debugimplementation")


def _parse_gradle_deps(state: MobileDeepState, text: str, source: str) -> None:
    for line in text.splitlines()[:_MAX_CODE_LINES]:
        lowered = re.sub(r"[^a-z]", "", line.lower())
        if any(cfg in lowered for cfg in _SKIP_GRADLE_CONFIGS):
            continue
        for group, artifact, version in _RE_GRADLE_COORD.findall(line):
            sdk = _SDK_BY_COORDINATE.get(f"{group}:{artifact}".lower())
            if sdk is not None:
                _record_sdk(state, sdk, version=version, source=source,
                            coordinate=f"{group}:{artifact}",
                            ecosystem="maven")
        for group, artifact in re.findall(
                r"""['"]([a-zA-Z][\w.-]*):([\w.-]+):\$""", line):
            sdk = _SDK_BY_COORDINATE.get(f"{group}:{artifact}".lower())
            if sdk is not None:
                _record_sdk(state, sdk, source=source,
                            coordinate=f"{group}:{artifact}",
                            ecosystem="maven")
        for group, artifact, version in _RE_GRADLE_MAP.findall(line):
            sdk = _SDK_BY_COORDINATE.get(f"{group}:{artifact}".lower())
            if sdk is not None:
                _record_sdk(state, sdk, version=version, source=source,
                            coordinate=f"{group}:{artifact}",
                            ecosystem="maven")


def _parse_version_catalog(state: MobileDeepState, text: str,
                           source: str) -> None:
    versions = dict(re.findall(r'(?m)^\s*([\w-]+)\s*=\s*"([\d][\w.+-]*)"',
                               text))
    for line in text.splitlines()[:_MAX_CODE_LINES]:
        m = re.search(r'module\s*=\s*"([\w.-]+):([\w.-]+)"', line)
        if not m:
            m2 = re.search(r'group\s*=\s*"([\w.-]+)".*name\s*=\s*"([\w.-]+)"',
                           line)
            m = m2
        if not m:
            continue
        sdk = _SDK_BY_COORDINATE.get(f"{m.group(1)}:{m.group(2)}".lower())
        if sdk is None:
            continue
        version = ""
        vm = re.search(r'version\s*=\s*"([\d][\w.+-]*)"', line)
        if vm:
            version = vm.group(1)
        else:
            ref = re.search(r'version\.ref\s*=\s*"([\w-]+)"', line)
            if ref:
                version = versions.get(ref.group(1), "")
        _record_sdk(state, sdk, version=version, source=source,
                    coordinate=f"{m.group(1)}:{m.group(2)}",
                    ecosystem="maven")


_RE_POD_LOCK = re.compile(
    r"(?m)^\s*-\s+([A-Za-z0-9_+-]+)(?:/[\w+-]+)?\s+\((\d[\w.+-]*)\)")
_RE_PODFILE = re.compile(
    r"""pod\s+['"]([\w+-]+)(?:/[\w+-]+)?['"]\s*(?:,\s*['"][~>=< ]*([\d.]+)['"])?""")


def _parse_pods(state: MobileDeepState, text: str, source: str) -> None:
    for name, version in _RE_POD_LOCK.findall(text):
        sdk = _SDK_BY_COORDINATE.get(name.lower())
        if sdk is not None:
            _record_sdk(state, sdk, version=version, source=source,
                        coordinate=name, ecosystem="cocoapods")
    for name, version in _RE_PODFILE.findall(text):
        sdk = _SDK_BY_COORDINATE.get(name.lower())
        if sdk is not None:
            _record_sdk(state, sdk, version=version or "", source=source,
                        coordinate=name, ecosystem="cocoapods")


def _parse_package_json(state: MobileDeepState, raw: bytes,
                        source: str) -> None:
    try:
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        return
    for name, version in list(deps.items())[:500]:
        sdk = _SDK_BY_COORDINATE.get(str(name).lower())
        if sdk is not None:
            _record_sdk(state, sdk, version=str(version), source=source,
                        coordinate=str(name), ecosystem="npm")
        if str(name).lower() in ("react-native",):
            _note_bundle(state, "react_native", "package.json dependency",
                         source)
        if str(name).lower().startswith("cordova"):
            _note_bundle(state, "cordova", "package.json dependency", source)


def _parse_pubspec(state: MobileDeepState, text: str, source: str) -> None:
    in_deps = False
    for line in text.splitlines()[:5000]:
        if re.match(r"^(dependencies|dev_dependencies)\s*:", line):
            in_deps = line.startswith("dependencies")
            continue
        if in_deps:
            m = re.match(r"^\s{2}([\w-]+)\s*:\s*[\^~>=< ]*([\d.]+)?", line)
            if m:
                sdk = _SDK_BY_COORDINATE.get(m.group(1).lower())
                if sdk is not None:
                    _record_sdk(state, sdk, version=m.group(2) or "",
                                source=source, coordinate=m.group(1),
                                ecosystem="pub")
            elif line and not line.startswith(" "):
                in_deps = False


def _parse_package_resolved(state: MobileDeepState, raw: bytes,
                            source: str) -> None:
    try:
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except ValueError:
        return
    pins: List[Any] = []
    if isinstance(data, dict):
        pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    for pin in pins[:500]:
        if not isinstance(pin, dict):
            continue
        identity = str(pin.get("identity") or pin.get("package") or "")
        version = str((pin.get("state") or {}).get("version") or "")
        sdk = _SDK_BY_COORDINATE.get(identity.lower()) or _SDK_BY_ALIAS.get(
            re.sub(r"[^a-z0-9]", "", identity.lower()))
        if sdk is not None:
            _record_sdk(state, sdk, version=version, source=source,
                        coordinate=identity, ecosystem="swiftpm")


def _parse_pom(state: MobileDeepState, text: str, source: str) -> None:
    for block in re.findall(r"<dependency>(.*?)</dependency>", text,
                            re.DOTALL)[:500]:
        def tag(name: str) -> str:
            m = re.search(rf"<{name}>\s*([^<]+?)\s*</{name}>", block)
            return m.group(1) if m else ""
        group, artifact, version = tag("groupId"), tag("artifactId"), \
            tag("version")
        sdk = _SDK_BY_COORDINATE.get(f"{group}:{artifact}".lower())
        if sdk is not None and not version.startswith("$"):
            _record_sdk(state, sdk, version=version, source=source,
                        coordinate=f"{group}:{artifact}", ecosystem="maven")


_RE_PROPERTY_VERSION = re.compile(
    r"(?im)^\s*([A-Za-z][\w.-]{2,40})[._-]version\s*[:=]\s*v?(\d+\.\d+(?:\.\d+)?)")


def _parse_properties(state: MobileDeepState, text: str, source: str) -> None:
    for token, version in _RE_PROPERTY_VERSION.findall(text):
        sdk = _SDK_BY_ALIAS.get(re.sub(r"[^a-z0-9]", "", token.lower()))
        if sdk is not None:
            _record_sdk(state, sdk, version=version, source=source)


# ---------------------------------------------------------------------------
# Archive path observation (zip-slip-safe names only; caller validates)
# ---------------------------------------------------------------------------

_NATIVE_ABIS = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86",
                "mips64", "mips")
_RE_ARTIFACT_VERSION = re.compile(r"-(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)\.")


def deep_observe_path(res: Any, path: str, size: int = 0) -> None:
    """Record inventory facts from an entry path without reading content."""
    state = _state(res)
    posix = path.replace("\\", "/")
    lower = posix.lower()
    base = posixpath.basename(lower)
    if posix not in state.paths and len(state.paths) < _MAX_PATHS:
        state.paths.add(posix)

    if base == "androidmanifest.xml":
        state.saw_android_manifest = True
        if "/" not in posix:
            state.manifest_at_root = True
    if re.fullmatch(r"classes\d*\.dex", base):
        state.saw_dex = True
    if ".app/" in lower and base == "info.plist":
        state.saw_ios_app = True
    if state.artifact_ext == ".ipa":
        state.saw_ios_app = True

    # Framework / bundle shapes
    if "libhermes" in base or base.endswith(".hbc") \
            or "hermes.framework" in lower:
        _note_bundle(state, "hermes", "Hermes runtime/bytecode path", posix)
    if base in ("libflutter.so", "kernel_blob.bin") \
            or "flutter_assets/" in lower or "app.framework/" in lower \
            or "flutter.framework" in lower:
        _note_bundle(state, "flutter", "Flutter engine/assets path", posix)
    if base in ("index.android.bundle", "main.jsbundle") \
            or base.startswith("libreactnative") \
            or "react.framework" in lower:
        _note_bundle(state, "react_native", "React Native bundle/runtime path",
                     posix)
    if base in ("cordova.js", "cordova_plugins.js"):
        state.cordova_confirmed = True
        _note_bundle(state, "cordova", "Cordova www assets path", posix)
    elif "assets/www/" in lower or "/www/cordova" in lower:
        _note_bundle(state, "cordova", "Cordova www assets path", posix)
    if base.startswith("capacitor.config") or "libcapacitor" in base:
        _note_bundle(state, "capacitor", "Capacitor config/runtime path", posix)
    if base in ("libmonodroid.so", "libmonosgen-2.0.so") \
            or "xamarin" in lower or "microsoft.maui" in lower:
        _note_bundle(state, "xamarin_maui", ".NET mobile runtime path", posix)
    if base == "libunity.so" or "unityframework.framework" in lower \
            or base == "globalgamemanagers":
        _note_bundle(state, "unity", "Unity runtime path", posix)

    # Split APKs
    if re.search(r"(^|/)split(_config)?[._-][^/]*\.(apk|aab)$", lower) \
            or base.startswith("split_"):
        if posix not in state.split_entries \
                and len(state.split_entries) < 64:
            state.split_entries.append(posix)

    # Native libraries / ABIs
    abi_match = re.search(r"(?:^|/)lib/([^/]+)/([^/]+\.so)$", lower)
    if abi_match:
        abi = abi_match.group(1)
        if abi in _NATIVE_ABIS:
            state.native_abis.add(abi)
        if posix not in state.native_libs and len(state.native_libs) < 256:
            state.native_libs.append(posix)
    elif base.endswith(".so") and "/lib" in lower:
        if posix not in state.native_libs and len(state.native_libs) < 256:
            state.native_libs.append(posix)

    # v1 signing files
    if re.search(r"(^|/)meta-inf/[^/]+\.(rsa|dsa|ec)$", lower):
        state.signing_schemes.add("v1")
        if posix not in state.signing_v1_files:
            state.signing_v1_files.append(posix)

    # SDK fingerprints from structured paths only (frameworks, artifacts,
    # unpacked class trees) -- a doc filename mentioning an SDK is not one.
    structured = ("/frameworks/" in lower or ".framework/" in lower
                  or lower.endswith((".aar", ".jar", ".xcframework"))
                  or re.search(r"(^|/)(com|io|org|net|ly)/[\w/]+/", lower)
                  or (base.startswith("lib") and base.endswith(".so")))
    if structured:
        version_match = _RE_ARTIFACT_VERSION.search(base)
        version = version_match.group(1) if version_match else ""
        for sdk in _SDK_TABLE:
            hit = any(fragment in lower for fragment in sdk.paths) or \
                any(prefix in lower for prefix in sdk.prefixes)
            if hit:
                _record_sdk(state, sdk, version=version, source=posix)
    if base in ("google-services.json", "googleservice-info.plist"):
        sdk = _SDK_BY_ALIAS.get("firebasecore")
        if sdk is not None:
            _record_sdk(state, sdk, source=posix)


# ---------------------------------------------------------------------------
# Android manifest depth (exported providers, deep links)
# ---------------------------------------------------------------------------

def _mattr(elem: ET.Element, name: str) -> Optional[str]:
    return elem.attrib.get(f"{{{_ANDROID_NS}}}{name}") or elem.attrib.get(name)


def _mbool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    low = value.strip().lower()
    if low in ("true", "1", "-1"):
        return True
    if low in ("false", "0"):
        return False
    return None


def deep_process_manifest(res: Any, root: ET.Element, path: str) -> None:
    """Deep component/deep-link checks on a parsed AndroidManifest root."""
    state = _state(res)
    state.saw_android_manifest = True
    target_sdk: Optional[int] = None
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        raw_target = _mattr(uses_sdk, "targetSdkVersion")
        try:
            target_sdk = int(str(raw_target), 0) if raw_target else None
        except ValueError:
            target_sdk = None
    app_el = root.find("application")
    if app_el is None:
        return
    for comp_type in ("activity", "activity-alias", "service", "receiver",
                      "provider"):
        for comp in app_el.findall(comp_type):
            name = _mattr(comp, "name") or "(unnamed)"
            exported_attr = _mbool(_mattr(comp, "exported"))
            filters = comp.findall("intent-filter")
            implicit = (exported_attr is None and bool(filters)
                        and (target_sdk is None or target_sdk < 31))
            is_exported = exported_attr is True or implicit
            permission = _mattr(comp, "permission")

            if comp_type == "provider" and is_exported and not permission:
                read_perm = _mattr(comp, "readPermission")
                write_perm = _mattr(comp, "writePermission")
                if bool(read_perm) != bool(write_perm):
                    guarded = "read" if read_perm else "write"
                    open_side = "write" if read_perm else "read"
                    _emit(
                        res, "mobile.component.provider_partial_permission",
                        Severity.MEDIUM,
                        f"Exported provider {name} guards only {guarded} "
                        f"access ({open_side} is open)",
                        "A provider with only one of readPermission/"
                        "writePermission leaves the other direction open to "
                        "any installed app.",
                        file_path=path,
                        evidence=f"{name}: readPermission={read_perm} "
                                 f"writePermission={write_perm}")

            for ifilter in filters:
                actions = {_mattr(a, "name") for a in ifilter.findall("action")}
                categories = {_mattr(c, "name")
                              for c in ifilter.findall("category")}
                browsable = "android.intent.category.BROWSABLE" in categories
                auto_verify = _mbool(_mattr(ifilter, "autoVerify")) is True
                for data_el in ifilter.findall("data"):
                    scheme = (_mattr(data_el, "scheme") or "").strip().lower()
                    host = (_mattr(data_el, "host") or "").strip()
                    if not scheme:
                        continue
                    uri = f"{scheme}://{host}" if host else f"{scheme}://"
                    if scheme == "http" and browsable:
                        _emit(
                            res, "mobile.deeplink.cleartext_scheme",
                            Severity.MEDIUM,
                            f"Cleartext http deep link on {name}: {uri}",
                            "An http-scheme BROWSABLE link can be claimed "
                            "without domain verification and its payload "
                            "travels unencrypted in browsers.",
                            file_path=path, evidence=f"{name}: {uri}")
                    if host.startswith("*."):
                        _emit(
                            res, "mobile.deeplink.wildcard_host",
                            Severity.LOW,
                            f"Wildcard deep-link host on {name}: {uri}",
                            "Wildcard hosts widen the verified-link surface "
                            "to every subdomain, including takeover-prone "
                            "ones.",
                            file_path=path, evidence=f"{name}: {uri}")
                    verified_link = (auto_verify and scheme == "https"
                                     and host and not host.startswith("*."))
                    if browsable and is_exported and not permission \
                            and not verified_link:
                        _emit(
                            res, "mobile.deeplink.browsable_unprotected",
                            Severity.MEDIUM,
                            f"BROWSABLE deep link on unguarded {comp_type} "
                            f"{name}: {uri}",
                            "Any app or web page can invoke this exported "
                            "component with attacker-controlled link data; "
                            "it is not a verified App Link and carries no "
                            "permission guard.",
                            file_path=path,
                            evidence=f"{name}: {uri} autoVerify={auto_verify}")


# ---------------------------------------------------------------------------
# Source / bundle code checks (WebView, crypto, storage, auth)
# ---------------------------------------------------------------------------

_SENSITIVE_WORD = r"(?:token|password|passwd|secret|auth|session|otp|pin|credential|api[_-]?key)"


def _first_match(lines: Sequence[str], pattern: re.Pattern) \
        -> Optional[Tuple[int, "re.Match[str]"]]:
    for idx, line in enumerate(lines, start=1):
        m = pattern.search(line)
        if m:
            return idx, m
    return None


def _code_checks(res: Any, path: str, text: str) -> None:
    lines = text.splitlines()[:_MAX_CODE_LINES]
    joined = "\n".join(lines)

    def emit(check_id, severity, title, desc, found, evidence=None):
        if found is None:
            return
        line_no, match = found
        _emit(res, check_id, severity, title, desc, file_path=path,
              line_number=line_no,
              evidence=(evidence or match.group(0))[:200])

    # WebView
    ssl_error_at = [i for i, line in enumerate(lines)
                    if "onReceivedSslError" in line]
    if ssl_error_at:
        proceed = None
        for start in ssl_error_at:
            for idx in range(start, min(len(lines), start + 12)):
                m = re.search(r"\b\w+\.proceed\s*\(\s*\)", lines[idx])
                if m:
                    proceed = (idx + 1, m)
                    break
            if proceed:
                break
        emit("mobile.webview.ssl_error_proceed", Severity.HIGH,
             f"WebView proceeds past SSL errors in {path}",
             "handler.proceed() in onReceivedSslError disables TLS "
             "certificate validation for the WebView.", proceed)
    emit("mobile.webview.mixed_content_always_allow", Severity.MEDIUM,
         f"WebView mixed content always allowed in {path}",
         "MIXED_CONTENT_ALWAYS_ALLOW permits cleartext subresources on "
         "HTTPS pages.",
         _first_match(lines, re.compile(r"MIXED_CONTENT_ALWAYS_ALLOW")))
    emit("mobile.webview.file_access_enabled", Severity.MEDIUM,
         f"WebView file/content access enabled in {path}",
         "Explicitly enabling file/content access widens local-file "
         "disclosure if attacker content reaches the WebView.",
         _first_match(lines, re.compile(
             r"(?:setAllowFileAccess|setAllowContentAccess|"
             r"setAllowUniversalAccessFromFileURLs|"
             r"setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)"
             r"|allowFileAccess\s*=\s*true|allowContentAccess\s*=\s*true"
             r"|allowUniversalAccessFromFileURLs\s*=\s*true"
             r"|allowFileAccessFromFileURLs\s*=\s*true")))
    emit("mobile.webview.javascript_enabled", Severity.INFO,
         f"WebView JavaScript enabled in {path}",
         "JavaScript-enabled WebViews need strict URL/bridge discipline.",
         _first_match(lines, re.compile(
             r"setJavaScriptEnabled\s*\(\s*true\s*\)"
             r"|javaScriptEnabled\s*=\s*true")))
    intent_vars = set(re.findall(
        r"(?:val|var|let|String|final\s+String)?\s*(\w+)\s*=\s*[^\n]*"
        r"(?:getStringExtra|getData\s*\(\s*\)|intent\.data)", joined))
    intent_load = _first_match(lines, re.compile(
        r"\.loadUrl\s*\([^)]*(?:getStringExtra|getData\s*\(\s*\))"))
    if intent_load is None and intent_vars:
        for idx, line in enumerate(lines, start=1):
            m = re.search(r"\.loadUrl\s*\(\s*(\w+)\s*\)", line)
            if m and m.group(1) in intent_vars:
                intent_load = (idx, m)
                break
    emit("mobile.webview.intent_url_load", Severity.MEDIUM,
         f"WebView loads intent-supplied URL in {path}",
         "A URL taken from intent/deep-link input reaches loadUrl(); "
         "without an allowlist this is an open WebView redirector.",
         intent_load)

    # Crypto
    emit("mobile.crypto.bare_aes_ecb_default", Severity.MEDIUM,
         f"Bare Cipher algorithm (ECB/PKCS1 default) in {path}",
         "Cipher.getInstance(\"AES\") defaults to ECB mode; bare \"RSA\" "
         "defaults to PKCS#1 v1.5 padding.",
         _first_match(lines, re.compile(
             r"""Cipher\.getInstance\(\s*["'](?:AES|RSA|DESede)["']\s*\)""")))
    static_iv = _first_match(lines, re.compile(
        r"""(?:IvParameterSpec|GCMParameterSpec)\s*\([^)]*["'][^"']{4,}["']"""
        r"""|IvParameterSpec\s*\(\s*(?:byteArrayOf|new\s+byte\[\])"""))
    if static_iv:
        emit("mobile.crypto.static_iv", Severity.MEDIUM,
             f"Static cipher IV in {path}",
             "A literal IV defeats CBC/GCM nonce uniqueness.",
             static_iv, evidence="IvParameterSpec(<redacted literal>)")
    hardcoded_key = _first_match(lines, re.compile(
        r"""SecretKeySpec\s*\(\s*(?:["'][^"']{4,}["']|byteArrayOf|new\s+byte\[\])"""))
    if hardcoded_key:
        emit("mobile.crypto.hardcoded_key_material", Severity.MEDIUM,
             f"Hardcoded key material in {path}",
             "Key bytes embedded in the app can be extracted by anyone "
             "with the package.",
             hardcoded_key, evidence="SecretKeySpec(<redacted literal>)")
    emit("mobile.crypto.weak_digest", Severity.LOW,
         f"Weak digest (MD5/SHA-1) in {path}",
         "MD5/SHA-1 are collision-broken and too fast for passwords.",
         _first_match(lines, re.compile(
             r"""MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-?1)["']"""
             r"|CC_MD5|Insecure\.MD5|DigestUtils\.md5")))
    weak_random = _first_match(lines, re.compile(
        r"\.setSeed\s*\(\s*(?:\d|L|\"|')"
        r"|\b" + _SENSITIVE_WORD + r"\w*\s*=.*"
        r"(?:java\.util\.Random|(?<!Secure)Random\s*\(\s*\)"
        r"|Math\.random)",
        re.IGNORECASE))
    if weak_random is None and re.search(
            r"java\.util\.Random|(?<!Secure)\bRandom\s*\(", joined):
        # Sensitive value drawn from a weak Random instance declared
        # on an earlier line (SecureRandom draws stay clean).
        weak_random = _first_match(lines, re.compile(
            r"\b" + _SENSITIVE_WORD + r"\w*\s*=.*"
            r"\.next(?:Int|Long|Double|Float|Bytes)\s*\(",
            re.IGNORECASE))
    emit("mobile.crypto.weak_random", Severity.MEDIUM,
         f"Weak or seeded randomness in {path}",
         "Fixed SecureRandom seeds and java.util.Random/Math.random are "
         "predictable for tokens, OTPs and keys.", weak_random)
    if re.search(r"KeyPairGenerator|RSA", joined):
        emit("mobile.crypto.small_rsa_key", Severity.LOW,
             f"Small RSA key size in {path}",
             "RSA keys of 1024 bits or less are factorable with modest "
             "resources.",
             _first_match(lines, re.compile(
                 r"\.(?:initialize|setKeySize)\s*\(\s*(?:512|1024)\s*\)")))

    # Storage / privacy
    emit("mobile.storage.plaintext_sensitive_preference", Severity.MEDIUM,
         f"Sensitive value in plaintext preferences in {path}",
         "SharedPreferences/UserDefaults are plaintext on disk and in "
         "backups.",
         _first_match(lines, re.compile(
             r"""putString\s*\(\s*["'][^"']*""" + _SENSITIVE_WORD +
             r"""[^"']*["']"""
             r"""|UserDefaults[^=\n]*\.set\([^)]*forKey:\s*["'][^"']*"""
             + _SENSITIVE_WORD +
             r"""[^"']*["']"""
             r"|(?:AsyncStorage|localStorage|sessionStorage)"
             r"\.setItem\s*\(\s*[\x22\x27\x60][^\x22\x27\x60]*"
             + _SENSITIVE_WORD,
             re.IGNORECASE)))
    emit("mobile.storage.keychain_always_accessible", Severity.MEDIUM,
         f"Keychain item always accessible in {path}",
         "kSecAttrAccessibleAlways exposes the item even while the "
         "device is locked.",
         _first_match(lines, re.compile(
             r"kSecAttrAccessibleAlways(?!ThisDeviceOnly)")))
    emit("mobile.storage.file_protection_none", Severity.LOW,
         f"iOS file protection disabled in {path}",
         "Files without data protection are readable from backups and "
         "on jailbroken devices.",
         _first_match(lines, re.compile(
             r"FileProtectionType\.none|NSFileProtectionNone"
             r"|\.none\s*//\s*fileProtection")))
    emit("mobile.storage.clipboard_sensitive", Severity.LOW,
         f"Sensitive data placed on clipboard in {path}",
         "Other apps can read the shared clipboard on older platforms.",
         _first_match(lines, re.compile(
             r"(?i)(?:setPrimaryClip|UIPasteboard)[^\n]*"
             + _SENSITIVE_WORD)))
    emit("mobile.storage.log_sensitive", Severity.LOW,
         f"Sensitive value logged in {path}",
         "Logs are readable via bug reports, backups and other apps on "
         "older platforms.",
         _first_match(lines, re.compile(
             r"(?i)\b(?:Log\.[dvwie]|NSLog|os_log|print|println)\s*\("
             r"[^\n]*" + _SENSITIVE_WORD)))
    if "encryptionKey" not in joined and "cryptKey" not in joined:
        emit("mobile.storage.unencrypted_database", Severity.LOW,
             f"Unencrypted Realm/MMKV database in {path}",
             "Default Realm/MMKV stores are plaintext files in the app "
             "sandbox and backups.",
             _first_match(lines, re.compile(
                 r"Realm\.getDefaultInstance\s*\("
                 r"|MMKV\.defaultMMKV\s*\(\s*\)"
                 r"|RealmConfiguration\.Builder\s*\(\s*\)")))
    emit("mobile.platform.tapjacking_filter_disabled", Severity.LOW,
         f"Tapjacking filter disabled in {path}",
         "filterTouchesWhenObscured=false lets overlays intercept taps "
         "on sensitive views.",
         _first_match(lines, re.compile(
             r"setFilterTouchesWhenObscured\s*\(\s*false\s*\)"
             r"|filterTouchesWhenObscured\s*=\s*false")))

    # Biometric binding: authenticate(...) without a CryptoObject argument
    if "BiometricPrompt" in joined or "biometric" in joined.lower():
        for idx, line in enumerate(lines, start=1):
            m = re.search(r"\.authenticate\s*\(([^)]*)\)", line)
            if m and "CryptoObject" not in m.group(1):
                _emit(res, "mobile.auth.biometric_not_crypto_bound",
                      Severity.LOW,
                      f"Biometric prompt not crypto-bound in {path}",
                      "authenticate() without a CryptoObject only gates "
                      "UI flow; a hooked return value bypasses it.",
                      file_path=path, line_number=idx,
                      evidence=line.strip()[:200])
                break


# ---------------------------------------------------------------------------
# Bundle content, Cordova config, www pages
# ---------------------------------------------------------------------------

def _bundle_content_checks(res: Any, path: str, raw: bytes) -> None:
    state = _state(res)
    lower = path.lower()
    base = posixpath.basename(lower)
    if raw.startswith(_HERMES_MAGIC):
        version = ""
        if len(raw) >= 12:
            version = str(struct.unpack_from("<I", raw, 8)[0])
        _note_bundle(state, "hermes",
                     f"Hermes bytecode magic (version {version})".strip(),
                     path)
        if base in ("index.android.bundle", "main.jsbundle") \
                or lower.endswith(".bundle"):
            _note_bundle(state, "react_native",
                         "Hermes-compiled JS bundle", path)
        return
    if base.endswith(".map"):
        _emit(res, "mobile.bundle.source_map_shipped", Severity.LOW,
              f"JS source map shipped: {path}",
              "Source maps reconstruct original source, comments and "
              "internal paths.",
              file_path=path, evidence=path)
        return
    if not lower.endswith((".js", ".mjs", ".cjs", ".jsbundle", ".bundle",
                           ".ts", ".jsx", ".tsx")):
        return
    text = raw[:_MAX_TEXT_BYTES].decode("utf-8", errors="ignore")
    if base in ("index.android.bundle", "main.jsbundle") \
            or "__d(" in text[:65536] or "react-native" in text[:65536]:
        _note_bundle(state, "react_native", "JS bundle content", path)
    if base == "cordova.js" or "cordova.define" in text[:65536]:
        state.cordova_confirmed = True
        _note_bundle(state, "cordova", "cordova.js content", path)
    if re.search(r"__DEV__\s*=\s*true|localhost:8081|127\.0\.0\.1:8081|"
                 r"react-native/packager|[?&]dev=true", text):
        _emit(res, "mobile.bundle.dev_bundle_shipped", Severity.MEDIUM,
              f"Development JS bundle shipped: {path}",
              "Dev flags or a localhost packager endpoint indicate a "
              "non-production bundle with weaker protections.",
              file_path=path,
              evidence="dev flag / packager endpoint in bundle")
    if "sourceMappingURL=" in text:
        _emit(res, "mobile.bundle.source_map_shipped", Severity.LOW,
              f"JS bundle references a source map: {path}",
              "sourceMappingURL points at reconstructable original source.",
              file_path=path, evidence="sourceMappingURL present")
    _sdk_from_version_tokens(state, [text], path)


def _cordova_config_checks(res: Any, path: str, raw: bytes) -> bool:
    """Parse a Cordova config.xml (<widget> root). Returns True if Cordova."""
    text = raw[:_MAX_TEXT_BYTES].decode("utf-8", errors="ignore")
    if "<widget" not in text[:8192]:
        return False
    if re.search(r"<!\s*ENTITY\b", text, re.IGNORECASE) or \
            re.search(r"<!\s*DOCTYPE\b[^>]*\[", text, re.IGNORECASE):
        return True
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return True
    if not root.tag.endswith("widget"):
        return False
    state = _state(res)
    state.cordova_confirmed = True
    _note_bundle(state, "cordova", "config.xml <widget>", path)
    sdk = _SDK_BY_ALIAS.get("cordova")
    if sdk is not None:
        _record_sdk(state, sdk, source=path)  # widget version is the app's
    wildcards: List[str] = []
    for tag in ("access", "allow-navigation", "allow-intent"):
        for elem in root.iter(tag):
            for attr in ("origin", "href"):
                value = (elem.attrib.get(attr) or "").strip()
                if value in ("*", "http://*", "https://*"):
                    wildcards.append(f"<{tag} {attr}=\"{value}\">")
    if wildcards:
        _emit(res, "mobile.cordova.wildcard_access", Severity.MEDIUM,
              f"Cordova wildcard access in {path}",
              "Wildcard origin/navigation lets the WebView load and talk "
              "to arbitrary origins.",
              file_path=path, evidence=", ".join(wildcards[:5]))
    return True


def _www_page_checks(res: Any, path: str, raw: bytes) -> None:
    lower = path.lower()
    if not lower.endswith((".html", ".htm")):
        return
    if "www/" not in lower and "assets/" not in lower:
        return
    text = raw[:_MAX_TEXT_BYTES].decode("utf-8", errors="ignore")
    csp = ""
    m = re.search(
        r"""<meta[^>]+http-equiv\s*=\s*["']Content-Security-Policy["']"""
        r"""[^>]*content\s*=\s*["']([^"']*)["']""", text, re.IGNORECASE)
    if m:
        csp = m.group(1)
    unsafe = bool(re.search(r"unsafe-inline|unsafe-eval", csp))
    state = _state(res)
    if len(state.www_pages) < 32:
        state.www_pages.append(
            {"path": path, "csp": csp, "unsafe": unsafe})


# ---------------------------------------------------------------------------
# Signing: PKCS#7 cert shape, APK signing block, apksigner listings
# ---------------------------------------------------------------------------

_SIG_ALG_OIDS = {
    "1.2.840.113549.1.1.2": ("md2WithRSAEncryption", True),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", True),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", True),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", False),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", False),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", False),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", True),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", False),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", False),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", False),
}
_NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.6": "C",
              "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.11": "OU"}


def _der_read(buf: bytes, pos: int, limit: int) -> Tuple[int, int, int]:
    """Read one DER TLV header; return (tag, content_start, content_end)."""
    if pos + 2 > limit:
        raise ValueError("truncated DER")
    tag = buf[pos]
    pos += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag: skip continuation bytes
        while pos < limit and buf[pos] & 0x80:
            pos += 1
        pos += 1
        if pos >= limit:
            raise ValueError("truncated DER tag")
    length_byte = buf[pos]
    pos += 1
    if length_byte & 0x80:
        count = length_byte & 0x7F
        if count == 0 or count > 4 or pos + count > limit:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    else:
        length = length_byte
    if pos + length > limit:
        raise ValueError("DER content out of bounds")
    return tag, pos, pos + length


def _oid_to_str(content: bytes) -> str:
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _parse_der_time(tag: int, content: bytes) -> Optional[datetime]:
    text = content.decode("ascii", errors="ignore").strip()
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            rest = text[2:]
            return datetime(year, int(rest[0:2]), int(rest[2:4]),
                            int(rest[4:6]), int(rest[6:8]),
                            int(rest[8:10]) if len(rest) >= 10 else 0,
                            tzinfo=timezone.utc)
        if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
            return datetime(int(text[0:4]), int(text[4:6]), int(text[6:8]),
                            int(text[8:10]), int(text[10:12]),
                            int(text[12:14]) if len(text) >= 14 else 0,
                            tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None
    return None


def parse_signing_certificate(raw: bytes) -> Dict[str, Any]:
    """Extract subject/validity/signature-algorithm shape from PKCS#7 DER.

    Bounded generic DER walk (no verification, no execution).  Raises
    ``ValueError`` on structurally invalid input.
    """
    buf = raw[:_MAX_CERT_BYTES]
    if len(buf) < 16:
        raise ValueError("certificate blob too small")
    names: Dict[str, List[str]] = {}
    times: List[datetime] = []
    sig_algs: List[str] = []
    weak_algs: List[str] = []
    pending_name: Optional[str] = None
    nodes = 0

    def walk(start: int, end: int, depth: int) -> None:
        nonlocal nodes, pending_name
        if depth > 16:
            return
        pos = start
        while pos < end:
            nodes += 1
            if nodes > _MAX_DER_NODES:
                raise ValueError("DER node budget exceeded")
            tag, content_start, content_end = _der_read(buf, pos, end)
            content = buf[content_start:content_end]
            constructed = bool(tag & 0x20)
            if tag == 0x06:  # OID
                oid = _oid_to_str(content)
                if oid in _NAME_OIDS:
                    pending_name = _NAME_OIDS[oid]
                if oid in _SIG_ALG_OIDS:
                    alg_name, weak = _SIG_ALG_OIDS[oid]
                    if alg_name not in sig_algs:
                        sig_algs.append(alg_name)
                    if weak and alg_name not in weak_algs:
                        weak_algs.append(alg_name)
            elif tag in (0x17, 0x18):
                parsed = _parse_der_time(tag, content)
                if parsed is not None:
                    times.append(parsed)
            elif tag in (0x0C, 0x13, 0x14, 0x16, 0x1A, 0x1E):
                encoding = "utf-16-be" if tag == 0x1E else "utf-8"
                value = content.decode(encoding, errors="replace").strip()
                if pending_name and value:
                    bucket = names.setdefault(pending_name, [])
                    if value not in bucket and len(bucket) < 4:
                        bucket.append(value)
                    pending_name = None
            elif constructed:
                walk(content_start, content_end, depth + 1)
            pos = content_end

    walk(0, len(buf), 0)
    if not times and not names and not sig_algs:
        raise ValueError("no certificate fields found in DER blob")
    cn = (names.get("CN") or [""])[0]
    org = (names.get("O") or [""])[0]
    return {
        # SHA-256 of the supplied PKCS#7 blob: stable signer identity
        # for corpus/differential comparison (Wave 13).  It identifies
        # the blob as supplied, not a verified certificate chain.
        "fingerprint": hashlib.sha256(buf).hexdigest(),
        "cn": cn, "org": org, "names": names,
        "not_before": times[0].isoformat() if times else "",
        "not_after": times[1].isoformat() if len(times) > 1 else "",
        "signature_algorithms": sig_algs,
        "weak_algorithms": weak_algs,
        "debug": cn.strip().lower() == "android debug"
                 or "android debug" in cn.lower(),
    }


def _cert_checks(res: Any, path: str, cert: Dict[str, Any]) -> None:
    now = datetime.now(timezone.utc)
    subject = ", ".join(
        f"{k}={v[0]}" for k, v in cert.get("names", {}).items() if v)
    if cert.get("debug"):
        _emit(res, "mobile.signing.debug_certificate", Severity.HIGH,
              f"Signed with Android debug certificate: {path}",
              "The debug key is public and shared; anyone can sign "
              "updates indistinguishable from this build.",
              file_path=path, evidence=subject or "CN=Android Debug")
    for key, label in (("not_before", "not yet valid"),
                       ("not_after", "expired")):
        value = cert.get(key) or ""
        if not value:
            continue
        try:
            when = datetime.fromisoformat(value)
        except ValueError:
            continue
        if key == "not_after" and when < now:
            _emit(res, "mobile.signing.certificate_expired", Severity.MEDIUM,
                  f"Signing certificate expired ({when.date()}): {path}",
                  "An expired signing certificate blocks updates and "
                  "signals an unmaintained release pipeline.",
                  file_path=path, evidence=f"notAfter={value} {subject}")
        elif key == "not_after" and when < now + timedelta(days=30):
            _emit(res, "mobile.signing.certificate_expiring_soon",
                  Severity.LOW,
                  f"Signing certificate expires soon ({when.date()}): {path}",
                  "Certificate expiry within 30 days will block signing "
                  "updates under the same identity.",
                  file_path=path, evidence=f"notAfter={value} {subject}")
        elif key == "not_before" and when > now:
            _emit(res, "mobile.signing.certificate_expired", Severity.MEDIUM,
                  f"Signing certificate {label} (from {when.date()}): {path}",
                  "The certificate validity window has not started.",
                  file_path=path, evidence=f"notBefore={value} {subject}")
    if cert.get("weak_algorithms"):
        _emit(res, "mobile.signing.weak_signature_algorithm", Severity.MEDIUM,
              f"Weak signing algorithm in {path}",
              "MD5/SHA-1 signature digests are collision-broken.",
              file_path=path,
              evidence=", ".join(cert["weak_algorithms"]))


_SIG_BLOCK_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x6DFF800D: "v4",
}


def deep_inspect_signing_block(res: Any, path: Path) -> None:
    """Detect APK Signature Scheme v2/v3 blocks from the archive footer.

    Reads only the EOCD record and the signing block preceding the central
    directory (bounded); malformed archives are ignored, never fatal.
    """
    state = _state(res)
    try:
        size = path.stat().st_size
        if size < 22:
            return
        with path.open("rb") as fh:
            tail_len = min(size, 22 + 65_536)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            eocd = tail.rfind(b"PK\x05\x06")
            if eocd < 0 or eocd + 22 > len(tail):
                return
            cd_offset = struct.unpack_from("<I", tail, eocd + 16)[0]
            if cd_offset < 32 or cd_offset > size:
                return
            fh.seek(cd_offset - 16)
            if fh.read(16) != b"APK Sig Block 42":
                return
            fh.seek(cd_offset - 24)
            (block_size,) = struct.unpack("<Q", fh.read(8))
            if block_size < 24 or block_size > _MAX_SIG_BLOCK_BYTES \
                    or block_size + 8 > cd_offset:
                return
            block_start = cd_offset - (block_size + 8)
            fh.seek(block_start)
            block = fh.read(block_size + 8)
    except OSError:
        return
    if len(block) < 32:
        return
    (leading_size,) = struct.unpack_from("<Q", block, 0)
    if leading_size != block_size:
        return
    pos = 8
    pairs_end = len(block) - 24  # trailing size + magic
    for _ in range(64):
        if pos + 12 > pairs_end:
            break
        pair_len, pair_id = struct.unpack_from("<QI", block, pos)
        if pair_len < 4 or pos + 8 + pair_len > pairs_end + 8:
            break
        state.sig_block_ids.append(f"0x{pair_id:08x}")
        scheme = _SIG_BLOCK_IDS.get(pair_id)
        if scheme:
            state.signing_schemes.add(scheme)
        pos += 8 + pair_len


_RE_APKSIGNER_SCHEME = re.compile(
    r"Verified using v(\d+(?:\.\d+)?) scheme[^:]*:\s*(true|false)",
    re.IGNORECASE)
_RE_APKSIGNER_DN = re.compile(r"certificate DN:\s*(.+)", re.IGNORECASE)


def _apksigner_listing_checks(res: Any, path: str, text: str) -> bool:
    if "Verified using v" not in text:
        return False
    state = _state(res)
    schemes: Dict[str, bool] = {}
    for version, verdict in _RE_APKSIGNER_SCHEME.findall(text):
        schemes[f"v{version}"] = verdict.lower() == "true"
        if verdict.lower() == "true":
            state.signing_schemes.add(f"v{version}")
    dn_match = _RE_APKSIGNER_DN.search(text)
    dn = dn_match.group(1).strip()[:200] if dn_match else ""
    state.apksigner = {"path": path, "schemes": schemes, "dn": dn}
    if "android debug" in dn.lower():
        _emit(res, "mobile.signing.debug_certificate", Severity.HIGH,
              f"Signed with Android debug certificate: {path}",
              "apksigner reports the public Android debug key as signer.",
              file_path=path, evidence=dn)
    return True


# ---------------------------------------------------------------------------
# PrivacyInfo.xcprivacy
# ---------------------------------------------------------------------------

def _privacy_manifest_checks(res: Any, path: str, raw: bytes) -> None:
    state = _state(res)
    state.saw_ios_app = True
    try:
        data = plistlib.loads(raw[:_MAX_TEXT_BYTES])
    except Exception as exc:
        _emit(res, "mobile.privacy.manifest_malformed", Severity.LOW,
              f"Malformed PrivacyInfo.xcprivacy: {path}",
              "The privacy manifest cannot be parsed, so its declarations "
              "cannot be relied on.",
              file_path=path, evidence=str(exc)[:160])
        if hasattr(res, "errors"):
            res.errors.append(f"{path}: failed to parse PrivacyInfo ({exc})")
        return
    if not isinstance(data, dict):
        _emit(res, "mobile.privacy.manifest_malformed", Severity.LOW,
              f"Malformed PrivacyInfo.xcprivacy: {path}",
              "Privacy manifest root is not a dictionary.",
              file_path=path, evidence=type(data).__name__)
        return
    collected: List[str] = []
    for entry in data.get("NSPrivacyCollectedDataTypes") or []:
        if isinstance(entry, dict):
            dtype = str(entry.get("NSPrivacyCollectedDataType") or "")
            short = dtype.replace("NSPrivacyCollectedDataType", "")
            if short and short not in collected:
                collected.append(short)
    accessed: List[str] = []
    for entry in data.get("NSPrivacyAccessedAPITypes") or []:
        if isinstance(entry, dict):
            api = str(entry.get("NSPrivacyAccessedAPIType") or "")
            if api and api not in accessed:
                accessed.append(api)
    state.privacy_manifests.append({
        "path": path,
        "tracking": data.get("NSPrivacyTracking") is True,
        "tracking_domains": [str(d) for d in
                             (data.get("NSPrivacyTrackingDomains") or [])][:64],
        "collected_data_types": collected,
        "accessed_api_types": accessed,
    })


# ---------------------------------------------------------------------------
# Per-entry dispatcher (called from app.mobile._process_entry)
# ---------------------------------------------------------------------------

_CODE_SUFFIXES = (".kt", ".java", ".swift", ".m", ".mm", ".js", ".ts",
                  ".jsx", ".tsx", ".mjs", ".cjs")
_DOC_SUFFIXES = (".md", ".rst", ".txt", ".log")


def deep_process_entry(res: Any, path: str, raw: bytes) -> None:
    """Collect deep inventory/checks for one artifact entry. Never raises
    for malformed content (the caller also guards)."""
    state = _state(res)
    posix = path.replace("\\", "/")
    lower = posix.lower()
    base = posixpath.basename(lower)
    deep_observe_path(res, posix, len(raw))

    # DEX binaries and listings
    if lower.endswith(".dex"):
        try:
            inv = parse_dex_inventory(raw)
        except ValueError as exc:
            _emit(res, "mobile.dex.malformed", Severity.LOW,
                  f"Malformed DEX: {posix}",
                  "The DEX header/tables are invalid or truncated; code "
                  "inside cannot be inventoried.",
                  file_path=posix, evidence=str(exc)[:200])
            return
        _analyze_dex_inventory(res, posix, inv)
        return
    if lower.endswith((".smali", ".dex.txt")) or (
            base.endswith(".txt") and b".class " in raw[:4096]
            and b"invoke-" in raw[:65536]):
        text = raw[:_MAX_TEXT_BYTES].decode("utf-8", errors="replace")
        inv = parse_dex_listing(text)
        _analyze_dex_inventory(res, posix, inv, listing=True)
        return

    # Signing certificates (META-INF PKCS#7)
    if re.search(r"(^|/)meta-inf/[^/]+\.(rsa|dsa|ec)$", lower):
        try:
            cert = parse_signing_certificate(raw)
        except ValueError as exc:
            if hasattr(res, "errors"):
                res.errors.append(f"{posix}: unparsable signing cert ({exc})")
            return
        cert_record = {"path": posix, **cert}
        if len(state.certificates) < 16:
            state.certificates.append(cert_record)
        _cert_checks(res, posix, cert)
        return

    # Privacy manifest
    if base == "privacyinfo.xcprivacy":
        _privacy_manifest_checks(res, posix, raw)
        return

    # Framework Info.plist version fingerprint
    if ".framework/info.plist" in lower:
        try:
            pdata = plistlib.loads(raw[:_MAX_TEXT_BYTES])
        except Exception:
            pdata = None
        if isinstance(pdata, dict):
            version = str(pdata.get("CFBundleShortVersionString") or "")
            framework = re.search(r"([^/]+)\.framework/info\.plist", lower)
            if framework and version:
                sdk = _SDK_BY_ALIAS.get(
                    re.sub(r"[^a-z0-9]", "", framework.group(1)))
                if sdk is not None:
                    _record_sdk(state, sdk, version=version, source=posix)
        return

    # Dependency declaration files
    text: Optional[str] = None

    def as_text() -> str:
        nonlocal text
        if text is None:
            text = raw[:_MAX_TEXT_BYTES].decode("utf-8", errors="ignore")
        return text

    if base in ("build.gradle", "build.gradle.kts") \
            or lower.endswith((".gradle", ".gradle.kts")):
        _parse_gradle_deps(state, as_text(), posix)
        return
    if base == "libs.versions.toml" or lower.endswith(".versions.toml"):
        _parse_version_catalog(state, as_text(), posix)
        return
    if base in ("podfile.lock", "podfile"):
        _parse_pods(state, as_text(), posix)
        return
    if base == "package.json":
        _parse_package_json(state, raw, posix)
        return
    if base == "pubspec.yaml" or base == "pubspec.yml":
        _parse_pubspec(state, as_text(), posix)
        return
    if base == "package.resolved":
        _parse_package_resolved(state, raw, posix)
        return
    if base == "pom.xml":
        _parse_pom(state, as_text(), posix)
        return
    if lower.endswith(".properties"):
        _parse_properties(state, as_text(), posix)
        _sdk_from_version_tokens(state, [as_text()], posix)
        return

    # Cordova config / www pages / bundles
    if base == "config.xml" and _cordova_config_checks(res, posix, raw):
        return
    if lower.endswith((".html", ".htm")):
        _www_page_checks(res, posix, raw)
        return
    _bundle_content_checks(res, posix, raw)

    # apksigner listings (require the tool's own markers, not prose)
    if lower.endswith(_DOC_SUFFIXES) or "apksigner" in base:
        if _apksigner_listing_checks(res, posix, as_text()):
            return
        return  # documentation mentions are traps, not inventory

    # Source code checks
    if lower.endswith(_CODE_SUFFIXES) and b"\x00" not in raw[:512]:
        _code_checks(res, posix, as_text())


# ---------------------------------------------------------------------------
# Cross-file finalize
# ---------------------------------------------------------------------------

def deep_finalize(res: Any) -> None:
    """Emit aggregated SDK/bundle/signing/privacy/native findings and
    populate the result inventory attributes. Idempotent."""
    state = _state(res)
    if state.finalized:
        return
    state.finalized = True

    # Framework bundle inventory
    for framework in sorted(state.bundles):
        slot = state.bundles[framework]
        _emit(res, "mobile.bundle.framework_inventory", Severity.INFO,
              f"Framework bundle detected: {framework}",
              f"{framework} runtime/bundle artifacts are present "
              f"({'; '.join(slot['evidence'][:3])}).",
              file_path=slot["paths"][0] if slot["paths"] else "",
              evidence=", ".join(slot["paths"][:4]),
              framework=framework, bundle_evidence=slot["evidence"])
    if state.split_entries:
        _emit(res, "mobile.bundle.split_apk_inventory", Severity.INFO,
              f"Split APKs present ({len(state.split_entries)})",
              "Split packages must be signed consistently with the base "
              "APK and reviewed as one artifact.",
              file_path=state.split_entries[0],
              evidence=", ".join(state.split_entries[:6]))

    # Cordova CSP (needs both config and www page knowledge)
    if state.cordova_confirmed:
        for page in state.www_pages:
            if not page["csp"] or page["unsafe"]:
                _emit(res, "mobile.cordova.missing_csp", Severity.LOW,
                      f"Cordova page CSP missing/unsafe: {page['path']}",
                      "No Content-Security-Policy meta tag, or one "
                      "allowing unsafe-inline/unsafe-eval, on a Cordova "
                      "WebView page.",
                      file_path=page["path"],
                      evidence=page["csp"][:160] or "no CSP meta tag")

    # SDK inventory + tracker/outdated/vulnerable
    sdk_inventory: List[Dict[str, Any]] = []
    tracker_sdks: List[Dict[str, Any]] = []
    for name in sorted(state.sdks):
        slot = state.sdks[name]
        sdk: _Sdk = slot["_sdk"]
        record = {
            "name": slot["name"], "category": slot["category"],
            "tracker": slot["tracker"], "collects": slot["collects"],
            "version": slot["version"], "coordinate": slot["coordinate"],
            "ecosystem": slot["ecosystem"], "sources": slot["sources"],
            "handoff": {
                "supply_chain": {
                    "ecosystem": slot["ecosystem"] or "embedded",
                    "coordinate": slot["coordinate"] or slot["name"],
                    "version": slot["version"],
                },
                "privacy": {
                    "tracker": slot["tracker"],
                    "category": slot["category"],
                    "collects": slot["collects"],
                },
            },
        }
        sdk_inventory.append(record)
        if slot["tracker"]:
            tracker_sdks.append(record)
        version_label = f" {slot['version']}" if slot["version"] else ""
        source = slot["sources"][0] if slot["sources"] else ""
        _emit(res, "mobile.sdk.inventory", Severity.INFO,
              f"Embedded SDK: {name}{version_label}",
              f"{name} ({slot['category']}) is embedded"
              + (f" at version {slot['version']}." if slot["version"]
                 else " (version not fingerprinted)."),
              file_path=source,
              evidence=", ".join(slot["sources"][:4]),
              sdk=record, handoff=record["handoff"])
        if slot["tracker"]:
            _emit(res, "mobile.sdk.tracker", Severity.LOW,
                  f"Tracker SDK embedded: {name}{version_label}",
                  f"{name} collects {', '.join(slot['collects']) or 'usage'} "
                  "data for analytics/attribution/ads purposes.",
                  file_path=source,
                  evidence=", ".join(slot["sources"][:4]),
                  sdk=record, handoff=record["handoff"])
        if slot["version"] and sdk.vuln_below \
                and _version_lt(slot["version"], sdk.vuln_below):
            _emit(res, "mobile.sdk.known_vulnerable_version",
                  Severity.MEDIUM,
                  f"Known-vulnerable SDK version: {name} {slot['version']}",
                  f"{name} {slot['version']} {sdk.vuln_note or 'predates known advisory fixes'} "
                  f"(fixed by {sdk.vuln_below}).",
                  file_path=source,
                  evidence=f"{slot['coordinate'] or name}:{slot['version']}",
                  sdk=record, handoff=record["handoff"])
        elif slot["version"] and sdk.old_below \
                and _version_lt(slot["version"], sdk.old_below):
            _emit(res, "mobile.sdk.outdated_version", Severity.LOW,
                  f"Outdated SDK version: {name} {slot['version']}",
                  f"{name} {slot['version']} is below the maintained "
                  f"floor used by this lane ({sdk.old_below}); review "
                  "for fixes and privacy changes since.",
                  file_path=source,
                  evidence=f"{slot['coordinate'] or name}:{slot['version']}",
                  sdk=record, handoff=record["handoff"])

    # Native libraries
    if state.native_libs:
        _emit(res, "mobile.native.inventory", Severity.INFO,
              f"Native libraries present ({len(state.native_libs)})",
              "Native .so inventory with ABIs: "
              + (", ".join(sorted(state.native_abis)) or "unknown") + ".",
              file_path=state.native_libs[0],
              evidence=", ".join(state.native_libs[:6]),
              native_abis=sorted(state.native_abis))
        android_context = state.saw_android_manifest \
            or state.artifact_ext in (".apk", ".aab")
        if android_context and state.native_abis \
                and "arm64-v8a" not in state.native_abis:
            _emit(res, "mobile.native.missing_arm64", Severity.LOW,
                  "Native libraries ship without arm64-v8a",
                  "Only 32-bit/other ABIs are present "
                  f"({', '.join(sorted(state.native_abis))}); current "
                  "devices and store policies require 64-bit builds.",
                  file_path=state.native_libs[0],
                  evidence=", ".join(sorted(state.native_abis)))

    # Signing schemes
    schemes = sorted(state.signing_schemes)
    apk_like = state.artifact_ext == ".apk" or (
        state.manifest_at_root and state.saw_dex)
    if schemes == ["v1"] and (apk_like or state.apksigner):
        _emit(res, "mobile.signing.v1_only", Severity.MEDIUM,
              "APK signed with v1 (JAR) scheme only",
              "v1-only signing does not protect the whole APK contents "
              "and is rejected for newer Android targets.",
              file_path=(state.signing_v1_files[0]
                         if state.signing_v1_files else ""),
              evidence="schemes=v1")
    elif not schemes and apk_like and state.saw_android_manifest:
        _emit(res, "mobile.signing.unsigned_artifact", Severity.LOW,
              "APK carries no signature",
              "No v1 META-INF signature, APK signing block, or apksigner "
              "evidence was found in the artifact.",
              evidence="no signing evidence")

    # Privacy manifest vs tracker SDK collection
    if tracker_sdks and (state.saw_ios_app or state.privacy_manifests):
        names = ", ".join(s["name"] for s in tracker_sdks)
        if not state.privacy_manifests:
            _emit(res, "mobile.privacy.manifest_missing", Severity.LOW,
                  "PrivacyInfo.xcprivacy missing despite tracker SDKs",
                  f"Tracker SDKs ({names}) are embedded but no privacy "
                  "manifest declares their collection.",
                  evidence=names)
        else:
            tracking_declared = any(m["tracking"]
                                    for m in state.privacy_manifests)
            domains = [d for m in state.privacy_manifests
                       for d in m["tracking_domains"]]
            declared = {t for m in state.privacy_manifests
                        for t in m["collected_data_types"]}
            expected = {t for s in tracker_sdks for t in s["collects"]}
            manifest_path = state.privacy_manifests[0]["path"]
            if not tracking_declared:
                _emit(res, "mobile.privacy.tracking_not_declared",
                      Severity.MEDIUM,
                      "Tracker SDKs present but NSPrivacyTracking not "
                      "declared",
                      f"{names} perform tracking-class collection while "
                      "the privacy manifest declares NSPrivacyTracking "
                      "false/absent.",
                      file_path=manifest_path, evidence=names)
            if not domains:
                _emit(res, "mobile.privacy.tracking_domains_missing",
                      Severity.LOW,
                      "No tracking domains declared for tracker SDKs",
                      "NSPrivacyTrackingDomains is empty while tracker "
                      f"SDKs ({names}) are embedded.",
                      file_path=manifest_path, evidence=names)
            missing = sorted(expected - declared)
            if missing:
                _emit(res, "mobile.privacy.collected_data_not_declared",
                      Severity.MEDIUM,
                      "SDK-collected data types not declared in privacy "
                      "manifest",
                      f"Embedded SDKs collect {', '.join(missing)} but "
                      "NSPrivacyCollectedDataTypes does not declare them.",
                      file_path=manifest_path,
                      evidence=f"missing={','.join(missing)} sdks={names}")

    # Populate result inventories (JSON-safe; no raw DEX strings)
    try:
        res.dex_inventory = state.dex_inventories
        res.bundles = [state.bundles[k] for k in sorted(state.bundles)]
        res.sdk_inventory = sdk_inventory
        res.privacy_manifests = state.privacy_manifests
        res.signing = {
            "schemes": schemes,
            "v1_files": state.signing_v1_files,
            "certificates": state.certificates,
            "sig_block_ids": state.sig_block_ids,
            "apksigner": state.apksigner,
        }
    except Exception:
        pass
