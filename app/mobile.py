"""Offline static analyzer for Android and iOS application packages.

Inspects operator-provided mobile artifacts (``.apk``, ``.aab``, ``.ipa``,
``.zip``, unpacked directories, or standalone manifest/plist/config/DEX files)
without executing code or making network requests:

* Android ``AndroidManifest.xml`` (both text XML and binary AXML)
* Android ``res/xml/network_security_config.xml`` (text XML and binary AXML)
* Android ``classes*.dex`` string-table extraction
* iOS ``Info.plist`` (XML plist and binary ``bplist00`` via stdlib ``plistlib``)
* iOS ``*.entitlements`` and CMS-wrapped ``embedded.mobileprovision``
* Hardcoded secret patterns (reusing ``app.scanners.secrets`` with redaction)
* Firebase/Google service configs, bundled keystores/private keys, JS bundles
* Cleartext HTTP API endpoints and weak TLS/WebView/crypto indicators

All findings are static observations (``tier="observed"``) and never claim
``VERIFIED`` exploitability.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import posixpath
import re
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape, quoteattr as xml_quoteattr

from .mobile_deep import (
    CHECK_DEFS,
    CHECK_IDS,
    deep_finalize,
    deep_inspect_signing_block,
    deep_observe_path,
    deep_process_entry,
    deep_process_manifest,
    new_deep_state,
)
from .models import Finding, ScanResult, Severity
from .scanners.base import BaseScanner
from .scanners.secrets import (
    PATTERNS as _SECRET_PATTERNS,
    _GENERIC_CRED_PATTERNS,
    _NON_SECRET_PATTERNS,
    _is_example_credential,
    _is_password_false_positive,
    _is_valid_basic_auth,
)

# ---------------------------------------------------------------------------
# Safety bounds
# ---------------------------------------------------------------------------

_MAX_ARCHIVE_ENTRIES = 5000
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_DEX_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_MAX_COMPRESS_RATIO = 200
_MAX_DEX_STRINGS = 50_000
_MAX_DEX_STRING_LEN = 8192
_MAX_FINDINGS = 5000
_MAX_DISCOVERED_URLS = 5000

_ANDROID_NS = "http://schemas.android.com/apk/res/android"
_ANDROID_ATTR = f"{{{_ANDROID_NS}}}"

# Common Android framework attribute resource IDs (for stripped AXML names)
_ANDROID_RES_ID_MAP: Dict[int, str] = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010012: "taskAffinity",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010027: "scheme",
    0x01010028: "host",
    0x0101002B: "pathPrefix",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010272: "testOnly",
    0x01010280: "allowBackup",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify",
    0x01010527: "networkSecurityConfig",
    0x01010603: "requestLegacyExternalStorage",
    0x0101063E: "dataExtractionRules",
}

_TEXT_SUFFIXES = (
    ".xml", ".plist", ".strings", ".json", ".js", ".mjs", ".cjs", ".jsbundle",
    ".bundle", ".ts", ".jsx", ".tsx", ".properties", ".ini", ".cfg", ".conf",
    ".yaml", ".yml", ".env", ".xcconfig", ".entitlements", ".gradle", ".kt",
    ".java", ".swift", ".m", ".mm", ".h", ".txt", ".pem", ".key", ".crt", ".cer",
)
_KEYSTORE_SUFFIXES = (".jks", ".keystore", ".p12", ".pfx", ".bks")
_MOBILE_EXTENSIONS = (".apk", ".aab", ".ipa", ".zip")

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".pytest_cache",
}

# Dangerous / high-risk Android permissions worth flagging in audits
_HIGH_RISK_PERMISSIONS: Dict[str, Tuple[Severity, str]] = {
    "android.permission.READ_SMS": (Severity.MEDIUM, "Reads user SMS messages (OTP/2FA exposure risk)."),
    "android.permission.RECEIVE_SMS": (Severity.MEDIUM, "Intercepts incoming SMS messages."),
    "android.permission.SEND_SMS": (Severity.MEDIUM, "Sends SMS messages (toll-fraud/phishing risk)."),
    "android.permission.READ_CALL_LOG": (Severity.MEDIUM, "Reads device call history."),
    "android.permission.SYSTEM_ALERT_WINDOW": (Severity.MEDIUM, "Allows drawing overlays over other apps (tapjacking risk)."),
    "android.permission.REQUEST_INSTALL_PACKAGES": (Severity.MEDIUM, "Allows prompting installation of arbitrary APK packages."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (Severity.MEDIUM, "Requests accessibility binding capable of reading screen content."),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (Severity.MEDIUM, "Grants broad all-files access across shared storage."),
    "android.permission.WRITE_SETTINGS": (Severity.LOW, "Allows modifying global system settings."),
    "android.permission.QUERY_ALL_PACKAGES": (Severity.LOW, "Allows enumerating all installed applications."),
    "android.permission.READ_CONTACTS": (Severity.LOW, "Reads user contact directory."),
    "android.permission.ACCESS_FINE_LOCATION": (Severity.LOW, "Accesses precise device geolocation."),
    "android.permission.CAMERA": (Severity.LOW, "Accesses device camera."),
    "android.permission.RECORD_AUDIO": (Severity.LOW, "Records microphone audio."),
}

_IOS_USAGE_KEYS = (
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSContactsUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSFaceIDUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSHealthShareUsageDescription",
    "NSMotionUsageDescription",
    "NSSpeechRecognitionUsageDescription",
)

_IGNORED_HTTP_HOSTS = {
    "localhost", "127.0.0.1", "0.0.0.0", "10.0.2.2", "::1",
    "schemas.android.com", "www.w3.org", "w3.org",
    "www.apple.com", "apple.com", "ns.adobe.com",
    "xml.org", "www.xml.org", "xmlpull.org", "xmlns.com",
    "purl.org", "www.apache.org", "apache.org", "opensource.org",
    "example.com", "example.org", "example.net",
}

_RE_HTTP_URL = re.compile(
    r"http://([A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:/[^\s\"'<>)\]}]{0,200})?)",
    re.IGNORECASE,
)
_RE_KEYSTORE_PASSWORD = re.compile(
    r"""(?i)['"]?(?:storePassword|keyPassword|keystorePassword|keystore_password|key_store_password)['"]?\s*[:=]\s*(?P<q>['"]?)(?P<val>[^\s'",;}{)(]{4,})(?P=q)""",
)
_RE_FIREBASE_DB_URL = re.compile(
    r"https?://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)",
    re.IGNORECASE,
)

# Heuristic mobile code / DEX security indicators (static-only, POSSIBLE)
_MOBILE_CODE_INDICATORS: List[Tuple[str, re.Pattern[str], Severity, str, str]] = [
    (
        "trust-all-hostname",
        re.compile(
            r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier)\b"
            r"|\bHostnameVerifier\b[^=\n]*=\s*\([^)]*\)\s*->\s*true\b"
            r"|\bboolean\s+verify\s*\([^)]*\)\s*(?:throws[^{]*)?"
            r"\{\s*return\s+true\s*;\s*\}"),
        Severity.HIGH,
        "TLS hostname verification disabled (ALLOW_ALL_HOSTNAME_VERIFIER)",
        "CWE-297",
    ),
    (
        "trust-all-manager",
        re.compile(
            r"\b(?:TrustAllManager|TrustAllCerts|TrustAllX509TrustManager|"
            r"NullHostnameVerifier|UnsafeSSLContext)\b"
            # Empty trust-manager callbacks accept every certificate.
            r"|\bcheck(?:Server|Client)Trusted\s*\([^)]*\)\s*"
            r"(?:throws[^{]*)?\{\s*\}"),
        Severity.HIGH,
        "Permissive TLS trust manager indicator",
        "CWE-295",
    ),
    (
        "webview-universal-access",
        re.compile(r"\bsetAllowUniversalAccessFromFileURLs(?:\s*\(\s*true\s*\)|\s*$)"),
        Severity.HIGH,
        "WebView universal file URL access API referenced",
        "CWE-749",
    ),
    (
        "webview-file-access",
        re.compile(r"\bsetAllowFileAccessFromFileURLs(?:\s*\(\s*true\s*\)|\s*$)"),
        Severity.MEDIUM,
        "WebView file URL cross-origin access API referenced",
        "CWE-749",
    ),
    (
        "webview-js-bridge",
        re.compile(r"\baddJavascriptInterface\b"),
        Severity.MEDIUM,
        "WebView JavaScript bridge API (addJavascriptInterface) referenced",
        "CWE-749",
    ),
    (
        "world-readable-storage",
        re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"),
        Severity.MEDIUM,
        "Deprecated world-readable/writable Android storage mode referenced",
        "CWE-276",
    ),
    (
        "weak-ecb-cipher",
        re.compile(r"\b(?:AES|DES|DESede|Blowfish)/ECB/"),
        Severity.MEDIUM,
        "Weak ECB block cipher mode referenced",
        "CWE-327",
    ),
    (
        "weak-des-cipher",
        re.compile(r"""Cipher\.getInstance\(\s*["']DES(?:/|["'])"""),
        Severity.MEDIUM,
        "Weak DES cipher referenced",
        "CWE-327",
    ),
]


# ---------------------------------------------------------------------------
# Helpers: redaction, XML/plist safety
# ---------------------------------------------------------------------------

def _redact(value: str) -> str:
    """Return a non-reversible redacted fingerprint for sensitive values."""
    text = str(value or "")
    if len(text) <= 4:
        return "***"
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"{text[:2]}***[sha256:{digest} len={len(text)}]"


def _safe_parse_xml(raw: bytes, *, allow_plist_doctype: bool = False) -> ET.Element:
    """Parse XML text while rejecting DTD entity expansion / internal subsets."""
    text = raw.decode("utf-8", errors="ignore")
    if re.search(r"<!\s*ENTITY\b", text, re.IGNORECASE):
        raise ValueError("XML entity declarations are not permitted")
    if re.search(r"<!\s*DOCTYPE\b", text, re.IGNORECASE):
        if allow_plist_doctype:
            # Permit only standard external-only Apple plist DOCTYPE with no internal subset
            if re.search(r"<!\s*DOCTYPE\b[^>]*\[", text, re.IGNORECASE):
                raise ValueError("XML DOCTYPE internal subset is not permitted")
            if not re.search(
                r"<!\s*DOCTYPE\s+plist\s+PUBLIC\s+[\"']-//Apple//DTD PLIST 1\.0//EN[\"']\s+[\"']http://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd[\"']\s*>",
                text,
                re.IGNORECASE,
            ):
                raise ValueError("Unsupported XML DOCTYPE declaration")
        else:
            raise ValueError("XML DOCTYPE declarations are not permitted")
    return ET.fromstring(text)


def _safe_parse_plist(raw: bytes) -> Dict[str, Any]:
    """Parse XML or binary plist safely and return a dict."""
    if raw.startswith(b"bplist00"):
        data = plistlib.loads(raw)
    else:
        text = raw.decode("utf-8", errors="ignore")
        if re.search(r"<!\s*ENTITY\b", text, re.IGNORECASE):
            raise ValueError("plist entity declarations are not permitted")
        if re.search(r"<!\s*DOCTYPE\b[^>]*\[", text, re.IGNORECASE):
            raise ValueError("plist DOCTYPE internal subset is not permitted")
        data = plistlib.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("plist root is not a dictionary")
    return data


def _extract_mobileprovision_plist(raw: bytes) -> Dict[str, Any]:
    """Extract the embedded XML plist from a CMS-signed mobileprovision file."""
    start = raw.find(b"<?xml")
    if start < 0:
        start = raw.find(b"<plist")
    end = raw.find(b"</plist>", start if start >= 0 else 0)
    if start < 0 or end < 0:
        raise ValueError("no embedded plist found in mobileprovision")
    xml_slice = raw[start:end + len(b"</plist>")]
    return _safe_parse_plist(xml_slice)


def _is_safe_zip_member(name: str) -> bool:
    """Reject zip-slip paths (traversal, absolute paths, drive letters)."""
    if not name or "\x00" in name:
        return False
    if name.startswith(("/", "\\")):
        return False
    if re.match(r"^[A-Za-z]:", name):
        return False
    normalized = name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts:
        return False
    joined = posixpath.normpath(normalized)
    if joined.startswith("../") or joined == "..":
        return False
    return True


def _bool_attr(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    low = value.strip().lower()
    if low in ("true", "1", "-1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    return None


def _int_attr(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    text = value.strip()
    try:
        return int(text, 16) if text.startswith(("0x", "0X")) else int(text)
    except ValueError:
        return None


def _parse_iso_date(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    text = str(value or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# Pure-Python Android Binary XML (AXML) decoder
# ---------------------------------------------------------------------------

def _read_uleb128(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(buf):
            raise ValueError("truncated ULEB128")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError("invalid ULEB128")


def _read_axml_utf8_len(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("truncated AXML UTF-8 string length")
    val = buf[pos]
    pos += 1
    if val & 0x80:
        if pos >= len(buf):
            raise ValueError("truncated AXML UTF-8 extended length")
        val = ((val & 0x7F) << 8) | buf[pos]
        pos += 1
    return val, pos


def _read_axml_utf16_len(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos + 2 > len(buf):
        raise ValueError("truncated AXML UTF-16 string length")
    (val,) = struct.unpack_from("<H", buf, pos)
    pos += 2
    if val & 0x8000:
        if pos + 2 > len(buf):
            raise ValueError("truncated AXML UTF-16 extended length")
        (low,) = struct.unpack_from("<H", buf, pos)
        pos += 2
        val = ((val & 0x7FFF) << 16) | low
    return val, pos


def _parse_axml_string_pool(data: bytes, offset: int, chunk_size: int) -> List[str]:
    if chunk_size < 28 or offset + chunk_size > len(data):
        raise ValueError("invalid AXML string pool chunk bounds")
    _ctype, header_size, _total, str_count, _style_count, flags, strings_start, _styles_start = (
        struct.unpack_from("<HHIIIIII", data, offset)
    )
    if str_count > 200_000:
        raise ValueError("AXML string pool exceeds safety bound")
    table_off = offset + header_size
    if table_off + str_count * 4 > offset + chunk_size:
        raise ValueError("AXML string offset table out of bounds")
    base = offset + strings_start
    if base > offset + chunk_size:
        raise ValueError("AXML string data start out of bounds")
    is_utf8 = bool(flags & 0x00000100)
    end_limit = offset + chunk_size
    strings: List[str] = []
    for idx in range(str_count):
        (rel,) = struct.unpack_from("<I", data, table_off + idx * 4)
        pos = base + rel
        if pos >= end_limit:
            strings.append("")
            continue
        if is_utf8:
            _char_len, pos = _read_axml_utf8_len(data, pos)
            byte_len, pos = _read_axml_utf8_len(data, pos)
            if pos + byte_len > end_limit:
                raise ValueError("AXML UTF-8 string out of bounds")
            strings.append(data[pos:pos + byte_len].decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_axml_utf16_len(data, pos)
            byte_len = char_len * 2
            if pos + byte_len > end_limit:
                raise ValueError("AXML UTF-16 string out of bounds")
            strings.append(data[pos:pos + byte_len].decode("utf-16-le", errors="replace"))
    return strings


def is_binary_axml(raw: bytes) -> bool:
    """Return True when bytes start with Android Binary XML magic."""
    if len(raw) < 8:
        return False
    ctype, header_size = struct.unpack_from("<HH", raw, 0)
    return ctype == 0x0003 and header_size == 8


def decode_axml(raw: bytes) -> str:
    """Decode Android Binary XML (AXML) bytes into UTF-8 XML text."""
    if not is_binary_axml(raw):
        raise ValueError("not an Android Binary XML document")
    _ctype, header_size, declared_size = struct.unpack_from("<HHI", raw, 0)
    total_end = min(declared_size, len(raw)) if declared_size >= 8 else len(raw)

    strings: List[str] = []
    res_ids: List[int] = []
    ns_map: Dict[str, str] = {}
    pending_ns: Dict[str, str] = {}
    root_emitted = False
    out: List[str] = ['<?xml version="1.0" encoding="utf-8"?>']

    def get_str(idx: int) -> str:
        if idx == 0xFFFFFFFF or idx < 0 or idx >= len(strings):
            return ""
        return strings[idx]

    def get_attr_name(idx: int) -> str:
        name = get_str(idx)
        if name:
            return name
        if 0 <= idx < len(res_ids):
            return _ANDROID_RES_ID_MAP.get(res_ids[idx], f"attr_{res_ids[idx]:x}")
        return ""

    pos = header_size
    while pos + 8 <= total_end:
        ctype, chdr_size, csize = struct.unpack_from("<HHI", raw, pos)
        if csize < 8 or pos + csize > total_end:
            raise ValueError(f"invalid AXML chunk at offset {pos}")
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _parse_axml_string_pool(raw, pos, csize)
        elif ctype == 0x0180:  # RES_XML_RESOURCE_MAP_TYPE
            count = max(0, (csize - chdr_size) // 4)
            res_ids = list(struct.unpack_from(f"<{count}I", raw, pos + chdr_size))
        elif ctype == 0x0100:  # RES_XML_START_NAMESPACE_TYPE
            if csize >= 24:
                prefix_idx, uri_idx = struct.unpack_from("<II", raw, pos + 16)
                prefix = get_str(prefix_idx)
                uri = get_str(uri_idx)
                if prefix and uri:
                    ns_map[uri] = prefix
                    pending_ns[prefix] = uri
        elif ctype == 0x0101:  # RES_XML_END_NAMESPACE_TYPE
            if csize >= 24:
                _prefix_idx, uri_idx = struct.unpack_from("<II", raw, pos + 16)
                uri = get_str(uri_idx)
                ns_map.pop(uri, None)
        elif ctype == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            if csize < 36:
                raise ValueError("truncated AXML start element")
            ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", raw, pos + 16
            )
            tag = get_str(name_idx)
            if not tag:
                raise ValueError("empty AXML element tag")
            ns_uri = get_str(ns_idx)
            if ns_uri and ns_uri in ns_map:
                tag = f"{ns_map[ns_uri]}:{tag}"

            parts = [f"<{tag}"]
            if not root_emitted and pending_ns:
                for prefix, uri in pending_ns.items():
                    parts.append(f" xmlns:{prefix}={xml_quoteattr(uri)}")
                pending_ns.clear()
                root_emitted = True

            attr_base = pos + 16 + attr_start
            eff_size = max(attr_size, 20)
            for i in range(attr_count):
                apos = attr_base + i * eff_size
                if apos + 20 > pos + csize:
                    break
                a_ns_idx, a_name_idx, a_raw_idx, _vsize, _vres0, a_type, a_data = (
                    struct.unpack_from("<IIIHBBI", raw, apos)
                )
                a_name = get_attr_name(a_name_idx)
                if not a_name:
                    continue
                a_ns = get_str(a_ns_idx)
                if a_ns:
                    prefix = ns_map.get(a_ns, "")
                    if not prefix and a_ns == _ANDROID_NS:
                        prefix = "android"
                        if not root_emitted:
                            pending_ns["android"] = _ANDROID_NS
                        elif f'xmlns:android=' not in parts[0]:
                            parts.append(f' xmlns:android="{_ANDROID_NS}"')
                    if prefix:
                        a_name = f"{prefix}:{a_name}"
                if a_type == 0x03:  # TYPE_STRING
                    a_val = get_str(a_data) if a_data != 0xFFFFFFFF else get_str(a_raw_idx)
                elif a_raw_idx != 0xFFFFFFFF and get_str(a_raw_idx):
                    a_val = get_str(a_raw_idx)
                elif a_type == 0x12:  # TYPE_INT_BOOLEAN
                    a_val = "true" if a_data != 0 else "false"
                elif a_type == 0x10:  # TYPE_INT_DEC
                    signed = a_data - 0x100000000 if a_data >= 0x80000000 else a_data
                    a_val = str(signed)
                elif a_type == 0x11:  # TYPE_INT_HEX
                    a_val = f"0x{a_data:x}"
                elif a_type == 0x01:  # TYPE_REFERENCE
                    a_val = f"@0x{a_data:08x}"
                elif a_type == 0x02:  # TYPE_ATTRIBUTE
                    a_val = f"?0x{a_data:08x}"
                elif a_type == 0x04:  # TYPE_FLOAT
                    (fval,) = struct.unpack("<f", struct.pack("<I", a_data))
                    a_val = str(fval)
                else:
                    a_val = str(a_data)
                parts.append(f" {a_name}={xml_quoteattr(a_val)}")
            parts.append(">")
            out.append("".join(parts))
        elif ctype == 0x0103:  # RES_XML_END_ELEMENT_TYPE
            if csize >= 24:
                ns_idx, name_idx = struct.unpack_from("<II", raw, pos + 16)
                tag = get_str(name_idx)
                ns_uri = get_str(ns_idx)
                if ns_uri and ns_uri in ns_map:
                    tag = f"{ns_map[ns_uri]}:{tag}"
                if tag:
                    out.append(f"</{tag}>")
        elif ctype == 0x0104:  # RES_XML_CDATA_TYPE
            if csize >= 20:
                (data_idx,) = struct.unpack_from("<I", raw, pos + 16)
                out.append(xml_escape(get_str(data_idx)))
        pos += csize
    return "\n".join(out)


def _load_android_xml(raw: bytes) -> ET.Element:
    if is_binary_axml(raw):
        xml_text = decode_axml(raw)
        return ET.fromstring(xml_text)
    return _safe_parse_xml(raw, allow_plist_doctype=False)


# ---------------------------------------------------------------------------
# Pure-Python Android DEX string-table extractor
# ---------------------------------------------------------------------------

def extract_dex_strings(raw: bytes, *, max_strings: int = _MAX_DEX_STRINGS) -> List[str]:
    """Extract UTF-8 strings from an Android ``classes*.dex`` string table."""
    if len(raw) < 0x70 or not raw.startswith(b"dex\n") or raw[7:8] != b"\x00":
        raise ValueError("invalid DEX header magic")
    (endian_tag,) = struct.unpack_from("<I", raw, 40)
    if endian_tag == 0x12345678:
        endian = "<"
    elif endian_tag == 0x78563412:
        endian = ">"
    else:
        raise ValueError("unsupported DEX endian tag")

    (file_size,) = struct.unpack_from(f"{endian}I", raw, 32)
    (string_ids_size,) = struct.unpack_from(f"{endian}I", raw, 56)
    (string_ids_off,) = struct.unpack_from(f"{endian}I", raw, 60)
    limit = min(len(raw), file_size) if file_size >= 0x70 else len(raw)
    if string_ids_size == 0:
        return []
    count = min(string_ids_size, max_strings)
    if string_ids_off + count * 4 > limit:
        raise ValueError("DEX string_ids table out of bounds")

    strings: List[str] = []
    for i in range(count):
        (data_off,) = struct.unpack_from(f"{endian}I", raw, string_ids_off + i * 4)
        if data_off >= limit:
            continue
        _utf16_len, pos = _read_uleb128(raw, data_off)
        end = raw.find(b"\x00", pos, min(limit, pos + _MAX_DEX_STRING_LEN))
        if end < 0:
            continue
        strings.append(raw[pos:end].decode("utf-8", errors="replace"))
    return strings


# ---------------------------------------------------------------------------
# Result model
# ---------------------------------------------------------------------------

@dataclass
class MobileAnalysisResult:
    artifact_path: str
    platform: str = "unknown"  # android | ios | unknown
    package_id: str = ""
    app_name: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    min_os_version: str = ""
    permissions: List[str] = field(default_factory=list)
    exported_components: List[Dict[str, Any]] = field(default_factory=list)
    url_schemes: List[str] = field(default_factory=list)
    associated_domains: List[str] = field(default_factory=list)
    network_config: Dict[str, Any] = field(default_factory=dict)
    posture: Dict[str, Any] = field(default_factory=dict)
    discovered_urls: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    files_examined: int = 0
    skipped_files: int = 0
    truncated: bool = False
    errors: List[str] = field(default_factory=list)
    dex_inventory: List[Dict[str, Any]] = field(default_factory=list)
    bundles: List[Dict[str, Any]] = field(default_factory=list)
    sdk_inventory: List[Dict[str, Any]] = field(default_factory=list)
    signing: Dict[str, Any] = field(default_factory=dict)
    privacy_manifests: List[Dict[str, Any]] = field(default_factory=list)
    deep_state: Any = field(default=None, repr=False, compare=False)
    _seen_keys: Set[Tuple[str, str, str, str]] = field(default_factory=set, repr=False)
    _seen_urls: Set[str] = field(default_factory=set, repr=False)

    def remember_url(self, url: str) -> None:
        """Record a discovered URL once (set-backed, capped)."""
        if url not in self._seen_urls \
                and len(self.discovered_urls) < _MAX_DISCOVERED_URLS:
            self._seen_urls.add(url)
            self.discovered_urls.append(url)

    def add_finding(
        self,
        severity: Severity,
        title: str,
        description: str,
        *,
        file_path: str = "",
        line_number: int = 0,
        evidence: str = "",
        remediation: str = "",
        confidence: str = "LIKELY",
        cwe: str = "",
        masvs: str = "",
        **extra_meta: Any,
    ) -> None:
        # Enforce static-analysis ceiling: never VERIFIED.
        safe_conf = confidence if confidence in ("LIKELY", "POSSIBLE", "INFO") else "POSSIBLE"
        if len(self.findings) >= _MAX_FINDINGS:
            self.truncated = True
            return
        key = ("mobile", title, file_path, evidence[:200])
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        meta: Dict[str, Any] = {
            "tier": "observed",
            "static_only": True,
            "platform": self.platform,
            "package_id": self.package_id,
        }
        if cwe:
            meta["cwe"] = cwe
        if masvs:
            meta["masvs"] = masvs
        meta.update(extra_meta)
        self.findings.append(Finding(
            severity=severity,
            category="mobile",
            title=title,
            description=description,
            evidence=evidence[:500],
            file_path=file_path,
            line_number=line_number,
            remediation=remediation,
            confidence=safe_conf,
            metadata=meta,
            tier="observed",
        ))

    def to_dict(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return {
            "artifact_path": self.artifact_path,
            "platform": self.platform,
            "package_id": self.package_id,
            "app_name": self.app_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "min_os_version": self.min_os_version,
            "permissions": list(self.permissions),
            "exported_components": list(self.exported_components),
            "url_schemes": list(self.url_schemes),
            "associated_domains": list(self.associated_domains),
            "network_config": dict(self.network_config),
            "posture": dict(self.posture),
            "dex_inventory": list(self.dex_inventory),
            "bundles": list(self.bundles),
            "sdk_inventory": list(self.sdk_inventory),
            "signing": dict(self.signing),
            "privacy_manifests": list(self.privacy_manifests),
            "discovered_urls": list(self.discovered_urls),
            "files_examined": self.files_examined,
            "skipped_files": self.skipped_files,
            "truncated": self.truncated,
            "errors": list(self.errors),
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": counts,
                "static_confidence_ceiling": "LIKELY",
            },
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Android analyzers
# ---------------------------------------------------------------------------

def _attr(elem: ET.Element, name: str) -> Optional[str]:
    return elem.attrib.get(f"{_ANDROID_ATTR}{name}") or elem.attrib.get(name)


def _is_verified_applink_component(elem: ET.Element) -> bool:
    """Exported activity whose only intent surface is verified https
    App Links (autoVerify) -- exported by design, domain-verified."""
    filters = elem.findall("intent-filter")
    if not filters:
        return False
    saw_verified = False
    for ifilter in filters:
        auto_verify = _bool_attr(_attr(ifilter, "autoVerify")) is True
        for data_el in ifilter.findall("data"):
            scheme = (_attr(data_el, "scheme") or "").strip().lower()
            host = (_attr(data_el, "host") or "").strip()
            if scheme != "https" or not host or host.startswith("*.") \
                    or not auto_verify:
                return False
            saw_verified = True
    return saw_verified


def _is_launcher_component(elem: ET.Element) -> bool:
    for ifilter in elem.findall("intent-filter"):
        actions = {_attr(a, "name") for a in ifilter.findall("action")}
        cats = {_attr(c, "name") for c in ifilter.findall("category")}
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
            return True
    return False


def _analyze_android_manifest(root: ET.Element, rel_path: str, res: MobileAnalysisResult) -> None:
    res.platform = "android"
    res.package_id = root.attrib.get("package", "") or res.package_id
    res.version_name = _attr(root, "versionName") or res.version_name
    res.version_code = _attr(root, "versionCode") or res.version_code

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        res.min_sdk = _int_attr(_attr(uses_sdk, "minSdkVersion"))
        res.target_sdk = _int_attr(_attr(uses_sdk, "targetSdkVersion"))

    if res.target_sdk is not None and res.target_sdk < 28:
        res.add_finding(
            Severity.MEDIUM,
            f"Android targetSdkVersion below 28 ({res.target_sdk})",
            "Apps targeting API < 28 allow cleartext HTTP traffic by default and miss newer platform security hardening.",
            file_path=rel_path,
            evidence=f"targetSdkVersion={res.target_sdk}",
            remediation="Raise targetSdkVersion to a currently supported Android API level (>= 34).",
            cwe="CWE-319",
            masvs="MASVS-NETWORK-1",
        )
    elif res.target_sdk is not None and res.target_sdk < 31:
        res.add_finding(
            Severity.LOW,
            f"Android targetSdkVersion below 31 ({res.target_sdk})",
            "Apps targeting API < 31 implicitly export components with intent filters and omit modern backup extraction rules.",
            file_path=rel_path,
            evidence=f"targetSdkVersion={res.target_sdk}",
            remediation="Raise targetSdkVersion to >= 31 (preferably >= 34) and declare android:exported explicitly.",
            cwe="CWE-926",
            masvs="MASVS-PLATFORM-1",
        )

    if res.min_sdk is not None and res.min_sdk < 23:
        res.add_finding(
            Severity.MEDIUM,
            f"Android minSdkVersion below 23 ({res.min_sdk})",
            "Apps installable on API < 23 predate runtime permissions and modern TLS defaults; dangerous permissions are granted at install time on those devices.",
            file_path=rel_path,
            evidence=f"minSdkVersion={res.min_sdk}",
            remediation="Raise minSdkVersion to >= 23 (preferably >= 26) or gate sensitive features by API level.",
            cwe="CWE-1104",
            masvs="MASVS-PLATFORM-1",
        )

    # Permissions
    for perm_el in root.findall("uses-permission") + root.findall("uses-permission-sdk-23"):
        pname = _attr(perm_el, "name") or ""
        if not pname:
            continue
        if pname not in res.permissions:
            res.permissions.append(pname)
        if pname in _HIGH_RISK_PERMISSIONS:
            sev, detail = _HIGH_RISK_PERMISSIONS[pname]
            short = pname.rsplit(".", 1)[-1]
            res.add_finding(
                sev,
                f"Dangerous permission requested: {short}",
                detail,
                file_path=rel_path,
                evidence=pname,
                remediation="Remove unnecessary permissions and enforce least-privilege runtime requests.",
                cwe="CWE-250",
                masvs="MASVS-PLATFORM-1",
            )

    # Custom permissions with weak protectionLevel
    for cperm in root.findall("permission"):
        cname = _attr(cperm, "name") or ""
        plevel = (_attr(cperm, "protectionLevel") or "normal").strip().lower()
        if plevel in ("normal", "0", "0x0"):
            res.add_finding(
                Severity.LOW,
                f"Custom permission with normal protectionLevel: {cname}",
                "Any installed app can obtain a custom permission whose protectionLevel is 'normal'.",
                file_path=rel_path,
                evidence=f"{cname} (protectionLevel={plevel})",
                remediation="Use protectionLevel='signature' for internal component protection.",
                cwe="CWE-276",
                masvs="MASVS-PLATFORM-1",
            )

    app_el = root.find("application")
    if app_el is None:
        return
    res.app_name = _attr(app_el, "label") or res.app_name
    # Snapshot posture for corpus/differential comparison (Wave 13).
    res.posture.update({
        "debuggable": _bool_attr(_attr(app_el, "debuggable")) is True,
        "allow_backup": _bool_attr(_attr(app_el, "allowBackup")) is True,
        "test_only": _bool_attr(_attr(app_el, "testOnly")) is True,
    })

    if _bool_attr(_attr(app_el, "debuggable")) is True:
        res.add_finding(
            Severity.HIGH,
            "Android application is debuggable (android:debuggable=true)",
            "Debuggable builds permit debugger attachment, runtime inspection, and access to private app data.",
            file_path=rel_path,
            evidence='android:debuggable="true"',
            remediation="Set android:debuggable='false' (or omit it) in release builds.",
            cwe="CWE-489",
            masvs="MASVS-RESILIENCE-2",
        )

    allow_backup = _bool_attr(_attr(app_el, "allowBackup"))
    has_rules = bool(_attr(app_el, "fullBackupContent") or _attr(app_el, "dataExtractionRules"))
    if allow_backup is True:
        res.add_finding(
            Severity.MEDIUM,
            "Android backup enabled (android:allowBackup=true)",
            "App data may be included in ADB or cloud backups unless restricted via extraction rules.",
            file_path=rel_path,
            evidence='android:allowBackup="true"' + ("" if has_rules else " (no extraction rules)"),
            remediation="Set android:allowBackup='false' or configure strict android:dataExtractionRules.",
            cwe="CWE-530",
            masvs="MASVS-STORAGE-2",
        )
    elif allow_backup is None and res.target_sdk is not None and res.target_sdk < 31 and not has_rules:
        res.add_finding(
            Severity.MEDIUM,
            "Android backup defaults to enabled (allowBackup omitted on targetSdk < 31)",
            "When allowBackup is omitted on older API targets, Android defaults to allowing app data backups.",
            file_path=rel_path,
            evidence=f"targetSdkVersion={res.target_sdk}, allowBackup=omitted",
            remediation="Explicitly set android:allowBackup='false' or restrict backup rules.",
            cwe="CWE-530",
            masvs="MASVS-STORAGE-2",
        )

    cleartext = _bool_attr(_attr(app_el, "usesCleartextTraffic"))
    nsc_ref = _attr(app_el, "networkSecurityConfig") or ""
    res.network_config["uses_cleartext_traffic"] = cleartext
    res.network_config["network_security_config_ref"] = nsc_ref

    if cleartext is True:
        res.add_finding(
            Severity.HIGH,
            "Cleartext HTTP traffic permitted globally (usesCleartextTraffic=true)",
            "The application permits unencrypted HTTP connections across all domains, exposing traffic to interception.",
            file_path=rel_path,
            evidence='android:usesCleartextTraffic="true"',
            remediation="Set android:usesCleartextTraffic='false' and enforce HTTPS via network_security_config.xml.",
            cwe="CWE-319",
            masvs="MASVS-NETWORK-1",
        )
    elif cleartext is None and not nsc_ref and res.target_sdk is not None and res.target_sdk < 28:
        res.add_finding(
            Severity.MEDIUM,
            "Missing networkSecurityConfig on targetSdk < 28",
            "Cleartext traffic is permitted by default without an explicit network_security_config.xml.",
            file_path=rel_path,
            evidence=f"targetSdkVersion={res.target_sdk}, networkSecurityConfig=none",
            remediation="Add a restrictive res/xml/network_security_config.xml with cleartextTrafficPermitted='false'.",
            cwe="CWE-319",
            masvs="MASVS-NETWORK-1",
        )

    if _bool_attr(_attr(app_el, "testOnly")) is True:
        res.add_finding(
            Severity.LOW,
            "Application marked testOnly (android:testOnly=true)",
            "Package appears to be a test build rather than a production release artifact.",
            file_path=rel_path,
            evidence='android:testOnly="true"',
            remediation="Remove android:testOnly before building release artifacts.",
            cwe="CWE-489",
            masvs="MASVS-RESILIENCE-2",
        )

    if _bool_attr(_attr(app_el, "requestLegacyExternalStorage")) is True:
        res.add_finding(
            Severity.LOW,
            "Legacy external storage requested (requestLegacyExternalStorage=true)",
            "Opting into legacy external storage weakens scoped storage isolation on Android 10.",
            file_path=rel_path,
            evidence='android:requestLegacyExternalStorage="true"',
            remediation="Migrate to Android scoped storage APIs and remove requestLegacyExternalStorage.",
            cwe="CWE-276",
            masvs="MASVS-STORAGE-2",
        )

    # Components: exported & deep links
    for comp_type in ("activity", "activity-alias", "service", "receiver", "provider"):
        for comp in app_el.findall(comp_type):
            comp_name = _attr(comp, "name") or "(unnamed)"
            exp_attr = _bool_attr(_attr(comp, "exported"))
            intent_filters = comp.findall("intent-filter")
            has_filters = bool(intent_filters)
            implicit_export = (
                exp_attr is None
                and has_filters
                and (res.target_sdk is None or res.target_sdk < 31)
            )
            is_exported = (exp_attr is True) or implicit_export

            if comp_type == "provider":
                perm = _attr(comp, "permission")
                rperm = _attr(comp, "readPermission")
                wperm = _attr(comp, "writePermission")
                grant_uri = _bool_attr(_attr(comp, "grantUriPermissions")) is True
                has_perm = bool(perm or (rperm and wperm))
            else:
                perm = _attr(comp, "permission")
                grant_uri = False
                has_perm = bool(perm)

            if is_exported:
                rec = {
                    "type": comp_type,
                    "name": comp_name,
                    "explicit": exp_attr is True,
                    "permission": perm or "",
                    "authorities": (_attr(comp, "authorities") or "")
                    if comp_type == "provider" else "",
                }
                res.exported_components.append(rec)
                if not has_perm and not _is_launcher_component(comp) \
                        and not _is_verified_applink_component(comp):
                    sev = Severity.HIGH if comp_type in ("provider", "service", "receiver") else Severity.MEDIUM
                    reason = "explicitly exported" if exp_attr is True else "implicitly exported (intent-filter on targetSdk < 31)"
                    res.add_finding(
                        sev,
                        f"Exported {comp_type} without permission: {comp_name}",
                        f"Component {comp_name} is {reason} without an access-controlling permission.",
                        file_path=rel_path,
                        evidence=f"<{comp_type} android:name=\"{comp_name}\" exported={exp_attr!s}>",
                        remediation="Set android:exported='false' or guard the component with a signature-level permission.",
                        cwe="CWE-926",
                        masvs="MASVS-PLATFORM-1",
                    )
                if comp_type == "provider" and grant_uri:
                    res.add_finding(
                        Severity.MEDIUM,
                        f"Exported content provider allows grantUriPermissions: {comp_name}",
                        "Exported provider grants temporary URI permissions, risking unintended data sharing if paths are overly broad.",
                        file_path=rel_path,
                        evidence=f"grantUriPermissions=true on {comp_name}",
                        remediation="Disable grantUriPermissions or restrict via narrow <path-permission> rules.",
                        cwe="CWE-276",
                        masvs="MASVS-PLATFORM-1",
                    )

            # Deep links / App Links
            for ifilter in intent_filters:
                auto_verify = _bool_attr(_attr(ifilter, "autoVerify")) is True
                for data_el in ifilter.findall("data"):
                    scheme = (_attr(data_el, "scheme") or "").strip().lower()
                    host = (_attr(data_el, "host") or "").strip()
                    if not scheme:
                        continue
                    uri_desc = f"{scheme}://{host}" if host else f"{scheme}://"
                    if uri_desc not in res.url_schemes:
                        res.url_schemes.append(uri_desc)
                    if scheme in ("http", "https"):
                        if host and host not in res.associated_domains:
                            res.associated_domains.append(host)
                        if not auto_verify:
                            res.add_finding(
                                Severity.MEDIUM,
                                f"Unverified Android App Link (missing autoVerify): {uri_desc}",
                                "HTTP/HTTPS deep link lacks android:autoVerify='true', allowing other apps to intercept the link.",
                                file_path=rel_path,
                                evidence=f"{comp_name}: {uri_desc} (autoVerify={auto_verify})",
                                remediation="Enable android:autoVerify='true' and host a valid /.well-known/assetlinks.json.",
                                cwe="CWE-939",
                                masvs="MASVS-PLATFORM-3",
                            )
                    else:
                        res.add_finding(
                            Severity.LOW,
                            f"Custom URL scheme registered: {uri_desc}",
                            "Custom URL schemes can be hijacked by another installed app claiming the same scheme.",
                            file_path=rel_path,
                            evidence=f"{comp_name}: {uri_desc}",
                            remediation="Prefer verified HTTPS Android App Links and validate all incoming deep-link parameters.",
                            cwe="CWE-939",
                            masvs="MASVS-PLATFORM-3",
                        )


def _analyze_network_security_config(root: ET.Element, rel_path: str, res: MobileAnalysisResult) -> None:
    res.platform = "android"
    pinned_domains: List[str] = list(res.network_config.get("pinned_domains") or [])
    cleartext_domains: List[str] = list(res.network_config.get("cleartext_domains") or [])

    def check_trust_anchors(parent: ET.Element, scope_label: str, *, is_debug: bool = False) -> None:
        anchors = parent.find("trust-anchors")
        if anchors is None:
            return
        for cert in anchors.findall("certificates"):
            src = (cert.attrib.get("src") or _attr(cert, "src") or "").strip().lower()
            override = _bool_attr(cert.attrib.get("overridePins") or _attr(cert, "overridePins")) is True
            if src == "user":
                if is_debug:
                    res.add_finding(
                        Severity.LOW,
                        "debug-overrides trusts user-installed CA certificates",
                        "User CAs are trusted inside <debug-overrides>; ensure release builds are never debuggable.",
                        file_path=rel_path,
                        evidence=f"{scope_label}: <certificates src=\"user\">",
                        remediation="Confirm android:debuggable='false' in release builds.",
                        cwe="CWE-295",
                        masvs="MASVS-NETWORK-2",
                    )
                else:
                    sev = Severity.HIGH if scope_label == "base-config" else Severity.MEDIUM
                    res.add_finding(
                        sev,
                        f"Network security config trusts user CA certificates ({scope_label})",
                        "Trusting user-installed CAs in production allows interception of TLS traffic via a user-trusted proxy.",
                        file_path=rel_path,
                        evidence=f"{scope_label}: <certificates src=\"user\">",
                        remediation="Restrict <trust-anchors> to src='system' in production configurations.",
                        cwe="CWE-295",
                        masvs="MASVS-NETWORK-2",
                    )
            if override and not is_debug:
                res.add_finding(
                    Severity.MEDIUM,
                    f"Certificate pinning bypass enabled via overridePins=true ({scope_label})",
                    "overridePins='true' lets trust anchors bypass configured <pin-set> rules.",
                    file_path=rel_path,
                    evidence=f"{scope_label}: overridePins=\"true\"",
                    remediation="Remove overridePins='true' from non-debug trust anchors.",
                    cwe="CWE-295",
                    masvs="MASVS-NETWORK-2",
                )

    base = root.find("base-config")
    if base is not None:
        if _bool_attr(base.attrib.get("cleartextTrafficPermitted") or _attr(base, "cleartextTrafficPermitted")) is True:
            res.add_finding(
                Severity.HIGH,
                "base-config allows cleartext HTTP traffic",
                "Default network policy permits unencrypted HTTP for all domains without an explicit override.",
                file_path=rel_path,
                evidence='base-config cleartextTrafficPermitted="true"',
                remediation="Set cleartextTrafficPermitted='false' on <base-config>.",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        check_trust_anchors(base, "base-config")

    now = datetime.now(timezone.utc)
    for dcfg in root.findall("domain-config"):
        domains = [d.text.strip() for d in dcfg.findall("domain") if d.text and d.text.strip()]
        scope = ", ".join(domains) if domains else "domain-config"
        if _bool_attr(dcfg.attrib.get("cleartextTrafficPermitted") or _attr(dcfg, "cleartextTrafficPermitted")) is True:
            for d in domains:
                if d not in cleartext_domains:
                    cleartext_domains.append(d)
            res.add_finding(
                Severity.MEDIUM,
                f"domain-config allows cleartext HTTP for: {scope}",
                "Explicit exception allows unencrypted HTTP traffic to the listed domain(s).",
                file_path=rel_path,
                evidence=f"cleartextTrafficPermitted=true ({scope})",
                remediation="Enforce HTTPS for all backend domains and remove cleartext exceptions.",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        check_trust_anchors(dcfg, scope)
        pin_set = dcfg.find("pin-set")
        if pin_set is not None:
            for d in domains:
                if d not in pinned_domains:
                    pinned_domains.append(d)
            pins = pin_set.findall("pin")
            if len(pins) < 2:
                res.add_finding(
                    Severity.LOW,
                    f"Certificate pin-set missing backup pin for: {scope}",
                    "A pin-set with fewer than two pins risks outages or emergency disabling during certificate rotation.",
                    file_path=rel_path,
                    evidence=f"{scope}: {len(pins)} pin(s) configured",
                    remediation="Include at least one backup pin generated from a separate key pair.",
                    cwe="CWE-295",
                    masvs="MASVS-NETWORK-2",
                )
            exp = pin_set.attrib.get("expiration") or _attr(pin_set, "expiration") or ""
            exp_dt = _parse_iso_date(exp)
            if exp_dt is not None and exp_dt < now:
                res.add_finding(
                    Severity.MEDIUM,
                    f"Certificate pin-set expired ({exp}) for: {scope}",
                    "An expired pin-set causes Android to ignore certificate pinning for the domain(s).",
                    file_path=rel_path,
                    evidence=f"{scope}: expiration={exp}",
                    remediation="Update pins and set a future expiration date aligned with certificate rotation.",
                    cwe="CWE-295",
                    masvs="MASVS-NETWORK-2",
                )

    dbg = root.find("debug-overrides")
    if dbg is not None:
        check_trust_anchors(dbg, "debug-overrides", is_debug=True)

    res.network_config["pinned_domains"] = pinned_domains
    res.network_config["cleartext_domains"] = cleartext_domains


# ---------------------------------------------------------------------------
# iOS analyzers
# ---------------------------------------------------------------------------

def _parse_version_tuple(version: str) -> Tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", str(version or ""))[:3]]
    return tuple(nums)


def _analyze_ios_info_plist(data: Dict[str, Any], rel_path: str, res: MobileAnalysisResult) -> None:
    res.platform = "ios"
    res.package_id = str(data.get("CFBundleIdentifier") or res.package_id)
    res.app_name = str(data.get("CFBundleDisplayName") or data.get("CFBundleName") or res.app_name)
    res.version_name = str(data.get("CFBundleShortVersionString") or res.version_name)
    res.version_code = str(data.get("CFBundleVersion") or res.version_code)
    min_os = str(data.get("MinimumOSVersion") or "")
    if min_os:
        res.min_os_version = min_os
        vt = _parse_version_tuple(min_os)
        if vt and vt[0] < 14:
            res.add_finding(
                Severity.LOW,
                f"Outdated iOS MinimumOSVersion ({min_os})",
                "Supporting iOS versions prior to 14 misses modern platform privacy and security protections.",
                file_path=rel_path,
                evidence=f"MinimumOSVersion={min_os}",
                remediation="Raise MinimumOSVersion to a supported iOS release.",
                cwe="CWE-1104",
                masvs="MASVS-PLATFORM-1",
            )

    if data.get("UIFileSharingEnabled") is True:
        res.add_finding(
            Severity.MEDIUM,
            "iOS file sharing enabled (UIFileSharingEnabled=true)",
            "Exposes the application's Documents directory via Finder/iTunes and USB backups.",
            file_path=rel_path,
            evidence="UIFileSharingEnabled=true",
            remediation="Set UIFileSharingEnabled to false unless user document export is explicitly required.",
            cwe="CWE-200",
            masvs="MASVS-STORAGE-2",
        )

    if data.get("LSSupportsOpeningDocumentsInPlace") is True:
        res.add_finding(
            Severity.LOW,
            "iOS in-place document access enabled (LSSupportsOpeningDocumentsInPlace=true)",
            "Allows external apps to open and modify files stored in the app's Documents directory.",
            file_path=rel_path,
            evidence="LSSupportsOpeningDocumentsInPlace=true",
            remediation="Disable LSSupportsOpeningDocumentsInPlace if not required.",
            cwe="CWE-200",
            masvs="MASVS-STORAGE-2",
        )

    # URL schemes
    for entry in data.get("CFBundleURLTypes") or []:
        if not isinstance(entry, dict):
            continue
        for scheme in entry.get("CFBundleURLSchemes") or []:
            s = str(scheme).strip().lower()
            if not s:
                continue
            scheme_str = f"{s}://"
            if scheme_str not in res.url_schemes:
                res.url_schemes.append(scheme_str)
            if s not in ("http", "https"):
                res.add_finding(
                    Severity.LOW,
                    f"Custom iOS URL scheme registered: {scheme_str}",
                    "Custom URL schemes are unverified and may be claimed by another installed app.",
                    file_path=rel_path,
                    evidence=scheme_str,
                    remediation="Prefer Universal Links (associated-domains) and strictly validate incoming URL parameters.",
                    cwe="CWE-939",
                    masvs="MASVS-PLATFORM-3",
                )

    queries = data.get("LSApplicationQueriesSchemes") or []
    if isinstance(queries, list) and len(queries) > 15:
        res.add_finding(
            Severity.INFO,
            f"Broad LSApplicationQueriesSchemes allowlist ({len(queries)} schemes)",
            "Large URL scheme query lists expand app-fingerprinting surface.",
            file_path=rel_path,
            evidence=", ".join(str(x) for x in queries[:10]),
            remediation="Prune LSApplicationQueriesSchemes to only actively needed schemes.",
            confidence="INFO",
            cwe="CWE-200",
            masvs="MASVS-PRIVACY-1",
        )

    # Usage descriptions inventory
    for key in _IOS_USAGE_KEYS:
        if key in data and key not in res.permissions:
            res.permissions.append(key)

    # App Transport Security (ATS)
    ats = data.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        res.network_config["ats"] = {
            k: v for k, v in ats.items() if k not in ("NSExceptionDomains", "NSPinnedDomains")
        }
        if ats.get("NSAllowsArbitraryLoads") is True:
            res.add_finding(
                Severity.HIGH,
                "iOS ATS disabled globally (NSAllowsArbitraryLoads=true)",
                "App Transport Security is disabled globally, allowing unencrypted HTTP and weaker TLS defaults.",
                file_path=rel_path,
                evidence="NSAppTransportSecurity.NSAllowsArbitraryLoads=true",
                remediation="Remove NSAllowsArbitraryLoads and scope exceptions strictly per domain.",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            res.add_finding(
                Severity.MEDIUM,
                "iOS ATS disabled for web content (NSAllowsArbitraryLoadsInWebContent=true)",
                "Embedded web views are permitted to load arbitrary HTTP content.",
                file_path=rel_path,
                evidence="NSAppTransportSecurity.NSAllowsArbitraryLoadsInWebContent=true",
                remediation="Remove NSAllowsArbitraryLoadsInWebContent and serve web content over HTTPS.",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        if ats.get("NSAllowsArbitraryLoadsForMedia") is True:
            res.add_finding(
                Severity.LOW,
                "iOS ATS relaxed for media (NSAllowsArbitraryLoadsForMedia=true)",
                "Media loads may bypass ATS encryption requirements.",
                file_path=rel_path,
                evidence="NSAppTransportSecurity.NSAllowsArbitraryLoadsForMedia=true",
                remediation="Serve media assets over HTTPS and remove the media ATS exception.",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        if ats.get("NSAllowsLocalNetworking") is True:
            res.add_finding(
                Severity.INFO,
                "iOS ATS permits local networking (NSAllowsLocalNetworking=true)",
                "Allows unencrypted connections to local/private network addresses.",
                file_path=rel_path,
                evidence="NSAppTransportSecurity.NSAllowsLocalNetworking=true",
                remediation="Verify local networking exception is strictly necessary.",
                confidence="INFO",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )

        exceptions = ats.get("NSExceptionDomains")
        if isinstance(exceptions, dict):
            exc_domains: List[str] = []
            for domain, cfg in exceptions.items():
                if not isinstance(cfg, dict):
                    continue
                exc_domains.append(str(domain))
                if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True:
                    res.add_finding(
                        Severity.MEDIUM,
                        f"iOS ATS allows insecure HTTP loads for: {domain}",
                        "Per-domain ATS exception permits plaintext HTTP connections.",
                        file_path=rel_path,
                        evidence=f"NSExceptionDomains.{domain}: InsecureHTTPLoads=true",
                        remediation="Migrate the endpoint to HTTPS and remove the ATS exception.",
                        cwe="CWE-319",
                        masvs="MASVS-NETWORK-1",
                    )
                min_tls = str(
                    cfg.get("NSExceptionMinimumTLSVersion")
                    or cfg.get("NSTemporaryExceptionMinimumTLSVersion")
                    or ""
                )
                if min_tls in ("TLSv1.0", "TLSv1.1"):
                    res.add_finding(
                        Severity.MEDIUM,
                        f"iOS ATS permits deprecated TLS ({min_tls}) for: {domain}",
                        "TLS 1.0 and 1.1 are deprecated and vulnerable to protocol downgrade/weaknesses.",
                        file_path=rel_path,
                        evidence=f"NSExceptionDomains.{domain}: MinimumTLSVersion={min_tls}",
                        remediation="Require TLSv1.2 or TLSv1.3.",
                        cwe="CWE-327",
                        masvs="MASVS-NETWORK-1",
                    )
                if (
                    cfg.get("NSExceptionRequiresForwardSecrecy") is False
                    or cfg.get("NSTemporaryExceptionRequiresForwardSecrecy") is False
                ):
                    res.add_finding(
                        Severity.LOW,
                        f"iOS ATS disables Forward Secrecy for: {domain}",
                        "Allowing non-PFS cipher suites weakens confidentiality if server private keys are compromised.",
                        file_path=rel_path,
                        evidence=f"NSExceptionDomains.{domain}: RequiresForwardSecrecy=false",
                        remediation="Require forward-secret TLS cipher suites.",
                        cwe="CWE-327",
                        masvs="MASVS-NETWORK-1",
                    )
                if cfg.get("NSRequiresCertificateTransparency") is False:
                    res.add_finding(
                        Severity.LOW,
                        f"iOS ATS disables Certificate Transparency for: {domain}",
                        "Disabling Certificate Transparency reduces detection of mis-issued certificates.",
                        file_path=rel_path,
                        evidence=f"NSExceptionDomains.{domain}: NSRequiresCertificateTransparency=false",
                        remediation="Keep NSRequiresCertificateTransparency enabled.",
                        cwe="CWE-295",
                        masvs="MASVS-NETWORK-2",
                    )
            res.network_config["exception_domains"] = exc_domains

        pinned = ats.get("NSPinnedDomains")
        if isinstance(pinned, dict):
            pinned_list = list(res.network_config.get("pinned_domains") or [])
            for dom in pinned:
                if str(dom) not in pinned_list:
                    pinned_list.append(str(dom))
            res.network_config["pinned_domains"] = pinned_list


def _analyze_ios_entitlements(ent: Dict[str, Any], rel_path: str, res: MobileAnalysisResult) -> None:
    res.platform = "ios"
    if ent.get("get-task-allow") is True or ent.get("com.apple.security.get-task-allow") is True:
        res.add_finding(
            Severity.HIGH,
            "iOS entitlement get-task-allow is true (debuggable build)",
            "Allows attaching a debugger to the app process at runtime.",
            file_path=rel_path,
            evidence="get-task-allow=true",
            remediation="Sign release builds with a distribution profile where get-task-allow is false.",
            cwe="CWE-489",
            masvs="MASVS-RESILIENCE-2",
        )
    aps = str(ent.get("aps-environment") or "").strip().lower()
    if aps == "development":
        res.add_finding(
            Severity.LOW,
            "iOS aps-environment set to development",
            "Artifact appears to be provisioned for the development APNs environment.",
            file_path=rel_path,
            evidence="aps-environment=development",
            remediation="Ensure release IPAs use aps-environment=production.",
            cwe="CWE-489",
            masvs="MASVS-RESILIENCE-2",
        )
    for kgroup in ent.get("keychain-access-groups") or []:
        if "*" in str(kgroup):
            res.add_finding(
                Severity.LOW,
                f"Wildcard keychain-access-groups entitlement: {kgroup}",
                "Wildcard keychain access groups may allow broader credential sharing across apps from the same team.",
                file_path=rel_path,
                evidence=str(kgroup),
                remediation="Scope keychain-access-groups to explicit bundle/group identifiers.",
                cwe="CWE-276",
                masvs="MASVS-STORAGE-1",
            )
    for risky_key, sev, msg in (
        ("com.apple.security.cs.disable-library-validation", Severity.MEDIUM, "Library validation is disabled."),
        ("com.apple.security.cs.allow-unsigned-executable-memory", Severity.MEDIUM, "Unsigned executable memory is allowed."),
        ("com.apple.security.cs.allow-jit", Severity.LOW, "JIT compilation entitlement is enabled."),
    ):
        if ent.get(risky_key) is True:
            res.add_finding(
                sev,
                f"Permissive Apple security entitlement: {risky_key}",
                msg,
                file_path=rel_path,
                evidence=f"{risky_key}=true",
                remediation="Remove this entitlement unless strictly required.",
                cwe="CWE-276",
                masvs="MASVS-PLATFORM-1",
            )
    for assoc in ent.get("com.apple.developer.associated-domains") or []:
        dom = str(assoc).strip()
        if dom and dom not in res.associated_domains:
            res.associated_domains.append(dom)


def _analyze_ios_mobileprovision(data: Dict[str, Any], rel_path: str, res: MobileAnalysisResult) -> None:
    res.platform = "ios"
    exp = _parse_iso_date(data.get("ExpirationDate"))
    if exp is not None and exp < datetime.now(timezone.utc):
        res.add_finding(
            Severity.MEDIUM,
            f"iOS provisioning profile expired ({exp.date().isoformat()})",
            "The embedded provisioning profile is past its expiration date.",
            file_path=rel_path,
            evidence=f"ExpirationDate={exp.date().isoformat()}",
            remediation="Re-sign the artifact with a valid, non-expired provisioning profile.",
            cwe="CWE-298",
            masvs="MASVS-RESILIENCE-2",
        )
    if data.get("ProvisionsAllDevices") is True:
        res.add_finding(
            Severity.INFO,
            "iOS enterprise distribution profile (ProvisionsAllDevices=true)",
            "Profile permits installation on arbitrary managed devices under an enterprise certificate.",
            file_path=rel_path,
            evidence="ProvisionsAllDevices=true",
            remediation="Verify enterprise distribution complies with internal MDM controls.",
            confidence="INFO",
            masvs="MASVS-RESILIENCE-2",
        )
    ent = data.get("Entitlements")
    if isinstance(ent, dict):
        _analyze_ios_entitlements(ent, rel_path, res)


# ---------------------------------------------------------------------------
# Secrets, Firebase config, cleartext URLs, and code/DEX indicator scanning
# ---------------------------------------------------------------------------

def _scan_text_for_secrets_and_urls(
    text: str,
    rel_path: str,
    res: MobileAnalysisResult,
    *,
    is_code_or_dex: bool = False,
    skip_urls: bool = False,
) -> None:
    lines = text.splitlines()
    for line_num, line in enumerate(lines, start=1):
        if len(res.findings) >= _MAX_FINDINGS:
            res.truncated = True
            return
        if len(line) > 20_000:
            # Scan long JS bundle chunks in overlapping windows
            line_chunks = [line[i:i + 16_000] for i in range(0, len(line), 15_000)]
        else:
            line_chunks = [line]

        for chunk in line_chunks:
            claimed_spans: List[Tuple[int, int]] = []
            for pattern_name, regex, severity, remediation in _SECRET_PATTERNS:
                if pattern_name in ("Internal/Staging URL", "Firebase URL"):
                    continue
                for match in regex.finditer(chunk):
                    evidence_raw = match.group(0).strip()
                    m_start, m_end = match.span()
                    if pattern_name == "Basic Auth" and not _is_valid_basic_auth(match.group(1)):
                        continue
                    if pattern_name in _GENERIC_CRED_PATTERNS:
                        if any(not (m_end <= cs or m_start >= ce) for cs, ce in claimed_spans):
                            continue
                        captured_val = match.group("val")
                        if _is_password_false_positive(evidence_raw, chunk, captured_value=captured_val, match_span=(m_start, m_end)):
                            continue
                    else:
                        captured_val = None

                    if _is_example_credential(evidence_raw):
                        claimed_spans.append((m_start, m_end))
                        res.add_finding(
                            Severity.INFO,
                            f"Example / Documentation Credential: {pattern_name}",
                            f"Known sample credential pattern found in {rel_path}.",
                            file_path=rel_path,
                            line_number=line_num,
                            evidence=f"{pattern_name} (example sample)",
                            remediation="Confirm this is documentation/sample data and not a live credential.",
                            confidence="INFO",
                            example_credential=True,
                        )
                        continue

                    claimed_spans.append((m_start, m_end))
                    if pattern_name in _NON_SECRET_PATTERNS:
                        shown = evidence_raw
                    elif captured_val is not None:
                        shown = f"{pattern_name}: {_redact(captured_val)}"
                    else:
                        shown = f"{pattern_name}: {_redact(evidence_raw)}"
                    res.add_finding(
                        severity,
                        pattern_name,
                        f"{pattern_name} detected in mobile artifact file {rel_path} (value redacted).",
                        file_path=rel_path,
                        line_number=line_num,
                        evidence=shown,
                        remediation=remediation,
                        confidence="LIKELY",
                        cwe="CWE-798",
                        masvs="MASVS-STORAGE-1",
                        pattern_name=pattern_name,
                    )

            # Mobile keystore password assignments
            for match in _RE_KEYSTORE_PASSWORD.finditer(chunk):
                val = match.group("val")
                if val.lower().strip() in ("changeme", "password", "your_password", "placeholder", "required"):
                    continue
                if val.startswith(("${", "System.getenv", "project.", "env.")):
                    continue
                res.add_finding(
                    Severity.HIGH,
                    "Hardcoded keystore password (storePassword/keyPassword)",
                    f"Signing keystore password assignment detected in {rel_path} (value redacted).",
                    file_path=rel_path,
                    line_number=line_num,
                    evidence=f"keystore password: {_redact(val)}",
                    remediation="Inject signing credentials from CI secrets rather than bundling them.",
                    confidence="LIKELY",
                    cwe="CWE-798",
                    masvs="MASVS-STORAGE-1",
                )

            # Firebase DB URLs
            for match in _RE_FIREBASE_DB_URL.finditer(chunk):
                furl = match.group(0)
                res.remember_url(furl)
                res.add_finding(
                    Severity.MEDIUM,
                    "Firebase URL",
                    f"Firebase database endpoint found in {rel_path}.",
                    file_path=rel_path,
                    line_number=line_num,
                    evidence=furl,
                    remediation="Verify Firebase security rules prohibit unauthorized read/write access.",
                    confidence="LIKELY",
                    cwe="CWE-284",
                    masvs="MASVS-AUTH-1",
                )

            # Cleartext HTTP URLs
            if not skip_urls and "http://" in chunk.lower():
                for match in _RE_HTTP_URL.finditer(chunk):
                    full_url = match.group(0).rstrip(".,;\"'")
                    parsed = urlparse(full_url)
                    host = (parsed.hostname or "").lower()
                    if not host or host in _IGNORED_HTTP_HOSTS:
                        continue
                    if host.endswith((".example",)) and not ("acme" in host or "corp" in host or "api." in host):
                        continue
                    res.remember_url(full_url)
                    res.add_finding(
                        Severity.LOW if is_code_or_dex else Severity.MEDIUM,
                        f"Cleartext HTTP endpoint: {host}",
                        f"Hardcoded unencrypted HTTP URL detected in {rel_path}.",
                        file_path=rel_path,
                        line_number=line_num,
                        evidence=full_url[:200],
                        remediation="Use HTTPS for all network endpoints.",
                        confidence="POSSIBLE",
                        cwe="CWE-319",
                        masvs="MASVS-NETWORK-1",
                    )

            # Mobile weak TLS / WebView / crypto indicators
            if is_code_or_dex:
                for rule_id, regex, sev, title, cwe in _MOBILE_CODE_INDICATORS:
                    m = regex.search(chunk)
                    if m:
                        res.add_finding(
                            sev,
                            title,
                            f"Static code/DEX indicator matched in {rel_path}; review implementation context manually.",
                            file_path=rel_path,
                            line_number=line_num,
                            evidence=m.group(0)[:120],
                            remediation="Replace insecure TLS, WebView, storage, or cipher APIs with hardened equivalents.",
                            confidence="POSSIBLE",
                            cwe=cwe,
                            masvs="MASVS-CRYPTO-1" if cwe == "CWE-327" else "MASVS-NETWORK-2",
                            rule_id=rule_id,
                        )


def _analyze_google_services_json(raw: bytes, rel_path: str, res: MobileAnalysisResult) -> None:
    try:
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except ValueError as exc:
        res.errors.append(f"{rel_path}: invalid JSON ({exc})")
        return
    if not isinstance(data, dict):
        return
    pinfo = data.get("project_info") or {}
    if isinstance(pinfo, dict):
        fb_url = str(pinfo.get("firebase_url") or "")
        if fb_url:
            res.remember_url(fb_url)
            res.add_finding(
                Severity.MEDIUM,
                "Firebase URL",
                f"Firebase database URL configured in {rel_path}.",
                file_path=rel_path,
                evidence=fb_url,
                remediation="Verify Firebase security rules prohibit unauthorized read/write access.",
                confidence="LIKELY",
                cwe="CWE-284",
            )
    _scan_text_for_secrets_and_urls(raw.decode("utf-8", errors="ignore"), rel_path, res, skip_urls=True)


# ---------------------------------------------------------------------------
# Entry dispatcher & artifact walker
# ---------------------------------------------------------------------------

def _process_entry(rel_path: str, raw: bytes, res: MobileAnalysisResult) -> None:
    posix = rel_path.replace("\\", "/")
    lower = posix.lower()
    base = posixpath.basename(lower)
    res.files_examined += 1
    try:
        deep_process_entry(res, posix, raw)
    except Exception as exc:  # deep lane must never break the artifact walk
        res.errors.append(f"{posix}: mobile deep analysis failed ({exc})")

    # Flag bundled keystore/private key archive files by extension
    if lower.endswith(_KEYSTORE_SUFFIXES):
        res.add_finding(
            Severity.HIGH,
            f"Bundled keystore/certificate archive: {posix}",
            "Signing keystore or PKCS#12 archive should not be shipped inside an application package.",
            file_path=posix,
            evidence=posix,
            remediation="Remove keystore/certificate archives from app assets and resources.",
            confidence="LIKELY",
            cwe="CWE-321",
            masvs="MASVS-STORAGE-1",
        )
        return

    # AndroidManifest.xml
    if base == "androidmanifest.xml":
        try:
            root = _load_android_xml(raw)
            _analyze_android_manifest(root, posix, res)
            try:
                deep_process_manifest(res, root, posix)
            except Exception as exc:
                res.errors.append(
                    f"{posix}: mobile deep manifest failed ({exc})")
        except Exception as exc:
            res.errors.append(f"{posix}: failed to parse AndroidManifest ({exc})")
        return

    # Android network security config
    if base == "network_security_config.xml" or ("/xml/" in lower and b"network-security-config" in raw):
        try:
            root = _load_android_xml(raw)
            if root.tag.endswith("network-security-config"):
                _analyze_network_security_config(root, posix, res)
                return
        except Exception as exc:
            res.errors.append(f"{posix}: failed to parse network_security_config ({exc})")
            return

    # iOS embedded.mobileprovision
    if base == "embedded.mobileprovision":
        try:
            prov = _extract_mobileprovision_plist(raw)
            _analyze_ios_mobileprovision(prov, posix, res)
        except Exception as exc:
            res.errors.append(f"{posix}: failed to parse mobileprovision ({exc})")
        return

    # iOS Info.plist / Entitlements / GoogleService-Info.plist
    if base == "info.plist" or lower.endswith(".entitlements") or base == "googleservice-info.plist":
        try:
            pdata = _safe_parse_plist(raw)
        except Exception as exc:
            res.errors.append(f"{posix}: failed to parse plist ({exc})")
            return
        if base == "info.plist":
            _analyze_ios_info_plist(pdata, posix, res)
        elif lower.endswith(".entitlements"):
            _analyze_ios_entitlements(pdata, posix, res)
        else:
            _scan_text_for_secrets_and_urls(
                json.dumps(pdata, default=str), posix, res, skip_urls=True
            )
        return

    # Android google-services.json
    if base == "google-services.json":
        _analyze_google_services_json(raw, posix, res)
        return

    # Android classes*.dex string-table extraction
    if lower.endswith(".dex") and raw.startswith(b"dex\n"):
        try:
            strings = extract_dex_strings(raw)
        except Exception as exc:
            res.errors.append(f"{posix}: failed to parse DEX ({exc})")
            return
        useful = [s for s in strings if len(s) >= 6]
        if useful:
            _scan_text_for_secrets_and_urls("\n".join(useful), posix, res, is_code_or_dex=True)
        return

    # Generic text / bundle / config files
    if any(lower.endswith(ext) for ext in _TEXT_SUFFIXES):
        if b"\x00" in raw[:512]:
            return
        text = raw.decode("utf-8", errors="ignore")
        is_code = lower.endswith((".js", ".mjs", ".cjs", ".jsbundle", ".bundle", ".ts", ".jsx", ".tsx", ".java", ".kt", ".swift", ".m", ".mm", ".gradle"))
        skip_urls = lower.endswith((".xml", ".plist"))
        _scan_text_for_secrets_and_urls(text, posix, res, is_code_or_dex=is_code, skip_urls=skip_urls)


def _walk_zip_artifact(path: Path, res: MobileAnalysisResult) -> None:
    try:
        zf_ctx = zipfile.ZipFile(path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        res.errors.append(f"{path}: failed to open archive ({exc})")
        return

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ARCHIVE_ENTRIES:
            res.truncated = True
            infos = infos[:_MAX_ARCHIVE_ENTRIES]
        total_read = 0
        for info in infos:
            if info.is_dir():
                continue
            if not _is_safe_zip_member(info.filename):
                res.skipped_files += 1
                res.errors.append(f"skipped unsafe archive entry: {info.filename}")
                continue
            try:
                deep_observe_path(res, info.filename, info.file_size)
            except Exception:
                pass
            lower = info.filename.lower()
            is_dex = lower.endswith(".dex")
            max_single = _MAX_DEX_BYTES if is_dex else _MAX_FILE_BYTES
            if info.file_size > max_single:
                res.skipped_files += 1
                continue
            if info.file_size > 65_536 and info.compress_size > 0:
                if (info.file_size / info.compress_size) > _MAX_COMPRESS_RATIO:
                    res.skipped_files += 1
                    res.errors.append(f"skipped high-ratio entry (possible zip bomb): {info.filename}")
                    continue
            if total_read + info.file_size > _MAX_TOTAL_BYTES:
                res.truncated = True
                res.skipped_files += 1
                continue
            # Only read entries we know how to analyze
            base = posixpath.basename(lower)
            interesting = (
                is_dex
                or base in ("androidmanifest.xml", "info.plist", "embedded.mobileprovision", "google-services.json", "googleservice-info.plist", "network_security_config.xml", "privacyinfo.xcprivacy", "podfile.lock", "podfile", "package.json", "pubspec.yaml", "pubspec.yml", "package.resolved", "libs.versions.toml", "pom.xml", "config.xml")
                or lower.endswith(_TEXT_SUFFIXES)
                or lower.endswith(_KEYSTORE_SUFFIXES)
                or lower.endswith((".rsa", ".dsa", ".ec", ".sf", ".xcprivacy",
                                   ".hbc", ".smali", ".toml", ".lock",
                                   ".resolved", ".html", ".htm", ".map"))
                or "apksigner" in base
            )
            if not interesting:
                continue
            try:
                raw = zf.read(info)
            except Exception as exc:
                res.skipped_files += 1
                res.errors.append(f"{info.filename}: read error ({exc})")
                continue
            total_read += len(raw)
            _process_entry(info.filename, raw, res)


def _walk_directory_artifact(root: Path, res: MobileAnalysisResult) -> None:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            files.append(Path(dirpath) / fn)
            if len(files) >= _MAX_ARCHIVE_ENTRIES:
                break
        if len(files) >= _MAX_ARCHIVE_ENTRIES:
            dirnames[:] = []
            res.truncated = True
            break
    total_read = 0
    for fpath in files:
        if res.files_examined >= _MAX_ARCHIVE_ENTRIES or total_read >= _MAX_TOTAL_BYTES:
            res.truncated = True
            break
        if fpath.is_symlink():
            res.skipped_files += 1
            continue
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        try:
            deep_observe_path(res, rel)
        except Exception:
            pass
        lower = rel.lower()
        max_single = _MAX_DEX_BYTES if lower.endswith(".dex") else _MAX_FILE_BYTES
        try:
            size = fpath.stat().st_size
            if size > max_single:
                res.skipped_files += 1
                continue
            raw = fpath.read_bytes()
        except OSError as exc:
            res.skipped_files += 1
            res.errors.append(f"{rel}: {exc}")
            continue
        total_read += len(raw)
        _process_entry(rel, raw, res)


def analyze_mobile_artifact(artifact_path: str) -> MobileAnalysisResult:
    """Statically analyze an Android/iOS package, directory, or config file."""
    path = Path(artifact_path or "").expanduser()
    res = MobileAnalysisResult(artifact_path=str(path))
    res.deep_state = new_deep_state(
        artifact_ext=path.suffix.lower(),
        is_archive=path.suffix.lower() in _MOBILE_EXTENSIONS)
    if not path.exists():
        res.errors.append(f"mobile artifact does not exist: {path}")
        return res

    if path.is_dir():
        _walk_directory_artifact(path, res)
    elif path.suffix.lower() in _MOBILE_EXTENSIONS or zipfile.is_zipfile(path):
        try:
            deep_inspect_signing_block(res, path)
        except Exception as exc:
            res.errors.append(f"{path}: signing block check failed ({exc})")
        _walk_zip_artifact(path, res)
    else:
        max_single = _MAX_DEX_BYTES if path.suffix.lower() == ".dex" else _MAX_FILE_BYTES
        try:
            if path.stat().st_size > max_single:
                res.skipped_files += 1
                res.errors.append(f"{path}: file exceeds max analysis size")
            else:
                _process_entry(path.name, path.read_bytes(), res)
        except OSError as exc:
            res.errors.append(f"{path}: {exc}")

    # Infer platform if still unknown based on extension
    if res.platform == "unknown":
        ext = path.suffix.lower()
        if ext in (".apk", ".aab"):
            res.platform = "android"
        elif ext == ".ipa":
            res.platform = "ios"

    try:
        deep_finalize(res)
    except Exception as exc:  # aggregated deep checks must not lose findings
        res.errors.append(f"{path}: mobile deep finalize failed ({exc})")
    return res


def discover_mobile_corpus(corpus):
    """Corpus discovery over app snapshots/paths (app.mobile_diff)."""
    from .mobile_diff import discover_mobile_corpus as _discover
    return _discover(corpus)


def analyze_mobile_differential(baseline, current):
    """Version differential between two snapshots (app.mobile_diff)."""
    from .mobile_diff import analyze_mobile_differential as _diff
    return _diff(baseline, current)


# ---------------------------------------------------------------------------
# BaseScanner wrapper
# ---------------------------------------------------------------------------

class MobileScanner(BaseScanner):
    """BaseScanner wrapper for offline Android/iOS app package analysis."""

    @property
    def name(self) -> str:
        return "mobile"

    @property
    def description(self) -> str:
        return "Static analysis of Android/iOS app packages (manifest, plist, secrets, network config)"

    def scan(self) -> ScanResult:
        start = time.time()
        artifact = (getattr(self._settings, "mobile_artifact", "") or "").strip()
        live_targets = [str(t) for t in
                        (getattr(self._settings, "live_mobile_targets", [])
                         or []) if str(t or "").strip()]
        if not artifact and not live_targets:
            return self._build_result(start, enabled=False, findings_count=0)
        if artifact:
            analysis = analyze_mobile_artifact(artifact)
            for finding in analysis.findings:
                self._add_finding(finding)
            payload = analysis.to_dict()
        else:
            payload = {
                "artifact_path": "", "platform": "unknown",
                "package_id": "", "version_name": "", "min_sdk": None,
                "target_sdk": None, "min_os_version": "",
                "permissions": [], "exported_components": [],
                "url_schemes": [], "associated_domains": [],
                "network_config": {}, "dex_inventory": [], "bundles": [],
                "sdk_inventory": [], "signing": {},
                "privacy_manifests": [], "discovered_urls": [],
                "files_examined": 0, "skipped_files": 0,
                "truncated": False, "errors": [], "summary": {},
            }
        live_meta: Dict[str, Any] = {}
        if live_targets:
            from .live_specialists import (LiveCheckContext,
                                           live_denied_metadata)
            live_ctx = LiveCheckContext.from_settings(self._settings)
            try:
                live_result = analyze_mobile_live(live_targets, ctx=live_ctx)
                for finding in live_result.findings:
                    self._add_finding(finding)
                live_meta = live_result.metadata.get("live") or {}
            except Exception as exc:  # rails denial recorded, not a crash
                live_meta = live_denied_metadata(
                    "mobile", "live_mobile", live_targets, exc, live_ctx)
        return self._build_result(
            start,
            enabled=True,
            artifact_path=payload["artifact_path"],
            platform=payload["platform"],
            package_id=payload["package_id"],
            version_name=payload["version_name"],
            min_sdk=payload["min_sdk"],
            target_sdk=payload["target_sdk"],
            min_os_version=payload["min_os_version"],
            permissions=payload["permissions"],
            exported_components=payload["exported_components"],
            url_schemes=payload["url_schemes"],
            associated_domains=payload["associated_domains"],
            network_config=payload["network_config"],
            dex_inventory=payload.get("dex_inventory", []),
            bundles=payload.get("bundles", []),
            sdk_inventory=payload.get("sdk_inventory", []),
            signing=payload.get("signing", {}),
            privacy_manifests=payload.get("privacy_manifests", []),
            discovered_urls=payload["discovered_urls"],
            files_examined=payload["files_examined"],
            skipped_files=payload["skipped_files"],
            truncated=payload["truncated"],
            errors=payload["errors"],
            summary=payload["summary"],
            live=live_meta,
        )


# ---------------------------------------------------------------------------
# Authorized live checks (bounded, approval-gated; see live_specialists)
# ---------------------------------------------------------------------------

_ASSETLINKS_PATH = "/.well-known/assetlinks.json"
_AASA_PATH = "/.well-known/apple-app-site-association"
_FINGERPRINT_RE = re.compile(r"^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$")


def _mobile_live_urls(targets) -> List[str]:
    from .live_specialists import normalize_live_target
    from urllib.parse import urlparse as _up, urlunparse as _uu
    urls: List[str] = []
    for raw in targets or []:
        url = normalize_live_target(raw)
        parsed = _up(url)
        if parsed.path in (_ASSETLINKS_PATH, _AASA_PATH):
            urls.append(url)
        else:
            origin = _uu((parsed.scheme, parsed.netloc, "", "", "", ""))
            urls.append(origin + _ASSETLINKS_PATH)
            urls.append(origin + _AASA_PATH)
    return list(dict.fromkeys(urls))


def analyze_mobile_live(targets, ctx=None, transport=None) -> ScanResult:
    """Live app-link verification check on operator-named app domains.

    Fetches ``/.well-known/assetlinks.json`` (Android App Links) and
    ``/.well-known/apple-app-site-association`` (iOS Universal Links)
    with bounded read-only GETs and validates their shape: SPA-fallback
    HTML, missing signing fingerprints, missing app IDs and wildcard
    path claims are findings; a cleartext-http app domain is flagged
    because app-link verification requires https.  Raises on rails
    denial; scanners record that as ``denied``.
    """
    from .live_specialists import LiveCheckContext, LiveChecker
    from urllib.parse import urlparse as _up
    ctx = ctx or LiveCheckContext()
    checker = LiveChecker("mobile", "live_mobile", ctx, transport)
    planned = _mobile_live_urls(list(targets or []))
    checker.prepare(list(targets or []), planned)
    started = time.time()
    findings: List[Finding] = []
    by_origin: Dict[str, Dict[str, Any]] = {}
    for url in planned:
        resp = checker.get(url)
        if resp is None:
            continue
        parsed = _up(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        slot = by_origin.setdefault(origin, {})
        kind = "assetlinks" if url.endswith(_ASSETLINKS_PATH) else "aasa"
        slot[kind] = resp
        if resp.status != 200:
            continue
        ctype = resp.header("Content-Type").lower()
        try:
            doc = json.loads(resp.text)
        except (ValueError, RecursionError):
            doc = None
        if kind == "assetlinks":
            if not isinstance(doc, list) or "json" not in ctype:
                findings.append(checker.finding(
                    Severity.LOW, "mobile.live.assetlinks_invalid",
                    f"assetlinks.json is not valid Digital Asset Links JSON: {url}",
                    "Android App Links verification will fail: the "
                    "well-known file is not a JSON statement list "
                    "(an SPA HTML fallback is the usual cause).",
                    url=url, category="mobile",
                    evidence=f"status=200 content-type={ctype[:80]} "
                             f"bytes={len(resp.body)}",
                    remediation="Serve a JSON statement list at "
                                "/.well-known/assetlinks.json with "
                                "Content-Type application/json."))
                continue
            for entry in doc[:50]:
                if not isinstance(entry, dict):
                    continue
                relations = entry.get("relation") or []
                target = entry.get("target") or {}
                if not isinstance(target, dict):
                    target = {}
                if "delegate_permission/common.handle_all_urls" in relations:
                    fingerprints = target.get(
                        "sha256_cert_fingerprints") or []
                    if not fingerprints:
                        findings.append(checker.finding(
                            Severity.MEDIUM,
                            "mobile.live.assetlinks_no_fingerprint",
                            f"assetlinks handle_all_urls without signing fingerprint: {url}",
                            "The statement delegates all URLs to an app "
                            "but lists no sha256_cert_fingerprints, so "
                            "Android cannot verify the app signing key.",
                            url=url, category="mobile",
                            evidence=f"package={str(target.get('package_name') or '')[:80]}",
                            remediation="Add the release signing "
                                        "certificate SHA-256 fingerprint."))
                    elif not any(_FINGERPRINT_RE.match(str(fp).strip())
                                 for fp in fingerprints):
                        findings.append(checker.finding(
                            Severity.LOW,
                            "mobile.live.assetlinks_bad_fingerprint",
                            f"assetlinks fingerprint format invalid: {url}",
                            "No sha256_cert_fingerprints entry matches "
                            "the colon-separated SHA-256 format Android "
                            "expects; verification will fail.",
                            url=url, category="mobile",
                            evidence=f"fingerprints={len(fingerprints)}",
                            remediation="Use uppercase colon-separated "
                                        "SHA-256 fingerprints."))
                    if not target.get("package_name"):
                        findings.append(checker.finding(
                            Severity.LOW,
                            "mobile.live.assetlinks_no_package",
                            f"assetlinks statement without package_name: {url}",
                            "A handle_all_urls statement names no Android "
                            "package, so it delegates to nothing verifiable.",
                            url=url, category="mobile",
                            remediation="Set target.package_name."))
        else:  # AASA
            applinks = doc.get("applinks") if isinstance(doc, dict) else None
            if not isinstance(applinks, dict) or "json" not in ctype:
                findings.append(checker.finding(
                    Severity.LOW, "mobile.live.aasa_invalid",
                    f"apple-app-site-association is not valid AASA JSON: {url}",
                    "iOS Universal Links verification will fail: the "
                    "well-known file is not JSON with an applinks object.",
                    url=url, category="mobile",
                    evidence=f"status=200 content-type={ctype[:80]} "
                             f"bytes={len(resp.body)}",
                    remediation="Serve AASA JSON at "
                                "/.well-known/apple-app-site-association "
                                "with Content-Type application/json."))
                continue
            details = applinks.get("details") or []
            for detail in details[:50] if isinstance(details, list) else []:
                if not isinstance(detail, dict):
                    continue
                if not (detail.get("appID") or detail.get("appIDs")):
                    findings.append(checker.finding(
                        Severity.MEDIUM, "mobile.live.aasa_no_app_id",
                        f"AASA detail without appID: {url}",
                        "A Universal Links detail entry names no appID, "
                        "so iOS cannot bind the domain to the app.",
                        url=url, category="mobile",
                        remediation="Set appID to <TeamID>.<bundle-id>."))
                paths = detail.get("paths") or []
                components = detail.get("components") or []
                broad = any(str(p).strip() in ("*", "/*")
                            for p in paths if isinstance(p, str))
                broad = broad or any(
                    isinstance(c, dict)
                    and str(c.get("/") or "").strip() in ("*", "/*")
                    for c in components if isinstance(components, list))
                if broad:
                    findings.append(checker.finding(
                        Severity.LOW, "mobile.live.aasa_broad_paths",
                        f"AASA claims every path on the domain: {url}",
                        "Universal Links paths/components match '*', so "
                        "every URL on this domain opens the app, "
                        "including paths meant for the web.",
                        url=url, category="mobile",
                        remediation="Scope paths/components to the app's "
                                    "own routes."))
    for origin, slot in by_origin.items():
        statuses = {k: v.status for k, v in slot.items()}
        if len(slot) == 2 and all(s == 404 for s in statuses.values()):
            findings.append(checker.finding(
                Severity.LOW, "mobile.live.applink_files_missing",
                f"No app-link verification files on {origin}",
                "Both assetlinks.json and apple-app-site-association "
                "returned 404; Android App Links / iOS Universal Links "
                "cannot verify this domain (deep links fall back to "
                "browser/chooser, and lookalike apps can claim the "
                "custom-scheme surface).",
                url=origin, category="mobile", confidence="POSSIBLE",
                evidence=f"statuses={statuses}",
                remediation="Publish the well-known verification files "
                            "for the platforms the app ships on."))
        if origin.startswith("http://") and slot:
            findings.append(checker.finding(
                Severity.MEDIUM, "mobile.live.cleartext",
                f"Mobile app domain served over cleartext http: {origin}",
                "App-link verification files and any app API traffic on "
                "this origin are cleartext; Android/iOS verification "
                "requires https and the content can be rewritten in "
                "transit.",
                url=origin, category="mobile",
                evidence=f"statuses={statuses}",
                remediation="Serve the app domain over https and redirect "
                            "http to https."))
    return ScanResult(
        scanner_name="mobile",
        description="Authorized live mobile app-link verification checks "
                    "(read-only GET, observed tier)",
        scan_time=time.time() - started, findings=findings,
        metadata={"tier": "observed", "live": checker.metadata()})
