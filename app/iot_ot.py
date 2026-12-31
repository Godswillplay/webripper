"""IoT / embedded / OT lane over operator-provided data only.

Everything here analyses artifacts the operator already has -- extracted
firmware filesystem listings or directories, device/broker/OT config text,
MQTT topic listings, Modbus register maps, UPnP device descriptions,
passwd/shadow listings and binary blobs (bounded string extraction).
Nothing is probed, no credential is tried, and no device, broker or
controller is contacted.  Findings are tiered ``observed``: static or
provided evidence is reported as what it is, never dressed up as verified
exploitability.  Secret values are redacted to a SHA-256 fingerprint
before they can reach evidence, descriptions, metadata or summaries, and
all inputs are size/count bounded.

Wave 23 adds offline corpus discovery + snapshot differential over
device snapshots and device-event aggregates (``app.iot_diff``);
event aggregates are provided data, never VERIFIED, and discovery
is corpus-seeded offline.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import stat
import time
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .forensics import redact_text as _forensics_redact
from .models import Finding, ScanResult, Severity

MAX_FILES = 300
MAX_FILE_BYTES = 1_000_000        # text artifact cap
MAX_BLOB_BYTES = 4_000_000        # binary blob scan cap (prefix)
MAX_TEXT_CHARS = 1_000_000
MAX_LINES = 50_000
MAX_ENTRIES = 20_000
MAX_STRINGS = 5000
MAX_FINDINGS = 1000
EVIDENCE_CHARS = 400

TIER = "observed"
CATEGORY = "iot_ot"

_PLACEHOLDERS = {
    "", "null", "none", "example", "placeholder", "redacted", "xxx",
    "xxxx", "todo", "your-secret", "your_secret", "insert-here",
    "not-set", "unset", "default", "*", "!", "x", "true", "false",
    "0", "1", "yes", "no", "on", "off", "enabled", "disabled",
}
# Values that are placeholders for hardcoded-secret purposes but are
# themselves well-known defaults when used as a live password.
_DEFAULT_PASSWORD_VALUES = {
    "admin", "password", "1234", "12345", "123456", "12345678",
    "root", "user", "guest", "support", "ubnt", "raspberry", "cisco",
    "default", "changeme", "change-me", "admin123", "letmein",
    "service", "technician", "superuser", "factory", "test", "demo",
    "0000", "1111", "888888", "666666", "qwerty", "passw0rd",
}
_DEFAULT_PAIRS = {
    ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
    ("admin", "123456"), ("admin", "admin123"), ("root", "root"),
    ("root", "admin"), ("root", "123456"), ("root", "password"),
    ("user", "user"), ("guest", "guest"), ("support", "support"),
    ("ubnt", "ubnt"), ("pi", "raspberry"), ("cisco", "cisco"),
    ("administrator", "password"), ("administrator", "admin"),
    ("default", "default"), ("service", "service"),
    ("technician", "technician"), ("superuser", "superuser"),
    ("factory", "factory"), ("test", "test"), ("demo", "demo"),
    ("admin", "changeme"), ("root", "changeme"),
}
_DEFAULT_USERNAMES = {u for u, _ in _DEFAULT_PAIRS}
_DEFAULT_COMMUNITIES = {"public", "private", "community", "snmp",
                        "manager", "admin", "default", "cisco"}

_CRED_KEY_RE = re.compile(
    r"(?i)(pass(word|wd)?|psk|passphrase|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|credential|community|"
    r"shared[_-]?secret|auth[_-]?key|encryption[_-]?key|"
    r"wpa[_-]?key|pre[_-]?shared)")
_CRED_FILE_KEY_RE = re.compile(
    r"(?i)(_file|_path|_dir|file$|path$|cert|cafile|keyfile|"
    r"password_file|acl_file|(^|_)hash(_|$)|policy|length|expiry|"
    r"(^|_)min_|(^|_)max_|require|strength|history|(^|_)age(_|$)|"
    r"lockout|attempts)")


def _fingerprint(value: str) -> str:
    digest = hashlib.sha256(
        str(value).encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[redacted sha256:{digest} len={len(str(value))}]"


_EXTRA_SECRET_KV_RE = re.compile(
    r"(?i)([\"']?[\w.-]{0,32}?(?:psk|passphrase|community|"
    r"shared[_-]?secret|remote[_-]?password|wpa[_-]?key|"
    r"pre[_-]?shared[\w.-]{0,32}?)[\"']?)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")


def redact_text(value: Any, max_chars: int = EVIDENCE_CHARS) -> str:
    """Redact secrets from a snippet (forensics redactor + IoT keys)."""
    text = _EXTRA_SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[redacted]",
        str(value or "")[:65536])
    return _forensics_redact(text, max_chars)


def _is_placeholder(value: str) -> bool:
    text = str(value or "").strip().strip("'\"")
    if text.lower() in _PLACEHOLDERS:
        return True
    if text.startswith(("$", "{{", "<", "vault:", "env:", "secret://")):
        return True
    if "${" in text or "{{" in text:
        return True
    if text.startswith(("$1$", "$5$", "$6$", "$7$", "$2a$", "$2b$")):
        return True  # a hash, not a plaintext secret
    return False


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().strip("'\"").lower() in (
        "true", "1", "yes", "on", "enabled", "enable")


def _falsy(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value == 0
    return str(value or "").strip().strip("'\"").lower() in (
        "false", "0", "no", "off", "disabled", "disable", "none", "")


def _finding(sev: Severity, kind: str, title: str, description: str, *,
             evidence: str = "", confidence: str = "LIKELY",
             file_path: str = "", remediation: str = "",
             **meta: Any) -> Finding:
    metadata: Dict[str, Any] = {"tier": TIER, "mode_lane": CATEGORY,
                                "kind": kind}
    metadata.update(meta)
    return Finding(
        severity=sev, category=CATEGORY, title=title,
        description=description,
        evidence=redact_text(evidence, EVIDENCE_CHARS),
        file_path=file_path, confidence=confidence, metadata=metadata,
        tier=TIER,
        remediation=remediation or (
            "Confirm against the device's intended configuration and "
            "remediate in the firmware/config image; this is an "
            "observation from provided data, not a live verification."))


# --------------------------------------------------------------------------
# Config parsing helpers
# --------------------------------------------------------------------------

def _clean_lines(text: str) -> List[str]:
    lines = []
    for raw in str(text or "")[:MAX_TEXT_CHARS].splitlines()[:MAX_LINES]:
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        lines.append(line)
    return lines


_KV_RE = re.compile(
    r"""^["']?([\w][\w.-]*)["']?\s*[:=]\s*["']?([^"',\s#;]+)["']?,?$""")
_DIRECTIVE_RE = re.compile(r"^([\w][\w.-]*)\s+(\S.*)$")


def _parse_kv(text: str) -> Dict[str, List[str]]:
    """key -> values from ``key=value`` / ``key: value`` / ``key value``."""
    out: Dict[str, List[str]] = {}
    for line in _clean_lines(text):
        m = _KV_RE.match(line)
        if m:
            out.setdefault(m.group(1).lower(), []).append(
                m.group(2).strip("'\""))
            continue
        m = _DIRECTIVE_RE.match(line)
        if m and not line.startswith(("/", ".", "$")):
            out.setdefault(m.group(1).lower(), []).append(
                m.group(2).strip())
    return out


def _flatten(data: Any, prefix: str = "") -> Dict[str, List[str]]:
    """Flatten nested config to {dotted.path: [values], leaf: [values]}.

    Iterative with depth/node budgets: the recursive version raised
    RecursionError on deeply nested input and re-copied every value at
    each ancestor level.
    """
    out: Dict[str, List[str]] = {}
    # (node, path, depth, from_dict) — scalars only count under a dict key,
    # matching the original semantics.
    stack = [(data, prefix, 0, False)]
    budget = MAX_ENTRIES * 4
    while stack and budget > 0:
        node, path, depth, from_dict = stack.pop()
        budget -= 1
        if depth > 64:
            continue
        if isinstance(node, dict):
            for key, value in reversed(list(node.items())[:MAX_ENTRIES]):
                name = f"{path}.{key}" if path else str(key)
                stack.append((value, name[:512], depth + 1, True))
        elif isinstance(node, (list, tuple)):
            for item in reversed(list(node)[:MAX_ENTRIES]):
                stack.append((item, path, depth + 1, False))
        elif from_dict:
            out.setdefault(path.lower(), []).append(str(node)[:8192])
            leaf = path.rsplit(".", 1)[-1].lower()
            if leaf != path.lower():
                out.setdefault(leaf, []).append(str(node)[:8192])
    return out


def _safe_json_text(data: Any) -> str:
    """Bounded JSON text for scanning; deep/huge structures cannot crash
    or blow up the scan (json.dumps recurses and is unbounded)."""
    if isinstance(data, str):
        return data[:MAX_TEXT_CHARS]
    try:
        return json.dumps(data, default=str)[:MAX_TEXT_CHARS]
    except (ValueError, RecursionError):
        kv = _flatten(data)
        return "\n".join(f"{k}={v}" for k, vals in kv.items()
                         for v in vals)[:MAX_TEXT_CHARS]


def _kv_from(data: Any) -> Dict[str, List[str]]:
    if isinstance(data, str):
        return _parse_kv(data)
    if isinstance(data, (dict, list)):
        return _flatten(data)
    return {}


def _first(kv: Dict[str, List[str]], *keys: str) -> Optional[str]:
    for key in keys:
        values = kv.get(key.lower())
        if values:
            return values[0]
    return None


# --------------------------------------------------------------------------
# Component versions
# --------------------------------------------------------------------------

_VERSION_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("busybox", re.compile(r"(?i)busybox(?:[-_/ ]v?)?(\d+\.\d+(?:\.\d+)?)")),
    ("openssl", re.compile(
        r"(?i)(?:openssl|libssl|libcrypto)(?:[-_/ .]v?|/|\.so\.)"
        r"(\d+\.\d+(?:\.\d+)?[a-z]?)")),
    ("linux-kernel", re.compile(
        r"(?i)linux(?:[-_/ ]version)?[-_/ ](\d+\.\d+(?:\.\d+)?)")),
    ("dropbear", re.compile(r"(?i)dropbear(?:[-_/ ]v?)?(\d{4}\.\d+)")),
    ("lighttpd", re.compile(r"(?i)lighttpd[/_-](\d+\.\d+(?:\.\d+)?)")),
    ("dnsmasq", re.compile(r"(?i)dnsmasq[-_/ ](\d+\.\d+(?:\.\d+)?)")),
    ("hostapd", re.compile(
        r"(?i)(?:hostapd|wpa_supplicant)[-_/ ]v?(\d+\.\d+(?:\.\d+)?)")),
    ("mbedtls", re.compile(r"(?i)mbedtls[-_/ ](\d+\.\d+(?:\.\d+)?)")),
    ("uclibc", re.compile(r"(?i)uclibc(?!-ng)[-_/ ](\d+\.\d+(?:\.\d+)?)")),
    ("glibc", re.compile(
        r"(?i)(?:glibc|gnu c library)[-_/ ](\d+\.\d+(?:\.\d+)?)")),
]


def _version_tuple(version: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", version)
    return tuple(int(p) for p in parts[:4])


def _old_component(name: str, version: str) -> Optional[Tuple[Severity, str]]:
    """Heuristic end-of-life thresholds; returns (severity, reason)."""
    v = _version_tuple(version)
    if not v:
        return None
    if name == "busybox" and v < (1, 32):
        return Severity.MEDIUM, "BusyBox older than 1.32 (pre-2020)"
    if name == "openssl":
        if v[0] == 0 or v[:2] in ((1, 0), (1, 1)):
            return Severity.HIGH, "OpenSSL 1.1.1 and earlier are end-of-life"
        if v[:2] == (3, 0):
            return None
    if name == "linux-kernel" and (v[0] < 4 or v[:2] < (4, 19)):
        return Severity.HIGH, "Linux kernel older than 4.19 LTS"
    if name == "dropbear" and v[0] < 2020:
        return Severity.MEDIUM, "Dropbear older than 2020.78"
    if name == "lighttpd" and v < (1, 4, 55):
        return Severity.MEDIUM, "lighttpd older than 1.4.55"
    if name == "dnsmasq" and v < (2, 83):
        return Severity.MEDIUM, "dnsmasq older than 2.83"
    if name == "hostapd" and v < (2, 9):
        return Severity.MEDIUM, "hostapd/wpa_supplicant older than 2.9"
    if name == "mbedtls" and v[0] < 2:
        return Severity.MEDIUM, "mbedTLS 1.x is end-of-life"
    if name == "uclibc":
        return Severity.MEDIUM, "uClibc (non-ng) is unmaintained"
    if name == "glibc" and v < (2, 31):
        return Severity.LOW, "glibc older than 2.31"
    return None


def extract_components(text: str) -> List[Dict[str, Any]]:
    """Component/version pairs visible in provided text or paths."""
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}
    body = str(text or "")[:MAX_TEXT_CHARS]
    for name, pattern in _VERSION_PATTERNS:
        for match in pattern.finditer(body):
            version = match.group(1)
            old = _old_component(name, version)
            found[(name, version)] = {
                "component": name, "version": version,
                "end_of_life": bool(old),
            }
            if len(found) >= 200:
                break
    return sorted(found.values(),
                  key=lambda c: (c["component"], c["version"]))


def _version_findings(text: str, source: str) -> List[Finding]:
    findings = []
    for comp in extract_components(text):
        old = _old_component(comp["component"], comp["version"])
        if not old:
            continue
        sev, reason = old
        findings.append(_finding(
            sev, "old-component-version",
            f"End-of-life component version: {comp['component']} "
            f"{comp['version']}",
            f"Provided data from {source or 'artifact'} identifies "
            f"{comp['component']} {comp['version']}: {reason}. Old "
            "embedded components accumulate unpatched vulnerabilities "
            "and usually signal an unmaintained firmware base.",
            evidence=f"{comp['component']} {comp['version']} ({source})",
            file_path=source, component=comp["component"],
            version=comp["version"],
            remediation="Rebuild the firmware on a maintained component "
                        "version and confirm vendor patch support."))
    return findings


# --------------------------------------------------------------------------
# Default credentials / SNMP / hardcoded secrets in config text
# --------------------------------------------------------------------------

_ASSIGN_RE = re.compile(
    r"""["']?([\w][\w.-]*)["']?\s*[:=]\s*["']?([^\s"',;}\]]+)["']?""")


def _assignments(text: str) -> List[Tuple[str, str, str]]:
    """(key, value, line) for non-comment assignment-looking lines."""
    out = []
    for line in _clean_lines(text):
        for m in _ASSIGN_RE.finditer(line):
            out.append((m.group(1).lower(), m.group(2).strip("'\""), line))
    return out


def _default_cred_findings(text: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    kv = _parse_kv(text)
    usernames: List[str] = []
    passwords: List[str] = []
    for key, values in kv.items():
        leaf = key.rsplit(".", 1)[-1]
        if re.search(r"(?i)(user(name)?|login|account)$", leaf) or \
                leaf in ("user", "username", "admin_user", "login_user"):
            usernames.extend(v.strip("'\"") for v in values)
        if re.search(r"(?i)pass(word|wd)?$", leaf) or \
                leaf in ("password", "passwd", "admin_password",
                         "root_password"):
            passwords.extend(v.strip("'\"") for v in values)
    seen_pairs = set()
    for user in usernames:
        for password in passwords:
            pair = (user.lower(), password.lower())
            if pair in _DEFAULT_PAIRS and pair not in seen_pairs:
                seen_pairs.add(pair)
                findings.append(_finding(
                    Severity.CRITICAL, "default-credentials",
                    f"Vendor default credential pair in config: "
                    f"user '{user}'",
                    f"Provided config {source or ''} contains the "
                    f"well-known default username/password pair for "
                    f"'{user}' (password {_fingerprint(password)}). "
                    "Default credentials are the first thing tried "
                    "against embedded devices.",
                    evidence=f"username={user} "
                             f"password={_fingerprint(password)}",
                    file_path=source, username=user,
                    remediation="Force a unique per-device credential "
                                "at first boot; remove defaults from "
                                "the image."))
    # Inline user:pass pair strings (e.g. in strings/config dumps).
    for m in re.finditer(r"\b([A-Za-z][\w.-]{1,30}):([^\s:\"']{2,40})\b",
                         str(text or "")[:MAX_TEXT_CHARS]):
        pair = (m.group(1).lower(), m.group(2).lower())
        if pair in _DEFAULT_PAIRS and pair not in seen_pairs:
            seen_pairs.add(pair)
            findings.append(_finding(
                Severity.CRITICAL, "default-credentials",
                f"Vendor default credential pair present: "
                f"user '{m.group(1)}'",
                f"Provided data {source or ''} contains the well-known "
                f"default pair for '{m.group(1)}' (password "
                f"{_fingerprint(m.group(2))}).",
                evidence=f"username={m.group(1)} "
                         f"password={_fingerprint(m.group(2))}",
                file_path=source, username=m.group(1)))
    # Default password value with no explicit username pairing.
    if not seen_pairs:
        for password in passwords:
            if password.lower() in _DEFAULT_PASSWORD_VALUES and \
                    not _is_placeholder(password):
                findings.append(_finding(
                    Severity.HIGH, "default-credentials",
                    "Well-known default password value in config",
                    f"Provided config {source or ''} sets a password to "
                    f"a well-known default value "
                    f"({_fingerprint(password)}).",
                    evidence=f"password={_fingerprint(password)}",
                    file_path=source))
                break
    return findings


def _snmp_findings(text: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    kv = _parse_kv(text)
    communities: List[str] = []
    for key, values in kv.items():
        if "community" in key or key in ("rocommunity", "rwcommunity"):
            for value in values:
                communities.append(value.split()[0].strip("'\""))
    for m in re.finditer(
            r"(?im)^\s*(?:rocommunity|rwcommunity|community)\s+(\S+)",
            str(text or "")):
        communities.append(m.group(1).strip("'\""))
    for community in sorted(set(communities)):
        if community.lower() in _DEFAULT_COMMUNITIES and \
                not _is_placeholder(community):
            findings.append(_finding(
                Severity.HIGH, "default-snmp-community",
                "Default SNMP community string in config",
                f"Provided config {source or ''} uses a well-known "
                f"default SNMP community ({_fingerprint(community)}), "
                "which grants read (or read-write) management access "
                "to anyone who can reach the agent.",
                evidence=f"community={_fingerprint(community)}",
                file_path=source,
                remediation="Use SNMPv3 authPriv, or at minimum a "
                            "unique non-default community with ACLs."))
    low = str(text or "").lower()
    version = _first(kv, "snmp_version", "snmp-version", "version") or ""
    if re.search(r"snmp[^\n]{0,40}\bv?1\b|snmp[^\n]{0,40}v2c|"
                 r"version\s*[:= ]\s*v?2c\b", low) or \
            version.lower() in ("v1", "1", "v2c", "2c"):
        if "snmp" in low:
            findings.append(_finding(
                Severity.MEDIUM, "snmp-cleartext-version",
                "SNMPv1/v2c (cleartext community) configured",
                f"Provided config {source or ''} enables SNMPv1/v2c, "
                "whose community string travels in cleartext and "
                "provides no per-user authentication.",
                evidence="snmp version v1/v2c in provided config",
                file_path=source,
                remediation="Migrate to SNMPv3 authPriv and disable "
                            "v1/v2c."))
    if re.search(r"noauthnopriv|security[_-]?level\s*[:= ]\s*none", low) \
            and "snmp" in low:
        findings.append(_finding(
            Severity.MEDIUM, "snmp-v3-noauth",
            "SNMPv3 configured without authentication/privacy",
            f"Provided config {source or ''} uses SNMPv3 "
            "noAuthNoPriv, which provides neither authentication nor "
            "encryption.",
            evidence="snmp noAuthNoPriv in provided config",
            file_path=source))
    return findings


def analyze_default_credentials(data: Any, *, source: str = ""
                                ) -> List[Finding]:
    """Default credential pairs + default SNMP communities in config."""
    text = _safe_json_text(data)
    return (_default_cred_findings(text, source) +
            _snmp_findings(text, source))[:MAX_FINDINGS]


def _hardcoded_cred_findings(text: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    seen_keys = set()
    for key, value, _line in _assignments(text):
        leaf = key.rsplit(".", 1)[-1]
        if leaf in seen_keys:
            continue
        if not _CRED_KEY_RE.search(leaf):
            continue
        if _CRED_FILE_KEY_RE.search(leaf):
            continue
        if _is_placeholder(value) or len(value) < 3:
            continue
        if value.lower() in ("true", "false", "yes", "no", "on", "off"):
            continue
        seen_keys.add(leaf)
        findings.append(_finding(
            Severity.HIGH, "hardcoded-credential",
            f"Hardcoded credential in config: {leaf}",
            f"Provided config {source or ''} embeds a literal value "
            f"for '{leaf}' ({_fingerprint(value)}). Credentials baked "
            "into firmware/config images are shared by every device "
            "running that image.",
            evidence=f"{leaf}={_fingerprint(value)}",
            file_path=source, key=leaf,
            remediation="Provision per-device secrets at manufacturing/"
                        "first boot; never ship shared literals."))
    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", str(text or "")):
        findings.append(_finding(
            Severity.CRITICAL, "hardcoded-private-key",
            "Private key material embedded in provided artifact",
            f"Provided artifact {source or ''} contains a PEM private "
            "key block. A key shipped in a firmware image is shared "
            "by every device running it.",
            evidence="-----BEGIN ... PRIVATE KEY----- [redacted]",
            file_path=source,
            remediation="Generate keys per-device on first boot; "
                        "rotate any key that shipped in an image."))
    return findings


# --------------------------------------------------------------------------
# Generic device config / init-script text
# --------------------------------------------------------------------------

_CLEARTEXT_SERVICES = {
    "telnetd": "Telnet", "in.telnetd": "Telnet",
    "ftpd": "FTP", "vsftpd": "FTP", "pure-ftpd": "FTP",
    "in.ftpd": "FTP", "tftpd": "TFTP", "in.tftpd": "TFTP",
    "rshd": "rsh", "rlogind": "rlogin",
}
_SERVICE_ENABLE_RE = re.compile(
    r"(?i)\b(telnet|ftp|tftp|rsh|rlogin)[_-]?(enable|enabled|server)?"
    r"\s*[:=]\s*(1|true|yes|on|enabled)\b|"
    r"\benable[_-]?(telnet|ftp|tftp)\s*[:=]\s*(1|true|yes|on)\b")


def _cleartext_service_findings(text: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()

    def add(service: str, evidence: str) -> None:
        label = _CLEARTEXT_SERVICES.get(service, service)
        if label in seen:
            return
        seen.add(label)
        findings.append(_finding(
            Severity.HIGH, "cleartext-service-enabled",
            f"Cleartext {label} service enabled in provided config",
            f"Provided artifact {source or ''} starts or enables "
            f"{label} ({service}), which exposes credentials and "
            "session content in cleartext and is a classic embedded "
            "foothold.",
            evidence=evidence, file_path=source, service=label,
            remediation="Disable cleartext services; use SSH/HTTPS/"
                        "SFTP equivalents."))

    for line in _clean_lines(text):
        for name in _CLEARTEXT_SERVICES:
            if re.search(r"(?:^|[\s/;&|])" + re.escape(name) + r"\b",
                         line):
                add(name, line)
        m = re.match(r"(telnet|ftp|tftp)\s+(stream|dgram)\b", line)
        if m:  # inetd.conf entry
            add(m.group(1) + "d", line)
        m = _SERVICE_ENABLE_RE.search(line)
        if m:
            svc = (m.group(1) or m.group(4) or "").lower()
            if svc:
                add(svc + "d", line)
    return findings


def analyze_config_text(text: str, *, source: str = "") -> List[Finding]:
    """Device config / init-script text analysis (provided data only)."""
    body = str(text or "")[:MAX_TEXT_CHARS]
    kv = _parse_kv(body)
    findings: List[Finding] = []
    findings += _hardcoded_cred_findings(body, source)
    findings += _default_cred_findings(body, source)
    findings += _snmp_findings(body, source)
    findings += _cleartext_service_findings(body, source)
    findings += _version_findings(body, source)
    low = body.lower()

    # Cleartext management HTTP.
    http_admin = any(
        _truthy(v) for k, values in kv.items()
        if re.search(r"(http.*(admin|management|mgmt)|"
                     r"(admin|management|mgmt).*http|web[_-]?admin)", k)
        for v in values)
    https_off = any(
        _falsy(v) for k, values in kv.items()
        if "https" in k and ("enable" in k or k.endswith("https"))
        for v in values)
    http_on = any(
        _truthy(v) for k, values in kv.items()
        if re.search(r"^http[_-]?(enable|enabled|server)$", k)
        for v in values)
    if http_admin or (https_off and http_on):
        findings.append(_finding(
            Severity.MEDIUM, "cleartext-management-http",
            "Management interface over cleartext HTTP",
            f"Provided config {source or ''} enables HTTP "
            "administration" + (" with HTTPS disabled" if https_off
                                else "") +
            "; admin credentials and session tokens cross the network "
            "in cleartext.",
            evidence="http admin enabled in provided config",
            file_path=source,
            remediation="Serve administration over HTTPS only and "
                        "redirect/disable HTTP."))

    # Debug interfaces / factory modes / root shell.
    debug_hits = []
    for key, values in kv.items():
        if re.search(r"(debug|factory[_-]?mode|engineering[_-]?mode|"
                     r"diag[_-]?(shell|mode)|uart[_-]?console|"
                     r"jtag|swd[_-]?enable|gdbserver|"
                     r"serial[_-]?console)", key) and \
                any(_truthy(v) or "root" in str(v).lower()
                    for v in values):
            debug_hits.append(key)
    if re.search(r"(?m)(?:^|[\s/;&|])gdbserver\b", body):
        debug_hits.append("gdbserver")
    if re.search(r"CONFIG_KGDB\s*=\s*y", body):
        debug_hits.append("CONFIG_KGDB")
    if "init=/bin/sh" in low or "init=/bin/ash" in low:
        debug_hits.append("init=/bin/sh")
    if debug_hits:
        findings.append(_finding(
            Severity.HIGH, "debug-interface-enabled",
            "Debug/factory interface enabled in provided config",
            f"Provided config {source or ''} enables debug surface: "
            + ", ".join(sorted(set(debug_hits))[:6]) +
            ". Debug shells, UART root consoles and factory modes "
            "bypass normal authentication on embedded devices.",
            evidence=", ".join(sorted(set(debug_hits))[:6]),
            file_path=source,
            remediation="Ship production images with debug/factory "
                        "interfaces disabled or authenticated."))

    # Unsigned / cleartext firmware update.
    unsigned = False
    for key, values in kv.items():
        if re.search(r"(verify|signature|signing)", key) and \
                re.search(r"(firmware|update|fw|image|signature|sign)",
                          key) and any(_falsy(v) for v in values):
            unsigned = True
        if "allow_unsigned" in key and any(_truthy(v) for v in values):
            unsigned = True
    if re.search(r"(?i)unsigned\s+(firmware|update|image)\s+"
                 r"(accepted|allowed|enabled)", body):
        unsigned = True
    if unsigned:
        findings.append(_finding(
            Severity.CRITICAL, "unsigned-update",
            "Firmware update signature verification disabled",
            f"Provided config {source or ''} disables firmware "
            "signature verification (or allows unsigned images), so "
            "anyone able to reach the update path can install "
            "arbitrary firmware.",
            evidence="signature verification disabled in provided "
                     "config",
            file_path=source,
            remediation="Require signed firmware with a pinned vendor "
                        "key and anti-rollback protection."))
    for key, values in kv.items():
        if re.search(r"(update|ota|firmware|upgrade)[_-]?(url|server|"
                     r"host)", key):
            for value in values:
                if value.lower().startswith(("http://", "tftp://",
                                              "ftp://")):
                    findings.append(_finding(
                        Severity.HIGH, "cleartext-update-channel",
                        "Firmware update fetched over cleartext channel",
                        f"Provided config {source or ''} fetches "
                        f"firmware via {value.split('://')[0]}://, "
                        "exposing updates to interception/substitution "
                        "on the path.",
                        evidence=f"{key}={value.split('://')[0]}://"
                                 "[redacted-host]/...",
                        file_path=source))
                    break

    # Weak crypto choices.
    weak = []
    for line in _clean_lines(body):
        ll = line.lower()
        if re.search(r"\b(disable|disabled|off|no[_-]?|!)\s*"
                     r"(sslv3|tls1\.0|tls1\.1|wep|tkip|rc4|des)\b", ll):
            continue
        if re.search(r"(wpa[_-]?mode|wifi[_-]?security|encryption|"
                     r"security[_-]?mode)\s*[:= ]\s*(wep|wpa[-_ ]?tkip|"
                     r"tkip|open)\b", ll) or \
                re.search(r"\bwep[_-]?(enable|key)\b", ll):
            weak.append("WEP/TKIP/open Wi-Fi security")
        if re.search(r"(ssl|tls)[_-]?(protocol|version|min|enable)"
                     r"[^\n]{0,30}\b(sslv2|sslv3|tls1\.0|tls1\.1|"
                     r"tlsv1\.0|tlsv1\.1)\b", ll):
            weak.append("SSLv2/v3 or TLS 1.0/1.1")
        if re.search(r"(cipher|encryption|auth[_-]?algorithm|"
                     r"hash[_-]?algorithm)\s*[:= ]\s*"
                     r"(des|3des|rc4|md5|null|export)\b", ll):
            weak.append("DES/3DES/RC4/MD5/NULL cipher or hash")
    for item in sorted(set(weak)):
        findings.append(_finding(
            Severity.MEDIUM, "weak-crypto-config",
            f"Weak cryptography configured: {item}",
            f"Provided config {source or ''} selects {item}, which "
            "no longer provides meaningful confidentiality/integrity.",
            evidence=item, file_path=source,
            remediation="Use WPA2/WPA3, TLS 1.2+ and modern ciphers."))

    # Root remote login / authentication disabled.
    for key, values in kv.items():
        if re.search(r"(permitrootlogin|root[_-]?login|"
                     r"allow[_-]?root)", key) and \
                any(str(v).lower() in ("yes", "true", "1", "on",
                                       "enabled") for v in values):
            findings.append(_finding(
                Severity.MEDIUM, "root-login-enabled",
                "Direct root remote login enabled",
                f"Provided config {source or ''} permits direct root "
                "login, removing accountability and making the "
                "highest-value account remotely guessable.",
                evidence=f"{key}=enabled", file_path=source))
            break
    for key, values in kv.items():
        if re.search(r"^(auth|authentication|login)[_-]?"
                     r"(enable|enabled|required)$", key) and \
                any(_falsy(v) for v in values):
            findings.append(_finding(
                Severity.HIGH, "authentication-disabled",
                "Authentication disabled in provided config",
                f"Provided config {source or ''} disables "
                "authentication/login requirement for a service.",
                evidence=f"{key}=disabled", file_path=source))
            break
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Firmware filesystem inventory
# --------------------------------------------------------------------------

_DEBUG_TOOLS = {"gdbserver", "gdb", "strace", "ltrace", "tcpdump",
                "socat", "netcat", "nc"}
_PRIVATE_KEY_NAMES = re.compile(
    r"(?i)(^|/)(id_(rsa|dsa|ecdsa|ed25519)|.*_host_key|"
    r".*private.*\.(key|pem)|server\.key|tls\.key|ssl\.key|"
    r"dropbear_.*_host_key|.*\.key)$")
_LS_RE = re.compile(
    r"^([dlbcps-][rwxstST-]{9})\s+\d+\s+\S+\s+\S+\s+\d+\s+"
    r"(?:\w{3}\s+\d+\s+[\d:]+|\d{4}-\d{2}-\d{2}\s+[\d:]+)\s+(.+)$")


def _mode_bits(mode: Any) -> Optional[int]:
    """Permission bits (incl. setuid/setgid/sticky) from any mode form."""
    if mode is None or mode == "":
        return None
    if isinstance(mode, int):
        return mode & 0o7777
    text = str(mode).strip()
    if re.fullmatch(r"0?[0-7]{3,4}", text):
        return int(text, 8) & 0o7777
    if len(text) == 10 and text[0] in "dlbcps-":
        bits = 0
        perms = text[1:]
        for i, ch in enumerate(perms):
            if ch in "rwx":
                bits |= 1 << (8 - i)
            elif ch in "sS":
                bits |= (0o4000 if i == 2 else 0o2000)
                if ch == "s":
                    bits |= 1 << (8 - i)
            elif ch in "tT":
                bits |= 0o1000
                if ch == "t":
                    bits |= 1 << (8 - i)
        return bits
    return None


def _inventory_entries(data: Any) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    if isinstance(data, str):
        for line in _clean_lines(data):
            m = _LS_RE.match(line)
            if m:
                path = m.group(2).strip()
                target = ""
                if " -> " in path:
                    path, target = [p.strip() for p in
                                    path.split(" -> ", 1)]
                entries.append({"path": path, "mode": m.group(1),
                                "symlink_target": target})
            elif line.startswith("/"):
                entries.append({"path": line.split()[0]})
    elif isinstance(data, (list, tuple)):
        for item in list(data)[:MAX_ENTRIES]:
            if isinstance(item, dict):
                entries.append(item)
            elif isinstance(item, str):
                entries.extend(_inventory_entries(item))
    elif isinstance(data, dict):
        for key in ("files", "inventory", "entries", "firmware"):
            if isinstance(data.get(key), (list, str)):
                return _inventory_entries(data[key])
    return entries[:MAX_ENTRIES]


def analyze_firmware_inventory(data: Any, *, source: str = ""
                               ) -> List[Finding]:
    """Extracted-filesystem listing analysis (provided inventory)."""
    findings: List[Finding] = []
    for entry in _inventory_entries(data):
        path = str(entry.get("path") or entry.get("name") or "")
        if not path:
            continue
        mode_raw = entry.get("mode", entry.get("permissions",
                                               entry.get("perms")))
        bits = _mode_bits(mode_raw)
        is_link = bool(entry.get("symlink_target")) or \
            str(entry.get("type") or "").lower() == "symlink" or \
            (isinstance(mode_raw, str) and mode_raw[:1] == "l")
        base = path.rstrip("/").rsplit("/", 1)[-1].lower()
        owner = str(entry.get("owner") or "")

        if bits is not None and not is_link:
            if bits & 0o4000:
                busybox = base == "busybox"
                findings.append(_finding(
                    Severity.CRITICAL if busybox else Severity.HIGH,
                    "firmware-setuid-binary",
                    f"Setuid binary in firmware image: {path}",
                    f"{path} is setuid"
                    + (f" (owner {owner})" if owner else "") +
                    ("; a setuid BusyBox multi-call binary turns any "
                     "applet flaw or shell escape into root."
                     if busybox else
                     "; setuid binaries are a primary privilege-"
                     "escalation surface on embedded Linux."),
                    evidence=f"{path} mode={oct(bits)}",
                    file_path=path, source=source))
            if bits & 0o2000:
                findings.append(_finding(
                    Severity.MEDIUM, "firmware-setgid-binary",
                    f"Setgid binary in firmware image: {path}",
                    f"{path} is setgid; group-privileged binaries "
                    "widen the local privilege-escalation surface.",
                    evidence=f"{path} mode={oct(bits)}",
                    file_path=path, source=source))
            if bits & 0o002:
                executable = bool(bits & 0o111)
                sensitive = path.startswith(("/etc/", "/usr/sbin/",
                                             "/sbin/", "/bin/",
                                             "/usr/bin/"))
                findings.append(_finding(
                    Severity.HIGH if (executable or sensitive)
                    else Severity.MEDIUM,
                    "firmware-world-writable",
                    f"World-writable path in firmware image: {path}",
                    f"{path} is world-writable"
                    + (" and executable" if executable else "") +
                    "; any local account or compromised service can "
                    "modify it"
                    + (" (config/init locations make this a "
                       "persistence and privilege path)."
                       if sensitive else "."),
                    evidence=f"{path} mode={oct(bits)}",
                    file_path=path, source=source))
            if base == "shadow" and bits & 0o004:
                findings.append(_finding(
                    Severity.CRITICAL, "firmware-shadow-readable",
                    f"World-readable shadow file in image: {path}",
                    f"{path} is readable by any local account, "
                    "exposing password hashes for offline cracking.",
                    evidence=f"{path} mode={oct(bits)}",
                    file_path=path, source=source))
        if base in _CLEARTEXT_SERVICES:
            findings.append(_finding(
                Severity.HIGH, "firmware-cleartext-service",
                f"Cleartext service binary in firmware image: {path}",
                f"The image ships {path} "
                f"({_CLEARTEXT_SERVICES[base]}), a cleartext service "
                "that exposes credentials/session content if started.",
                evidence=path, file_path=path, source=source,
                service=_CLEARTEXT_SERVICES[base]))
        if base in _DEBUG_TOOLS:
            findings.append(_finding(
                Severity.MEDIUM, "firmware-debug-tool",
                f"Debug/dual-use tool in firmware image: {path}",
                f"The image ships {path}; debug and network tools "
                "in production firmware aid post-exploitation and "
                "often bypass intended restrictions.",
                evidence=path, file_path=path, source=source))
        if _PRIVATE_KEY_NAMES.search(path) and \
                not path.endswith(".pub"):
            findings.append(_finding(
                Severity.HIGH, "firmware-private-key-file",
                f"Private/host key file baked into image: {path}",
                f"{path} looks like private key material shipped in "
                "the image; every device running it would share the "
                "same host/device identity key.",
                evidence=path, file_path=path, source=source,
                remediation="Generate host/device keys per-device on "
                            "first boot."))
        if base == "authorized_keys":
            findings.append(_finding(
                Severity.MEDIUM, "firmware-hardcoded-ssh-key",
                f"authorized_keys baked into image: {path}",
                f"{path} ships in the image; whoever holds the "
                "matching private key has standing SSH access to "
                "every device running it.",
                evidence=path, file_path=path, source=source))
        target = str(entry.get("symlink_target") or "")
        if target and re.search(r"(shadow|passwd)$", target) and \
                "etc" in target:
            findings.append(_finding(
                Severity.MEDIUM, "firmware-symlink-sensitive-target",
                f"Symlink to credential file in image: {path}",
                f"{path} links to {target}, which can expose "
                "credential material through unintended paths.",
                evidence=f"{path} -> {target}", file_path=path,
                source=source))
        findings += _version_findings(path, path)
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# passwd / shadow listings
# --------------------------------------------------------------------------

_BACKDOOR_NAMES = {"support", "service", "factory", "debug",
                   "technician", "superuser", "backdoor", "test",
                   "demo", "vendor", "maintenance", "diag",
                   "engineer", "fieldservice"}


def analyze_passwd(text: str, *, source: str = "") -> List[Finding]:
    """passwd/shadow-style listing analysis (hashes never echoed)."""
    findings: List[Finding] = []
    is_shadow = "shadow" in (source or "").lower()
    for line in _clean_lines(str(text or "")):
        parts = line.split(":")
        if len(parts) < 2 or not re.fullmatch(r"[\w.-]+", parts[0]):
            continue
        user, secret = parts[0], parts[1]
        shell = parts[6] if len(parts) >= 7 else ""
        uid = parts[2] if len(parts) >= 3 else ""
        has_shell = bool(shell) and not re.search(
            r"(nologin|false|sync|halt|shutdown)$", shell)
        if secret == "":
            findings.append(_finding(
                Severity.CRITICAL, "passwd-empty-password",
                f"Account with empty password: {user}",
                f"Provided account listing {source or ''} shows "
                f"'{user}' with an empty password field"
                + (f" and shell {shell}" if has_shell else "") +
                "; empty-password accounts log in with no credential "
                "where the service allows it.",
                evidence=f"{user}:(empty password)", file_path=source,
                username=user))
        if uid == "0" and user != "root":
            findings.append(_finding(
                Severity.CRITICAL, "passwd-uid0-account",
                f"Non-root uid-0 account: {user}",
                f"Provided account listing {source or ''} shows "
                f"'{user}' with uid 0, i.e. a second root-equivalent "
                "account -- a classic hardcoded/backdoor account "
                "pattern in embedded images.",
                evidence=f"{user}:x:0:...", file_path=source,
                username=user))
        elif user.lower() in _BACKDOOR_NAMES and has_shell:
            findings.append(_finding(
                Severity.HIGH, "passwd-backdoor-ish-account",
                f"Vendor/support shell account in image: {user}",
                f"Provided account listing {source or ''} shows "
                f"'{user}' with interactive shell {shell}. Standing "
                "vendor/support/factory accounts in firmware are "
                "frequently shared across devices with known or "
                "default passwords.",
                evidence=f"{user}:...:{shell}", file_path=source,
                username=user))
        if secret.startswith("$1$") or (
                secret and "$" not in secret and
                secret not in ("x", "*", "!") and len(secret) == 13 and
                re.fullmatch(r"[./0-9A-Za-z]{13}", secret)):
            findings.append(_finding(
                Severity.HIGH, "weak-password-hash",
                f"Weak password hash algorithm for account: {user}",
                f"Provided listing {source or ''} shows '{user}' "
                "hashed with MD5-crypt/DES "
                f"({_fingerprint(secret)}), which is fast to crack "
                "offline once the image or shadow file leaks.",
                evidence=f"{user}:{_fingerprint(secret)}",
                file_path=source, username=user,
                remediation="Use SHA-512-crypt/yescrypt with a strong "
                            "unique password, or lock the account."))
        elif not is_shadow and secret.startswith("$") and \
                len(parts) >= 7:
            findings.append(_finding(
                Severity.MEDIUM, "passwd-hash-exposed",
                f"Password hash stored in passwd listing: {user}",
                f"Provided passwd listing {source or ''} carries "
                f"'{user}'s hash ({_fingerprint(secret)}) in the "
                "world-readable passwd file instead of shadow.",
                evidence=f"{user}:{_fingerprint(secret)}",
                file_path=source, username=user))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# MQTT
# --------------------------------------------------------------------------

def analyze_mqtt_config(data: Any, *, source: str = "") -> List[Finding]:
    """MQTT broker/bridge/client config from provided text or dict."""
    text = _safe_json_text(data)
    kv = _kv_from(data)
    low = text.lower()
    findings: List[Finding] = []
    broker_ctx = bool(
        re.search(r"(mosquitto|allow_anonymous|acl_file|password_file|"
                  r"listener|broker)", low)) or \
        "mqtt" in (source or "").lower() or \
        "mosquitto" in (source or "").lower()

    anon = _first(kv, "allow_anonymous", "allow-anonymous",
                  "anonymous")
    has_auth = bool(
        _first(kv, "password_file", "auth_plugin", "auth_plugin_path",
               "plugin") or "password_file" in low)
    if anon is not None and _truthy(anon):
        findings.append(_finding(
            Severity.HIGH, "mqtt-anonymous-auth",
            "MQTT broker allows anonymous clients",
            f"Provided broker config {source or ''} sets "
            "allow_anonymous true; anyone who can reach the broker "
            "can publish/subscribe, including to command topics.",
            evidence="allow_anonymous true", file_path=source,
            remediation="Set allow_anonymous false with per-client "
                        "credentials/certificates and topic ACLs."))
    elif broker_ctx and anon is None and not has_auth and \
            re.search(r"(listener|port\s*[:= ]\s*1883|mosquitto)", low):
        findings.append(_finding(
            Severity.MEDIUM, "mqtt-no-auth-configured",
            "No MQTT authentication configured in provided config",
            f"Provided broker config {source or ''} shows a listener "
            "but no allow_anonymous false, password file or auth "
            "plugin; depending on broker defaults this may accept "
            "anonymous clients.",
            evidence="listener without auth settings",
            confidence="POSSIBLE", file_path=source))

    has_acl = bool(_first(kv, "acl_file", "acl-file")) or \
        bool(re.search(r"(?m)^\s*(acl_file|topic\s+(read|write|"
                       r"readwrite)\b|pattern\s+(read|write|"
                       r"readwrite)\b)", text))
    if broker_ctx and not has_acl and \
            re.search(r"(listener|allow_anonymous|mosquitto|"
                      r"password_file)", low):
        findings.append(_finding(
            Severity.MEDIUM, "mqtt-acl-absent",
            "No MQTT topic ACL configured",
            f"Provided broker config {source or ''} has no acl_file "
            "or topic ACL entries; authenticated (or anonymous) "
            "clients can typically reach every topic, including "
            "device command/config topics.",
            evidence="no acl_file / topic ACL in provided config",
            file_path=source,
            remediation="Add per-client topic ACLs scoped to each "
                        "device's own topic tree."))

    # Plaintext listener / client endpoint.
    listeners = []
    for line in _clean_lines(text):
        m = re.match(r"listener\s+(\d+)(?:\s+(\S+))?", line)
        if m:
            listeners.append((int(m.group(1)), m.group(2) or ""))
    port_value = _first(kv, "port", "mqtt_port", "broker_port")
    if port_value and port_value.isdigit() and broker_ctx:
        listeners.append((int(port_value),
                          _first(kv, "bind", "bind_address") or ""))
    has_tls = bool(re.search(r"(cafile|certfile|keyfile|tls|ssl|"
                             r"mqtts)", low))
    for port, bind in listeners:
        if port == 1883 and bind not in ("127.0.0.1", "localhost",
                                         "::1"):
            findings.append(_finding(
                Severity.HIGH if not has_tls else Severity.MEDIUM,
                "mqtt-plaintext-listener",
                "MQTT plaintext listener (1883) in provided config",
                f"Provided config {source or ''} listens on "
                f"1883{(' bound to ' + bind) if bind else ''} without "
                "TLS on that listener; credentials and payloads "
                "cross in cleartext.",
                evidence=f"listener {port} {bind}".strip(),
                file_path=source,
                remediation="Use TLS (8883) with certificate "
                            "validation; disable the plaintext "
                            "listener or bind it to localhost."))
            break
    if re.search(r"\bmqtt://", low):
        findings.append(_finding(
            Severity.MEDIUM, "mqtt-plaintext-listener",
            "MQTT client endpoint uses plaintext mqtt://",
            f"Provided config {source or ''} points at an mqtt:// "
            "(non-TLS) broker endpoint.",
            evidence="mqtt:// endpoint in provided config",
            file_path=source))

    # Plaintext credentials in config / password-file content.
    cred_hits = []
    for key, value, _line in _assignments(text):
        leaf = key.rsplit(".", 1)[-1]
        if re.search(r"(remote_password|bridge_password|"
                     r"mqtt_password|broker_password|^password$|"
                     r"^passwd$)", leaf) and \
                not _is_placeholder(value) and len(value) >= 3:
            cred_hits.append((leaf, value))
    for line in _clean_lines(text):
        m = re.match(r"^(remote_password|bridge_password|"
                     r"mqtt_password|password)\s+(\S+)$", line)
        if m and not _is_placeholder(m.group(2)):
            cred_hits.append((m.group(1), m.group(2)))
        m = re.match(r"^([\w.-]+):([^\s:]{3,})$", line)
        if m and not m.group(2).startswith(("$7$", "$6$", "$5$",
                                            "$2")) and \
                "password_file" in low:
            cred_hits.append((f"password-file entry {m.group(1)}",
                              m.group(2)))
    for leaf, value in cred_hits[:10]:
        findings.append(_finding(
            Severity.HIGH, "mqtt-plaintext-credentials",
            f"Plaintext MQTT credential in provided config: {leaf}",
            f"Provided config {source or ''} embeds a literal MQTT "
            f"credential for '{leaf}' ({_fingerprint(value)}); "
            "bridge/broker passwords in config files leak with the "
            "image or backup.",
            evidence=f"{leaf}={_fingerprint(value)}",
            file_path=source))

    # Wildcard write ACL / bridge topic.
    for line in _clean_lines(text):
        if re.search(r"^(topic|pattern)\s+#\s+(both|readwrite|write|"
                     r"out|in)\b", line) or \
                re.search(r"^(topic|pattern)\s+(readwrite|write)\s+#\b",
                          line) or \
                re.search(r"\bacl\b[^\n]*\breadwrite\s+#", line):
            findings.append(_finding(
                Severity.HIGH, "mqtt-acl-wildcard-write",
                "MQTT wildcard write access granted",
                f"Provided config {source or ''} grants write access "
                "to the '#' wildcard topic tree, i.e. every topic "
                "including device command topics.",
                evidence=redact_text(line), file_path=source))
            break
    if re.search(r"(?i)(tls_insecure|insecure)\s*[:= ]\s*(true|1|yes)",
                 text) and "mqtt" in low or \
            re.search(r"(?i)bridge_tls_insecure\s*[:= ]\s*(true|1)",
                      text):
        findings.append(_finding(
            Severity.MEDIUM, "mqtt-tls-verify-disabled",
            "MQTT TLS certificate verification disabled",
            f"Provided config {source or ''} disables TLS "
            "verification for an MQTT connection.",
            evidence="tls insecure in provided config",
            file_path=source))
    return findings[:MAX_FINDINGS]


_SENSITIVE_TOPIC_RE = re.compile(
    r"(?i)(^|/)(command|cmd|control|set|config|configuration|"
    r"credential|credentials|password|passwd|secret|token|firmware|"
    r"ota|update|admin|reboot|unlock|lock|alarm|relay|actuator|"
    r"setpoint|valve|pump|motor)($|/)")


def analyze_mqtt_topics(topics: Any, *, source: str = ""
                        ) -> List[Finding]:
    """Provided MQTT topic listing / subscription / retained inventory."""
    findings: List[Finding] = []
    entries: List[Dict[str, Any]] = []
    if isinstance(topics, str):
        entries = [{"topic": line.split()[0]}
                   for line in _clean_lines(topics)]
    elif isinstance(topics, (list, tuple)):
        for item in list(topics)[:MAX_ENTRIES]:
            if isinstance(item, dict):
                entries.append(item)
            elif isinstance(item, str):
                entries.append({"topic": item})
    elif isinstance(topics, dict):
        entries = [{"topic": k, **(v if isinstance(v, dict) else {})}
                   for k, v in list(topics.items())[:MAX_ENTRIES]]

    for entry in entries:
        topic = str(entry.get("topic") or entry.get("name") or "")
        if not topic:
            continue
        retained = _truthy(entry.get("retained")) if \
            "retained" in entry else False
        acl = str(entry.get("acl") or entry.get("permissions") or
                  entry.get("access") or "")
        payload = str(entry.get("payload") or entry.get("value") or "")
        is_wildcard = "#" in topic or "+" in topic
        sensitive = bool(_SENSITIVE_TOPIC_RE.search(topic))

        if topic.startswith("$SYS"):
            findings.append(_finding(
                Severity.LOW, "mqtt-sys-topic-exposure",
                f"MQTT $SYS broker topic in provided listing: {topic}",
                "The provided topic listing exposes $SYS broker "
                "internals; $SYS access should be restricted to "
                "operators.",
                evidence=topic, file_path=source, topic=topic))
            continue
        if is_wildcard and (topic in ("#", "+/#", "+/+/#") or
                            sensitive or "write" in acl.lower() or
                            "readwrite" in acl.lower()):
            findings.append(_finding(
                Severity.HIGH, "mqtt-wildcard-topic-exposure",
                f"MQTT wildcard topic exposure: {topic}",
                f"Provided listing {source or ''} includes wildcard "
                f"topic '{topic}'"
                + (" reaching command/control-style topics"
                   if sensitive else "") +
                "; wildcard subscriptions/writes defeat per-device "
                "topic isolation.",
                evidence=topic, file_path=source, topic=topic))
        if retained and sensitive:
            findings.append(_finding(
                Severity.HIGH, "mqtt-retained-sensitive-topic",
                f"Retained message on sensitive MQTT topic: {topic}",
                f"Topic '{topic}' carries a retained message on a "
                "command/config-style topic; retained commands are "
                "replayed to devices on reconnect and retained "
                "config can leak state to new subscribers.",
                evidence=topic, file_path=source, topic=topic))
        if payload and re.search(
                r"(?i)(password|passwd|secret|token|api[_-]?key|psk)"
                r"\s*[:=]\s*\S+", payload):
            findings.append(_finding(
                Severity.CRITICAL, "mqtt-retained-secret-payload",
                f"Secret material in MQTT topic payload: {topic}",
                f"Provided payload for '{topic}' contains credential "
                "material (redacted); retained/observable payloads "
                "broadcast secrets to subscribers.",
                evidence=f"{topic} payload={_fingerprint(payload)}",
                file_path=source, topic=topic))
        if acl and re.search(r"(readwrite|write)\s+#", acl):
            findings.append(_finding(
                Severity.HIGH, "mqtt-acl-wildcard-write",
                f"MQTT ACL grants wildcard write: {topic}",
                f"Provided ACL for '{topic}' grants write to '#'.",
                evidence=f"{topic} acl={acl}", file_path=source,
                topic=topic))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Modbus / OT protocols
# --------------------------------------------------------------------------

_SAFETY_REGISTER_RE = re.compile(
    r"(?i)(emergency|e[_-]?stop|safety|interlock|pressure|valve|"
    r"pump|motor|relay|setpoint|alarm|temperature[_-]?limit|"
    r"over[_-]?(temp|pressure|current)|breaker|contactor|"
    r"speed[_-]?limit|flow[_-]?control|burner|heater|shutdown)")
_WRITE_FUNCTION_CODES = {5, 6, 15, 16, 22, 23}
_OT_PORTS = {502: "Modbus/TCP", 47808: "BACnet/IP", 20000: "DNP3",
             102: "S7comm", 44818: "EtherNet/IP", 1911: "Niagara Fox"}


def _ot_network_findings(kv: Dict[str, List[str]], text: str,
                         source: str) -> List[Finding]:
    findings: List[Finding] = []
    low = text.lower()
    internet = any(_truthy(v) for k, values in kv.items()
                   if "internet" in k or "wan" in k
                   for v in values) or \
        bool(re.search(r"(internet[_-]?facing|wan[_-]?exposed|"
                       r"public[_-]?ip)\s*[:= ]\s*(true|1|yes)", low))
    if internet:
        findings.append(_finding(
            Severity.CRITICAL, "ot-internet-exposed",
            "OT service marked internet/WAN-facing in provided config",
            f"Provided OT config {source or ''} indicates internet/"
            "WAN exposure; control protocols must never be directly "
            "reachable from untrusted networks.",
            evidence="internet-facing flag in provided OT config",
            file_path=source,
            remediation="Remove direct exposure; place behind a "
                        "firewall/jump host with allowlisting."))
    seg_values = [v for k, values in kv.items()
                  if "segmentation" in k or k.endswith("segment")
                  for v in values]
    explicit_flat = any(str(v).lower() in ("none", "flat", "false",
                                           "no", "off", "disabled")
                        for v in seg_values) or \
        bool(re.search(r"(segmentation|firewall|vlan|dmz)\s*[:= ]\s*"
                       r"(none|flat|false|no|off|disabled)", low))
    has_segmentation = bool(
        re.search(r"(segmentation|firewall|vlan|dmz|allowlist|"
                  r"allow[_-]?list|jump[_-]?host|data[_-]?diode)", low)
        and not explicit_flat)
    exposure_ctx = bool(re.search(
        r"(bind|port|listen|internet|wan|0\.0\.0\.0)", low))
    if explicit_flat or internet:
        findings.append(_finding(
            Severity.HIGH, "ot-no-segmentation",
            "No network segmentation for OT service",
            f"Provided OT config {source or ''} shows a flat/"
            "unsegmented network position for a control service; "
            "IT compromise becomes OT reachability.",
            evidence="segmentation none/flat in provided config",
            file_path=source,
            remediation="Segment OT into its own zone/VLAN with a "
                        "firewall allowlist (Purdue-style levels)."))
    elif exposure_ctx and not has_segmentation:
        findings.append(_finding(
            Severity.LOW, "ot-no-segmentation",
            "No segmentation indicator in provided OT config",
            f"Provided OT config {source or ''} describes a "
            "reachable control service but contains no segmentation/"
            "firewall/VLAN/allowlist indicator; confirm the network "
            "position before treating this as exposure.",
            evidence="no segmentation indicator in provided config",
            confidence="POSSIBLE", file_path=source))
    return findings


def _register_entries(data: Any) -> List[Dict[str, Any]]:
    registers: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        for key in ("registers", "register_map", "coils", "points",
                    "tags"):
            if isinstance(data.get(key), list):
                registers.extend(r for r in data[key]
                                 if isinstance(r, dict))
    elif isinstance(data, (list, tuple)):
        registers.extend(r for r in data if isinstance(r, dict))
    elif isinstance(data, str):
        lines = _clean_lines(data)
        if lines and "," in lines[0] and re.search(
                r"(?i)address|register|name", lines[0]):
            reader = csv.DictReader(io.StringIO("\n".join(lines)))
            for row in list(reader)[:MAX_ENTRIES]:
                registers.append({str(k).strip().lower():
                                  (v or "").strip()
                                  for k, v in row.items() if k})
    return registers[:MAX_ENTRIES]


def _register_writable(reg: Dict[str, Any]) -> bool:
    if "writable" in reg:
        return _truthy(reg.get("writable"))
    access = str(reg.get("access") or reg.get("permissions") or
                 reg.get("mode") or "").lower()
    return bool(re.search(r"(write|readwrite|read/write|\brw\b)", access))


def analyze_modbus(data: Any, *, source: str = "") -> List[Finding]:
    """Modbus register map + config from provided data."""
    text = _safe_json_text(data)
    kv = _kv_from(data)
    config = data.get("config") if isinstance(data, dict) else None
    config_kv = _kv_from(config) if config is not None else kv
    findings: List[Finding] = []

    # Function codes.
    codes: List[int] = []
    raw_codes: List[Any] = []
    if isinstance(config, dict):
        raw_codes = config.get("function_codes") or \
            config.get("functions") or []
    if isinstance(raw_codes, (list, tuple)):
        for code in raw_codes:
            try:
                codes.append(int(str(code).strip().lower()
                                 .replace("fc", "")))
            except ValueError:
                continue
    for m in re.finditer(r"(?i)function[_ ]?codes?\s*[:=]\s*"
                         r"\[?([\d,\s]+)\]?", text):
        codes.extend(int(c) for c in re.findall(r"\d+", m.group(1)))
    write_codes = sorted(set(codes) & _WRITE_FUNCTION_CODES)
    auth_value = (_first(config_kv, "authentication", "auth") or "")
    tls_on = _truthy(_first(config_kv, "tls", "tls_enabled") or "")
    unauthenticated = bool(
        auth_value.lower() in ("none", "disabled", "false", "no", "")
        and not tls_on)
    if write_codes:
        findings.append(_finding(
            Severity.HIGH, "modbus-write-function-exposed",
            "Modbus write function codes exposed: "
            + ", ".join(f"FC{c}" for c in write_codes),
            f"Provided Modbus config {source or ''} exposes write "
            f"function code(s) {write_codes} (write coil/register); "
            "classic Modbus/TCP has no authentication, so any "
            "reachable client can issue writes.",
            evidence=f"function_codes={sorted(set(codes))}",
            file_path=source, function_codes=write_codes,
            remediation="Restrict to read-only function codes at a "
                        "gateway/firewall where possible; segment "
                        "and allowlist writers."))
    if config is not None or re.search(r"(?i)modbus", text):
        if auth_value.lower() in ("none", "disabled", "false", "no") \
                or (config is not None and not auth_value and
                    not tls_on):
            findings.append(_finding(
                Severity.HIGH, "modbus-unauthenticated",
                "Modbus service without authentication/TLS",
                f"Provided Modbus config {source or ''} shows no "
                "authentication and no TLS (Modbus/TCP Security); "
                "unit-id addressing is not access control.",
                evidence="authentication none / no TLS in provided "
                         "config",
                confidence="LIKELY" if auth_value else "POSSIBLE",
                file_path=source))

    registers = _register_entries(data)
    writable = [r for r in registers if _register_writable(r)]
    for reg in writable:
        name = str(reg.get("name") or reg.get("description") or
                   reg.get("tag") or "")
        address = reg.get("address", reg.get("register", ""))
        safety = _truthy(reg.get("safety_critical")) or \
            bool(_SAFETY_REGISTER_RE.search(name)) or \
            bool(_SAFETY_REGISTER_RE.search(
                str(reg.get("description") or "")))
        if safety:
            findings.append(_finding(
                Severity.CRITICAL, "modbus-safety-register-writable",
                f"Safety-relevant Modbus register writable: {name}",
                f"Register {address} '{name}' is writable in the "
                "provided map and appears safety/process-critical "
                "(setpoint, actuator, interlock or alarm class); "
                "unauthenticated writes can drive the physical "
                "process outside safe bounds.",
                evidence=f"register {address} {name} access="
                         f"{reg.get('access', 'write')}",
                file_path=source, register=str(address),
                register_name=name))
    if writable:
        names = ", ".join(
            str(r.get("name") or r.get("address") or "?")
            for r in writable[:8])
        findings.append(_finding(
            Severity.MEDIUM, "modbus-writable-register",
            f"{len(writable)} writable Modbus register(s)/coil(s) "
            "in provided map",
            f"The provided register map marks {len(writable)} "
            f"point(s) writable ({names}); confirm each write path "
            "is intended, range-checked in the controller, and "
            "reachable only from allowlisted hosts.",
            evidence=f"writable points: {names}",
            file_path=source, writable_count=len(writable)))

    if config is not None or re.search(r"(?i)(bind|internet|"
                                       r"segmentation|port)", text):
        findings += _ot_network_findings(
            _flatten(data) if not isinstance(data, str) else kv,
            text, source)
    return findings[:MAX_FINDINGS]


def analyze_ot_config(data: Any, *, source: str = "") -> List[Finding]:
    """BACnet / DNP3 / S7 (and generic OT) config indicators."""
    text = _safe_json_text(data)
    kv = _kv_from(data)
    low = text.lower()
    findings: List[Finding] = []

    if "bacnet" in low or "bbmd" in low:
        if re.search(r"(bbmd|foreign[_-]?device)[^\n]{0,40}"
                     r"(true|1|yes|enabled|enable)", low) or \
                _truthy(_first(kv, "bbmd_enable", "bbmd",
                               "foreign_device_registration") or ""):
            findings.append(_finding(
                Severity.HIGH, "bacnet-bbmd-foreign-device",
                "BACnet BBMD / foreign-device registration enabled",
                f"Provided BACnet config {source or ''} enables BBMD "
                "foreign-device registration, letting external "
                "devices register for broadcast traffic and reach "
                "the building-automation network.",
                evidence="bbmd/foreign-device enabled",
                file_path=source))
        dangerous = [name for name in
                     ("reinitialize_device",
                      "device_communication_control",
                      "write_property", "confirmed_write")
                     if re.search(name + r"[^\n]{0,30}"
                                  r"(true|1|yes|enabled)", low)]
        if dangerous:
            findings.append(_finding(
                Severity.HIGH, "bacnet-dangerous-service",
                "BACnet dangerous services enabled: "
                + ", ".join(dangerous),
                f"Provided BACnet config {source or ''} enables "
                + ", ".join(dangerous) +
                "; these services can reconfigure or restart "
                "controllers and rewrite object properties.",
                evidence=", ".join(dangerous), file_path=source))
        if re.search(r"bacnet[_-]?sc\s*[:= ]\s*(false|0|no|disabled)",
                     low):
            findings.append(_finding(
                Severity.MEDIUM, "bacnet-cleartext",
                "BACnet/SC disabled (plain BACnet/IP)",
                f"Provided config {source or ''} uses plain "
                "BACnet/IP without BACnet Secure Connect; traffic "
                "is unauthenticated and unencrypted.",
                evidence="bacnet_sc disabled", file_path=source))

    if "dnp3" in low:
        secure = _first(kv, "secure_authentication",
                        "secure-authentication", "dnp3_sa")
        if secure is None or _falsy(secure):
            findings.append(_finding(
                Severity.HIGH, "dnp3-no-secure-auth",
                "DNP3 Secure Authentication not enabled",
                f"Provided DNP3 config {source or ''} does not "
                "enable Secure Authentication; control messages are "
                "unauthenticated.",
                evidence="secure_authentication absent/disabled",
                confidence="LIKELY" if secure is not None
                else "POSSIBLE",
                file_path=source))
        if re.search(r"(direct_operate|select_before_operate|crob|"
                     r"control[_-]?relay)", low):
            findings.append(_finding(
                Severity.HIGH, "dnp3-control-exposed",
                "DNP3 control functions present in provided config",
                f"Provided DNP3 config {source or ''} exposes "
                "control operations (direct operate / CROB class); "
                "combined with missing Secure Authentication these "
                "are unauthenticated physical controls.",
                evidence="dnp3 control functions in provided config",
                file_path=source))

    if re.search(r"\bs7\b|s7comm|put[_-]?get|plc", low):
        if re.search(r"put[_-]?get[^\n]{0,30}(true|1|yes|enabled|"
                     r"enable)", low) or \
                _truthy(_first(kv, "put_get_enable", "put_get") or ""):
            findings.append(_finding(
                Severity.HIGH, "s7-put-get-enabled",
                "S7 PUT/GET communication enabled",
                f"Provided S7 config {source or ''} enables PUT/GET, "
                "allowing unauthenticated read/write of PLC memory "
                "areas from reachable clients.",
                evidence="put_get enabled", file_path=source))
        protection = (_first(kv, "s7_protection_level",
                             "protection_level", "protection") or "")
        if protection.lower() in ("none", "no", "0", "disabled") or \
                re.search(r"protection[_-]?level\s*[:= ]\s*none", low):
            findings.append(_finding(
                Severity.HIGH, "s7-no-protection",
                "S7 CPU protection level set to none",
                f"Provided S7 config {source or ''} sets CPU "
                "protection to none; program upload/download and "
                "stop/start are unrestricted for reachable clients.",
                evidence="protection_level=none", file_path=source))
        if re.search(r"(plc[_-]?web[_-]?server|web[_-]?server)"
                     r"[^\n]{0,30}(true|1|yes|enabled)", low) and \
                "s7" in low:
            findings.append(_finding(
                Severity.MEDIUM, "ot-web-server-enabled",
                "PLC embedded web server enabled",
                f"Provided config {source or ''} enables the PLC "
                "web server, an additional management surface on a "
                "control device.",
                evidence="plc web server enabled", file_path=source))

    if "modbus" in low and not isinstance(data, dict):
        findings += analyze_modbus(text, source=source)
    findings += _ot_network_findings(kv, text, source)
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# OT protocol packs (S7 / DNP3 / BACnet / Modbus / EtherNet-IP / IEC 104)
# --------------------------------------------------------------------------

_OT_PROTOCOL_ALIASES = {
    "s7": "s7", "s7comm": "s7", "s7commplus": "s7", "profinet": "s7",
    "dnp3": "dnp3",
    "bacnet": "bacnet", "bacnet_ip": "bacnet", "bacnet/ip": "bacnet",
    "modbus": "modbus", "modbus_tcp": "modbus", "modbus/tcp": "modbus",
    "ethernet_ip": "ethernet_ip", "ethernet/ip": "ethernet_ip",
    "ethernetip": "ethernet_ip", "cip": "ethernet_ip",
    "iec104": "iec104", "iec_104": "iec104", "iec60870": "iec104",
    "iec_60870_5_104": "iec104", "iec-104": "iec104",
}
_S7_CONTROL_SERVICES = {
    "plc_stop", "stop_plc", "plc_start", "program_download",
    "download_program", "block_download", "memory_write", "write_memory",
    "force", "forcing", "firmware_update", "factory_reset",
}
_DNP3_CONTROL_FUNCTIONS = {
    "direct_operate", "direct_operate_no_ack", "select_before_operate",
    "crob", "control_relay", "analog_output", "cold_restart",
    "warm_restart", "initialize_data", "enable_unsolicited",
    "disable_unsolicited", "file_write", "delete_file",
}
_BACNET_WRITE_SERVICES = {
    "write_property", "write_property_multiple", "confirmed_write",
    "reinitialize_device", "device_communication_control",
    "create_object", "delete_object", "add_list_element",
    "remove_list_element",
}
_CIP_WRITE_SERVICES = {
    "set_attribute_single", "set_attribute_all", "forward_open",
    "large_forward_open", "reset", "start", "stop", "create", "delete",
    "apply_attributes", "program_download", "firmware_update",
}
_IEC104_CONTROL_COMMANDS = {
    "c_sc_na_1", "c_sc_ta_1", "c_dc_na_1", "c_dc_ta_1", "c_rc_na_1",
    "c_se_na_1", "c_se_nb_1", "c_se_nc_1", "c_bo_na_1", "c_rp_na_1",
    "single_command", "double_command", "setpoint_command",
    "regulating_step", "bitstring_command", "reset_process",
}
_MODBUS_DIAGNOSTIC_CODES = {8, 11, 12, 17, 20, 21, 43}


def _ot_sections(data: Any) -> Dict[str, Any]:
    """Normalise a protocol pack to {protocol: section-dict-or-text}."""
    sections: Dict[str, Any] = {}
    if isinstance(data, dict):
        protocol = _OT_PROTOCOL_ALIASES.get(
            str(data.get("protocol") or "").strip().lower())
        if protocol:
            sections[protocol] = data
        for key, value in data.items():
            proto = _OT_PROTOCOL_ALIASES.get(str(key).strip().lower())
            if proto and isinstance(value, (dict, str, list)):
                sections.setdefault(proto, value)
        # A flat config naming its protocol in a value.
        if not sections:
            text = _safe_json_text(data).lower()
            for alias, proto in _OT_PROTOCOL_ALIASES.items():
                if re.search(r"\b" + re.escape(alias) + r"\b", text):
                    sections[proto] = data
                    break
    elif isinstance(data, str):
        low = data.lower()
        for alias, proto in sorted(_OT_PROTOCOL_ALIASES.items(),
                                   key=lambda kv: -len(kv[0])):
            if re.search(r"(?<![\w])" + re.escape(alias) + r"(?![\w])",
                         low):
                sections[proto] = data
                break
    elif isinstance(data, (list, tuple)):
        for item in data[:MAX_ENTRIES]:
            for proto, section in _ot_sections(item).items():
                sections.setdefault(proto, section)
    return sections


def _section_kv(section: Any) -> Tuple[Dict[str, List[str]], str]:
    text = section if isinstance(section, str) else _safe_json_text(section)
    kv = _kv_from(section) if not isinstance(section, str) \
        else _parse_kv(section)
    if isinstance(section, str):
        # Also pick up mid-line assignments ("ethernet_ip
        # cip_security=false services=...") that line-anchored kv
        # parsing misses.
        for m in re.finditer(r"(?<![\w.-])([\w][\w.-]*)\s*[:=]\s*"
                             r"([^\s,;]+)", section):
            kv.setdefault(m.group(1).lower(), []).append(
                m.group(2).strip("'\""))
    return kv, text


def _section_list(section: Any, *keys: str) -> List[str]:
    values: List[str] = []
    if isinstance(section, dict):
        for key in keys:
            raw = section.get(key)
            if isinstance(raw, (list, tuple)):
                values += [str(v).strip().lower().replace("-", "_")
                           .replace(" ", "_") for v in raw]
            elif isinstance(raw, str):
                values += [v.strip().lower().replace("-", "_")
                           for v in re.split(r"[,;\s]+", raw) if v.strip()]
    else:
        text = str(section or "")
        for key in keys:
            for m in re.finditer(
                    r"(?im)(?<![\w.-])" + re.escape(key)
                    + r"\s*[:=]\s*(.+)$", text):
                values += [v.strip().lower().replace("-", "_")
                           for v in re.split(r"[,;\s]+", m.group(1))
                           if v.strip() and "=" not in v]
    return values


def _flag(kv: Dict[str, List[str]], *keys: str) -> Optional[bool]:
    """Explicit boolean flag from kv, None when absent/unknown."""
    for key in keys:
        for value in kv.get(key, []):
            if _truthy(value):
                return True
            if _falsy(value) and str(value).strip() != "":
                return False
    return None


def analyze_ot_protocol_pack(data: Any, *, source: str = ""
                             ) -> List[Finding]:
    """S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC104 provided-data depth.

    Accepts ``{protocol: section}``, a flat section with a
    ``protocol`` field, config text naming the protocol, or a list of
    those.  Only explicit indicators fire at LIKELY; absence of a
    security flag in a section that otherwise describes control
    services is POSSIBLE at most.
    """
    findings: List[Finding] = []
    sections = _ot_sections(data)
    for proto in sorted(sections):
        section = sections[proto]
        kv, text = _section_kv(section)
        low = text.lower()

        if proto == "s7":
            services = set(_section_list(section, "services",
                                         "functions", "operations"))
            control = sorted(services & _S7_CONTROL_SERVICES)
            secure = _flag(kv, "secure_communication",
                           "secure_communications", "tls", "tls_enabled")
            protection = (_first(kv, "protection_level",
                                 "s7_protection_level", "protection")
                          or "").lower()
            if control and secure is not True and \
                    protection not in ("full", "3", "read_write_protected"):
                findings.append(_finding(
                    Severity.CRITICAL, "s7-unauthenticated-control",
                    "S7 control services without secure communication: "
                    + ", ".join(control),
                    f"Provided S7 config {source or ''} exposes "
                    f"{control} while secure communication is "
                    + ("disabled" if secure is False else "not shown")
                    + f" and protection level is "
                    f"{protection or 'unspecified'}; reachable clients "
                    "can stop the PLC or download programs.",
                    evidence=f"services={control} "
                             f"secure_communication={secure} "
                             f"protection={protection or 'unset'}",
                    confidence="LIKELY" if secure is False
                    else "POSSIBLE",
                    file_path=source, services=control,
                    remediation="Enable S7 secure communication, set "
                                "full protection with a strong "
                                "password, disable PUT/GET."))
            if secure is False and not control:
                findings.append(_finding(
                    Severity.HIGH, "s7-cleartext-communication",
                    "S7 secure communication disabled",
                    f"Provided S7 config {source or ''} disables "
                    "secure communication; classic S7comm sessions "
                    "are unauthenticated and replayable.",
                    evidence="secure_communication=false",
                    file_path=source))
            marked = dict(section, protocol="s7") \
                if isinstance(section, dict) else section
            findings += [f for f in analyze_ot_config(marked,
                                                       source=source)
                         if f.metadata.get("kind") in (
                             "s7-put-get-enabled", "s7-no-protection",
                             "ot-web-server-enabled")]

        elif proto == "dnp3":
            functions = set(_section_list(section, "functions",
                                          "services", "operations"))
            control = sorted(functions & _DNP3_CONTROL_FUNCTIONS)
            secure_auth = _flag(kv, "secure_authentication",
                                "secure-authentication", "dnp3_sa")
            tls = _flag(kv, "tls", "tls_enabled", "dnp3_tls")
            if secure_auth is not True:
                findings.append(_finding(
                    Severity.HIGH, "dnp3-no-secure-auth",
                    "DNP3 Secure Authentication not enabled",
                    f"Provided DNP3 config {source or ''} does not "
                    "enable Secure Authentication; control messages "
                    "are unauthenticated.",
                    evidence="secure_authentication absent/disabled",
                    confidence="LIKELY" if secure_auth is False
                    else "POSSIBLE",
                    file_path=source))
            if tls is False:
                findings.append(_finding(
                    Severity.MEDIUM, "dnp3-cleartext-transport",
                    "DNP3 over cleartext transport (no TLS)",
                    f"Provided DNP3 config {source or ''} disables "
                    "TLS; measurements and controls cross the network "
                    "in cleartext and can be spoofed on-path.",
                    evidence="tls=false", file_path=source,
                    remediation="Use DNP3 over TLS (port 19999) with "
                                "mutual certificates, plus Secure "
                                "Authentication."))
            if control:
                findings.append(_finding(
                    Severity.HIGH, "dnp3-control-exposed",
                    "DNP3 control functions present: "
                    + ", ".join(control),
                    f"Provided DNP3 config {source or ''} exposes "
                    f"{control}; without Secure Authentication these "
                    "are unauthenticated physical controls.",
                    evidence=f"functions={control}",
                    file_path=source, functions=control))
            if _flag(kv, "unsolicited_responses",
                     "unsolicited") is True and secure_auth is not True:
                findings.append(_finding(
                    Severity.MEDIUM, "dnp3-unsolicited-unauthenticated",
                    "DNP3 unsolicited responses without Secure "
                    "Authentication",
                    f"Provided DNP3 config {source or ''} enables "
                    "unsolicited responses while Secure "
                    "Authentication is off; spoofed outstation events "
                    "can drive operator/master decisions.",
                    evidence="unsolicited=true secure_auth=off",
                    file_path=source))

        elif proto == "bacnet":
            services = set(_section_list(section, "services",
                                         "functions", "operations"))
            writes = sorted(services & _BACNET_WRITE_SERVICES)
            sc = _flag(kv, "bacnet_sc", "secure_connect", "tls")
            password = _first(kv, "device_password", "password")
            weak_password = password is not None and (
                password == "" or password.lower()
                in _DEFAULT_PASSWORD_VALUES)
            if writes and sc is not True:
                findings.append(_finding(
                    Severity.HIGH, "bacnet-unauthenticated-write",
                    "BACnet write services without BACnet/SC: "
                    + ", ".join(writes),
                    f"Provided BACnet config {source or ''} enables "
                    f"{writes} on plain BACnet/IP; any reachable "
                    "client can rewrite object properties or "
                    "reinitialise the device"
                    + (" and the device password is empty/default."
                       if weak_password else "."),
                    evidence=f"services={writes} bacnet_sc={sc}",
                    confidence="LIKELY" if sc is False else "POSSIBLE",
                    file_path=source, services=writes,
                    remediation="Migrate to BACnet/SC, disable "
                                "reinitialize/write services where "
                                "unused, set a unique device "
                                "password."))
            elif weak_password:
                findings.append(_finding(
                    Severity.MEDIUM, "bacnet-weak-device-password",
                    "BACnet device password empty or default",
                    f"Provided BACnet config {source or ''} uses an "
                    "empty/default device password, weakening "
                    "reinitialize and communication-control services.",
                    evidence="device_password empty/default "
                             f"({_fingerprint(password or '')})",
                    file_path=source))
            marked = dict(section, protocol="bacnet") \
                if isinstance(section, dict) else section
            findings += [f for f in analyze_ot_config(marked,
                                                       source=source)
                         if f.metadata.get("kind") in (
                             "bacnet-bbmd-foreign-device",
                             "bacnet-cleartext",
                             "bacnet-dangerous-service")]

        elif proto == "modbus":
            wrapped = section
            if isinstance(section, dict) and "config" not in section:
                wrapped = {"config": section,
                           "registers": section.get("registers", [])}
            findings += analyze_modbus(wrapped, source=source)
            codes: List[int] = []
            if isinstance(section, dict):
                raw = section.get("function_codes") or \
                    section.get("functions") or []
                if isinstance(raw, (list, tuple)):
                    for code in raw:
                        try:
                            codes.append(int(str(code).strip().lower()
                                             .replace("fc", "")))
                        except ValueError:
                            continue
            diagnostic = sorted(set(codes) & _MODBUS_DIAGNOSTIC_CODES)
            if diagnostic:
                findings.append(_finding(
                    Severity.MEDIUM,
                    "modbus-diagnostic-function-exposed",
                    "Modbus diagnostic/file/device-id functions "
                    "exposed: " + ", ".join(f"FC{c}" for c in diagnostic),
                    f"Provided Modbus config {source or ''} exposes "
                    f"function code(s) {diagnostic} (diagnostics, "
                    "file record access, device identification); "
                    "these aid fingerprinting and, for file access, "
                    "configuration extraction/tampering.",
                    evidence=f"function_codes={sorted(set(codes))}",
                    file_path=source, function_codes=diagnostic,
                    remediation="Filter diagnostic/file function codes "
                                "at the gateway; allowlist only the "
                                "codes the process needs."))
            if _flag(kv, "broadcast_writes", "broadcast") is True:
                findings.append(_finding(
                    Severity.HIGH, "modbus-broadcast-write",
                    "Modbus broadcast writes accepted",
                    f"Provided Modbus config {source or ''} accepts "
                    "broadcast (unit 0) writes; one frame drives "
                    "every slave on the segment.",
                    evidence="broadcast_writes=true",
                    file_path=source))

        elif proto == "ethernet_ip":
            services = set(_section_list(section, "services",
                                         "functions", "operations"))
            writes = sorted(services & _CIP_WRITE_SERVICES)
            cip_security = _flag(kv, "cip_security", "cip-security",
                                 "tls", "dtls")
            explicit = _flag(kv, "explicit_messaging")
            if writes and cip_security is not True:
                findings.append(_finding(
                    Severity.HIGH,
                    "ethernet-ip-unauthenticated-control",
                    "EtherNet/IP CIP control services without CIP "
                    "Security: " + ", ".join(writes),
                    f"Provided EtherNet/IP config {source or ''} "
                    f"exposes {writes}"
                    + (" via explicit messaging" if explicit else "")
                    + " without CIP Security; classic EtherNet/IP "
                    "(TCP/UDP 44818) has no authentication, so any "
                    "reachable client can set attributes or reset "
                    "the device.",
                    evidence=f"services={writes} "
                             f"cip_security={cip_security}",
                    confidence="LIKELY" if cip_security is False
                    else "POSSIBLE",
                    file_path=source, services=writes,
                    remediation="Enable CIP Security (TLS/DTLS with "
                                "certificates), segment cell/area "
                                "zones, allowlist engineering "
                                "stations."))
            elif explicit is True and cip_security is False:
                findings.append(_finding(
                    Severity.MEDIUM, "ethernet-ip-cleartext-explicit",
                    "EtherNet/IP explicit messaging without CIP "
                    "Security",
                    f"Provided EtherNet/IP config {source or ''} "
                    "enables explicit messaging with CIP Security "
                    "disabled; attribute reads/writes are "
                    "unauthenticated and cleartext.",
                    evidence="explicit_messaging=true "
                             "cip_security=false",
                    file_path=source))

        elif proto == "iec104":
            commands = set(_section_list(section, "commands",
                                         "functions", "services"))
            control = sorted(commands & _IEC104_CONTROL_COMMANDS)
            tls = _flag(kv, "tls", "tls_enabled", "iec62351")
            secure_auth = _flag(kv, "secure_authentication",
                                "secure-authentication")
            if control and tls is not True and secure_auth is not True:
                findings.append(_finding(
                    Severity.CRITICAL, "iec104-unauthenticated-control",
                    "IEC 60870-5-104 control commands without TLS/"
                    "secure authentication: " + ", ".join(control),
                    f"Provided IEC 104 config {source or ''} accepts "
                    f"{control} with TLS "
                    + ("disabled" if tls is False else "not shown")
                    + " and no secure authentication; classic "
                    "IEC 104 (TCP 2404) has no authentication, so any "
                    "reachable client can issue breaker/setpoint "
                    "commands.",
                    evidence=f"commands={control} tls={tls}",
                    confidence="LIKELY" if tls is False else "POSSIBLE",
                    file_path=source, commands=control,
                    remediation="Apply IEC 62351-3 TLS with mutual "
                                "certificates and secure "
                                "authentication; segment and "
                                "allowlist control centres."))
            elif tls is False:
                findings.append(_finding(
                    Severity.MEDIUM, "iec104-cleartext-transport",
                    "IEC 60870-5-104 over cleartext (no IEC 62351 TLS)",
                    f"Provided IEC 104 config {source or ''} disables "
                    "TLS; measurements and commands are cleartext "
                    "and spoofable on-path.",
                    evidence="tls=false", file_path=source))

    # Network position once for the whole pack, not per protocol.
    if sections:
        findings += _ot_network_findings(
            _flatten(data) if isinstance(data, dict) else {},
            _safe_json_text(data), source)
    # De-duplicate (sub-analysers overlap by design).
    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        key = (finding.metadata.get("kind"), finding.title,
               finding.file_path)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique[:MAX_FINDINGS]

# --------------------------------------------------------------------------
# UPnP device descriptions / SCPD / SSDP captures
# --------------------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def extract_upnp_services(text: str) -> List[Dict[str, str]]:
    """Service inventory from a UPnP description (no entity expansion)."""
    body = str(text or "")[:MAX_TEXT_CHARS]
    services: List[Dict[str, str]] = []
    if "<!ENTITY" in body:
        return services
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return services
    for elem in root.iter():
        if _local(elem.tag) == "service":
            service: Dict[str, str] = {}
            for child in elem:
                service[_local(child.tag)] = (child.text or "").strip()
            if service:
                services.append(service)
    return services[:200]


def analyze_upnp(text: str, *, source: str = "") -> List[Finding]:
    """UPnP description XML / SCPD / SSDP header analysis."""
    body = str(text or "")[:MAX_TEXT_CHARS]
    findings: List[Finding] = []
    if "<!ENTITY" in body:
        findings.append(_finding(
            Severity.LOW, "upnp-xml-entity-declared",
            "UPnP description declares XML entities (not expanded)",
            f"Provided description {source or ''} declares XML "
            "entities; they were not expanded during analysis. "
            "Entity declarations in device descriptions are unusual "
            "and can indicate a hostile or malformed responder.",
            evidence="<!ENTITY ...> present (redacted)",
            file_path=source))
        # Fall through to text-marker checks only.
        services: List[Dict[str, str]] = []
        actions: List[str] = []
    else:
        services = extract_upnp_services(body)
        actions = []
        try:
            root = ET.fromstring(body)
            for elem in root.iter():
                if _local(elem.tag) == "action":
                    for child in elem:
                        if _local(child.tag) == "name" and child.text:
                            actions.append(child.text.strip())
        except ET.ParseError:
            pass

    wan_services = [s for s in services
                    if re.search(r"WAN(IP|PPP)Connection",
                                 s.get("servicetype", ""))]
    text_wan = bool(re.search(r"WAN(IP|PPP)Connection", body))
    if wan_services or text_wan:
        control_urls = [s.get("controlurl", "") for s in wan_services
                        if s.get("controlurl")]
        findings.append(_finding(
            Severity.HIGH, "upnp-wanipconnection",
            "UPnP WANIPConnection/WANPPPConnection service exposed",
            f"Provided UPnP description {source or ''} advertises a "
            "WAN connection service; combined with port-mapping "
            "actions this lets LAN clients (or anything that can "
            "reach the control URL) alter NAT/firewall state "
            "without authentication in classic UPnP IGD.",
            evidence=("serviceType WANIPConnection/WANPPPConnection"
                      + (f" controlURL={control_urls[0]}"
                         if control_urls else "")),
            file_path=source,
            remediation="Disable UPnP IGD port mapping, or require "
                        "DeviceProtection/authenticated control."))
        if control_urls:
            findings.append(_finding(
                Severity.MEDIUM, "upnp-control-url-exposed",
                "UPnP WAN control URL present in description",
                f"WAN service control URL(s) {control_urls[:3]} are "
                "advertised in the provided description; SOAP "
                "actions against them are typically unauthenticated "
                "in classic UPnP.",
                evidence=f"controlURL={control_urls[0]}",
                file_path=source, control_urls=control_urls[:5]))
        has_protection = any("deviceprotection" in
                             s.get("servicetype", "").lower()
                             for s in services)
        if services and not has_protection:
            findings.append(_finding(
                Severity.MEDIUM, "upnp-no-device-protection",
                "UPnP gateway without DeviceProtection service",
                f"Provided description {source or ''} exposes WAN "
                "services with no DeviceProtection service, i.e. no "
                "authenticated/authorized control channel.",
                evidence="no DeviceProtection service in description",
                file_path=source))
    port_actions = [a for a in actions
                    if a in ("AddPortMapping", "AddAnyPortMapping",
                             "DeletePortMapping")]
    if port_actions or re.search(
            r"<name>\s*(AddPortMapping|AddAnyPortMapping|"
            r"DeletePortMapping)\s*</name>", body):
        findings.append(_finding(
            Severity.HIGH, "upnp-port-mapping-action",
            "UPnP port-mapping actions available: "
            + ", ".join(sorted(set(port_actions)) or
                        ["AddPortMapping"]),
            f"Provided SCPD {source or ''} lists port-mapping "
            "actions; unauthenticated invocation can expose "
            "internal services to the WAN.",
            evidence=", ".join(sorted(set(port_actions)) or
                               ["AddPortMapping"]),
            file_path=source))
    if re.search(r"(?im)^(ST|NT):[^\n]*InternetGatewayDevice", body) \
            and not text_wan:
        findings.append(_finding(
            Severity.MEDIUM, "upnp-ssdp-gateway",
            "SSDP capture advertises an InternetGatewayDevice",
            f"Provided SSDP capture {source or ''} advertises an "
            "IGD; fetch and review its description for WAN "
            "services/port mapping before trusting the segment.",
            evidence="ST/NT InternetGatewayDevice",
            confidence="POSSIBLE", file_path=source))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Binary blob string extraction
# --------------------------------------------------------------------------

_ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(data: Any, *, min_len: int = 4,
                    max_strings: int = MAX_STRINGS) -> List[str]:
    """Bounded ASCII + UTF-16LE printable-string extraction."""
    if isinstance(data, str):
        raw = data.encode("utf-8", errors="ignore")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    else:
        return []
    raw = raw[:MAX_BLOB_BYTES]
    seen = set()
    out: List[str] = []

    def add(text: str) -> bool:
        text = text.strip()[:200]
        if len(text) < min_len or text in seen:
            return len(out) < max_strings
        seen.add(text)
        out.append(text)
        return len(out) < max_strings

    for match in _ASCII_STRING_RE.finditer(raw):
        if not add(match.group(0).decode("ascii", errors="ignore")):
            return out
    for match in _UTF16_STRING_RE.finditer(raw):
        if not add(match.group(0).decode("utf-16-le",
                                         errors="ignore")):
            return out
    return out


def analyze_binary_blob(data: Any, *, source: str = "") -> List[Finding]:
    """Firmware/binary blob analysis via bounded strings only."""
    strings = extract_strings(data)
    text = "\n".join(strings)
    findings: List[Finding] = []
    findings += _version_findings(text, source)
    findings += _hardcoded_cred_findings(text, source)
    findings += _default_cred_findings(text, source)
    for string in strings:
        if string in _CLEARTEXT_SERVICES:
            findings.append(_finding(
                Severity.MEDIUM, "firmware-cleartext-service",
                f"Cleartext service name in binary strings: {string}",
                f"Provided blob {source or ''} contains the "
                f"{_CLEARTEXT_SERVICES[string]} service name "
                f"'{string}'; confirm whether the service is "
                "started in the shipped configuration.",
                evidence=string, confidence="POSSIBLE",
                file_path=source, service=_CLEARTEXT_SERVICES[string]))
        if string in _DEBUG_TOOLS:
            findings.append(_finding(
                Severity.LOW, "firmware-debug-tool",
                f"Debug tool name in binary strings: {string}",
                f"Provided blob {source or ''} references '{string}'.",
                evidence=string, confidence="POSSIBLE",
                file_path=source))
    return findings[:MAX_FINDINGS]


# --------------------------------------------------------------------------
# Text artifact routing
# --------------------------------------------------------------------------

def analyze_text_artifact(name: str, text: str) -> List[Finding]:
    """Route one provided text artifact to the matching sub-analyzer."""
    body = str(text or "")[:MAX_TEXT_CHARS]
    low = body.lower()
    base = os.path.basename(name or "").lower()
    if base in ("passwd", "shadow") or re.search(
            r"(?m)^root:[x*!]?:0:0:", body):
        return analyze_passwd(body, source=name)
    if body.lstrip().startswith("<") and (
            "upnp" in low or "wanipconnection" in low or
            "scpd" in low or "<root" in low):
        return analyze_upnp(body, source=name)
    if re.search(r"(?im)^(ST|NT|LOCATION):", body) and "upnp" in low:
        return analyze_upnp(body, source=name)
    if re.search(r"(allow_anonymous|acl_file|password_file|"
                 r"mosquitto|^listener\s+\d+)", low, re.M):
        return analyze_mqtt_config(body, source=name)
    if re.search(r"(iec[_-]?104|iec60870|ethernet[_/-]?ip|"
                 r"cip[_-]?security)", low):
        return analyze_ot_protocol_pack(body, source=name)
    if re.search(r"(bacnet|bbmd|dnp3|s7comm|put[_-]?get)", low):
        return analyze_ot_config(body, source=name)
    if "modbus" in low:
        return analyze_modbus(body, source=name)
    if "," in body.splitlines()[0] if body.splitlines() else False:
        registers = _register_entries(body)
        if registers and any("address" in r for r in registers):
            return analyze_modbus(body, source=name)
    return analyze_config_text(body, source=name)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class IoTOtResult:
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)
    sources: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    components: List[Dict[str, Any]] = field(default_factory=list)
    upnp_services: List[Dict[str, str]] = field(default_factory=list)
    discovery: Dict[str, Any] = field(default_factory=dict)
    differential: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "sources": list(self.sources),
            "errors": list(self.errors),
            "components": list(self.components),
            "upnp_services": list(self.upnp_services),
            "discovery": self.discovery,
            "differential": self.differential,
            "findings": [
                {"severity": f.severity.value, "category": f.category,
                 "title": f.title, "description": f.description,
                 "evidence": f.evidence, "file_path": f.file_path,
                 "confidence": f.confidence, "tier": f.tier,
                 "metadata": f.metadata}
                for f in self.findings],
        }

    def to_scan_result(self) -> ScanResult:
        return ScanResult(
            scanner_name="iot_ot",
            description="IoT/embedded/OT analysis of provided "
                        "firmware, config, MQTT, Modbus/OT and UPnP "
                        "artifacts (observed tier, offline)",
            findings=list(self.findings),
            metadata={"summary": self.summary,
                      "sources": list(self.sources),
                      "errors": list(self.errors),
                      "components": list(self.components),
                      "upnp_services": list(self.upnp_services),
                      "discovery": self.discovery,
                      "differential": self.differential})


_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1,
              Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}


def _finalize(findings: List[Finding], sources: List[str],
              errors: List[str], components: List[Dict[str, Any]],
              upnp_services: List[Dict[str, str]],
              extra_summary: Optional[Dict[str, Any]] = None,
              discovery: Optional[Dict[str, Any]] = None,
              differential: Optional[Dict[str, Any]] = None
              ) -> IoTOtResult:
    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        key = (finding.metadata.get("kind"), finding.title,
               finding.file_path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda f: (_SEV_ORDER.get(f.severity, 9),
                               str(f.metadata.get("kind")), f.title))
    unique = unique[:MAX_FINDINGS]
    comp_map = {(c["component"], c["version"]): c for c in components}
    summary: Dict[str, Any] = {
        "findings": len(unique),
        "by_severity": dict(Counter(f.severity.value for f in unique)),
        "by_kind": dict(Counter(str(f.metadata.get("kind"))
                                for f in unique)),
        "sources": list(sources),
        "components": sorted(comp_map.values(),
                             key=lambda c: (c["component"],
                                            c["version"])),
        "upnp_services": len(upnp_services),
        "checks_total": _catalog_total(),
        "tier": TIER,
    }
    if extra_summary:
        summary.update(extra_summary)
    return IoTOtResult(
        findings=unique, summary=summary, sources=sources,
        errors=errors, components=summary["components"],
        upnp_services=upnp_services,
        discovery=discovery or {}, differential=differential or {})



def _catalog_total() -> int:
    from .check_catalog import list_checks
    return len(list_checks(CATEGORY))


_CORPUS_KEYS = ("device_corpus", "devices", "device_snapshots",
                "fleet_snapshots", "iot_corpus", "ot_corpus")
_EVENT_KEYS = ("device_events", "event_aggregates", "iot_events",
               "ot_events")
_BASELINE_KEYS = ("baseline_snapshot", "snapshot_baseline")
_CURRENT_KEYS = ("current_snapshot", "snapshot_current")
_BUNDLE_KEYS = _CORPUS_KEYS + _EVENT_KEYS + _BASELINE_KEYS + \
    _CURRENT_KEYS


def discover_iot_corpus(corpus, *, events=()):
    """Corpus discovery over device snapshots + device-event
    aggregates (app.iot_diff, corpus-seeded offline, nothing
    contacted or probed)."""
    from .iot_diff import discover_iot_corpus as _discover
    return _discover(corpus, events=events)


def analyze_iot_differential(baseline, current):
    """Snapshot differential between two device corpora
    (app.iot_diff)."""
    from .iot_diff import analyze_iot_differential as _diff
    return _diff(baseline, current)


def _split_bundle(data):
    """Split a corpus/differential bundle dict from export data.

    Returns (discovery, differential, extra_findings, rest).
    """
    bundle = dict(data)
    corpus = None
    for key in _CORPUS_KEYS:
        if bundle.get(key):
            corpus = bundle.pop(key)
            break
        bundle.pop(key, None)
    events = []
    for key in _EVENT_KEYS:
        if bundle.get(key):
            events = bundle.pop(key)
            break
        bundle.pop(key, None)
    baseline = current = None
    for key in _BASELINE_KEYS:
        if bundle.get(key) is not None:
            baseline = bundle.pop(key)
            break
        bundle.pop(key, None)
    for key in _CURRENT_KEYS:
        if bundle.get(key) is not None:
            current = bundle.pop(key)
            break
        bundle.pop(key, None)
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra: List[Finding] = []
    if corpus is not None or events:
        found, discovery = discover_iot_corpus(
            corpus if corpus is not None else [],
            events=events if isinstance(events, list) else [events])
        extra.extend(found)
    if baseline is not None and current is not None:
        found, differential = analyze_iot_differential(
            baseline, current)
        extra.extend(found)
    return discovery, differential, extra, bundle


def analyze_iot_ot(data: Any) -> IoTOtResult:
    """Analyse a provided bundle.

    Accepted keys: ``firmware``/``files``/``inventory`` (listing),
    ``configs`` ({name: text} or [{name, content}]), ``config``,
    ``mqtt`` ({config, topics}), ``mqtt_config``, ``mqtt_topics``/
    ``topics``, ``modbus``/``registers``, ``ot``/``ot_config``,
    ``upnp`` (text or list), ``passwd``/``shadow``, ``blobs``/
    ``binary`` ({name: bytes|str}), ``text``.

    A dict (or JSON string) may also carry ``device_corpus``/
    ``devices`` (device snapshots) plus ``device_events``
    aggregates for Wave 23 corpus discovery, and
    ``baseline_snapshot`` + ``current_snapshot`` for the snapshot
    differential; those keys are analysed by app.iot_diff and
    excluded from the artifact analysis.
    """
    findings: List[Finding] = []
    sources: List[str] = []
    errors: List[str] = []
    components: List[Dict[str, Any]] = []
    upnp_services: List[Dict[str, str]] = []
    counts: Dict[str, int] = {}

    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    extra_findings: List[Finding] = []
    if isinstance(data, str) and data.lstrip().startswith("{"):
        try:
            parsed_bundle = json.loads(data)
        except (ValueError, RecursionError):
            parsed_bundle = None
        if isinstance(parsed_bundle, dict) and any(
                k in parsed_bundle
                for k in _CORPUS_KEYS + _BASELINE_KEYS):
            data = parsed_bundle
    if isinstance(data, str):
        data = {"text": data}
    if isinstance(data, dict) and any(k in data for k in _BUNDLE_KEYS):
        discovery, differential, extra_findings, data = \
            _split_bundle(data)
    if not isinstance(data, dict):
        return _finalize([], [], [f"unsupported iot_ot input: "
                                  f"{type(data).__name__}"], [], [])

    inventory = None
    for key in ("firmware", "files", "inventory", "rootfs"):
        if data.get(key) is not None:
            inventory = data[key]
            break
    if inventory is not None:
        sources.append("firmware-inventory")
        entries = _inventory_entries(inventory)
        counts["inventory_entries"] = len(entries)
        findings += analyze_firmware_inventory(inventory,
                                               source="firmware")
        components += extract_components(
            "\n".join(str(e.get("path") or "") for e in entries))

    configs = data.get("configs")
    config_items: List[Tuple[str, str]] = []
    if isinstance(configs, dict):
        config_items = [(str(k), str(v)) for k, v in configs.items()]
    elif isinstance(configs, (list, tuple)):
        for item in configs:
            if isinstance(item, dict):
                config_items.append((
                    str(item.get("name") or "config"),
                    str(item.get("content") or item.get("text") or "")))
            elif isinstance(item, str):
                config_items.append(("config", item))
    if isinstance(data.get("config"), str):
        config_items.append(("config", data["config"]))
    for name, text in config_items[:MAX_FILES]:
        sources.append(name)
        findings += analyze_text_artifact(name, text)
        components += extract_components(text)
        upnp_services += extract_upnp_services(text)
    counts["configs"] = len(config_items)

    mqtt = data.get("mqtt") if isinstance(data.get("mqtt"), dict) \
        else {}
    mqtt_config = data.get("mqtt_config", mqtt.get("config"))
    if mqtt_config is not None:
        sources.append("mqtt-config")
        findings += analyze_mqtt_config(mqtt_config,
                                        source="mqtt-config")
    topics = data.get("mqtt_topics", data.get(
        "topics", mqtt.get("topics")))
    if topics is not None:
        sources.append("mqtt-topics")
        counts["mqtt_topics"] = len(topics) if isinstance(
            topics, (list, dict)) else 0
        findings += analyze_mqtt_topics(topics, source="mqtt-topics")

    modbus = data.get("modbus")
    if modbus is None and data.get("registers") is not None:
        modbus = {"registers": data["registers"]}
    if modbus is not None:
        sources.append("modbus")
        counts["registers"] = len(_register_entries(modbus))
        findings += analyze_modbus(modbus, source="modbus")

    ot = data.get("ot", data.get("ot_config"))
    if ot is not None:
        sources.append("ot-config")
        findings += analyze_ot_config(ot, source="ot-config")

    ot_pack = None
    for key in ("ot_protocols", "protocol_pack", "ot_pack",
                "ot_protocol_pack"):
        if data.get(key) is not None:
            ot_pack = data[key]
            break
    if ot_pack is not None:
        sources.append("ot-protocols")
        counts["ot_protocols"] = len(_ot_sections(ot_pack))
        findings += analyze_ot_protocol_pack(ot_pack,
                                             source="ot-protocols")

    firmware_images = []
    for key in ("firmware_image", "update_package", "firmware_images",
                "update_packages"):
        value = data.get(key)
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            firmware_images.extend(value)
        else:
            firmware_images.append(value)
    if firmware_images:
        from .iot_firmware import analyze_firmware_image
        summaries = []
        for item in firmware_images[:MAX_FILES]:
            if isinstance(item, dict):
                name = str(item.get("name") or "firmware-image")
                payload = item.get("data", item.get("bytes", b""))
            else:
                name, payload = "firmware-image", item
            sources.append(name)
            image_result = analyze_firmware_image(payload, source=name)
            findings += image_result.findings
            errors += image_result.errors
            summaries.append(image_result.summary)
        counts["firmware_images"] = len(summaries)
        counts["firmware"] = summaries

    upnp = data.get("upnp")
    if upnp is not None:
        for text in ([upnp] if isinstance(upnp, str) else list(upnp)):
            sources.append("upnp")
            findings += analyze_upnp(str(text), source="upnp")
            upnp_services += extract_upnp_services(str(text))

    for key in ("passwd", "shadow"):
        if isinstance(data.get(key), str):
            sources.append(key)
            findings += analyze_passwd(data[key], source=key)

    blobs = data.get("blobs", data.get("binary"))
    if isinstance(blobs, dict):
        for name, blob in list(blobs.items())[:MAX_FILES]:
            sources.append(str(name))
            findings += analyze_binary_blob(blob, source=str(name))
            if isinstance(blob, (bytes, bytearray)):
                from .iot_firmware import (_looks_like_archive,
                                           analyze_firmware_image)
                if _looks_like_archive(bytes(blob)):
                    findings += analyze_firmware_image(
                        bytes(blob), source=str(name)).findings
            components += extract_components(
                "\n".join(extract_strings(blob)))
    elif blobs is not None:
        sources.append("binary")
        findings += analyze_binary_blob(blobs, source="binary")

    if isinstance(data.get("text"), str):
        sources.append("text")
        findings += analyze_text_artifact("text", data["text"])
        components += extract_components(data["text"])

    return _finalize(findings + extra_findings, sources, errors,
                     components, upnp_services, counts,
                     discovery=discovery,
                     differential=differential)


_BINARY_EXTS = (".bin", ".elf", ".img", ".fw", ".so", ".ko", ".exe",
                ".dll", ".o", ".a", ".rom", ".dump")
_FIRMWARE_EXTS = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.xz",
                  ".tar.bz2", ".cpio", ".squashfs", ".sqsh", ".img",
                  ".fw", ".upd", ".trx", ".ubi", ".ubifs", ".uimage",
                  ".bin", ".rom", ".ota", ".swu", ".raucb")
MAX_FIRMWARE_BYTES = 64 * 1024 * 1024


def _analyze_json_artifact(name: str, doc: Any) -> Tuple[
        List[Finding], List[Dict[str, Any]], List[Dict[str, str]]]:
    """Route a parsed JSON artifact; returns findings/components/upnp."""
    if isinstance(doc, dict) and any(
            k in doc for k in ("firmware", "files", "inventory",
                               "configs", "mqtt", "mqtt_config",
                               "mqtt_topics", "topics", "modbus",
                               "registers", "ot", "ot_config", "upnp",
                               "passwd", "shadow", "blobs", "text",
                               "firmware_image", "firmware_images",
                               "update_package", "ot_protocols",
                               "protocol_pack", "device_corpus",
                               "devices", "device_snapshots",
                               "device_events", "baseline_snapshot",
                               "current_snapshot")):
        result = analyze_iot_ot(doc)
        return result.findings, result.components, result.upnp_services
    if isinstance(doc, dict) and ("registers" in doc or
                                  "function_codes" in
                                  _safe_json_text(doc) or
                                  str(doc.get("protocol", ""))
                                  .lower().startswith("modbus")):
        return analyze_modbus(doc, source=name), [], []
    if isinstance(doc, dict) and str(doc.get("protocol", "")).lower() \
            in _OT_PROTOCOL_ALIASES:
        return analyze_ot_protocol_pack(doc, source=name), [], []
    if isinstance(doc, dict) and any(
            str(k).lower() in _OT_PROTOCOL_ALIASES for k in doc):
        return analyze_ot_protocol_pack(doc, source=name), [], []
    if isinstance(doc, list) and doc and all(
            isinstance(d, dict) and ("path" in d or "mode" in d)
            for d in doc):
        return analyze_firmware_inventory(doc, source=name), \
            extract_components("\n".join(
                str(d.get("path") or "") for d in doc)), []
    if isinstance(doc, list) and doc and all(
            isinstance(d, dict) and ("address" in d or "register" in d)
            for d in doc):
        return analyze_modbus({"registers": doc}, source=name), [], []
    if isinstance(doc, list) and doc and all(
            isinstance(d, (str, dict)) and
            (isinstance(d, str) or "topic" in d) for d in doc) and \
            "topic" in name.lower():
        return analyze_mqtt_topics(doc, source=name), [], []
    text = _safe_json_text(doc)
    return analyze_text_artifact(name, text), \
        extract_components(text), extract_upnp_services(text)


def analyze_iot_ot_paths(paths: Sequence[str]) -> IoTOtResult:
    """Analyse provided files/directories (extracted rootfs, configs).

    Bounded: at most MAX_FILES files; text artifacts over
    MAX_FILE_BYTES are skipped with an error note; binary blobs are
    scanned over at most the first MAX_BLOB_BYTES.  Directories are
    inventoried (modes from lstat, symlinks not followed) and their
    config-like contents analysed.  Unreadable paths are recorded in
    ``errors`` rather than raising.
    """
    findings: List[Finding] = []
    sources: List[str] = []
    errors: List[str] = []
    components: List[Dict[str, Any]] = []
    upnp_services: List[Dict[str, str]] = []
    files: List[str] = []
    inventory: List[Dict[str, Any]] = []

    for raw in list(paths or [])[:MAX_FILES]:
        path = str(raw)
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
                for dirname in dirs:
                    if len(inventory) >= MAX_ENTRIES:
                        break
                    full = os.path.join(root, dirname)
                    try:
                        info = os.lstat(full)
                    except OSError:
                        continue
                    rel = "/" + os.path.relpath(full, path)
                    inventory.append({
                        "path": rel,
                        "mode": stat.S_IMODE(info.st_mode),
                        "type": "symlink" if stat.S_ISLNK(info.st_mode)
                        else "dir",
                        "symlink_target": os.readlink(full)
                        if stat.S_ISLNK(info.st_mode) else "",
                    })
                for filename in sorted(names):
                    if len(files) >= MAX_FILES:
                        break
                    full = os.path.join(root, filename)
                    files.append(full)
                    try:
                        info = os.lstat(full)
                    except OSError:
                        continue
                    rel = "/" + os.path.relpath(full, path)
                    inventory.append({
                        "path": rel,
                        "mode": stat.S_IMODE(info.st_mode),
                        "size": info.st_size,
                        "type": "symlink" if stat.S_ISLNK(info.st_mode)
                        else "file",
                        "symlink_target": os.readlink(full)
                        if stat.S_ISLNK(info.st_mode) else "",
                    })
                if len(files) >= MAX_FILES:
                    dirs[:] = []
                    break
        elif os.path.isfile(path):
            if len(files) < MAX_FILES:
                files.append(path)
            try:
                info = os.lstat(path)
                inventory.append({
                    "path": "/" + os.path.basename(path),
                    "mode": stat.S_IMODE(info.st_mode),
                    "size": info.st_size,
                })
            except OSError:
                pass
        else:
            errors.append(f"{path}: not found")

    if inventory:
        findings += analyze_firmware_inventory(
            inventory[:MAX_ENTRIES], source="filesystem")
        components += extract_components(
            "\n".join(e["path"] for e in inventory[:MAX_ENTRIES]))

    examined = 0
    skipped = 0
    discovery: Dict[str, Any] = {}
    differential: Dict[str, Any] = {}
    firmware_summaries: List[Dict[str, Any]] = []
    for path in files[:MAX_FILES]:
        name = os.path.basename(path)
        if os.path.islink(path):
            skipped += 1
            continue
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                raw = fh.read(MAX_BLOB_BYTES)
        except OSError as exc:
            errors.append(f"{name}: {exc.strerror or exc}")
            skipped += 1
            continue
        examined += 1
        sources.append(name)
        lower = name.lower()
        # Firmware/update images: bounded whole-image unpacking
        # (listing analysis in memory, nothing extracted to disk).
        if lower.endswith(_FIRMWARE_EXTS):
            from .iot_firmware import analyze_firmware_image
            try:
                with open(path, "rb") as fh:
                    image_raw = fh.read(MAX_FIRMWARE_BYTES + 1)
            except OSError as exc:
                errors.append(f"{name}: {exc.strerror or exc}")
                continue
            image_result = analyze_firmware_image(image_raw,
                                                  source=name)
            findings += image_result.findings
            errors += image_result.errors
            firmware_summaries.append(image_result.summary)
            if lower.endswith((".bin", ".img", ".fw", ".rom")):
                findings += analyze_binary_blob(raw, source=name)
                components += extract_components(
                    "\n".join(extract_strings(raw)))
            continue
        is_binary = lower.endswith(_BINARY_EXTS) or \
            b"\x00" in raw[:8192]
        if is_binary:
            findings += analyze_binary_blob(raw, source=name)
            components += extract_components(
                "\n".join(extract_strings(raw)))
            if size > MAX_BLOB_BYTES:
                errors.append(f"{name}: blob scan truncated at "
                              f"{MAX_BLOB_BYTES} bytes")
            continue
        if size > MAX_FILE_BYTES:
            errors.append(f"{name}: skipped, exceeds size cap "
                          f"({size} > {MAX_FILE_BYTES} bytes)")
            skipped += 1
            continue
        text = raw.decode("utf-8", errors="ignore")
        if lower.endswith(".json"):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                findings += analyze_text_artifact(name, text)
                components += extract_components(text)
                continue
            if isinstance(doc, dict) and any(
                    k in doc for k in _BUNDLE_KEYS):
                bundle_result = analyze_iot_ot(doc)
                findings += bundle_result.findings
                components += bundle_result.components
                upnp_services += bundle_result.upnp_services
                discovery = bundle_result.discovery or discovery
                differential = bundle_result.differential or \
                    differential
                continue
            sub_findings, sub_components, sub_upnp = \
                _analyze_json_artifact(name, doc)
            findings += sub_findings
            components += sub_components
            upnp_services += sub_upnp
            continue
        findings += analyze_text_artifact(name, text)
        components += extract_components(text)
        upnp_services += extract_upnp_services(text)

    return _finalize(findings, sources, errors, components,
                     upnp_services,
                     {"files_examined": examined,
                      "skipped_files": skipped,
                      "firmware_images": len(firmware_summaries),
                      "firmware": firmware_summaries,
                      "inventory_entries": len(inventory)},
                     discovery=discovery,
                     differential=differential)


class IoTOtScanner:
    """Scanner wrapper (same shape as the forensics/container lanes)."""

    def __init__(self, rip_report: Any = None, settings: Any = None,
                 progress_callback: Any = None, recon: Any = None) -> None:
        self._report = rip_report
        self._settings = settings
        self._callback = progress_callback or (lambda e: None)
        self._recon = recon

    @property
    def name(self) -> str:
        return "iot_ot"

    @property
    def description(self) -> str:
        return ("IoT/embedded/OT analysis of provided firmware, "
                "config, MQTT, Modbus/OT and UPnP artifacts "
                "(observed tier, offline)")

    def scan(self) -> ScanResult:
        start = time.time()
        paths = list(getattr(self._settings, "iot_ot_paths", []) or [])
        if not paths:
            result = ScanResult(scanner_name="iot_ot",
                                description=self.description,
                                metadata={"enabled": False})
            result.scan_time = time.time() - start
            return result
        analysis = analyze_iot_ot_paths(paths)
        scan = analysis.to_scan_result()
        scan.scan_time = time.time() - start
        scan.metadata["enabled"] = True
        return scan
